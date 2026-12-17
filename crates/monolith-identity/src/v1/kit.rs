//! The recovery kit (`docs/PROTOCOL.md` section 19).

use core::fmt;

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::composite::CompositeSecretKey;
use super::event::KeyState;
use super::identity::{IDENTITY_LEN, Identity};
use super::random::random_32;
use super::reader::Reader;
use super::{label, labelled_hash};
use crate::redact::REDACTED;
use crate::{IdentityError, base32};

/// Length of a kit's secret.
pub const KIT_SECRET_LEN: usize = 32;

/// Length of the QR form of a kit.
pub const KIT_QR_LEN: usize = 109;

/// Length of the typed form of a kit, in characters.
pub const KIT_TYPED_LEN: usize = 58;

/// Version byte of the QR form.
const KIT_VERSION: u8 = 0x01;

/// Length of the check bytes.
const CHECK_LEN: usize = 4;

/// Bytes of the typed form: the secret and the check bytes.
const TYPED_BYTES: usize = KIT_SECRET_LEN + CHECK_LEN;

/// A recovery kit: the secret from which the rotation keys of one key
/// state are derived (section 19.1), with those keys.
///
/// The secret and the keys are wiped when the value is dropped. There is no
/// `Clone`.
pub struct RecoveryKit {
    secret: Zeroizing<[u8; KIT_SECRET_LEN]>,
    rotation: CompositeSecretKey,
}

impl RecoveryKit {
    /// Makes a kit from 32 bytes of the operating system's random source.
    pub fn generate() -> Result<Self, IdentityError> {
        let secret = Zeroizing::new(random_32()?);
        Self::from_secret(&secret)
    }

    /// Rebuilds a kit from its secret. The caller keeps responsibility for
    /// its own copy of the bytes.
    pub fn from_secret(secret: &[u8; KIT_SECRET_LEN]) -> Result<Self, IdentityError> {
        let rotation = derive_rotation_keys(secret)?;
        Ok(Self {
            secret: Zeroizing::new(*secret),
            rotation,
        })
    }

    /// The secret, to be shown to the user once and kept offline.
    pub fn secret(&self) -> &[u8; KIT_SECRET_LEN] {
        &self.secret
    }

    /// The rotation keys derived from the secret.
    pub const fn rotation_keys(&self) -> &CompositeSecretKey {
        &self.rotation
    }

    /// The commitment to the rotation keys,
    /// `H("MONOLITH-V1-NEXT-KEYS", suite, rotation public key)`.
    pub fn commitment(&self) -> [u8; 32] {
        self.rotation.public_key().commitment()
    }

    /// Whether this is the kit the head of `state` committed to (section
    /// 19.3). A kit read from its typed form is checked this way alone.
    pub fn matches_head(&self, state: &KeyState) -> bool {
        !state.is_abandoned() && self.commitment() == *state.next_commitment()
    }

    /// The typed form: the secret and the check bytes for `identity`, in
    /// base32, 58 characters, upper case, no padding (section 19.2).
    pub fn to_typed_text(&self, identity: &Identity) -> Zeroizing<String> {
        let mut bytes = Zeroizing::new([0_u8; TYPED_BYTES]);
        let (secret, check) = bytes.split_at_mut(KIT_SECRET_LEN);
        secret.copy_from_slice(self.secret.as_slice());
        check.copy_from_slice(&check_bytes(identity, &self.secret));
        Zeroizing::new(base32::encode(bytes.as_slice()))
    }

    /// Reads the typed form for the identity of the log the device holds.
    /// Spaces and hyphens are removed and letters are accepted in either
    /// case; the unused trailing bits must be zero, the text must decode to
    /// 36 bytes, and the check bytes must match the identity.
    pub fn from_typed_text(text: &str, identity: &Identity) -> Result<Self, IdentityError> {
        let cleaned: Zeroizing<String> =
            Zeroizing::new(text.chars().filter(|c| *c != ' ' && *c != '-').collect());
        let bytes = Zeroizing::new(base32::decode(&cleaned, TYPED_BYTES)?);
        let mut reader = Reader::new(&bytes);
        let secret = Zeroizing::new(reader.array::<KIT_SECRET_LEN>()?);
        let check = reader.array::<CHECK_LEN>()?;
        reader.finish()?;
        if check != check_bytes(identity, &secret) {
            return Err(IdentityError::CheckMismatch);
        }
        Self::from_secret(&secret)
    }
}

impl fmt::Debug for RecoveryKit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RecoveryKit({REDACTED})")
    }
}

/// The rotation keys of a kit (section 19.1): HKDF-SHA256 with the label
/// as salt and one 32-byte output per component.
///
/// ```text
/// PRK     = HMAC-SHA256(key = "MONOLITH-V1-KIT-SEED", secret)
/// seed_pq = HMAC-SHA256(PRK, "ML-DSA-65" || 0x01)
/// seed_ed = HMAC-SHA256(PRK, "Ed25519" || 0x01)
/// ```
///
/// An output of one block is far below the 255 that HKDF allows, so neither
/// expansion can fail. If one did there would be no keys: keys from a seed
/// that was never filled would be known to everybody, and nothing later
/// would notice, since the commitment is made from the same keys.
fn derive_rotation_keys(
    secret: &[u8; KIT_SECRET_LEN],
) -> Result<CompositeSecretKey, IdentityError> {
    let hkdf = Hkdf::<Sha256>::new(Some(label::KIT_SEED.as_bytes()), secret);
    let mut seed_pq = Zeroizing::new([0_u8; 32]);
    let mut seed_ed = Zeroizing::new([0_u8; 32]);
    hkdf.expand(b"ML-DSA-65", seed_pq.as_mut_slice())
        .and_then(|()| hkdf.expand(b"Ed25519", seed_ed.as_mut_slice()))
        .map_err(|_| IdentityError::KeyDerivation)?;
    Ok(CompositeSecretKey::from_components(&seed_pq, &seed_ed))
}

// The hash states that hold the secret, and those HKDF is made of, clear
// themselves when dropped. Without the `zeroize` feature of `sha2` this does
// not compile.
const _: () = {
    const fn clears_itself<T: ZeroizeOnDrop>() {}
    clears_itself::<Sha256>();
};

/// The check bytes: the first 4 bytes of
/// `H("MONOLITH-V1-KIT-CHECK", identity, secret)`.
fn check_bytes(identity: &Identity, secret: &[u8; KIT_SECRET_LEN]) -> [u8; CHECK_LEN] {
    let hash = labelled_hash(label::KIT_CHECK, &[identity.as_bytes(), secret]);
    let mut check = [0_u8; CHECK_LEN];
    check.copy_from_slice(hash.first_chunk::<CHECK_LEN>().unwrap_or(&[0; CHECK_LEN]));
    check
}

/// The QR form of a kit (section 19.2): it names the event that committed
/// to the kit's keys.
pub struct KitSheet {
    identity: Identity,
    sequence: u64,
    digest: [u8; 32],
    kit: RecoveryKit,
}

impl KitSheet {
    /// The sheet of `kit` for the head of `state`, the event that commits
    /// to it. Refused if the head does not commit to this kit.
    pub fn for_head(state: &KeyState, kit: RecoveryKit) -> Result<Self, IdentityError> {
        if !kit.matches_head(state) {
            return Err(IdentityError::WrongKit);
        }
        Ok(Self {
            identity: state.identity(),
            sequence: state.sequence(),
            digest: *state.head(),
            kit,
        })
    }

    /// The 109 bytes of the QR code.
    pub fn encode(&self) -> Zeroizing<[u8; KIT_QR_LEN]> {
        let mut out = Zeroizing::new([0_u8; KIT_QR_LEN]);
        let check = check_bytes(&self.identity, &self.kit.secret);
        let fields: [&[u8]; 6] = [
            &[KIT_VERSION],
            self.identity.as_bytes(),
            &self.sequence.to_be_bytes(),
            &self.digest,
            self.kit.secret.as_slice(),
            &check,
        ];
        let mut rest = out.as_mut_slice();
        for field in fields {
            let (head, tail) = rest.split_at_mut(field.len());
            head.copy_from_slice(field);
            rest = tail;
        }
        out
    }

    /// Decodes the QR form: the length is 109 bytes, the version is 0x01,
    /// and the check bytes match.
    pub fn decode(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.len() != KIT_QR_LEN {
            return Err(IdentityError::Malformed);
        }
        let mut reader = Reader::new(bytes);
        if reader.byte()? != KIT_VERSION {
            return Err(IdentityError::Malformed);
        }
        let identity = Identity::from_bytes(reader.array::<IDENTITY_LEN>()?);
        let sequence = reader.u64()?;
        let digest = reader.array::<32>()?;
        let secret = Zeroizing::new(reader.array::<KIT_SECRET_LEN>()?);
        let check = reader.array::<CHECK_LEN>()?;
        reader.finish()?;
        if check != check_bytes(&identity, &secret) {
            return Err(IdentityError::CheckMismatch);
        }
        Ok(Self {
            identity,
            sequence,
            digest,
            kit: RecoveryKit::from_secret(&secret)?,
        })
    }

    /// Whether this sheet is the kit of the head of `state` (section 19.3):
    /// the head's commitment is the commitment to the kit's keys, and the
    /// sheet names the head's identity, sequence number and digest.
    pub fn matches_head(&self, state: &KeyState) -> bool {
        self.identity == state.identity()
            && self.sequence == state.sequence()
            && self.digest == *state.head()
            && self.kit.matches_head(state)
    }

    /// The identity the sheet names.
    pub const fn identity(&self) -> Identity {
        self.identity
    }

    /// The sequence number of the event that committed to the kit.
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// The digest of that event.
    pub const fn event_digest(&self) -> &[u8; 32] {
        &self.digest
    }

    /// The kit.
    pub const fn kit(&self) -> &RecoveryKit {
        &self.kit
    }

    /// Gives up the sheet for its kit.
    pub fn into_kit(self) -> RecoveryKit {
        self.kit
    }
}

impl fmt::Debug for KitSheet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KitSheet({REDACTED})")
    }
}
