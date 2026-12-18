//! Composite signatures: `id-MLDSA65-Ed25519-SHA512` of RFC 10073, without
//! change (`docs/PROTOCOL.md` sections 10.4 and 10.5).

use core::fmt;

use ed25519_dalek::{Signer, SigningKey as Ed25519SigningKey, VerifyingKey as Ed25519VerifyingKey};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature as MlDsaSignature,
    SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey,
};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

use super::random::{OneShot, random_32};
use super::{SUITE, label, labelled_hash};
use crate::IdentityError;
use crate::key::decode_key;
use crate::redact::REDACTED;

/// Length of an ML-DSA-65 public key.
pub const MLDSA65_PUBLIC_KEY_LEN: usize = 1952;
/// Length of an Ed25519 public key.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
/// Length of a composite public key: the ML-DSA-65 key, then the Ed25519
/// key.
pub const COMPOSITE_PUBLIC_KEY_LEN: usize = 1984;
/// Length of an ML-DSA-65 signature.
pub const MLDSA65_SIGNATURE_LEN: usize = 3309;
/// Length of a composite signature: the ML-DSA-65 signature, then the
/// Ed25519 signature.
pub const COMPOSITE_SIGNATURE_LEN: usize = 3373;
/// Length of a composite private key as kept: the 32-byte ML-DSA-65 seed,
/// then the 32-byte Ed25519 private key.
pub const COMPOSITE_SECRET_KEY_LEN: usize = 64;

/// `Prefix` of RFC 10073 section 4.2.
const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";
/// `Label` of `id-MLDSA65-Ed25519-SHA512` in RFC 10073. It is also the
/// context string of the ML-DSA-65 component.
const COMPOSITE_LABEL: &[u8; 30] = b"COMPSIG-MLDSA65-Ed25519-SHA512";

/// The context strings of the protocol's composite signatures (section
/// 10.5). Each structure signs under its own, so a signature over one
/// kind of structure never verifies as another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureContext {
    /// `key-event`: key events (section 16.1).
    KeyEvent,
    /// `credential`: credentials (section 11.5).
    Credential,
}

impl SignatureContext {
    /// The ASCII bytes of the context string.
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::KeyEvent => b"key-event",
            Self::Credential => b"credential",
        }
    }
}

/// `M'` of RFC 10073: `Prefix || Label || len(ctx) || ctx || SHA-512(M)`.
/// `None` for a context longer than 255 bytes, which RFC 10073 does not
/// allow; the protocol's contexts are 9 and 10 bytes.
pub(crate) fn message_representative(ctx: &[u8], message: &[u8]) -> Option<Vec<u8>> {
    let ctx_len = u8::try_from(ctx.len()).ok()?;
    let digest = Sha512::digest(message);
    let mut m = Vec::with_capacity(
        PREFIX
            .len()
            .saturating_add(COMPOSITE_LABEL.len())
            .saturating_add(1)
            .saturating_add(ctx.len())
            .saturating_add(digest.len()),
    );
    m.extend_from_slice(PREFIX);
    m.extend_from_slice(COMPOSITE_LABEL);
    m.push(ctx_len);
    m.extend_from_slice(ctx);
    m.extend_from_slice(&digest);
    Some(m)
}

/// A composite public key whose Ed25519 component is a valid key (section
/// 10.1). Every string of 1952 bytes is an ML-DSA-65 public key (section
/// 10.4), so the ML-DSA-65 component needs no check.
///
/// The bytes are kept on the heap, as those of a signature and of an
/// ML-KEM-1024 key are: values that hold them, events and credentials,
/// stay small enough to be moved and held across the waits of a session
/// without large stack frames.
#[derive(Clone)]
pub struct CompositePublicKey {
    bytes: Box<[u8; COMPOSITE_PUBLIC_KEY_LEN]>,
    ed25519: Ed25519VerifyingKey,
}

impl CompositePublicKey {
    /// Validates 1984 bytes as a composite public key.
    pub fn from_bytes(bytes: &[u8; COMPOSITE_PUBLIC_KEY_LEN]) -> Result<Self, IdentityError> {
        let (_, ed) = bytes
            .split_last_chunk::<ED25519_PUBLIC_KEY_LEN>()
            .ok_or(IdentityError::InvalidKey)?;
        let ed25519 = decode_key(ed)?;
        Ok(Self {
            bytes: Box::new(*bytes),
            ed25519,
        })
    }

    /// The encoding: the ML-DSA-65 key, then the Ed25519 key.
    pub fn as_bytes(&self) -> &[u8; COMPOSITE_PUBLIC_KEY_LEN] {
        &self.bytes
    }

    /// The ML-DSA-65 component.
    pub fn mldsa_component(&self) -> &[u8; MLDSA65_PUBLIC_KEY_LEN] {
        // The array is exactly the two components.
        match self.bytes.split_first_chunk::<MLDSA65_PUBLIC_KEY_LEN>() {
            Some((pq, _)) => pq,
            None => &[0; MLDSA65_PUBLIC_KEY_LEN],
        }
    }

    /// The Ed25519 component.
    pub fn ed25519_component(&self) -> &[u8; ED25519_PUBLIC_KEY_LEN] {
        self.ed25519.as_bytes()
    }

    /// Whether the two keys share a component, ML-DSA-65 or Ed25519
    /// (section 16.2).
    pub fn shares_component_with(&self, other: &Self) -> bool {
        self.mldsa_component() == other.mldsa_component()
            || self.ed25519_component() == other.ed25519_component()
    }

    /// The commitment to this key as the rotation keys of a kit:
    /// `H("MONOLITH-V1-NEXT-KEYS", suite, key)` (section 16.1).
    pub fn commitment(&self) -> [u8; 32] {
        labelled_hash(label::NEXT_KEYS, &[&[SUITE], self.bytes.as_slice()])
    }

    /// Verifies a composite signature over `message` under `context`.
    ///
    /// Valid only if both components are (section 10.5): ML-DSA.Verify of
    /// FIPS 204 over `M'` with the RFC 10073 label as its context, and
    /// strict Ed25519 verification over `M'`. Both are always computed;
    /// there is no mode that checks one.
    pub fn verify(
        &self,
        context: SignatureContext,
        message: &[u8],
        signature: &CompositeSignature,
    ) -> Result<(), IdentityError> {
        if self.verify_raw(context.as_bytes(), message, signature) {
            Ok(())
        } else {
            Err(IdentityError::InvalidSignature)
        }
    }

    /// Verification under any context string of RFC 10073.
    pub(crate) fn verify_raw(
        &self,
        ctx: &[u8],
        message: &[u8],
        signature: &CompositeSignature,
    ) -> bool {
        let Some(m) = message_representative(ctx, message) else {
            return false;
        };
        let (pq_sig, ed_sig) = signature.components();

        let pq_ok = {
            let key = MlDsaVerifyingKey::<MlDsa65>::decode(&EncodedVerifyingKey::<MlDsa65>::from(
                *self.mldsa_component(),
            ));
            match MlDsaSignature::<MlDsa65>::decode(&EncodedSignature::<MlDsa65>::from(*pq_sig)) {
                Some(sig) => key.verify_with_context(&m, COMPOSITE_LABEL, &sig),
                // A malformed hint or a `z` out of bounds (section 10.4).
                None => false,
            }
        };
        let ed_ok = self
            .ed25519
            .verify_strict(&m, &ed25519_dalek::Signature::from_bytes(ed_sig))
            .is_ok();

        pq_ok & ed_ok
    }
}

impl PartialEq for CompositePublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for CompositePublicKey {}

impl fmt::Debug for CompositePublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CompositePublicKey({REDACTED})")
    }
}

/// A composite signature: 3373 bytes. Its validity is decided only by
/// [`CompositePublicKey::verify`].
///
/// RFC 10073 does not claim strong unforgeability, so nothing in the
/// protocol identifies anything by the bytes of a signature or compares
/// signatures (section 10.5). The type has no equality for that reason.
#[derive(Clone)]
pub struct CompositeSignature(Box<[u8; COMPOSITE_SIGNATURE_LEN]>);

impl CompositeSignature {
    /// Wraps 3373 bytes.
    pub fn from_bytes(bytes: [u8; COMPOSITE_SIGNATURE_LEN]) -> Self {
        Self(Box::new(bytes))
    }

    /// The encoding: the ML-DSA-65 signature, then the Ed25519 signature.
    pub fn as_bytes(&self) -> &[u8; COMPOSITE_SIGNATURE_LEN] {
        &self.0
    }

    fn components(&self) -> (&[u8; MLDSA65_SIGNATURE_LEN], &[u8; 64]) {
        let pq = match self.0.split_first_chunk::<MLDSA65_SIGNATURE_LEN>() {
            Some((pq, _)) => pq,
            None => &[0; MLDSA65_SIGNATURE_LEN],
        };
        let ed = match self.0.split_last_chunk::<64>() {
            Some((_, ed)) => ed,
            None => &[0; 64],
        };
        (pq, ed)
    }
}

impl fmt::Debug for CompositeSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CompositeSignature({REDACTED})")
    }
}

/// A composite private key: the authority keys of a key state, or the
/// rotation keys of a recovery kit (section 10.6).
///
/// The kept form is 64 bytes, the ML-DSA-65 seed and the Ed25519 private
/// key; both expanded keys are wiped when the value is dropped. There is
/// no `Clone`: a key is moved, not copied.
pub struct CompositeSecretKey {
    mldsa: MlDsaSigningKey<MlDsa65>,
    ed25519: Ed25519SigningKey,
    public: CompositePublicKey,
}

impl CompositeSecretKey {
    /// Generates a key pair from the operating system's random source, 32
    /// bytes for each component.
    pub fn generate() -> Result<Self, IdentityError> {
        let mut seed = Zeroizing::new([0_u8; COMPOSITE_SECRET_KEY_LEN]);
        super::fill_random(seed.as_mut_slice())?;
        Self::from_seed(&seed)
    }

    /// Builds the key pair from its kept form: the ML-DSA-65 seed xi, then
    /// the Ed25519 private key.
    ///
    /// The caller keeps responsibility for its own copy of the bytes.
    pub fn from_seed(seed: &[u8; COMPOSITE_SECRET_KEY_LEN]) -> Result<Self, IdentityError> {
        let (pq, ed) = seed
            .split_first_chunk::<32>()
            .ok_or(IdentityError::InvalidKey)?;
        let ed: &[u8; 32] = ed.try_into().map_err(|_| IdentityError::InvalidKey)?;
        Ok(Self::from_components(pq, ed))
    }

    /// Builds the key pair from the seeds of its two components.
    pub(crate) fn from_components(pq_seed: &[u8; 32], ed_secret: &[u8; 32]) -> Self {
        let mut xi = ml_dsa::Seed::from(*pq_seed);
        let mldsa = MlDsaSigningKey::<MlDsa65>::from_seed(&xi);
        xi.zeroize();
        let ed25519 = Ed25519SigningKey::from_bytes(ed_secret);

        let mut bytes = Box::new([0_u8; COMPOSITE_PUBLIC_KEY_LEN]);
        let (pq_out, ed_out) = bytes.split_at_mut(MLDSA65_PUBLIC_KEY_LEN);
        pq_out.copy_from_slice(signature_keypair(&mldsa).encode().as_slice());
        ed_out.copy_from_slice(ed25519.verifying_key().as_bytes());
        let public = CompositePublicKey {
            bytes,
            ed25519: ed25519.verifying_key(),
        };
        Self {
            mldsa,
            ed25519,
            public,
        }
    }

    /// The kept form: the ML-DSA-65 seed, then the Ed25519 private key.
    /// The caller must protect it like the private key (section 10.6).
    pub fn to_seed(&self) -> Zeroizing<[u8; COMPOSITE_SECRET_KEY_LEN]> {
        let mut seed = Zeroizing::new([0_u8; COMPOSITE_SECRET_KEY_LEN]);
        let (pq, ed) = seed.split_at_mut(32);
        pq.copy_from_slice(self.mldsa.as_seed().as_slice());
        ed.copy_from_slice(self.ed25519.as_bytes());
        seed
    }

    /// The public key.
    pub const fn public_key(&self) -> &CompositePublicKey {
        &self.public
    }

    /// Signs `message` under `context`, hedged: ML-DSA-65 takes 32 fresh
    /// bytes from the operating system's random source (section 10.4).
    pub fn sign(
        &self,
        context: SignatureContext,
        message: &[u8],
    ) -> Result<CompositeSignature, IdentityError> {
        self.sign_raw(context.as_bytes(), message, random_32()?)
    }

    /// Signs with the deterministic variant of FIPS 204 (`rnd` all zero),
    /// as the test vectors do (section 20). Not for the protocol, which
    /// signs hedged.
    #[cfg(test)]
    pub(crate) fn sign_deterministic(
        &self,
        context: SignatureContext,
        message: &[u8],
    ) -> Result<CompositeSignature, IdentityError> {
        self.sign_raw(context.as_bytes(), message, [0; 32])
    }

    /// The one signing path: `ML-DSA-65.Sign(sk, M', ctx = Label)` with
    /// the given `rnd`, then `Ed25519.Sign(sk, M')`, under any context
    /// string of RFC 10073.
    pub(crate) fn sign_raw(
        &self,
        ctx: &[u8],
        message: &[u8],
        rnd: [u8; 32],
    ) -> Result<CompositeSignature, IdentityError> {
        let m = message_representative(ctx, message).ok_or(IdentityError::SigningFailed)?;
        let mut source = OneShot::new(rnd);
        // An error here is the end of the rejection loop (at 13107
        // iterations for ML-DSA-65, above the 821 of section 10.4) or a
        // request the source cannot serve; no signature is made.
        let pq = self
            .mldsa
            .expanded_key()
            .sign_randomized(&m, COMPOSITE_LABEL, &mut source)
            .map_err(|_| IdentityError::SigningFailed)?;
        let ed = self.ed25519.sign(&m);

        let mut out = Box::new([0_u8; COMPOSITE_SIGNATURE_LEN]);
        let (pq_out, ed_out) = out.split_at_mut(MLDSA65_SIGNATURE_LEN);
        pq_out.copy_from_slice(pq.encode().as_slice());
        ed_out.copy_from_slice(&ed.to_bytes());
        Ok(CompositeSignature(out))
    }
}

/// The verifying key of an ML-DSA signing key, through the key pair trait
/// that the crate implements.
fn signature_keypair(key: &MlDsaSigningKey<MlDsa65>) -> MlDsaVerifyingKey<MlDsa65> {
    use ml_dsa::signature::Keypair;
    key.verifying_key()
}

impl fmt::Debug for CompositeSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CompositeSecretKey({REDACTED})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> CompositeSecretKey {
        CompositeSecretKey::from_seed(&[byte; 64]).unwrap()
    }

    #[test]
    fn message_representative_has_the_rfc_layout() {
        let m = message_representative(b"key-event", b"abc").unwrap();
        assert_eq!(m.len(), 32 + 30 + 1 + 9 + 64);
        assert_eq!(&m[..32], b"CompositeAlgorithmSignatures2025");
        assert_eq!(&m[32..62], b"COMPSIG-MLDSA65-Ed25519-SHA512");
        assert_eq!(m[62], 9);
        assert_eq!(&m[63..72], b"key-event");
        assert_eq!(&m[72..], Sha512::digest(b"abc").as_slice());
    }

    #[test]
    fn a_context_longer_than_255_bytes_is_refused() {
        let k = key(13);
        assert!(message_representative(&[0; 256], b"m").is_none());
        assert_eq!(
            k.sign_raw(&[0; 256], b"m", [0; 32]).unwrap_err(),
            IdentityError::SigningFailed
        );
        let sig = k.sign_raw(&[0; 255], b"m", [0; 32]).unwrap();
        assert!(k.public_key().verify_raw(&[0; 255], b"m", &sig));
        assert!(!k.public_key().verify_raw(&[0; 256], b"m", &sig));
    }

    #[test]
    fn signs_and_verifies_hedged() {
        let k = key(1);
        let sig = k.sign(SignatureContext::Credential, b"message").unwrap();
        k.public_key()
            .verify(SignatureContext::Credential, b"message", &sig)
            .unwrap();
        // Hedged: two signatures of one message differ.
        let again = k.sign(SignatureContext::Credential, b"message").unwrap();
        assert_ne!(sig.as_bytes(), again.as_bytes());
        k.public_key()
            .verify(SignatureContext::Credential, b"message", &again)
            .unwrap();
    }

    #[test]
    fn deterministic_signatures_repeat() {
        let k = key(2);
        let a = k
            .sign_deterministic(SignatureContext::KeyEvent, b"m")
            .unwrap();
        let b = k
            .sign_deterministic(SignatureContext::KeyEvent, b"m")
            .unwrap();
        assert_eq!(a.as_bytes(), b.as_bytes());
    }

    #[test]
    fn a_signature_under_one_context_does_not_verify_under_the_other() {
        let k = key(3);
        let sig = k.sign(SignatureContext::KeyEvent, b"m").unwrap();
        assert_eq!(
            k.public_key()
                .verify(SignatureContext::Credential, b"m", &sig),
            Err(IdentityError::InvalidSignature)
        );
    }

    #[test]
    fn rejects_another_message_and_another_key() {
        let k = key(4);
        let sig = k.sign(SignatureContext::KeyEvent, b"m").unwrap();
        assert!(
            k.public_key()
                .verify(SignatureContext::KeyEvent, b"n", &sig)
                .is_err()
        );
        assert!(
            key(5)
                .public_key()
                .verify(SignatureContext::KeyEvent, b"m", &sig)
                .is_err()
        );
    }

    /// Each component is required: a signature whose ML-DSA-65 half or
    /// Ed25519 half comes from another key, over the same `M'`, fails.
    #[test]
    fn both_components_are_required() {
        let a = key(6);
        let b = key(7);
        let sa = a.sign(SignatureContext::KeyEvent, b"m").unwrap();
        let sb = b.sign(SignatureContext::KeyEvent, b"m").unwrap();

        let mut pq_from_b = *sa.as_bytes();
        pq_from_b[..MLDSA65_SIGNATURE_LEN].copy_from_slice(&sb.as_bytes()[..MLDSA65_SIGNATURE_LEN]);
        let mut ed_from_b = *sa.as_bytes();
        ed_from_b[MLDSA65_SIGNATURE_LEN..].copy_from_slice(&sb.as_bytes()[MLDSA65_SIGNATURE_LEN..]);

        for forged in [pq_from_b, ed_from_b] {
            assert_eq!(
                a.public_key().verify(
                    SignatureContext::KeyEvent,
                    b"m",
                    &CompositeSignature::from_bytes(forged)
                ),
                Err(IdentityError::InvalidSignature)
            );
        }

        // A key that pairs a's ML-DSA-65 component with b's Ed25519
        // component verifies neither signature.
        let mut mixed = *a.public_key().as_bytes();
        mixed[MLDSA65_PUBLIC_KEY_LEN..].copy_from_slice(b.public_key().ed25519_component());
        let mixed = CompositePublicKey::from_bytes(&mixed).unwrap();
        assert!(mixed.verify(SignatureContext::KeyEvent, b"m", &sa).is_err());
        assert!(mixed.verify(SignatureContext::KeyEvent, b"m", &sb).is_err());
    }

    #[test]
    fn a_bit_flip_anywhere_in_the_signature_is_refused() {
        let k = key(8);
        let sig = k.sign(SignatureContext::KeyEvent, b"m").unwrap();
        // Every byte of the Ed25519 half, and a spread of the ML-DSA-65
        // half: the challenge, the response and the hint.
        let positions = (0..COMPOSITE_SIGNATURE_LEN)
            .filter(|i| *i >= MLDSA65_SIGNATURE_LEN || i % 41 == 0 || *i < 48 || *i > 3220);
        for i in positions {
            let mut bytes = *sig.as_bytes();
            bytes[i] ^= 0x01;
            assert!(
                k.public_key()
                    .verify(
                        SignatureContext::KeyEvent,
                        b"m",
                        &CompositeSignature::from_bytes(bytes)
                    )
                    .is_err(),
                "flip at {i}"
            );
        }
    }

    #[test]
    fn a_public_key_with_an_invalid_ed25519_component_is_refused() {
        let mut bytes = *key(9).public_key().as_bytes();
        // The identity element.
        bytes[MLDSA65_PUBLIC_KEY_LEN..].copy_from_slice(&{
            let mut b = [0_u8; 32];
            b[0] = 1;
            b
        });
        assert_eq!(
            CompositePublicKey::from_bytes(&bytes),
            Err(IdentityError::InvalidKey)
        );
        // All zero: a point of small order.
        bytes[MLDSA65_PUBLIC_KEY_LEN..].fill(0);
        assert_eq!(
            CompositePublicKey::from_bytes(&bytes),
            Err(IdentityError::InvalidKey)
        );
    }

    #[test]
    fn the_kept_form_round_trips() {
        let k = CompositeSecretKey::generate().unwrap();
        let again = CompositeSecretKey::from_seed(&k.to_seed()).unwrap();
        assert_eq!(k.public_key(), again.public_key());
    }

    #[test]
    fn shared_components_are_detected() {
        let a = key(10);
        let b = key(11);
        assert!(!a.public_key().shares_component_with(b.public_key()));
        assert!(a.public_key().shares_component_with(a.public_key()));
        let mut half = *a.public_key().as_bytes();
        half[MLDSA65_PUBLIC_KEY_LEN..].copy_from_slice(b.public_key().ed25519_component());
        let half = CompositePublicKey::from_bytes(&half).unwrap();
        assert!(half.shares_component_with(a.public_key()));
        assert!(half.shares_component_with(b.public_key()));
    }

    #[test]
    fn debug_output_shows_no_key_material() {
        let k = key(12);
        assert_eq!(format!("{k:?}"), "CompositeSecretKey([redacted])");
        assert_eq!(
            format!("{:?}", k.public_key()),
            "CompositePublicKey([redacted])"
        );
    }
}
