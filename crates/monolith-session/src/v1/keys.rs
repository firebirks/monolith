//! Transport secret keys, ephemeral keys, and the X25519 and ML-KEM-1024
//! operations of the handshake.

use core::fmt;

use ml_kem::ml_kem_1024::{Ciphertext, DecapsulationKey, EncapsulationKey};
use ml_kem::{Decapsulate, KeyExport};
use monolith_identity::TransportPublicKey;
use monolith_identity::redact::REDACTED;
use monolith_identity::v1::{MLKEM1024_PUBLIC_KEY_LEN, MlKemPublicKey, TransportKeys};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use super::EngineError;

/// Length of an ML-KEM-1024 ciphertext.
pub(crate) const MLKEM1024_CIPHERTEXT_LEN: usize = 1568;

/// Length of the kept form of a pair of transport secret keys: the 32-byte
/// X25519 private key, then the 64-byte ML-KEM seed `d || z`.
pub const TRANSPORT_SECRET_KEYS_LEN: usize = 32 + 64;

/// An X25519 key pair and an ML-KEM-1024 key pair: the transport keys of a
/// side (section 10.6), or the ephemeral keys of one handshake.
///
/// What is kept is the seed: 32 bytes of X25519 private key and the
/// 64-byte ML-KEM seed `d || z`, from which the decapsulation key is
/// expanded (FIPS 203, ML-KEM.KeyGen_internal; section 10.3). The secret
/// keys are erased when the value is dropped. There is no `Clone`.
pub struct TransportSecretKeys {
    x25519: StaticSecret,
    mlkem: DecapsulationKey,
    seed: Zeroizing<[u8; TRANSPORT_SECRET_KEYS_LEN]>,
    public: TransportKeys,
}

impl TransportSecretKeys {
    /// Generates both pairs from the operating system's random source, each
    /// from bytes of its own.
    pub fn generate() -> Result<Self, EngineError> {
        let mut seed = Zeroizing::new([0_u8; TRANSPORT_SECRET_KEYS_LEN]);
        getrandom::fill(seed.as_mut_slice()).map_err(|_| EngineError::Randomness)?;
        Self::from_seed(&seed)
    }

    /// Builds both pairs from their kept form. The caller keeps
    /// responsibility for its own copy of the bytes.
    ///
    /// Fails for an all-zero X25519 private key, which no random source
    /// produces and a buffer that was never filled does.
    pub fn from_seed(seed: &[u8; TRANSPORT_SECRET_KEYS_LEN]) -> Result<Self, EngineError> {
        let (dh, kem) = seed.split_at(32);
        let mut dh_bytes = Zeroizing::new([0_u8; 32]);
        dh_bytes.copy_from_slice(dh);
        let mut kem_seed = Zeroizing::new([0_u8; 64]);
        kem_seed.copy_from_slice(kem);
        Self::from_parts(&dh_bytes, &kem_seed)
    }

    pub(crate) fn from_parts(dh: &[u8; 32], kem_seed: &[u8; 64]) -> Result<Self, EngineError> {
        if dh.iter().all(|b| *b == 0) {
            return Err(EngineError::InvalidKey);
        }
        let x25519 = StaticSecret::from(*dh);
        let mut seed_array = ml_kem::Seed::from(*kem_seed);
        // The seed type is Copy: the copy passed by value cannot be erased
        // from here, only the local one.
        let mlkem = DecapsulationKey::from_seed(seed_array);
        seed_array.zeroize();

        // X25519 clamps the scalar, so the public key of any 32 bytes is a
        // canonical point of large order; ML-KEM key generation gives an
        // encapsulation key that passes the modulus check. Both are checked
        // so that no value of this type holds a key a peer would refuse.
        let x_public = TransportPublicKey::from_bytes(PublicKey::from(&x25519).as_bytes())
            .map_err(|_| EngineError::InvalidKey)?;
        let ek: [u8; MLKEM1024_PUBLIC_KEY_LEN] = mlkem.encapsulation_key().to_bytes().into();
        let k_public = MlKemPublicKey::from_bytes(&ek).map_err(|_| EngineError::InvalidKey)?;

        let mut seed = Zeroizing::new([0_u8; TRANSPORT_SECRET_KEYS_LEN]);
        let (seed_dh, seed_kem) = seed.split_at_mut(32);
        seed_dh.copy_from_slice(dh);
        seed_kem.copy_from_slice(kem_seed);
        Ok(Self {
            x25519,
            mlkem,
            seed,
            public: TransportKeys::new(x_public, k_public),
        })
    }

    /// The kept form. The caller must protect it like the private keys.
    pub fn to_seed(&self) -> Zeroizing<[u8; TRANSPORT_SECRET_KEYS_LEN]> {
        self.seed.clone()
    }

    /// The public keys.
    pub const fn public_keys(&self) -> &TransportKeys {
        &self.public
    }

    /// X25519 with a peer's key, which must already be a valid key
    /// (section 10.2). An all-zero result ends the handshake.
    ///
    /// No input gives that result. The type of the key excludes the points
    /// of small order, so the order of the point, on the curve or on its
    /// twist, has the large prime factor of one of the two groups: about
    /// 2^252 or 2^253. A clamped scalar is a multiple of 8 below 2^255, and
    /// the least multiple of 8 and of either prime is above 2^255. So the
    /// scalar never takes the point to zero, and the check is one that the
    /// specification asks for and no test can reach.
    pub(crate) fn dh(
        &self,
        their: &TransportPublicKey,
    ) -> Result<Zeroizing<[u8; 32]>, EngineError> {
        let shared = self
            .x25519
            .diffie_hellman(&PublicKey::from(*their.as_bytes()));
        if !shared.was_contributory() {
            return Err(EngineError::ZeroSharedSecret);
        }
        Ok(Zeroizing::new(shared.to_bytes()))
    }

    /// ML-KEM decapsulation with implicit rejection: a wrong ciphertext
    /// gives a pseudorandom secret, and nothing here branches on it.
    pub(crate) fn decapsulate(
        &self,
        ciphertext: &[u8; MLKEM1024_CIPHERTEXT_LEN],
    ) -> Zeroizing<[u8; 32]> {
        let ct = Ciphertext::from(*ciphertext);
        let mut shared = self.mlkem.decapsulate(&ct);
        let mut out = Zeroizing::new([0_u8; 32]);
        out.copy_from_slice(shared.as_slice());
        shared.zeroize();
        out
    }
}

impl fmt::Debug for TransportSecretKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TransportSecretKeys({REDACTED})")
    }
}

/// ML-KEM encapsulation to a valid key with the 32 random bytes `m` (FIPS
/// 203, ML-KEM.Encaps_internal): the ciphertext and the shared secret.
pub(crate) fn encapsulate(
    key: &MlKemPublicKey,
    m: &[u8; 32],
) -> Result<([u8; MLKEM1024_CIPHERTEXT_LEN], Zeroizing<[u8; 32]>), EngineError> {
    // The key passed the modulus check when it became an MlKemPublicKey;
    // the constructor checks it again.
    let ek = EncapsulationKey::new(&ml_kem::Key::<EncapsulationKey>::from(*key.as_bytes()))
        .map_err(|_| EngineError::InvalidKey)?;
    let mut m_array = ml_kem::B32::from(*m);
    let (ct, mut shared) = ek.encapsulate_deterministic(&m_array);
    m_array.zeroize();
    let mut out = Zeroizing::new([0_u8; 32]);
    out.copy_from_slice(shared.as_slice());
    shared.zeroize();
    Ok((ct.into(), out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encapsulation_and_decapsulation_agree() {
        let keys = TransportSecretKeys::from_parts(&[1; 32], &[2; 64]).unwrap();
        let (ct, shared) = encapsulate(keys.public_keys().mlkem(), &[3; 32]).unwrap();
        assert_eq!(*keys.decapsulate(&ct), *shared);
        // Implicit rejection: a damaged ciphertext gives another secret,
        // and no error.
        let mut damaged = ct;
        damaged[100] ^= 1;
        assert_ne!(*keys.decapsulate(&damaged), *shared);
    }

    #[test]
    fn the_kept_form_round_trips_and_zero_is_refused() {
        let keys = TransportSecretKeys::generate().unwrap();
        let again = TransportSecretKeys::from_seed(&keys.to_seed()).unwrap();
        assert_eq!(again.public_keys(), keys.public_keys());
        let mut zero_dh = [5_u8; TRANSPORT_SECRET_KEYS_LEN];
        zero_dh[..32].fill(0);
        assert_eq!(
            TransportSecretKeys::from_seed(&zero_dh).err(),
            Some(EngineError::InvalidKey)
        );
    }

    #[test]
    fn diffie_hellman_agrees() {
        let a = TransportSecretKeys::from_parts(&[1; 32], &[2; 64]).unwrap();
        let b = TransportSecretKeys::from_parts(&[3; 32], &[4; 64]).unwrap();
        assert_eq!(
            *a.dh(b.public_keys().x25519()).unwrap(),
            *b.dh(a.public_keys().x25519()).unwrap()
        );
    }

    #[test]
    fn debug_output_shows_no_key() {
        let keys = TransportSecretKeys::from_parts(&[1; 32], &[2; 64]).unwrap();
        assert_eq!(format!("{keys:?}"), "TransportSecretKeys([redacted])");
    }
}
