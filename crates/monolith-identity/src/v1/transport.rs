//! The transport keys of Monolith Protocol v1: an X25519 key and an
//! ML-KEM-1024 key, the Noise static keys of the handshake (section 4).

use core::fmt;

use ml_kem::ml_kem_1024::EncapsulationKey;

use super::{SUITE, label, labelled_hash};
use crate::redact::REDACTED;
use crate::{IdentityError, TransportPublicKey};

/// Length of an ML-KEM-1024 encapsulation key.
pub const MLKEM1024_PUBLIC_KEY_LEN: usize = 1568;

/// Length of a transport commitment.
pub const TRANSPORT_COMMITMENT_LEN: usize = 32;

/// An ML-KEM-1024 encapsulation key that passed the modulus check of FIPS
/// 203 section 7.2 (section 10.3): every coefficient is below q = 3329, so
/// that decoding and encoding it again gives the same bytes.
///
/// The bytes are kept on the heap, as those of a composite key are.
#[derive(Clone, PartialEq, Eq)]
pub struct MlKemPublicKey(Box<[u8; MLKEM1024_PUBLIC_KEY_LEN]>);

impl MlKemPublicKey {
    /// Validates 1568 bytes as an encapsulation key.
    pub fn from_bytes(bytes: &[u8; MLKEM1024_PUBLIC_KEY_LEN]) -> Result<Self, IdentityError> {
        // `EncapsulationKey::new` is the modulus check: it decodes the key
        // and refuses it unless encoding gives the same bytes.
        let key = ml_kem::Key::<EncapsulationKey>::from(*bytes);
        EncapsulationKey::new(&key).map_err(|_| IdentityError::InvalidKey)?;
        Ok(Self(Box::new(*bytes)))
    }

    /// The encoding.
    pub fn as_bytes(&self) -> &[u8; MLKEM1024_PUBLIC_KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for MlKemPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MlKemPublicKey({REDACTED})")
    }
}

/// A pair of transport keys: the X25519 key (section 10.2) and the
/// ML-KEM-1024 key (section 10.3), each valid.
#[derive(Clone, PartialEq, Eq)]
pub struct TransportKeys {
    x25519: TransportPublicKey,
    mlkem: MlKemPublicKey,
}

impl TransportKeys {
    /// Pairs two valid keys.
    pub const fn new(x25519: TransportPublicKey, mlkem: MlKemPublicKey) -> Self {
        Self { x25519, mlkem }
    }

    /// The X25519 key.
    pub const fn x25519(&self) -> &TransportPublicKey {
        &self.x25519
    }

    /// The ML-KEM-1024 key.
    pub const fn mlkem(&self) -> &MlKemPublicKey {
        &self.mlkem
    }

    /// The transport commitment,
    /// `H("MONOLITH-V1-TRANSPORT", suite, X25519 key, ML-KEM-1024 key)`
    /// (section 11.1).
    pub fn commitment(&self) -> [u8; TRANSPORT_COMMITMENT_LEN] {
        labelled_hash(
            label::TRANSPORT,
            &[&[SUITE], self.x25519.as_bytes(), self.mlkem.as_bytes()],
        )
    }
}

impl fmt::Debug for TransportKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TransportKeys({REDACTED})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_kem::KeyExport;
    use ml_kem::ml_kem_1024::DecapsulationKey;

    fn generated_key(byte: u8) -> [u8; MLKEM1024_PUBLIC_KEY_LEN] {
        let dk = DecapsulationKey::from_seed([byte; 64].into());
        dk.encapsulation_key().to_bytes().into()
    }

    #[test]
    fn accepts_a_generated_key() {
        let bytes = generated_key(1);
        assert_eq!(
            MlKemPublicKey::from_bytes(&bytes).unwrap().as_bytes(),
            &bytes
        );
    }

    /// A coefficient of 3329 or more (12 bits, little-endian within each
    /// 3-byte group of two coefficients) fails the modulus check, at the
    /// start, the middle and the end of the polynomial part. The last 32
    /// bytes, the seed rho, are not checked.
    #[test]
    fn refuses_a_coefficient_out_of_range() {
        for offset in [0, 3 * 255, 1536 - 3] {
            let mut bytes = generated_key(2);
            // First coefficient of the group: 0xfff.
            bytes[offset] = 0xff;
            bytes[offset + 1] |= 0x0f;
            assert_eq!(
                MlKemPublicKey::from_bytes(&bytes),
                Err(IdentityError::InvalidKey),
                "offset {offset}"
            );
        }
        // Exactly q, 3329 = 0xd01.
        let mut bytes = generated_key(3);
        bytes[0] = 0x01;
        bytes[1] = (bytes[1] & 0xf0) | 0x0d;
        assert_eq!(
            MlKemPublicKey::from_bytes(&bytes),
            Err(IdentityError::InvalidKey)
        );
        // q - 1 = 3328 = 0xd00 is a valid coefficient.
        let mut bytes = generated_key(3);
        bytes[0] = 0x00;
        bytes[1] = (bytes[1] & 0xf0) | 0x0d;
        assert!(MlKemPublicKey::from_bytes(&bytes).is_ok());
        // Any rho.
        let mut bytes = generated_key(4);
        bytes[1536..].fill(0xff);
        assert!(MlKemPublicKey::from_bytes(&bytes).is_ok());
    }

    #[test]
    fn the_commitment_covers_both_keys() {
        let x1 = TransportPublicKey::from_bytes(&[9; 32]).unwrap();
        let x2 = TransportPublicKey::from_bytes(&[10; 32]).unwrap();
        let k1 = MlKemPublicKey::from_bytes(&generated_key(5)).unwrap();
        let k2 = MlKemPublicKey::from_bytes(&generated_key(6)).unwrap();
        let a = TransportKeys::new(x1, k1.clone()).commitment();
        assert_ne!(a, TransportKeys::new(x2, k1).commitment());
        assert_ne!(a, TransportKeys::new(x1, k2).commitment());
    }
}
