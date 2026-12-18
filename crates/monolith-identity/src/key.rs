//! Validation of Ed25519 public keys.

use ed25519_dalek::VerifyingKey;

use crate::IdentityError;

/// Decodes 32 bytes as an Ed25519 public key under the rules of
/// `docs/PROTOCOL.md` section 10.1. A key is valid only when all three hold:
///
/// 1. the compressed Edwards encoding decompresses to a point;
/// 2. the point is torsion-free;
/// 3. the point is not of small order.
///
/// Neither of the last two is enough alone. The identity element is
/// torsion-free, so only the third condition rejects it. A point with a
/// torsion component that is not itself of small order passes the third,
/// so only the second rejects it. Together they say that the key is a
/// point of the prime-order subgroup other than the identity element,
/// which is what every honestly generated key is.
///
/// This is stricter than Ed25519 verification, which accepts any point that
/// decompresses. Monolith generates its own keys and needs no compatibility
/// with keys made elsewhere. The rule serves the Ed25519 component of a
/// composite key and the key in an onion address, where the second
/// condition is the test Tor applies.
///
/// A valid key has exactly one encoding. On this curve every non-canonical
/// encoding of a point is a point of small order or one with a torsion
/// component, so the conditions above already reject it. The comparison of
/// the encoding below is kept as a direct statement of that property; it
/// does not change which keys are valid.
pub(crate) fn decode_key(bytes: &[u8; 32]) -> Result<VerifyingKey, IdentityError> {
    let key = VerifyingKey::from_bytes(bytes).map_err(|_| IdentityError::InvalidKey)?;
    let point = key.to_edwards();
    if !point.is_torsion_free() || point.is_small_order() {
        return Err(IdentityError::InvalidKey);
    }
    if point.compress().to_bytes() != *bytes {
        return Err(IdentityError::InvalidKey);
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Seed of test vector 1 of RFC 8032 section 7.1.
    const RFC8032_SEED: [u8; 32] = [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c,
        0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae,
        0x7f, 0x60,
    ];

    /// The public key of an Ed25519 key made from `seed`.
    fn public(seed: &[u8; 32]) -> [u8; 32] {
        ed25519_dalek::SigningKey::from_bytes(seed)
            .verifying_key()
            .to_bytes()
    }

    /// The neutral element: y = 1.
    const IDENTITY_ELEMENT: [u8; 32] = {
        let mut bytes = [0_u8; 32];
        bytes[0] = 1;
        bytes
    };

    /// The point of order 2: y = p - 1.
    const ORDER_TWO: [u8; 32] = {
        let mut bytes = [0xff_u8; 32];
        bytes[0] = 0xec;
        bytes[31] = 0x7f;
        bytes
    };

    /// y = p, a second encoding of y = 0. Not canonical.
    const NON_CANONICAL_ZERO: [u8; 32] = {
        let mut bytes = [0xff_u8; 32];
        bytes[0] = 0xed;
        bytes[31] = 0x7f;
        bytes
    };

    /// The eight points of small order, in canonical encoding: orders 1, 2,
    /// 4, 4, 8, 8, 8, 8.
    const SMALL_ORDER: [[u8; 32]; 8] = [
        IDENTITY_ELEMENT,
        ORDER_TWO,
        [0; 32],
        {
            let mut bytes = [0_u8; 32];
            bytes[31] = 0x80;
            bytes
        },
        [
            0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef,
            0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88,
            0x6d, 0x53, 0xfc, 0x05,
        ],
        [
            0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef,
            0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88,
            0x6d, 0x53, 0xfc, 0x85,
        ],
        [
            0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10,
            0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77,
            0x92, 0xac, 0x03, 0x7a,
        ],
        [
            0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10,
            0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77,
            0x92, 0xac, 0x03, 0xfa,
        ],
    ];

    /// y = 2. No point of the curve has this y coordinate.
    const NOT_A_POINT: [u8; 32] = {
        let mut bytes = [0_u8; 32];
        bytes[0] = 2;
        bytes
    };

    /// Decompresses bytes with the curve library alone, without the checks
    /// of this crate.
    fn decompress(bytes: &[u8; 32]) -> Option<VerifyingKey> {
        VerifyingKey::from_bytes(bytes).ok()
    }

    #[test]
    fn key_validity_malformed_compressed_point() {
        // Decompression itself fails, so there is no point to examine.
        assert!(decompress(&NOT_A_POINT).is_none());
        assert_eq!(
            decode_key(&NOT_A_POINT).err(),
            Some(IdentityError::InvalidKey)
        );
    }

    #[test]
    fn key_validity_small_order_point() {
        for bytes in SMALL_ORDER {
            let decoded = decompress(&bytes).unwrap().to_edwards();
            assert!(decoded.is_small_order(), "the constant is what it claims");
            assert_eq!(decode_key(&bytes).err(), Some(IdentityError::InvalidKey));
        }
        // All eight are distinct.
        for (index, bytes) in SMALL_ORDER.iter().enumerate() {
            assert_eq!(
                SMALL_ORDER.iter().position(|other| other == bytes),
                Some(index)
            );
        }
    }

    #[test]
    fn key_validity_identity_point() {
        // The identity element is in the prime-order subgroup, so the
        // torsion test alone lets it through. The small-order test is what
        // rejects it.
        let decoded = decompress(&IDENTITY_ELEMENT).unwrap().to_edwards();
        assert!(decoded.is_torsion_free());
        assert!(decoded.is_small_order());
        assert_eq!(
            decode_key(&IDENTITY_ELEMENT).err(),
            Some(IdentityError::InvalidKey)
        );
    }

    #[test]
    fn key_validity_point_with_a_torsion_component() {
        // An honest key plus each point of small order other than the
        // identity element. None of the sums is of small order, so the
        // small-order test alone lets them through. The torsion test is
        // what rejects them.
        let honest = decompress(&public(&[7; 32])).unwrap().to_edwards();
        for torsion in SMALL_ORDER.iter().skip(1) {
            let mixed = honest + decompress(torsion).unwrap().to_edwards();
            assert!(!mixed.is_small_order());
            assert!(!mixed.is_torsion_free());
            let bytes = mixed.compress().to_bytes();
            assert_eq!(decode_key(&bytes).err(), Some(IdentityError::InvalidKey));
        }
    }

    #[test]
    fn key_validity_generated_point() {
        for seed in [[0_u8; 32], [7; 32], [0xff; 32], RFC8032_SEED] {
            let public = public(&seed);
            let decoded = decompress(&public).unwrap().to_edwards();
            assert!(decoded.is_torsion_free());
            assert!(!decoded.is_small_order());
            assert_eq!(decoded.compress().to_bytes(), public);
            assert_eq!(decode_key(&public).map(|key| key.to_bytes()), Ok(public));
        }
    }

    #[test]
    fn rejects_non_canonical_encodings() {
        assert_eq!(
            decode_key(&NON_CANONICAL_ZERO).err(),
            Some(IdentityError::InvalidKey)
        );
        // Every encoding with y >= p, with either sign bit. On this curve
        // each of them is also a point of small order or with a torsion
        // component, or no point at all, so more than one check rejects
        // them. None may be accepted.
        for k in 0..=18_u8 {
            for top in [0x7f_u8, 0xff] {
                let mut bytes = [0xff_u8; 32];
                bytes[0] = 0xed + k;
                bytes[31] = top;
                assert_eq!(
                    decode_key(&bytes).err(),
                    Some(IdentityError::InvalidKey),
                    "y = p + {k}, top byte {top:#x}"
                );
            }
        }
        // x = 0 with the sign bit set: a second encoding of the neutral
        // element.
        let mut negative_zero = IDENTITY_ELEMENT;
        negative_zero[31] = 0x80;
        assert!(decode_key(&negative_zero).is_err());
    }

    #[test]
    fn rejects_bytes_that_are_not_a_point() {
        // Roughly half of all 32-byte strings do not decode to a point.
        let mut rejected = 0;
        for i in 0..64_u8 {
            let mut bytes = [0_u8; 32];
            bytes[0] = i;
            bytes[1] = 0x55;
            if decode_key(&bytes).is_err() {
                rejected += 1;
            }
        }
        assert!(rejected > 8, "{rejected}");
    }
}
