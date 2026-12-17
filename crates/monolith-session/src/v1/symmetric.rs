//! The CipherState and SymmetricState of the Noise Protocol Framework,
//! revision 34, sections 5.1 and 5.2, with ChaCha20-Poly1305 and SHA-256
//! (`docs/PROTOCOL.md` section 4.1).

use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::EngineError;

/// Length of a hash output and of a key.
pub(crate) const HASH_LEN: usize = 32;

/// Length of an authentication tag.
pub(crate) const TAG_LEN: usize = 16;

/// The nonce of a Noise message for ChaCha20-Poly1305: 32 zero bits and the
/// 64-bit counter in little-endian order.
fn nonce(counter: u64) -> [u8; 12] {
    let mut bytes = [0_u8; 12];
    for (slot, byte) in bytes.iter_mut().skip(4).zip(counter.to_le_bytes()) {
        *slot = byte;
    }
    bytes
}

/// A Noise CipherState: a key, or none, and a nonce counter.
///
/// Noise reserves the nonce 2^64 - 1; a state whose counter reaches it
/// refuses to encrypt or decrypt again (section 5.1). The key is erased
/// when the state is dropped.
pub(crate) struct CipherState {
    key: Option<Zeroizing<[u8; HASH_LEN]>>,
    counter: u64,
}

impl CipherState {
    pub(crate) const fn empty() -> Self {
        Self {
            key: None,
            counter: 0,
        }
    }

    pub(crate) fn with_key(key: &[u8; HASH_LEN]) -> Self {
        Self {
            key: Some(Zeroizing::new(*key)),
            counter: 0,
        }
    }

    pub(crate) const fn has_key(&self) -> bool {
        self.key.is_some()
    }

    /// The nonce counter: the number of messages this state has sealed or
    /// opened.
    #[cfg(test)]
    pub(crate) const fn counter(&self) -> u64 {
        self.counter
    }

    fn next_nonce(&mut self) -> Result<[u8; 12], EngineError> {
        if self.counter == u64::MAX {
            return Err(EngineError::NonceExhausted);
        }
        let n = nonce(self.counter);
        self.counter = self.counter.saturating_add(1);
        Ok(n)
    }

    /// EncryptWithAd: with a key, the ciphertext and its tag; without one,
    /// the plaintext.
    pub(crate) fn encrypt_with_ad(
        &mut self,
        ad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, EngineError> {
        let Some(key) = self.key.as_ref() else {
            return Ok(plaintext.to_vec());
        };
        let cipher = ChaCha20Poly1305::new((&**key).into());
        let n = self.next_nonce()?;
        let mut out = Vec::with_capacity(plaintext.len().saturating_add(TAG_LEN));
        out.extend_from_slice(plaintext);
        let tag = cipher
            .encrypt_inout_detached(&n.into(), ad, out.as_mut_slice().into())
            .map_err(|_| EngineError::Decrypt)?;
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// DecryptWithAd: with a key, the plaintext of an authenticated
    /// ciphertext; without one, the ciphertext. A failure leaves the
    /// counter as it was, and no part of the plaintext is returned.
    pub(crate) fn decrypt_with_ad(
        &mut self,
        ad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, EngineError> {
        let Some(key) = self.key.as_ref() else {
            return Ok(Zeroizing::new(ciphertext.to_vec()));
        };
        let (body, tag) = ciphertext
            .split_last_chunk::<TAG_LEN>()
            .ok_or(EngineError::Decrypt)?;
        if self.counter == u64::MAX {
            return Err(EngineError::NonceExhausted);
        }
        let cipher = ChaCha20Poly1305::new((&**key).into());
        let mut out = Zeroizing::new(body.to_vec());
        cipher
            .decrypt_inout_detached(
                &nonce(self.counter).into(),
                ad,
                out.as_mut_slice().into(),
                &(*tag).into(),
            )
            .map_err(|_| EngineError::Decrypt)?;
        self.counter = self.counter.saturating_add(1);
        Ok(out)
    }

    /// Sets the counter, for tests at the end of the nonce space.
    #[cfg(test)]
    pub(crate) fn set_counter(&mut self, counter: u64) {
        self.counter = counter;
    }
}

/// The HKDF of Noise (section 4.3): HMAC-SHA256 with the chaining key as
/// the salt of the extraction and an empty info. That is HKDF-SHA256 of
/// RFC 5869 with `salt = ck`, `info = ""`: `T(1) = HMAC(PRK, 0x01)`,
/// `T(2) = HMAC(PRK, T(1) || 0x02)`, `T(3) = HMAC(PRK, T(2) || 0x03)`.
///
/// Noise asks for two or three outputs, far below the 255 blocks HKDF
/// allows, so the expansion cannot fail. If it did there would be no keys
/// rather than zero ones.
fn hkdf<const N: usize>(
    ck: &[u8; HASH_LEN],
    ikm: &[u8],
) -> Result<Zeroizing<[[u8; HASH_LEN]; N]>, EngineError> {
    let mut out = Zeroizing::new([[0_u8; HASH_LEN]; N]);
    Hkdf::<Sha256>::new(Some(ck), ikm)
        .expand(&[], out.as_flattened_mut())
        .map_err(|_| EngineError::Internal)?;
    Ok(out)
}

// A SHA-256 state clears itself when dropped: its chaining values and its
// block buffer, which are also all that an HMAC or HKDF state is made of.
// Without the `zeroize` feature of `sha2` this does not compile.
// docs/CRYPTOGRAPHY.md section 8 says what the libraries leave behind all
// the same.
const _: () = {
    const fn clears_itself<T: ZeroizeOnDrop>() {}
    clears_itself::<Sha256>();
};

/// What [`SymmetricState::split`] gives.
pub(crate) type Split = (CipherState, CipherState, Zeroizing<[u8; HASH_LEN]>);

/// A Noise SymmetricState: the chaining key, the handshake hash and a
/// CipherState.
pub(crate) struct SymmetricState {
    ck: Zeroizing<[u8; HASH_LEN]>,
    h: [u8; HASH_LEN],
    cipher: CipherState,
}

impl SymmetricState {
    /// InitializeSymmetric: a name longer than a hash is hashed; a shorter
    /// one is padded with zeros. The chaining key starts as the hash.
    pub(crate) fn new(protocol_name: &[u8]) -> Self {
        let mut h = [0_u8; HASH_LEN];
        match h.get_mut(..protocol_name.len()) {
            Some(prefix) => prefix.copy_from_slice(protocol_name),
            None => h = Sha256::digest(protocol_name).into(),
        }
        Self {
            ck: Zeroizing::new(h),
            h,
            cipher: CipherState::empty(),
        }
    }

    /// MixKey.
    pub(crate) fn mix_key(&mut self, ikm: &[u8]) -> Result<(), EngineError> {
        let [ck, k] = &*hkdf::<2>(&self.ck, ikm)?;
        *self.ck = *ck;
        self.cipher = CipherState::with_key(k);
        Ok(())
    }

    /// MixHash.
    pub(crate) fn mix_hash(&mut self, data: &[u8]) {
        let mut hasher = Sha256::new();
        hasher.update(self.h);
        hasher.update(data);
        self.h = hasher.finalize().into();
    }

    /// MixKeyAndHash.
    pub(crate) fn mix_key_and_hash(&mut self, ikm: &[u8]) -> Result<(), EngineError> {
        let [ck, temp_h, k] = &*hkdf::<3>(&self.ck, ikm)?;
        *self.ck = *ck;
        self.mix_hash(temp_h);
        self.cipher = CipherState::with_key(k);
        Ok(())
    }

    /// EncryptAndHash.
    pub(crate) fn encrypt_and_hash(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, EngineError> {
        let ciphertext = self.cipher.encrypt_with_ad(&self.h, plaintext)?;
        self.mix_hash(&ciphertext);
        Ok(ciphertext)
    }

    /// DecryptAndHash.
    pub(crate) fn decrypt_and_hash(
        &mut self,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, EngineError> {
        let plaintext = self.cipher.decrypt_with_ad(&self.h, ciphertext)?;
        self.mix_hash(ciphertext);
        Ok(plaintext)
    }

    /// The length on the wire of `len` bytes sent with EncryptAndHash now.
    pub(crate) fn sealed_len(&self, len: usize) -> usize {
        if self.cipher.has_key() {
            len.saturating_add(TAG_LEN)
        } else {
            len
        }
    }

    /// Split: the first cipher state is for messages from the initiator to
    /// the responder, the second for the other direction; with them the
    /// handshake hash. The symmetric state ends here, so each key exists
    /// once on each side.
    pub(crate) fn split(self) -> Result<Split, EngineError> {
        let [k1, k2] = &*hkdf::<2>(&self.ck, &[])?;
        Ok((
            CipherState::with_key(k1),
            CipherState::with_key(k2),
            Zeroizing::new(self.h),
        ))
    }

    /// The handshake hash.
    #[cfg(test)]
    pub(crate) const fn handshake_hash(&self) -> &[u8; HASH_LEN] {
        &self.h
    }
}

impl Drop for SymmetricState {
    fn drop(&mut self) {
        self.h.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The construction of Noise, checked against HMAC written out as Noise
    /// section 4.3 defines it.
    #[test]
    fn hkdf_is_the_noise_construction() {
        use hmac::{Hmac, Mac};
        fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
            let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap();
            for part in parts {
                mac.update(part);
            }
            mac.finalize().into_bytes().into()
        }
        let ck = [7_u8; 32];
        for ikm in [&b""[..], b"input key material", &[0xab; 200]] {
            let temp = hmac(&ck, &[ikm]);
            let o1 = hmac(&temp, &[&[1]]);
            let o2 = hmac(&temp, &[&o1, &[2]]);
            let o3 = hmac(&temp, &[&o2, &[3]]);
            assert_eq!(*hkdf::<2>(&ck, ikm).unwrap(), [o1, o2]);
            assert_eq!(*hkdf::<3>(&ck, ikm).unwrap(), [o1, o2, o3]);
        }
    }

    #[test]
    fn an_expansion_that_fails_gives_no_keys() {
        // 255 blocks are the most HKDF gives; Noise asks for 2 or 3.
        assert!(hkdf::<255>(&[7; 32], b"ikm").is_ok());
        assert_eq!(
            hkdf::<256>(&[7; 32], b"ikm").err(),
            Some(EngineError::Internal)
        );
    }

    #[test]
    fn a_cipher_state_without_a_key_passes_bytes_through() {
        let mut state = CipherState::empty();
        assert_eq!(state.encrypt_with_ad(b"ad", b"abc").unwrap(), b"abc");
        assert_eq!(
            state.decrypt_with_ad(b"ad", b"abc").unwrap().as_slice(),
            b"abc"
        );
        assert_eq!(state.counter(), 0);
    }

    #[test]
    fn sealing_and_opening_follow_the_counter() {
        let mut a = CipherState::with_key(&[1; 32]);
        let mut b = CipherState::with_key(&[1; 32]);
        let first = a.encrypt_with_ad(b"ad", b"one").unwrap();
        let second = a.encrypt_with_ad(b"ad", b"two").unwrap();
        // Out of order, another associated data, a damaged tag: refused,
        // and the counter does not move.
        assert_eq!(b.decrypt_with_ad(b"ad", &second), Err(EngineError::Decrypt));
        assert_eq!(b.decrypt_with_ad(b"xx", &first), Err(EngineError::Decrypt));
        let mut damaged = first.clone();
        *damaged.last_mut().unwrap() ^= 1;
        assert_eq!(
            b.decrypt_with_ad(b"ad", &damaged),
            Err(EngineError::Decrypt)
        );
        assert_eq!(
            b.decrypt_with_ad(b"ad", &first[..15]),
            Err(EngineError::Decrypt)
        );
        assert_eq!(b.counter(), 0);
        assert_eq!(b.decrypt_with_ad(b"ad", &first).unwrap().as_slice(), b"one");
        assert_eq!(
            b.decrypt_with_ad(b"ad", &second).unwrap().as_slice(),
            b"two"
        );
        // A replay fails.
        assert_eq!(b.decrypt_with_ad(b"ad", &second), Err(EngineError::Decrypt));
    }

    #[test]
    fn the_last_nonce_is_never_used() {
        let mut a = CipherState::with_key(&[2; 32]);
        let mut b = CipherState::with_key(&[2; 32]);
        a.set_counter(u64::MAX - 1);
        b.set_counter(u64::MAX - 1);
        let sealed = a.encrypt_with_ad(b"", b"last").unwrap();
        assert_eq!(b.decrypt_with_ad(b"", &sealed).unwrap().as_slice(), b"last");
        assert_eq!(
            a.encrypt_with_ad(b"", b"more"),
            Err(EngineError::NonceExhausted)
        );
        assert_eq!(
            b.decrypt_with_ad(b"", &sealed),
            Err(EngineError::NonceExhausted)
        );
    }

    #[test]
    fn the_nonce_is_the_counter_in_little_endian_after_four_zero_bytes() {
        assert_eq!(nonce(0), [0; 12]);
        assert_eq!(nonce(0x0102), [0, 0, 0, 0, 2, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(nonce(u64::MAX - 1)[4..], (u64::MAX - 1).to_le_bytes());
    }

    #[test]
    fn a_long_protocol_name_is_hashed_and_a_short_one_padded() {
        let long = SymmetricState::new(b"Noise_hybridXK_25519+MLKEM1024_ChaChaPoly_SHA256");
        assert_eq!(
            long.handshake_hash().as_slice(),
            Sha256::digest(b"Noise_hybridXK_25519+MLKEM1024_ChaChaPoly_SHA256").as_slice()
        );
        let short = SymmetricState::new(b"Noise_XK_25519_ChaChaPoly_SHA256");
        assert_eq!(short.handshake_hash(), b"Noise_XK_25519_ChaChaPoly_SHA256");
        let shorter = SymmetricState::new(b"abc");
        assert_eq!(&shorter.handshake_hash()[..3], b"abc");
        assert!(shorter.handshake_hash()[3..].iter().all(|b| *b == 0));
    }
}
