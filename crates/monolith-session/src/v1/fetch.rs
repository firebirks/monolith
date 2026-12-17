//! The cryptography of the fetch (`docs/PROTOCOL.md` section 18): the
//! request, its tag, and the sealed answer. The exchange on a stream, the
//! rate limits and the taking of the page belong to the protocol layer.

use core::fmt;

use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit};
use hmac::{Hmac, Mac};
use monolith_identity::redact::REDACTED;
use monolith_identity::v1::{EVENT_LEN, Identity, KeyEvent, label, labelled_hash};
use monolith_protocol::v1::{CREDENTIAL_LEN, Credential, LogPage, MAX_PAGE_EVENTS, PagePlace};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::EngineError;
use super::symmetric::TAG_LEN;

/// Length of a fetch request: nonce, `from`, tag.
pub const FETCH_REQUEST_LEN: usize = 16 + 8 + 32;

/// Length of the salt of an answer.
const FETCH_SALT_LEN: usize = 16;

/// Length of the length field that starts an answer.
pub const FETCH_LENGTH_LEN: usize = 4;

/// The part of an answer's length that does not depend on the page: the
/// salt, the page header, the credential and the tag, 5121 bytes.
const ANSWER_FIXED_LEN: usize = FETCH_SALT_LEN + 10 + CREDENTIAL_LEN + TAG_LEN;

/// The keys of the fetch for one credential: `K_mac` and `K_seal`, from
/// the identity and the transport commitment (sections 18.1 and 18.2).
/// Erased when dropped.
pub struct FetchKeys {
    mac: Zeroizing<[u8; 32]>,
    seal: Zeroizing<[u8; 32]>,
}

impl FetchKeys {
    /// `K_mac = H("MONOLITH-V1-FETCH-MAC", identity, transport commitment)`
    /// and `K_seal = H("MONOLITH-V1-FETCH-SEAL", identity, transport
    /// commitment)`.
    pub fn new(identity: &Identity, transport_commitment: &[u8; 32]) -> Self {
        Self {
            mac: Zeroizing::new(labelled_hash(
                label::FETCH_MAC,
                &[identity.as_bytes(), transport_commitment],
            )),
            seal: Zeroizing::new(labelled_hash(
                label::FETCH_SEAL,
                &[identity.as_bytes(), transport_commitment],
            )),
        }
    }

    fn tag(&self, nonce: &[u8; 16], from: u64) -> Result<Hmac<Sha256>, EngineError> {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(self.mac.as_slice())
            .map_err(|_| EngineError::Internal)?;
        mac.update(nonce);
        mac.update(&from.to_be_bytes());
        Ok(mac)
    }

    /// A request for the page that starts at `from`, with 16 random bytes
    /// from the operating system.
    pub fn request(&self, from: u64) -> Result<[u8; FETCH_REQUEST_LEN], EngineError> {
        let mut nonce = [0_u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| EngineError::Randomness)?;
        self.make_request(&nonce, from)
    }

    /// [`FetchKeys::request`] with a chosen nonce, for the test vectors and
    /// the fuzz targets only.
    #[cfg(any(test, fuzzing))]
    pub fn request_with_nonce(
        &self,
        nonce: &[u8; 16],
        from: u64,
    ) -> Result<[u8; FETCH_REQUEST_LEN], EngineError> {
        self.make_request(nonce, from)
    }

    /// `nonce || from || HMAC-SHA256(K_mac, nonce || from)`.
    fn make_request(
        &self,
        nonce: &[u8; 16],
        from: u64,
    ) -> Result<[u8; FETCH_REQUEST_LEN], EngineError> {
        let tag = self.tag(nonce, from)?.finalize().into_bytes();
        let mut out = [0_u8; FETCH_REQUEST_LEN];
        let (n, rest) = out.split_at_mut(16);
        let (f, t) = rest.split_at_mut(8);
        n.copy_from_slice(nonce);
        f.copy_from_slice(&from.to_be_bytes());
        t.copy_from_slice(tag.as_slice());
        Ok(out)
    }

    /// Checks a request's tag in constant time and returns its `from`.
    /// `None` means the 56 bytes are not a request under this credential.
    pub fn verify_request(&self, request: &[u8; FETCH_REQUEST_LEN]) -> Option<u64> {
        let (nonce, from, tag) = split_request(request)?;
        self.tag(nonce, from).ok()?.verify_slice(tag).ok()?;
        Some(from)
    }

    /// `K = H("MONOLITH-V1-FETCH-RESPONSE", K_seal, request, salt)`.
    fn answer_key(
        &self,
        request: &[u8; FETCH_REQUEST_LEN],
        salt: &[u8; 16],
    ) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(labelled_hash(
            label::FETCH_RESPONSE,
            &[self.seal.as_slice(), request, salt],
        ))
    }

    /// Answers `request` with the page of `log`, the responder's whole log,
    /// at the sequence number it asks for, and `credential`, sealed with 16
    /// random bytes of salt. The request's tag is checked here again: one
    /// that is not under this credential gets no answer
    /// ([`EngineError::Decrypt`]).
    pub fn seal_answer(
        &self,
        request: &[u8; FETCH_REQUEST_LEN],
        log: &[KeyEvent],
        credential: &Credential,
    ) -> Result<Vec<u8>, EngineError> {
        let page = self.page_for(request, log)?;
        let mut salt = [0_u8; FETCH_SALT_LEN];
        getrandom::fill(&mut salt).map_err(|_| EngineError::Randomness)?;
        self.seal(request, &salt, page, credential)
    }

    fn page_for(
        &self,
        request: &[u8; FETCH_REQUEST_LEN],
        log: &[KeyEvent],
    ) -> Result<Vec<u8>, EngineError> {
        let from = self.verify_request(request).ok_or(EngineError::Decrypt)?;
        let page = LogPage::of_log(log, PagePlace::At(from)).map_err(|_| EngineError::Malformed)?;
        Ok(page.encode())
    }

    /// [`FetchKeys::seal_answer`] with a chosen salt, for the test vectors
    /// and the fuzz targets only. The key of an answer is unique only
    /// while its salt is: two answers to one request under one salt would
    /// reuse the key with the same nonce, so no production build can
    /// choose it.
    #[cfg(any(test, fuzzing))]
    pub fn seal_answer_with_salt(
        &self,
        request: &[u8; FETCH_REQUEST_LEN],
        salt: &[u8; FETCH_SALT_LEN],
        log: &[KeyEvent],
        credential: &Credential,
    ) -> Result<Vec<u8>, EngineError> {
        self.seal(request, salt, self.page_for(request, log)?, credential)
    }

    /// Whether the rest of an answer opens to the page `request` asks for
    /// and a credential, for the fuzz target only. The product opens an
    /// answer with the log it is followed by
    /// ([`OutboundFetch`](super::OutboundFetch)).
    #[cfg(fuzzing)]
    pub fn opens(&self, request: &[u8; FETCH_REQUEST_LEN], rest: &[u8]) -> bool {
        self.open_answer(request, rest).is_ok()
    }

    /// Seals any bytes in place of a page, as any holder of the card can,
    /// for the tests and the fuzz targets of an answer that opens and is
    /// refused.
    #[cfg(any(test, fuzzing))]
    pub fn seal_raw_page(
        &self,
        request: &[u8; FETCH_REQUEST_LEN],
        page: Vec<u8>,
        credential: &Credential,
    ) -> Result<Vec<u8>, EngineError> {
        self.seal(request, &[7; FETCH_SALT_LEN], page, credential)
    }

    /// `u32 length || salt || ChaCha20-Poly1305(K, nonce = 12 zero bytes,
    /// ad = request, page || credential)` (section 18.2).
    fn seal(
        &self,
        request: &[u8; FETCH_REQUEST_LEN],
        salt: &[u8; FETCH_SALT_LEN],
        page: Vec<u8>,
        credential: &Credential,
    ) -> Result<Vec<u8>, EngineError> {
        let key = self.answer_key(request, salt);
        let mut body = page;
        body.extend_from_slice(&credential.encode());
        let tag = ChaCha20Poly1305::new((&*key).into())
            .encrypt_inout_detached(&[0_u8; 12].into(), request, body.as_mut_slice().into())
            .map_err(|_| EngineError::Internal)?;
        let length = FETCH_SALT_LEN
            .checked_add(body.len())
            .and_then(|n| n.checked_add(TAG_LEN))
            .and_then(|n| u32::try_from(n).ok())
            .ok_or(EngineError::Internal)?;
        let mut out = Vec::with_capacity(
            FETCH_LENGTH_LEN
                .saturating_add(FETCH_SALT_LEN)
                .saturating_add(body.len())
                .saturating_add(TAG_LEN),
        );
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(salt);
        out.extend_from_slice(&body);
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// Opens the rest of an answer to `request`, the `length` bytes after
    /// the length field, and decodes the page and the credential in it. The
    /// page must have the shape of the page the request asks for (section
    /// 17.1), so an answer that holds fewer events than the sender has, or
    /// others, is refused ([`EngineError::Malformed`]).
    ///
    /// The caller checks `length` with [`answer_length`] before it reads
    /// them (section 18.4); the length of `rest` is checked again here, so
    /// that nothing larger than an answer can be is copied. Nothing of the
    /// plaintext is returned on a failure.
    pub(super) fn open_answer(
        &self,
        request: &[u8; FETCH_REQUEST_LEN],
        rest: &[u8],
    ) -> Result<(LogPage, Credential), EngineError> {
        let length = u32::try_from(rest.len()).map_err(|_| EngineError::Length)?;
        answer_length(length.to_be_bytes())?;
        let (salt, sealed) = rest
            .split_first_chunk::<FETCH_SALT_LEN>()
            .ok_or(EngineError::Length)?;
        let (body, tag) = sealed
            .split_last_chunk::<TAG_LEN>()
            .ok_or(EngineError::Length)?;
        let page_len = body
            .len()
            .checked_sub(CREDENTIAL_LEN)
            .ok_or(EngineError::Length)?;
        let (_, from, _) = split_request(request).ok_or(EngineError::Internal)?;
        let key = self.answer_key(request, salt);
        let mut plain = Zeroizing::new(body.to_vec());
        ChaCha20Poly1305::new((&*key).into())
            .decrypt_inout_detached(
                &[0_u8; 12].into(),
                request,
                plain.as_mut_slice().into(),
                &(*tag).into(),
            )
            .map_err(|_| EngineError::Decrypt)?;
        let (page, credential) = plain.split_at(page_len);
        let page =
            LogPage::decode(page, PagePlace::At(from)).map_err(|_| EngineError::Malformed)?;
        let credential = Credential::decode(credential).map_err(|_| EngineError::Malformed)?;
        Ok((page, credential))
    }
}

/// The nonce, `from` and the tag of a request. `None` cannot happen: the
/// three parts are 56 bytes.
fn split_request(request: &[u8; FETCH_REQUEST_LEN]) -> Option<(&[u8; 16], u64, &[u8])> {
    let (nonce, rest) = request.split_first_chunk::<16>()?;
    let (from, tag) = rest.split_first_chunk::<8>()?;
    Some((nonce, u64::from_be_bytes(*from), tag))
}

impl fmt::Debug for FetchKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FetchKeys({REDACTED})")
    }
}

/// Checks the length field of an answer before anything else is read
/// (section 18.4): it must be 5121 + 7446 x n with n from 1 to 8. Returns
/// the number of bytes that follow it.
pub fn answer_length(field: [u8; FETCH_LENGTH_LEN]) -> Result<usize, EngineError> {
    let length = usize::try_from(u32::from_be_bytes(field)).map_err(|_| EngineError::Length)?;
    let events = length
        .checked_sub(ANSWER_FIXED_LEN)
        .ok_or(EngineError::Length)?;
    if events == 0 || !events.is_multiple_of(EVENT_LEN) || events / EVENT_LEN > MAX_PAGE_EVENTS {
        return Err(EngineError::Length);
    }
    Ok(length)
}
