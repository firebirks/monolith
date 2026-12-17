//! The handshake `Noise_hybridXK_25519+MLKEM1024_ChaChaPoly_SHA256`
//! (`docs/PROTOCOL.md` section 4).
//!
//! ```text
//! hybridXK:
//!   <- s
//!   ...
//!   -> skem, e, es
//!   <- ekem, e, ee
//!   -> s, se
//!   <- skem
//! ```
//!
//! Each message is processed token by token in the order of section 4.2,
//! written out for this one pattern; there is no pattern interpreter. The
//! token semantics are those of `clatter` 2.3.0, which wrote the handshake
//! vectors: `skem` sends its ciphertext with EncryptAndHash and calls
//! MixKeyAndHash on the secret, `ekem` sends its ciphertext in clear with
//! MixHash and calls MixKey, and `e` and `s` stand for an X25519 key and
//! an ML-KEM-1024 key together.
//!
//! Every state is consumed by the step that reads or writes the next
//! message, so a handshake cannot be stepped twice or out of order, and a
//! failure ends it: the state is dropped with its keys. A failure looks the
//! same to the peer whichever check failed (section 4.5); the error value
//! is for the local side only.
//!
//! The states, each reachable only from the one before:
//!
//! ```text
//! initiator_start(local, dialed)   -> InitiatorAwaitingMessage2, message 1
//!   read_message_2                 -> InitiatorReadyForMessage3
//!   write_message_3                -> InitiatorAwaitingMessage4, message 3
//!   read_message_4                 -> Transport
//!
//! Responder::new(local)
//!   read_message_1                 -> ResponderAwaitingMessage3, message 2
//!   read_message_3                 -> ResponderUnconfirmed, message 4
//!   confirm(first frame)           -> ResponderConfirmed, the first page
//!   open_next(frame)               -> ResponderConfirmed, the next page
//!   authenticate(head)             -> Transport, AuthenticatedInitiator
//!     or answer_behind_log         -> ResponderBehindLog (section 4.8)
//! ```
//!
//! Both sides take their own identity, transport keys, card and credential
//! from one [`LocalCredential`], and the initiator dials a
//! [`VerifiedCredential`], so no identity and keys can be paired by
//! mistake. The responder reads message 3, checks it and writes message 4
//! in one step, so nothing it holds about the initiator can change what it
//! does before message 4 (section 4.4).
//!
//! The responder authenticates the initiator in two steps (sections 4.3
//! and 4.9), and each is a type:
//!
//! 1. Key confirmation. The initiator's first frame decrypts, which is the
//!    only proof that it holds its ML-KEM key. Before it the responder has
//!    [`ResponderUnconfirmed`], which gives nothing of the initiator's card
//!    and credential and cannot send.
//! 2. Identity. The credential verifies with the initiator's log, which the
//!    first frames carry. Before it the responder has
//!    [`ResponderConfirmed`], which opens frames and shows what the
//!    initiator claims, and cannot send either.
//!
//! Only after both does it have a [`Transport`], and with it the
//! [`AuthenticatedInitiator`] that the transport belongs to.

use core::fmt;

use monolith_identity::TransportPublicKey;
use monolith_identity::redact::REDACTED;
use monolith_identity::v1::{
    IDENTITY_LEN, Identity, KeyState, MLKEM1024_PUBLIC_KEY_LEN, MlKemPublicKey, SUITE,
    TransportKeys, label,
};
use zeroize::Zeroizing;

use monolith_protocol::v1::{
    CARD_LEN, CREDENTIAL_LEN, Card, Credential, V1Error, VerifiedCredential,
};

use super::EngineError;
use super::keys::{MLKEM1024_CIPHERTEXT_LEN, TransportSecretKeys, encapsulate};
use super::symmetric::{CipherState, HASH_LEN, SymmetricState, TAG_LEN};

/// The protocol name, 48 ASCII bytes (section 4.1).
pub(crate) const PROTOCOL_NAME: &[u8; 48] = b"Noise_hybridXK_25519+MLKEM1024_ChaChaPoly_SHA256";

/// Length of the prologue: the label, the suite and the responder's
/// identity.
pub(crate) const PROLOGUE_LEN: usize = 19 + 1 + IDENTITY_LEN;

/// Length of message 1.
pub const MESSAGE1_LEN: usize = 3184;
/// Length of message 2.
pub const MESSAGE2_LEN: usize = 3184;
/// Length of message 3.
pub const MESSAGE3_LEN: usize = 6872;
/// Length of message 4.
pub const MESSAGE4_LEN: usize = 1600;
/// Length of the payload of message 3: the initiator's card without an
/// invitation capability (145 bytes) and its credential (5079 bytes).
pub const MESSAGE3_PAYLOAD_LEN: usize = CARD_LEN + CREDENTIAL_LEN;

const DH_LEN: usize = 32;

/// The prologue: `"MONOLITH-V1-SESSION" || suite || responder identity`.
pub(crate) fn prologue(responder: &Identity) -> [u8; PROLOGUE_LEN] {
    let mut out = [0_u8; PROLOGUE_LEN];
    let (label_part, rest) = out.split_at_mut(19);
    label_part.copy_from_slice(label::SESSION.as_bytes());
    let (suite, identity) = rest.split_at_mut(1);
    suite.copy_from_slice(&[SUITE]);
    identity.copy_from_slice(responder.as_bytes());
    out
}

/// The symmetric state before message 1: the protocol name, the prologue,
/// and the pre-message, the responder's transport keys, X25519 then
/// ML-KEM.
fn initial_state(responder_identity: &Identity, responder: &TransportKeys) -> SymmetricState {
    let mut ss = SymmetricState::new(PROTOCOL_NAME);
    ss.mix_hash(&prologue(responder_identity));
    ss.mix_hash(responder.x25519().as_bytes());
    ss.mix_hash(responder.mlkem().as_bytes());
    ss
}

/// The local side of a handshake: its transport secret keys, and the
/// credential, verified under the head of its own log, that states them,
/// with the card of that credential.
///
/// Both roles take everything about the local side from here: the
/// responder its identity for the prologue and for check 5 of section 4.4,
/// and its transport keys; the initiator its identity for check 1, its
/// transport keys, and the payload of message 3. One value cannot pair an
/// identity with keys its credential does not state.
pub struct LocalCredential {
    keys: TransportSecretKeys,
    credential: VerifiedCredential,
    payload: Zeroizing<[u8; MESSAGE3_PAYLOAD_LEN]>,
}

impl LocalCredential {
    /// The local side from its transport secret keys and its own
    /// credential. Refused with [`EngineError::Payload`] if the credential
    /// does not state these transport keys: such a pair could not complete
    /// a handshake as the initiator, and a responder would claim an
    /// identity its keys do not stand for.
    pub fn new(
        keys: TransportSecretKeys,
        credential: VerifiedCredential,
    ) -> Result<Self, EngineError> {
        if credential.transport() != keys.public_keys() {
            return Err(EngineError::Payload);
        }
        Self::assemble(keys, credential)
    }

    /// Any keys with any credential, for the test of an initiator that
    /// claims an ML-KEM key it does not hold.
    #[cfg(test)]
    pub(crate) fn unchecked(
        keys: TransportSecretKeys,
        credential: VerifiedCredential,
    ) -> Result<Self, EngineError> {
        Self::assemble(keys, credential)
    }

    fn assemble(
        keys: TransportSecretKeys,
        credential: VerifiedCredential,
    ) -> Result<Self, EngineError> {
        // The card of the credential, without an invitation capability:
        // what checks 3 and 4 of section 4.4 accept in message 3.
        let card = Card::for_credential(credential.credential(), None).encode();
        let encoded = credential.credential().encode();
        let mut payload = Zeroizing::new([0_u8; MESSAGE3_PAYLOAD_LEN]);
        let (card_part, credential_part) = payload.split_at_mut(CARD_LEN);
        if card.len() != CARD_LEN || encoded.len() != CREDENTIAL_LEN {
            return Err(EngineError::Internal);
        }
        card_part.copy_from_slice(&card);
        credential_part.copy_from_slice(&encoded);
        Ok(Self {
            keys,
            credential,
            payload,
        })
    }

    /// The local identity.
    pub const fn identity(&self) -> &Identity {
        self.credential.identity()
    }

    /// The local credential.
    pub const fn credential(&self) -> &VerifiedCredential {
        &self.credential
    }

    /// The local transport public keys.
    pub const fn public_keys(&self) -> &TransportKeys {
        self.keys.public_keys()
    }
}

/// The random input of message 1 or 2: an ephemeral X25519 private key, an
/// ephemeral ML-KEM seed and the 32 bytes `m` of one encapsulation. Erased
/// when dropped.
pub struct MessageRandomness {
    dh: Zeroizing<[u8; DH_LEN]>,
    kem: Zeroizing<[u8; 64]>,
    m: Zeroizing<[u8; 32]>,
}

impl MessageRandomness {
    /// Fresh bytes from the operating system's random source.
    fn from_os() -> Result<Self, EngineError> {
        let mut bytes = Zeroizing::new([0_u8; DH_LEN + 64 + 32]);
        getrandom::fill(bytes.as_mut_slice()).map_err(|_| EngineError::Randomness)?;
        let mut dh = Zeroizing::new([0_u8; DH_LEN]);
        let mut kem = Zeroizing::new([0_u8; 64]);
        let mut m = Zeroizing::new([0_u8; 32]);
        let (a, rest) = bytes.split_at(DH_LEN);
        let (b, c) = rest.split_at(64);
        dh.copy_from_slice(a);
        kem.copy_from_slice(b);
        m.copy_from_slice(c);
        Ok(Self { dh, kem, m })
    }

    /// Chosen bytes, for the test vectors and the fuzz targets only. No
    /// production build can choose its ephemeral keys or `m`.
    #[cfg(any(test, fuzzing))]
    pub fn fixed(dh: [u8; DH_LEN], kem: [u8; 64], m: [u8; 32]) -> Self {
        Self {
            dh: Zeroizing::new(dh),
            kem: Zeroizing::new(kem),
            m: Zeroizing::new(m),
        }
    }

    fn ephemeral(&self) -> Result<TransportSecretKeys, EngineError> {
        TransportSecretKeys::from_parts(&self.dh, &self.kem)
    }
}

/// The 32 bytes `m` of the encapsulation of message 4, the only random
/// input it has.
fn encapsulation_randomness_from_os() -> Result<Zeroizing<[u8; 32]>, EngineError> {
    let mut m = Zeroizing::new([0_u8; 32]);
    getrandom::fill(m.as_mut_slice()).map_err(|_| EngineError::Randomness)?;
    Ok(m)
}

/// Reads fields of a message front to back. The caller has checked the
/// total length, so a short read is an internal error.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], EngineError> {
        let (head, tail) = self.0.split_at_checked(len).ok_or(EngineError::Length)?;
        self.0 = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], EngineError> {
        self.take(N)?.try_into().map_err(|_| EngineError::Length)
    }

    fn finish(self) -> Result<(), EngineError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(EngineError::Length)
        }
    }
}

fn exact<const N: usize>(message: &[u8]) -> Result<&[u8; N], EngineError> {
    message.try_into().map_err(|_| EngineError::Length)
}

fn to_message<const N: usize>(out: Vec<u8>) -> Result<[u8; N], EngineError> {
    out.try_into().map_err(|_| EngineError::Internal)
}

/// An X25519 key received in clear or decrypted: valid only under section
/// 10.2.
fn x25519_key(bytes: &[u8]) -> Result<TransportPublicKey, EngineError> {
    let bytes: [u8; DH_LEN] = bytes.try_into().map_err(|_| EngineError::Length)?;
    TransportPublicKey::from_bytes(&bytes).map_err(|_| EngineError::InvalidKey)
}

/// An ML-KEM key received in clear or decrypted: valid only under section
/// 10.3.
fn mlkem_key(bytes: &[u8]) -> Result<MlKemPublicKey, EngineError> {
    let bytes: [u8; MLKEM1024_PUBLIC_KEY_LEN] =
        bytes.try_into().map_err(|_| EngineError::Length)?;
    MlKemPublicKey::from_bytes(&bytes).map_err(|_| EngineError::InvalidKey)
}

fn empty_payload(payload: &[u8]) -> Result<(), EngineError> {
    if payload.is_empty() {
        Ok(())
    } else {
        Err(EngineError::Length)
    }
}

/// The two cipher states after message 4, one per direction, and the
/// handshake hash (section 4.3). Frames use them with empty associated
/// data and nonces counting from zero (section 5).
///
/// A failure ends the session (section 5: a decryption failure is a
/// violation): after any error of [`Transport::encrypt`] or
/// [`Transport::decrypt`] both cipher states are erased, and every later
/// call fails with [`EngineError::Ended`].
pub struct Transport {
    directions: Option<Directions>,
    handshake_hash: Zeroizing<[u8; HASH_LEN]>,
}

struct Directions {
    send: CipherState,
    receive: CipherState,
}

impl Transport {
    /// Seals one transport message: the ciphertext and its 16-byte tag.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, EngineError> {
        let directions = self.directions.as_mut().ok_or(EngineError::Ended)?;
        let sealed = directions.send.encrypt_with_ad(&[], plaintext);
        if sealed.is_err() {
            self.directions = None;
        }
        sealed
    }

    /// Opens one transport message. A failure ends the session.
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, EngineError> {
        let directions = self.directions.as_mut().ok_or(EngineError::Ended)?;
        let opened = directions.receive.decrypt_with_ad(&[], ciphertext);
        if opened.is_err() {
            self.directions = None;
        }
        opened
    }

    /// The handshake hash `h` after message 4.
    pub fn handshake_hash(&self) -> &[u8; HASH_LEN] {
        &self.handshake_hash
    }

    /// The number of messages sealed and opened so far; `None` once the
    /// session ended.
    #[cfg(test)]
    pub(crate) fn counters(&self) -> Option<(u64, u64)> {
        self.directions
            .as_ref()
            .map(|d| (d.send.counter(), d.receive.counter()))
    }

    /// Sets both counters, for tests at the end of the nonce space.
    #[cfg(test)]
    pub(crate) fn set_counters(&mut self, counter: u64) {
        if let Some(d) = self.directions.as_mut() {
            d.send.set_counter(counter);
            d.receive.set_counter(counter);
        }
    }
}

// The initiator.

/// Starts a handshake as the initiator to the responder of `dialed`, and
/// writes message 1.
///
/// `dialed` is a credential that verified under a key state of its
/// identity's log, so the identity and the transport keys of the prologue
/// and the pre-message come from one verified statement. Refused with
/// [`EngineError::OwnIdentity`] if it is the local identity (section 4.4,
/// check 1). The rest of check 1 needs the record the caller holds: that
/// the key state is still the head of the log it holds, and that the
/// contact is not in conflict. An abandoned identity has no credential
/// that verifies.
///
/// A credential that only decoded cannot be dialed:
///
/// ```compile_fail,E0308
/// use monolith_protocol::v1::Credential;
/// use monolith_session::v1::{LocalCredential, initiator_start};
///
/// fn dial(local: &LocalCredential, received: &Credential) {
///     let _ = initiator_start(local, received);
/// }
/// ```
pub fn initiator_start<'k>(
    local: &'k LocalCredential,
    dialed: &VerifiedCredential,
) -> Result<(InitiatorAwaitingMessage2<'k>, [u8; MESSAGE1_LEN]), EngineError> {
    initiator_start_with(local, dialed, MessageRandomness::from_os)
}

/// [`initiator_start`] with chosen randomness, for the test vectors and
/// the fuzz targets only.
#[cfg(any(test, fuzzing))]
pub fn initiator_start_fixed<'k>(
    local: &'k LocalCredential,
    dialed: &VerifiedCredential,
    random: MessageRandomness,
) -> Result<(InitiatorAwaitingMessage2<'k>, [u8; MESSAGE1_LEN]), EngineError> {
    initiator_start_with(local, dialed, || Ok(random))
}

fn initiator_start_with<'k>(
    local: &'k LocalCredential,
    dialed: &VerifiedCredential,
    random: impl FnOnce() -> Result<MessageRandomness, EngineError>,
) -> Result<(InitiatorAwaitingMessage2<'k>, [u8; MESSAGE1_LEN]), EngineError> {
    if dialed.identity() == local.identity() {
        return Err(EngineError::OwnIdentity);
    }
    let responder_keys = dialed.transport();
    let random = random()?;
    let mut ss = initial_state(dialed.identity(), responder_keys);
    let mut out = Vec::with_capacity(MESSAGE1_LEN);

    // skem: encapsulate to the responder's static ML-KEM key; there is no
    // key yet, so EncryptAndHash sends the ciphertext in clear.
    let (ct, secret) = encapsulate(responder_keys.mlkem(), &random.m)?;
    out.extend(ss.encrypt_and_hash(&ct)?);
    ss.mix_key_and_hash(secret.as_slice())?;

    // e: the ephemeral X25519 key, then the ephemeral ML-KEM key.
    let ephemeral = random.ephemeral()?;
    let e_x = *ephemeral.public_keys().x25519().as_bytes();
    let e_k = ephemeral.public_keys().mlkem().as_bytes().to_vec();
    out.extend_from_slice(&e_x);
    ss.mix_hash(&e_x);
    out.extend_from_slice(&e_k);
    ss.mix_hash(&e_k);

    // es
    ss.mix_key(ephemeral.dh(responder_keys.x25519())?.as_slice())?;

    // payload: empty
    out.extend(ss.encrypt_and_hash(&[])?);

    Ok((
        InitiatorAwaitingMessage2 {
            ss,
            local,
            ephemeral,
        },
        to_message(out)?,
    ))
}

/// The initiator after message 1, waiting for message 2.
pub struct InitiatorAwaitingMessage2<'k> {
    ss: SymmetricState,
    local: &'k LocalCredential,
    ephemeral: TransportSecretKeys,
}

impl<'k> InitiatorAwaitingMessage2<'k> {
    /// Reads message 2 (section 4.4, initiator check 2): 3184 bytes, the
    /// responder's ephemeral keys valid, the KEM ciphertext of the right
    /// length, and Noise accepts it. A message 2 that passes shows that
    /// the sender holds both transport keys dialed and used the identity
    /// dialed in its prologue.
    pub fn read_message_2(
        mut self,
        message: &[u8],
    ) -> Result<InitiatorReadyForMessage3<'k>, EngineError> {
        let message = exact::<MESSAGE2_LEN>(message)?;
        let mut fields = Fields(message);
        let ct = fields.array::<MLKEM1024_CIPHERTEXT_LEN>()?;
        let re_x = x25519_key(fields.take(DH_LEN)?)?;
        let re_k_bytes = fields.take(MLKEM1024_PUBLIC_KEY_LEN)?;
        // Checked though never used: section 4.1.
        mlkem_key(re_k_bytes)?;
        let tag = fields.take(TAG_LEN)?;
        fields.finish()?;

        // ekem: the ciphertext in clear, then the secret.
        self.ss.mix_hash(&ct);
        self.ss
            .mix_key(self.ephemeral.decapsulate(&ct).as_slice())?;
        // e
        self.ss.mix_hash(re_x.as_bytes());
        self.ss.mix_hash(re_k_bytes);
        // ee
        self.ss.mix_key(self.ephemeral.dh(&re_x)?.as_slice())?;
        // payload: empty
        empty_payload(&self.ss.decrypt_and_hash(tag)?)?;

        Ok(InitiatorReadyForMessage3 {
            ss: self.ss,
            local: self.local,
            responder_ephemeral: re_x,
        })
    }
}

/// The initiator after message 2: the responder is authenticated by both
/// families. Message 3 carries the local identity; the caller writes it
/// only after admitting the responder (section 4.4, initiator check 3).
/// Dropping this value sends nothing more.
pub struct InitiatorReadyForMessage3<'k> {
    ss: SymmetricState,
    local: &'k LocalCredential,
    responder_ephemeral: TransportPublicKey,
}

impl<'k> InitiatorReadyForMessage3<'k> {
    /// Writes message 3, whose payload is the card and the credential of
    /// the local side: what a responder accepts under checks 3 and 4 of
    /// section 4.4, by construction of [`LocalCredential`].
    pub fn write_message_3(
        self,
    ) -> Result<(InitiatorAwaitingMessage4<'k>, [u8; MESSAGE3_LEN]), EngineError> {
        let local = self.local;
        let keys = local.public_keys();
        self.seal_message_3(
            keys.x25519().as_bytes(),
            keys.mlkem().as_bytes(),
            &local.payload,
        )
    }

    /// Writes message 3 with any payload of the right length, for the
    /// tests and the fuzz targets of the responder's checks only.
    #[cfg(any(test, fuzzing))]
    pub fn write_message_3_unchecked(
        self,
        payload: &[u8; MESSAGE3_PAYLOAD_LEN],
    ) -> Result<(InitiatorAwaitingMessage4<'k>, [u8; MESSAGE3_LEN]), EngineError> {
        let keys = self.local.public_keys();
        self.seal_message_3(keys.x25519().as_bytes(), keys.mlkem().as_bytes(), payload)
    }

    /// Writes message 3 with any bytes in place of the static keys, which
    /// need be neither valid nor the local ones: keys a responder must
    /// refuse, and what an attacker who broke X25519 would claim
    /// (experiment E2 of the Stage 2 audit).
    #[cfg(test)]
    pub(crate) fn write_message_3_claiming(
        self,
        x25519: &[u8; DH_LEN],
        mlkem: &[u8; MLKEM1024_PUBLIC_KEY_LEN],
        payload: &[u8; MESSAGE3_PAYLOAD_LEN],
    ) -> Result<(InitiatorAwaitingMessage4<'k>, [u8; MESSAGE3_LEN]), EngineError> {
        self.seal_message_3(x25519, mlkem, payload)
    }

    fn seal_message_3(
        mut self,
        x25519: &[u8; DH_LEN],
        mlkem: &[u8; MLKEM1024_PUBLIC_KEY_LEN],
        payload: &[u8; MESSAGE3_PAYLOAD_LEN],
    ) -> Result<(InitiatorAwaitingMessage4<'k>, [u8; MESSAGE3_LEN]), EngineError> {
        let mut out = Vec::with_capacity(MESSAGE3_LEN);
        // s: the static X25519 key, then the static ML-KEM key, each
        // encrypted.
        out.extend(self.ss.encrypt_and_hash(x25519)?);
        out.extend(self.ss.encrypt_and_hash(mlkem)?);
        // se
        self.ss
            .mix_key(self.local.keys.dh(&self.responder_ephemeral)?.as_slice())?;
        // payload
        out.extend(self.ss.encrypt_and_hash(payload)?);
        Ok((
            InitiatorAwaitingMessage4 {
                ss: self.ss,
                local: self.local,
            },
            to_message(out)?,
        ))
    }
}

/// The initiator after message 3, waiting for message 4.
pub struct InitiatorAwaitingMessage4<'k> {
    ss: SymmetricState,
    local: &'k LocalCredential,
}

impl InitiatorAwaitingMessage4<'_> {
    /// Reads message 4 (section 4.4, initiator check 4): 1600 bytes and
    /// Noise accepts it. The responder is then authenticated under both
    /// families and has processed message 3. The initiator's first frame
    /// is the first page of its log (section 4.7).
    pub fn read_message_4(mut self, message: &[u8]) -> Result<Transport, EngineError> {
        let message = exact::<MESSAGE4_LEN>(message)?;
        let mut fields = Fields(message);
        let sealed_ct = fields.take(self.ss.sealed_len(MLKEM1024_CIPHERTEXT_LEN))?;
        let tag = fields.take(TAG_LEN)?;
        fields.finish()?;

        // skem: the ciphertext to the local static ML-KEM key, encrypted.
        let ct: [u8; MLKEM1024_CIPHERTEXT_LEN] = self
            .ss
            .decrypt_and_hash(sealed_ct)?
            .as_slice()
            .try_into()
            .map_err(|_| EngineError::Length)?;
        self.ss
            .mix_key_and_hash(self.local.keys.decapsulate(&ct).as_slice())?;
        // payload: empty
        empty_payload(&self.ss.decrypt_and_hash(tag)?)?;

        let (send, receive, handshake_hash) = self.ss.split()?;
        Ok(Transport {
            directions: Some(Directions { send, receive }),
            handshake_hash,
        })
    }
}

// The responder.

/// A responder waiting for message 1, with its own transport keys and
/// identity from one [`LocalCredential`].
pub struct Responder<'k> {
    ss: SymmetricState,
    local: &'k LocalCredential,
}

impl<'k> Responder<'k> {
    /// Starts a responder. Its own identity goes into the prologue, so a
    /// message 1 made for another identity fails (section 4.6), and the
    /// same identity is the one check 5 of section 4.4 compares with.
    pub fn new(local: &'k LocalCredential) -> Self {
        Self {
            ss: initial_state(local.identity(), local.public_keys()),
            local,
        }
    }

    /// Reads message 1 and writes message 2 (section 4.4, responder check
    /// 1): 3184 bytes, the initiator's ephemeral keys valid, and Noise
    /// accepts it. Randomness is drawn only for a message 1 that passed.
    pub fn read_message_1(
        self,
        message: &[u8],
    ) -> Result<(ResponderAwaitingMessage3, [u8; MESSAGE2_LEN]), EngineError> {
        self.read_message_1_with(message, MessageRandomness::from_os)
    }

    /// [`Responder::read_message_1`] with chosen randomness, for the test
    /// vectors and the fuzz targets only.
    #[cfg(any(test, fuzzing))]
    pub fn read_message_1_fixed(
        self,
        message: &[u8],
        random: MessageRandomness,
    ) -> Result<(ResponderAwaitingMessage3, [u8; MESSAGE2_LEN]), EngineError> {
        self.read_message_1_with(message, || Ok(random))
    }

    fn read_message_1_with(
        mut self,
        message: &[u8],
        random: impl FnOnce() -> Result<MessageRandomness, EngineError>,
    ) -> Result<(ResponderAwaitingMessage3, [u8; MESSAGE2_LEN]), EngineError> {
        let message = exact::<MESSAGE1_LEN>(message)?;
        let mut fields = Fields(message);
        let sealed_ct = fields.take(self.ss.sealed_len(MLKEM1024_CIPHERTEXT_LEN))?;
        let re_x = x25519_key(fields.take(DH_LEN)?)?;
        let re_k = mlkem_key(fields.take(MLKEM1024_PUBLIC_KEY_LEN)?)?;
        let tag = fields.take(TAG_LEN)?;
        fields.finish()?;

        // skem: the ciphertext to the local static ML-KEM key, in clear.
        let ct: [u8; MLKEM1024_CIPHERTEXT_LEN] = self
            .ss
            .decrypt_and_hash(sealed_ct)?
            .as_slice()
            .try_into()
            .map_err(|_| EngineError::Length)?;
        self.ss
            .mix_key_and_hash(self.local.keys.decapsulate(&ct).as_slice())?;
        // e
        self.ss.mix_hash(re_x.as_bytes());
        self.ss.mix_hash(re_k.as_bytes());
        // es
        self.ss.mix_key(self.local.keys.dh(&re_x)?.as_slice())?;
        // payload: empty
        empty_payload(&self.ss.decrypt_and_hash(tag)?)?;

        // Message 2.
        let random = random()?;
        let mut out = Vec::with_capacity(MESSAGE2_LEN);
        // ekem: encapsulate to the initiator's ephemeral ML-KEM key; the
        // ciphertext in clear, then the secret.
        let (ct, secret) = encapsulate(&re_k, &random.m)?;
        out.extend_from_slice(&ct);
        self.ss.mix_hash(&ct);
        self.ss.mix_key(secret.as_slice())?;
        // e
        let ephemeral = random.ephemeral()?;
        let e_x = *ephemeral.public_keys().x25519().as_bytes();
        let e_k = ephemeral.public_keys().mlkem().as_bytes().to_vec();
        out.extend_from_slice(&e_x);
        self.ss.mix_hash(&e_x);
        out.extend_from_slice(&e_k);
        self.ss.mix_hash(&e_k);
        // ee
        self.ss.mix_key(ephemeral.dh(&re_x)?.as_slice())?;
        // payload: empty
        out.extend(self.ss.encrypt_and_hash(&[])?);

        Ok((
            ResponderAwaitingMessage3 {
                ss: self.ss,
                ephemeral,
                own: *self.local.identity(),
            },
            to_message(out)?,
        ))
    }
}

/// The responder after message 2, waiting for message 3. It holds one
/// pending handshake's state until message 3 arrives or the caller's
/// timeout drops it.
pub struct ResponderAwaitingMessage3 {
    ss: SymmetricState,
    ephemeral: TransportSecretKeys,
    /// The identity of the prologue, kept for check 5.
    own: Identity,
}

impl ResponderAwaitingMessage3 {
    /// Reads message 3, checks it and writes message 4, in one step
    /// (section 4.4, responder checks 2 to 5):
    ///
    /// 2. 6872 bytes; Noise accepts it; the initiator's transport keys it
    ///    carries pass sections 10.2 and 10.3.
    /// 3. The payload is a card without an invitation capability and a
    ///    credential, and both decode.
    /// 4. They agree on identity, key state, epoch, endpoint and transport
    ///    commitment, and the credential's transport keys are byte for
    ///    byte those Noise received.
    /// 5. The identity is not the responder's own, the one of its
    ///    prologue.
    ///
    /// These checks use nothing the responder holds about the identity,
    /// and nothing of the payload reaches the caller here. Randomness is
    /// drawn only for a message 3 that passed: the 32 bytes of the one
    /// encapsulation of message 4.
    pub fn read_message_3(
        self,
        message: &[u8],
    ) -> Result<(ResponderUnconfirmed, [u8; MESSAGE4_LEN]), EngineError> {
        self.read_message_3_with(message, encapsulation_randomness_from_os)
    }

    /// [`ResponderAwaitingMessage3::read_message_3`] with the chosen `m` of
    /// message 4, for the test vectors and the fuzz targets only.
    #[cfg(any(test, fuzzing))]
    pub fn read_message_3_fixed(
        self,
        message: &[u8],
        m: [u8; 32],
    ) -> Result<(ResponderUnconfirmed, [u8; MESSAGE4_LEN]), EngineError> {
        self.read_message_3_with(message, || Ok(Zeroizing::new(m)))
    }

    fn read_message_3_with(
        mut self,
        message: &[u8],
        random: impl FnOnce() -> Result<Zeroizing<[u8; 32]>, EngineError>,
    ) -> Result<(ResponderUnconfirmed, [u8; MESSAGE4_LEN]), EngineError> {
        let message = exact::<MESSAGE3_LEN>(message)?;
        let mut fields = Fields(message);
        let sealed_x = fields.take(self.ss.sealed_len(DH_LEN))?;
        // The key of the cipher state does not change within the token, so
        // the second field is also sealed.
        let sealed_k = fields.take(self.ss.sealed_len(MLKEM1024_PUBLIC_KEY_LEN))?;
        let sealed_payload = fields.take(self.ss.sealed_len(MESSAGE3_PAYLOAD_LEN))?;
        fields.finish()?;

        // s
        let rs_x = x25519_key(&self.ss.decrypt_and_hash(sealed_x)?)?;
        let rs_k = mlkem_key(&self.ss.decrypt_and_hash(sealed_k)?)?;
        // se
        self.ss.mix_key(self.ephemeral.dh(&rs_x)?.as_slice())?;
        // payload
        let opened = self.ss.decrypt_and_hash(sealed_payload)?;
        let (card_bytes, credential_bytes) = opened
            .split_at_checked(CARD_LEN)
            .ok_or(EngineError::Length)?;
        if credential_bytes.len() != CREDENTIAL_LEN {
            return Err(EngineError::Length);
        }
        let initiator_keys = TransportKeys::new(rs_x, rs_k);

        // Check 3.
        let card = Card::decode(card_bytes).map_err(|_| EngineError::Payload)?;
        if card.capability().is_some() {
            return Err(EngineError::Payload);
        }
        let credential = Credential::decode(credential_bytes).map_err(|_| EngineError::Payload)?;
        // Check 4.
        if !credential.states_card(&card) || credential.transport() != &initiator_keys {
            return Err(EngineError::Payload);
        }
        // Check 5.
        if credential.identity() == &self.own {
            return Err(EngineError::Payload);
        }

        // Message 4.
        let m = random()?;
        let mut out = Vec::with_capacity(MESSAGE4_LEN);
        // skem: encapsulate to the initiator's static ML-KEM key; the
        // ciphertext encrypted, then MixKeyAndHash on the secret.
        let (ct, secret) = encapsulate(initiator_keys.mlkem(), &m)?;
        out.extend(self.ss.encrypt_and_hash(&ct)?);
        self.ss.mix_key_and_hash(secret.as_slice())?;
        // payload: empty
        out.extend(self.ss.encrypt_and_hash(&[])?);

        let (receive, send, handshake_hash) = self.ss.split()?;
        Ok((
            ResponderUnconfirmed {
                transport: Transport {
                    directions: Some(Directions { send, receive }),
                    handshake_hash,
                },
                card,
                credential,
            },
            to_message(out)?,
        ))
    }
}

/// The responder after message 4, before the initiator's first frame.
///
/// Message 4 is sent; nothing shows yet that the peer holds the ML-KEM key
/// it claimed: with X25519 broken, anyone who knows an initiator's
/// credential gets this far (experiment E2 of the Stage 2 audit). So this
/// state cannot send, gives nothing of the card and the credential of
/// message 3, and has one transition, [`ResponderUnconfirmed::confirm`].
/// Dropping it, on a timeout or a closed stream, erases its keys.
///
/// What it allows compiles:
///
/// ```
/// use monolith_session::v1::{EngineError, ResponderConfirmed, ResponderUnconfirmed};
///
/// fn confirm(state: ResponderUnconfirmed, f: &[u8]) -> Result<ResponderConfirmed, EngineError> {
///     state.confirm(f)
/// }
/// ```
///
/// Sending does not:
///
/// ```compile_fail,E0599
/// use monolith_session::v1::ResponderUnconfirmed;
///
/// fn send(mut state: ResponderUnconfirmed) {
///     let _ = state.encrypt(b"before the key confirmation");
/// }
/// ```
///
/// Nor does reading who the peer claims to be, or taking the fields:
///
/// ```compile_fail,E0599
/// use monolith_session::v1::ResponderUnconfirmed;
///
/// fn who(state: &ResponderUnconfirmed) {
///     let _ = state.claimed_identity();
/// }
/// ```
///
/// ```compile_fail,E0616
/// use monolith_session::v1::{Transport, ResponderUnconfirmed};
///
/// fn take(state: ResponderUnconfirmed) -> Transport {
///     state.transport
/// }
/// ```
///
/// A state is used once, whether the frame opened or not:
///
/// ```compile_fail,E0382
/// use monolith_session::v1::ResponderUnconfirmed;
///
/// fn twice(state: ResponderUnconfirmed, a: &[u8], b: &[u8]) {
///     let _ = state.confirm(a);
///     let _ = state.confirm(b);
/// }
/// ```
pub struct ResponderUnconfirmed {
    transport: Transport,
    card: Card,
    credential: Credential,
}

impl ResponderUnconfirmed {
    /// Opens the initiator's first frame after message 4: the ciphertext of
    /// one transport message, the `ciphertext` of a frame of section 5
    /// without its length field (section 4.7: the first page of the
    /// initiator's log).
    ///
    /// It decrypts only under keys that depend on the secret encapsulated
    /// in message 4 to the initiator's ML-KEM key, so a success shows that
    /// the initiator holds both of its transport keys (sections 4.3 and
    /// 4.9). A failure ends the handshake: the state is consumed and its
    /// keys are erased.
    pub fn confirm(mut self, ciphertext: &[u8]) -> Result<ResponderConfirmed, EngineError> {
        let frame = self.transport.decrypt(ciphertext)?;
        Ok(ResponderConfirmed {
            transport: self.transport,
            frame,
            card: self.card,
            credential: self.credential,
        })
    }
}

/// The responder after the initiator's first frame decrypted: the transport
/// keys that the credential of message 3 states are the initiator's. Its
/// identity is a claim until the credential verifies with its log, whose
/// pages are the initiator's first frames (section 4.7).
///
/// This state opens the pages, shows the claim so that the responder knows
/// whose log to take them for, and cannot send. It ends in one of three
/// ways:
///
/// - [`ResponderConfirmed::authenticate`], which alone gives the responder a
///   [`Transport`];
/// - [`ResponderConfirmed::answer_behind_log`], for an initiator behind its
///   own log (section 4.8);
/// - it is dropped, which ends the connection, as on any failure.
///
/// ```
/// use monolith_identity::v1::KeyState;
/// use monolith_protocol::v1::V1Error;
/// use monolith_session::v1::{ResponderConfirmed, Transport};
///
/// fn admit(state: ResponderConfirmed, head: &KeyState) -> Result<Transport, V1Error> {
///     let (transport, _initiator) = state.authenticate(head)?;
///     Ok(transport)
/// }
/// ```
///
/// There is no way to send, or to take the transport, without the
/// authentication:
///
/// ```compile_fail,E0599
/// use monolith_session::v1::ResponderConfirmed;
///
/// fn send(mut state: ResponderConfirmed) {
///     let _ = state.encrypt(b"before the identity is authenticated");
/// }
/// ```
///
/// ```compile_fail,E0616
/// use monolith_session::v1::{ResponderConfirmed, Transport};
///
/// fn take(state: ResponderConfirmed) -> Transport {
///     state.transport
/// }
/// ```
pub struct ResponderConfirmed {
    transport: Transport,
    frame: Zeroizing<Vec<u8>>,
    card: Card,
    credential: Credential,
}

impl ResponderConfirmed {
    /// The plaintext of the frame opened last, for the frame layer to parse
    /// (section 5): the first page of the initiator's log after
    /// [`ResponderUnconfirmed::confirm`], the next one after each
    /// [`ResponderConfirmed::open_next`].
    pub fn frame(&self) -> &[u8] {
        &self.frame
    }

    /// Opens the initiator's next frame, the next page of its log. A
    /// failure ends the handshake, as in [`ResponderUnconfirmed::confirm`].
    pub fn open_next(mut self, ciphertext: &[u8]) -> Result<Self, EngineError> {
        self.frame = self.transport.decrypt(ciphertext)?;
        Ok(self)
    }

    /// The identity the initiator claims: the one whose log the responder
    /// takes the pages of. Not authenticated.
    pub const fn claimed_identity(&self) -> &Identity {
        self.credential.identity()
    }

    /// The card of message 3. Not verified.
    pub const fn claimed_card(&self) -> &Card {
        &self.card
    }

    /// The credential of message 3. The handshake proved its transport keys
    /// to be the initiator's; its signature is not verified.
    pub const fn claimed_credential(&self) -> &Credential {
        &self.credential
    }

    /// Checks the credential of message 3 with `head`, the state at the
    /// head of the initiator's log as the responder holds it after the
    /// initiator's pages (section 4.7): rules 3 to 6 of section 11.6, with
    /// [`Credential::verify_under`]. Rules 2 and 7 hold with them: the card
    /// of message 3 states what the credential states, key state included
    /// (section 4.4, check 4), so it names the same head. A failure ends the
    /// connection: the state is consumed and its keys are erased.
    pub fn authenticate(
        self,
        head: &KeyState,
    ) -> Result<(Transport, AuthenticatedInitiator), V1Error> {
        let credential = self.credential.verify_under(head)?;
        Ok((
            self.transport,
            AuthenticatedInitiator {
                credential,
                card: self.card,
            },
        ))
    }

    /// For an initiator behind its own log (section 4.8): its credential
    /// names `named`, an earlier state than `head` of the log the responder
    /// holds of the identity. Checks that it verifies under `named`, rules 3
    /// to 6 of section 11.6, that `named` comes before `head` in a log of
    /// the same identity, and that the identity is not abandoned. The result
    /// can send, and nothing else: the initiator is not authenticated under
    /// its head and gets no session.
    ///
    /// That `named` is a state of the log that `head` ends, and that the
    /// record is not in conflict, is for the caller, which holds that log.
    pub fn answer_behind_log(
        self,
        named: &KeyState,
        head: &KeyState,
    ) -> Result<ResponderBehindLog, V1Error> {
        if head.is_abandoned() {
            return Err(V1Error::Abandoned);
        }
        if named.identity() != head.identity() {
            return Err(V1Error::WrongIdentity);
        }
        if named.sequence() >= head.sequence() {
            return Err(V1Error::NotBehind);
        }
        self.credential.verify_under(named)?;
        Ok(ResponderBehindLog {
            transport: self.transport,
        })
    }
}

/// The responder to an initiator behind its own log: it sends the pages the
/// initiator is missing and Close (section 4.8), and receives nothing more.
pub struct ResponderBehindLog {
    transport: Transport,
}

impl ResponderBehindLog {
    /// Seals one frame of section 4.8, as [`Transport::encrypt`].
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, EngineError> {
        self.transport.encrypt(plaintext)
    }
}

/// An initiator whose transport keys the handshake confirmed and whose
/// credential, stating those keys, verified with a key state of its log:
/// both conditions of section 4.9. Only [`ResponderConfirmed::authenticate`]
/// makes one, together with the transport of its session.
///
/// What it does not settle, because it needs the record the responder
/// holds (Stage 3): that the state was the head of a log the responder
/// holds complete up to the initiator's count, that the record is not in
/// conflict (section 11.6, rule 1), and the admission of section 6.2.
///
/// It cannot be made from a credential that verified elsewhere:
///
/// ```compile_fail,E0451
/// use monolith_protocol::v1::{Card, VerifiedCredential};
/// use monolith_session::v1::AuthenticatedInitiator;
///
/// fn make(credential: VerifiedCredential, card: Card) -> AuthenticatedInitiator {
///     AuthenticatedInitiator { credential, card }
/// }
/// ```
pub struct AuthenticatedInitiator {
    credential: VerifiedCredential,
    card: Card,
}

impl AuthenticatedInitiator {
    /// The initiator's identity.
    pub const fn identity(&self) -> &Identity {
        self.credential.identity()
    }

    /// Its credential, verified.
    pub const fn credential(&self) -> &VerifiedCredential {
        &self.credential
    }

    /// Its card from message 3, which states what the credential states.
    pub const fn card(&self) -> &Card {
        &self.card
    }
}

macro_rules! redacted_debug {
    ($($t:ty => $name:literal),* $(,)?) => {
        $(impl fmt::Debug for $t {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({REDACTED})", $name)
            }
        })*
    };
}

redacted_debug!(
    LocalCredential => "LocalCredential",
    MessageRandomness => "MessageRandomness",
    Transport => "Transport",
    InitiatorAwaitingMessage2<'_> => "InitiatorAwaitingMessage2",
    InitiatorReadyForMessage3<'_> => "InitiatorReadyForMessage3",
    InitiatorAwaitingMessage4<'_> => "InitiatorAwaitingMessage4",
    Responder<'_> => "Responder",
    ResponderAwaitingMessage3 => "ResponderAwaitingMessage3",
    ResponderUnconfirmed => "ResponderUnconfirmed",
    ResponderConfirmed => "ResponderConfirmed",
    ResponderBehindLog => "ResponderBehindLog",
    AuthenticatedInitiator => "AuthenticatedInitiator",
);
