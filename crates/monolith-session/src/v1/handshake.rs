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

use core::fmt;

use monolith_identity::TransportPublicKey;
use monolith_identity::redact::REDACTED;
use monolith_identity::v1::{
    IDENTITY_LEN, Identity, MLKEM1024_PUBLIC_KEY_LEN, MlKemPublicKey, SUITE, TransportKeys, label,
};
use zeroize::Zeroizing;

use monolith_protocol::v1::{CARD_LEN, CREDENTIAL_LEN, Card, CardMatch, Credential};

use super::EngineError;
use super::keys::{MLKEM1024_CIPHERTEXT_LEN, TransportSecretKeys, encapsulate};
use super::symmetric::{CipherState, HASH_LEN, SymmetricState, TAG_LEN};

/// The protocol name, 48 ASCII bytes (section 4.1).
pub const PROTOCOL_NAME: &[u8; 48] = b"Noise_hybridXK_25519+MLKEM1024_ChaChaPoly_SHA256";

/// Length of the prologue: the label, the suite and the responder's
/// identity.
pub const PROLOGUE_LEN: usize = 19 + 1 + IDENTITY_LEN;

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
pub fn prologue(responder: &Identity) -> [u8; PROLOGUE_LEN] {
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

/// The random input of one message: an ephemeral X25519 private key, an
/// ephemeral ML-KEM seed and the 32 bytes `m` of one encapsulation. Message
/// 4 uses only `m`. Erased when dropped.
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

impl fmt::Debug for MessageRandomness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MessageRandomness({REDACTED})")
    }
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
pub struct Transport {
    send: CipherState,
    receive: CipherState,
    handshake_hash: [u8; HASH_LEN],
}

impl Transport {
    /// Seals one transport message: the ciphertext and its 16-byte tag.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, EngineError> {
        self.send.encrypt_with_ad(&[], plaintext)
    }

    /// Opens one transport message. A failure is a violation that ends the
    /// session; the counter does not move.
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, EngineError> {
        self.receive.decrypt_with_ad(&[], ciphertext)
    }

    /// The handshake hash `h` after message 4.
    pub const fn handshake_hash(&self) -> &[u8; HASH_LEN] {
        &self.handshake_hash
    }

    /// The cipher state of the sending direction.
    pub const fn send_state(&self) -> &CipherState {
        &self.send
    }

    /// The cipher state of the receiving direction.
    pub const fn receive_state(&self) -> &CipherState {
        &self.receive
    }
}

impl fmt::Debug for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Transport({REDACTED})")
    }
}

// The initiator.

/// Starts a handshake as the initiator to the responder `responder_keys`
/// of `responder_identity`, and writes message 1.
///
/// The caller has checked, before this, what section 4.4 check 1 asks:
/// the credential dialed is under the head of the log it holds, the
/// contact is not in conflict and not abandoned, and is not the local
/// identity.
pub fn initiator_start<'k>(
    local: &'k TransportSecretKeys,
    responder_identity: &Identity,
    responder_keys: &TransportKeys,
) -> Result<(InitiatorAwaitingMessage2<'k>, [u8; MESSAGE1_LEN]), EngineError> {
    initiator_start_with(
        local,
        responder_identity,
        responder_keys,
        &MessageRandomness::from_os()?,
    )
}

/// [`initiator_start`] with chosen randomness, for the test vectors and
/// the fuzz targets only.
#[cfg(any(test, fuzzing))]
pub fn initiator_start_fixed<'k>(
    local: &'k TransportSecretKeys,
    responder_identity: &Identity,
    responder_keys: &TransportKeys,
    random: &MessageRandomness,
) -> Result<(InitiatorAwaitingMessage2<'k>, [u8; MESSAGE1_LEN]), EngineError> {
    initiator_start_with(local, responder_identity, responder_keys, random)
}

fn initiator_start_with<'k>(
    local: &'k TransportSecretKeys,
    responder_identity: &Identity,
    responder_keys: &TransportKeys,
    random: &MessageRandomness,
) -> Result<(InitiatorAwaitingMessage2<'k>, [u8; MESSAGE1_LEN]), EngineError> {
    let mut ss = initial_state(responder_identity, responder_keys);
    let mut out = Vec::with_capacity(MESSAGE1_LEN);

    // skem: encapsulate to the responder's static ML-KEM key; there is no
    // key yet, so EncryptAndHash sends the ciphertext in clear.
    let (ct, secret) = encapsulate(responder_keys.mlkem(), &random.m)?;
    out.extend(ss.encrypt_and_hash(&ct)?);
    ss.mix_key_and_hash(secret.as_slice());

    // e: the ephemeral X25519 key, then the ephemeral ML-KEM key.
    let ephemeral = random.ephemeral()?;
    let e_x = *ephemeral.public_keys().x25519().as_bytes();
    let e_k = ephemeral.public_keys().mlkem().as_bytes().to_vec();
    out.extend_from_slice(&e_x);
    ss.mix_hash(&e_x);
    out.extend_from_slice(&e_k);
    ss.mix_hash(&e_k);

    // es
    ss.mix_key(ephemeral.dh(responder_keys.x25519())?.as_slice());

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
    local: &'k TransportSecretKeys,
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
        self.ss.mix_key(self.ephemeral.decapsulate(&ct).as_slice());
        // e
        self.ss.mix_hash(re_x.as_bytes());
        self.ss.mix_hash(re_k_bytes);
        // ee
        self.ss.mix_key(self.ephemeral.dh(&re_x)?.as_slice());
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
    local: &'k TransportSecretKeys,
    responder_ephemeral: TransportPublicKey,
}

impl<'k> InitiatorReadyForMessage3<'k> {
    /// The handshake hash after message 2.
    pub const fn handshake_hash(&self) -> &[u8; HASH_LEN] {
        self.ss.handshake_hash()
    }

    /// Writes message 3 with the local card and credential as its payload.
    ///
    /// They must be what a responder accepts under checks 3 and 4 of
    /// section 4.4: a card without an invitation capability, a credential
    /// at the card's position, and the credential's transport keys those
    /// of this handshake. Anything else is refused here, before a byte of
    /// message 3 exists.
    pub fn write_message_3(
        self,
        card: &Card,
        credential: &Credential,
    ) -> Result<(InitiatorAwaitingMessage4<'k>, [u8; MESSAGE3_LEN]), EngineError> {
        if card.capability().is_some()
            || credential.match_card(card) != Ok(CardMatch::Same)
            || credential.transport() != self.local.public_keys()
        {
            return Err(EngineError::Payload);
        }
        let mut payload = Zeroizing::new(Vec::with_capacity(MESSAGE3_PAYLOAD_LEN));
        payload.extend_from_slice(&card.encode());
        payload.extend_from_slice(&credential.encode());
        let payload: Zeroizing<[u8; MESSAGE3_PAYLOAD_LEN]> = Zeroizing::new(
            payload
                .as_slice()
                .try_into()
                .map_err(|_| EngineError::Internal)?,
        );
        self.seal_message_3(&payload)
    }

    /// Writes message 3 with any payload of the right length, for the
    /// tests and the fuzz targets of the responder's checks only.
    #[cfg(any(test, fuzzing))]
    pub fn write_message_3_unchecked(
        self,
        payload: &[u8; MESSAGE3_PAYLOAD_LEN],
    ) -> Result<(InitiatorAwaitingMessage4<'k>, [u8; MESSAGE3_LEN]), EngineError> {
        self.seal_message_3(payload)
    }

    fn seal_message_3(
        mut self,
        payload: &[u8; MESSAGE3_PAYLOAD_LEN],
    ) -> Result<(InitiatorAwaitingMessage4<'k>, [u8; MESSAGE3_LEN]), EngineError> {
        let mut out = Vec::with_capacity(MESSAGE3_LEN);
        // s: the static X25519 key, then the static ML-KEM key, each
        // encrypted.
        out.extend(
            self.ss
                .encrypt_and_hash(self.local.public_keys().x25519().as_bytes())?,
        );
        out.extend(
            self.ss
                .encrypt_and_hash(self.local.public_keys().mlkem().as_bytes())?,
        );
        // se
        self.ss
            .mix_key(self.local.dh(&self.responder_ephemeral)?.as_slice());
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
    local: &'k TransportSecretKeys,
}

impl InitiatorAwaitingMessage4<'_> {
    /// Reads message 4 (section 4.4, initiator check 4): 1600 bytes and
    /// Noise accepts it. The responder is then authenticated under both
    /// families and has processed message 3.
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
            .mix_key_and_hash(self.local.decapsulate(&ct).as_slice());
        // payload: empty
        empty_payload(&self.ss.decrypt_and_hash(tag)?)?;

        let (i2r, r2i) = self.ss.split();
        Ok(Transport {
            send: i2r,
            receive: r2i,
            handshake_hash: *self.ss.handshake_hash(),
        })
    }
}

// The responder.

/// A responder waiting for message 1, with its own transport keys and
/// identity.
pub struct Responder<'k> {
    ss: SymmetricState,
    local: &'k TransportSecretKeys,
}

impl<'k> Responder<'k> {
    /// Starts a responder. Its own identity goes into the prologue, so a
    /// message 1 made for another identity fails (section 4.6).
    pub fn new(local: &'k TransportSecretKeys, own_identity: &Identity) -> Self {
        Self {
            ss: initial_state(own_identity, local.public_keys()),
            local,
        }
    }

    /// Reads message 1 and writes message 2 (section 4.4, responder check
    /// 1): 3184 bytes, the initiator's ephemeral keys valid, and Noise
    /// accepts it.
    pub fn read_message_1(
        self,
        message: &[u8],
    ) -> Result<(ResponderAwaitingMessage3, [u8; MESSAGE2_LEN]), EngineError> {
        self.read_message_1_with(message, &MessageRandomness::from_os()?)
    }

    /// [`Responder::read_message_1`] with chosen randomness, for the test
    /// vectors and the fuzz targets only.
    #[cfg(any(test, fuzzing))]
    pub fn read_message_1_fixed(
        self,
        message: &[u8],
        random: &MessageRandomness,
    ) -> Result<(ResponderAwaitingMessage3, [u8; MESSAGE2_LEN]), EngineError> {
        self.read_message_1_with(message, random)
    }

    fn read_message_1_with(
        mut self,
        message: &[u8],
        random: &MessageRandomness,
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
            .mix_key_and_hash(self.local.decapsulate(&ct).as_slice());
        // e
        self.ss.mix_hash(re_x.as_bytes());
        self.ss.mix_hash(re_k.as_bytes());
        // es
        self.ss.mix_key(self.local.dh(&re_x)?.as_slice());
        // payload: empty
        empty_payload(&self.ss.decrypt_and_hash(tag)?)?;

        // Message 2.
        let mut out = Vec::with_capacity(MESSAGE2_LEN);
        // ekem: encapsulate to the initiator's ephemeral ML-KEM key; the
        // ciphertext in clear, then the secret.
        let (ct, secret) = encapsulate(&re_k, &random.m)?;
        out.extend_from_slice(&ct);
        self.ss.mix_hash(&ct);
        self.ss.mix_key(secret.as_slice());
        // e
        let ephemeral = random.ephemeral()?;
        let e_x = *ephemeral.public_keys().x25519().as_bytes();
        let e_k = ephemeral.public_keys().mlkem().as_bytes().to_vec();
        out.extend_from_slice(&e_x);
        self.ss.mix_hash(&e_x);
        out.extend_from_slice(&e_k);
        self.ss.mix_hash(&e_k);
        // ee
        self.ss.mix_key(ephemeral.dh(&re_x)?.as_slice());
        // payload: empty
        out.extend(self.ss.encrypt_and_hash(&[])?);

        Ok((
            ResponderAwaitingMessage3 {
                ss: self.ss,
                ephemeral,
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
}

impl ResponderAwaitingMessage3 {
    /// Reads message 3 (section 4.4, responder check 2): 6872 bytes, Noise
    /// accepts it, and the initiator's transport keys it carries are
    /// valid. Checks 3 to 5 follow with
    /// [`ResponderReceivedMessage3::check_payload`].
    pub fn read_message_3(
        mut self,
        message: &[u8],
    ) -> Result<ResponderReceivedMessage3, EngineError> {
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
        self.ss.mix_key(self.ephemeral.dh(&rs_x)?.as_slice());
        // payload
        let opened = self.ss.decrypt_and_hash(sealed_payload)?;
        let mut payload = Zeroizing::new([0_u8; MESSAGE3_PAYLOAD_LEN]);
        if opened.len() != MESSAGE3_PAYLOAD_LEN {
            return Err(EngineError::Length);
        }
        payload.copy_from_slice(&opened);

        Ok(ResponderReceivedMessage3 {
            ss: self.ss,
            initiator: TransportKeys::new(rs_x, rs_k),
            payload,
        })
    }
}

/// The responder after message 3, before the checks of the payload. The
/// initiator's transport keys are what Noise received; they are
/// authenticated only when the initiator's first frame after message 4
/// decrypts (section 4.9), and its identity only when the credential has
/// verified with its log.
pub struct ResponderReceivedMessage3 {
    ss: SymmetricState,
    initiator: TransportKeys,
    payload: Zeroizing<[u8; MESSAGE3_PAYLOAD_LEN]>,
}

impl ResponderReceivedMessage3 {
    /// The initiator's transport keys, as Noise received them.
    pub const fn initiator_keys(&self) -> &TransportKeys {
        &self.initiator
    }

    /// Checks 3 to 5 of section 4.4 on the payload, with the responder's
    /// own identity: a card without an invitation capability and a
    /// credential that decode; the two agree on identity, key state, epoch,
    /// endpoint and transport commitment; the credential's transport keys
    /// are byte for byte those Noise received; the identity is not the
    /// responder's own. They use nothing the responder holds about the
    /// identity. Message 4 can be written only after them.
    pub fn check_payload(self, own_identity: &Identity) -> Result<ResponderChecked, EngineError> {
        let (card_bytes, credential_bytes) = self.payload.split_at(CARD_LEN);
        let card = Card::decode(card_bytes).map_err(|_| EngineError::Payload)?;
        if card.capability().is_some() {
            return Err(EngineError::Payload);
        }
        let credential = Credential::decode(credential_bytes).map_err(|_| EngineError::Payload)?;
        if credential.match_card(&card) != Ok(CardMatch::Same) {
            return Err(EngineError::Payload);
        }
        if credential.transport() != &self.initiator {
            return Err(EngineError::Payload);
        }
        if credential.identity() == own_identity {
            return Err(EngineError::Payload);
        }
        Ok(ResponderChecked {
            ss: self.ss,
            card,
            credential,
        })
    }
}

/// The responder after the checks of message 3, ready to write message 4.
pub struct ResponderChecked {
    ss: SymmetricState,
    card: Card,
    credential: Credential,
}

impl ResponderChecked {
    /// The initiator's card from message 3.
    pub const fn card(&self) -> &Card {
        &self.card
    }

    /// The initiator's credential from message 3. Its signature is not
    /// checked yet: that needs the initiator's log (section 4.7).
    pub const fn credential(&self) -> &Credential {
        &self.credential
    }

    /// Writes message 4.
    pub fn write_message_4(self) -> Result<(Transport, [u8; MESSAGE4_LEN]), EngineError> {
        self.write_message_4_with(&MessageRandomness::from_os()?)
    }

    /// [`ResponderChecked::write_message_4`] with chosen randomness, for
    /// the test vectors and the fuzz targets only. Only its `m` is used.
    #[cfg(any(test, fuzzing))]
    pub fn write_message_4_fixed(
        self,
        random: &MessageRandomness,
    ) -> Result<(Transport, [u8; MESSAGE4_LEN]), EngineError> {
        self.write_message_4_with(random)
    }

    fn write_message_4_with(
        mut self,
        random: &MessageRandomness,
    ) -> Result<(Transport, [u8; MESSAGE4_LEN]), EngineError> {
        let mut out = Vec::with_capacity(MESSAGE4_LEN);
        // skem: encapsulate to the initiator's static ML-KEM key; the
        // ciphertext encrypted, then MixKeyAndHash on the secret.
        let (ct, secret) = encapsulate(self.credential.transport().mlkem(), &random.m)?;
        out.extend(self.ss.encrypt_and_hash(&ct)?);
        self.ss.mix_key_and_hash(secret.as_slice());
        // payload: empty
        out.extend(self.ss.encrypt_and_hash(&[])?);

        let (i2r, r2i) = self.ss.split();
        Ok((
            Transport {
                send: r2i,
                receive: i2r,
                handshake_hash: *self.ss.handshake_hash(),
            },
            to_message(out)?,
        ))
    }
}

macro_rules! redacted_debug {
    ($($t:ident),*) => {
        $(impl fmt::Debug for $t<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($t), "({})"), REDACTED)
            }
        })*
    };
}

redacted_debug!(
    InitiatorAwaitingMessage2,
    InitiatorReadyForMessage3,
    InitiatorAwaitingMessage4,
    Responder
);

impl fmt::Debug for ResponderAwaitingMessage3 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ResponderAwaitingMessage3({REDACTED})")
    }
}

impl fmt::Debug for ResponderReceivedMessage3 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ResponderReceivedMessage3({REDACTED})")
    }
}

impl fmt::Debug for ResponderChecked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ResponderChecked({REDACTED})")
    }
}
