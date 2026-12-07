//! A small Noise engine (revision 34) for experiments, with KEM tokens.
//!
//! DH is X25519, the cipher ChaCha20-Poly1305 and the hash SHA-256, as in
//! the product. Besides the DH tokens it knows:
//!
//! - `e1` and `ekem1` of the Noise HFS extension, processed as `snow`
//!   0.10.0 processes them (`handshakestate.rs`): `e1` sends a fresh KEM
//!   public key with EncryptAndHash; `ekem1` encapsulates to it, sends the
//!   ciphertext with EncryptAndHash and calls MixKey on the shared secret.
//! - `spq` and `skem`, the static-KEM tokens of KEM-based Noise (PQNoise):
//!   `spq` sends the local static KEM public key with EncryptAndHash;
//!   `skem` encapsulates to the remote static KEM key, sends the ciphertext
//!   with EncryptAndHash and calls MixKey on the shared secret, so that only
//!   the holder of the static decapsulation key can follow the handshake.
//!
//! The engine is checked byte for byte against `snow` on Noise XK
//! (`tests/engine.rs`). Its KEM tokens are not checked against any other
//! implementation; they follow the descriptions cited in the research
//! document.

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::prims::{self, DH_LEN, DhKeypair, KemAlg, KemKeypair, PrimError};

/// Hash output length.
pub const HASHLEN: usize = 32;
/// AEAD tag length.
pub const TAGLEN: usize = 16;

/// Errors of the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoiseError {
    /// A ciphertext did not authenticate.
    Decrypt,
    /// A primitive refused its input.
    Prim(PrimError),
    /// A key the pattern needs is not there.
    Missing,
    /// A message is too short for its tokens.
    Length,
    /// A message was processed out of turn.
    Order,
}

impl From<PrimError> for NoiseError {
    fn from(e: PrimError) -> Self {
        Self::Prim(e)
    }
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; HASHLEN] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("any key length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

fn hkdf2(ck: &[u8; HASHLEN], ikm: &[u8]) -> ([u8; HASHLEN], [u8; HASHLEN]) {
    let temp = hmac(ck, &[ikm]);
    let out1 = hmac(&temp, &[&[1]]);
    let out2 = hmac(&temp, &[&out1, &[2]]);
    (out1, out2)
}

fn hkdf3(ck: &[u8; HASHLEN], ikm: &[u8]) -> ([u8; HASHLEN], [u8; HASHLEN], [u8; HASHLEN]) {
    let temp = hmac(ck, &[ikm]);
    let out1 = hmac(&temp, &[&[1]]);
    let out2 = hmac(&temp, &[&out1, &[2]]);
    let out3 = hmac(&temp, &[&out2, &[3]]);
    (out1, out2, out3)
}

/// A Noise CipherState.
#[derive(Clone, Default)]
pub struct CipherState {
    k: Option<[u8; 32]>,
    n: u64,
}

impl CipherState {
    fn new(k: [u8; 32]) -> Self {
        Self { k: Some(k), n: 0 }
    }

    fn nonce(&self) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&self.n.to_le_bytes());
        nonce
    }

    /// Encrypts with associated data; the identity when there is no key.
    pub fn encrypt_with_ad(&mut self, ad: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let Some(k) = self.k else {
            return plaintext.to_vec();
        };
        let cipher = ChaCha20Poly1305::new(&k.into());
        let out = cipher
            .encrypt(
                &self.nonce().into(),
                Payload {
                    msg: plaintext,
                    aad: ad,
                },
            )
            .expect("encryption of a bounded message");
        self.n += 1;
        out
    }

    /// Decrypts with associated data; the identity when there is no key.
    pub fn decrypt_with_ad(&mut self, ad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let Some(k) = self.k else {
            return Ok(ciphertext.to_vec());
        };
        let cipher = ChaCha20Poly1305::new(&k.into());
        let out = cipher
            .decrypt(
                &self.nonce().into(),
                Payload {
                    msg: ciphertext,
                    aad: ad,
                },
            )
            .map_err(|_| NoiseError::Decrypt)?;
        self.n += 1;
        Ok(out)
    }

    /// Whether a key is set.
    pub fn has_key(&self) -> bool {
        self.k.is_some()
    }
}

/// A Noise SymmetricState.
#[derive(Clone)]
pub struct SymmetricState {
    ck: [u8; HASHLEN],
    h: [u8; HASHLEN],
    cs: CipherState,
}

impl SymmetricState {
    /// InitializeSymmetric(protocol_name).
    pub fn new(protocol_name: &str) -> Self {
        let name = protocol_name.as_bytes();
        let mut h = [0u8; HASHLEN];
        if name.len() <= HASHLEN {
            h[..name.len()].copy_from_slice(name);
        } else {
            h = Sha256::digest(name).into();
        }
        Self {
            ck: h,
            h,
            cs: CipherState::default(),
        }
    }

    /// MixKey.
    pub fn mix_key(&mut self, ikm: &[u8]) {
        let (ck, k) = hkdf2(&self.ck, ikm);
        self.ck = ck;
        self.cs = CipherState::new(k);
    }

    /// MixHash.
    pub fn mix_hash(&mut self, data: &[u8]) {
        let mut hasher = Sha256::new();
        hasher.update(self.h);
        hasher.update(data);
        self.h = hasher.finalize().into();
    }

    /// MixKeyAndHash.
    pub fn mix_key_and_hash(&mut self, ikm: &[u8]) {
        let (ck, th, k) = hkdf3(&self.ck, ikm);
        self.ck = ck;
        self.mix_hash(&th);
        self.cs = CipherState::new(k);
    }

    /// EncryptAndHash.
    pub fn encrypt_and_hash(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let ct = self.cs.encrypt_with_ad(&self.h, plaintext);
        self.mix_hash(&ct);
        ct
    }

    /// DecryptAndHash.
    pub fn decrypt_and_hash(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let pt = self.cs.decrypt_with_ad(&self.h, ciphertext)?;
        self.mix_hash(ciphertext);
        Ok(pt)
    }

    /// Split: the initiator's sending state first.
    pub fn split(&self) -> (CipherState, CipherState) {
        let (k1, k2) = hkdf2(&self.ck, &[]);
        (CipherState::new(k1), CipherState::new(k2))
    }

    /// The handshake hash.
    pub fn handshake_hash(&self) -> [u8; HASHLEN] {
        self.h
    }

    /// Whether a key is set.
    pub fn has_key(&self) -> bool {
        self.cs.has_key()
    }

    /// The length on the wire of `len` bytes sent with EncryptAndHash now.
    pub fn sealed_len(&self, len: usize) -> usize {
        len + if self.has_key() { TAGLEN } else { 0 }
    }
}

/// A token of a message pattern.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Token {
    /// Ephemeral X25519 public key.
    E,
    /// Static X25519 public key, with EncryptAndHash.
    S,
    /// DH between the ephemeral keys.
    Ee,
    /// DH between the initiator's ephemeral and the responder's static key.
    Es,
    /// DH between the initiator's static and the responder's ephemeral key.
    Se,
    /// DH between the static keys.
    Ss,
    /// HFS: an ephemeral KEM public key, with EncryptAndHash.
    E1,
    /// HFS: encapsulation to the peer's `e1` key.
    Ekem1,
    /// KEM-based Noise: the static KEM public key, with EncryptAndHash.
    Spq,
    /// KEM-based Noise: encapsulation to the peer's static KEM key.
    Skem,
    /// Version 2 semantics (PQNoise as `clatter` 2.3.0 implements it): an
    /// ephemeral KEM public key sent in clear with MixHash, and MixKey too
    /// when the pattern has a PSK.
    Epq,
    /// Version 2 semantics: encapsulation to the peer's ephemeral KEM key,
    /// the ciphertext sent in clear with MixHash, then MixKey(secret).
    Ekem,
    /// Version 2 semantics: encapsulation to the peer's static KEM key,
    /// the ciphertext sent with EncryptAndHash, then MixKeyAndHash(secret).
    SkemH,
    /// A pre-shared key: MixKeyAndHash(psk).
    Psk,
}

/// What each side knows before the first message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreKey {
    /// The responder's static X25519 key.
    ResponderS,
    /// The responder's static KEM key.
    ResponderSpq,
}

/// A handshake pattern.
#[derive(Clone, Debug)]
pub struct Pattern {
    /// The pattern part of the protocol name, e.g. `XK` or `XKhfs`.
    pub name: &'static str,
    /// Pre-message keys, all of the responder, hashed in this order.
    pub pre: &'static [PreKey],
    /// The messages; even indexes are sent by the initiator.
    pub messages: &'static [&'static [Token]],
}

impl Pattern {
    /// The message that carries the initiator's static keys, and with them
    /// the initiator's card: the first message of the initiator that sends
    /// `s` or `spq`.
    pub fn card_message(&self) -> usize {
        self.messages
            .iter()
            .enumerate()
            .find(|(i, m)| i % 2 == 0 && m.iter().any(|t| matches!(t, Token::S | Token::Spq)))
            .map(|(i, _)| i)
            .expect("the initiator sends its static key")
    }

    /// Whether the pattern uses X25519 at all.
    pub fn uses_dh(&self) -> bool {
        self.pre.contains(&PreKey::ResponderS)
            || self.messages.iter().flat_map(|m| m.iter()).any(|t| {
                matches!(
                    t,
                    Token::E | Token::S | Token::Ee | Token::Es | Token::Se | Token::Ss
                )
            })
    }

    /// Whether the pattern uses a KEM at all.
    pub fn uses_kem(&self) -> bool {
        self.pre.contains(&PreKey::ResponderSpq)
            || self.messages.iter().flat_map(|m| m.iter()).any(|t| {
                matches!(
                    t,
                    Token::E1
                        | Token::Ekem1
                        | Token::Spq
                        | Token::Skem
                        | Token::Epq
                        | Token::Ekem
                        | Token::SkemH
                )
            })
    }
}

/// A protocol: a pattern with its KEM, if any.
#[derive(Clone, Debug)]
pub struct Protocol {
    /// The pattern.
    pub pattern: Pattern,
    /// The KEM of the KEM tokens.
    pub kem: Option<KemAlg>,
}

impl Protocol {
    /// The full protocol name. A KEM is named after the DH function, joined
    /// by "+", as the HFS extension does; a pattern without DH names only
    /// its KEM. The name is hashed into every key, so two suites never
    /// share keys.
    pub fn name(&self) -> String {
        let dh = match (self.pattern.uses_dh(), self.kem) {
            (true, Some(kem)) => format!("25519+{}", kem.name()),
            (true, None) => "25519".to_owned(),
            (false, Some(kem)) => kem.name().to_owned(),
            (false, None) => "none".to_owned(),
        };
        format!("Noise_{}_{}_ChaChaPoly_SHA256", self.pattern.name, dh)
    }
}

/// Which side a handshake state plays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Sends the first message.
    Initiator,
    /// Receives the first message.
    Responder,
}

/// The keys a party brings.
#[derive(Clone, Default)]
pub struct Keys {
    /// Local static X25519 key pair.
    pub s: Option<DhKeypair>,
    /// Local static KEM key pair.
    pub spq: Option<KemKeypair>,
    /// Remote static X25519 key, if known in advance.
    pub rs: Option<[u8; DH_LEN]>,
    /// Remote static KEM key, if known in advance.
    pub rspq: Option<Vec<u8>>,
    /// A pre-shared key, for patterns with a `psk` token.
    pub psk: Option<[u8; 32]>,
}

/// A handshake in progress.
pub struct Handshake {
    role: Role,
    protocol: Protocol,
    ss: SymmetricState,
    keys: Keys,
    e: Option<DhKeypair>,
    re: Option<[u8; DH_LEN]>,
    e1: Option<KemKeypair>,
    re1: Option<Vec<u8>>,
    next: usize,
    /// Fixed ephemeral DH keys to use, in order (only for engine tests).
    pub fixed_e: Vec<DhKeypair>,
    /// Fixed ephemeral KEM keys to use, in order (only for engine tests).
    pub fixed_e1: Vec<KemKeypair>,
    /// Fixed encapsulation randomness, in order (only for engine tests).
    pub fixed_m: Vec<[u8; 32]>,
}

/// The two transport directions after a completed handshake.
pub struct Transport {
    /// Sending state.
    pub send: CipherState,
    /// Receiving state.
    pub recv: CipherState,
    /// The final handshake hash.
    pub h: [u8; HASHLEN],
}

impl Handshake {
    /// Starts a handshake.
    pub fn new(
        role: Role,
        protocol: Protocol,
        prologue: &[u8],
        keys: Keys,
    ) -> Result<Self, NoiseError> {
        let mut ss = SymmetricState::new(&protocol.name());
        ss.mix_hash(prologue);
        for pre in protocol.pattern.pre {
            match pre {
                PreKey::ResponderS => {
                    let key = match role {
                        Role::Initiator => keys.rs.ok_or(NoiseError::Missing)?,
                        Role::Responder => keys.s.as_ref().ok_or(NoiseError::Missing)?.public,
                    };
                    ss.mix_hash(&key);
                }
                PreKey::ResponderSpq => {
                    let key = match role {
                        Role::Initiator => keys.rspq.clone().ok_or(NoiseError::Missing)?,
                        Role::Responder => {
                            keys.spq.as_ref().ok_or(NoiseError::Missing)?.public.clone()
                        }
                    };
                    ss.mix_hash(&key);
                }
            }
        }
        Ok(Self {
            role,
            protocol,
            ss,
            keys,
            e: None,
            re: None,
            e1: None,
            re1: None,
            next: 0,
            fixed_e: Vec::new(),
            fixed_e1: Vec::new(),
            fixed_m: Vec::new(),
        })
    }

    fn has_psk(&self) -> bool {
        self.protocol
            .pattern
            .messages
            .iter()
            .any(|m| m.contains(&Token::Psk))
    }

    fn encapsulate(
        &mut self,
        kem: KemAlg,
        public: &[u8],
    ) -> Result<(Vec<u8>, [u8; 32]), NoiseError> {
        Ok(if self.fixed_m.is_empty() {
            prims::encapsulate(kem, public)?
        } else {
            let m = self.fixed_m.remove(0);
            prims::encapsulate_with(kem, public, &m)?
        })
    }

    fn sends(&self, index: usize) -> bool {
        (index % 2 == 0) == (self.role == Role::Initiator)
    }

    /// Whether every message has been processed.
    pub fn is_finished(&self) -> bool {
        self.next == self.protocol.pattern.messages.len()
    }

    /// The handshake hash so far.
    pub fn handshake_hash(&self) -> [u8; HASHLEN] {
        self.ss.handshake_hash()
    }

    /// The remote static X25519 key, once known.
    pub fn remote_static(&self) -> Option<[u8; DH_LEN]> {
        self.keys.rs
    }

    /// The remote static KEM key, once known.
    pub fn remote_static_pq(&self) -> Option<&[u8]> {
        self.keys.rspq.as_deref()
    }

    fn local_dh(&self, which: char) -> Result<&DhKeypair, NoiseError> {
        match which {
            'e' => self.e.as_ref(),
            _ => self.keys.s.as_ref(),
        }
        .ok_or(NoiseError::Missing)
    }

    fn remote_dh(&self, which: char) -> Result<[u8; DH_LEN], NoiseError> {
        match which {
            'e' => self.re,
            _ => self.keys.rs,
        }
        .ok_or(NoiseError::Missing)
    }

    /// The DH of a token: the initiator's key named first.
    fn dh_token(&mut self, initiator: char, responder: char) -> Result<(), NoiseError> {
        let (local, remote) = match self.role {
            Role::Initiator => (initiator, responder),
            Role::Responder => (responder, initiator),
        };
        let shared = self.local_dh(local)?.dh(&self.remote_dh(remote)?)?;
        self.ss.mix_key(&shared);
        Ok(())
    }

    /// Writes the next message with `payload`.
    pub fn write(&mut self, payload: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let index = self.next;
        if index >= self.protocol.pattern.messages.len() || !self.sends(index) {
            return Err(NoiseError::Order);
        }
        let mut out = Vec::new();
        for &token in self.protocol.pattern.messages[index] {
            match token {
                Token::E => {
                    let e = if self.fixed_e.is_empty() {
                        DhKeypair::generate()
                    } else {
                        self.fixed_e.remove(0)
                    };
                    out.extend_from_slice(&e.public);
                    self.ss.mix_hash(&e.public);
                    if self.has_psk() {
                        self.ss.mix_key(&e.public);
                    }
                    self.e = Some(e);
                }
                Token::S => {
                    let s = self.keys.s.as_ref().ok_or(NoiseError::Missing)?.public;
                    out.extend(self.ss.encrypt_and_hash(&s));
                }
                Token::Ee => self.dh_token('e', 'e')?,
                Token::Es => self.dh_token('e', 's')?,
                Token::Se => self.dh_token('s', 'e')?,
                Token::Ss => self.dh_token('s', 's')?,
                Token::E1 => {
                    let kem = self.protocol.kem.ok_or(NoiseError::Missing)?;
                    let e1 = KemKeypair::generate(kem);
                    out.extend(self.ss.encrypt_and_hash(&e1.public));
                    self.e1 = Some(e1);
                }
                Token::Ekem1 => {
                    let kem = self.protocol.kem.ok_or(NoiseError::Missing)?;
                    let re1 = self.re1.as_ref().ok_or(NoiseError::Missing)?;
                    let re1 = re1.clone();
                    let (ct, shared) = self.encapsulate(kem, &re1)?;
                    out.extend(self.ss.encrypt_and_hash(&ct));
                    self.ss.mix_key(&shared);
                }
                Token::Spq => {
                    let spq = self
                        .keys
                        .spq
                        .as_ref()
                        .ok_or(NoiseError::Missing)?
                        .public
                        .clone();
                    out.extend(self.ss.encrypt_and_hash(&spq));
                }
                Token::Skem => {
                    let kem = self.protocol.kem.ok_or(NoiseError::Missing)?;
                    let rspq = self.keys.rspq.as_ref().ok_or(NoiseError::Missing)?;
                    let rspq = rspq.clone();
                    let (ct, shared) = self.encapsulate(kem, &rspq)?;
                    out.extend(self.ss.encrypt_and_hash(&ct));
                    self.ss.mix_key(&shared);
                }
                Token::Epq => {
                    let kem = self.protocol.kem.ok_or(NoiseError::Missing)?;
                    let e1 = if self.fixed_e1.is_empty() {
                        KemKeypair::generate(kem)
                    } else {
                        self.fixed_e1.remove(0)
                    };
                    out.extend_from_slice(&e1.public);
                    self.ss.mix_hash(&e1.public);
                    if self.has_psk() {
                        self.ss.mix_key(&e1.public);
                    }
                    self.e1 = Some(e1);
                }
                Token::Ekem => {
                    let kem = self.protocol.kem.ok_or(NoiseError::Missing)?;
                    let re1 = self.re1.clone().ok_or(NoiseError::Missing)?;
                    let (ct, shared) = self.encapsulate(kem, &re1)?;
                    out.extend_from_slice(&ct);
                    self.ss.mix_hash(&ct);
                    self.ss.mix_key(&shared);
                }
                Token::SkemH => {
                    let kem = self.protocol.kem.ok_or(NoiseError::Missing)?;
                    let rspq = self.keys.rspq.clone().ok_or(NoiseError::Missing)?;
                    let (ct, shared) = self.encapsulate(kem, &rspq)?;
                    out.extend(self.ss.encrypt_and_hash(&ct));
                    self.ss.mix_key_and_hash(&shared);
                }
                Token::Psk => {
                    let psk = self.keys.psk.ok_or(NoiseError::Missing)?;
                    self.ss.mix_key_and_hash(&psk);
                }
            }
        }
        out.extend(self.ss.encrypt_and_hash(payload));
        self.next += 1;
        Ok(out)
    }

    fn take<'m>(&self, message: &mut &'m [u8], len: usize) -> Result<&'m [u8], NoiseError> {
        if message.len() < len {
            return Err(NoiseError::Length);
        }
        let (head, tail) = message.split_at(len);
        *message = tail;
        Ok(head)
    }

    /// Reads the next message and returns its payload.
    pub fn read(&mut self, message: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let index = self.next;
        if index >= self.protocol.pattern.messages.len() || self.sends(index) {
            return Err(NoiseError::Order);
        }
        let mut rest = message;
        for &token in self.protocol.pattern.messages[index] {
            match token {
                Token::E => {
                    let re: [u8; DH_LEN] =
                        self.take(&mut rest, DH_LEN)?.try_into().expect("length");
                    self.ss.mix_hash(&re);
                    if self.has_psk() {
                        self.ss.mix_key(&re);
                    }
                    self.re = Some(re);
                }
                Token::S => {
                    let len = self.ss.sealed_len(DH_LEN);
                    let sealed = self.take(&mut rest, len)?;
                    let rs = self.ss.decrypt_and_hash(sealed)?;
                    self.keys.rs = Some(rs.as_slice().try_into().expect("length"));
                }
                Token::Ee => self.dh_token('e', 'e')?,
                Token::Es => self.dh_token('e', 's')?,
                Token::Se => self.dh_token('s', 'e')?,
                Token::Ss => self.dh_token('s', 's')?,
                Token::E1 => {
                    let kem = self.protocol.kem.ok_or(NoiseError::Missing)?;
                    let len = self.ss.sealed_len(kem.pk_len());
                    let sealed = self.take(&mut rest, len)?;
                    self.re1 = Some(self.ss.decrypt_and_hash(sealed)?);
                }
                Token::Ekem1 => {
                    let kem = self.protocol.kem.ok_or(NoiseError::Missing)?;
                    let len = self.ss.sealed_len(kem.ct_len());
                    let sealed = self.take(&mut rest, len)?;
                    let ct = self.ss.decrypt_and_hash(sealed)?;
                    let shared = self
                        .e1
                        .as_ref()
                        .ok_or(NoiseError::Missing)?
                        .decapsulate(&ct)?;
                    self.ss.mix_key(&shared);
                }
                Token::Spq => {
                    let kem = self.protocol.kem.ok_or(NoiseError::Missing)?;
                    let len = self.ss.sealed_len(kem.pk_len());
                    let sealed = self.take(&mut rest, len)?;
                    self.keys.rspq = Some(self.ss.decrypt_and_hash(sealed)?);
                }
                Token::Skem => {
                    let kem = self.protocol.kem.ok_or(NoiseError::Missing)?;
                    let len = self.ss.sealed_len(kem.ct_len());
                    let sealed = self.take(&mut rest, len)?;
                    let ct = self.ss.decrypt_and_hash(sealed)?;
                    let shared = self
                        .keys
                        .spq
                        .as_ref()
                        .ok_or(NoiseError::Missing)?
                        .decapsulate(&ct)?;
                    self.ss.mix_key(&shared);
                }
                Token::Epq => {
                    let kem = self.protocol.kem.ok_or(NoiseError::Missing)?;
                    let re1 = self.take(&mut rest, kem.pk_len())?.to_vec();
                    self.ss.mix_hash(&re1);
                    if self.has_psk() {
                        self.ss.mix_key(&re1);
                    }
                    self.re1 = Some(re1);
                }
                Token::Ekem => {
                    let kem = self.protocol.kem.ok_or(NoiseError::Missing)?;
                    let ct = self.take(&mut rest, kem.ct_len())?.to_vec();
                    self.ss.mix_hash(&ct);
                    let shared = self
                        .e1
                        .as_ref()
                        .ok_or(NoiseError::Missing)?
                        .decapsulate(&ct)?;
                    self.ss.mix_key(&shared);
                }
                Token::SkemH => {
                    let kem = self.protocol.kem.ok_or(NoiseError::Missing)?;
                    let len = self.ss.sealed_len(kem.ct_len());
                    let sealed = self.take(&mut rest, len)?;
                    let ct = self.ss.decrypt_and_hash(sealed)?;
                    let shared = self
                        .keys
                        .spq
                        .as_ref()
                        .ok_or(NoiseError::Missing)?
                        .decapsulate(&ct)?;
                    self.ss.mix_key_and_hash(&shared);
                }
                Token::Psk => {
                    let psk = self.keys.psk.ok_or(NoiseError::Missing)?;
                    self.ss.mix_key_and_hash(&psk);
                }
            }
        }
        let payload = self.ss.decrypt_and_hash(rest)?;
        self.next += 1;
        Ok(payload)
    }

    /// Ends a finished handshake.
    pub fn into_transport(self) -> Result<Transport, NoiseError> {
        if !self.is_finished() {
            return Err(NoiseError::Order);
        }
        let (i2r, r2i) = self.ss.split();
        let h = self.ss.handshake_hash();
        Ok(match self.role {
            Role::Initiator => Transport {
                send: i2r,
                recv: r2i,
                h,
            },
            Role::Responder => Transport {
                send: r2i,
                recv: i2r,
                h,
            },
        })
    }
}
