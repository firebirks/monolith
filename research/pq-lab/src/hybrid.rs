//! A model of Monolith Protocol v1, the protocol of `docs/PROTOCOL.md`:
//! the composite authority keys of an identity and its key event log, the
//! offline recovery kit that holds the rotation keys, the signed credential,
//! the compact card, log pages and how a contact follows a log page by
//! page, and the fetch exchange that delivers pages and the credential to
//! a holder of the card.
//!
//! The model exists to test the rules of the specification (binding,
//! substitution, rollback, duplicity, pre-rotation, the recovery kit, the
//! limits of a page and of a connection) and to measure sizes. It is not an
//! implementation of the product and has no hardening.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha512};

use crate::prims::{self, DhKeypair, KemAlg, KemKeypair, SigAlg, SigKeypair};

/// The suite identifier of Monolith Protocol v1: X25519 + ML-KEM-1024 in
/// the hybrid XK, ML-DSA-65 + Ed25519 composite signatures (RFC 10073),
/// ChaCha20-Poly1305, SHA-256.
pub const SUITE: u8 = 1;
/// The most key events one log page carries.
pub const MAX_PAGE_EVENTS: usize = 8;
/// The most key events a verifier takes from one connection before its
/// session is confirmed: fetch answers, the pages after message 4 and the
/// pages for a device behind its log. What is left is taken on the next
/// connection, from where this one stopped.
pub const MAX_EVENTS_PER_CONNECTION: usize = 64;
/// The most key events a verifier takes on one confirmed session, from
/// EndpointUpdate and LogPage: a count apart from the one before the
/// session was confirmed, which starts at 0 with the session.
pub const MAX_EVENTS_PER_SESSION: usize = 64;

/// The version byte of the card: Monolith Protocol v1.
pub const CARD_VERSION: u8 = 1;
/// The version byte of the recovery kit.
pub const KIT_VERSION: u8 = 1;

// The labels of `docs/PROTOCOL.md` section 3. Every one has the
// form `MONOLITH-V1-<NAME>`; the classical baseline's have the form
// `MONOLITH-<NAME>-V1`, so no label of one is a label of the other.
/// The handshake prologue starts with it.
pub const LABEL_SESSION: &[u8] = b"MONOLITH-V1-SESSION";
/// Signed bytes of a key event start with it.
pub const LABEL_KEY_EVENT: &[u8] = b"MONOLITH-V1-KEY-EVENT";
/// The digest of a key event.
pub const LABEL_EVENT_DIGEST: &[u8] = b"MONOLITH-V1-EVENT-DIGEST";
/// The commitment to the rotation keys of the next kit.
pub const LABEL_NEXT_KEYS: &[u8] = b"MONOLITH-V1-NEXT-KEYS";
/// Signed bytes of a credential start with it.
pub const LABEL_CREDENTIAL: &[u8] = b"MONOLITH-V1-CREDENTIAL";
/// The transport commitment.
pub const LABEL_TRANSPORT: &[u8] = b"MONOLITH-V1-TRANSPORT";
/// The check bytes of the card.
pub const LABEL_CARD_CHECK: &[u8] = b"MONOLITH-V1-CARD-CHECK";
/// The key of the fetch request's MAC.
pub const LABEL_FETCH_MAC: &[u8] = b"MONOLITH-V1-FETCH-MAC";
/// The base key of fetch answers.
pub const LABEL_FETCH_SEAL: &[u8] = b"MONOLITH-V1-FETCH-SEAL";
/// The key of one fetch answer.
pub const LABEL_FETCH_RESPONSE: &[u8] = b"MONOLITH-V1-FETCH-RESPONSE";
/// The HKDF salt that expands a recovery kit's secret into the seeds of
/// its rotation keys.
pub const LABEL_KIT_SEED: &[u8] = b"MONOLITH-V1-KIT-SEED";
/// The check bytes of a recovery kit.
pub const LABEL_KIT_CHECK: &[u8] = b"MONOLITH-V1-KIT-CHECK";
/// The PSK of the XXpsk0 alternative (not adopted; `THREAT_MODEL.md` section 8).
pub const LABEL_CARD_PSK: &[u8] = b"MONOLITH-V1-CARD-PSK";

/// Every label, with the composite's last.
pub const LABELS: &[&[u8]] = &[
    LABEL_SESSION,
    LABEL_KEY_EVENT,
    LABEL_EVENT_DIGEST,
    LABEL_NEXT_KEYS,
    LABEL_CREDENTIAL,
    LABEL_TRANSPORT,
    LABEL_CARD_CHECK,
    LABEL_FETCH_MAC,
    LABEL_FETCH_SEAL,
    LABEL_FETCH_RESPONSE,
    LABEL_KIT_SEED,
    LABEL_KIT_CHECK,
    LABEL_CARD_PSK,
    COMPOSITE_LABEL,
];

const COMPOSITE_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
/// The label of `id-MLDSA65-Ed25519-SHA512` (OID 1.3.6.1.5.5.7.6.48),
/// RFC 10073 section 7. The pair, the label and the construction are the
/// RFC's; Monolith adds nothing to them.
pub const COMPOSITE_LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
pub(crate) const CTX_EVENT: &[u8] = b"key-event";
pub(crate) const CTX_CREDENTIAL: &[u8] = b"credential";

const ED_LEN: usize = 32;
const PQ_LEN: usize = 1952;
const ED_SIG: usize = 64;
const PQ_SIG: usize = 3309;
/// Length of a composite public key: ML-DSA-65 then Ed25519.
pub const COMPOSITE_PK_LEN: usize = PQ_LEN + ED_LEN;
/// Length of a composite signature: ML-DSA-65 then Ed25519.
pub const COMPOSITE_SIG_LEN: usize = PQ_SIG + ED_SIG;
const DH_PK: usize = 32;
const KEM_PK: usize = 1568;

pub(crate) fn h(label: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut d = Sha256::new();
    d.update((label.len() as u16).to_be_bytes());
    d.update(label);
    for p in parts {
        d.update(p);
    }
    d.finalize().into()
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key).unwrap();
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

/// Errors of the model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HybridError {
    /// Bytes of the wrong length or layout.
    Encoding,
    /// A signature that does not verify.
    Signature,
    /// A key event log that is not a valid chain.
    Chain,
    /// A log or credential of another identity, or a card it does not
    /// match.
    Mismatch,
    /// The identity was abandoned.
    Abandoned,
    /// Check bytes that are wrong (a typing error).
    Check,
    /// A recovery kit that is not the one the head of the log committed to.
    Kit,
    /// Two valid histories of the identity were seen.
    Duplicity,
    /// The peer gave no answer.
    Refused,
}

// ------------------------------------------------------------ authority

/// The public authority keys of a key state: a composite public key of
/// RFC 10073.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityPublic {
    /// ML-DSA-65.
    pub pq: Vec<u8>,
    /// Ed25519.
    pub ed: Vec<u8>,
}

impl AuthorityPublic {
    /// The composite public key of RFC 10073 section 4.1: ML-DSA-65, then
    /// Ed25519.
    pub fn encode(&self) -> Vec<u8> {
        [self.pq.as_slice(), self.ed.as_slice()].concat()
    }

    /// Decodes exactly one composite public key.
    pub fn decode(b: &[u8]) -> Result<Self, HybridError> {
        if b.len() != COMPOSITE_PK_LEN {
            return Err(HybridError::Encoding);
        }
        let (pq, ed) = b.split_at(PQ_LEN);
        Ok(Self {
            pq: pq.to_vec(),
            ed: ed.to_vec(),
        })
    }

    /// The commitment a previous state makes to these keys.
    pub fn commitment(&self) -> [u8; 32] {
        h(LABEL_NEXT_KEYS, &[&[SUITE], &self.encode()])
    }

    /// Whether these are no keys: all zero, as the authority keys of an
    /// abandonment and the rotation keys of an inception are.
    pub fn is_none(&self) -> bool {
        self.pq.iter().chain(&self.ed).all(|&b| b == 0)
    }
}

/// An authority key pair: ML-DSA-65 and Ed25519, made for the composite and
/// never used alone.
#[derive(Clone)]
pub struct Authority {
    pq: SigKeypair,
    ed: SigKeypair,
}

/// M' of RFC 10073 section 3.2: the prefix, the label, the length of the
/// context in one byte, the context and SHA-512 of the message.
pub fn composite_message(ctx: &[u8], msg: &[u8]) -> Vec<u8> {
    assert!(ctx.len() <= 255);
    let mut m = COMPOSITE_PREFIX.to_vec();
    m.extend_from_slice(COMPOSITE_LABEL);
    m.push(ctx.len() as u8);
    m.extend_from_slice(ctx);
    m.extend_from_slice(&Sha512::digest(msg));
    m
}

impl Authority {
    /// Fresh keys.
    pub fn generate() -> Self {
        Self {
            pq: SigKeypair::generate(SigAlg::MlDsa65),
            ed: SigKeypair::generate(SigAlg::Ed25519),
        }
    }

    /// The keys of a private key in the format of RFC 10073 section 4.2:
    /// the 32-byte ML-DSA-65 seed, then the 32-byte Ed25519 private key.
    pub fn from_private(sk: &[u8; 64]) -> Self {
        Self {
            pq: SigKeypair::from_seed(SigAlg::MlDsa65, sk[..32].try_into().unwrap()),
            ed: SigKeypair::from_seed(SigAlg::Ed25519, sk[32..].try_into().unwrap()),
        }
    }

    /// The public keys.
    pub fn public(&self) -> AuthorityPublic {
        AuthorityPublic {
            pq: self.pq.public.clone(),
            ed: self.ed.public.clone(),
        }
    }

    /// The composite signature of RFC 10073 section 3.2: ML-DSA-65 over M'
    /// with the label as its context, then Ed25519 over M'.
    pub fn sign(&self, ctx: &[u8], msg: &[u8]) -> Vec<u8> {
        let m = composite_message(ctx, msg);
        let mut sig = self.pq.sign(COMPOSITE_LABEL, &m);
        sig.extend(self.ed.sign_ed25519_raw(&m));
        sig
    }

    /// The same signature with the deterministic variant of ML-DSA, for
    /// test vectors only: the protocol signs hedged.
    pub fn sign_deterministic(&self, ctx: &[u8], msg: &[u8]) -> Vec<u8> {
        let m = composite_message(ctx, msg);
        let mut sig = self.pq.sign_mldsa65_deterministic(COMPOSITE_LABEL, &m);
        sig.extend(self.ed.sign_ed25519_raw(&m));
        sig
    }
}

/// Verifies a composite signature (RFC 10073 section 3.3): both
/// components, no other outcome.
pub fn composite_verify(public: &AuthorityPublic, ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if sig.len() != COMPOSITE_SIG_LEN || ctx.len() > 255 {
        return false;
    }
    let m = composite_message(ctx, msg);
    let (pq_sig, ed_sig) = sig.split_at(PQ_SIG);
    prims::verify(SigAlg::MlDsa65, &public.pq, COMPOSITE_LABEL, &m, pq_sig)
        && prims::verify_ed25519_raw(&public.ed, &m, ed_sig)
}

// ------------------------------------------------------------ key events

/// The two kinds of establishment event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    /// The first event; its digest is the identity.
    Inception = 0,
    /// The event that leaves a key state: a rotation, or an abandonment.
    Rotation = 1,
}

/// One key event (`docs/PROTOCOL.md` section 16.1). Two families of keys,
/// never mixed: the authority keys of a key state sign its credentials, and
/// in the inception the inception; the rotation keys of a kit sign the one
/// event that leaves the state, which reveals them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyEvent {
    /// Kind.
    pub kind: EventKind,
    /// The identity (all zero in the inception, which defines it).
    pub identity: [u8; 32],
    /// Sequence number: 0 for the inception.
    pub sn: u64,
    /// Digest of the previous event (all zero for the inception).
    pub prev: [u8; 32],
    /// A_i, the authority keys of the state this event makes, from the
    /// random source. All zero in an abandonment.
    pub keys: AuthorityPublic,
    /// R_{i-1}, the rotation keys the previous event committed to,
    /// revealed: they sign this event. All zero in the inception.
    pub rotation: AuthorityPublic,
    /// Commitment to the rotation keys of the next kit; all zero abandons
    /// the identity.
    pub next: [u8; 32],
    /// Composite signature: by `keys` in the inception, by `rotation` in
    /// every later event.
    pub sig: Vec<u8>,
}

/// Length of an encoded key event: kind, identity, sequence number,
/// previous digest, authority keys, revealed rotation keys, commitment,
/// signature.
pub const EVENT_LEN: usize =
    1 + 32 + 8 + 32 + COMPOSITE_PK_LEN + COMPOSITE_PK_LEN + 32 + COMPOSITE_SIG_LEN;

/// The composite key of all zero bytes: no keys.
pub fn no_keys() -> AuthorityPublic {
    AuthorityPublic {
        pq: vec![0; PQ_LEN],
        ed: vec![0; ED_LEN],
    }
}

/// Whether two composite keys share a component.
pub fn shares_component(a: &AuthorityPublic, b: &AuthorityPublic) -> bool {
    a.pq == b.pq || a.ed == b.ed
}

impl KeyEvent {
    fn body(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(EVENT_LEN);
        b.push(self.kind as u8);
        b.extend_from_slice(&self.identity);
        b.extend_from_slice(&self.sn.to_be_bytes());
        b.extend_from_slice(&self.prev);
        b.extend(self.keys.encode());
        b.extend(self.rotation.encode());
        b.extend_from_slice(&self.next);
        b
    }

    /// What the keys sign: a label, the suite and the fixed-length body.
    pub fn signed_bytes(&self) -> Vec<u8> {
        let mut s = LABEL_KEY_EVENT.to_vec();
        s.push(SUITE);
        s.extend(self.body());
        s
    }

    /// The digest of the event. It covers the signed bytes and not the
    /// signature: the composite signature is not strongly unforgeable, so
    /// nothing may be identified by signature bytes.
    pub fn digest(&self) -> [u8; 32] {
        h(LABEL_EVENT_DIGEST, &[&self.signed_bytes()])
    }

    /// The canonical encoding: body then signature, fixed length.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = self.body();
        e.extend_from_slice(&self.sig);
        e
    }

    /// Decodes exactly one event.
    pub fn decode(b: &[u8]) -> Result<Self, HybridError> {
        if b.len() != EVENT_LEN {
            return Err(HybridError::Encoding);
        }
        let kind = match b[0] {
            0 => EventKind::Inception,
            1 => EventKind::Rotation,
            _ => return Err(HybridError::Encoding),
        };
        let mut at = 1;
        let mut take = |n: usize| {
            let s = &b[at..at + n];
            at += n;
            s.to_vec()
        };
        Ok(Self {
            kind,
            identity: take(32).try_into().unwrap(),
            sn: u64::from_be_bytes(take(8).try_into().unwrap()),
            prev: take(32).try_into().unwrap(),
            keys: AuthorityPublic::decode(&take(COMPOSITE_PK_LEN))?,
            rotation: AuthorityPublic::decode(&take(COMPOSITE_PK_LEN))?,
            next: take(32).try_into().unwrap(),
            sig: take(COMPOSITE_SIG_LEN),
        })
    }

    /// Signs the event with `signer`, whoever that is.
    pub fn sign_with(&mut self, signer: &Authority) {
        self.sig = signer.sign(CTX_EVENT, &self.signed_bytes());
    }

    /// The keys that must sign the event: the authority keys of the
    /// inception, the revealed rotation keys of any later event.
    pub fn signer(&self) -> &AuthorityPublic {
        match self.kind {
            EventKind::Inception => &self.keys,
            EventKind::Rotation => &self.rotation,
        }
    }

    fn signature_verifies(&self) -> bool {
        composite_verify(self.signer(), CTX_EVENT, &self.signed_bytes(), &self.sig)
    }

    /// Whether this event leaves a state with authority keys `keys_before`
    /// and commitment `next_before` as section 16.2 says: signed by the
    /// rotation keys that state committed to, with the keys kept apart.
    /// The checks need only the event and the state it leaves.
    fn authorized(
        &self,
        keys_before: &AuthorityPublic,
        next_before: &[u8; 32],
    ) -> Result<(), HybridError> {
        if self.kind != EventKind::Rotation || self.rotation.commitment() != *next_before {
            return Err(HybridError::Chain);
        }
        // The rotation keys are not the authority keys of the state they
        // leave, and a kit is used once.
        if shares_component(&self.rotation, keys_before) || self.rotation.commitment() == self.next
        {
            return Err(HybridError::Chain);
        }
        let abandons = self.next == [0; 32];
        if abandons != self.keys.is_none() {
            return Err(HybridError::Chain);
        }
        // New authority keys are neither rotation keys nor the authority
        // keys of the state left, and never the next rotation keys.
        if !abandons
            && (shares_component(&self.keys, &self.rotation)
                || shares_component(&self.keys, keys_before)
                || self.keys.commitment() == self.next)
        {
            return Err(HybridError::Chain);
        }
        if !self.signature_verifies() {
            return Err(HybridError::Signature);
        }
        Ok(())
    }
}

/// What the rules of pages need of a key event (`docs/PROTOCOL.md`
/// section 17): its place in the chain, its encoding, and which keys must
/// sign it. The protocol has one format, `KeyEvent`. The lab keeps a
/// second, `option_a::KeyEvent`, the format that P15 replaced, and checks
/// it with the same page, follow and fetch code.
pub trait LogEvent: Clone + std::fmt::Debug + PartialEq + Eq {
    /// Length of an encoded event.
    const LEN: usize;
    /// Sequence number.
    fn sn(&self) -> u64;
    /// Digest of the previous event.
    fn prev(&self) -> [u8; 32];
    /// The digest of the event, which does not cover its signature.
    fn digest(&self) -> [u8; 32];
    /// The canonical encoding.
    fn encode(&self) -> Vec<u8>;
    /// Decodes exactly one event.
    fn decode(b: &[u8]) -> Result<Self, HybridError>;
    /// The state after this event as an inception.
    fn incept(&self) -> Result<KeyState, HybridError>;
    /// The state after this event follows `state`.
    fn follow(&self, state: &KeyState) -> Result<KeyState, HybridError>;
    /// Whether the signature verifies with the keys that must sign it.
    fn signature_verifies(&self) -> bool;
    /// Whether this event, at the sequence number after `before`, is one
    /// that the keys `before` committed to signed for `identity`: a second
    /// history when it is not the held event (section 17.2, rule 4).
    fn second_after(&self, identity: &[u8; 32], before: &Self) -> bool;
}

impl LogEvent for KeyEvent {
    const LEN: usize = EVENT_LEN;

    fn sn(&self) -> u64 {
        self.sn
    }

    fn prev(&self) -> [u8; 32] {
        self.prev
    }

    fn digest(&self) -> [u8; 32] {
        KeyEvent::digest(self)
    }

    fn encode(&self) -> Vec<u8> {
        KeyEvent::encode(self)
    }

    fn decode(b: &[u8]) -> Result<Self, HybridError> {
        KeyEvent::decode(b)
    }

    fn incept(&self) -> Result<KeyState, HybridError> {
        KeyState::incept(self)
    }

    fn follow(&self, state: &KeyState) -> Result<KeyState, HybridError> {
        state.apply(self)
    }

    fn signature_verifies(&self) -> bool {
        KeyEvent::signature_verifies(self)
    }

    fn second_after(&self, identity: &[u8; 32], before: &Self) -> bool {
        self.identity == *identity && self.authorized(&before.keys, &before.next).is_ok()
    }
}

/// What a verifier holds of an identity after a valid log: a fixed-size
/// state, whatever the length of the log. Verifying the next event needs
/// nothing else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyState {
    /// The identity: the digest of the inception.
    pub identity: [u8; 32],
    /// Sequence number of the last event.
    pub sn: u64,
    /// Digest of the last event.
    pub head: [u8; 32],
    /// The authority keys of the head, which sign its credentials.
    pub keys: AuthorityPublic,
    /// The commitment to the rotation keys of the next kit (all zero once
    /// abandoned).
    pub next: [u8; 32],
}

impl KeyState {
    /// The state after an inception: sequence number 0, a zero identity,
    /// previous digest and rotation keys, authority keys that are not the
    /// keys it commits to, a commitment that is not zero (ADR 0020: an
    /// identity is not born abandoned), signed by those authority keys.
    pub fn incept(ev: &KeyEvent) -> Result<Self, HybridError> {
        if ev.kind != EventKind::Inception
            || ev.sn != 0
            || ev.identity != [0; 32]
            || ev.prev != [0; 32]
            || !ev.rotation.is_none()
            || ev.keys.is_none()
            || ev.next == [0; 32]
            || ev.keys.commitment() == ev.next
        {
            return Err(HybridError::Chain);
        }
        if !ev.signature_verifies() {
            return Err(HybridError::Signature);
        }
        let d = ev.digest();
        Ok(Self {
            identity: d,
            sn: 0,
            head: d,
            keys: ev.keys.clone(),
            next: ev.next,
        })
    }

    /// The state after one more event: a rotation that names the identity,
    /// follows the head by number and digest, reveals the rotation keys the
    /// head committed to and is signed by them, with the keys kept apart.
    /// The authority keys play no part, so a thief of them, current or
    /// past, signs no event. Nothing follows an abandonment.
    pub fn apply(&self, ev: &KeyEvent) -> Result<Self, HybridError> {
        if self.abandoned() {
            return Err(HybridError::Abandoned);
        }
        if ev.identity != self.identity
            || Some(ev.sn) != self.sn.checked_add(1)
            || ev.prev != self.head
        {
            return Err(HybridError::Chain);
        }
        ev.authorized(&self.keys, &self.next)?;
        Ok(Self {
            identity: self.identity,
            sn: ev.sn,
            head: ev.digest(),
            keys: ev.keys.clone(),
            next: ev.next,
        })
    }

    /// The number of events up to the head.
    pub fn count(&self) -> u64 {
        self.sn + 1
    }

    /// Whether the identity was abandoned.
    pub fn abandoned(&self) -> bool {
        self.next == [0; 32]
    }
}

/// Verifies a whole log from its inception, one event at a time. The log
/// has no length bound; what bounds the work is the page and the
/// connection (`LogPage`, `Follow`).
pub fn verify_log(events: &[KeyEvent]) -> Result<KeyState, HybridError> {
    verify_chain(events)
}

/// `verify_log` for any event format.
pub fn verify_chain<E: LogEvent>(events: &[E]) -> Result<KeyState, HybridError> {
    let (first, rest) = events.split_first().ok_or(HybridError::Chain)?;
    rest.iter().try_fold(first.incept()?, |s, ev| ev.follow(&s))
}

// ------------------------------------------------------------ recovery kit

/// Length of an encoded recovery kit (its QR code).
pub const KIT_LEN: usize = 1 + 32 + 8 + 32 + 32 + 4;
/// Length of the typed form of a kit: the secret and the check bytes in
/// base32.
pub const KIT_TEXT_LEN: usize = 58;

/// The offline recovery kit: the secret from which the rotation keys are
/// derived, and which event committed to them. Only the kit holds the
/// rotation keys; the device and its backups never do once the user has
/// confirmed the kit. Rotation keys sign one event and never a credential.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryKit {
    /// The identity.
    pub identity: [u8; 32],
    /// Sequence number of the event that committed to the kit's keys.
    pub sn: u64,
    /// Digest of that event.
    pub event: [u8; 32],
    secret: [u8; 32],
}

impl std::fmt::Debug for RecoveryKit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryKit")
            .field("sn", &self.sn)
            .finish_non_exhaustive()
    }
}

/// The rotation keys of a kit secret: HKDF-SHA256 with the label as salt
/// expands it into one seed per component (RFC 10073 section 3.1.1 allows a
/// seed expanded into the seeds of both components).
pub(crate) fn kit_authority(secret: &[u8; 32]) -> Authority {
    let prk = hmac(LABEL_KIT_SEED, &[secret]);
    let pq = hmac(&prk, &[b"ML-DSA-65", &[1]]);
    let ed = hmac(&prk, &[b"Ed25519", &[1]]);
    let a = Authority {
        pq: SigKeypair::from_seed(SigAlg::MlDsa65, pq),
        ed: SigKeypair::from_seed(SigAlg::Ed25519, ed),
    };
    // Like every key pair of the lab, known to the compromise oracle: a
    // broken family gives the secret of any public key the adversary sees.
    crate::oracle::register(crate::oracle::Family::MlDsa, &a.pq.public, &pq);
    crate::oracle::register(crate::oracle::Family::Ed25519, &a.ed.public, &ed);
    a
}

fn kit_check(identity: &[u8; 32], secret: &[u8; 32]) -> [u8; 4] {
    h(LABEL_KIT_CHECK, &[identity, secret])[..4]
        .try_into()
        .unwrap()
}

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn base32_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.bytes() {
        if c == b' ' || c == b'-' {
            continue;
        }
        let v = B32.iter().position(|&x| x == c.to_ascii_uppercase())? as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    (acc == 0).then_some(out)
}

impl RecoveryKit {
    /// The kit of a known secret for the event that committed to its keys.
    pub fn new(identity: [u8; 32], sn: u64, event: [u8; 32], secret: [u8; 32]) -> Self {
        Self {
            identity,
            sn,
            event,
            secret,
        }
    }

    /// The rotation keys.
    pub fn authority(&self) -> Authority {
        kit_authority(&self.secret)
    }

    /// The QR code: version, identity, sequence number and digest of the
    /// committing event, secret, check bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut b = vec![KIT_VERSION];
        b.extend_from_slice(&self.identity);
        b.extend_from_slice(&self.sn.to_be_bytes());
        b.extend_from_slice(&self.event);
        b.extend_from_slice(&self.secret);
        b.extend_from_slice(&kit_check(&self.identity, &self.secret));
        b
    }

    /// Decodes a scanned kit.
    pub fn decode(b: &[u8]) -> Result<Self, HybridError> {
        if b.len() != KIT_LEN || b[0] != KIT_VERSION {
            return Err(HybridError::Encoding);
        }
        let identity: [u8; 32] = b[1..33].try_into().unwrap();
        let secret: [u8; 32] = b[73..105].try_into().unwrap();
        if kit_check(&identity, &secret) != b[105..] {
            return Err(HybridError::Check);
        }
        Ok(Self::new(
            identity,
            u64::from_be_bytes(b[33..41].try_into().unwrap()),
            b[41..73].try_into().unwrap(),
            secret,
        ))
    }

    /// The typed form: the secret and 4 check bytes bound to the identity,
    /// in base32, 58 characters.
    pub fn text(&self) -> String {
        crate::card::base32(&[&self.secret[..], &kit_check(&self.identity, &self.secret)].concat())
    }

    /// Reads a typed kit for the state the log says it belongs to. Spaces,
    /// hyphens and lower case are accepted.
    pub fn from_text(
        identity: [u8; 32],
        sn: u64,
        event: [u8; 32],
        text: &str,
    ) -> Result<Self, HybridError> {
        let b = base32_decode(text).ok_or(HybridError::Encoding)?;
        if b.len() != 36 {
            return Err(HybridError::Encoding);
        }
        let secret: [u8; 32] = b[..32].try_into().unwrap();
        if kit_check(&identity, &secret) != b[32..] {
            return Err(HybridError::Check);
        }
        Ok(Self::new(identity, sn, event, secret))
    }
}

// ------------------------------------------------------------ controller

/// What a backup of the device holds: the log and the current authority
/// keys, never a kit or rotation keys.
#[derive(Clone)]
pub struct Backup {
    /// The log.
    pub log: Vec<KeyEvent>,
    current: Authority,
}

/// The controller of an identity, on its device: its log, its current
/// authority keys and, only until the user confirms the kit, the kit.
#[derive(Clone)]
pub struct Controller {
    /// The log.
    pub log: Vec<KeyEvent>,
    state: KeyState,
    current: Authority,
    pending: Option<RecoveryKit>,
}

impl Controller {
    /// A new identity: fresh authority keys, which sign the inception, and
    /// a fresh kit, whose rotation keys the inception commits to and which
    /// waits on the device until the user confirms it.
    pub fn incept() -> Self {
        let current = Authority::generate();
        let secret: [u8; 32] = prims::random();
        let mut ev = KeyEvent {
            kind: EventKind::Inception,
            identity: [0; 32],
            sn: 0,
            prev: [0; 32],
            keys: current.public(),
            rotation: no_keys(),
            next: kit_authority(&secret).public().commitment(),
            sig: Vec::new(),
        };
        ev.sign_with(&current);
        let state = KeyState::incept(&ev).expect("a fresh inception is valid");
        let identity = state.identity;
        Self {
            log: vec![ev],
            state,
            current,
            pending: Some(RecoveryKit::new(identity, 0, identity, secret)),
        }
    }

    /// The identity.
    pub fn identity(&self) -> [u8; 32] {
        self.state.identity
    }

    /// The current key state as a verifier sees it.
    pub fn state(&self) -> &KeyState {
        &self.state
    }

    fn push(&mut self, ev: KeyEvent) {
        self.state = self
            .state
            .apply(&ev)
            .expect("a controller's own event is valid");
        self.log.push(ev);
    }

    /// The current authority keys.
    pub fn current(&self) -> &Authority {
        &self.current
    }

    /// The kit to print, while it is not confirmed.
    pub fn kit(&self) -> Option<&RecoveryKit> {
        self.pending.as_ref()
    }

    /// Whether the device holds rotation keys (only between the making of a
    /// kit and its confirmation).
    pub fn holds_rotation_keys(&self) -> bool {
        self.pending.is_some()
    }

    /// The user types back (or scans) the kit; if it gives the rotation
    /// keys the head committed to, the device erases its copy.
    pub fn confirm_kit(&mut self, typed: &RecoveryKit) -> Result<(), HybridError> {
        let pending = self.pending.as_ref().ok_or(HybridError::Kit)?;
        if typed != pending {
            return Err(HybridError::Kit);
        }
        self.check_kit(typed)?;
        self.pending = None;
        Ok(())
    }

    /// The user declines the kit: the device erases it all the same. The
    /// identity can then never rotate, recover or be abandoned.
    pub fn skip_kit(&mut self) {
        self.pending = None;
    }

    /// A backup: the log and the current authority keys.
    pub fn backup(&self) -> Backup {
        Backup {
            log: self.log.clone(),
            current: self.current().clone(),
        }
    }

    /// A device restored from a backup.
    pub fn restore(b: &Backup) -> Self {
        Self {
            log: b.log.clone(),
            state: verify_log(&b.log).expect("a backup's log is valid"),
            current: b.current.clone(),
            pending: None,
        }
    }

    /// The rotation keys of a kit, if it is the kit the head committed to.
    fn check_kit(&self, kit: &RecoveryKit) -> Result<Authority, HybridError> {
        let state = &self.state;
        if state.abandoned() {
            return Err(HybridError::Abandoned);
        }
        let rotation = kit.authority();
        if kit.identity != state.identity
            || kit.sn != state.sn
            || kit.event != state.head
            || rotation.public().commitment() != state.next
        {
            return Err(HybridError::Kit);
        }
        Ok(rotation)
    }

    /// The event at the head's next sequence number that `rotation` signs,
    /// revealing its keys, stating `keys` (None: an abandonment) and
    /// committing to `then` (None: to nothing). Does not change the
    /// controller.
    pub fn transition(
        &self,
        rotation: &Authority,
        keys: Option<&AuthorityPublic>,
        then: Option<&AuthorityPublic>,
    ) -> KeyEvent {
        let mut ev = KeyEvent {
            kind: EventKind::Rotation,
            identity: self.state.identity,
            sn: self.state.sn + 1,
            prev: self.state.head,
            keys: keys.cloned().unwrap_or_else(no_keys),
            rotation: rotation.public(),
            next: then.map_or([0; 32], AuthorityPublic::commitment),
            sig: Vec::new(),
        };
        ev.sign_with(rotation);
        ev
    }

    /// The event that `rotation` signs to leave the head: new authority
    /// keys from the random source and a commitment to `then`, or, with
    /// None, an abandonment. Does not change the controller.
    pub fn rotation_event(&self, rotation: &Authority, then: Option<&Authority>) -> KeyEvent {
        match then {
            Some(t) => self.transition(
                rotation,
                Some(&Authority::generate().public()),
                Some(&t.public()),
            ),
            None => self.transition(rotation, None, None),
        }
    }

    /// Rotates with the kit: its rotation keys sign the event that reveals
    /// them; the new authority keys come from the random source, not from
    /// any kit; a new kit is made and waits for confirmation. The used
    /// sheet must be destroyed: its keys sign no credential, but they can
    /// sign a second event at the state they made.
    pub fn rotate(&mut self, kit: &RecoveryKit) -> Result<(), HybridError> {
        let rotation = self.check_kit(kit)?;
        let current = Authority::generate();
        let secret: [u8; 32] = prims::random();
        let ev = self.transition(
            &rotation,
            Some(&current.public()),
            Some(&kit_authority(&secret).public()),
        );
        let (sn, d) = (ev.sn, ev.digest());
        self.push(ev);
        self.current = current;
        self.pending = Some(RecoveryKit::new(self.identity(), sn, d, secret));
        Ok(())
    }

    /// Abandons the identity with the kit: its rotation keys sign an event
    /// with no authority keys and no commitment. The last authority keys
    /// stay, and sign nothing more.
    pub fn abandon(&mut self, kit: &RecoveryKit) -> Result<(), HybridError> {
        let rotation = self.check_kit(kit)?;
        let ev = self.transition(&rotation, None, None);
        self.push(ev);
        self.pending = None;
        Ok(())
    }

    /// Recovery after the loss or theft of the device
    /// (`docs/PROTOCOL.md` section 19.3): a backup of any age, the log the
    /// contacts gave, which must extend the backup's, and the kit the head
    /// committed to. The kit rotates at once to new authority keys, so
    /// whatever a thief or an old backup holds of earlier authority keys
    /// stops being the head's.
    pub fn recover(
        backup: &Backup,
        log: Vec<KeyEvent>,
        kit: &RecoveryKit,
    ) -> Result<Self, HybridError> {
        let state = verify_log(&log)?;
        if log.len() < backup.log.len() || log[..backup.log.len()] != backup.log[..] {
            return Err(HybridError::Mismatch);
        }
        let mut c = Self {
            log,
            state,
            current: backup.current.clone(),
            pending: None,
        };
        c.rotate(kit)?;
        Ok(c)
    }

    /// A credential under the head, signed by the current authority keys.
    pub fn credential(
        &self,
        transport: &TransportPair,
        epoch: u64,
        endpoint: [u8; 32],
    ) -> Credential {
        Credential::issue(self, transport, epoch, endpoint)
    }
}

// ------------------------------------------------------------ log pages

/// The header of a page: suite, the sender's log length, the event count.
pub const PAGE_HEADER_LEN: usize = 1 + 8 + 1;
/// The largest page.
pub const MAX_PAGE_LEN: usize = PAGE_HEADER_LEN + MAX_PAGE_EVENTS * EVENT_LEN;

/// The most events an EndpointUpdate carries with the credential
/// (`docs/PROTOCOL.md` section 8.8): eight events and a credential exceed
/// the largest message body, seven do not.
pub const MAX_UPDATE_EVENTS: usize = 7;

/// The largest message body (`docs/PROTOCOL.md` section 5.1) for P = 1024
/// and T = 16.
pub const MAX_MESSAGE_BODY_LEN: usize = 64508;

/// The body of an EndpointUpdate: the credential, then the page of the
/// sender's last `MAX_UPDATE_EVENTS` events.
pub fn endpoint_update(c: &Credential, log: &[KeyEvent]) -> Vec<u8> {
    let from = log.len().saturating_sub(MAX_UPDATE_EVENTS);
    let page = LogPage {
        count: log.len() as u64,
        events: log[from..].to_vec(),
    };
    [c.encode(), page.encode()].concat()
}

/// A page of a log: at most `MAX_PAGE_EVENTS` consecutive events, and how
/// many events the sender's log has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogPage<E = KeyEvent> {
    /// The number of events of the sender's log.
    pub count: u64,
    /// Consecutive events.
    pub events: Vec<E>,
}

/// Length of a page of `n` events of the format `E`.
pub const fn page_len<E: LogEvent>(n: usize) -> usize {
    PAGE_HEADER_LEN + n * E::LEN
}

impl LogPage {
    /// Decodes exactly one page of the protocol's events.
    pub fn decode(b: &[u8]) -> Result<Self, HybridError> {
        Self::read(b)
    }
}

impl<E: LogEvent> LogPage<E> {
    /// The page of `log` that starts at `from` (at the last event if `from`
    /// is past it).
    pub fn of(log: &[E], from: u64) -> Self {
        let from = usize::try_from(from)
            .unwrap_or(usize::MAX)
            .min(log.len() - 1);
        Self {
            count: log.len() as u64,
            events: log[from..(from + MAX_PAGE_EVENTS).min(log.len())].to_vec(),
        }
    }

    /// Sequence number of the first event.
    pub fn from(&self) -> u64 {
        self.events[0].sn()
    }

    /// Whether this is the page of a log of `count` events at `from`: it
    /// starts at `from`, or at the last event if `from` is past it, and
    /// holds every event from there on, up to `MAX_PAGE_EVENTS`.
    pub fn is_page_at(&self, from: u64) -> bool {
        let Some(last) = self.count.checked_sub(1) else {
            return false;
        };
        let start = from.min(last);
        let n = (self.count - start).min(MAX_PAGE_EVENTS as u64);
        self.from() == start && self.events.len() as u64 == n
    }

    fn well_formed(&self) -> bool {
        !self.events.is_empty()
            && self.events.len() <= MAX_PAGE_EVENTS
            && self
                .events
                .windows(2)
                .all(|w| w[0].sn().checked_add(1) == Some(w[1].sn()))
            && self.events.last().unwrap().sn() < self.count
    }

    /// Encodes: suite, count, number of events, events.
    pub fn encode(&self) -> Vec<u8> {
        let mut b = vec![SUITE];
        b.extend_from_slice(&self.count.to_be_bytes());
        b.push(self.events.len() as u8);
        for e in &self.events {
            b.extend(e.encode());
        }
        b
    }

    /// Decodes exactly one page of events of the format `E`; its length is
    /// checked before anything else is read.
    pub fn read(b: &[u8]) -> Result<Self, HybridError> {
        if b.len() < PAGE_HEADER_LEN || b.len() > page_len::<E>(MAX_PAGE_EVENTS) || b[0] != SUITE {
            return Err(HybridError::Encoding);
        }
        let n = usize::from(b[9]);
        if n == 0 || n > MAX_PAGE_EVENTS || b.len() != page_len::<E>(n) {
            return Err(HybridError::Encoding);
        }
        let page = Self {
            count: u64::from_be_bytes(b[1..9].try_into().unwrap()),
            events: b[PAGE_HEADER_LEN..]
                .chunks(E::LEN)
                .map(E::decode)
                .collect::<Result<_, _>>()?,
        };
        if !page.well_formed() {
            return Err(HybridError::Encoding);
        }
        Ok(page)
    }
}

// ------------------------------------------------------------ what a contact holds

/// The result of offering a page to what a contact holds of the identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Accept {
    /// The page extends what was held.
    Updated,
    /// Nothing new.
    Unchanged,
    /// The sender's log is shorter than what is held: an older view, which
    /// changes nothing.
    Older,
    /// The page does not join what is held at a point the contact can
    /// check; ask again from this sequence number.
    Ask(u64),
    /// Two different valid events with one sequence number: evidence that
    /// the identity's keys were used twice. The record stays in conflict.
    Duplicity,
    /// Not a valid page of this identity.
    Invalid,
}

/// What a contact keeps of a remote identity: the state at the head, and
/// every event with its digest. Verifying a new event needs only the
/// state; the digests let a page be compared with what is held and a
/// second history be proven; the events let the contact give the identity
/// its own log back after a restore or a theft.
#[derive(Clone, Debug)]
pub struct Known<E = KeyEvent> {
    /// The verified state.
    pub state: KeyState,
    events: Vec<E>,
    digests: Vec<[u8; 32]>,
    /// Set once duplicity was seen; nothing is trusted until the user
    /// decides (first seen, never unseen).
    pub conflict: bool,
    /// The event of the second history that set the conflict, kept with
    /// the mark: with the held event at its sequence number, what the user
    /// is shown.
    pub evidence: Option<E>,
}

impl<E: LogEvent> Known<E> {
    /// Starts from a first page, which must start at the inception of the
    /// identity the card names.
    pub fn first(page: &LogPage<E>, identity: &[u8; 32]) -> Result<Self, HybridError> {
        if !page.well_formed() {
            return Err(HybridError::Encoding);
        }
        let mut state = page.events[0].incept()?;
        if state.identity != *identity {
            return Err(HybridError::Mismatch);
        }
        let mut digests = vec![state.head];
        for ev in &page.events[1..] {
            state = ev.follow(&state)?;
            digests.push(state.head);
        }
        Ok(Self {
            state,
            events: page.events.clone(),
            digests,
            conflict: false,
            evidence: None,
        })
    }

    /// The log held, inception first.
    pub fn log(&self) -> &[E] {
        &self.events
    }

    /// Whether the log held contains the event of this digest.
    pub fn contains(&self, digest: &[u8; 32]) -> bool {
        self.digests.contains(digest)
    }

    /// Offers a page. Every event of it is verified: events the contact
    /// holds are compared by digest and their signatures checked, new
    /// events are verified one by one from the state, and a different event
    /// at a held number is checked as a second history. The page is taken
    /// whole or not at all.
    pub fn offer(&mut self, page: &LogPage<E>) -> Accept {
        if self.conflict {
            return Accept::Duplicity;
        }
        if !page.well_formed() {
            return Accept::Invalid;
        }
        if page.from() > self.state.count() {
            // A gap: events between the head and the page are missing.
            return Accept::Ask(self.state.sn);
        }
        let back = |p: u64| p.saturating_sub(MAX_PAGE_EVENTS as u64 - 1);
        let mut state = self.state.clone();
        let mut added = Vec::new();
        let mut new_events = Vec::new();
        // The event of the page just before the current one, once checked.
        let mut before: Option<&E> = None;
        for ev in &page.events {
            let p = ev.sn();
            if p <= self.state.sn {
                let held = self.digests[p as usize];
                if ev.digest() == held {
                    if !ev.signature_verifies() {
                        return Accept::Invalid;
                    }
                    before = Some(ev);
                    continue;
                }
                if p == 0 {
                    return Accept::Invalid;
                }
                // A different event at a held number. The keys it must
                // carry are those the held event before it committed to.
                let held_before = &self.events[p as usize - 1];
                if ev.prev() != self.digests[p as usize - 1] {
                    // First in the page, it may come from a history that
                    // left this one earlier; otherwise the page is no chain.
                    return if before.is_none() {
                        Accept::Ask(back(p))
                    } else {
                        Accept::Invalid
                    };
                }
                if !ev.second_after(&self.state.identity, held_before) {
                    return Accept::Invalid;
                }
                self.conflict = true;
                self.evidence = Some(ev.clone());
                return Accept::Duplicity;
            }
            match ev.follow(&state) {
                Ok(s) => {
                    state = s;
                    added.push(state.head);
                    new_events.push(ev.clone());
                    before = Some(ev);
                }
                Err(_) if before.is_none() && ev.prev() != state.head => {
                    // A new event that does not follow the head, with
                    // nothing held in the page to check it against.
                    return Accept::Ask(self.state.sn);
                }
                Err(_) => return Accept::Invalid,
            }
        }
        if !added.is_empty() {
            self.state = state;
            self.digests.extend(added);
            self.events.extend(new_events);
            Accept::Updated
        } else if page.count < self.state.count() {
            Accept::Older
        } else {
            Accept::Unchanged
        }
    }

    /// Verifies a credential against what is held and against the card it
    /// came with. The card is the anchor: the log must be of the card's
    /// identity and contain the card's state; the credential must be
    /// signed by the keys of the head and be the card's credential or a
    /// newer one.
    pub fn verify_against(&self, card: &Card, c: &Credential) -> Result<(), HybridError> {
        if self.conflict {
            return Err(HybridError::Duplicity);
        }
        if self.state.identity != card.identity || !self.contains(&card.state) {
            return Err(HybridError::Mismatch);
        }
        if self.state.abandoned() {
            return Err(HybridError::Abandoned);
        }
        if c.identity != self.state.identity || c.state != self.state.head {
            return Err(HybridError::Mismatch);
        }
        if !composite_verify(&self.state.keys, CTX_CREDENTIAL, &c.signed_bytes(), &c.sig) {
            return Err(HybridError::Signature);
        }
        let same = c.state == card.state && c.epoch == card.epoch;
        if same
            && (transport_commitment(&c.dh, &c.kem) != card.transport
                || c.endpoint != card.endpoint)
        {
            return Err(HybridError::Mismatch);
        }
        if c.state == card.state && c.epoch < card.epoch {
            return Err(HybridError::Mismatch);
        }
        Ok(())
    }
}

/// The pages an initiator sends after message 4, whatever the responder
/// holds: its whole log from the inception, or its last
/// `MAX_EVENTS_PER_CONNECTION` events if it is longer, in pages of at most
/// `MAX_PAGE_EVENTS`. What is sent depends only on the initiator's own log,
/// so nothing in it answers to what the responder holds.
pub fn initiator_pages<E: LogEvent>(log: &[E]) -> Vec<LogPage<E>> {
    let from = log.len().saturating_sub(MAX_EVENTS_PER_CONNECTION);
    log[from..]
        .chunks(MAX_PAGE_EVENTS)
        .map(|events| LogPage {
            count: log.len() as u64,
            events: events.to_vec(),
        })
        .collect()
}

/// How many pages an initiator whose log has `count` events sends after
/// message 4. The responder reads and verifies all of them, even when it
/// already holds the whole log after the first: when it closes must not
/// depend on what it holds.
pub fn initiator_page_count(count: u64) -> usize {
    (count.min(MAX_EVENTS_PER_CONNECTION as u64) as usize).div_ceil(MAX_PAGE_EVENTS)
}

/// Where following a log stands after a page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Ask for the page that starts at `Follow::from`.
    More,
    /// The contact holds the sender's whole log.
    Done,
    /// This connection has given all it may; go on at the next one, from
    /// where this one stopped.
    OutOfBudget,
}

/// Following a log page by page within one budget, before admission or on
/// a confirmed session, and the progress to keep for the next one.
#[derive(Clone, Debug)]
pub struct Follow<E = KeyEvent> {
    identity: [u8; 32],
    known: Option<Known<E>>,
    from: u64,
    taken: usize,
    budget: usize,
}

impl<E: LogEvent> Follow<E> {
    /// Starts, before admission, from what is held (none at a first
    /// contact), with the budget of `MAX_EVENTS_PER_CONNECTION`.
    pub fn new(identity: [u8; 32], held: Option<Known<E>>) -> Result<Self, HybridError> {
        Self::with_budget(identity, held, MAX_EVENTS_PER_CONNECTION)
    }

    /// Starts on a confirmed session, from the log held of the contact,
    /// with the budget of `MAX_EVENTS_PER_SESSION`.
    pub fn in_session(identity: [u8; 32], held: Known<E>) -> Result<Self, HybridError> {
        Self::with_budget(identity, Some(held), MAX_EVENTS_PER_SESSION)
    }

    fn with_budget(
        identity: [u8; 32],
        held: Option<Known<E>>,
        budget: usize,
    ) -> Result<Self, HybridError> {
        if held.as_ref().is_some_and(|k| k.state.identity != identity) {
            return Err(HybridError::Mismatch);
        }
        let from = held.as_ref().map_or(0, |k| k.state.sn);
        Ok(Self {
            identity,
            known: held,
            from,
            taken: 0,
            budget,
        })
    }

    /// The sequence number to ask from next.
    pub fn from(&self) -> u64 {
        self.from
    }

    /// Takes the answer to a request: it must be the page at the sequence
    /// number asked (`Follow::from`), or it ends the connection.
    pub fn answer(&mut self, page: &LogPage<E>) -> Result<Step, HybridError> {
        if !page.is_page_at(self.from) {
            return Err(HybridError::Encoding);
        }
        self.page(page)
    }

    /// Takes one page.
    pub fn page(&mut self, page: &LogPage<E>) -> Result<Step, HybridError> {
        if self.taken + page.events.len() > self.budget {
            return Ok(Step::OutOfBudget);
        }
        self.taken += page.events.len();
        match &mut self.known {
            // A log that does not start here cannot be checked: ask for
            // its inception.
            None if page.from() != 0 => {
                self.from = 0;
                return Ok(Step::More);
            }
            None => self.known = Some(Known::first(page, &self.identity)?),
            Some(k) => match k.offer(page) {
                Accept::Updated | Accept::Unchanged | Accept::Older => {}
                Accept::Ask(n) => {
                    self.from = n;
                    return Ok(Step::More);
                }
                Accept::Duplicity => return Err(HybridError::Duplicity),
                Accept::Invalid => return Err(HybridError::Chain),
            },
        }
        let k = self.known.as_ref().unwrap();
        self.from = k.state.sn;
        Ok(if k.state.count() >= page.count {
            Step::Done
        } else {
            Step::More
        })
    }

    /// What is held so far.
    pub fn known(&self) -> Option<&Known<E>> {
        self.known.as_ref()
    }

    /// The progress to keep.
    pub fn into_known(self) -> Option<Known<E>> {
        self.known
    }
}

// ------------------------------------------------------------ credential, card

/// The transport keys of a credential.
#[derive(Clone)]
pub struct TransportPair {
    /// X25519.
    pub dh: DhKeypair,
    /// ML-KEM-1024.
    pub kem: KemKeypair,
}

impl TransportPair {
    /// Fresh keys.
    pub fn generate() -> Self {
        Self {
            dh: DhKeypair::generate(),
            kem: KemKeypair::generate(KemAlg::MlKem1024),
        }
    }
}

/// The commitment to a pair of transport public keys.
pub fn transport_commitment(dh: &[u8], kem: &[u8]) -> [u8; 32] {
    h(LABEL_TRANSPORT, &[&[SUITE], dh, kem])
}

/// A credential: the identity, under its key state, states its transport
/// keys, epoch and endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credential {
    /// The identity.
    pub identity: [u8; 32],
    /// The key state it is signed under (digest of the head event).
    pub state: [u8; 32],
    /// Epoch, as in the classical baseline.
    pub epoch: u64,
    /// X25519 transport key.
    pub dh: [u8; 32],
    /// ML-KEM-1024 transport key.
    pub kem: Vec<u8>,
    /// Onion service key (endpoint type 3).
    pub endpoint: [u8; 32],
    /// Composite signature by the authority keys of `state`.
    pub sig: Vec<u8>,
}

/// Length of an encoded credential.
pub const CREDENTIAL_LEN: usize = 32 + 32 + 8 + DH_PK + KEM_PK + 1 + 1 + 32 + COMPOSITE_SIG_LEN;

impl Credential {
    /// What the authority signs. The transport keys go in as their
    /// commitment, so the compact card can be checked against it.
    pub fn signed_bytes(&self) -> Vec<u8> {
        let mut s = LABEL_CREDENTIAL.to_vec();
        s.push(SUITE);
        s.extend_from_slice(&self.identity);
        s.extend_from_slice(&self.state);
        s.extend_from_slice(&self.epoch.to_be_bytes());
        s.extend_from_slice(&transport_commitment(&self.dh, &self.kem));
        s.extend_from_slice(&[3, 32]);
        s.extend_from_slice(&self.endpoint);
        s
    }

    /// Issues a credential under the controller's current state, signed
    /// by its current authority keys.
    pub fn issue(
        ctl: &Controller,
        transport: &TransportPair,
        epoch: u64,
        endpoint: [u8; 32],
    ) -> Self {
        Self::sign_by(
            ctl.identity(),
            ctl.state.head,
            ctl.current(),
            transport,
            epoch,
            endpoint,
        )
    }

    /// A credential of `identity` under the key state `state`, signed by
    /// `signer`, whoever that is.
    pub fn sign_by(
        identity: [u8; 32],
        state: [u8; 32],
        signer: &Authority,
        transport: &TransportPair,
        epoch: u64,
        endpoint: [u8; 32],
    ) -> Self {
        let mut c = Self {
            identity,
            state,
            epoch,
            dh: transport.dh.public,
            kem: transport.kem.public.clone(),
            endpoint,
            sig: Vec::new(),
        };
        c.sig = signer.sign(CTX_CREDENTIAL, &c.signed_bytes());
        c
    }

    /// The fixed-length encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Vec::with_capacity(CREDENTIAL_LEN);
        e.extend_from_slice(&self.identity);
        e.extend_from_slice(&self.state);
        e.extend_from_slice(&self.epoch.to_be_bytes());
        e.extend_from_slice(&self.dh);
        e.extend_from_slice(&self.kem);
        e.extend_from_slice(&[3, 32]);
        e.extend_from_slice(&self.endpoint);
        e.extend_from_slice(&self.sig);
        e
    }

    /// Decodes exactly one credential.
    pub fn decode(b: &[u8]) -> Result<Self, HybridError> {
        if b.len() != CREDENTIAL_LEN || b[32 + 32 + 8 + DH_PK + KEM_PK..][..2] != [3, 32] {
            return Err(HybridError::Encoding);
        }
        let mut at = 0;
        let mut take = |n: usize| {
            let s = b[at..at + n].to_vec();
            at += n;
            s
        };
        let identity = take(32).try_into().unwrap();
        let state = take(32).try_into().unwrap();
        let epoch = u64::from_be_bytes(take(8).try_into().unwrap());
        let dh = take(DH_PK).try_into().unwrap();
        let kem = take(KEM_PK);
        let _ = take(2);
        let endpoint = take(32).try_into().unwrap();
        let sig = take(COMPOSITE_SIG_LEN);
        Ok(Self {
            identity,
            state,
            epoch,
            dh,
            kem,
            endpoint,
            sig,
        })
    }
}

/// The compact card: commitments and routing, no signature. It is the
/// trust anchor a user hands over; everything in it is checked against the
/// log and the credential before use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Card {
    /// The identity (the fingerprint).
    pub identity: [u8; 32],
    /// The key state the card was made under.
    pub state: [u8; 32],
    /// The transport commitment.
    pub transport: [u8; 32],
    /// Epoch.
    pub epoch: u64,
    /// Onion service key.
    pub endpoint: [u8; 32],
    /// Invitation capability, if any (a request token, as in the classical baseline).
    pub capability: Option<[u8; 16]>,
}

/// Length of a compact card without and with a capability.
pub const CARD_LEN: [usize; 2] = [
    1 + 1 + 32 + 32 + 32 + 8 + 2 + 32 + 1 + 4,
    1 + 1 + 32 + 32 + 32 + 8 + 2 + 32 + 1 + 16 + 4,
];

impl Card {
    /// The card of a credential.
    pub fn of(c: &Credential, capability: Option<[u8; 16]>) -> Self {
        Self {
            identity: c.identity,
            state: c.state,
            transport: transport_commitment(&c.dh, &c.kem),
            epoch: c.epoch,
            endpoint: c.endpoint,
            capability,
        }
    }

    /// Binary form, with 4 check bytes at the end that catch typing errors
    /// (not attacks).
    pub fn encode(&self) -> Vec<u8> {
        let mut b = vec![CARD_VERSION, SUITE];
        b.extend_from_slice(&self.identity);
        b.extend_from_slice(&self.state);
        b.extend_from_slice(&self.transport);
        b.extend_from_slice(&self.epoch.to_be_bytes());
        b.extend_from_slice(&[3, 32]);
        b.extend_from_slice(&self.endpoint);
        b.push(u8::from(self.capability.is_some()));
        if let Some(cap) = self.capability {
            b.extend_from_slice(&cap);
        }
        let check = h(LABEL_CARD_CHECK, &[&b]);
        b.extend_from_slice(&check[..4]);
        b
    }

    /// Decodes exactly one card.
    pub fn decode(b: &[u8]) -> Result<Self, HybridError> {
        if !CARD_LEN.contains(&b.len())
            || b[0] != CARD_VERSION
            || b[1] != SUITE
            || b[106..108] != [3, 32]
        {
            return Err(HybridError::Encoding);
        }
        let (body, check) = b.split_at(b.len() - 4);
        if h(LABEL_CARD_CHECK, &[body])[..4] != *check {
            return Err(HybridError::Check);
        }
        let flags = body[140];
        let capability = match (flags, body.len()) {
            (0, 141) => None,
            (1, 157) => Some(body[141..157].try_into().unwrap()),
            _ => return Err(HybridError::Encoding),
        };
        Ok(Self {
            identity: body[2..34].try_into().unwrap(),
            state: body[34..66].try_into().unwrap(),
            transport: body[66..98].try_into().unwrap(),
            epoch: u64::from_be_bytes(body[98..106].try_into().unwrap()),
            endpoint: body[108..140].try_into().unwrap(),
            capability,
        })
    }
}

// ------------------------------------------------------------ handshake payloads

/// Message 3's payload: the initiator's card and credential, the same on a
/// first contact and on a reconnection. Message 4 carries nothing; the
/// initiator's log follows in pages (`initiator_pages`).
pub fn message3(card: &Card, c: &Credential) -> Vec<u8> {
    [card.encode(), c.encode()].concat()
}

/// Reads message 3's payload.
pub fn read_message3(b: &[u8]) -> Result<(Card, Credential), HybridError> {
    let card_len = b
        .len()
        .checked_sub(CREDENTIAL_LEN)
        .ok_or(HybridError::Encoding)?;
    if !CARD_LEN.contains(&card_len) {
        return Err(HybridError::Encoding);
    }
    let (card, c) = b.split_at(card_len);
    Ok((Card::decode(card)?, Credential::decode(c)?))
}

// ------------------------------------------------------------ fetch

/// The keys of the fetch exchange, from what only a holder of the card
/// knows together: the identity and the transport commitment.
fn fetch_keys(identity: &[u8; 32], transport: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    (
        h(LABEL_FETCH_MAC, &[identity, transport]),
        h(LABEL_FETCH_SEAL, &[identity, transport]),
    )
}

/// Length of a fetch request: a nonce, the sequence number to start from,
/// and a tag over both.
pub const FETCH_REQUEST_LEN: usize = 16 + 8 + 32;

/// A fetch request for the card, for the page that starts at `from`.
pub fn fetch_request(card: &Card, from: u64) -> Vec<u8> {
    fetch_request_with(card, from, prims::random())
}

/// A fetch request with a given nonce (test vectors).
pub fn fetch_request_with(card: &Card, from: u64, nonce: [u8; 16]) -> Vec<u8> {
    let (mac_key, _) = fetch_keys(&card.identity, &card.transport);
    let mut r = nonce.to_vec();
    r.extend_from_slice(&from.to_be_bytes());
    let tag = hmac(&mac_key, &[&r]);
    r.extend_from_slice(&tag);
    r
}

/// The responder side: answers a request only if it was made from one of
/// the credentials it accepts (the current one, and the one it retired
/// last), with the page asked for and the current credential, sealed under
/// a key of the credential the request was made from. Anything else gets
/// no answer.
pub fn answer_fetch<E: LogEvent>(
    request: &[u8],
    accepted: &[&Credential],
    log: &[E],
    current: &Credential,
) -> Option<Vec<u8>> {
    answer_fetch_with(request, accepted, log, current, prims::random())
}

/// An answer with a given salt (test vectors).
pub fn answer_fetch_with<E: LogEvent>(
    request: &[u8],
    accepted: &[&Credential],
    log: &[E],
    current: &Credential,
    salt: [u8; 16],
) -> Option<Vec<u8>> {
    if request.len() != FETCH_REQUEST_LEN {
        return None;
    }
    let (body, tag) = request.split_at(24);
    for c in accepted {
        let (mac_key, seal_key) = fetch_keys(&c.identity, &transport_commitment(&c.dh, &c.kem));
        let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&mac_key).unwrap();
        mac.update(body);
        if mac.verify_slice(tag).is_ok() {
            let from = u64::from_be_bytes(body[16..24].try_into().unwrap());
            let plain = [LogPage::of(log, from).encode(), current.encode()].concat();
            let mut out = salt.to_vec();
            out.extend(seal(
                &response_key(&seal_key, request, &salt),
                request,
                &plain,
            ));
            return Some(out);
        }
    }
    None
}

/// The key of one response: from the credential's sealing key, the
/// request (with its nonce) and 16 random bytes of the responder, so that
/// no key and nonce pair ever seals two plaintexts.
fn response_key(seal_key: &[u8; 32], request: &[u8], salt: &[u8; 16]) -> [u8; 32] {
    h(LABEL_FETCH_RESPONSE, &[seal_key, request, salt])
}

fn seal(key: &[u8; 32], request: &[u8], data: &[u8]) -> Vec<u8> {
    use chacha20poly1305::aead::{Aead, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
    let cipher = ChaCha20Poly1305::new(key.into());
    cipher
        .encrypt(
            &[0u8; 12].into(),
            Payload {
                msg: data,
                aad: request,
            },
        )
        .unwrap()
}

/// The largest fetch answer.
pub const MAX_FETCH_ANSWER_LEN: usize = fetch_answer_len::<KeyEvent>(MAX_PAGE_EVENTS);

/// Length of a fetch answer with a page of `n` events of the format `E`,
/// without the 4-byte length field: salt, sealed page and credential, tag.
pub const fn fetch_answer_len<E: LogEvent>(n: usize) -> usize {
    16 + page_len::<E>(n) + CREDENTIAL_LEN + 16
}

/// The initiator side: opens one answer (16 bytes of salt, then the sealed
/// page and credential). Verifying them is `Follow`'s and `Known`'s work.
pub fn open_fetch(
    card: &Card,
    request: &[u8],
    answer: &[u8],
) -> Result<(LogPage, Credential), HybridError> {
    open_fetch_of(card, request, answer)
}

/// `open_fetch` for any event format.
pub fn open_fetch_of<E: LogEvent>(
    card: &Card,
    request: &[u8],
    answer: &[u8],
) -> Result<(LogPage<E>, Credential), HybridError> {
    use chacha20poly1305::aead::{Aead, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
    if answer.len() < 16 + PAGE_HEADER_LEN + CREDENTIAL_LEN + 16
        || answer.len() > fetch_answer_len::<E>(MAX_PAGE_EVENTS)
    {
        return Err(HybridError::Encoding);
    }
    let (salt, sealed) = answer.split_at(16);
    let (_, seal_key) = fetch_keys(&card.identity, &card.transport);
    let key = response_key(&seal_key, request, salt.try_into().unwrap());
    let cipher = ChaCha20Poly1305::new(&key.into());
    let plain = cipher
        .decrypt(
            &[0u8; 12].into(),
            Payload {
                msg: sealed,
                aad: request,
            },
        )
        .map_err(|_| HybridError::Encoding)?;
    let (page, c) = plain.split_at(plain.len() - CREDENTIAL_LEN);
    Ok((LogPage::read(page)?, Credential::decode(c)?))
}

/// The outcome of a fetch on one connection.
#[derive(Clone, Debug)]
pub enum Fetched<E = KeyEvent> {
    /// The whole log and a credential verified against the card.
    Done(Known<E>, Credential),
    /// The connection's limit was reached; the progress to keep with the
    /// pending contact.
    Partial(Option<Known<E>>),
}

/// A whole fetch on one connection: pages from what is held (none at a
/// first contact) until the log is complete, then the credential checked
/// against the card. `ask` sends a request and returns the answer.
pub fn fetch(
    card: &Card,
    held: Option<Known>,
    ask: impl FnMut(&[u8]) -> Option<Vec<u8>>,
) -> Result<Fetched, HybridError> {
    fetch_of(card, held, ask)
}

/// `fetch` for any event format.
pub fn fetch_of<E: LogEvent>(
    card: &Card,
    held: Option<Known<E>>,
    mut ask: impl FnMut(&[u8]) -> Option<Vec<u8>>,
) -> Result<Fetched<E>, HybridError> {
    let mut follow = Follow::new(card.identity, held)?;
    loop {
        let request = fetch_request(card, follow.from());
        let answer = ask(&request).ok_or(HybridError::Refused)?;
        let (page, credential) = open_fetch_of(card, &request, &answer)?;
        match follow.page(&page)? {
            Step::More => {}
            Step::OutOfBudget => return Ok(Fetched::Partial(follow.into_known())),
            Step::Done => {
                let known = follow.into_known().unwrap();
                known.verify_against(card, &credential)?;
                return Ok(Fetched::Done(known, credential));
            }
        }
    }
}
