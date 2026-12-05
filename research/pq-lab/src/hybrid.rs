//! A model of Monolith Protocol v1, the hybrid protocol of `docs/hybrid/PROTOCOL.md`: hybrid
//! authority keys and the key event log of an identity, the signed
//! credential, the compact card, the bundle, and the fetch exchange that
//! delivers a bundle to a holder of the card.
//!
//! The model exists to test the rules of the specification (binding,
//! substitution, rollback, duplicity, pre-rotation) and to measure sizes.
//! It is not an implementation of the product and has no hardening.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha512};

use crate::prims::{self, DhKeypair, KemAlg, KemKeypair, SigAlg, SigKeypair};

/// The suite identifier of Monolith Protocol v1: X25519 + ML-KEM-1024 in the hybrid
/// XK, Ed25519 + ML-DSA-87 composite signatures, ChaCha20-Poly1305,
/// SHA-256.
pub const SUITE: u8 = 1;
/// The most key events a bundle may carry.
pub const MAX_KEL_EVENTS: usize = 16;

/// The version byte of the card: Monolith Protocol v1.
pub const CARD_VERSION: u8 = 1;

// The labels of `docs/hybrid/PROTOCOL.md` section 2.1. Every one has the
// form `MONOLITH-V1-<NAME>`; the classical baseline's have the form
// `MONOLITH-<NAME>-V1`, so no label of one is a label of the other.
/// The handshake prologue starts with it.
pub const LABEL_SESSION: &[u8] = b"MONOLITH-V1-SESSION";
/// Signed bytes of a key event start with it.
pub const LABEL_KEY_EVENT: &[u8] = b"MONOLITH-V1-KEY-EVENT";
/// The digest of a key event.
pub const LABEL_EVENT_DIGEST: &[u8] = b"MONOLITH-V1-EVENT-DIGEST";
/// The commitment to the next authority keys.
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
/// The PSK of the XXpsk0 alternative (not adopted; `SECURITY.md` section 6).
pub const LABEL_CARD_PSK: &[u8] = b"MONOLITH-V1-CARD-PSK";

/// Every label, with the composite's.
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
    LABEL_CARD_PSK,
    COMPOSITE_LABEL,
];

const COMPOSITE_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
/// The composite label. RFC 10073 defines no ML-DSA-87 + Ed25519 pair, so
/// the label is Monolith's own; the construction is the RFC's.
pub const COMPOSITE_LABEL: &[u8] = b"COMPSIG-MLDSA87-Ed25519-SHA512-MONOLITH-V1";
const CTX_EVENT: &[u8] = b"key-event";
const CTX_CREDENTIAL: &[u8] = b"credential";

const ED_LEN: usize = 32;
const PQ_LEN: usize = 2592;
const ED_SIG: usize = 64;
const PQ_SIG: usize = 4627;
/// Length of a composite signature: ML-DSA-87 then Ed25519.
pub const COMPOSITE_SIG_LEN: usize = PQ_SIG + ED_SIG;
const DH_PK: usize = 32;
const KEM_PK: usize = 1568;

fn h(label: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut d = Sha256::new();
    d.update((label.len() as u16).to_be_bytes());
    d.update(label);
    for p in parts {
        d.update(p);
    }
    d.finalize().into()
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
    /// A bundle of another identity, or a card it does not match.
    Mismatch,
    /// The identity was abandoned.
    Abandoned,
    /// The card's check bytes are wrong (a typing error).
    Check,
}

// ------------------------------------------------------------ authority

/// The public authority keys of a key state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityPublic {
    /// Ed25519.
    pub ed: Vec<u8>,
    /// ML-DSA-87.
    pub pq: Vec<u8>,
}

impl AuthorityPublic {
    /// The commitment a previous state makes to these keys.
    pub fn commitment(&self) -> [u8; 32] {
        h(LABEL_NEXT_KEYS, &[&[SUITE], &self.ed, &self.pq])
    }
}

/// An authority key pair: Ed25519 and ML-DSA-87, made for the composite
/// and never used alone.
#[derive(Clone)]
pub struct Authority {
    ed: SigKeypair,
    pq: SigKeypair,
}

fn representative(ctx: &[u8], msg: &[u8]) -> Vec<u8> {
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
            ed: SigKeypair::generate(SigAlg::Ed25519),
            pq: SigKeypair::generate(SigAlg::MlDsa87),
        }
    }

    /// The public keys.
    pub fn public(&self) -> AuthorityPublic {
        AuthorityPublic {
            ed: self.ed.public.clone(),
            pq: self.pq.public.clone(),
        }
    }

    /// The composite signature of RFC 10073's construction: ML-DSA-87 with
    /// the label as its context, then Ed25519, both over M'.
    pub fn sign(&self, ctx: &[u8], msg: &[u8]) -> Vec<u8> {
        let m = representative(ctx, msg);
        let mut sig = self.pq.sign(COMPOSITE_LABEL, &m);
        sig.extend(self.ed.sign_ed25519_raw(&m));
        sig
    }
}

/// Verifies a composite signature: both components, no other outcome.
pub fn composite_verify(public: &AuthorityPublic, ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if sig.len() != COMPOSITE_SIG_LEN {
        return false;
    }
    let m = representative(ctx, msg);
    let (pq_sig, ed_sig) = sig.split_at(PQ_SIG);
    prims::verify(SigAlg::MlDsa87, &public.pq, COMPOSITE_LABEL, &m, pq_sig)
        && prims::verify_ed25519_raw(&public.ed, &m, ed_sig)
}

// ------------------------------------------------------------ key events

/// The two kinds of establishment event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    /// The first event; its digest is the identity.
    Inception = 0,
    /// A rotation to the keys the previous event committed to.
    Rotation = 1,
}

/// One key event.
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
    /// The authority keys from this event on.
    pub keys: AuthorityPublic,
    /// Commitment to the next authority keys; all zero abandons the identity.
    pub next: [u8; 32],
    /// Composite signature by `keys`.
    pub sig: Vec<u8>,
}

/// Length of an encoded key event.
pub const EVENT_LEN: usize = 1 + 32 + 8 + 32 + ED_LEN + PQ_LEN + 32 + COMPOSITE_SIG_LEN;

impl KeyEvent {
    fn body(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(EVENT_LEN);
        b.push(self.kind as u8);
        b.extend_from_slice(&self.identity);
        b.extend_from_slice(&self.sn.to_be_bytes());
        b.extend_from_slice(&self.prev);
        b.extend_from_slice(&self.keys.ed);
        b.extend_from_slice(&self.keys.pq);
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
            keys: AuthorityPublic {
                ed: take(ED_LEN),
                pq: take(PQ_LEN),
            },
            next: take(32).try_into().unwrap(),
            sig: take(COMPOSITE_SIG_LEN),
        })
    }
}

/// What a verifier holds of an identity after a valid log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyState {
    /// The identity: the digest of the inception.
    pub identity: [u8; 32],
    /// Sequence number of the last event.
    pub sn: u64,
    /// Digest of every event, by sequence number.
    pub digests: Vec<[u8; 32]>,
    /// The current authority keys.
    pub keys: AuthorityPublic,
    /// The commitment to the next keys (all zero once abandoned).
    pub next: [u8; 32],
}

impl KeyState {
    /// Digest of the last event.
    pub fn head(&self) -> [u8; 32] {
        *self.digests.last().unwrap()
    }
    /// Whether the identity was abandoned.
    pub fn abandoned(&self) -> bool {
        self.next == [0; 32]
    }
}

/// Verifies a whole log from its inception.
///
/// - The inception has sequence number 0, a zero identity and a zero
///   previous digest, and is signed by its own keys.
/// - Every rotation names the identity, follows the previous event by
///   number and digest, states keys whose commitment the previous event
///   made, and is signed by those new keys. The old keys play no part, so
///   a thief of the current keys cannot rotate.
/// - Nothing follows an abandonment.
pub fn verify_kel(events: &[KeyEvent]) -> Result<KeyState, HybridError> {
    if events.is_empty() || events.len() > MAX_KEL_EVENTS {
        return Err(HybridError::Chain);
    }
    let icp = &events[0];
    if icp.kind != EventKind::Inception
        || icp.sn != 0
        || icp.identity != [0; 32]
        || icp.prev != [0; 32]
    {
        return Err(HybridError::Chain);
    }
    if !composite_verify(&icp.keys, CTX_EVENT, &icp.signed_bytes(), &icp.sig) {
        return Err(HybridError::Signature);
    }
    let identity = icp.digest();
    let mut state = KeyState {
        identity,
        sn: 0,
        digests: vec![identity],
        keys: icp.keys.clone(),
        next: icp.next,
    };
    for ev in &events[1..] {
        if state.abandoned() {
            return Err(HybridError::Abandoned);
        }
        if ev.kind != EventKind::Rotation
            || ev.identity != identity
            || ev.sn != state.sn + 1
            || ev.prev != state.head()
            || ev.keys.commitment() != state.next
        {
            return Err(HybridError::Chain);
        }
        if !composite_verify(&ev.keys, CTX_EVENT, &ev.signed_bytes(), &ev.sig) {
            return Err(HybridError::Signature);
        }
        state.sn = ev.sn;
        state.digests.push(ev.digest());
        state.keys = ev.keys.clone();
        state.next = ev.next;
    }
    Ok(state)
}

/// The controller of an identity: its log and its secret keys.
#[derive(Clone)]
pub struct Controller {
    /// The log.
    pub kel: Vec<KeyEvent>,
    current: Authority,
    next: Option<Authority>,
}

impl Controller {
    /// A new identity: an inception with fresh current and next keys.
    pub fn incept() -> Self {
        let current = Authority::generate();
        let next = Authority::generate();
        let mut ev = KeyEvent {
            kind: EventKind::Inception,
            identity: [0; 32],
            sn: 0,
            prev: [0; 32],
            keys: current.public(),
            next: next.public().commitment(),
            sig: Vec::new(),
        };
        ev.sig = current.sign(CTX_EVENT, &ev.signed_bytes());
        Self {
            kel: vec![ev],
            current,
            next: Some(next),
        }
    }

    /// The identity.
    pub fn identity(&self) -> [u8; 32] {
        self.kel[0].digest()
    }

    /// The current key state as a verifier sees it.
    pub fn state(&self) -> KeyState {
        verify_kel(&self.kel).expect("a controller's own log is valid")
    }

    /// The current authority keys.
    pub fn current(&self) -> &Authority {
        &self.current
    }

    /// The pre-rotated next keys (what an offline recovery kit would hold).
    pub fn next_keys(&self) -> Option<&Authority> {
        self.next.as_ref()
    }

    /// Makes the rotation event that `next` signs, with `then` as the new
    /// commitment (None abandons). Does not change the controller.
    pub fn rotation_event(&self, next: &Authority, then: Option<&Authority>) -> KeyEvent {
        let last = self.kel.last().unwrap();
        let mut ev = KeyEvent {
            kind: EventKind::Rotation,
            identity: self.identity(),
            sn: last.sn + 1,
            prev: last.digest(),
            keys: next.public(),
            next: then.map_or([0; 32], |t| t.public().commitment()),
            sig: Vec::new(),
        };
        ev.sig = next.sign(CTX_EVENT, &ev.signed_bytes());
        ev
    }

    /// Rotates: the pre-rotated keys become current, new next keys are made.
    pub fn rotate(&mut self) {
        let next = self.next.take().expect("not abandoned");
        let then = Authority::generate();
        let ev = self.rotation_event(&next, Some(&then));
        self.kel.push(ev);
        self.current = next;
        self.next = Some(then);
    }

    /// Abandons the identity: a rotation to no next keys.
    pub fn abandon(&mut self) {
        let next = self.next.take().expect("not abandoned");
        let ev = self.rotation_event(&next, None);
        self.kel.push(ev);
        self.current = next;
    }
}

// ------------------------------------------------------------ what a contact holds

/// The result of offering a log to what a contact holds of the identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Accept {
    /// The log extends what was held.
    Updated,
    /// Nothing new.
    Unchanged,
    /// A valid log that stops before what is held: an older view, which
    /// changes nothing.
    Older,
    /// Two different valid events with one sequence number: evidence that
    /// the identity's keys were used twice. The record stays in conflict.
    Duplicity,
    /// Not a valid log of this identity.
    Invalid,
}

/// What a contact keeps of a remote identity: the first log it saw,
/// extended only by logs that agree with it.
#[derive(Clone, Debug)]
pub struct Known {
    /// The verified state.
    pub state: KeyState,
    /// Set once duplicity was seen; nothing is trusted until the user
    /// decides (first seen, never unseen).
    pub conflict: bool,
}

impl Known {
    /// Starts from a first verified log.
    pub fn first(events: &[KeyEvent]) -> Result<Self, HybridError> {
        Ok(Self {
            state: verify_kel(events)?,
            conflict: false,
        })
    }

    /// Offers a log.
    pub fn offer(&mut self, events: &[KeyEvent]) -> Accept {
        let Ok(other) = verify_kel(events) else {
            return Accept::Invalid;
        };
        if other.identity != self.state.identity {
            return Accept::Invalid;
        }
        let common = self.state.digests.len().min(other.digests.len());
        if self.state.digests[..common] != other.digests[..common] {
            self.conflict = true;
            return Accept::Duplicity;
        }
        if self.conflict {
            return Accept::Duplicity;
        }
        match other.digests.len().cmp(&self.state.digests.len()) {
            std::cmp::Ordering::Greater => {
                self.state = other;
                Accept::Updated
            }
            std::cmp::Ordering::Equal => Accept::Unchanged,
            std::cmp::Ordering::Less => Accept::Older,
        }
    }
}

// ------------------------------------------------------------ credential, card, bundle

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

    /// Issues a credential under the controller's current state.
    pub fn issue(
        ctl: &Controller,
        transport: &TransportPair,
        epoch: u64,
        endpoint: [u8; 32],
    ) -> Self {
        let mut c = Self {
            identity: ctl.identity(),
            state: ctl.state().head(),
            epoch,
            dh: transport.dh.public,
            kem: transport.kem.public.clone(),
            endpoint,
            sig: Vec::new(),
        };
        c.sig = ctl.current().sign(CTX_CREDENTIAL, &c.signed_bytes());
        c
    }

    fn encode(&self) -> Vec<u8> {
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

    fn decode(b: &[u8]) -> Result<Self, HybridError> {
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
/// bundle before use.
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

/// A bundle: the whole key event log and the current credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bundle {
    /// The log, inception first.
    pub kel: Vec<KeyEvent>,
    /// The current credential.
    pub credential: Credential,
}

impl Bundle {
    /// Encodes: suite, event count, events, credential.
    pub fn encode(&self) -> Vec<u8> {
        let mut b = vec![SUITE, self.kel.len() as u8];
        for e in &self.kel {
            b.extend(e.encode());
        }
        b.extend(self.credential.encode());
        b
    }

    /// The largest bundle.
    pub const MAX_LEN: usize = 2 + MAX_KEL_EVENTS * EVENT_LEN + CREDENTIAL_LEN;

    /// Decodes exactly one bundle.
    pub fn decode(b: &[u8]) -> Result<Self, HybridError> {
        if b.len() < 2 || b.len() > Self::MAX_LEN || b[0] != SUITE {
            return Err(HybridError::Encoding);
        }
        let n = usize::from(b[1]);
        if n == 0 || n > MAX_KEL_EVENTS || b.len() != 2 + n * EVENT_LEN + CREDENTIAL_LEN {
            return Err(HybridError::Encoding);
        }
        let kel = (0..n)
            .map(|i| KeyEvent::decode(&b[2 + i * EVENT_LEN..2 + (i + 1) * EVENT_LEN]))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            kel,
            credential: Credential::decode(&b[2 + n * EVENT_LEN..])?,
        })
    }

    /// Verifies a bundle against the card it was fetched with. Returns the
    /// key state and the credential to use.
    ///
    /// The card is the anchor: the log must be of the card's identity and
    /// contain the card's state; the credential must be signed by the keys
    /// of the log's head and be the card's credential or a newer one.
    pub fn verify_against(&self, card: &Card) -> Result<(KeyState, Credential), HybridError> {
        let state = verify_kel(&self.kel)?;
        if state.identity != card.identity || !state.digests.contains(&card.state) {
            return Err(HybridError::Mismatch);
        }
        if state.abandoned() {
            return Err(HybridError::Abandoned);
        }
        let c = &self.credential;
        if c.identity != state.identity || c.state != state.head() {
            return Err(HybridError::Mismatch);
        }
        if !composite_verify(&state.keys, CTX_CREDENTIAL, &c.signed_bytes(), &c.sig) {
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
        Ok((state, c.clone()))
    }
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

/// Length of a fetch request: a nonce and a tag.
pub const FETCH_REQUEST_LEN: usize = 16 + 32;

/// A fetch request for the card: 16 random bytes and an HMAC over them.
pub fn fetch_request(card: &Card) -> Vec<u8> {
    let (mac_key, _) = fetch_keys(&card.identity, &card.transport);
    let nonce: [u8; 16] = prims::random();
    let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&mac_key).unwrap();
    mac.update(&nonce);
    let mut r = nonce.to_vec();
    r.extend_from_slice(&mac.finalize().into_bytes());
    r
}

/// The responder side: answers a request only if it was made from one of
/// the credentials it serves (the current one, and the one it retired
/// last), with the bundle sealed under a key of that credential. Anything
/// else gets no answer.
pub fn answer_fetch(request: &[u8], served: &[(&Credential, &Bundle)]) -> Option<Vec<u8>> {
    if request.len() != FETCH_REQUEST_LEN {
        return None;
    }
    let (nonce, tag) = request.split_at(16);
    for (c, bundle) in served {
        let (mac_key, seal_key) = fetch_keys(&c.identity, &transport_commitment(&c.dh, &c.kem));
        let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&mac_key).unwrap();
        mac.update(nonce);
        if mac.verify_slice(tag).is_ok() {
            let salt: [u8; 16] = prims::random();
            let mut out = salt.to_vec();
            out.extend(seal(
                &response_key(&seal_key, request, &salt),
                request,
                &bundle.encode(),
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

/// The initiator side: opens the answer (16 bytes of salt, then the
/// sealed bundle) and verifies the bundle against the card.
pub fn open_fetch(
    card: &Card,
    request: &[u8],
    answer: &[u8],
) -> Result<(KeyState, Credential), HybridError> {
    use chacha20poly1305::aead::{Aead, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
    if answer.len() < 16 || answer.len() > 16 + Bundle::MAX_LEN + 16 {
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
    Bundle::decode(&plain)?.verify_against(card)
}
