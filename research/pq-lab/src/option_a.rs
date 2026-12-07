//! Option A of P15: the key event log as Stage 1 first specified it. A
//! rotation is signed only by the authority keys it introduces, which the
//! kit of the state before derives, and those keys then sign the
//! credentials. The owner adopted option C on 2026-12-07
//! (`docs/adr/0019-p15-separate-rotation-keys.md`), which `hybrid.rs`
//! implements; this model stays so that `tests/p15.rs` can show what C
//! changes. It shares the primitives, the kit, the credential and the page
//! code with `hybrid.rs`.

use crate::hybrid::{
    Authority, AuthorityPublic, COMPOSITE_PK_LEN, COMPOSITE_SIG_LEN, CTX_EVENT, Credential,
    EventKind, HybridError, KeyState, LABEL_EVENT_DIGEST, LABEL_KEY_EVENT, LogEvent, RecoveryKit,
    SUITE, TransportPair, composite_verify, h, kit_authority, verify_chain,
};
use crate::prims;

/// One key event of option A.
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
    /// Commitment to the next authority keys; all zero abandons.
    pub next: [u8; 32],
    /// Composite signature by `keys`.
    pub sig: Vec<u8>,
}

/// Length of an encoded event of option A.
pub const EVENT_LEN: usize = 1 + 32 + 8 + 32 + COMPOSITE_PK_LEN + 32 + COMPOSITE_SIG_LEN;

impl KeyEvent {
    fn body(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(EVENT_LEN);
        b.push(self.kind as u8);
        b.extend_from_slice(&self.identity);
        b.extend_from_slice(&self.sn.to_be_bytes());
        b.extend_from_slice(&self.prev);
        b.extend(self.keys.encode());
        b.extend_from_slice(&self.next);
        b
    }

    /// What the keys sign.
    pub fn signed_bytes(&self) -> Vec<u8> {
        let mut s = LABEL_KEY_EVENT.to_vec();
        s.push(SUITE);
        s.extend(self.body());
        s
    }

    fn verifies(&self) -> bool {
        composite_verify(&self.keys, CTX_EVENT, &self.signed_bytes(), &self.sig)
    }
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
        h(LABEL_EVENT_DIGEST, &[&self.signed_bytes()])
    }

    fn encode(&self) -> Vec<u8> {
        let mut e = self.body();
        e.extend_from_slice(&self.sig);
        e
    }

    fn decode(b: &[u8]) -> Result<Self, HybridError> {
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
            next: take(32).try_into().unwrap(),
            sig: take(COMPOSITE_SIG_LEN),
        })
    }

    fn incept(&self) -> Result<KeyState, HybridError> {
        if self.kind != EventKind::Inception
            || self.sn != 0
            || self.identity != [0; 32]
            || self.prev != [0; 32]
        {
            return Err(HybridError::Chain);
        }
        if !self.verifies() {
            return Err(HybridError::Signature);
        }
        let d = self.digest();
        Ok(KeyState {
            identity: d,
            sn: 0,
            head: d,
            keys: self.keys.clone(),
            next: self.next,
        })
    }

    fn follow(&self, state: &KeyState) -> Result<KeyState, HybridError> {
        if state.abandoned() {
            return Err(HybridError::Abandoned);
        }
        if self.kind != EventKind::Rotation
            || self.identity != state.identity
            || Some(self.sn) != state.sn.checked_add(1)
            || self.prev != state.head
            || self.keys.commitment() != state.next
        {
            return Err(HybridError::Chain);
        }
        if !self.verifies() {
            return Err(HybridError::Signature);
        }
        Ok(KeyState {
            identity: state.identity,
            sn: self.sn,
            head: self.digest(),
            keys: self.keys.clone(),
            next: self.next,
        })
    }

    fn signature_verifies(&self) -> bool {
        self.verifies()
    }

    fn second_after(&self, identity: &[u8; 32], before: &Self) -> bool {
        self.kind == EventKind::Rotation
            && self.identity == *identity
            && self.keys.commitment() == before.next
            && self.verifies()
    }
}

/// Verifies a whole log of option A from its inception.
pub fn verify_log(events: &[KeyEvent]) -> Result<KeyState, HybridError> {
    verify_chain(events)
}

/// The controller of an identity under option A.
#[derive(Clone)]
pub struct Controller {
    /// The log.
    pub log: Vec<KeyEvent>,
    state: KeyState,
    current: Authority,
    pending: Option<RecoveryKit>,
}

impl Controller {
    /// A new identity.
    pub fn incept() -> Self {
        let current = Authority::generate();
        let secret: [u8; 32] = prims::random();
        let mut ev = KeyEvent {
            kind: EventKind::Inception,
            identity: [0; 32],
            sn: 0,
            prev: [0; 32],
            keys: current.public(),
            next: kit_authority(&secret).public().commitment(),
            sig: Vec::new(),
        };
        ev.sig = current.sign(CTX_EVENT, &ev.signed_bytes());
        let state = ev.incept().expect("a fresh inception is valid");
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

    /// The key state at the head.
    pub fn state(&self) -> &KeyState {
        &self.state
    }

    /// The current authority keys.
    pub fn current(&self) -> &Authority {
        &self.current
    }

    /// The kit to print, while it is not confirmed.
    pub fn kit(&self) -> Option<&RecoveryKit> {
        self.pending.as_ref()
    }

    /// The user confirms the kit; the device erases its copy.
    pub fn confirm_kit(&mut self, typed: &RecoveryKit) -> Result<(), HybridError> {
        if self.pending.as_ref() != Some(typed) {
            return Err(HybridError::Kit);
        }
        self.pending = None;
        Ok(())
    }

    /// The rotation event that `next` signs, committing to `then` (None
    /// abandons). Does not change the controller.
    pub fn rotation_event(&self, next: &Authority, then: Option<&Authority>) -> KeyEvent {
        let mut ev = KeyEvent {
            kind: EventKind::Rotation,
            identity: self.state.identity,
            sn: self.state.sn + 1,
            prev: self.state.head,
            keys: next.public(),
            next: then.map_or([0; 32], |t| t.public().commitment()),
            sig: Vec::new(),
        };
        ev.sig = next.sign(CTX_EVENT, &ev.signed_bytes());
        ev
    }

    /// Rotates with the kit: its keys become the current authority keys.
    pub fn rotate(&mut self, kit: &RecoveryKit) -> Result<(), HybridError> {
        let next = kit.authority();
        if kit.identity != self.state.identity || next.public().commitment() != self.state.next {
            return Err(HybridError::Kit);
        }
        let secret: [u8; 32] = prims::random();
        let ev = self.rotation_event(&next, Some(&kit_authority(&secret)));
        let (sn, d) = (ev.sn, ev.digest());
        self.state = ev.follow(&self.state)?;
        self.log.push(ev);
        self.current = next;
        self.pending = Some(RecoveryKit::new(self.identity(), sn, d, secret));
        Ok(())
    }

    /// A credential under the head, signed by the current authority keys.
    pub fn credential(
        &self,
        transport: &TransportPair,
        epoch: u64,
        endpoint: [u8; 32],
    ) -> Credential {
        Credential::sign_by(
            self.identity(),
            self.state.head,
            &self.current,
            transport,
            epoch,
            endpoint,
        )
    }
}
