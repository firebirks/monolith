//! P15-C: authority keys and rotation keys kept apart for good
//! (`docs/adr/0019-p15-separate-rotation-keys.md`). A proposal, modelled
//! beside the protocol's own log (`hybrid.rs`) and checked by the same
//! page, follow and fetch code.
//!
//! - The authority keys A_i of key state i sign credentials. They sign one
//!   event: the inception, with A_0.
//! - The rotation keys R_i, derived from the recovery kit, sign only the
//!   event that takes the identity from state i to state i + 1: a rotation
//!   or an abandonment.
//! - Event E_i states A_i and commits to R_i. E_{i+1} reveals R_i, states
//!   A_{i+1}, made by the random source and not by the kit, and commits to
//!   R_{i+1}; R_i signs it.
//! - Every verifier refuses an event whose revealed rotation keys share a
//!   component with the authority keys of the state they leave, whose new
//!   authority keys share one with either, or whose commitment is to its
//!   own authority keys or to the rotation keys it reveals: rotation keys
//!   never become authority keys, authority keys never rotate, and a kit
//!   is used once. These checks need only the event and the state it
//!   leaves; reuse of keys further back in the log is the controller's
//!   to avoid, and fresh keys from the random source avoid it.
//!
//! The primitives, the composite signature, the commitment, the kit and
//! its derivation are those of `hybrid.rs`. Only the event changes.

use crate::hybrid::{
    Authority, AuthorityPublic, COMPOSITE_PK_LEN, COMPOSITE_SIG_LEN, CTX_CREDENTIAL, CTX_EVENT,
    Credential, EventKind, HybridError, KeyState, LABEL_EVENT_DIGEST, LABEL_KEY_EVENT, LogEvent,
    LogPage, RecoveryKit, SUITE, TransportPair, composite_verify, h, verify_chain,
};
use crate::prims;

/// Length of an encoded event: kind, identity, sequence number, previous
/// digest, authority keys, revealed rotation keys, commitment, signature.
pub const EVENT_LEN: usize =
    1 + 32 + 8 + 32 + COMPOSITE_PK_LEN + COMPOSITE_PK_LEN + 32 + COMPOSITE_SIG_LEN;

/// The most events an EndpointUpdate carries with the credential. Eight
/// events of 7446 bytes and a credential of 5079 bytes exceed the largest
/// message body; seven do not.
pub const MAX_UPDATE_EVENTS: usize = 7;

/// The largest message body of `docs/PROTOCOL.md` section 5.1 for P = 1024
/// and T = 16.
pub const MAX_MESSAGE_BODY_LEN: usize = 64508;

/// The composite key of all zero bytes: no keys.
pub fn no_keys() -> AuthorityPublic {
    AuthorityPublic::decode(&[0; COMPOSITE_PK_LEN]).unwrap()
}

fn is_none(k: &AuthorityPublic) -> bool {
    k.pq.iter().chain(&k.ed).all(|&b| b == 0)
}

/// Whether two composite keys share a component.
pub fn shares_component(a: &AuthorityPublic, b: &AuthorityPublic) -> bool {
    a.pq == b.pq || a.ed == b.ed
}

/// One key event of P15-C.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    /// Kind.
    pub kind: EventKind,
    /// The identity (all zero in the inception, which defines it).
    pub identity: [u8; 32],
    /// Sequence number: 0 for the inception.
    pub sn: u64,
    /// Digest of the previous event (all zero for the inception).
    pub prev: [u8; 32],
    /// A_i, the authority keys of the state this event makes: they sign its
    /// credentials. All zero in an abandonment.
    pub keys: AuthorityPublic,
    /// R_{i-1}, the rotation keys the previous event committed to,
    /// revealed: they sign this event. All zero in the inception.
    pub rotation: AuthorityPublic,
    /// Commitment to R_i; all zero abandons the identity.
    pub next: [u8; 32],
    /// Composite signature: by `rotation`, or by `keys` in the inception.
    pub sig: Vec<u8>,
}

impl Event {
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

    /// What is signed: the label, the suite and the fixed-length body, as
    /// for the protocol's events.
    pub fn signed_bytes(&self) -> Vec<u8> {
        let mut s = LABEL_KEY_EVENT.to_vec();
        s.push(SUITE);
        s.extend(self.body());
        s
    }

    /// The digest, which does not cover the signature.
    pub fn digest(&self) -> [u8; 32] {
        h(LABEL_EVENT_DIGEST, &[&self.signed_bytes()])
    }

    /// Signs the event with `signer`, whoever that is.
    pub fn sign_with(&mut self, signer: &Authority) {
        self.sig = signer.sign(CTX_EVENT, &self.signed_bytes());
    }

    fn signer(&self) -> &AuthorityPublic {
        match self.kind {
            EventKind::Inception => &self.keys,
            EventKind::Rotation => &self.rotation,
        }
    }

    fn verifies(&self) -> bool {
        composite_verify(self.signer(), CTX_EVENT, &self.signed_bytes(), &self.sig)
    }

    /// Whether this event is a transition that the rotation keys committed
    /// to by a state with authority keys `keys_before` and commitment
    /// `next_before` signed, with the separation of the keys kept.
    fn authorized(
        &self,
        keys_before: &AuthorityPublic,
        next_before: &[u8; 32],
    ) -> Result<(), HybridError> {
        if self.kind != EventKind::Rotation || self.rotation.commitment() != *next_before {
            return Err(HybridError::Chain);
        }
        if shares_component(&self.rotation, keys_before) {
            return Err(HybridError::Chain);
        }
        let abandons = self.next == [0; 32];
        if abandons != is_none(&self.keys) || self.rotation.commitment() == self.next {
            return Err(HybridError::Chain);
        }
        if !abandons
            && (shares_component(&self.keys, &self.rotation)
                || shares_component(&self.keys, keys_before)
                || self.keys.commitment() == self.next)
        {
            return Err(HybridError::Chain);
        }
        if !self.verifies() {
            return Err(HybridError::Signature);
        }
        Ok(())
    }
}

impl LogEvent for Event {
    const LEN: usize = EVENT_LEN;

    fn sn(&self) -> u64 {
        self.sn
    }

    fn prev(&self) -> [u8; 32] {
        self.prev
    }

    fn digest(&self) -> [u8; 32] {
        Event::digest(self)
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
            rotation: AuthorityPublic::decode(&take(COMPOSITE_PK_LEN))?,
            next: take(32).try_into().unwrap(),
            sig: take(COMPOSITE_SIG_LEN),
        })
    }

    fn incept(&self) -> Result<KeyState, HybridError> {
        if self.kind != EventKind::Inception
            || self.sn != 0
            || self.identity != [0; 32]
            || self.prev != [0; 32]
            || !is_none(&self.rotation)
            || is_none(&self.keys)
            || self.keys.commitment() == self.next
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
        if self.identity != state.identity
            || Some(self.sn) != state.sn.checked_add(1)
            || self.prev != state.head
        {
            return Err(HybridError::Chain);
        }
        self.authorized(&state.keys, &state.next)?;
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
        self.identity == *identity && self.authorized(&before.keys, &before.next).is_ok()
    }
}

/// Verifies a whole log from its inception.
pub fn verify_log(events: &[Event]) -> Result<KeyState, HybridError> {
    verify_chain(events)
}

/// The rotation keys of a kit secret: the derivation of `hybrid.rs`.
fn rotation_keys(secret: &[u8; 32]) -> Authority {
    RecoveryKit::new([0; 32], 0, [0; 32], *secret).authority()
}

/// A credential of `identity` under the key state `state`, signed by
/// `signer`, whoever that is.
pub fn sign_credential(
    identity: [u8; 32],
    state: [u8; 32],
    signer: &Authority,
    transport: &TransportPair,
    epoch: u64,
    endpoint: [u8; 32],
) -> Credential {
    let mut c = Credential {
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

/// The body of an EndpointUpdate: the credential, then the page of the
/// sender's last `MAX_UPDATE_EVENTS` events.
pub fn endpoint_update(c: &Credential, log: &[Event]) -> Vec<u8> {
    let from = log.len().saturating_sub(MAX_UPDATE_EVENTS);
    let page = LogPage {
        count: log.len() as u64,
        events: log[from..].to_vec(),
    };
    [c.encode(), page.encode()].concat()
}

/// What a backup holds: the log and the current authority keys, never a
/// kit or rotation keys.
#[derive(Clone)]
pub struct Backup {
    /// The log.
    pub log: Vec<Event>,
    authority: Authority,
}

/// The controller of an identity under P15-C, on its device.
#[derive(Clone)]
pub struct Controller {
    /// The log.
    pub log: Vec<Event>,
    state: KeyState,
    authority: Authority,
    pending: Option<RecoveryKit>,
}

impl Controller {
    /// A new identity: fresh authority keys, which sign the inception, and
    /// a fresh kit, whose rotation keys the inception commits to.
    pub fn incept() -> Self {
        let authority = Authority::generate();
        let secret: [u8; 32] = prims::random();
        let mut ev = Event {
            kind: EventKind::Inception,
            identity: [0; 32],
            sn: 0,
            prev: [0; 32],
            keys: authority.public(),
            rotation: no_keys(),
            next: rotation_keys(&secret).public().commitment(),
            sig: Vec::new(),
        };
        ev.sign_with(&authority);
        let state = ev.incept().expect("a fresh inception is valid");
        let identity = state.identity;
        Self {
            log: vec![ev],
            state,
            authority,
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
        &self.authority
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

    /// The user types back the kit; if it is the one shown, the device
    /// erases its copy.
    pub fn confirm_kit(&mut self, typed: &RecoveryKit) -> Result<(), HybridError> {
        let pending = self.pending.as_ref().ok_or(HybridError::Kit)?;
        if typed != pending {
            return Err(HybridError::Kit);
        }
        self.check_kit(typed)?;
        self.pending = None;
        Ok(())
    }

    /// A backup.
    pub fn backup(&self) -> Backup {
        Backup {
            log: self.log.clone(),
            authority: self.authority.clone(),
        }
    }

    /// A device restored from a backup.
    pub fn restore(b: &Backup) -> Self {
        Self {
            log: b.log.clone(),
            state: verify_log(&b.log).expect("a backup's log is valid"),
            authority: b.authority.clone(),
            pending: None,
        }
    }

    /// The rotation keys of a kit, if it is the kit the head committed to.
    fn check_kit(&self, kit: &RecoveryKit) -> Result<Authority, HybridError> {
        let state = &self.state;
        if state.abandoned() {
            return Err(HybridError::Abandoned);
        }
        let r = kit.authority();
        if kit.identity != state.identity
            || kit.sn != state.sn
            || kit.event != state.head
            || r.public().commitment() != state.next
        {
            return Err(HybridError::Kit);
        }
        Ok(r)
    }

    /// The event at the head's next sequence number that `rotation` signs,
    /// stating `keys` (none: an abandonment) and committing to `then` (none:
    /// to nothing). Does not change the controller.
    pub fn transition(
        &self,
        rotation: &Authority,
        keys: Option<&AuthorityPublic>,
        then: Option<&AuthorityPublic>,
    ) -> Event {
        let mut ev = Event {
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

    fn push(&mut self, ev: Event) {
        self.state = ev
            .follow(&self.state)
            .expect("a controller's own event is valid");
        self.log.push(ev);
    }

    /// Rotates with the kit: the kit's rotation keys sign; the new
    /// authority keys come from the random source; a new kit is made and
    /// waits for confirmation.
    pub fn rotate(&mut self, kit: &RecoveryKit) -> Result<(), HybridError> {
        let r = self.check_kit(kit)?;
        let authority = Authority::generate();
        let secret: [u8; 32] = prims::random();
        let ev = self.transition(
            &r,
            Some(&authority.public()),
            Some(&rotation_keys(&secret).public()),
        );
        let (sn, d) = (ev.sn, ev.digest());
        self.push(ev);
        self.authority = authority;
        self.pending = Some(RecoveryKit::new(self.identity(), sn, d, secret));
        Ok(())
    }

    /// Abandons the identity with the kit.
    pub fn abandon(&mut self, kit: &RecoveryKit) -> Result<(), HybridError> {
        let r = self.check_kit(kit)?;
        let ev = self.transition(&r, None, None);
        self.push(ev);
        self.pending = None;
        Ok(())
    }

    /// Recovery from a backup of any age: the log the contacts gave, which
    /// must extend the backup's, and the kit the head committed to. The
    /// rotation needs only the kit; the backup is what the contacts answer.
    pub fn recover(
        backup: &Backup,
        log: Vec<Event>,
        kit: &RecoveryKit,
    ) -> Result<Self, HybridError> {
        let state = verify_log(&log)?;
        if log.len() < backup.log.len() || log[..backup.log.len()] != backup.log[..] {
            return Err(HybridError::Mismatch);
        }
        let mut c = Self {
            log,
            state,
            authority: backup.authority.clone(),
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
        sign_credential(
            self.identity(),
            self.state.head,
            &self.authority,
            transport,
            epoch,
            endpoint,
        )
    }
}
