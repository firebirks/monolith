//! The key event log (`docs/PROTOCOL.md` section 16).

use core::fmt;

use super::composite::{
    COMPOSITE_PUBLIC_KEY_LEN, COMPOSITE_SIGNATURE_LEN, CompositePublicKey, CompositeSecretKey,
    CompositeSignature, SignatureContext,
};
use super::identity::{IDENTITY_LEN, Identity};
use super::kit::RecoveryKit;
use super::reader::Reader;
use super::{SUITE, label, labelled_hash};
use crate::IdentityError;

/// Length of an encoded key event.
pub const EVENT_LEN: usize = 7446;

/// Length of the part of an event that its signature covers.
const EVENT_BODY_LEN: usize = 4073;

/// Length of the signed bytes of an event: the label, the suite and the
/// first seven fields.
pub const EVENT_SIGNED_LEN: usize = 21 + 1 + EVENT_BODY_LEN;

/// Size of the state a verifier keeps of a log (section 16.2): the
/// identity, the sequence number and digest of the head, the head's
/// authority keys and its commitment.
pub const KEY_STATE_LEN: usize = 32 + 8 + 32 + COMPOSITE_PUBLIC_KEY_LEN + 32;

/// The kind of a key event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    /// 0x00: the first event, which defines the identity.
    Inception,
    /// 0x01: every later event, a rotation or an abandonment.
    Rotation,
}

impl EventKind {
    const fn to_byte(self) -> u8 {
        match self {
            Self::Inception => 0x00,
            Self::Rotation => 0x01,
        }
    }

    const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x00 => Some(Self::Inception),
            0x01 => Some(Self::Rotation),
            _ => None,
        }
    }
}

/// Why a log, or one event of it, is not valid (section 16.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LogError {
    /// The log has no event.
    Empty,
    /// The log is of another identity than the one expected.
    OtherIdentity,
    /// The event is not where it claims to be: the wrong kind, identity,
    /// sequence number or previous digest for its place, or the fields an
    /// inception must leave zero are not zero.
    Chain,
    /// The sequence number would pass 2^64 - 1.
    SequenceOverflow,
    /// An event follows an abandonment.
    Abandoned,
    /// The revealed rotation keys are not the ones the event before
    /// committed to, or are missing.
    RotationKeys,
    /// The keys are not kept apart: a shared component, or a commitment
    /// that the event makes to keys it uses or the state it leaves used.
    KeysNotApart,
    /// The authority keys are zero without the commitment being zero, or
    /// the other way round; or an inception commits to nothing.
    Abandonment,
    /// The composite signature does not verify with the keys that must
    /// sign the event.
    Signature,
}

impl fmt::Display for LogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "empty log",
            Self::OtherIdentity => "log of another identity",
            Self::Chain => "event out of place",
            Self::SequenceOverflow => "sequence number overflow",
            Self::Abandoned => "event after an abandonment",
            Self::RotationKeys => "rotation keys not committed to",
            Self::KeysNotApart => "keys not kept apart",
            Self::Abandonment => "inconsistent abandonment",
            Self::Signature => "invalid event signature",
        })
    }
}

impl core::error::Error for LogError {}

/// A key event that decoded (section 16.1). It is unverified until a
/// [`KeyState`] has taken it.
#[derive(Clone)]
pub struct KeyEvent {
    kind: EventKind,
    identity: [u8; IDENTITY_LEN],
    sequence: u64,
    previous: [u8; 32],
    authority: Option<CompositePublicKey>,
    rotation: Option<CompositePublicKey>,
    next: [u8; 32],
    signature: CompositeSignature,
}

impl KeyEvent {
    /// Decodes an event, in the order of section 16.1: the length is 7446
    /// bytes; the kind is 0x00 or 0x01; each of the two key fields is all
    /// zero or has an Ed25519 component that is a valid key.
    pub fn decode(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.len() != EVENT_LEN {
            return Err(IdentityError::Malformed);
        }
        let mut reader = Reader::new(bytes);
        let kind = EventKind::from_byte(reader.byte()?).ok_or(IdentityError::Malformed)?;
        let identity = reader.array::<IDENTITY_LEN>()?;
        let sequence = reader.u64()?;
        let previous = reader.array::<32>()?;
        let authority = optional_key(&reader.array::<COMPOSITE_PUBLIC_KEY_LEN>()?)?;
        let rotation = optional_key(&reader.array::<COMPOSITE_PUBLIC_KEY_LEN>()?)?;
        let next = reader.array::<32>()?;
        let signature = CompositeSignature::from_bytes(reader.array::<COMPOSITE_SIGNATURE_LEN>()?);
        reader.finish()?;
        Ok(Self {
            kind,
            identity,
            sequence,
            previous,
            authority,
            rotation,
            next,
            signature,
        })
    }

    /// The encoding, 7446 bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.body();
        out.extend_from_slice(self.signature.as_bytes());
        out
    }

    /// The first seven fields, 4073 bytes.
    fn body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(EVENT_LEN);
        out.push(self.kind.to_byte());
        out.extend_from_slice(&self.identity);
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.previous);
        push_optional_key(&mut out, self.authority.as_ref());
        push_optional_key(&mut out, self.rotation.as_ref());
        out.extend_from_slice(&self.next);
        out
    }

    /// The signed bytes: `"MONOLITH-V1-KEY-EVENT" || suite || the first
    /// seven fields`.
    pub fn signed_bytes(&self) -> Vec<u8> {
        let body = self.body();
        let mut out = Vec::with_capacity(EVENT_SIGNED_LEN);
        out.extend_from_slice(label::KEY_EVENT.as_bytes());
        out.push(SUITE);
        out.extend_from_slice(&body);
        out
    }

    /// The event's digest, `H("MONOLITH-V1-EVENT-DIGEST", signed bytes)`.
    /// It covers no signature (section 10.5).
    pub fn digest(&self) -> [u8; 32] {
        labelled_hash(label::EVENT_DIGEST, &[&self.signed_bytes()])
    }

    /// The kind.
    pub const fn kind(&self) -> EventKind {
        self.kind
    }

    /// The identity field: all zero in an inception.
    pub const fn identity(&self) -> Identity {
        Identity::from_bytes(self.identity)
    }

    /// The sequence number.
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// The digest of the previous event: all zero in an inception.
    pub const fn previous(&self) -> &[u8; 32] {
        &self.previous
    }

    /// The authority keys of the key state this event makes; `None` in an
    /// abandonment.
    pub const fn authority_keys(&self) -> Option<&CompositePublicKey> {
        self.authority.as_ref()
    }

    /// The revealed rotation keys; `None` in an inception.
    pub const fn rotation_keys(&self) -> Option<&CompositePublicKey> {
        self.rotation.as_ref()
    }

    /// The commitment to the rotation keys of the next kit; all zero in an
    /// abandonment.
    pub const fn next_commitment(&self) -> &[u8; 32] {
        &self.next
    }

    /// Whether the composite signature verifies with `keys` over the
    /// signed bytes, context `key-event`.
    fn signed_by(&self, keys: &CompositePublicKey) -> bool {
        keys.verify(
            SignatureContext::KeyEvent,
            &self.signed_bytes(),
            &self.signature,
        )
        .is_ok()
    }

    /// Checks the signature alone, with the keys the event states as its
    /// signer's: the authority keys of an inception, the revealed rotation
    /// keys of a later event (section 16.1). For an event whose digest is
    /// that of a held one, which settles everything but the signature
    /// (section 17.2, rule 3).
    pub(super) fn verify_signature(&self) -> Result<(), LogError> {
        let signer = match self.kind {
            EventKind::Inception => self.authority.as_ref(),
            EventKind::Rotation => self.rotation.as_ref(),
        };
        if signer.is_some_and(|keys| self.signed_by(keys)) {
            Ok(())
        } else {
            Err(LogError::Signature)
        }
    }

    /// Checks what an event shows without the log around it: that it names
    /// `identity`, as its digest for an inception and in its field for a
    /// later event, and that the holder of the keys it states as its
    /// signer's signed it. That it is in the history of the identity is
    /// shown only by the chain from the inception ([`super::KeyLog`]), so an
    /// event that passes here is not taken (section 17.2).
    pub fn verify_alone(&self, identity: &Identity) -> Result<(), LogError> {
        let named = match self.kind {
            EventKind::Inception => self.digest(),
            EventKind::Rotation => self.identity,
        };
        if named != *identity.as_bytes() {
            return Err(LogError::OtherIdentity);
        }
        self.verify_signature()
    }

    /// Signs an inception with `authority` that commits to the rotation
    /// keys of `next_kit` (section 16.1), and checks the result as a
    /// verifier would before returning it.
    pub fn inception(
        authority: &CompositeSecretKey,
        next_kit: &RecoveryKit,
    ) -> Result<Self, IdentityError> {
        Self::inception_with(authority, next_kit, CompositeSecretKey::sign)
    }

    /// Signs the rotation that leaves `state` with the rotation keys of
    /// `kit` (section 16.4): it reveals them, states `new_authority`, and
    /// commits to the rotation keys of `next_kit`. Refused before anything
    /// is signed if `kit` is not the kit the head committed to, and checked
    /// as a verifier would before it is returned.
    pub fn rotation(
        state: &KeyState,
        kit: &RecoveryKit,
        new_authority: &CompositePublicKey,
        next_kit: &RecoveryKit,
    ) -> Result<Self, IdentityError> {
        Self::rotation_with(
            state,
            kit,
            Some((new_authority, next_kit)),
            CompositeSecretKey::sign,
        )
    }

    /// Signs the abandonment that leaves `state` with the rotation keys of
    /// `kit`: it reveals them and states no authority keys and no
    /// commitment (section 16.4).
    pub fn abandonment(state: &KeyState, kit: &RecoveryKit) -> Result<Self, IdentityError> {
        Self::rotation_with(state, kit, None, CompositeSecretKey::sign)
    }

    fn inception_with(
        authority: &CompositeSecretKey,
        next_kit: &RecoveryKit,
        sign: Signer,
    ) -> Result<Self, IdentityError> {
        let mut event = Self {
            kind: EventKind::Inception,
            identity: [0; IDENTITY_LEN],
            sequence: 0,
            previous: [0; 32],
            authority: Some(authority.public_key().clone()),
            rotation: None,
            next: next_kit.commitment(),
            signature: CompositeSignature::from_bytes([0; COMPOSITE_SIGNATURE_LEN]),
        };
        event.signature = sign(authority, SignatureContext::KeyEvent, &event.signed_bytes())?;
        KeyState::incept(&event).map_err(signing_error)?;
        Ok(event)
    }

    fn rotation_with(
        state: &KeyState,
        kit: &RecoveryKit,
        successor: Option<(&CompositePublicKey, &RecoveryKit)>,
        sign: Signer,
    ) -> Result<Self, IdentityError> {
        let rotation_keys = kit.rotation_keys();
        if rotation_keys.public_key().commitment() != *state.next_commitment() {
            return Err(IdentityError::WrongKit);
        }
        let sequence = state
            .sequence
            .checked_add(1)
            .ok_or(IdentityError::Malformed)?;
        let (authority, next) = match successor {
            Some((keys, next_kit)) => (Some(keys.clone()), next_kit.commitment()),
            None => (None, [0; 32]),
        };
        let mut event = Self {
            kind: EventKind::Rotation,
            identity: *state.identity.as_bytes(),
            sequence,
            previous: state.head,
            authority,
            rotation: Some(rotation_keys.public_key().clone()),
            next,
            signature: CompositeSignature::from_bytes([0; COMPOSITE_SIGNATURE_LEN]),
        };
        event.signature = sign(
            rotation_keys,
            SignatureContext::KeyEvent,
            &event.signed_bytes(),
        )?;
        state.apply(&event).map_err(signing_error)?;
        Ok(event)
    }

    /// The deterministic inception of the test vectors (section 20).
    #[cfg(test)]
    pub(crate) fn inception_deterministic(
        authority: &CompositeSecretKey,
        next_kit: &RecoveryKit,
    ) -> Result<Self, IdentityError> {
        Self::inception_with(authority, next_kit, CompositeSecretKey::sign_deterministic)
    }

    /// The deterministic rotation or abandonment of the test vectors.
    #[cfg(test)]
    pub(crate) fn rotation_deterministic(
        state: &KeyState,
        kit: &RecoveryKit,
        successor: Option<(&CompositePublicKey, &RecoveryKit)>,
    ) -> Result<Self, IdentityError> {
        Self::rotation_with(
            state,
            kit,
            successor,
            CompositeSecretKey::sign_deterministic,
        )
    }

    /// Replaces the signature, for tests that forge events.
    #[cfg(test)]
    pub(crate) fn set_signature(&mut self, signature: CompositeSignature) {
        self.signature = signature;
    }
}

/// A signing function: hedged in the product, deterministic in the tests.
type Signer =
    fn(&CompositeSecretKey, SignatureContext, &[u8]) -> Result<CompositeSignature, IdentityError>;

/// What an event that fails its own check after signing means to the
/// signer: keys that are not kept apart, or a failed signature.
fn signing_error(error: LogError) -> IdentityError {
    match error {
        LogError::KeysNotApart => IdentityError::KeySeparation,
        _ => IdentityError::SigningFailed,
    }
}

fn optional_key(
    bytes: &[u8; COMPOSITE_PUBLIC_KEY_LEN],
) -> Result<Option<CompositePublicKey>, IdentityError> {
    if bytes.iter().all(|b| *b == 0) {
        Ok(None)
    } else {
        CompositePublicKey::from_bytes(bytes).map(Some)
    }
}

fn push_optional_key(out: &mut Vec<u8>, key: Option<&CompositePublicKey>) {
    match key {
        Some(key) => out.extend_from_slice(key.as_bytes()),
        None => out.extend_from_slice(&[0; COMPOSITE_PUBLIC_KEY_LEN]),
    }
}

impl fmt::Debug for KeyEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyEvent")
            .field("kind", &self.kind)
            .field("sequence", &self.sequence)
            .finish_non_exhaustive()
    }
}

/// The state a verifier keeps of a valid log (section 16.2): enough to
/// check the next event and nothing more.
///
/// Only a valid log makes one: [`KeyState::incept`] and
/// [`KeyState::apply`] verify the event that leads to it, and
/// [`super::KeyLog::state_at`] gives a state that a verified log passed
/// through. The head's authority
/// keys and its commitment are held together, so a state has both or, once
/// abandoned, neither (section 16.2, rules 1 and 2).
#[derive(Clone)]
pub struct KeyState {
    identity: Identity,
    sequence: u64,
    head: [u8; 32],
    live: Option<Live>,
}

/// What a state that is not abandoned holds besides its position: the
/// authority keys of the head and its commitment, which is not zero.
#[derive(Clone)]
struct Live {
    authority: CompositePublicKey,
    next: [u8; 32],
}

/// The commitment of an abandoned head.
const NO_COMMITMENT: [u8; 32] = [0; 32];

impl KeyState {
    /// The state after an inception (section 16.2, rule 1): kind 0x00,
    /// sequence number 0, an all zero identity, previous digest and
    /// rotation keys, authority keys that are not zero and whose commitment
    /// is not the event's commitment, a commitment that is not zero (ADR
    /// 0020), and a signature by those keys.
    pub fn incept(event: &KeyEvent) -> Result<Self, LogError> {
        if event.kind != EventKind::Inception
            || event.sequence != 0
            || event.identity != [0; IDENTITY_LEN]
            || event.previous != [0; 32]
            || event.rotation.is_some()
        {
            return Err(LogError::Chain);
        }
        let Some(authority) = event.authority.as_ref() else {
            return Err(LogError::Chain);
        };
        // An identity is not born abandoned.
        if event.next == NO_COMMITMENT {
            return Err(LogError::Abandonment);
        }
        if authority.commitment() == event.next {
            return Err(LogError::KeysNotApart);
        }
        if !event.signed_by(authority) {
            return Err(LogError::Signature);
        }
        let digest = event.digest();
        Ok(Self {
            identity: Identity::from_bytes(digest),
            sequence: 0,
            head: digest,
            live: Some(Live {
                authority: authority.clone(),
                next: event.next,
            }),
        })
    }

    /// The state after one more event (section 16.2, rules 2 and 3): a
    /// rotation that names the identity, follows the head by number and
    /// digest, reveals the rotation keys the head committed to, keeps the
    /// keys apart and is signed by the rotation keys. The authority keys of
    /// the head play no part. Nothing follows an abandonment.
    ///
    /// The cheap checks come first; the signature is verified last.
    pub fn apply(&self, event: &KeyEvent) -> Result<Self, LogError> {
        let Some(before) = self.live.as_ref() else {
            return Err(LogError::Abandoned);
        };
        let sequence = self
            .sequence
            .checked_add(1)
            .ok_or(LogError::SequenceOverflow)?;
        if event.kind != EventKind::Rotation
            || event.identity != *self.identity.as_bytes()
            || event.sequence != sequence
            || event.previous != self.head
        {
            return Err(LogError::Chain);
        }
        let Some(rotation) = event.rotation.as_ref() else {
            return Err(LogError::RotationKeys);
        };
        let rotation_commitment = rotation.commitment();
        if rotation_commitment != before.next {
            return Err(LogError::RotationKeys);
        }
        // The rotation keys are not the authority keys of the state they
        // leave, and a kit is used once.
        if rotation.shares_component_with(&before.authority) || rotation_commitment == event.next {
            return Err(LogError::KeysNotApart);
        }
        let abandons = event.next == NO_COMMITMENT;
        if abandons != event.authority.is_none() {
            return Err(LogError::Abandonment);
        }
        // New authority keys are neither the rotation keys nor the
        // authority keys of the state left, and are not the next rotation
        // keys.
        if let Some(keys) = event.authority.as_ref() {
            if keys.shares_component_with(rotation)
                || keys.shares_component_with(&before.authority)
                || keys.commitment() == event.next
            {
                return Err(LogError::KeysNotApart);
            }
        }
        if !event.signed_by(rotation) {
            return Err(LogError::Signature);
        }
        Ok(Self {
            identity: self.identity,
            sequence,
            head: event.digest(),
            live: event.authority.as_ref().map(|keys| Live {
                authority: keys.clone(),
                next: event.next,
            }),
        })
    }

    /// The state after `event`, which a log that was verified holds at
    /// `sequence` with the digest `head`.
    pub(super) fn of_held(
        identity: Identity,
        sequence: u64,
        head: [u8; 32],
        event: &KeyEvent,
    ) -> Self {
        Self {
            identity,
            sequence,
            head,
            live: event.authority.as_ref().map(|keys| Live {
                authority: keys.clone(),
                next: event.next,
            }),
        }
    }

    /// The identity.
    pub const fn identity(&self) -> Identity {
        self.identity
    }

    /// The sequence number of the head.
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// The number of events up to the head. `None` only for a head at
    /// sequence number 2^64 - 1, whose count a page cannot state.
    pub const fn count(&self) -> Option<u64> {
        self.sequence.checked_add(1)
    }

    /// The digest of the head: the key state a credential names.
    pub const fn head(&self) -> &[u8; 32] {
        &self.head
    }

    /// The authority keys of the head, which sign its credentials; `None`
    /// exactly when the identity is abandoned.
    pub fn authority_keys(&self) -> Option<&CompositePublicKey> {
        self.live.as_ref().map(|live| &live.authority)
    }

    /// The head's commitment to the rotation keys of the next kit: all
    /// zero exactly when the identity is abandoned.
    pub fn next_commitment(&self) -> &[u8; 32] {
        self.live.as_ref().map_or(&NO_COMMITMENT, |live| &live.next)
    }

    /// Whether the head commits to nothing: the identity was abandoned.
    /// Its authority keys are then gone too.
    pub const fn is_abandoned(&self) -> bool {
        self.live.is_none()
    }

    /// The fixed-size state, 2088 bytes: the identity, the sequence number
    /// and digest of the head, its authority keys (zero once abandoned)
    /// and its commitment.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(KEY_STATE_LEN);
        out.extend_from_slice(self.identity.as_bytes());
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.head);
        push_optional_key(&mut out, self.authority_keys());
        out.extend_from_slice(self.next_commitment());
        out
    }
}

impl fmt::Debug for KeyState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyState")
            .field("sequence", &self.sequence)
            .field("abandoned", &self.is_abandoned())
            .finish_non_exhaustive()
    }
}

/// Verifies a whole log from its inception (section 16.2) and returns the
/// state at its head.
pub fn verify_log(events: &[KeyEvent]) -> Result<KeyState, LogError> {
    let (first, rest) = events.split_first().ok_or(LogError::Empty)?;
    let mut state = KeyState::incept(first)?;
    for event in rest {
        state = state.apply(event)?;
    }
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The last sequence number is valid, and an event that would wrap it
    /// is refused though it is signed and right in everything else.
    #[test]
    fn a_sequence_number_past_the_last_is_refused() {
        let key = |byte| CompositeSecretKey::from_seed(&[byte; 64]).unwrap();
        let [authority, rotation, next, next_rotation] = [1, 2, 3, 4].map(key);
        let state = KeyState {
            identity: Identity::from_bytes([2; 32]),
            sequence: u64::MAX - 1,
            head: [3; 32],
            live: Some(Live {
                authority: authority.public_key().clone(),
                next: rotation.public_key().commitment(),
            }),
        };
        let signed = |sequence, previous, authority: &CompositeSecretKey, rotation, next| {
            let rotation: &CompositeSecretKey = rotation;
            let mut event = KeyEvent {
                kind: EventKind::Rotation,
                identity: [2; 32],
                sequence,
                previous,
                authority: Some(authority.public_key().clone()),
                rotation: Some(rotation.public_key().clone()),
                next,
                signature: CompositeSignature::from_bytes([0; COMPOSITE_SIGNATURE_LEN]),
            };
            event.signature = rotation
                .sign_deterministic(SignatureContext::KeyEvent, &event.signed_bytes())
                .unwrap();
            event
        };
        let last = signed(
            u64::MAX,
            [3; 32],
            &next,
            &rotation,
            next_rotation.public_key().commitment(),
        );
        let state = state.apply(&last).unwrap();
        assert_eq!(state.sequence(), u64::MAX);
        assert_eq!(state.count(), None);
        for sequence in [0, u64::MAX] {
            let event = signed(sequence, *state.head(), &authority, &next_rotation, [9; 32]);
            assert_eq!(state.apply(&event).err(), Some(LogError::SequenceOverflow));
        }
    }

    #[test]
    fn debug_output_shows_no_keys() {
        let state = KeyState {
            identity: Identity::from_bytes([2; 32]),
            sequence: 5,
            head: [3; 32],
            live: None,
        };
        assert_eq!(
            format!("{state:?}"),
            "KeyState { sequence: 5, abandoned: true, .. }"
        );
    }
}
