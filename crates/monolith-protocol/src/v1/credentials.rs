//! The transport credentials a contact is trusted with, and how they change
//! (`docs/PROTOCOL.md` section 11.4, rule F4).
//!
//! A credential says "this identity issued these transport keys and this
//! endpoint". That it verifies under the head of the identity's log is
//! necessary for its transport keys to stand for a contact, and it is not
//! enough. Which keys stand for a contact today is local state, and
//! [`Credentials`] holds it. A valid signature alone never replaces them;
//! new keys take over only through continuity from the current ones or
//! through an explicit confirmation by the user.
//!
//! The states of a pair of transport keys, for one contact:
//!
//! - Active. The keys that authenticate the contact. There is exactly one
//!   pair. Until the first credential of a new contact has arrived, the
//!   card the user imported stands for it ([`ActiveCredential::Card`]).
//! - Authorized successor. Newer keys that the identity announced in an
//!   EndpointUpdate on a session made with the active keys. The active keys
//!   stay active. The successor takes over when its holder proves it in a
//!   handshake.
//! - Pending successor. Newer keys that arrived any other way. They give no
//!   standing and take over only when the user confirms exactly that
//!   credential.
//! - Retired. The keys that were active before the last change. A credential
//!   that states them never opens a contact session again, whatever its
//!   position. Only that one pair is remembered.
//!
//! Positions. Credentials of one identity are ordered by the sequence number
//! of the key state they are under, then by epoch, in the log the receiver
//! holds. An older credential changes nothing from any source.
//!
//! A capability in a card plays no part in any of this. The one that a
//! request to the contact carries is kept beside the credentials and changes
//! only with a card the user imports.

use monolith_identity::OnionServiceKey;
use monolith_identity::v1::{Identity, KeyLog, TRANSPORT_COMMITMENT_LEN};

use super::V1Error;
use super::card::Card;
use super::credential::VerifiedCredential;
use crate::card::InvitationCapability;

/// The commitment to a pair of transport keys. Two credentials state the
/// same keys exactly if their commitments are equal: the commitment is a
/// SHA-256 digest of both keys.
type Keys = [u8; TRANSPORT_COMMITMENT_LEN];

/// Where a credential stands among those of its identity: the sequence
/// number of its key state, then its epoch (section 11.4, order).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Position {
    sequence: u64,
    epoch: u64,
}

/// What a credential states, or a card that stands for one.
#[derive(Clone, Copy)]
struct Statement<'a> {
    position: Position,
    keys: &'a Keys,
    endpoint: &'a OnionServiceKey,
}

impl<'a> Statement<'a> {
    const fn of(credential: &'a VerifiedCredential) -> Self {
        Self {
            position: Position {
                sequence: credential.sequence(),
                epoch: credential.epoch().get(),
            },
            keys: credential.transport_commitment(),
            endpoint: credential.endpoint(),
        }
    }

    const fn of_card(card: &'a Card, sequence: u64) -> Self {
        Self {
            position: Position {
                sequence,
                epoch: card.epoch().get(),
            },
            keys: card.transport_commitment(),
            endpoint: card.endpoint(),
        }
    }

    /// The same keys and endpoint: at one position, the same statement.
    fn agrees_with(&self, other: &Self) -> bool {
        self.keys == other.keys && self.endpoint == other.endpoint
    }
}

/// What stands for the active credential of a contact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActiveCredential {
    /// The card the user imported, until a credential of the identity has
    /// arrived (section 11.4, first contact). An unverified claim; nothing
    /// is dialed with it but the fetch that replaces it. It holds no
    /// capability: that is [`Credentials::invitation`].
    Card(Box<Card>),
    /// The newest credential accepted for the active transport keys.
    Credential(Box<VerifiedCredential>),
}

impl ActiveCredential {
    /// The commitment to the active transport keys.
    pub fn transport_commitment(&self) -> &[u8; TRANSPORT_COMMITMENT_LEN] {
        match self {
            Self::Card(card) => card.transport_commitment(),
            Self::Credential(credential) => credential.transport_commitment(),
        }
    }

    /// The endpoint it states.
    pub fn endpoint(&self) -> &OnionServiceKey {
        match self {
            Self::Card(card) => card.endpoint(),
            Self::Credential(credential) => credential.endpoint(),
        }
    }

    /// The key state it is under.
    pub fn key_state(&self) -> &[u8; 32] {
        match self {
            Self::Card(card) => card.key_state(),
            Self::Credential(credential) => credential.key_state(),
        }
    }

    /// The credential, if one has arrived.
    pub fn credential(&self) -> Option<&VerifiedCredential> {
        match self {
            Self::Card(_) => None,
            Self::Credential(credential) => Some(credential),
        }
    }

    /// The card that states the same, without a capability.
    pub fn card(&self) -> Card {
        match self {
            Self::Card(card) => card.as_ref().clone(),
            Self::Credential(credential) => Card::for_credential(credential.credential(), None),
        }
    }

    fn identity(&self) -> &Identity {
        match self {
            Self::Card(card) => card.identity(),
            Self::Credential(credential) => credential.identity(),
        }
    }

    /// What it states, with its position in `log`; `None` for a card whose
    /// key state the log does not hold.
    fn statement(&self, log: &KeyLog) -> Option<Statement<'_>> {
        Some(match self {
            Self::Card(card) => Statement::of_card(card, log.position(card.key_state())?),
            Self::Credential(credential) => Statement::of(credential),
        })
    }
}

/// What a credential is, compared with the credentials of its identity
/// (section 11.4). It does not depend on where the credential came from:
/// that decides only what is done about it ([`Source`],
/// [`CredentialChange`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Relation {
    /// The statement of the active credential.
    Same,
    /// An older credential of the active transport keys.
    OlderActiveKeys,
    /// A newer credential of the active transport keys.
    NewerActiveKeys,
    /// A credential of the authorized successor's keys, not older than the
    /// announced one. `same` is true for the announced statement itself.
    Successor {
        /// It makes the statement of the announced credential.
        same: bool,
    },
    /// Other keys, newer than the active credential and than the authorized
    /// successor, if there is one.
    NewKeys,
    /// The position of the active credential or of the authorized successor
    /// with another statement.
    Conflict,
    /// The retired keys; other keys not newer than the active credential or
    /// than the authorized successor; or the authorized keys in a
    /// credential older than the announced one.
    Stale,
}

/// Where a credential comes from, which decides what may be done with it.
#[derive(Clone, Copy, Debug)]
pub enum Source<'a> {
    /// A handshake proved that the peer holds its transport keys: the
    /// credential of message 3, or the one that was dialed.
    Proven,
    /// An EndpointUpdate carried it on a session whose peer is the given
    /// credential, whose transport keys the handshake proved.
    Announced(&'a VerifiedCredential),
    /// A fetch brought it, made with the credential or card held (section
    /// 18): nothing proves that its keys answer.
    Fetched,
    /// A fetch brought it, made with a card the user imported by hand, with
    /// the capability of that card.
    Imported(Holding, Option<&'a InvitationCapability>),
    /// The user confirmed it, as shown: the pending successor.
    Confirmed,
}

/// How the identity of an imported card is held.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Holding {
    /// The user imported a card of this identity and has not seen an
    /// acceptance. An import is the user's choice of the card to use.
    Requested,
    /// An accepted contact. An import is never a change of keys.
    Accepted,
}

/// What an event did to the credentials of a contact.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CredentialChange {
    /// It states what is held. Nothing changes, but for an import for a
    /// requested contact, which takes the capability of the card.
    Unchanged,
    /// An older credential of the active transport keys. It changes
    /// nothing; in a handshake its holder is the contact.
    Superseded,
    /// It is now the active credential, with the active transport keys: a
    /// newer one, or the first one of a contact held by its card. Where
    /// Monolith dials is still the user's decision.
    Advanced,
    /// Its keys are the authorized successor; the active keys stay active.
    Authorized,
    /// It is held as the pending successor and gives no standing until the
    /// user confirms it.
    Pending,
    /// A successor took over. The previous active keys are retired, and
    /// sessions authenticated with them no longer stand for the contact.
    Promoted,
    /// Two statements of the identity for one position. Nothing changes;
    /// the user is told.
    Conflict,
    /// Nothing changes.
    Stale,
    /// An EndpointUpdate on a session that was not authenticated with the
    /// active keys. It proves no continuity. Nothing changes.
    NoContinuity,
}

/// The result of evaluating a credential against those held: what it is,
/// what it does, and the credentials after it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evaluation {
    /// What the credential is, whatever its source. `None` for an
    /// announcement without continuity, which is refused before the
    /// credential is looked at, and for a confirmation.
    pub relation: Option<Relation>,
    /// What it does.
    pub change: CredentialChange,
    /// The credentials after the event, if they change.
    next: Option<Credentials>,
    /// The transport keys the event retires.
    retires: Option<Keys>,
}

impl Evaluation {
    /// The credentials after the event, if they change.
    pub const fn next(&self) -> Option<&Credentials> {
        self.next.as_ref()
    }

    /// The commitment to the transport keys that the event retires: the
    /// active ones before a promotion. Sessions authenticated with them
    /// lose their standing.
    pub const fn retires(&self) -> Option<&[u8; TRANSPORT_COMMITMENT_LEN]> {
        self.retires.as_ref()
    }
}

/// The transport credentials of one contact.
///
/// Invariants, kept by every function:
///
/// - Every credential held is of one identity, and was verified under an
///   event of the log held of it: a successor is held only with a log that
///   holds the key state of the active credential.
/// - A successor is newer than the active credential and states other keys
///   than the active and the retired ones.
/// - The pending successor is newer than the authorized one, if there is
///   one, and the two state different keys.
/// - Only a held pending credential can be marked as imported.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credentials {
    active: ActiveCredential,
    authorized: Option<Box<VerifiedCredential>>,
    pending: Option<Box<VerifiedCredential>>,
    /// The pending credential came with a card the user imported. One that
    /// a peer presents does not take its place.
    pending_imported: bool,
    retired: Option<Keys>,
    /// The capability a contact request to this identity carries.
    invitation: Option<InvitationCapability>,
}

impl Credentials {
    /// The credentials of an identity whose card the user imported: the
    /// card stands for the active credential, and its capability, if any,
    /// is what a request carries.
    pub fn of_card(card: &Card) -> Self {
        Self {
            active: ActiveCredential::Card(Box::new(card.with_capability(None))),
            authorized: None,
            pending: None,
            pending_imported: false,
            retired: None,
            invitation: card.capability().cloned(),
        }
    }

    /// The credentials of an identity whose request the user accepted: the
    /// credential its session verified is active.
    pub fn of_credential(credential: VerifiedCredential) -> Self {
        Self {
            active: ActiveCredential::Credential(Box::new(credential)),
            authorized: None,
            pending: None,
            pending_imported: false,
            retired: None,
            invitation: None,
        }
    }

    /// Rebuilds credentials that were stored, from their parts and the log
    /// stored with them.
    ///
    /// Stored credentials are checked as strictly as the functions that
    /// made them, so that a store that was damaged or written by a faulty
    /// version never holds a state that no transition could have produced:
    /// anything else is [`V1Error::InvalidRecord`]. The caller verified each
    /// credential under the event of `log` it names.
    pub fn restore(
        active: ActiveCredential,
        authorized: Option<VerifiedCredential>,
        pending: Option<VerifiedCredential>,
        pending_imported: bool,
        retired: Option<[u8; TRANSPORT_COMMITMENT_LEN]>,
        invitation: Option<InvitationCapability>,
        log: Option<&KeyLog>,
    ) -> Result<Self, V1Error> {
        let credentials = Self {
            active,
            authorized: authorized.map(Box::new),
            pending: pending.map(Box::new),
            pending_imported,
            retired,
            invitation,
        };
        if matches!(&credentials.active, ActiveCredential::Card(card) if card.capability().is_some())
        {
            return Err(V1Error::InvalidRecord);
        }
        let identity = credentials.identity();
        let held = [
            credentials.active.credential(),
            credentials.authorized.as_deref(),
            credentials.pending.as_deref(),
        ];
        for credential in held.into_iter().flatten() {
            let known = log.is_some_and(|log| {
                log.identity() == *identity
                    && log.position(credential.key_state()) == Some(credential.sequence())
            });
            if credential.identity() != identity || !known {
                return Err(V1Error::InvalidRecord);
            }
        }
        // A pending successor is under the head: following a rotation drops
        // it.
        if let (Some(pending), Some(log)) = (&credentials.pending, log) {
            if pending.key_state() != log.head().head() {
                return Err(V1Error::InvalidRecord);
            }
        }
        let mut pruned = credentials.clone();
        pruned.prune(log);
        if pruned != credentials
            || credentials.retired.as_ref() == Some(credentials.active.transport_commitment())
        {
            return Err(V1Error::InvalidRecord);
        }
        Ok(credentials)
    }

    /// The identity.
    pub fn identity(&self) -> &Identity {
        self.active.identity()
    }

    /// The active credential, or the card that stands for it.
    pub const fn active(&self) -> &ActiveCredential {
        &self.active
    }

    /// The authorized successor, if there is one. After a rotation of the
    /// identity its credential may be under an earlier key state than the
    /// head; its keys stay authorized, and it is not dialed.
    pub fn authorized_successor(&self) -> Option<&VerifiedCredential> {
        self.authorized.as_deref()
    }

    /// The pending successor, if there is one.
    pub fn pending_successor(&self) -> Option<&VerifiedCredential> {
        self.pending.as_deref()
    }

    /// Returns true if the pending successor came with a card the user
    /// imported, false if it was presented or there is none.
    pub const fn pending_was_imported(&self) -> bool {
        self.pending_imported
    }

    /// The commitment to the transport keys that were active before the
    /// last change, if there was a change.
    pub const fn retired(&self) -> Option<&[u8; TRANSPORT_COMMITMENT_LEN]> {
        self.retired.as_ref()
    }

    /// The capability a contact request to this identity carries.
    pub const fn invitation(&self) -> Option<&InvitationCapability> {
        self.invitation.as_ref()
    }

    /// Returns true if `credential` states the active transport keys of
    /// this identity.
    pub fn states_active_keys(&self, credential: &VerifiedCredential) -> bool {
        credential.identity() == self.identity()
            && credential.transport_commitment() == self.active.transport_commitment()
    }

    /// Classifies a statement. This is the one place that decides what a
    /// credential is; every source goes through it.
    fn relation_of(&self, log: &KeyLog, it: &Statement<'_>) -> Result<Relation, V1Error> {
        if self.retired.as_ref() == Some(it.keys) {
            return Ok(Relation::Stale);
        }
        let active = self.active.statement(log).ok_or(V1Error::UnknownKeyState)?;
        let active_keys = it.keys == active.keys;
        match it.position.cmp(&active.position) {
            core::cmp::Ordering::Equal if it.agrees_with(&active) => return Ok(Relation::Same),
            core::cmp::Ordering::Equal => return Ok(Relation::Conflict),
            core::cmp::Ordering::Less if active_keys => return Ok(Relation::OlderActiveKeys),
            core::cmp::Ordering::Less => return Ok(Relation::Stale),
            core::cmp::Ordering::Greater => {}
        }
        let authorized = self.authorized.as_deref().map(Statement::of);
        if authorized.is_some_and(|held| held.position == it.position && !held.agrees_with(it)) {
            return Ok(Relation::Conflict);
        }
        if active_keys {
            return Ok(Relation::NewerActiveKeys);
        }
        Ok(match authorized {
            None => Relation::NewKeys,
            Some(held) if it.position < held.position => Relation::Stale,
            Some(held) if it.keys == held.keys => Relation::Successor {
                same: it.position == held.position,
            },
            // Newer than the announced successor, with keys of its own. At
            // the same position it would be a conflict, above.
            Some(_) => Relation::NewKeys,
        })
    }

    /// Classifies a credential (section 11.4).
    ///
    /// Fails with [`V1Error::WrongIdentity`] for another identity, with
    /// [`V1Error::NotHead`] unless it is under the head of `log`, the log
    /// held of the identity, and with [`V1Error::UnknownKeyState`] if the
    /// card that stands for the active credential names no event of `log`.
    pub fn relation(
        &self,
        log: &KeyLog,
        credential: &VerifiedCredential,
    ) -> Result<Relation, V1Error> {
        if credential.identity() != self.identity() || log.identity() != *self.identity() {
            return Err(V1Error::WrongIdentity);
        }
        if credential.key_state() != log.head().head() {
            return Err(V1Error::NotHead);
        }
        self.relation_of(log, &Statement::of(credential))
    }

    /// Classifies what a card the user imported states, before its
    /// credential has been fetched. `None` if the log held, or its absence,
    /// does not say where the card stands.
    ///
    /// The card is an unverified claim: the answer decides only whether its
    /// credential is worth fetching.
    pub(super) fn card_relation(
        &self,
        log: Option<&KeyLog>,
        card: &Card,
    ) -> Result<Option<Relation>, V1Error> {
        if card.identity() != self.identity() {
            return Err(V1Error::WrongIdentity);
        }
        if self.active.card() == card.with_capability(None) {
            return Ok(Some(Relation::Same));
        }
        if self.retired.as_ref() == Some(card.transport_commitment()) {
            return Ok(Some(Relation::Stale));
        }
        let Some(log) = log else {
            return Ok(None);
        };
        let Some(sequence) = log.position(card.key_state()) else {
            return Ok(None);
        };
        match self.relation_of(log, &Statement::of_card(card, sequence)) {
            Ok(relation) => Ok(Some(relation)),
            Err(V1Error::UnknownKeyState) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Decides what `credential` from `source` does to these credentials,
    /// without changing them. [`Self::apply`] makes the change.
    ///
    /// | Relation | Proven | Announced | Fetched, or imported and accepted | Imported, requested |
    /// | --- | --- | --- | --- | --- |
    /// | `Same` | `Unchanged` | `Unchanged` | `Unchanged` | `Unchanged`, capability taken |
    /// | `OlderActiveKeys` | `Superseded` | `Superseded` | `Superseded` | `Superseded` |
    /// | `NewerActiveKeys` | `Advanced` | `Advanced` | `Advanced` | `Advanced`, capability taken |
    /// | `Successor`, same | `Promoted` | `Unchanged` | `Unchanged` | `Promoted`, capability taken |
    /// | `Successor`, newer | `Promoted` | `Authorized` | see below | `Promoted`, capability taken |
    /// | `NewKeys` | `Pending` | `Authorized` | `Pending` | `Promoted`, capability taken |
    /// | `Conflict` | `Conflict` | `Conflict` | `Conflict` | `Conflict` |
    /// | `Stale` | `Stale` | `Stale` | `Stale` | `Stale` |
    ///
    /// `Same` while a card stands for the active credential is `Advanced`:
    /// the credential takes the place of the card.
    ///
    /// A fetched credential of the authorized keys is `Authorized` if the
    /// announced one is under an earlier key state than the head, and
    /// `Unchanged` otherwise. After a rotation the announced credential can
    /// no longer be dialed, while its keys stay authorized; a credential of
    /// them under the new head only makes them dialable again. Under one key
    /// state a fetch does not move the announcement, since it proves no
    /// continuity.
    ///
    /// An announcement on a session that was not made with the active keys
    /// is `NoContinuity` before the credential is looked at. A confirmation
    /// promotes the pending successor if `credential` is that very
    /// statement, and fails with [`V1Error::NotThatCredential`] otherwise,
    /// so that a pending credential that changed after it was shown is never
    /// confirmed in its place. A pending credential that came with a card
    /// the user imported is not replaced by a presented or fetched one; the
    /// result is still `Pending`.
    ///
    /// Fails as [`Self::relation`] does.
    pub fn evaluate(
        &self,
        log: &KeyLog,
        credential: &VerifiedCredential,
        source: Source<'_>,
    ) -> Result<Evaluation, V1Error> {
        let mut next = self.clone();
        let (relation, change) = next.step(log, credential, source)?;
        let retires =
            (change == CredentialChange::Promoted).then(|| *self.active.transport_commitment());
        let next = (next != *self).then_some(next);
        Ok(Evaluation {
            relation,
            change,
            next,
            retires,
        })
    }

    /// Evaluates `credential` from `source` ([`Self::evaluate`]) and records
    /// the change.
    pub fn apply(
        &mut self,
        log: &KeyLog,
        credential: &VerifiedCredential,
        source: Source<'_>,
    ) -> Result<CredentialChange, V1Error> {
        let evaluation = self.evaluate(log, credential, source)?;
        if let Some(next) = evaluation.next {
            *self = next;
        }
        Ok(evaluation.change)
    }

    /// The table of [`Self::evaluate`], applied to `self`.
    fn step(
        &mut self,
        log: &KeyLog,
        credential: &VerifiedCredential,
        source: Source<'_>,
    ) -> Result<(Option<Relation>, CredentialChange), V1Error> {
        if let Source::Announced(session) = source {
            if session.identity() != self.identity() || credential.identity() != self.identity() {
                return Err(V1Error::WrongIdentity);
            }
            if !self.states_active_keys(session) {
                return Ok((None, CredentialChange::NoContinuity));
            }
        }
        let relation = self.relation(log, credential)?;
        if matches!(source, Source::Confirmed) {
            if self.pending.as_deref() != Some(credential) {
                return Err(V1Error::NotThatCredential);
            }
            return Ok((None, self.promote(log, credential)));
        }
        let chosen = match source {
            Source::Imported(Holding::Requested, capability) => Some(capability.cloned()),
            _ => None,
        };
        let change = match relation {
            Relation::Conflict => CredentialChange::Conflict,
            Relation::Stale => CredentialChange::Stale,
            Relation::OlderActiveKeys => CredentialChange::Superseded,
            Relation::Same if self.active.credential().is_some() => CredentialChange::Unchanged,
            Relation::Same | Relation::NewerActiveKeys => {
                self.active = ActiveCredential::Credential(Box::new(credential.clone()));
                self.prune(Some(log));
                CredentialChange::Advanced
            }
            Relation::Successor { same } => match source {
                Source::Announced(_) if same => CredentialChange::Unchanged,
                Source::Announced(_) => self.authorize(log, credential),
                Source::Proven => self.promote(log, credential),
                _ if chosen.is_some() => self.promote(log, credential),
                _ => {
                    let superseded = self
                        .authorized
                        .as_deref()
                        .is_some_and(|held| held.key_state() != log.head().head());
                    if superseded {
                        self.authorize(log, credential)
                    } else {
                        CredentialChange::Unchanged
                    }
                }
            },
            Relation::NewKeys => match source {
                Source::Announced(_) => self.authorize(log, credential),
                _ if chosen.is_some() => self.promote(log, credential),
                Source::Imported(..) => self.hold_pending(log, credential, true),
                _ => self.hold_pending(log, credential, false),
            },
        };
        if let Some(capability) = chosen {
            if matches!(
                change,
                CredentialChange::Unchanged
                    | CredentialChange::Advanced
                    | CredentialChange::Promoted
            ) {
                self.invitation = capability;
            }
        }
        Ok((Some(relation), change))
    }

    /// The identity rotated: the log moved to a later head (section 11.4,
    /// following a rotation). The active keys stay active, the authorized
    /// keys authorized and the retired ones retired, though credentials
    /// under the new head have yet to arrive; the pending successor is
    /// dropped.
    pub(super) fn follow_rotation(&mut self) {
        self.pending = None;
        self.pending_imported = false;
    }

    /// The user's card takes the place of the one that stands for the
    /// active credential, which nothing has verified yet.
    pub(super) fn replace_card(&mut self, card: &Card) {
        let previous = *self.active.transport_commitment();
        let retired = if previous == *card.transport_commitment() {
            self.retired
        } else {
            Some(previous)
        };
        *self = Self {
            retired,
            ..Self::of_card(card)
        };
    }

    /// The capability of a card that states what is held already.
    pub(super) fn take_capability(&mut self, card: &Card) {
        self.invitation = card.capability().cloned();
    }

    /// A newer credential with other keys, announced through the active
    /// keys, becomes the authorized successor.
    fn authorize(&mut self, log: &KeyLog, credential: &VerifiedCredential) -> CredentialChange {
        self.authorized = Some(Box::new(credential.clone()));
        self.prune(Some(log));
        CredentialChange::Authorized
    }

    /// A successor takes over. The previous active keys are retired.
    fn promote(&mut self, log: &KeyLog, credential: &VerifiedCredential) -> CredentialChange {
        self.retired = Some(*self.active.transport_commitment());
        self.active = ActiveCredential::Credential(Box::new(credential.clone()));
        self.authorized = None;
        self.prune(Some(log));
        CredentialChange::Promoted
    }

    /// Holds `credential` as the pending successor. One the user's card
    /// brought replaces any; another one only if it is newer than the held
    /// one and the held one is not the user's.
    fn hold_pending(
        &mut self,
        log: &KeyLog,
        credential: &VerifiedCredential,
        imported: bool,
    ) -> CredentialChange {
        let keep = !imported
            && self.pending.as_deref().is_some_and(|held| {
                self.pending_imported
                    || Statement::of(held).position >= Statement::of(credential).position
            });
        if !keep {
            self.pending = Some(Box::new(credential.clone()));
            self.pending_imported = imported;
        }
        self.prune(Some(log));
        CredentialChange::Pending
    }

    /// Drops successors that no longer satisfy the invariants: not newer
    /// than the active credential, stating the active or the retired keys, a
    /// pending one with the keys that are authorized, or a pending one that
    /// is not newer than the authorized successor, which the identity
    /// superseded through its active keys.
    fn prune(&mut self, log: Option<&KeyLog>) {
        let active = log.and_then(|log| self.active.statement(log));
        let valid = |credential: &VerifiedCredential| {
            let it = Statement::of(credential);
            active.is_some_and(|active| active.position < it.position && active.keys != it.keys)
                && self.retired.as_ref() != Some(it.keys)
        };
        let keep_authorized = self.authorized.as_deref().is_some_and(valid);
        let authorized = self.authorized.as_deref().filter(|_| keep_authorized);
        let keep_pending = self.pending.as_deref().is_some_and(|pending| {
            let it = Statement::of(pending);
            valid(pending)
                && authorized
                    .map(Statement::of)
                    .is_none_or(|held| held.keys != it.keys && held.position < it.position)
        });
        if !keep_authorized {
            self.authorized = None;
        }
        if !keep_pending {
            self.pending = None;
        }
        self.pending_imported &= self.pending.is_some();
    }
}

#[cfg(test)]
mod tests;
