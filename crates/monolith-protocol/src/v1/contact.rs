//! What a side holds of another identity, and the standing it gives a
//! session (`docs/PROTOCOL.md` sections 6.2, 11.4, 11.6 and 16.3).
//!
//! A credential of a known identity reaches the local side in five ways: a
//! peer presents it in an inbound handshake, an outbound handshake proves
//! the keys of the one that was dialed, a contact announces it, a fetch
//! brings it, or the user confirms it as the pending successor. Each goes
//! through [`HeldIdentity`], which takes the log first, refuses everything
//! of an identity in conflict or abandoned, and then asks the one decision
//! about credentials, [`Credentials::evaluate`]. Nothing else interprets a
//! credential of a known identity.
//!
//! Four things are kept apart, and the types say which of them holds:
//!
//! 1. that a credential decodes: [`super::Credential`];
//! 2. that it verified under a key state: [`VerifiedCredential`];
//! 3. that this key state is the head of the log held now, and the record
//!    neither in conflict nor abandoned: checked here, in the step that
//!    uses the credential;
//! 4. that its transport keys stand for a contact: the [`Standing`] of an
//!    [`Admission`].
//!
//! That the peer holds the keys is the handshake's to show. The session
//! crate owns the credential a handshake proved and gives it to
//! [`PeerRecord::admit`]; nothing else makes a session.

use monolith_identity::v1::{Identity, KeyLog, Offer, SecondHistory};

use super::V1Error;
use super::card::Card;
use super::credential::VerifiedCredential;
use super::credentials::{CredentialChange, Credentials, Holding, Relation, Source};
use super::follow::RecordView;
use crate::card::InvitationCapability;

/// The kind of record the local side has of an identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RecordKind {
    /// No record: never seen, or a contact the user deleted.
    None,
    /// The user declined a request from this identity.
    Declined,
    /// The user blocked this identity.
    Blocked,
    /// The user imported a card of this identity and has not seen an
    /// acceptance.
    Requested,
    /// An accepted contact.
    Accepted,
}

impl RecordKind {
    /// Returns true for the kinds that hold an identity: requested and
    /// accepted contacts.
    pub const fn is_contact(self) -> bool {
        matches!(self, Self::Requested | Self::Accepted)
    }

    /// The standing of a session with a peer of this kind whose transport
    /// keys stand for it.
    const fn as_standing(self) -> Standing {
        match self {
            Self::None => Standing::None,
            Self::Declined => Standing::Declined,
            Self::Blocked => Standing::Blocked,
            Self::Requested => Standing::Requested,
            Self::Accepted => Standing::Accepted,
        }
    }
}

/// The standing of an authenticated peer for one session (section 6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Standing {
    /// No record of this identity.
    None,
    /// The user declined a request from this identity.
    Declined,
    /// The user blocked this identity.
    Blocked,
    /// The identity is held as a contact, but the credential of this
    /// session does not stand for it: other transport keys than the active
    /// ones that are not newer than what is held, the retired ones, or
    /// another statement at the position of a credential held. For this
    /// session the peer is not a contact.
    StaleCredential,
    /// The identity is held as a contact, and the peer proved newer
    /// transport keys that did not come through the active ones. They are
    /// held as the pending successor. For this session the peer is not a
    /// contact.
    PendingSuccessor,
    /// The user imported this identity's card and has not seen an
    /// acceptance.
    Requested,
    /// An accepted contact.
    Accepted,
}

impl Standing {
    /// Returns true for the standings of a contact: those that count
    /// against the budget of contact sessions, that can become a contact
    /// session, and that alone let a peer learn the local identity.
    pub const fn is_contact(self) -> bool {
        matches!(self, Self::Requested | Self::Accepted)
    }
}

/// The standing the record of an identity gives to one session, and what
/// the credential of the session did to the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Admission {
    /// The standing of the peer for this session.
    pub standing: Standing,
    /// For an identity held as a contact: what the credential did to its
    /// credentials. [`CredentialChange::Promoted`] means that sessions of
    /// the previous transport keys no longer stand for the contact.
    /// `Pending` and `Conflict` are for the user. Nothing of this is
    /// visible to the peer.
    pub change: Option<CredentialChange>,
}

impl Admission {
    /// Returns true if the peer may learn the local identity: the transport
    /// keys it proved stand, as of this admission, for an identity held as
    /// a requested or accepted contact. An initiator writes message 3, which
    /// carries its identity, card and credential, only then (section 4.4,
    /// check 3).
    pub const fn may_learn_local_identity(&self) -> bool {
        self.standing.is_contact()
    }
}

/// Why the record of an identity opens no session at all (sections 6.2 and
/// 16.3). The peer sees the connection end, as after any failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// The record is in conflict, from before or by what this connection
    /// brought.
    Conflict,
    /// The identity is abandoned, from before or by what this connection
    /// brought.
    Abandoned,
    /// The credential is not under the head of the log held: the record
    /// went on while the connection was made.
    NotHead,
    /// A longer log of the identity was verified and the installation had
    /// no room to keep it ([`HeldIdentity::not_kept`]). Until it has, the
    /// keys of the log it holds may be superseded, so it trusts none.
    NotKept,
}

/// What a log did to the record of an identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogChange {
    /// Nothing new.
    Unchanged,
    /// Its events were taken. If some were held before, the record now
    /// follows a rotation: sessions under the previous head no longer
    /// stand.
    Taken,
    /// The identity is abandoned, by these events or from before. The
    /// record opens no session again.
    Abandoned,
    /// The record is in conflict, by these events or from before. It opens
    /// no session until the user deletes it.
    Conflict,
}

/// What a card the user imported means for an identity already held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardImport {
    /// The card states what is held or something older, and nothing has to
    /// be fetched: `Unchanged`, `Superseded`, `Stale` or `Conflict`. For a
    /// requested contact `Unchanged` took the capability of the card.
    Judged(CredentialChange),
    /// The card is newer than what is held, or the log held does not say.
    /// It is kept, and its credential is judged once it has been fetched
    /// with this card.
    ToFetch,
}

/// What the local side holds of an identity it holds as a contact or as
/// requested (section 16.3): its log, a conflict mark with its evidence,
/// its credentials, and a card the user imported whose credential has not
/// been fetched yet.
///
/// The log only ever grows, the conflict mark is never taken back, and an
/// abandonment is the last event of the log; the user may only delete the
/// record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldIdentity {
    /// `None` until a first page of the log has been verified.
    log: Option<KeyLog>,
    conflict: Option<SecondHistory>,
    credentials: Credentials,
    imported: Option<Card>,
    not_kept: Option<NotKept>,
}

/// The head of a log of a held identity that was verified, went further
/// than the log held, and was not kept: storing it would have passed a
/// limit of the installation (`docs/RESOURCE_LIMITS.md`, P14). It is a limit
/// of the local storage, not of the protocol.
///
/// The record opens no session and takes no credential until it holds a
/// log with that event, since the keys of the log it holds may have been
/// superseded. Nothing of the log held is dropped, and a log that brings no
/// more than what fits is taken as before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotKept {
    /// The number of events of the log that was not kept.
    pub count: u64,
    /// The digest of its last event.
    pub head: [u8; 32],
    /// Its last event abandons the identity.
    pub abandoned: bool,
}

impl HeldIdentity {
    /// What is held of an identity whose card the user imported: the card
    /// alone.
    pub fn of_card(card: &Card) -> Self {
        Self {
            log: None,
            conflict: None,
            credentials: Credentials::of_card(card),
            imported: None,
            not_kept: None,
        }
    }

    /// What is held of an identity whose request the user accepted: the log
    /// and the credential its session verified (section 12).
    pub fn of_request(log: KeyLog, credential: VerifiedCredential) -> Result<Self, V1Error> {
        if *credential.identity() != log.identity() {
            return Err(V1Error::WrongIdentity);
        }
        if credential.key_state() != log.head().head() {
            return Err(V1Error::NotHead);
        }
        Ok(Self {
            log: Some(log),
            conflict: None,
            credentials: Credentials::of_credential(credential),
            imported: None,
            not_kept: None,
        })
    }

    /// Rebuilds a record that was stored, from a log verified again
    /// ([`KeyLog::new`]), evidence checked against it
    /// ([`KeyLog::second_history`]), credentials ([`Credentials::restore`]
    /// with the same log) and the head of a log that was not kept. That
    /// head is stored as it was seen; it can only close the record.
    pub fn restore(
        log: Option<KeyLog>,
        conflict: Option<SecondHistory>,
        credentials: Credentials,
        imported: Option<Card>,
        not_kept: Option<NotKept>,
    ) -> Result<Self, V1Error> {
        let identity = *credentials.identity();
        let consistent = log.as_ref().is_none_or(|log| log.identity() == identity)
            && (conflict.is_none() || log.is_some())
            && imported
                .as_ref()
                .is_none_or(|card| *card.identity() == identity)
            && not_kept
                .is_none_or(|not_kept| not_kept.count > log.as_ref().map_or(0, KeyLog::count));
        if consistent {
            Ok(Self {
                log,
                conflict,
                credentials,
                imported,
                not_kept,
            })
        } else {
            Err(V1Error::InvalidRecord)
        }
    }

    /// The identity.
    pub fn identity(&self) -> &Identity {
        self.credentials.identity()
    }

    /// The log held, if any of it has been verified.
    pub const fn log(&self) -> Option<&KeyLog> {
        self.log.as_ref()
    }

    /// The evidence of a second history, if the record is in conflict. The
    /// held event at its sequence number is the other half.
    pub const fn conflict(&self) -> Option<&SecondHistory> {
        self.conflict.as_ref()
    }

    /// Returns true if the identity's log ends in its abandonment.
    pub fn is_abandoned(&self) -> bool {
        self.log
            .as_ref()
            .is_some_and(|log| log.head().is_abandoned())
    }

    /// The credentials.
    pub const fn credentials(&self) -> &Credentials {
        &self.credentials
    }

    /// The card the user imported whose credential has not been fetched.
    pub const fn imported_card(&self) -> Option<&Card> {
        self.imported.as_ref()
    }

    /// The head of a longer log that was verified and not kept, if there is
    /// one.
    pub const fn not_kept(&self) -> Option<&NotKept> {
        self.not_kept.as_ref()
    }

    /// Why this record opens no session, if it opens none. A log that was
    /// not kept and ended in the abandonment of the identity counts as the
    /// abandonment.
    pub fn ended(&self) -> Option<Ended> {
        if self.conflict.is_some() {
            Some(Ended::Conflict)
        } else if self.is_abandoned() || self.not_kept.is_some_and(|not_kept| not_kept.abandoned) {
            Some(Ended::Abandoned)
        } else if self.not_kept.is_some() {
            Some(Ended::NotKept)
        } else {
            None
        }
    }

    /// Records that `log`, a verified log of the identity that goes further
    /// than the log held, could not be kept. A head recorded before stays if
    /// it is further. Nothing else changes.
    ///
    /// Fails with [`V1Error::WrongIdentity`] for the log of another
    /// identity, and with [`V1Error::NotBehind`] if the log held is as long.
    pub fn mark_not_kept(&mut self, log: &KeyLog) -> Result<(), V1Error> {
        if log.identity() != *self.identity() {
            return Err(V1Error::WrongIdentity);
        }
        if log.count() <= self.log.as_ref().map_or(0, KeyLog::count) {
            return Err(V1Error::NotBehind);
        }
        if self
            .not_kept
            .is_none_or(|not_kept| not_kept.count < log.count())
        {
            self.not_kept = Some(NotKept {
                count: log.count(),
                head: *log.head().head(),
                abandoned: log.head().is_abandoned(),
            });
        }
        Ok(())
    }

    /// Returns true if a session whose peer authenticated with `credential`
    /// stands for this contact (S49): the credential is under the head of
    /// the log held, states the active transport keys, and the record is
    /// not in conflict. Under an abandoned head there is no credential.
    ///
    /// For a session admitted as the contact's this is true at admission.
    /// When it turns false, by a promotion, a rotation of the identity, its
    /// abandonment or a conflict, the session is withdrawn before anything
    /// else is done with the contact. A session admitted with another
    /// standing is left to the path of a stranger.
    pub fn stands(&self, credential: &VerifiedCredential) -> bool {
        self.ended().is_none()
            && self
                .log
                .as_ref()
                .is_some_and(|log| credential.key_state() == log.head().head())
            && self.credentials.states_active_keys(credential)
    }

    /// Takes the log of the identity that a connection verified up to the
    /// count its sender stated. It may go further than the log held, stop
    /// earlier, or part from it.
    ///
    /// A second history marks the record in conflict and takes nothing
    /// else. When events are added to events held, the credentials follow
    /// the rotation (section 11.4). Nothing is taken of a record in
    /// conflict.
    ///
    /// Fails with [`V1Error::WrongIdentity`] for the log of another
    /// identity, and with [`V1Error::UnknownKeyState`] while the record
    /// holds only a card and the log does not hold the key state the card
    /// names (section 11.6, rule 2): such a log is not the one the user was
    /// given. The record is the same after an error.
    pub fn take_log(&mut self, log: &KeyLog) -> Result<LogChange, V1Error> {
        let mut next = self.clone();
        let change = next.keep_progress(log)?;
        let anchored = next.log.as_ref().is_some_and(|log| {
            log.position(next.credentials.active().key_state())
                .is_some()
        });
        if !anchored {
            return Err(V1Error::UnknownKeyState);
        }
        *self = next;
        Ok(change)
    }

    /// Keeps the first part of a log that a fetch has to go on with over
    /// another connection (section 17.4), as [`Self::take_log`] does, but
    /// before the log has reached the key state of the card.
    pub fn keep_progress(&mut self, log: &KeyLog) -> Result<LogChange, V1Error> {
        if log.identity() != *self.identity() {
            return Err(V1Error::WrongIdentity);
        }
        if self.conflict.is_some() {
            return Ok(LogChange::Conflict);
        }
        let taken = match &self.log {
            None => {
                self.log = Some(log.clone());
                true
            }
            Some(held) => match held.join(log)? {
                Offer::Held | Offer::Ask(_) => false,
                Offer::Longer(longer) => {
                    self.log = Some(longer);
                    self.credentials.follow_rotation();
                    true
                }
                Offer::SecondHistory(evidence) => {
                    self.conflict = Some(evidence);
                    return Ok(LogChange::Conflict);
                }
            },
        };
        // The head that was not kept is in the log now, or it was of
        // another history and the log held parts from it.
        let reached = self.log.as_ref().is_some_and(|log| {
            self.not_kept
                .is_some_and(|not_kept| log.count() >= not_kept.count)
        });
        if reached {
            self.not_kept = None;
        }
        Ok(if self.is_abandoned() {
            LogChange::Abandoned
        } else if taken {
            LogChange::Taken
        } else {
            LogChange::Unchanged
        })
    }

    /// Marks the record in conflict with evidence a page gave against an
    /// earlier state of the log held. It is checked again against the log
    /// held now, and nothing is marked if it proves nothing there. A mark
    /// set before stays with its evidence.
    pub fn mark_conflict(&mut self, evidence: &SecondHistory) -> Result<LogChange, V1Error> {
        if self.conflict.is_none() {
            let log = self.log.as_ref().ok_or(V1Error::UnknownKeyState)?;
            self.conflict = Some(log.second_history(evidence.event().clone())?);
        }
        Ok(LogChange::Conflict)
    }

    /// Applies `credential` from `source`, after the log that came with it:
    /// rules 1, 3 and 4 of section 11.6 against the record as it is, then
    /// the one decision about credentials.
    fn judge(
        &mut self,
        credential: &VerifiedCredential,
        source: Source<'_>,
    ) -> Result<CredentialChange, V1Error> {
        match self.ended() {
            Some(Ended::Conflict) => return Err(V1Error::InConflict),
            Some(Ended::NotKept) => return Err(V1Error::NotKept),
            Some(_) => return Err(V1Error::Abandoned),
            None => {}
        }
        let log = self.log.as_ref().ok_or(V1Error::NotHead)?;
        self.credentials.apply(log, credential, source)
    }

    /// The user imported `card` by hand for this identity. What a card says
    /// is checked only against the credential behind it, so a card that may
    /// change something is kept until that has been fetched.
    ///
    /// A card that takes the place of one whose credential never arrived
    /// replaces it at once. A card that states what is held gives a
    /// requested contact its capability (section 12.2).
    ///
    /// Fails for another identity, and for a record in conflict or of an
    /// abandoned identity, which the user may only delete.
    pub fn import(&mut self, card: &Card, holding: Holding) -> Result<CardImport, V1Error> {
        if card.identity() != self.identity() {
            return Err(V1Error::WrongIdentity);
        }
        match self.ended() {
            Some(Ended::Conflict) => return Err(V1Error::InConflict),
            Some(Ended::NotKept) => return Err(V1Error::NotKept),
            Some(_) => return Err(V1Error::Abandoned),
            None => {}
        }
        let relation = self.credentials.card_relation(self.log.as_ref(), card)?;
        let judged = match relation {
            Some(Relation::Same) => {
                if holding == Holding::Requested {
                    self.credentials.take_capability(card);
                }
                self.imported = None;
                CredentialChange::Unchanged
            }
            Some(Relation::OlderActiveKeys) => CredentialChange::Superseded,
            Some(Relation::Stale) => CredentialChange::Stale,
            Some(Relation::Conflict) => CredentialChange::Conflict,
            Some(Relation::NewerActiveKeys | Relation::Successor { .. } | Relation::NewKeys)
            | None => {
                if self.credentials.active().credential().is_some() {
                    self.imported = Some(card.clone());
                } else {
                    self.credentials.replace_card(card);
                }
                return Ok(CardImport::ToFetch);
            }
        };
        Ok(CardImport::Judged(judged))
    }

    /// A fetch made with `card` ended with the whole log of the identity
    /// and a credential (section 18.4). The log is taken, the credential is
    /// checked against the card (section 11.6, rules 2, 7 and 8), and it is
    /// judged: as the user's import if `card` is the one the user imported
    /// and that is still waiting, as fetched otherwise.
    ///
    /// `None` for the credential of an identity whose log ends in its
    /// abandonment, or that is now in conflict; the [`LogChange`] says
    /// which. The user is told, and the stream ends.
    ///
    /// On an error nothing has changed.
    pub fn fetched(
        &mut self,
        holding: Holding,
        card: &Card,
        log: &KeyLog,
        credential: Option<&VerifiedCredential>,
    ) -> Result<(LogChange, Option<CredentialChange>), V1Error> {
        if card.identity() != self.identity() {
            return Err(V1Error::WrongIdentity);
        }
        let mut next = self.clone();
        let taken = next.take_log(log)?;
        if matches!(taken, LogChange::Conflict | LogChange::Abandoned) {
            // A first contact keeps nothing of an identity that has ended.
            if self.log.is_some() {
                *self = next;
            }
            return Ok((taken, None));
        }
        if log.position(card.key_state()).is_none() {
            return Err(V1Error::UnknownKeyState);
        }
        let credential = credential.ok_or(V1Error::NotHead)?;
        credential.position(card)?;
        let waiting = next.imported.take_if(|waiting| waiting == card);
        let source = match &waiting {
            Some(card) => Source::Imported(holding, card.capability()),
            None => Source::Fetched,
        };
        let change = next.judge(credential, source)?;
        *self = next;
        Ok((taken, Some(change)))
    }

    /// An EndpointUpdate on the session of `session` carried `credential`
    /// (section 8.8). The page of the update was taken before
    /// ([`Self::take_log`]), so the session may be under the head that came
    /// before; it carries continuity if it was made with the transport keys
    /// that are active.
    pub fn announced(
        &mut self,
        session: &VerifiedCredential,
        credential: &VerifiedCredential,
    ) -> Result<CredentialChange, V1Error> {
        self.judge(credential, Source::Announced(session))
    }

    /// The user confirmed `credential`, shown as the pending successor.
    pub fn confirm(&mut self, credential: &VerifiedCredential) -> Result<(), V1Error> {
        self.judge(credential, Source::Confirmed).map(|_| ())
    }

    /// A handshake proved the transport keys of `credential`. `log` is the
    /// log that the pages of an initiator verified; an initiator of the
    /// local side brings none, and its credential is judged under the log
    /// held.
    ///
    /// On `Err` no session exists. The record may have changed all the
    /// same: what a log proves about an identity, a second history or its
    /// abandonment, is kept whoever brought it (section 4.7).
    fn proven(
        &mut self,
        kind: RecordKind,
        credential: &VerifiedCredential,
        log: Option<&KeyLog>,
    ) -> Result<Result<Admission, Ended>, V1Error> {
        if credential.identity() != self.identity() {
            return Err(V1Error::WrongIdentity);
        }
        let mut next = self.clone();
        if let Some(log) = log {
            match next.take_log(log) {
                // The card that stands for the contact names a key state
                // that this log does not hold: the two cannot be compared,
                // and nothing of the peer is kept.
                Err(V1Error::UnknownKeyState) => {
                    return Ok(Ok(Admission {
                        standing: Standing::StaleCredential,
                        change: None,
                    }));
                }
                taken => taken?,
            };
        }
        if let Some(ended) = next.ended() {
            *self = next;
            return Ok(Err(ended));
        }
        match next.judge(credential, Source::Proven) {
            Ok(change) => {
                *self = next;
                Ok(Ok(Admission {
                    standing: standing_of(kind, change),
                    change: Some(change),
                }))
            }
            Err(V1Error::NotHead) => Ok(Err(Ended::NotHead)),
            Err(error) => Err(error),
        }
    }
}

/// The standing of a session whose credential did `change` to the record of
/// a contact of `kind`: the table of section 6.2.
const fn standing_of(kind: RecordKind, change: CredentialChange) -> Standing {
    match change {
        CredentialChange::Unchanged
        | CredentialChange::Superseded
        | CredentialChange::Advanced
        | CredentialChange::Promoted => kind.as_standing(),
        CredentialChange::Pending => Standing::PendingSuccessor,
        CredentialChange::Conflict
        | CredentialChange::Stale
        | CredentialChange::Authorized
        | CredentialChange::NoContinuity => Standing::StaleCredential,
    }
}

/// The record of an identity, as an admission takes it.
///
/// The record of a contact is borrowed mutably. Deciding the standing of a
/// session is also the moment a log that grew, a promoted successor or a
/// newer credential is recorded, in the same call, so that the two cannot
/// be separated (S50). The caller looks the record up, admits, and keeps
/// what changed as one step on its contact state, with nothing in between
/// that waits.
#[derive(Debug)]
pub enum PeerRecord<'a> {
    /// No record of this identity.
    None,
    /// The user declined a request from this identity.
    Declined,
    /// The user blocked this identity.
    Blocked,
    /// The user imported a card of this identity and has not seen an
    /// acceptance.
    Requested(&'a mut HeldIdentity),
    /// An accepted contact.
    Accepted(&'a mut HeldIdentity),
}

impl PeerRecord<'_> {
    /// The kind of this record.
    pub const fn kind(&self) -> RecordKind {
        match self {
            Self::None => RecordKind::None,
            Self::Declined => RecordKind::Declined,
            Self::Blocked => RecordKind::Blocked,
            Self::Requested(_) => RecordKind::Requested,
            Self::Accepted(_) => RecordKind::Accepted,
        }
    }

    /// The capability a contact request to this identity carries: the one of
    /// the card the user was given, for a record that has one.
    pub const fn invitation(&self) -> Option<&InvitationCapability> {
        match self {
            Self::Requested(held) | Self::Accepted(held) => held.credentials.invitation(),
            Self::None | Self::Declined | Self::Blocked => None,
        }
    }

    /// What the local side holds of the identity now, for the pages of its
    /// log that a connection is about to bring. Declined and blocked
    /// identities are not held: the responder takes their pages from
    /// nothing, as those of any stranger.
    pub fn view(&self) -> RecordView {
        match self {
            Self::None | Self::Declined | Self::Blocked => RecordView::stranger(),
            Self::Requested(held) | Self::Accepted(held) => {
                RecordView::of_held(held.log.clone(), held.conflict.is_some())
            }
        }
    }

    /// Decides the standing of a peer for one session and records what its
    /// log and its credential mean for the contact (section 6.2).
    ///
    /// `credential` is the one that stands for the peer: the credential of
    /// message 3, verified under the head of `log`, the log its pages
    /// brought; or the credential the local side dialed, with no log.
    /// A handshake proved that the peer holds its transport keys. The
    /// session crate makes sure of both.
    ///
    /// For an identity that is not held the standing is that of its record,
    /// and nothing is kept.
    ///
    /// `Ok(Err(_))` means that the record opens no session at all; it may
    /// have been marked in the same step, and is kept as any change is.
    /// Fails with [`V1Error::WrongIdentity`] if the record belongs to
    /// another identity than the credential.
    pub fn admit(
        self,
        credential: &VerifiedCredential,
        log: Option<&KeyLog>,
    ) -> Result<Result<Admission, Ended>, V1Error> {
        let kind = self.kind();
        match self {
            Self::None | Self::Declined | Self::Blocked => Ok(Ok(Admission {
                standing: kind.as_standing(),
                change: None,
            })),
            Self::Requested(held) | Self::Accepted(held) => held.proven(kind, credential, log),
        }
    }
}

#[cfg(test)]
mod tests;
