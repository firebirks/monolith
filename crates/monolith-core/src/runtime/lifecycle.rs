//! The lifecycle of a local identity and the standing of its contacts, as a
//! front end shows them and acts on them (`docs/IDENTITY_LIFECYCLE.md`
//! sections 5, 6 and 8): the recovery sheet, a move to new keys, the end of
//! an identity, a backup of the profile and the end of a restore from one,
//! and the conflicts and ends of contacts.
//!
//! Every decision is the local identity's ([`LocalIdentity`]); the runtime
//! reads the typed form of a sheet for the identity it names, and says what
//! was refused in the values of [`crate::api`]. A front end never holds a
//! sheet but the one it shows, and never one it was given back.

use monolith_identity::v1::{KeyEvent, KeyLog, RecoveryKit, SecondHistory};
use monolith_protocol::v1::HeldIdentity;
use monolith_protocol::v1::limits::MAX_STORED_EVENTS_PER_CONTACT;

use super::*;
use std::path::Path;

use monolith_storage::StorageError;
use monolith_storage::vault::Passphrase;
use zeroize::Zeroizing;

use crate::api::{
    BackupError, CheckError, ConflictEvidence, ConnectionChange, ContactStanding, EarlierContact,
    FirstRound, IdentityStanding, KeyChange, Listed, MaterialCheck, Reached, Recovery,
    RecoveryCounts, RecoverySheet, RecoveryView, RestoreProgress, RestoreState, Room, SaveOutcome,
    SheetError, SheetMade, UndoneRecovery,
};
use crate::contacts::ContactView;
use crate::identity::{ChangeState, KitStanding, ReadKit};
use monolith_storage::v1::{Backups, RecoveryRecords, Sheets};

/// The most bytes a typed recovery code is read from: its 58 characters
/// with a space or a hyphen between any two of them, and room besides.
/// Longer input is a mistyped code, refused before it is decoded.
const MAX_CODE_INPUT: usize = 256;

/// The bytes of a transport commitment its connection code shows: 15, as
/// many as a compact fingerprint shows of an identity, 120 bits.
const CONNECTION_CODE_LEN: usize = 15;

/// What a local identity shows a front end.
pub(super) fn identity_summary(identity: &LocalIdentity) -> IdentitySummary {
    let fingerprint = *identity.identity();
    let log = identity.log();
    let records = identity.recovery_records();
    let restore = restore_state(identity, &records);
    IdentitySummary {
        identity: identity.id(),
        fingerprint: fingerprint.to_compact_fingerprint(),
        full_fingerprint: fingerprint.to_full_fingerprint(),
        label: identity.label().map(|label| label.as_str().to_owned()),
        recovery: match identity.kit() {
            KitStanding::Waiting => Recovery::Waiting,
            KitStanding::WaitingElsewhere => Recovery::WaitingElsewhere,
            KitStanding::Confirmed => Recovery::Confirmed,
            KitStanding::Declined => Recovery::Declined,
        },
        standing: if log.head().is_abandoned() {
            IdentityStanding::Ended
        } else if identity.is_restoring() {
            IdentityStanding::Restoring
        } else {
            IdentityStanding::Active
        },
        conflict: identity.own_conflict().is_some(),
        key_changes: log.head().sequence(),
        key_change: match identity.change() {
            ChangeState::None => KeyChange::None,
            ChangeState::Announcing => KeyChange::Announcing,
            ChangeState::Switched => KeyChange::Switched,
        },
        restore,
        last_backup: identity.last_backup(),
        backup_needed: identity.backup_needed(),
        undoable: records.open.as_ref().is_some_and(|open| !open.shown),
        connection_code: connection_code(identity.credential().transport_commitment()),
    }
}

/// The connection code of the transport keys of `commitment`, their
/// transport commitment (`docs/PROTOCOL.md` section 11.1): its first 15
/// bytes in base32, in groups of four, as a compact fingerprint.
pub(super) fn connection_code(commitment: &[u8; 32]) -> String {
    let (head, _) = commitment.split_at(CONNECTION_CODE_LEN);
    grouped(&monolith_identity::base32::encode(head))
}

/// The new connection keys of the contact of `view` that wait for the
/// user: its pending successor (`docs/PROTOCOL.md` section 11.4, rule 5).
/// None for a record that opens no session, which takes no confirmation.
pub(super) fn connection_change(view: &ContactView) -> Option<ConnectionChange> {
    let held = view.held.as_ref()?;
    if held.ended().is_some() {
        return None;
    }
    let credentials = held.credentials();
    let pending = credentials.pending_successor()?;
    Some(ConnectionChange {
        code: connection_code(pending.transport_commitment()),
        from_card: credentials.pending_was_imported(),
        new_address: view.dial.as_ref() != Some(pending.endpoint()),
        key_state: pending.sequence(),
        epoch: pending.epoch().get(),
    })
}

/// The state of a recovery the user is shown
/// (`docs/STAGE4_1_RECOVERY.md` section 4.2), from the stored state alone.
fn restore_state(identity: &LocalIdentity, records: &RecoveryRecords) -> RestoreState {
    let restoring = identity.is_restoring();
    if identity.own_conflict().is_some() && (restoring || records.open.is_some()) {
        RestoreState::InConflict
    } else if restoring && records.drop.is_some() {
        RestoreState::Undone
    } else if restoring {
        RestoreState::Restoring
    } else if let Some(open) = &records.open {
        if open.round == Round::NotBegun {
            RestoreState::Recovered
        } else {
            RestoreState::Telling
        }
    } else if records.summary.is_some() {
        RestoreState::Told
    } else {
        RestoreState::None
    }
}

fn sheets_made(sheets: &Sheets) -> Listed<SheetMade> {
    Listed {
        listed: sheets
            .listed
            .iter()
            .map(|(number, time)| SheetMade {
                number: *number,
                time: *time,
            })
            .collect(),
        earlier: sheets.earlier,
    }
}

fn backups_saved(backups: &Backups) -> Listed<u64> {
    Listed {
        listed: backups.listed.clone(),
        earlier: backups.earlier,
    }
}

/// A recovery of `identity` in detail, for [`Runtime::recovery`].
pub(super) fn recovery_view(identity: &LocalIdentity) -> RecoveryView {
    let records = identity.recovery_records();
    let mut contacts: Vec<EarlierContact> = identity
        .earlier_contacts()
        .into_iter()
        .filter_map(|(peer, status)| {
            identity
                .contact_id(&peer)
                .map(|contact| EarlierContact { contact, status })
        })
        .collect();
    contacts.sort_by_key(|earlier| earlier.contact);
    let open = records.open.as_ref();
    RecoveryView {
        state: restore_state(identity, &records),
        confirmation_due: identity.confirmation_due(),
        undoable: open.is_some_and(|open| !open.shown),
        round: open.map(|open| match open.round {
            Round::NotBegun => FirstRound::NotBegun,
            Round::Begun => FirstRound::Begun,
            Round::Over => FirstRound::Over,
        }),
        contacts,
        recognized: open.map_or(0, |open| open.removed.len()),
        sheets: open.map_or_else(Listed::default, |open| sheets_made(&open.sheets)),
        backups: open.map_or_else(Listed::default, |open| backups_saved(&open.backups)),
        summary: records.summary.map(|summary| RecoveryCounts {
            told: summary.told,
            removed: summary.removed,
            not_waited: summary.not_waited,
        }),
        undone: records.drop.as_ref().map(|dropped| UndoneRecovery {
            time: dropped.time,
            sheets: sheets_made(&dropped.sheets),
            backups: backups_saved(&dropped.backups),
        }),
    }
}

/// What the record of a contact can do, how many times its identity moved
/// to new keys as far as the record holds its log, and whether a card the
/// user imported waits.
pub(super) fn contact_standing(
    held: Option<&HeldIdentity>,
) -> (ContactStanding, Option<u64>, bool) {
    let Some(held) = held else {
        return (ContactStanding::Active, None, false);
    };
    let standing = if held.conflict().is_some() {
        ContactStanding::Conflict
    } else if held.is_abandoned() || held.not_kept().is_some_and(|not_kept| not_kept.abandoned) {
        ContactStanding::Ended
    } else if let Some(not_kept) = held.not_kept() {
        // The limit of one contact, or the room of the profile: a log of
        // more events than one contact keeps was refused by the first.
        ContactStanding::NotKept(if not_kept.count > MAX_STORED_EVENTS_PER_CONTACT {
            Room::Contact
        } else {
            Room::Profile
        })
    } else {
        ContactStanding::Active
    };
    let key_changes = held.log().map(|log| log.head().sequence());
    (standing, key_changes, held.imported_card().is_some())
}

/// Whether the record of a contact opens no session: a message or a file
/// offered to it would never leave.
pub(super) fn opens_no_session(held: Option<&HeldIdentity>) -> bool {
    held.is_some_and(|held| held.ended().is_some())
}

/// The digest of an event, as a front end shows it: base32 in groups of
/// four, as a fingerprint.
fn digest_text(event: &KeyEvent) -> String {
    grouped(&monolith_identity::base32::encode(&event.digest()))
}

/// `text` in groups of four characters, as a fingerprint.
fn grouped(text: &str) -> String {
    let mut grouped = String::with_capacity(text.len().saturating_add(text.len() / 4));
    for (index, character) in text.chars().enumerate() {
        if index > 0 && index % 4 == 0 {
            grouped.push(' ');
        }
        grouped.push(character);
    }
    grouped
}

/// The two events of a conflict: the other one, and the one `log` holds at
/// its sequence number, if it holds one.
fn evidence(log: Option<&KeyLog>, other: &SecondHistory) -> ConflictEvidence {
    let sequence = other.event().sequence();
    let held = log.and_then(|log| {
        usize::try_from(sequence)
            .ok()
            .and_then(|index| log.events().get(index))
            .map(digest_text)
    });
    ConflictEvidence {
        sequence,
        held,
        other: digest_text(other.event()),
    }
}

/// What a refusal of the local identity means for a command that took a
/// sheet.
fn sheet_error(error: StoreError) -> SheetError {
    match error {
        StoreError::UsedKit => SheetError::Used,
        StoreError::WrongKit => SheetError::NotCurrent,
        StoreError::NotNow => SheetError::NotNow,
        StoreError::Full => SheetError::Full,
        StoreError::NotFound => SheetError::UnknownIdentity,
        _ => SheetError::Storage,
    }
}

fn held_error(error: CommandError) -> SheetError {
    match error {
        CommandError::ShuttingDown => SheetError::ShuttingDown,
        _ => SheetError::UnknownIdentity,
    }
}

/// Reads the typed form of a sheet for `identity`. Spaces, hyphens and
/// lower case are accepted (`docs/PROTOCOL.md` section 19.2); anything that
/// does not read, or reads as the sheet of another identity, is mistyped.
fn typed(identity: &LocalIdentity, code: &str) -> Result<RecoveryKit, SheetError> {
    if code.len() > MAX_CODE_INPUT {
        return Err(SheetError::Mistyped);
    }
    RecoveryKit::from_typed_text(code, identity.identity()).map_err(|_| SheetError::Mistyped)
}

impl<B: TorBackend + 'static> Runtime<B> {
    /// The recovery sheet that waits for the user of `identity`, to show
    /// it: its QR form, its typed form and its number. Refused with
    /// [`SheetError::NotNow`] once no sheet waits that this device holds
    /// ([`Recovery::Waiting`]), and while the sheet of a move to new keys is
    /// not durable yet.
    pub fn kit_sheet(&self, identity: &IdentityId) -> Result<RecoverySheet, SheetError> {
        let held = self.held(identity).map_err(held_error)?;
        let local = &held.identity;
        let sheet = local.kit_sheet().ok_or(SheetError::NotNow)?;
        let code = sheet.kit().to_typed_text(local.identity());
        let qr = sheet.encode();
        Ok(RecoverySheet {
            qr: zeroize::Zeroizing::new(qr.to_vec()),
            code: zeroize::Zeroizing::new(code.as_str().to_owned()),
            number: sheet.sequence().saturating_add(1),
        })
    }

    /// The user typed the sheet back: if it is the sheet that waits, this
    /// device erases its copy and the recovery is set up
    /// (`docs/IDENTITY_LIFECYCLE.md` section 5.2). Durable when this
    /// returns.
    pub async fn confirm_kit(&self, identity: &IdentityId, code: &str) -> Result<(), SheetError> {
        let held = self.held(identity).map_err(held_error)?;
        let kit = typed(&held.identity, code)?;
        self.inner
            .detached(async move { held.identity.confirm_kit(&kit).await.map_err(sheet_error) })
            .await
            .unwrap_or(Err(SheetError::ShuttingDown))
    }

    /// The user declined the sheet that waits: this device erases it all
    /// the same, and the identity can never move to new keys, be recovered
    /// or be ended (`docs/IDENTITY_LIFECYCLE.md` section 5.2). Durable when
    /// this returns.
    pub async fn decline_kit(&self, identity: &IdentityId) -> Result<(), SheetError> {
        let held = self.held(identity).map_err(held_error)?;
        self.inner
            .detached(async move { held.identity.decline_kit().await.map_err(sheet_error) })
            .await
            .unwrap_or(Err(SheetError::ShuttingDown))
    }

    /// Moves `identity` to new keys with the sheet the user typed
    /// (`docs/IDENTITY_LIFECYCLE.md` section 3.1): the sheet is used up, and
    /// a new one waits for the user. The contacts are sent the move on
    /// their sessions once it is durable, which it is when this returns.
    pub async fn rotate(&self, identity: &IdentityId, code: &str) -> Result<(), SheetError> {
        let held = self.held(identity).map_err(held_error)?;
        let kit = typed(&held.identity, code)?;
        self.inner
            .detached(async move {
                held.identity
                    .rotate(&ReadKit::Typed(kit))
                    .await
                    .map(drop)
                    .map_err(sheet_error)
            })
            .await
            .unwrap_or(Err(SheetError::ShuttingDown))
    }

    /// Ends `identity` with the sheet the user typed
    /// (`docs/IDENTITY_LIFECYCLE.md` section 4): it signs nothing more,
    /// sends the end on every session, which it then closes, and tells the
    /// contacts it reaches until it is deleted. Durable when this returns.
    pub async fn abandon(&self, identity: &IdentityId, code: &str) -> Result<(), SheetError> {
        let held = self.held(identity).map_err(held_error)?;
        let kit = typed(&held.identity, code)?;
        self.inner
            .detached(async move {
                held.identity
                    .abandon(&ReadKit::Typed(kit))
                    .await
                    .map_err(sheet_error)
            })
            .await
            .unwrap_or(Err(SheetError::ShuttingDown))
    }

    /// What the contacts reached showed `identity` of its own log while it
    /// restores (`docs/PROTOCOL.md` section 19.3, condition 2): empty when
    /// it does not restore.
    pub fn restore_progress(&self, identity: &IdentityId) -> Result<RestoreProgress, CommandError> {
        let held = self.held(identity)?;
        let local = &held.identity;
        let mut reached: Vec<Reached> = local
            .restore_progress()
            .into_iter()
            .map(|(peer, count)| Reached {
                contact: local.contact_id(&peer),
                fingerprint: peer.to_compact_fingerprint(),
                count,
            })
            .collect();
        reached.sort_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then(a.fingerprint.cmp(&b.fingerprint))
        });
        Ok(RestoreProgress {
            held: local.log().count(),
            reached,
        })
    }

    /// Asks every contact of `identity` whose record opens sessions for a
    /// session now, as [`Self::connect`] does for one: a restoring identity
    /// learns its log from them, an identity that changes its connection
    /// keys announces them, and one recovered on this device checks its
    /// earlier contacts (the first round begins, or begins again, first:
    /// `docs/STAGE4_1_RECOVERY.md` section 4.4). Returns how many were
    /// asked. One attempt each; contacts that cannot be reached now are not
    /// asked again until this is called again, something is queued for
    /// them, or, for a pending contact, its schedule comes.
    pub fn ask_contacts(&self, identity: &IdentityId) -> Result<usize, CommandError> {
        let held = self.held(identity)?;
        Ok(self.inner.ask_contacts(&held))
    }

    /// A recovery of `identity` from a backup, in detail: its state, the
    /// first round, each earlier contact, the lists kept, the summary and
    /// the notice of a recovery undone (`docs/STAGE4_1_RECOVERY.md`
    /// sections 4.2 to 4.6). [`Event::IdentityChanged`] is raised when it
    /// changes.
    pub fn recovery(&self, identity: &IdentityId) -> Result<RecoveryView, CommandError> {
        Ok(recovery_view(&self.held(identity)?.identity))
    }

    /// Ends the restore of `identity` with the sheet the user typed, on
    /// this device (`docs/STAGE4_1_RECOVERY.md` section 4.1, T4): a move to
    /// new keys under the furthest head the contacts showed, or the
    /// backup's if none did, and a change to new connection keys, which a
    /// thief of the backup does not hold, made at once. The earlier
    /// contacts are told afterwards, each at a check of it.
    ///
    /// The caller asked the contacts it could reach first
    /// ([`Self::ask_contacts`], [`Self::restore_progress`]), and the user
    /// confirmed that the sheet is the newest one made for the identity:
    /// this device cannot tell (`docs/PROTOCOL.md` section 19.3, conditions
    /// 2 and 5). Refused with [`SheetError::NotNow`] after a second history
    /// was shown, or when the identity does not restore; a used sheet with
    /// [`SheetError::Used`], one of a head no contact showed yet with
    /// [`SheetError::NotCurrent`] (ask more contacts).
    pub async fn finish_restoring(
        &self,
        identity: &IdentityId,
        code: &str,
    ) -> Result<(), SheetError> {
        let held = self.held(identity).map_err(held_error)?;
        let kit = typed(&held.identity, code)?;
        let asking = self.clone();
        let id = *identity;
        let by_hand = self.inner.options.key_changes_by_hand;
        self.inner
            .detached(async move {
                held.identity
                    .finish_restoring(&ReadKit::Typed(kit))
                    .await
                    .map_err(sheet_error)?;
                // The new keys answer at once. With no contact pending,
                // the end of the change may be due; otherwise every contact
                // is checked, with the backup's credential.
                if !by_hand {
                    Inner::<B>::advance(&held.identity).await;
                }
                let _ = asking.ask_contacts(&id);
                Ok(())
            })
            .await
            .unwrap_or(Err(SheetError::ShuttingDown))
    }

    /// Ends the change of connection keys of `identity` now, because the
    /// user says so (`docs/DESIGN_QUESTIONS.md` P4-10): the identity
    /// answers with the new keys, and the old ones are retired. A contact
    /// that was not sent the new keys, or never confirmed a session with
    /// them, no longer reaches the identity until it fetches its card's
    /// credential again. Nothing happens when no change is in progress.
    ///
    /// While earlier contacts are pending after a recovery on this device,
    /// this is the end of the wait for them (T9,
    /// `docs/STAGE4_1_RECOVERY.md` section 4.5), which the front end
    /// confirms first with the list of [`Self::pending_contacts`]: they
    /// are no longer pending, what was kept to reach them the old way is
    /// erased, and they are dialed with the new keys, which their users
    /// confirm (`docs/PROTOCOL.md` section 11.4, rule 5). Refused with
    /// [`CommandError::NotNow`] while the identity is in conflict with
    /// itself.
    pub async fn finish_key_change(&self, identity: &IdentityId) -> Result<(), CommandError> {
        let held = self.held(identity)?;
        let asking = self.clone();
        let id = *identity;
        self.inner
            .detached(async move {
                let local = &held.identity;
                let Some(change) = local.change_id() else {
                    return Ok(());
                };
                let waited = !local.pending_contacts().is_empty();
                local
                    .switch_change(change, true)
                    .await
                    .map_err(store_error)?;
                // The end is due once the switch is durable, which it is.
                local
                    .finish_change(change, true)
                    .await
                    .map_err(store_error)?;
                // The contacts that were pending are reached with the new
                // keys now, as any contact that missed the switch.
                if waited {
                    let _ = asking.ask_contacts(&id);
                }
                Ok(())
            })
            .await
            .unwrap_or(Err(CommandError::ShuttingDown))
    }

    /// Confirms the new connection keys of the contact of the record
    /// `contact` (`docs/PROTOCOL.md` section 11.4, rule 5): `shown`, as
    /// [`Runtime::contacts`] gave them and the user was shown them. They
    /// become the keys that stand for the contact, the keys before them are
    /// retired and their sessions withdrawn, and the address that comes
    /// with them is the one dialed. The record, its conversation and its
    /// queue stay; a session is asked for at once, and the queue goes on
    /// it as on any session. Durable when this returns.
    ///
    /// Fails with [`CommandError::NotTheChangeShown`] when the keys that wait
    /// are not `shown` (other keys arrived since, or none wait), and with
    /// [`CommandError::ContactEnded`] for a record that opens no session;
    /// nothing changed then.
    pub async fn confirm_connection_change(
        &self,
        identity: &IdentityId,
        contact: &ContactId,
        shown: &ConnectionChange,
    ) -> Result<(), CommandError> {
        let held = self.held(identity)?;
        let contact = *contact;
        let shown = shown.clone();
        let inner = self.inner.clone();
        self.inner
            .detached(async move {
                // The contact is named here, where nothing awaited
                // separates it from the change.
                let peer = Self::peer_of(&held, &contact)?;
                let view = held
                    .identity
                    .contact(&peer)
                    .ok_or(CommandError::UnknownContact)?;
                let Some(record) = view.held.as_ref() else {
                    return Err(CommandError::NotTheChangeShown);
                };
                if record.ended().is_some() {
                    return Err(CommandError::ContactEnded);
                }
                let pending = record.credentials().pending_successor().cloned();
                let (Some(pending), Some(waiting)) = (pending, connection_change(&view)) else {
                    return Err(CommandError::NotTheChangeShown);
                };
                if waiting != shown {
                    return Err(CommandError::NotTheChangeShown);
                }
                // The store confirms only the credential that waits: keys
                // that arrived since this was read are not taken.
                held.identity
                    .confirm_pending(&pending)
                    .await
                    .map_err(|error| match error {
                        StoreError::NotThatCredential => CommandError::NotTheChangeShown,
                        other => store_error(other),
                    })?;
                let _ = inner.connect(&held, contact, peer);
                Ok(())
            })
            .await
            .unwrap_or(Err(CommandError::ShuttingDown))
    }

    /// The earlier contacts of `identity` that are pending after a
    /// recovery on this device (`docs/STAGE4_1_RECOVERY.md` section 4.5),
    /// by their records: the list the confirmation of the end of the wait
    /// shows. Empty when none is.
    pub fn pending_contacts(&self, identity: &IdentityId) -> Result<Vec<ContactId>, CommandError> {
        let held = self.held(identity)?;
        Ok(held
            .identity
            .pending_contacts()
            .iter()
            .filter_map(|peer| held.identity.contact_id(peer))
            .collect())
    }

    /// The two events that put the record `contact` of `identity` in
    /// conflict, to show the user (S76); `None` if it is not in conflict.
    pub fn conflict(
        &self,
        identity: &IdentityId,
        contact: &ContactId,
    ) -> Result<Option<ConflictEvidence>, CommandError> {
        let held = self.held(identity)?;
        let peer = Self::peer_of(&held, contact)?;
        let view = held
            .identity
            .contact(&peer)
            .ok_or(CommandError::UnknownContact)?;
        Ok(view
            .held
            .as_ref()
            .and_then(|held| held.conflict().map(|other| evidence(held.log(), other))))
    }

    /// The two events that a contact showed `identity` of itself while it
    /// restored, which keep it from moving to new keys
    /// (`docs/PROTOCOL.md` section 19.3, condition 3); `None` if none was
    /// shown.
    pub fn own_conflict(
        &self,
        identity: &IdentityId,
    ) -> Result<Option<ConflictEvidence>, CommandError> {
        let held = self.held(identity)?;
        let log = held.identity.log();
        Ok(held
            .identity
            .own_conflict()
            .map(|other| evidence(Some(&log), &other)))
    }
}

impl<B: TorBackend + 'static> Runtime<B> {
    /// Saves a backup of the profile as a new file at `destination`, the
    /// folder and the name the user chose: a copy of the vault file as it
    /// is on disk ([`Installation::backup`]), written as a received file
    /// is saved (`monolith_storage::export`), never over another file. It
    /// is encrypted under the passphrase of the profile and holds no
    /// sheet, no message and no file. A save whose name could not be made
    /// durable is [`SaveOutcome::Unconfirmed`].
    pub async fn save_backup(&self, destination: &Path) -> Result<SaveOutcome, BackupError> {
        if self.inner.stopping() {
            return Err(BackupError::ShuttingDown);
        }
        // The marks of what the backup holds of each identity, taken before
        // the copy is read and once what they describe is durable: the copy
        // holds at least what they say (`docs/STAGE4_1_RECOVERY.md` section
        // 10).
        let held: Vec<Arc<IdentityRuntime>> = lock(&self.inner.identities)
            .values()
            .filter(|held| !held.identity.is_closed())
            .cloned()
            .collect();
        let mut notes = Vec::with_capacity(held.len());
        for runtime in held {
            if let Ok(note) = runtime.identity.before_backup().await {
                notes.push((runtime, note));
            }
        }
        let inner = self.inner.clone();
        let destination = destination.to_owned();
        let saved = tokio::task::spawn_blocking(move || {
            monolith_storage::export::check(&destination).map_err(backup_error)?;
            let copy = inner
                .installation
                .backup()
                .map_err(|_| BackupError::Io)?
                .ok_or(BackupError::NoProfile)?;
            match monolith_storage::export::save_new(&destination, &mut copy.as_slice()) {
                Ok(monolith_storage::export::Saved::Confirmed) => Ok(SaveOutcome::Saved),
                Ok(_) => Ok(SaveOutcome::Unconfirmed),
                Err(error) => Err(backup_error(error)),
            }
        })
        .await
        .unwrap_or(Err(BackupError::Io));
        // The file is whole under the name chosen, also when the save could
        // not be confirmed: the marks describe it.
        if saved.is_ok() {
            for (runtime, note) in notes {
                let _ = runtime.identity.note_backup(note).await;
            }
        }
        saved
    }

    /// The user chose Later on the backup `identity` asks for: a notice
    /// stays until a backup is saved (`docs/STAGE4_1_RECOVERY.md` section
    /// 10).
    pub async fn postpone_backup(&self, identity: &IdentityId) -> Result<(), CommandError> {
        let held = self.held(identity)?;
        held.identity.postpone_backup().await.map_err(store_error)
    }

    /// Checks `backup`, with `passphrase`, and the code of a sheet if one
    /// was typed, against what this device holds now (RD7, "Check my
    /// backup and sheet", `docs/STAGE4_1_RECOVERY.md` section 10). It takes
    /// the time of the backup's key derivation. Nothing is signed, written,
    /// published or recorded, no sheet is used and no network is needed;
    /// the secrets read are zeroized when it ends.
    pub async fn check_backup(
        &self,
        backup: Vec<u8>,
        passphrase: Passphrase,
        code: Option<Zeroizing<String>>,
    ) -> Result<MaterialCheck, CheckError> {
        if self.inner.stopping() {
            return Err(CheckError::ShuttingDown);
        }
        let inner = self.inner.clone();
        tokio::task::spawn_blocking(move || {
            let backup = Zeroizing::new(backup);
            inner
                .installation
                .check_backup(&backup, &passphrase, code.as_deref().map(String::as_str))
                .map_err(|error| match error {
                    InstallationError::ClassicalProfile => CheckError::Classical,
                    InstallationError::Storage(StorageError::TooLarge) => CheckError::TooLarge,
                    InstallationError::Storage(_) => CheckError::DoesNotOpen,
                    _ => CheckError::Invalid,
                })
        })
        .await
        .unwrap_or(Err(CheckError::Invalid))
    }

    /// The user dismissed the notice of a recovery of `identity` undone on
    /// this device (T6a, `docs/STAGE4_1_RECOVERY.md` section 4.6).
    pub async fn dismiss_undone(&self, identity: &IdentityId) -> Result<(), CommandError> {
        let held = self.held(identity)?;
        held.identity.dismiss_drop().await.map_err(store_error)
    }

    /// The user dismissed the summary of the last recovery of `identity`
    /// (`docs/STAGE4_1_RECOVERY.md` section 4.2).
    pub async fn dismiss_summary(&self, identity: &IdentityId) -> Result<(), CommandError> {
        let held = self.held(identity)?;
        held.identity.dismiss_summary().await.map_err(store_error)
    }
}

const fn backup_error(error: monolith_storage::export::ExportError) -> BackupError {
    use monolith_storage::export::ExportError;
    match error {
        ExportError::Exists => BackupError::Exists,
        ExportError::Refused => BackupError::Refused,
        ExportError::Full => BackupError::Full,
        _ => BackupError::Io,
    }
}

/// What one contact record showed a front end: its record, standing, key
/// changes, waiting card and new keys that wait.
type ShownContact = (
    ContactId,
    ContactStanding,
    Option<u64>,
    bool,
    Option<ConnectionChange>,
);

/// What one local identity showed a front end, last time: what
/// [`Event::IdentityChanged`] is raised for when it changes.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Shown {
    summary: IdentitySummary,
    progress: Vec<(Identity, u64)>,
    contacts: Vec<ShownContact>,
    recovery: RecoveryView,
}

fn shown(identity: &LocalIdentity) -> Shown {
    let contacts = identity
        .contact_records()
        .into_iter()
        .map(|(contact, peer)| {
            let view = identity.contact(&peer);
            let (standing, key_changes, waiting) =
                contact_standing(view.as_ref().and_then(|view| view.held.as_ref()));
            let change = view.as_ref().and_then(connection_change);
            (contact, standing, key_changes, waiting, change)
        })
        .collect();
    Shown {
        summary: identity_summary(identity),
        progress: identity.restore_progress(),
        contacts,
        recovery: recovery_view(identity),
    }
}

impl<B: TorBackend + 'static> Inner<B> {
    /// Tells a front end, once a write of the vault is durable, which local
    /// identities show something else than they did: their sheet, their
    /// standing, their restore, a change of keys, or the standing or the
    /// new keys of a contact ([`Event::IdentityChanged`]). What changed is
    /// read again.
    pub(super) async fn follow_identities(self: Arc<Self>) {
        let mut changes = self.installation.vault_changes();
        let mut shutdown = self.shutdown.subscribe();
        let mut last: HashMap<IdentityId, Shown> = self.identities_shown().into_iter().collect();
        loop {
            if *shutdown.borrow_and_update() {
                return;
            }
            let gone = {
                let mut changed = pin!(changes.changed());
                let mut stopping = pin!(shutdown.changed());
                poll_fn(|cx| {
                    if let Poll::Ready(result) = changed.as_mut().poll(cx) {
                        return Poll::Ready(result.is_err());
                    }
                    if let Poll::Ready(result) = stopping.as_mut().poll(cx) {
                        return Poll::Ready(result.is_err());
                    }
                    Poll::Pending
                })
                .await
            };
            if gone {
                return;
            }
            changes.borrow_and_update();
            let now: HashMap<IdentityId, Shown> = self.identities_shown().into_iter().collect();
            for (identity, shown) in &now {
                if last.get(identity) != Some(shown) {
                    self.emit(Event::IdentityChanged {
                        identity: *identity,
                    });
                }
            }
            last = now;
        }
    }

    fn identities_shown(&self) -> Vec<(IdentityId, Shown)> {
        let held: Vec<Arc<IdentityRuntime>> = lock(&self.identities).values().cloned().collect();
        held.iter()
            .filter(|held| !held.identity.is_closed())
            .map(|held| (held.identity.id(), shown(&held.identity)))
            .collect()
    }

    /// Takes a change of connection keys of `identity` a step further when
    /// its condition holds, in a task of its own: a session that ends
    /// meanwhile leaves no step decided and never written.
    pub(super) fn advance_change(self: &Arc<Self>, identity: &Arc<LocalIdentity>) {
        if self.options.key_changes_by_hand {
            return;
        }
        let identity = identity.clone();
        self.spawn(async move { Self::advance(&identity).await });
    }

    /// Takes a change of connection keys of `identity` a step further when
    /// its condition holds (`docs/DESIGN_QUESTIONS.md` P4-10): the switch
    /// once every accepted contact was sent the new keys, the end once every
    /// one confirmed a session with them. Never forced here; the user may
    /// ([`Runtime::finish_key_change`]).
    pub(super) async fn advance(identity: &LocalIdentity) {
        for _ in 0..2 {
            let Some(change) = identity.change_id() else {
                return;
            };
            let moved = match identity.change() {
                ChangeState::None => return,
                ChangeState::Announcing => identity.switch_change(change, false).await,
                ChangeState::Switched => identity.finish_change(change, false).await,
            };
            if !matches!(moved, Ok(true)) {
                return;
            }
        }
    }
}
