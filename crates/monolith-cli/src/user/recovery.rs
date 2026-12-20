//! The recovery of an identity on this device, at the command line
//! (`docs/STAGE4_1_RECOVERY.md` sections 4, 10 and 12): where it stands, the
//! confirmation before its new state is first shown, the end of its wait,
//! its notices, and the check of a backup and a sheet.
//!
//! A step that cannot be undone goes on only if the user types `yes`; an
//! empty line, the end of the input or any other answer stops it, and no
//! option skips the question. Times are written in UTC, to the second: the
//! command line reads no time zone.

use std::path::Path;

use monolith_runtime::TorBackend;
use monolith_runtime::api::{self, ContactSummary, IdentitySummary, RecoveryView};
use monolith_ui_model::present::{self, UtcCalendar};
use monolith_ui_model::{self as model, Failure, words};

use super::{
    Cli, Console, Done, Said, command_error, contact_name, fail, identity_name, read_backup, secret,
};

/// A time kept in milliseconds since the epoch, as the user reads it.
fn when(millis: u64) -> String {
    let utc = UtcCalendar { now: 0 };
    format!("{} UTC", present::date_time(&utc, millis / 1000))
}

/// Asks for `yes`; anything else, an empty line or the end of the input,
/// is no.
fn yes(console: &mut dyn Console, prompt: &str) -> bool {
    console.ask(prompt).as_deref() == Some("yes")
}

const fn waiting(status: api::EarlierStatus) -> bool {
    matches!(
        status,
        api::EarlierStatus::Prepared | api::EarlierStatus::Attempted { .. }
    )
}

/// The contacts not told yet, and those told.
fn counts(view: &RecoveryView) -> (usize, usize) {
    let waiting = view
        .contacts
        .iter()
        .filter(|earlier| waiting(earlier.status))
        .count();
    (waiting, view.contacts.len().saturating_sub(waiting))
}

const fn earlier_status(status: api::EarlierStatus) -> model::EarlierStatus {
    match status {
        api::EarlierStatus::Prepared => model::EarlierStatus::Prepared,
        api::EarlierStatus::Attempted { time, outcome } => model::EarlierStatus::Attempted {
            time,
            outcome: match outcome {
                api::AttemptOutcome::NoAnswer => model::AttemptOutcome::NoAnswer,
                api::AttemptOutcome::Refused => model::AttemptOutcome::Refused,
                api::AttemptOutcome::Answered => model::AttemptOutcome::Answered,
                api::AttemptOutcome::LaterMove => model::AttemptOutcome::LaterMove,
            },
        },
        api::EarlierStatus::Sent => model::EarlierStatus::Sent,
        api::EarlierStatus::Confirmed => model::EarlierStatus::Confirmed,
    }
}

const fn recovery_counts(counts: api::RecoveryCounts) -> model::RecoveryCounts {
    model::RecoveryCounts {
        told: counts.told,
        removed: counts.removed,
        not_waited: counts.not_waited,
    }
}

const fn last_backup(last: api::LastBackup) -> model::LastBackup {
    model::LastBackup {
        time: last.time,
        standing: match last.standing {
            api::BackupStanding::Matches => model::BackupStanding::Matches,
            api::BackupStanding::Undone => model::BackupStanding::Undone,
            api::BackupStanding::Changed(changes) => {
                model::BackupStanding::Changed(model::BackupChanges {
                    moves: changes.moves,
                    connection_keys: changes.connection_keys,
                    added: changes.added,
                    removed: changes.removed,
                    before_told: changes.before_told,
                    other_stage: changes.other_stage,
                })
            }
        },
    }
}

const fn against(against: &api::BackupAgainst) -> model::BackupAgainst {
    model::BackupAgainst {
        head: match against.head {
            api::HeadAgainst::Same => model::HeadAgainst::Same,
            api::HeadAgainst::Behind(moves) => model::HeadAgainst::Behind(moves),
            api::HeadAgainst::SecondHistory => model::HeadAgainst::SecondHistory,
            api::HeadAgainst::Undone => model::HeadAgainst::Undone,
            api::HeadAgainst::Ahead(moves) => model::HeadAgainst::Ahead(moves),
        },
        contacts_missing: against.contacts_missing,
        connection_keys_changed: against.connection_keys_changed,
    }
}

const fn sheet_standing(standing: &api::SheetStanding) -> model::SheetStanding {
    match *standing {
        api::SheetStanding::Current(number) => model::SheetStanding::Current(number),
        api::SheetStanding::Used(number) => model::SheetStanding::Used(number),
        api::SheetStanding::Unknown => model::SheetStanding::Unknown,
    }
}

/// A check of a backup that could not be made.
const fn check_error(error: api::CheckError) -> Failure {
    match error {
        api::CheckError::DoesNotOpen | api::CheckError::Invalid => Failure::BackupDoesNotOpen,
        api::CheckError::Classical => Failure::EarlierBackup,
        api::CheckError::TooLarge => Failure::FileTooLarge,
        api::CheckError::ShuttingDown => Failure::ShuttingDown,
        _ => Failure::Unexpected,
    }
}

/// Lines of times kept since a restore, and what is not listed.
fn listed<T>(
    console: &mut dyn Console,
    list: &api::Listed<T>,
    line: impl Fn(&T) -> String,
    one: &str,
    many: &str,
) {
    for item in &list.listed {
        console.say(&format!("    - {}", line(item)));
    }
    if let Some(text) = words::not_listed(list.earlier, one, many) {
        console.say(&format!("    {text}"));
    }
}

/// An earlier contact and where it stands, in words, named as `contact
/// list` names it.
fn earlier_line(contacts: &[ContactSummary], earlier: &api::EarlierContact) -> String {
    let name = contacts
        .iter()
        .find(|contact| contact.contact == earlier.contact)
        .map_or_else(|| "A removed contact".to_owned(), contact_name);
    let time = match earlier.status {
        api::EarlierStatus::Attempted { time, .. } => when(time),
        _ => String::new(),
    };
    format!(
        "{name}: {}",
        words::earlier_status(earlier_status(earlier.status), &time)
    )
}

/// The last backup saved from this device, against the state now.
pub(super) fn backup_lines(console: &mut dyn Console, identity: &IdentitySummary) {
    let last = identity.last_backup.map(last_backup);
    let time = last.map_or_else(String::new, |last| when(last.time));
    console.say(&words::last_backup(last, &time));
    console.say(words::BACKUP_CANNOT_KNOW);
    if identity.backup_needed != api::BackupNeeded::None {
        console.say(words::BACKUP_ASKED);
    }
}

impl<B: TorBackend + 'static> Cli<'_, B> {
    /// What `status` says of the recovery and the backups of identity `n`
    /// (`docs/STAGE4_1_RECOVERY.md` sections 4.2 and 10).
    pub(super) fn notices(&self, identity: &IdentitySummary, n: usize) -> Vec<String> {
        let mut lines = Vec::new();
        let view = self.messenger.recovery(&identity.identity).ok();
        match identity.restore {
            api::RestoreState::Undone => {
                lines.push(words::UNDONE.to_owned());
                lines.push(format!(
                    "What it means for your sheets and backups: identity show {n}"
                ));
            }
            api::RestoreState::Recovered | api::RestoreState::Telling => {
                if let Some(view) = &view {
                    let (waiting, told) = counts(view);
                    lines.push(if view.state == api::RestoreState::Recovered {
                        words::recovered(waiting)
                    } else {
                        words::telling(told, waiting)
                    });
                }
                lines.push(words::NOT_TOLD_RISK.to_owned());
                lines.push(format!("The contacts, one by one: identity show {n}"));
            }
            api::RestoreState::Told => {
                if let Some(counts) = view.as_ref().and_then(|view| view.summary) {
                    lines.push(words::told(recovery_counts(counts)));
                }
                lines.push(format!("To dismiss this: identity recover {n} --dismiss"));
            }
            api::RestoreState::InConflict
            | api::RestoreState::Restoring
            | api::RestoreState::None => {}
        }
        if identity.backup_needed != api::BackupNeeded::None {
            lines.push(words::BACKUP_ASKED.to_owned());
            lines.push("To save one: profile backup <new file>".to_owned());
        }
        lines
    }

    /// What `identity show` and `identity recover` say of a recovery of
    /// identity `n`: its state, its earlier contacts one by one, the sheets
    /// and backups made since the restore, a recovery undone. Returns
    /// false if there is no recovery to show.
    pub(super) fn recovery_lines(
        &self,
        console: &mut dyn Console,
        n: usize,
        identity: &IdentitySummary,
    ) -> bool {
        let Ok(view) = self.messenger.recovery(&identity.identity) else {
            return false;
        };
        let contacts = self
            .messenger
            .contacts(&identity.identity)
            .unwrap_or_default();
        if let Some(undone) = &view.undone {
            console.say(&format!("Recovery undone {}.", when(undone.time)));
            console.say(words::UNDONE);
            if !undone.sheets.listed.is_empty() || undone.sheets.earlier > 0 {
                console.say(words::UNDONE_SHEETS);
                listed(
                    console,
                    &undone.sheets,
                    |sheet| format!("Sheet number {}, made {}", sheet.number, when(sheet.time)),
                    "sheet",
                    "sheets",
                );
            }
            if !undone.backups.listed.is_empty() || undone.backups.earlier > 0 {
                console.say(words::UNDONE_BACKUPS);
                listed(
                    console,
                    &undone.backups,
                    |time| format!("Saved {}", when(*time)),
                    "backup",
                    "backups",
                );
            }
            console.say(words::UNDONE_UNKNOWN);
            // Back at the head of the backup: the move the contact showed
            // is the next one, and its sheet the one after the head's.
            console.say(&words::undone_next(identity.key_changes.saturating_add(2)));
            console.say(&format!(
                "To dismiss this notice: identity recover {n} --dismiss"
            ));
        }
        match view.state {
            api::RestoreState::InConflict => {
                if !view.contacts.is_empty() {
                    console.say(words::CONFLICT_AFTER_SHOWN);
                }
            }
            api::RestoreState::Recovered | api::RestoreState::Telling => {
                let (waiting, told) = counts(&view);
                console.say(&if view.state == api::RestoreState::Recovered {
                    words::recovered(waiting)
                } else {
                    words::telling(told, waiting)
                });
                if !view.contacts.is_empty() {
                    console.say("Earlier contacts:");
                    for earlier in &view.contacts {
                        console.say(&format!("    - {}", earlier_line(&contacts, earlier)));
                    }
                }
                if let Some(text) = words::recognized(view.recognized) {
                    console.say(&text);
                }
                if !view.sheets.listed.is_empty() || view.sheets.earlier > 0 {
                    console.say("Sheets made since the restore:");
                    listed(
                        console,
                        &view.sheets,
                        |sheet| format!("Number {}, made {}", sheet.number, when(sheet.time)),
                        "sheet",
                        "sheets",
                    );
                }
                if !view.backups.listed.is_empty() || view.backups.earlier > 0 {
                    console.say("Backups saved from this device since the restore:");
                    listed(
                        console,
                        &view.backups,
                        |time| format!("Saved {}", when(*time)),
                        "backup",
                        "backups",
                    );
                }
                console.say(words::NOT_TOLD_RISK);
                console.say(if view.undoable {
                    words::SHEET_KEEP_OTHERS
                } else {
                    words::SHEETS_OLDER_DESTROY
                });
                if waiting > 0 {
                    self.next(
                        console,
                        words::END_WAIT_OFFER,
                        &format!("identity recover {n} --stop-waiting"),
                    );
                }
            }
            api::RestoreState::Told => {
                if let Some(counts) = view.summary {
                    console.say(&words::told(recovery_counts(counts)));
                }
                console.say(words::TELLING_DONE);
                console.say(words::SHEETS_OLDER_DESTROY);
                console.say(&format!("To dismiss this: identity recover {n} --dismiss"));
            }
            api::RestoreState::Undone | api::RestoreState::Restoring | api::RestoreState::None => {}
        }
        view.state != api::RestoreState::None
    }

    /// The confirmation of section 4.3, before an operation would show the
    /// new state of `identity` for the first time. Confirmed only on
    /// `yes`; `shown` is then durable before the operation is tried again.
    pub(super) async fn confirm_first(
        &self,
        console: &mut dyn Console,
        identity: &IdentitySummary,
    ) -> Done {
        let view = self
            .messenger
            .recovery(&identity.identity)
            .map_err(|error| fail(console, command_error(error)))?;
        let (waiting, _) = counts(&view);
        let checked = view
            .contacts
            .iter()
            .filter(|earlier| {
                matches!(
                    earlier.status,
                    api::EarlierStatus::Attempted {
                        outcome: api::AttemptOutcome::Answered,
                        ..
                    }
                )
            })
            .count();
        console.say(&words::confirm_first_show(waiting, checked));
        if !yes(
            console,
            "Type yes if you understand that this recovery can then no longer be undone, or \
             anything else to stop: ",
        ) {
            console.say("Not done. Nothing was shown and nothing changed.");
            return Err(Said);
        }
        self.messenger
            .confirm_recovery(&identity.identity)
            .await
            .map_err(|error| fail(console, command_error(error)))
    }

    /// The end of the wait for the earlier contacts of identity `n`
    /// (`docs/STAGE4_1_RECOVERY.md` section 4.5): each contact still
    /// waiting by name, what follows, and `yes`.
    pub(super) async fn stop_waiting(&self, console: &mut dyn Console, n: usize) -> Done {
        let identity = self.identity(console, n)?;
        let view = self
            .messenger
            .recovery(&identity.identity)
            .map_err(|error| fail(console, command_error(error)))?;
        let still: Vec<&api::EarlierContact> = view
            .contacts
            .iter()
            .filter(|earlier| waiting(earlier.status))
            .collect();
        if still.is_empty() {
            console.say("No earlier contact of this identity waits.");
            return Err(Said);
        }
        let contacts = self
            .messenger
            .contacts(&identity.identity)
            .unwrap_or_default();
        console.say("Still waiting:");
        for earlier in still {
            console.say(&format!("    - {}", earlier_line(&contacts, earlier)));
        }
        for line in words::END_WAIT {
            console.say(&format!("- {line}"));
        }
        if !yes(
            console,
            "Type yes if you understand that you stop waiting for these contacts, or anything \
             else to keep waiting: ",
        ) {
            console.say("Still waiting. Nothing changed.");
            return Err(Said);
        }
        self.messenger
            .finish_key_change(&identity.identity)
            .await
            .map_err(|error| fail(console, command_error(error)))?;
        console.say(words::END_WAIT_DONE);
        Ok(())
    }

    /// Dismisses the notice of a recovery of identity `n` undone, or the
    /// summary of its last recovery.
    pub(super) async fn dismiss(&self, console: &mut dyn Console, n: usize) -> Done {
        let identity = self.identity(console, n)?;
        let view = self
            .messenger
            .recovery(&identity.identity)
            .map_err(|error| fail(console, command_error(error)))?;
        let done = if view.undone.is_some() {
            self.messenger.dismiss_undone(&identity.identity).await
        } else if view.summary.is_some() {
            self.messenger.dismiss_summary(&identity.identity).await
        } else {
            console.say("There is no notice of a recovery to dismiss.");
            return Err(Said);
        };
        done.map_err(|error| fail(console, command_error(error)))?;
        console.say("Dismissed.");
        Ok(())
    }

    /// The check of a backup and, if its code is typed, a sheet, against
    /// this device (`docs/STAGE4_1_RECOVERY.md` section 10). Nothing is
    /// changed, sent or recorded.
    pub(super) async fn check_material(&self, console: &mut dyn Console, file: &Path) -> Done {
        console.say(words::CHECK);
        let mut backup = read_backup(file).map_err(|failure| fail(console, failure))?;
        let passphrase = secret(console, "Passphrase of the backup: ")?;
        let code = secret(
            console,
            "Code of a recovery sheet to check with it, or Enter for none: ",
        )?;
        let typed = (!code.trim().is_empty()).then_some(code.as_str());
        let found = self
            .messenger
            .check_backup(core::mem::take(&mut *backup), &passphrase, typed)
            .await
            .map_err(|error| fail(console, check_error(error)))?;
        drop((passphrase, code));
        console.say("The passphrase opens this backup.");
        let held = self.messenger.identities();
        let name = |fingerprint: &str, local: Option<&api::IdentityId>| {
            local
                .and_then(|id| held.iter().find(|summary| summary.identity == *id))
                .map_or_else(|| format!("Identity {fingerprint}"), identity_name)
        };
        for identity in &found.identities {
            console.say(&name(&identity.fingerprint, identity.identity.as_ref()));
            console.say(&format!(
                "   {}",
                words::check_identity(
                    identity.in_backup,
                    identity.identity.is_some(),
                    identity.against.as_ref().map(against),
                )
            ));
        }
        match &found.sheet {
            None => {}
            Some(api::SheetCheck::NoIdentity) => console.say(words::CHECK_SHEET_NONE),
            Some(api::SheetCheck::Of {
                fingerprint,
                standing,
                finishes,
            }) => {
                let local = found
                    .identities
                    .iter()
                    .find(|identity| identity.fingerprint == *fingerprint)
                    .and_then(|identity| identity.identity.as_ref());
                console.say(&words::check_sheet(
                    sheet_standing(standing),
                    &name(fingerprint, local),
                ));
                console.say(words::check_finishes(*finishes));
            }
        }
        console.say(words::CHECK_CANNOT);
        Ok(())
    }
}
