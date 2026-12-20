//! The dialogs of the lifecycle of an identity (`docs/IDENTITY_LIFECYCLE.md`
//! sections 5, 6 and 8): the recovery sheet, a move to new keys, the end of
//! an identity, the end of a restore from a backup, a contact in conflict,
//! a backup of the profile, the details of a recovery and the end of its
//! wait, the check of a backup and a sheet
//! (`docs/STAGE4_1_RECOVERY.md` sections 4 and 10), and the confirmation
//! of new connection keys of a contact (`docs/PROTOCOL.md` section 11.4,
//! rule 5).
//!
//! One dialog, [`Lifecycle`], holds the step the user is at. The code the
//! user types back and the sheet shown are wiped when they are no longer
//! needed, and when the dialog goes. A step that cannot be undone (declining
//! the sheet, ending the identity) is never the default: it needs its own
//! step and an explicit confirmation. So does confirming new connection
//! keys: closing the dialog leaves them waiting.

use core::fmt;
use std::path::PathBuf;

use zeroize::{Zeroize, Zeroizing};

use super::{Dialog, Model, NoticeKind, Pending};
use crate::data::{
    BackupNeeded, ConnectionChangeView, EvidenceView, IdentityStanding, MaterialCheckView,
    Recovery, RecoveryInfo, RestoreState, RestoreView, SheetView,
};
use crate::failure::Failure;
use crate::ids::{UiContactId, UiIdentityId};
use crate::present;
use crate::protocol::{Command, CommandId, Outcome};

/// Why a recovery sheet is shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SheetPurpose {
    /// The identity was just made.
    Created,
    /// A sheet waits to be checked, from earlier.
    Waiting,
    /// The identity just moved to new keys: the old sheet is to be
    /// destroyed.
    Moved,
    /// A recovery just ended: the sheet used is to be destroyed.
    Recovered,
}

/// Where the user is with a recovery sheet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SheetStage {
    /// What the sheet is, before it is shown.
    Explain,
    /// The sheet is shown.
    Show,
    /// A page to print is being saved.
    Print,
    /// The user types the code back.
    Check,
    /// Checked: the device no longer holds it. Backup advice.
    Checked,
    /// The user is about to decline it.
    Decline,
}

/// Where the user is with a move to new keys or the end of an identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// What it does, before the sheet is asked for.
    Explain,
    /// The user types the sheet.
    Enter,
}

/// What a [`Lifecycle`] dialog does.
#[derive(Clone, PartialEq, Eq)]
pub enum Flow {
    /// Show, print, check or decline the recovery sheet.
    Sheet {
        /// Why.
        purpose: SheetPurpose,
        /// The step.
        stage: SheetStage,
        /// The sheet, while it is shown.
        sheet: Option<SheetView>,
        /// The page to print: the path typed.
        place: String,
        /// A page to print was saved; whether its name is durable.
        printed: Option<bool>,
        /// The user ticked that declining cannot be undone.
        understood: bool,
    },
    /// Move to new keys.
    Move {
        /// The step.
        step: Step,
    },
    /// End the identity.
    End {
        /// The step.
        step: Step,
        /// The user ticked that it cannot be undone.
        understood: bool,
    },
    /// Finish a recovery from a backup.
    Finish {
        /// What the contacts showed, once read.
        progress: Option<RestoreView>,
        /// A second history a contact showed, if one did.
        evidence: Option<EvidenceView>,
        /// How many contacts were asked last.
        asked: Option<usize>,
        /// The user ticked that the sheet is the newest one made.
        newest: bool,
    },
    /// The details of a contact in conflict.
    Conflict {
        /// The record.
        contact: UiContactId,
        /// The evidence, once read.
        evidence: Option<EvidenceView>,
    },
    /// Save a backup of the profile.
    Backup {
        /// The path typed.
        place: String,
        /// A backup was saved; whether its name is durable.
        saved: Option<bool>,
    },
    /// The details of a recovery, and the end of its wait.
    Recovery {
        /// What the runtime said, once read.
        info: Option<Box<RecoveryInfo>>,
        /// The user is about to stop waiting for the earlier contacts.
        ending: bool,
        /// The user ticked that they stop waiting for those contacts.
        understood: bool,
    },
    /// Review the new connection keys of a contact, and confirm them.
    Connection {
        /// The record.
        contact: UiContactId,
        /// The keys shown: those that wait, as last read; `None` once none
        /// wait any more.
        shown: Option<ConnectionChangeView>,
        /// The user ticked that these are the new keys of the contact.
        /// Never ticked when the dialog opens, and unticked whenever the
        /// keys shown change.
        understood: bool,
    },
    /// Check a backup, and a sheet if one is typed, against this device.
    Check {
        /// The path of the backup typed.
        place: String,
        /// Its passphrase, typed.
        passphrase: Zeroizing<String>,
        /// What the check found.
        result: Option<Box<MaterialCheckView>>,
    },
}

/// What a command of a [`Lifecycle`] dialog asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asked {
    /// The sheet that waits.
    Sheet,
    /// A page to print.
    Print,
    /// The check of the sheet.
    Confirm,
    /// The refusal of the sheet.
    Decline,
    /// A move to new keys.
    Move,
    /// The end of the identity.
    End,
    /// What the contacts showed.
    Progress,
    /// A session with every contact.
    Ask,
    /// The end of the restore.
    Finish,
    /// The evidence of a conflict.
    Evidence,
    /// A place for the backup.
    Place,
    /// The backup.
    Backup,
    /// The details of a recovery.
    Recovery,
    /// The end of the wait.
    EndWait,
    /// The check of a backup and a sheet.
    Check,
    /// The confirmation of new connection keys.
    ConnectionChange,
}

/// A dialog of the lifecycle of an identity.
pub struct Lifecycle {
    /// The identity; `None` for a backup, which is of the whole profile.
    pub identity: Option<UiIdentityId>,
    /// What it does, and the step.
    pub flow: Flow,
    /// The code the user types: the recovery sheet, typed back.
    pub code: Zeroizing<String>,
    /// The command under way.
    pub busy: Option<CommandId>,
    /// What it asked for.
    pub asked: Option<Asked>,
    /// Why the last command failed.
    pub error: Option<Failure>,
}

impl Lifecycle {
    fn new(identity: Option<UiIdentityId>, flow: Flow) -> Self {
        Self {
            identity,
            flow,
            code: Zeroizing::new(String::new()),
            busy: None,
            asked: None,
            error: None,
        }
    }

    /// The recovery sheet of `identity`, shown for `purpose`: what it is,
    /// first.
    pub(super) fn sheet(identity: UiIdentityId, purpose: SheetPurpose) -> Self {
        Self::new(
            Some(identity),
            Flow::Sheet {
                purpose,
                stage: SheetStage::Explain,
                sheet: None,
                place: String::new(),
                printed: None,
                understood: false,
            },
        )
    }

    /// The step of a sheet flow.
    pub const fn sheet_stage(&self) -> Option<SheetStage> {
        match &self.flow {
            Flow::Sheet { stage, .. } => Some(*stage),
            _ => None,
        }
    }
}

impl Drop for Lifecycle {
    fn drop(&mut self) {
        self.code.zeroize();
    }
}

impl fmt::Debug for Lifecycle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never the code, the sheet or a path.
        let flow = match &self.flow {
            Flow::Sheet { purpose, stage, .. } => format!("Sheet({purpose:?}, {stage:?})"),
            Flow::Move { step } => format!("Move({step:?})"),
            Flow::End { step, .. } => format!("End({step:?})"),
            Flow::Finish { .. } => "Finish".to_owned(),
            Flow::Conflict { contact, .. } => format!("Conflict({contact:?})"),
            Flow::Backup { .. } => "Backup".to_owned(),
            Flow::Recovery { ending, .. } => format!("Recovery({ending})"),
            Flow::Check { .. } => "Check".to_owned(),
            Flow::Connection { contact, .. } => format!("Connection({contact:?})"),
        };
        f.debug_struct("Lifecycle")
            .field("identity", &self.identity)
            .field("flow", &flow)
            .field("busy", &self.busy)
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

/// The code typed, as the runtime reads it: what was typed, trimmed.
fn typed(code: &str) -> Zeroizing<String> {
    Zeroizing::new(code.trim().to_owned())
}

impl Model {
    fn lifecycle_mut(&mut self) -> Option<&mut Lifecycle> {
        match self.dialog.as_mut() {
            Some(Dialog::Lifecycle(lifecycle)) => Some(lifecycle),
            _ => None,
        }
    }

    /// The lifecycle dialog that is open, if one is.
    pub fn lifecycle(&self) -> Option<&Lifecycle> {
        match self.dialog.as_ref() {
            Some(Dialog::Lifecycle(lifecycle)) => Some(lifecycle),
            _ => None,
        }
    }

    /// Sends `command` for the open lifecycle dialog, which then waits.
    fn ask(&mut self, command: Command, asked: Asked) {
        let busy = self.lifecycle().and_then(|lifecycle| lifecycle.busy);
        if busy.is_some() || self.lifecycle().is_none() {
            return;
        }
        let id = self.issue(command, Pending::Dialog);
        if let Some(lifecycle) = self.lifecycle_mut() {
            lifecycle.busy = Some(id);
            lifecycle.asked = Some(asked);
            lifecycle.error = None;
        }
    }

    /// Opens the recovery sheet of `identity`: what it is, first.
    /// A sheet this device no longer holds is only typed back: the flow
    /// starts there.
    pub fn open_sheet(&mut self, identity: UiIdentityId, purpose: SheetPurpose) {
        let mut lifecycle = Lifecycle::sheet(identity, purpose);
        let elsewhere = self
            .identities
            .iter()
            .any(|view| view.id == identity && view.recovery == Recovery::WaitingElsewhere);
        if elsewhere {
            if let Flow::Sheet { stage, .. } = &mut lifecycle.flow {
                *stage = SheetStage::Check;
            }
        }
        self.open(Dialog::Lifecycle(Box::new(lifecycle)));
    }

    /// Reads the sheet that waits and shows it.
    pub fn show_sheet(&mut self) {
        let Some(identity) = self.lifecycle().and_then(|lifecycle| lifecycle.identity) else {
            return;
        };
        self.ask(Command::ShowSheet(identity), Asked::Sheet);
    }

    /// Goes to another step of the sheet flow. Leaving the check wipes the
    /// code typed; the sheet is read again when it is shown after being
    /// dropped.
    pub fn sheet_step(&mut self, next: SheetStage) {
        let Some(lifecycle) = self.lifecycle_mut() else {
            return;
        };
        if lifecycle.busy.is_some() {
            return;
        }
        lifecycle.error = None;
        lifecycle.code.zeroize();
        let mut read = false;
        if let Flow::Sheet {
            stage,
            sheet,
            understood,
            printed,
            ..
        } = &mut lifecycle.flow
        {
            *understood = false;
            *printed = None;
            *stage = next;
            read = next == SheetStage::Show && sheet.is_none();
        }
        if read {
            self.show_sheet();
        }
    }

    /// Ticks or unticks the confirmation of the open step: that declining
    /// the sheet or ending the identity cannot be undone, or that the sheet
    /// of a recovery is the newest one made.
    pub fn set_understood(&mut self, value: bool) {
        if let Some(lifecycle) = self.lifecycle_mut() {
            match &mut lifecycle.flow {
                Flow::Sheet { understood, .. }
                | Flow::End { understood, .. }
                | Flow::Recovery { understood, .. } => {
                    *understood = value;
                }
                // Only keys that are shown can be confirmed.
                Flow::Connection {
                    understood, shown, ..
                } => *understood = value && shown.is_some(),
                Flow::Finish { newest, .. } => *newest = value,
                _ => {}
            }
        }
    }

    /// The code typed into the open lifecycle dialog.
    pub fn lifecycle_code_mut(&mut self) -> Option<&mut Zeroizing<String>> {
        self.lifecycle_mut().map(|lifecycle| &mut lifecycle.code)
    }

    /// The path typed into the open lifecycle dialog, for a backup or a
    /// page to print.
    pub fn lifecycle_place_mut(&mut self) -> Option<&mut String> {
        match &mut self.lifecycle_mut()?.flow {
            Flow::Sheet { place, .. } | Flow::Backup { place, .. } | Flow::Check { place, .. } => {
                Some(place)
            }
            _ => None,
        }
    }

    /// The passphrase typed into the check of a backup.
    pub fn lifecycle_passphrase_mut(&mut self) -> Option<&mut Zeroizing<String>> {
        match &mut self.lifecycle_mut()?.flow {
            Flow::Check { passphrase, .. } => Some(passphrase),
            _ => None,
        }
    }

    /// Opens the details of the recovery of `identity`, and reads them.
    pub fn open_recovery(&mut self, identity: UiIdentityId) {
        self.open(Dialog::Lifecycle(Box::new(Lifecycle::new(
            Some(identity),
            Flow::Recovery {
                info: None,
                ending: false,
                understood: false,
            },
        ))));
        self.ask(Command::Recovery(identity), Asked::Recovery);
    }

    /// Reads the details of the recovery again.
    pub fn refresh_recovery(&mut self) {
        let identity = match self.lifecycle() {
            Some(Lifecycle {
                identity: Some(identity),
                flow: Flow::Recovery { .. },
                ..
            }) => *identity,
            _ => return,
        };
        self.ask(Command::Recovery(identity), Asked::Recovery);
    }

    /// Goes to the end of the wait, or back to the details. The box is
    /// never ticked when the step opens (section 4.5).
    pub fn recovery_step(&mut self, end_wait: bool) {
        if let Some(lifecycle) = self.lifecycle_mut() {
            if lifecycle.busy.is_some() {
                return;
            }
            if let Flow::Recovery {
                info,
                ending,
                understood,
            } = &mut lifecycle.flow
            {
                // Offered only while some contact waits.
                let waiting = info.as_ref().is_some_and(|info| !info.contacts.is_empty());
                *ending = end_wait && waiting;
                *understood = false;
                lifecycle.error = None;
            }
        }
    }

    /// Opens the review of the new connection keys of `contact`, with the
    /// keys that wait for it as last read. Nothing opens if none wait.
    pub fn open_connection_change(&mut self, contact: UiContactId) {
        let Some(shown) = self
            .contact(contact)
            .and_then(|view| view.connection_change.clone())
        else {
            return;
        };
        self.open(Dialog::Lifecycle(Box::new(Lifecycle::new(
            Some(contact.identity()),
            Flow::Connection {
                contact,
                shown: Some(shown),
                understood: false,
            },
        ))));
    }

    /// The review of new connection keys that is open shows the keys
    /// that wait now, after the contacts of `identity` were read: other
    /// keys untick the box, so what is confirmed is always what is shown.
    pub(super) fn follow_connection_change(&mut self, identity: UiIdentityId) {
        let Some(Lifecycle {
            flow: Flow::Connection { contact, .. },
            ..
        }) = self.lifecycle()
        else {
            return;
        };
        let contact = *contact;
        if contact.identity() != identity {
            return;
        }
        let now = self
            .contact(contact)
            .and_then(|view| view.connection_change.clone());
        if let Some(Lifecycle {
            flow: Flow::Connection {
                shown, understood, ..
            },
            ..
        }) = self.lifecycle_mut()
        {
            if *shown != now {
                *shown = now;
                *understood = false;
            }
        }
    }

    /// Opens the check of a backup and a sheet. Nothing it reads is
    /// changed, and nothing is sent.
    pub fn open_check(&mut self) {
        self.open(Dialog::Lifecycle(Box::new(Lifecycle::new(
            None,
            Flow::Check {
                place: String::new(),
                passphrase: Zeroizing::new(String::new()),
                result: None,
            },
        ))));
    }

    /// Opens the move of `identity` to new keys.
    pub fn open_move(&mut self, identity: UiIdentityId) {
        self.open(Dialog::Lifecycle(Box::new(Lifecycle::new(
            Some(identity),
            Flow::Move {
                step: Step::Explain,
            },
        ))));
    }

    /// Opens the end of `identity`.
    pub fn open_end(&mut self, identity: UiIdentityId) {
        self.open(Dialog::Lifecycle(Box::new(Lifecycle::new(
            Some(identity),
            Flow::End {
                step: Step::Explain,
                understood: false,
            },
        ))));
    }

    /// Goes to the step where the sheet is typed, or back.
    pub fn lifecycle_step(&mut self, next: Step) {
        if let Some(lifecycle) = self.lifecycle_mut() {
            if lifecycle.busy.is_some() {
                return;
            }
            lifecycle.error = None;
            lifecycle.code.zeroize();
            match &mut lifecycle.flow {
                Flow::Move { step } => *step = next,
                Flow::End { step, understood } => {
                    *step = next;
                    *understood = false;
                }
                _ => {}
            }
        }
    }

    /// Opens the end of the restore of `identity`, and reads what its
    /// contacts showed it.
    pub fn open_finish(&mut self, identity: UiIdentityId) {
        self.open(Dialog::Lifecycle(Box::new(Lifecycle::new(
            Some(identity),
            Flow::Finish {
                progress: None,
                evidence: None,
                asked: None,
                newest: false,
            },
        ))));
        self.ask(Command::RestoreProgress(identity), Asked::Progress);
    }

    /// Reads again what the contacts showed the restoring identity.
    pub fn refresh_progress(&mut self) {
        if let Some(identity) = self.lifecycle().and_then(|lifecycle| lifecycle.identity) {
            self.ask(Command::RestoreProgress(identity), Asked::Progress);
        }
    }

    /// Asks every contact of the restoring identity for a session now.
    pub fn ask_contacts(&mut self) {
        if let Some(identity) = self.lifecycle().and_then(|lifecycle| lifecycle.identity) {
            self.ask(Command::AskContacts(identity), Asked::Ask);
        }
    }

    /// Opens the details of `contact`, in conflict, and reads its evidence.
    pub fn open_conflict(&mut self, contact: UiContactId) {
        self.open(Dialog::Lifecycle(Box::new(Lifecycle::new(
            Some(contact.identity()),
            Flow::Conflict {
                contact,
                evidence: None,
            },
        ))));
        self.ask(Command::Conflict(contact), Asked::Evidence);
    }

    /// Opens the backup of the profile, with a place suggested.
    pub fn open_backup(&mut self) {
        self.open(Dialog::Lifecycle(Box::new(Lifecycle::new(
            None,
            Flow::Backup {
                place: String::new(),
                saved: None,
            },
        ))));
        if self.ephemeral {
            if let Some(lifecycle) = self.lifecycle_mut() {
                lifecycle.error = Some(Failure::NoProfileToBackUp);
            }
            return;
        }
        self.ask(Command::BackupPlace, Asked::Place);
    }

    /// The main action of the open lifecycle dialog, at its step.
    pub(super) fn confirm_lifecycle(&mut self) {
        let Some(lifecycle) = self.lifecycle() else {
            return;
        };
        if lifecycle.busy.is_some() {
            return;
        }
        let identity = lifecycle.identity;
        let code = typed(&lifecycle.code);
        let next = match (&lifecycle.flow, identity) {
            (
                Flow::Sheet {
                    stage: SheetStage::Explain,
                    ..
                },
                Some(_),
            ) => {
                self.sheet_step(SheetStage::Show);
                return;
            }
            (
                Flow::Sheet {
                    stage: SheetStage::Show,
                    ..
                },
                Some(_),
            ) => {
                self.sheet_step(SheetStage::Check);
                return;
            }
            (
                Flow::Sheet {
                    stage: SheetStage::Check,
                    ..
                },
                Some(identity),
            ) if !code.is_empty() => Some((
                Command::ConfirmSheet {
                    identity,
                    code: code.clone(),
                },
                Asked::Confirm,
            )),
            (
                Flow::Sheet {
                    stage: SheetStage::Decline,
                    understood: true,
                    ..
                },
                Some(identity),
            ) => Some((Command::DeclineSheet(identity), Asked::Decline)),
            (
                Flow::Sheet {
                    stage: SheetStage::Print,
                    place,
                    printed: None,
                    ..
                },
                Some(identity),
            ) if !present::typed_path(place).is_empty() => Some((
                Command::SaveSheet {
                    identity,
                    destination: PathBuf::from(present::typed_path(place)),
                },
                Asked::Print,
            )),
            (
                Flow::Sheet {
                    stage: SheetStage::Print,
                    printed: Some(_),
                    ..
                },
                Some(_),
            ) => {
                self.sheet_step(SheetStage::Show);
                return;
            }
            (
                Flow::Sheet {
                    stage: SheetStage::Checked,
                    ..
                },
                _,
            )
            | (Flow::Conflict { .. }, _)
            | (Flow::Backup { saved: Some(_), .. }, _) => {
                self.dialog = None;
                return;
            }
            (
                Flow::Move {
                    step: Step::Explain,
                },
                _,
            )
            | (
                Flow::End {
                    step: Step::Explain,
                    ..
                },
                _,
            ) => {
                self.lifecycle_step(Step::Enter);
                return;
            }
            (Flow::Move { step: Step::Enter }, Some(identity)) if !code.is_empty() => Some((
                Command::MoveToNewKeys {
                    identity,
                    code: code.clone(),
                },
                Asked::Move,
            )),
            (
                Flow::End {
                    step: Step::Enter,
                    understood: true,
                },
                Some(identity),
            ) if !code.is_empty() => Some((
                Command::EndIdentity {
                    identity,
                    code: code.clone(),
                },
                Asked::End,
            )),
            // No contact is needed: if the backup holds the last move, its
            // newest sheet finishes the recovery on this device
            // (`docs/STAGE4_1_RECOVERY.md` section 4.1, T4). A second
            // history a contact showed stops it.
            (
                Flow::Finish {
                    newest: true,
                    evidence: None,
                    progress: Some(_),
                    ..
                },
                Some(identity),
            ) if !code.is_empty() => Some((
                Command::FinishRestore {
                    identity,
                    code: code.clone(),
                },
                Asked::Finish,
            )),
            (Flow::Backup { place, saved: None }, _)
                if !present::typed_path(place).is_empty() && !self.ephemeral =>
            {
                Some((
                    Command::SaveBackup {
                        destination: PathBuf::from(present::typed_path(place)),
                    },
                    Asked::Backup,
                ))
            }
            // The end of the wait, once the user ticked the box, for the
            // contacts the confirmation listed.
            (
                Flow::Recovery {
                    ending: true,
                    understood: true,
                    info: Some(info),
                },
                Some(identity),
            ) if !info.contacts.is_empty() => Some((Command::EndWait(identity), Asked::EndWait)),
            (Flow::Recovery { ending: false, .. }, _)
            | (
                Flow::Check {
                    result: Some(_), ..
                },
                _,
            )
            | (Flow::Connection { shown: None, .. }, _) => {
                self.dialog = None;
                return;
            }
            // Exactly the keys shown, once the user ticked the box.
            (
                Flow::Connection {
                    contact,
                    shown: Some(shown),
                    understood: true,
                },
                _,
            ) => Some((
                Command::ConfirmConnectionChange {
                    contact: *contact,
                    shown: shown.clone(),
                },
                Asked::ConnectionChange,
            )),
            (
                Flow::Check {
                    place,
                    passphrase,
                    result: None,
                },
                _,
            ) if !present::typed_path(place).is_empty() && !passphrase.is_empty() => Some((
                Command::CheckBackup {
                    backup: PathBuf::from(present::typed_path(place)),
                    passphrase: passphrase.clone(),
                    code: (!code.is_empty()).then(|| code.clone()),
                },
                Asked::Check,
            )),
            _ => None,
        };
        if let Some((command, asked)) = next {
            self.ask(command, asked);
        }
    }

    /// What the answer to a command of the open lifecycle dialog changes.
    /// The dialog waited for that command, and it did not fail.
    pub(super) fn lifecycle_done(&mut self, outcome: Outcome) {
        let ephemeral = self.ephemeral;
        let Some(lifecycle) = self.lifecycle_mut() else {
            return;
        };
        let asked = lifecycle.asked.take();
        lifecycle.busy = None;
        let identity = lifecycle.identity;
        let mut close = false;
        let mut read_sheet = false;
        let mut notice: Option<&'static str> = None;
        let mut reread = false;
        let mut read_recovery = false;
        let mut confirmed: Option<UiContactId> = None;
        match (asked, outcome) {
            (Some(Asked::Sheet), Outcome::Sheet(shown)) => {
                if let Flow::Sheet { stage, sheet, .. } = &mut lifecycle.flow {
                    *sheet = Some(shown);
                    *stage = SheetStage::Show;
                }
            }
            (Some(Asked::Print), Outcome::FileSaved { confirmed }) => {
                if let Flow::Sheet { printed, .. } = &mut lifecycle.flow {
                    *printed = Some(confirmed);
                }
            }
            (Some(Asked::Confirm), Outcome::Done) => {
                lifecycle.code.zeroize();
                if let Flow::Sheet { stage, sheet, .. } = &mut lifecycle.flow {
                    // The device no longer holds it, and neither does the
                    // window.
                    *sheet = None;
                    *stage = SheetStage::Checked;
                }
                reread = true;
                notice = Some("Recovery sheet checked.");
            }
            (Some(Asked::Decline), Outcome::Done) => {
                close = true;
                reread = true;
                notice = Some("Recovery sheet declined.");
            }
            (Some(Asked::Move | Asked::Finish), Outcome::Done) => {
                lifecycle.code.zeroize();
                let purpose = if asked == Some(Asked::Move) {
                    SheetPurpose::Moved
                } else {
                    SheetPurpose::Recovered
                };
                lifecycle.flow = Flow::Sheet {
                    purpose,
                    stage: SheetStage::Explain,
                    sheet: None,
                    place: String::new(),
                    printed: None,
                    understood: false,
                };
                // The new sheet is the next thing to do; an ephemeral
                // session keeps none worth writing down.
                read_sheet = !ephemeral;
                close = ephemeral;
                reread = true;
                notice = Some(if asked == Some(Asked::Move) {
                    "Moved to new keys."
                } else {
                    "Recovery finished."
                });
            }
            (Some(Asked::End), Outcome::Done) => {
                close = true;
                reread = true;
                notice = Some("Identity ended.");
            }
            (Some(Asked::Progress), Outcome::Progress { progress, evidence }) => {
                if let Flow::Finish {
                    progress: shown,
                    evidence: proof,
                    ..
                } = &mut lifecycle.flow
                {
                    *shown = Some(progress);
                    *proof = evidence;
                }
            }
            (Some(Asked::Ask), Outcome::Asked(count)) => {
                if let Flow::Finish { asked, .. } = &mut lifecycle.flow {
                    *asked = Some(count);
                }
            }
            (Some(Asked::Evidence), Outcome::Evidence(found)) => {
                if let Flow::Conflict { evidence, .. } = &mut lifecycle.flow {
                    *evidence = found;
                }
            }
            (Some(Asked::Place), Outcome::BackupPlace(suggested)) => {
                if let Flow::Backup { place, .. } = &mut lifecycle.flow {
                    if place.is_empty() {
                        *place = suggested.to_string_lossy().into_owned();
                    }
                }
            }
            (Some(Asked::Backup), Outcome::FileSaved { confirmed }) => {
                if let Flow::Backup { saved, .. } = &mut lifecycle.flow {
                    *saved = Some(confirmed);
                }
                // The marks of the last backup changed.
                reread = true;
            }
            (Some(Asked::Recovery), Outcome::Recovery(read)) => {
                if let Flow::Recovery { info, ending, .. } = &mut lifecycle.flow {
                    // The end of the wait lists the contacts that wait now.
                    *ending = *ending && !read.contacts.is_empty();
                    *info = Some(read);
                }
            }
            (Some(Asked::EndWait), Outcome::Done) => {
                if let Flow::Recovery {
                    ending, understood, ..
                } = &mut lifecycle.flow
                {
                    *ending = false;
                    *understood = false;
                }
                reread = true;
                read_recovery = true;
                notice = Some("You stopped waiting for your earlier contacts.");
            }
            (Some(Asked::ConnectionChange), Outcome::Done) => {
                if let Flow::Connection { contact, .. } = &lifecycle.flow {
                    confirmed = Some(*contact);
                }
                close = true;
                reread = true;
                notice = Some(crate::words::NEW_KEYS_DONE);
            }
            (Some(Asked::Check), Outcome::Checked(found)) => {
                lifecycle.code.zeroize();
                if let Flow::Check {
                    passphrase, result, ..
                } = &mut lifecycle.flow
                {
                    passphrase.zeroize();
                    *result = Some(found);
                }
            }
            _ => {}
        }
        if close {
            self.dialog = None;
        }
        if read_sheet {
            self.sheet_step(SheetStage::Show);
        }
        if reread {
            self.identities_stale = true;
            if let Some(identity) = identity {
                self.mark_identity(identity);
            }
        }
        if read_recovery {
            self.refresh_recovery();
        }
        // The notice that the contact moved says nothing the confirmation
        // did not.
        if let Some(contact) = confirmed {
            self.dismiss_moved(contact);
        }
        if let Some(text) = notice {
            self.notice(NoticeKind::Success, text);
        }
    }

    /// What the identity `identity` asks of the user now, most pressing
    /// first: a recovery to finish, a sheet to check. `None` for an
    /// identity that asks nothing, and in a session that saves nothing,
    /// where neither a sheet nor a backup outlives the window.
    pub fn identity_attention(&self, identity: UiIdentityId) -> Option<Attention> {
        if self.ephemeral {
            return None;
        }
        let view = self.identities.iter().find(|view| view.id == identity)?;
        let restore = view.restore;
        match (view.standing, view.recovery) {
            (IdentityStanding::Ended, _) => Some(Attention::Ended),
            (IdentityStanding::Restoring, _) if view.conflict => Some(Attention::OwnConflict),
            _ if restore == RestoreState::InConflict => Some(Attention::OwnConflict),
            _ if restore == RestoreState::Undone => Some(Attention::Undone),
            (IdentityStanding::Restoring, _) => Some(Attention::Restoring),
            (IdentityStanding::Active, Recovery::Waiting) => Some(Attention::SheetWaiting),
            (IdentityStanding::Active, Recovery::WaitingElsewhere) => {
                Some(Attention::SheetElsewhere)
            }
            _ if matches!(restore, RestoreState::Recovered | RestoreState::Telling) => {
                Some(Attention::Telling)
            }
            _ if view.backup_needed == BackupNeeded::Asked => Some(Attention::BackupAsked),
            _ if restore == RestoreState::Told => Some(Attention::Told),
            // Later keeps a notice until a backup is saved (section 10).
            _ if view.backup_needed == BackupNeeded::Postponed => Some(Attention::BackupPostponed),
            (IdentityStanding::Active, Recovery::Confirmed | Recovery::Declined) => None,
        }
    }

    /// The contacts of the current identity that moved to new keys since
    /// they were first read in this run, and whose notice was not
    /// dismissed.
    pub fn moved(&self, contact: UiContactId) -> bool {
        self.slices
            .get(&contact.identity())
            .is_some_and(|slice| slice.moved.contains(&contact))
    }

    /// Dismisses the notice that `contact` moved to new keys.
    pub fn dismiss_moved(&mut self, contact: UiContactId) {
        if let Some(slice) = self.slices.get_mut(&contact.identity()) {
            slice.moved.remove(&contact);
        }
    }
}

/// What an identity asks of the user, shown as a notice that stays until
/// it is done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Attention {
    /// Its sheet waits to be checked, and this device holds it: until then
    /// a theft of the device is a theft of the identity.
    SheetWaiting,
    /// Its sheet waits to be checked, and this device does not hold it.
    SheetElsewhere,
    /// Restored from a backup: the recovery is to be finished.
    Restoring,
    /// Restored, and a contact showed a second history of it; or two
    /// different moves of it exist after a recovery showed something.
    OwnConflict,
    /// Ended by its owner.
    Ended,
    /// A recovery on this device was undone: the notice of
    /// `docs/STAGE4_1_RECOVERY.md` section 4.6 stays until dismissed.
    Undone,
    /// Recovered on this device: earlier contacts are not told yet.
    Telling,
    /// It asks for a new backup after a change of keys.
    BackupAsked,
    /// The user chose Later for that backup: a notice stays until one is
    /// saved.
    BackupPostponed,
    /// What became of the earlier contacts of the last recovery, until
    /// dismissed.
    Told,
}
