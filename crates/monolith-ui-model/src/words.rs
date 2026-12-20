//! The sentences both front ends say about the lifecycle of an identity,
//! word for word: the desktop shows them, the CLI prints them.

use crate::data::{
    AttemptOutcome, BackupAgainst, BackupChanges, BackupStanding, ContactStanding, EarlierStatus,
    HeadAgainst, IdentityStanding, LastBackup, Recovery, RecoveryCounts, SheetStanding,
};

/// What a new identity's sheet is, before it is shown.
pub const SHEET_CREATED: &str = "Your new identity has a recovery sheet: a code, and its QR \
                                 code, that let you move the identity to new keys if this device \
                                 is lost, stolen or broken.";

/// Why a sheet that was not checked matters.
pub const SHEET_WAITING: &str = "The recovery sheet of this identity has not been checked yet. \
                                 Until it is, it is kept on this device, so whoever takes the \
                                 device and its passphrase can take the identity.";

/// The sheet after a move to new keys.
pub const SHEET_MOVED: &str = "Your identity moved to new keys and has a new recovery sheet. \
                               Your old sheet can no longer recover it, but could still be used \
                               to pass for you: destroy it once you have written down this one.";

/// The sheet after a recovery.
pub const SHEET_RECOVERED: &str = "Your identity is recovered and moved to new keys. Its new \
                                   recovery sheet replaces the one you used, which could still be \
                                   used to pass for you: destroy that one once you have written \
                                   down this one.";

/// What the recovery sheet is, said before it is shown and on the sheet.
pub const SHEET_SECRET: &str = "It is secret. Anyone who has it and a backup of your profile \
                                can take over this identity.";

/// Where it is kept.
pub const SHEET_KEEP_APART: &str = "Write it down on paper, or print it, and keep it away from \
                                    this device.";

/// Where it is never kept.
pub const SHEET_NO_PHOTO: &str = "Do not photograph it, and do not keep it in a file, a message \
                                  or a folder copied to the cloud.";

/// What a recovery needs.
pub const SHEET_NEEDS_BACKUP: &str = "A recovery needs this sheet and a backup of your profile. \
                                      Once you type the code back to check it, Monolith erases \
                                      the sheet from this device.";

/// Told apart from the card, which is given to others.
pub const SHEET_NOT_A_CARD: &str = "This is not your card. Never send it or show it to anyone.";

/// What Later does.
pub const SHEET_LATER: &str = "If you choose Later, Monolith reminds you until the sheet is \
                               checked.";

/// How the code is written down.
pub const SHEET_WRITE: &str = "Write the code down exactly as shown. When you type it back, \
                               spaces, dashes and small letters do not matter.";

/// Before the code is typed back.
pub const SHEET_CHECK: &str = "Type the code from your sheet, to check that it was written down \
                               correctly. Once it is checked, Monolith erases the sheet from \
                               this device.";

/// Once it is checked.
pub const SHEET_CHECKED: &str = "Checked. Monolith no longer keeps this sheet on this device.";

/// After a move to new keys or a recovery.
pub const SHEET_DESTROY_OLD: &str = "Destroy your old sheet now. It can no longer recover this \
                                     identity, but with an old backup it could still be used to \
                                     pass for you.";

/// What to do next.
pub const SHEET_KEEP: &str = "Keep the sheet apart from this device. A recovery also needs a \
                              backup of your profile: make one now, and again after you add \
                              contacts. Keep the backup apart from the sheet.";

/// What declining costs (`docs/IDENTITY_LIFECYCLE.md` section 5.2).
pub const SHEET_DECLINE: &str = "If you decline, Monolith erases the sheet from this device and \
                                 never shows it again. If this device is lost, stolen or broken, \
                                 this identity cannot be recovered: you would need a new \
                                 identity, and each contact would have to add it again. It can \
                                 never move to new keys or be ended either; it can only be \
                                 deleted from this device. This cannot be undone.";

/// What the user acknowledges before declining.
pub const SHEET_DECLINE_UNDERSTOOD: &str = "I understand that this identity can then never be \
                                            recovered";

/// What printing costs (`docs/STAGE4_FRONTENDS.md`, printing).
pub const PRINT: &str = "Monolith can save a page to print, with the QR code and the code. The \
                         page holds your recovery sheet: print it, then delete the file and \
                         empty the trash. The print queue of your computer may keep a copy for a \
                         while, and a shared or network printer may keep it longer; writing the \
                         code by hand avoids both. Never save the page in a folder that is \
                         copied to other devices or to the cloud.";

/// What a move to new keys is for.
pub const MOVE: &str = "Moving to new keys replaces the keys of this identity. Do it if this \
                        device, a backup or your recovery sheet may have been in someone else's \
                        hands.";

/// What the contacts see of it.
pub const MOVE_CONTACTS: &str = "Your contacts follow on their own, the next time they connect. \
                                 They see a short notice and do not need to verify you again.";

/// What it needs.
pub const MOVE_NEEDS: &str = "You need your newest recovery sheet. After the move, Monolith \
                              shows a new sheet, and the one you type stops working.";

/// Before the code of a move is typed.
pub const MOVE_ENTER: &str = "Type the code of your newest recovery sheet.";

/// Why a move to new keys or the end of an identity waits while the
/// earlier contacts of a recovery on this device wait, and what ends that
/// (`docs/STAGE4_1_RECOVERY.md` section 4.3, P-2).
pub const NOT_WHILE_TELLING: &str = "Not now: earlier contacts of your recovery still wait to be \
                                     told. Stop waiting for them in the recovery details, or \
                                     wait until each of them is told and has connected again.";

/// Why they wait while the contacts move to new connection keys of the
/// identity, and what ends that (`docs/DESIGN_QUESTIONS.md` P4-10).
pub const NOT_WHILE_MOVING: &str = "Not now: your contacts are still being moved to the new \
                                    connection keys of this identity. This ends once each of \
                                    them has connected; you can also remove a contact that will \
                                    not connect again.";

/// Why a move to new keys or the end of an identity waits, while a change
/// of its connection keys is under way; `telling` while earlier contacts
/// of a recovery wait.
pub const fn not_while_changing(telling: bool) -> &'static str {
    if telling {
        NOT_WHILE_TELLING
    } else {
        NOT_WHILE_MOVING
    }
}

/// What ending an identity does (`docs/IDENTITY_LIFECYCLE.md` section 8).
pub const END: &str = "Ending tells every contact that this identity is over. They can no \
                       longer send it anything, and it can never be used again, not even with a \
                       recovery sheet or a backup.";

/// What it does not do.
pub const END_COPIES: &str = "What your contacts already received stays with them; ending \
                              deletes nothing on their devices.";

/// Told apart from deleting the identity.
pub const END_DELETE: &str = "To remove it from this device only, delete it instead: your \
                              contacts are not told.";

/// What deleting an identity does, after its name.
pub const DELETE_IDENTITY: &str = ", its contacts and its messages are deleted from this device, \
                                   and its address stops working. Your contacts are not told; \
                                   what they send to it will never arrive. Deleted data may stay \
                                   on the disk until it is overwritten. This cannot be undone.";

/// Told apart from removing a contact.
pub const END_REMOVE: &str = "To stop talking to one person, remove that contact.";

/// Before the code of an end is typed.
pub const END_ENTER: &str = "Type the code of your newest recovery sheet. This cannot be \
                             undone.";

/// What finishing a recovery does (`docs/IDENTITY_LIFECYCLE.md` section
/// 6.2, `docs/STAGE4_1_RECOVERY.md` section 4).
pub const FINISH: &str = "This identity was restored from a backup and still uses the keys in \
                          it, which someone else may hold too. Finishing its recovery moves it \
                          to new keys with your newest recovery sheet, so that those keys stop \
                          working. Until then it cannot move to new keys or be ended.";

/// What happens to the contacts once it is finished.
pub const FINISH_CONTACTS: &str = "Once it is finished you can use the identity at once. Each of \
                                   your contacts is told when Monolith next reaches it, after a \
                                   check that your sheet was the newest one; nothing waits for \
                                   them.";

/// No contact answered yet: the device can finish on its own.
pub const FINISH_NO_CONTACT: &str = "No contact has been reached yet. You can still finish on \
                                     this device: if the backup holds the last move of this \
                                     identity, its newest sheet finishes the recovery.";

/// A second history of the identity itself.
pub const FINISH_OWN_CONFLICT: &str = "A contact showed a second history of this identity: \
                                       someone else may have your recovery sheet, or a copy of \
                                       this backup was recovered elsewhere. This identity cannot \
                                       be recovered. Make a new identity, and tell your contacts \
                                       in person or by phone.";

/// Which sheet a recovery takes.
pub const FINISH_NEWEST: &str = "Monolith cannot tell which sheet is the newest. If you moved \
                                 to new keys after this backup was made, use the sheet you got \
                                 then.";

/// What the user confirms before finishing.
pub const FINISH_NEWEST_UNDERSTOOD: &str = "This is the newest recovery sheet I have";

/// What a contact in conflict can do (`docs/IDENTITY_LIFECYCLE.md` section 7).
pub const CONFLICT_BLOCKED: &str = "Nothing can be sent to this contact: no message, no file \
                                    and no connection. Monolith keeps it that way.";

/// What the user can do about it.
pub const CONFLICT_TALK: &str = "Talk to them in person or by phone. You can keep the contact \
                                 as it is, or remove it. To talk again after removing it, add \
                                 their card again once you are sure it is theirs.";

/// What a backup holds (`docs/IDENTITY_LIFECYCLE.md` section 6.3).
pub const BACKUP: &str = "A backup is a copy of your profile: your identities, contacts, \
                          invitations and settings, encrypted under your passphrase. It does not \
                          hold your messages, your files or your recovery sheets.";

/// What a recovery takes, and where to keep it.
pub const BACKUP_AND_SHEET: &str = "To recover an identity after losing this device, you need a \
                                    backup and the identity's newest recovery sheet. Keep them \
                                    apart: whoever has both, and your passphrase, can take over \
                                    your identities. Make a new backup after you add contacts or \
                                    move to new keys.";

/// What restoring a backup does, said before it is done (`docs/IDENTITY_LIFECYCLE.md` sections 6.2 and 6.3).
pub const RESTORE: &str = "The profile comes back as it was when the backup was made: \
                           identities, contacts and settings, without messages or files. Then \
                           finish the recovery of each identity with its newest recovery sheet, \
                           which moves it to new keys. If the backup holds the last move of the \
                           identity, the newest sheet finishes it on this device; otherwise a \
                           contact who has that move must be reached first. Use the profile on \
                           one device only: two copies running at once take connections away \
                           from each other.";

/// What a backup saved while earlier contacts wait also holds
/// (`docs/STAGE4_1_RECOVERY.md` section 11.2).
pub const BACKUP_WHILE_WAITING: &str = "A backup saved while earlier contacts of a recovery wait \
                                        also holds the list of those contacts, and what lets \
                                        Monolith recognize removed ones.";

/// The sheet just made, while the recovery can still be undone
/// (`docs/STAGE4_1_RECOVERY.md` section 4.6).
pub const SHEET_MAY_STOP: &str = "If this recovery is undone, Monolith says so, and this new sheet \
                                  then stops working.";

/// The other sheets the user may hold, while the recovery can be undone.
pub const SHEET_KEEP_OTHERS: &str = "Keep any other recovery sheet of this identity you may have \
                                     until Monolith says that older sheets can be destroyed: if \
                                     this recovery is undone, the sheet of a later move may be \
                                     needed.";

/// Once the recovery can no longer be undone.
pub const SHEETS_OLDER_DESTROY: &str = "This recovery can no longer be undone: any older \
                                        recovery sheet of this identity can now be destroyed.";

/// The sheet used by a recovery that can still be undone, by its number.
pub fn sheet_used(number: u64) -> String {
    format!(
        "Destroy the sheet you just used, number {number}: it will never work again, whatever \
         happens."
    )
}

/// The confirmation before the new state of a recovered identity is told
/// to anyone (`docs/STAGE4_1_RECOVERY.md` section 4.3).
pub fn confirm_first_show(waiting: usize, checked: usize) -> String {
    format!(
        "This identity is recovered on this device. {} not told yet, and {} so far. Before \
         telling each of them, Monolith checks with it that the sheet you used was the newest \
         one. If you go on now, the recovery can no longer be undone if a check then finds \
         that the sheet had already been used, and some earlier contacts could then no longer \
         talk to this identity. Waiting costs nothing else. This question is not asked again \
         for this recovery.",
        count(waiting, "earlier contact is", "earlier contacts are"),
        count(checked, "was checked", "were checked"),
    )
}

/// What the user ticks to go on.
pub const CONFIRM_UNDERSTOOD: &str = "I understand that this recovery can then no longer be \
                                      undone";

/// The way out of a confirmation, the default.
pub const NOT_NOW: &str = "Not now";

/// What a recovery finished on this device says while the first round has
/// not begun.
pub fn recovered(waiting: usize) -> String {
    format!(
        "The recovery is finished on this device and the identity can be used. {} not told \
         yet; Monolith tells them once this device is online. Nothing else waits for them.",
        count(waiting, "earlier contact is", "earlier contacts are"),
    )
}

/// What a recovery says while it tells its earlier contacts.
pub fn telling(told: usize, waiting: usize) -> String {
    format!(
        "{} and {}. Each one waiting is told at its next check.",
        count(
            told,
            "earlier contact was told",
            "earlier contacts were told"
        ),
        count(waiting, "still waits", "still wait"),
    )
}

/// How many removed contacts would be recognized if added again.
pub fn recognized(removed: usize) -> Option<String> {
    (removed > 0).then(|| {
        format!(
            "If you add again {} you removed, Monolith recognizes it and tells it the same way.",
            count(removed, "contact", "of the contacts"),
        )
    })
}

/// L5, in one sentence (`docs/STAGE4_1_RECOVERY.md` section 6).
pub const NOT_TOLD_RISK: &str = "Until a contact is told, someone running this identity with a \
                                 copy of the backup or the lost device could be reached by it \
                                 instead of you.";

/// What became of the earlier contacts, once none waits.
pub fn told(counts: RecoveryCounts) -> String {
    format!(
        "Your earlier contacts were told: {} told, {} removed by you, {} no longer waited for.",
        counts.told, counts.removed, counts.not_waited
    )
}

/// The end of the telling: no contact waits any more (T8).
pub const TELLING_DONE: &str = "Every earlier contact was told or removed. Monolith no longer \
                                keeps what it needed to reach them the old way, except the old \
                                connection keys, which go once every contact has used the new \
                                ones.";

/// The status of an earlier contact; `when` is the time of the last
/// attempt, as the front end writes it.
pub fn earlier_status(status: EarlierStatus, when: &str) -> String {
    match status {
        EarlierStatus::Prepared => "Update prepared, not tried yet.".to_owned(),
        EarlierStatus::Attempted { outcome, .. } => {
            let what = match outcome {
                AttemptOutcome::NoAnswer => "no answer",
                AttemptOutcome::Refused => "the connection was refused",
                AttemptOutcome::Answered => "it answered, and still had the state of your backup",
                AttemptOutcome::LaterMove => "it showed a later move of this identity",
            };
            format!("Tried {when}: {what}.")
        }
        EarlierStatus::Sent => "Update sent. The contact has not used the new keys yet.".to_owned(),
        EarlierStatus::Confirmed => "Confirmed by the contact.".to_owned(),
    }
}

/// How the wait can end.
pub const END_WAIT_OFFER: &str = "You can stop waiting for the contacts that still wait.";

/// The confirmation of the end of the wait (`docs/STAGE4_1_RECOVERY.md`
/// section 4.5), after the list of the contacts it names.
pub const END_WAIT: [&str; 4] = [
    "Monolith will tell these contacts of the recovery without first checking with each of \
     them that the sheet you used was the newest one.",
    "Each of them will then see new connection keys for you, and must confirm them on their \
     own device before you can talk again; Monolith can no longer do that for them. They can \
     compare the connection code they are shown with the one this identity shows. Until \
     then, messages wait on both sides.",
    "If the sheet you used had already been used, for example on the lost device, these \
     contacts may see this identity as in conflict and stop talking to it, and this recovery \
     can then no longer be undone.",
    "Monolith deletes what it kept to reach them the old way.",
];

/// What the user ticks to end the wait.
pub const END_WAIT_UNDERSTOOD: &str = "I understand that I stop waiting for these contacts";

/// The way out of the end of the wait, the default.
pub const KEEP_WAITING: &str = "Keep waiting";

/// Once the wait ended (T9): the end of the wait, of the change and the
/// erasure, told apart.
pub const END_WAIT_DONE: &str = "You stopped waiting for your earlier contacts. Each of them \
                                 must now confirm your new connection keys on their own \
                                 device; they can compare the connection code of this \
                                 identity. The old connection keys and what was kept to reach \
                                 them the old way are erased.";

/// Where a contact's new connection keys are reviewed, the title
/// (`docs/PROTOCOL.md` section 11.4, rule 5).
pub const NEW_KEYS_TITLE: &str = "New connection keys";

/// What waits, after the contact's name.
pub const NEW_KEYS: &str = " now connects with new keys. Monolith uses them only once you confirm \
                            them.";

/// Why new connection keys come.
pub const NEW_KEYS_WHY: &str = "This happens when your contact recovered their identity on \
                                another device, or their keys changed while you were away. It \
                                also happens if someone else got hold of a backup and a \
                                recovery sheet of theirs.";

/// How to check them, before the code.
pub const NEW_KEYS_CHECK: &str = "Before you confirm, ask your contact, in person or by phone, \
                                  for the connection code their Monolith shows for their \
                                  identity, and compare it with this one:";

/// When they came with a card the user added.
pub const NEW_KEYS_FROM_CARD: &str = "They came with the card you added for this contact.";

/// When another address comes with them.
pub const NEW_KEYS_NEW_ADDRESS: &str = "Once you confirm, Monolith also connects to this contact \
                                        at a new address.";

/// What waits meanwhile, and what confirming changes.
pub const NEW_KEYS_MEANWHILE: &str = "Until you confirm, nothing is sent either way, and what you \
                                      send waits on this device. Once you confirm, the \
                                      conversation goes on where it was, and what waits is \
                                      sent.";

/// What the user ticks to confirm them.
pub const NEW_KEYS_UNDERSTOOD: &str = "These are the new keys of my contact";

/// The confirmation.
pub const NEW_KEYS_CONFIRM: &str = "Confirm new keys";

/// What Not now does.
pub const NEW_KEYS_LATER: &str = "If you choose Not now, the keys keep waiting, and so does \
                                  everything you send.";

/// Once they are confirmed.
pub const NEW_KEYS_DONE: &str = "New keys confirmed. The conversation goes on.";

/// The notice in the conversation, after the contact's name.
pub const NEW_KEYS_NOTICE: &str = " now connects with new keys, which wait for your \
                                   confirmation. Until you confirm them, nothing is sent either \
                                   way.";

/// The mark of a contact whose new keys wait, in words.
pub const NEW_KEYS_MARK: &str = "new keys to confirm";

/// What the connection code of an identity is for.
pub const CONNECTION_CODE: &str = "A contact asked to confirm new keys of this identity can \
                                   compare this code with the one they are shown.";

/// Before a contact that waits is removed or blocked
/// (`docs/STAGE4_1_RECOVERY.md` section 11.2).
pub const REMOVE_WAITING: &str = "This contact was not told of the recovery. Monolith keeps, \
                                  without its name or address, only what it needs to recognize \
                                  it if you add it again while other earlier contacts wait, and \
                                  forgets that once none waits any more.";

/// Before the last contact that waits is removed or blocked.
pub const REMOVE_LAST_WAITING: &str = "This contact was not told of the recovery, and it is the \
                                       last one that waits. Monolith then keeps nothing of it: \
                                       if you add it again, it is told as a new contact would \
                                       be, without the check.";

/// What happened, in the notice of a recovery undone
/// (`docs/STAGE4_1_RECOVERY.md` section 4.6).
pub const UNDONE: &str = "A contact holds a later move of this identity, made elsewhere, so the \
                          sheet you used had already been used. Nothing was sent to anyone, and \
                          the recovery on this device was undone.";

/// Before the sheets that no longer work.
pub const UNDONE_SHEETS: &str = "These sheets made on this device since the restore no longer \
                                 work. If you still have them, you can destroy them:";

/// Before the backups that hold the undone recovery.
pub const UNDONE_BACKUPS: &str = "These backups saved from this device since the restore hold \
                                  the undone recovery. Do not restore them; delete them and \
                                  their copies if you can:";

/// What Monolith cannot know of sheets and backups.
pub const UNDONE_UNKNOWN: &str = "Monolith cannot know of copies, of sheets printed elsewhere, or \
                                  of where the backups are now. The check of a backup tells \
                                  whether a file holds the undone recovery.";

/// A list that is not complete: `one` and `many` name what is missing,
/// as "sheet" and "sheets".
pub fn not_listed(earlier: u32, one: &str, many: &str) -> Option<String> {
    match earlier {
        0 => None,
        1 => Some(format!(
            "1 earlier {one} is not listed: Monolith does not keep its date."
        )),
        n => Some(format!(
            "{n} earlier {many} are not listed: Monolith does not keep their dates."
        )),
    }
}

/// How to go on after a recovery undone.
pub fn undone_next(number: u64) -> String {
    format!(
        "To go on, finish the recovery again with sheet number {number} or a later one: the \
         sheet of the move the contact showed. If you have no such sheet, someone else made \
         that move, perhaps with a copy of your sheet, and this identity cannot be recovered: \
         make a new identity and tell your contacts. Once it is finished, save a new backup."
    )
}

/// The conflict after something was shown (T6b).
pub const CONFLICT_AFTER_SHOWN: &str = "The contacts already told follow this device; the others \
                                        are told nothing more. Make a new identity, and tell \
                                        your contacts in person or by phone.";

/// The last backup saved from this device, against the state now; `when`
/// is its time as the front end writes it (`docs/STAGE4_1_RECOVERY.md`
/// section 10).
pub fn last_backup(last: Option<LastBackup>, when: &str) -> String {
    let Some(last) = last else {
        return "Monolith has no record of a backup saved from this device.".to_owned();
    };
    match last.standing {
        BackupStanding::Matches => format!(
            "Last backup from this device: {when}. It matches this identity as this device \
             knows it now."
        ),
        BackupStanding::Undone => format!(
            "Last backup from this device: {when}. It holds a recovery that was undone: do not \
             restore it."
        ),
        BackupStanding::Changed(changes) => format!(
            "Last backup from this device: {when}. This identity changed after it: {}.",
            backup_changes(changes)
        ),
    }
}

fn backup_changes(changes: BackupChanges) -> String {
    let mut parts = Vec::new();
    match changes.moves {
        0 => {}
        1 => parts.push("you moved to new keys after it".to_owned()),
        n => parts.push(format!("you moved to new keys {n} times after it")),
    }
    if changes.connection_keys {
        parts.push("your connection keys changed after it".to_owned());
    }
    if changes.added > 0 {
        parts.push(count(
            changes.added as usize,
            "contact was added after it",
            "contacts were added after it",
        ));
    }
    if changes.removed > 0 {
        parts.push(count(
            changes.removed as usize,
            "contact was removed after it",
            "contacts were removed after it",
        ));
    }
    if changes.before_told {
        parts.push("it was saved before your earlier contacts were told".to_owned());
    }
    if changes.other_stage {
        parts.push("it was saved at another stage of a recovery".to_owned());
    }
    parts.join("; ")
}

/// Always said with the last backup.
pub const BACKUP_CANNOT_KNOW: &str = "Monolith cannot know whether the file still exists, \
                                      whether it can still be opened, or whether the identity \
                                      changed on another device. To look at a file, check it.";

/// The backup asked for after a change of keys (RD6).
pub const BACKUP_ASKED: &str = "The keys of this identity changed. Save a new backup now, so \
                                that a recovery has what it needs.";

/// The notice of that backup, across the window: closing it is Later.
pub const BACKUP_ASKED_NOTICE: &str = "The keys of this identity changed. Save a new backup now, so \
                                       that a recovery has what it needs. If you close this \
                                       notice, a quieter one stays until a backup is saved.";

/// The notice of a recovery whose earlier contacts were told.
pub const RECOVERY_TOLD_NOTICE: &str = "Your earlier contacts were told of the recovery. The \
                                        details say what became of each of them.";

/// What Later does to it.
pub const BACKUP_LATER: &str = "If you choose Later, a notice stays on this identity until a \
                                backup is saved.";

/// What the check of a backup and a sheet does (RD7).
pub const CHECK: &str = "Pick a backup file and type its passphrase; you can also type the code \
                         of a recovery sheet. Nothing is changed, nothing is sent and no network \
                         is needed. Opening the backup takes a while.";

/// What it cannot check, said every time.
pub const CHECK_CANNOT: &str = "What cannot be checked here: whether a move was made after this \
                                device last saw the identity, on a lost device or by someone \
                                else; whether the paper sheet and the file will still be \
                                readable and kept apart; whether someone copied them; whether \
                                your contacts can be reached.";

/// One identity in the check.
pub fn check_identity(in_backup: bool, on_device: bool, against: Option<BackupAgainst>) -> String {
    let Some(against) = against else {
        return match (in_backup, on_device) {
            (false, _) => "Not in this backup.".to_owned(),
            (true, false) => "In this backup only: not on this device.".to_owned(),
            (true, true) => "In this backup.".to_owned(),
        };
    };
    let head = match against.head {
        HeadAgainst::Same => "The same as on this device.".to_owned(),
        HeadAgainst::Behind(n) => format!(
            "Older than this device: it lacks {}.",
            count(
                usize::try_from(n).unwrap_or(usize::MAX),
                "move to new keys",
                "moves to new keys"
            )
        ),
        HeadAgainst::SecondHistory => {
            "A different history of this identity: it was moved elsewhere in another way."
                .to_owned()
        }
        HeadAgainst::Undone => {
            "It holds a recovery undone on this device: do not restore it.".to_owned()
        }
        HeadAgainst::Ahead(n) => format!(
            "Newer than this device: it holds {} this device does not.",
            count(
                usize::try_from(n).unwrap_or(usize::MAX),
                "move to new keys",
                "moves to new keys"
            )
        ),
    };
    let contacts = match against.contacts_missing {
        0 => "It has all your contacts.".to_owned(),
        n => format!("It lacks {} of your contacts.", n),
    };
    let keys = if against.connection_keys_changed {
        " Your connection keys changed after it."
    } else {
        ""
    };
    format!("{head} {contacts}{keys}")
}

/// The sheet typed, in the check; `name` names its identity.
pub fn check_sheet(standing: SheetStanding, name: &str) -> String {
    match standing {
        SheetStanding::Current(n) => {
            format!("Sheet number {n} of {name}: the newest this device knows.")
        }
        SheetStanding::Used(n) => {
            format!("Sheet number {n} of {name}: a move already used it, and it no longer works.")
        }
        SheetStanding::Unknown => format!("A sheet of {name} that this device does not know."),
    }
}

/// The code typed matches no identity.
pub const CHECK_SHEET_NONE: &str = "This code matches no identity of this device or of the \
                                    backup. Check it for typing errors.";

/// Whether the backup and the sheet would finish a recovery together.
pub const fn check_finishes(finishes: bool) -> &'static str {
    if finishes {
        "This backup and this sheet would finish a recovery on a device with no contact, as of \
         now."
    } else {
        "This backup and this sheet would not finish a recovery on their own, as of now."
    }
}

/// `n` with the singular or the plural that follows it.
fn count(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

/// Why nothing can be sent to a contact whose history is longer than
/// Monolith keeps for one contact (`docs/STAGE3_INTEGRATION.md`, P14).
pub const NOT_KEPT_CONTACT: &str = "The history of their identity is longer than Monolith keeps \
                                    for one contact, so it cannot follow their keys. Remove the \
                                    contact, then add a new card of theirs if they make a new \
                                    identity.";

/// Why nothing can be sent to a contact when the profile is full.
pub const NOT_KEPT_PROFILE: &str = "Your profile has no room left to follow their keys. Remove \
                                    contacts or identities you no longer need, then remove this \
                                    contact and add their card again.";

/// What a contact record can do, and how many times its identity moved to
/// new keys; `None` for an active contact that never moved.
pub fn contact_standing(standing: ContactStanding, key_changes: Option<u64>) -> Option<String> {
    let state = match standing {
        ContactStanding::Active => None,
        ContactStanding::Conflict => Some("Two versions of their identity: nothing can be sent."),
        ContactStanding::Ended => Some("They ended their identity: nothing can be sent."),
        ContactStanding::NotKept(_) => {
            Some("Monolith cannot follow their keys: nothing can be sent.")
        }
    };
    let moved = match key_changes {
        None | Some(0) => None,
        Some(1) => Some("Their identity moved to new keys once.".to_owned()),
        Some(n) => Some(format!("Their identity moved to new keys {n} times.")),
    };
    match (state, moved) {
        (None, None) => None,
        (Some(state), None) => Some(state.to_owned()),
        (None, Some(moved)) => Some(moved),
        (Some(state), Some(moved)) => Some(format!("{state} {moved}")),
    }
}

/// Where the recovery sheet of an identity stands, in a line.
pub const fn recovery(standing: IdentityStanding, recovery: Recovery) -> &'static str {
    match (standing, recovery) {
        (IdentityStanding::Ended, _) => "You ended this identity. It cannot be recovered.",
        (IdentityStanding::Restoring, _) => {
            "Restored from a backup. Finish the recovery with your newest recovery sheet."
        }
        (IdentityStanding::Active, Recovery::Waiting) => {
            "Not checked yet. Until you check it, it is kept on this device."
        }
        (IdentityStanding::Active, Recovery::WaitingElsewhere) => {
            "Not checked yet, and not on this device. Type its code to check it."
        }
        (IdentityStanding::Active, Recovery::Confirmed) => {
            "Checked. Keep it apart from this device, with a backup of your profile."
        }
        (IdentityStanding::Active, Recovery::Declined) => {
            "Declined. This identity cannot be recovered if this device is lost."
        }
    }
}

/// How many moves to new keys a contact showed a restoring identity.
pub fn reached(name: &str, key_changes: u64) -> String {
    let moved = match key_changes {
        0 => "no move to new keys".to_owned(),
        1 => "1 move to new keys".to_owned(),
        n => format!("{n} moves to new keys"),
    };
    format!("{name}: showed {moved}")
}

/// The lowest number of the sheet that can finish a recovery: the sheet
/// given after the furthest move anyone showed, or one given later, since
/// a move nobody showed cannot be seen from here.
pub fn lowest_sheet(held: u64, reached: impl IntoIterator<Item = u64>) -> u64 {
    reached.into_iter().fold(held, u64::max).saturating_add(1)
}

/// [`lowest_sheet`], said.
pub fn sheet_to_use(number: u64) -> String {
    format!("The sheet to use is number {number} or a later one.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sheet_to_use_follows_the_furthest_move_shown() {
        assert_eq!(lowest_sheet(0, []), 1);
        assert_eq!(lowest_sheet(1, [0, 2, 1]), 3);
        assert_eq!(lowest_sheet(3, [1]), 4);
        assert_eq!(lowest_sheet(u64::MAX, []), u64::MAX);
    }

    #[test]
    fn a_contact_is_said_to_have_moved_without_a_new_verification() {
        assert_eq!(contact_standing(ContactStanding::Active, Some(0)), None);
        assert_eq!(
            contact_standing(ContactStanding::Active, Some(2)).as_deref(),
            Some("Their identity moved to new keys 2 times.")
        );
        let conflict = contact_standing(ContactStanding::Conflict, Some(1)).unwrap_or_default();
        assert!(conflict.starts_with("Two versions"), "{conflict}");
        assert!(!conflict.contains("verify"));
    }

    #[test]
    fn the_words_are_plain_ascii() {
        for text in [
            SHEET_CREATED,
            SHEET_WAITING,
            SHEET_MOVED,
            SHEET_RECOVERED,
            SHEET_SECRET,
            SHEET_KEEP_APART,
            SHEET_NO_PHOTO,
            SHEET_NEEDS_BACKUP,
            SHEET_NOT_A_CARD,
            SHEET_LATER,
            SHEET_WRITE,
            SHEET_CHECK,
            SHEET_CHECKED,
            SHEET_DESTROY_OLD,
            SHEET_KEEP,
            SHEET_DECLINE,
            SHEET_DECLINE_UNDERSTOOD,
            PRINT,
            MOVE,
            MOVE_CONTACTS,
            MOVE_NEEDS,
            MOVE_ENTER,
            END,
            END_COPIES,
            END_DELETE,
            END_REMOVE,
            END_ENTER,
            FINISH,
            FINISH_CONTACTS,
            FINISH_NO_CONTACT,
            FINISH_OWN_CONFLICT,
            FINISH_NEWEST,
            FINISH_NEWEST_UNDERSTOOD,
            CONFLICT_BLOCKED,
            CONFLICT_TALK,
            BACKUP,
            BACKUP_AND_SHEET,
            RESTORE,
            NOT_KEPT_CONTACT,
            NOT_KEPT_PROFILE,
            BACKUP_WHILE_WAITING,
            SHEET_MAY_STOP,
            SHEET_KEEP_OTHERS,
            SHEETS_OLDER_DESTROY,
            CONFIRM_UNDERSTOOD,
            NOT_NOW,
            NOT_TOLD_RISK,
            TELLING_DONE,
            END_WAIT_OFFER,
            END_WAIT[0],
            END_WAIT[1],
            END_WAIT[2],
            END_WAIT[3],
            END_WAIT_UNDERSTOOD,
            KEEP_WAITING,
            END_WAIT_DONE,
            REMOVE_WAITING,
            REMOVE_LAST_WAITING,
            UNDONE,
            UNDONE_SHEETS,
            UNDONE_BACKUPS,
            UNDONE_UNKNOWN,
            CONFLICT_AFTER_SHOWN,
            BACKUP_CANNOT_KNOW,
            BACKUP_ASKED,
            BACKUP_ASKED_NOTICE,
            RECOVERY_TOLD_NOTICE,
            BACKUP_LATER,
            CHECK,
            CHECK_CANNOT,
            CHECK_SHEET_NONE,
            check_finishes(true),
            check_finishes(false),
        ] {
            assert!(text.is_ascii() && !text.contains("  "), "{text}");
        }
    }

    #[test]
    fn the_words_of_a_recovery_name_no_cryptographic_term() {
        let said = [
            confirm_first_show(2, 1),
            recovered(1),
            telling(1, 2),
            recognized(2).unwrap_or_default(),
            told(RecoveryCounts {
                told: 1,
                removed: 2,
                not_waited: 3,
            }),
            undone_next(3),
            sheet_used(2),
            last_backup(None, "today"),
            END_WAIT.join(" "),
            UNDONE.to_owned(),
            REMOVE_WAITING.to_owned(),
            CHECK_CANNOT.to_owned(),
        ];
        for text in said {
            assert!(text.is_ascii() && !text.contains("  "), "{text}");
            for term in [
                "credential",
                "digest",
                "salt",
                "transport",
                "rotation",
                "epoch",
                "log",
            ] {
                assert!(!text.to_lowercase().contains(term), "{term} in {text}");
            }
        }
    }

    #[test]
    fn a_count_says_one_and_many_apart() {
        assert!(recovered(1).contains("1 earlier contact is not told"));
        assert!(recovered(3).contains("3 earlier contacts are not told"));
        assert_eq!(recognized(0), None);
        assert_eq!(not_listed(0, "sheet", "sheets"), None);
        assert_eq!(
            not_listed(1, "backup", "backups").as_deref(),
            Some("1 earlier backup is not listed: Monolith does not keep its date.")
        );
        assert_eq!(
            not_listed(2, "sheet", "sheets").as_deref(),
            Some("2 earlier sheets are not listed: Monolith does not keep their dates.")
        );
    }
}
