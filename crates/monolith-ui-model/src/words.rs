//! The sentences both front ends say about the lifecycle of an identity,
//! word for word: the desktop shows them, the CLI prints them.

use crate::data::{ContactStanding, IdentityStanding, Recovery};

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

/// What finishing a recovery does (`docs/IDENTITY_LIFECYCLE.md` section 6.2).
pub const FINISH: &str = "This identity was restored from a backup and still uses the keys in \
                          it, which someone else may hold too. Finishing its recovery moves it \
                          to new keys with your newest recovery sheet, so that those keys stop \
                          working. Until then it cannot move to new keys or be ended.";

/// No contact answered yet.
pub const FINISH_NONE: &str = "No contact has been reached yet. Monolith asks each of them; \
                               at least one must be online and answer before the recovery can \
                               be finished.";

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
                           which moves it to new keys; at least one of its contacts must be \
                           online for that. Use the profile on one device only: two copies \
                           running at once take connections away from each other.";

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
            FINISH_NONE,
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
        ] {
            assert!(text.is_ascii() && !text.contains("  "), "{text}");
        }
    }
}
