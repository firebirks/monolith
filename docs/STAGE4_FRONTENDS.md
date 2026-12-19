# Protocol v1, Stage 4: desktop, command line and user experience

This document reports what Stage 4 did: the desktop client and the
command line now show what the core of Protocol v1 does to an identity
over its life, and let a person who does not know what a key is create
an identity, keep its recovery sheet, add and verify contacts, back up
the profile and recover after a loss. It is written for whoever checks
the work: every claim names the code, the test or the command behind it.
It makes no claim that Monolith is secure, and no claim that people find
it easy to use: section 14 is a walkthrough by the author against the
rendered screens, not a study with users. The independent verification
of Stage 2.1 stayed partial, and the independent review of PQ-2 has
still not been done (`IMPLEMENTATION_PLAN.md` section 5).

The binding sources were `STAGE3_INTEGRATION.md` section 20 (the duties
for Stage 4), `IDENTITY_LIFECYCLE.md` sections 5.3, 6.2, 6.3 and 8, the
invariants of `SECURITY_INVARIANTS.md` that apply to front ends, and
ADR 0011 (the boundary of the user interface). No normative text was
changed: `PROTOCOL.md`, the sections of `IDENTITY_LIFECYCLE.md` and the
vectors are as Stage 3 left them; only the status line at the head of
`IDENTITY_LIFECYCLE.md` now says that its user's side is implemented.

Since this report was written (2026-12-19, at e723e49): the owner
authorized the push of the 21 commits of Stage 4, which went to
`origin/implementation/protocol-v1` without force (9520cef..e723e49).
The remote CI ran on e723e49 as run 50469042343: 15 of 15 jobs passed at
the first attempt, and no job was run again (section 23.1). The same day
the owner authorized Stage 4.1, the recovery of an identity without its
contacts, which starts with this correction. Section 23 keeps apart what
was verified, the limits, and what was found after the implementation
was closed. Two statements of this report about a restored identity were
wrong; each is corrected where it stands, and what it said is kept.
Where the rest of this report says that nothing was pushed or that the
remote CI has not run, it describes the close, and this paragraph and
section 23.1 say what followed. The independent review of PQ-2 has still
not been done.

## 1. Summary

- A new identity shows its recovery sheet after one screen that says
  what the sheet is: the 58 characters of its code in groups of four,
  and its QR code of 109 bytes, told apart from the card in words and in
  layout. The user types the code back to check it, which erases the
  sheet from the device; Later leaves a notice on the identity until it
  is checked; declining is a danger action of its own, never the
  default, that takes a ticked box saying the identity can then never be
  recovered, moved to new keys or ended (section 7).
- Moving to new keys, ending an identity and finishing a recovery each
  take the newest sheet typed back, after a screen that says what the
  action does and does not do; ending is told apart from deleting the
  identity and from removing a contact (section 9).
- A contact is known, verified, waiting, in conflict, ended, or not
  followed for lack of room, each said in words in its conversation and
  its details, and in the list by a mark of its own, which screen readers
  hear as words; colour only repeats it (section 6). A
  contact in conflict takes nothing, shows its two events, and can only be
  kept as it is or removed; there is no button to ignore it.
- A profile is backed up as a new file and restored from one at the
  first start; a restored identity finishes its recovery once a contact
  showed it its history, with the sheet the user confirms is the newest,
  and stops for good at a second history (section 8). Corrected after
  the close (section 23.3): the core does not check that the contact
  showed the history. Any contact with a confirmed session counts,
  including one added after the restore and one that opened the session
  itself, neither of which shows the history.
- The command line does the same through the same core, with the same
  rules and the same sentences (`monolith_ui_model::words`): profile,
  identities, recovery sheet, move, end, recovery, contacts, verification.
  It reads a passphrase or a code only from a terminal with its echo off,
  never from an argument or the environment, and needs neither a camera
  nor a window (section 10).
- Every QR code Monolith draws or prints is read back in the tests by a
  decoder written apart from the encoder: the card with and without an
  invitation, and the sheet, on screen at several scales and in both
  themes, and on the page to print (section 12). Reading them with real
  phones, on screen and on paper, is PENDING USER VALIDATION (section 17).
- `snow` is banned from the workspace by `cargo deny`, and a structural
  test checks both lock files (section 13).

## 2. State of the repository

- Branch `implementation/protocol-v1`. Stage 4 started on 9520cef, the
  end of Stage 3, whose push and CI (run 50349556066, 15 of 15 at the
  second attempt) 24428e5 records. The baseline is the tag
  `baseline-classical` (c9071fc), which was not changed.
- Nothing was pushed, merged, tagged or released. The remote CI has not
  run on any commit of this stage: every result below is local, on
  Windows x86_64, on a machine shared with other work. (At the close.
  The push and the remote CI followed: section 23.1.)
- Commits, oldest first:

  - 24428e5 Record the push and CI of Stage 3 and the start of Stage 4
  - bd2f6af Read a copy of a vault file made as a backup
  - 47f2422 Give front ends the lifecycle of identities and contacts
  - f34bd1b Forward the lifecycle commands and the restore of a backup
  - 73fe91b Save a printed page as a new file and bound a backup read
  - e53baf1 Draw the QR code of raw bytes and the rows of closed contacts
  - e3fe2b2 Show the lifecycle of identities and contacts in the desktop client
  - ecb9301 Read back every QR code Monolith draws and prints with another decoder
  - 0980afc Give the command line the lifecycle of identities and contacts
  - b2b3be3 Keep the classical Noise library out of every build
  - 9e07610 Delete an identity and read a pasted card on the command line
  - 99fc4fa Say before a restore that a profile runs on one device only
  - 99310ff Check that a card is never an argument of the command line
  - 29faded Write the printable material of the checks of QR codes with phones
  - b26d17e Take the key changes of the transfer tests a step at a time
  - b01e0bc Never say that a profile of an earlier version opens at the next start
  - e28634d Picture a checked sheet once its identity is read again
  - dc2adf6 Accept the second foldhash that only the tests bring
  - 3e25310 Build the fuzz target of the UI model with the commands of the lifecycle
  - f633b8d Answer the read that follows a checked sheet in its picture
  - the commit of this report and of the documents it changed

## 3. Architecture of the front ends

    monolith-core           identities, contacts, sessions, vault (Stages 1-3)
          |
    monolith-runtime        Messenger: the one facade of both front ends
       |            \
    monolith-desktop  monolith-cli
    (eframe, bridge,  (user commands, secret input)
     files, printing)        |
       |                     |
    monolith-ui              |
       |          \          |
    monolith-ui-kit   monolith-ui-model   (state and words, no toolkit)

- **The core decides; the front ends show.** Every rule of the lifecycle
  is in `monolith-core` (`runtime/lifecycle.rs`, commit 47f2422): which
  sheet is current, used or of another state, whether an identity may
  move to new keys, end or finish a recovery, whether a contact takes a
  message, a file or a card. The front ends ask and say the answer; they
  hold no key, no sheet beyond the one being shown, and no rule of
  admission. A front end that skipped a check would meet the same refusal
  from the core (S80, S76 and the refusals of 47f2422).
- **One facade.** `Messenger` (`monolith-runtime`) forwards the commands
  and queries of the lifecycle (f34bd1b): `kit_sheet`, `confirm_kit`,
  `decline_kit`, `rotate`, `abandon`, `restore_progress`, `ask_contacts`,
  `finish_restoring`, `conflict`, `own_conflict`, `save_backup`,
  `Messenger::restore` and `profile_exists`; `save_new_file` saves a page
  to print the way a backup is saved (73fe91b). The desktop reaches it
  through its bridge (`monolith-desktop/src/bridge.rs`), the CLI directly.
- **One event.** `Event::IdentityChanged` says, once a write of the vault
  is durable, that what an identity shows changed: its sheet, its
  standing, its restore, a move to new keys, a change of its connection
  keys, or the standing, key changes or waiting card of one of its
  contacts (`Inner::follow_identities`). The desktop reads the identity
  and its contacts again; nothing is inferred from the event itself. The
  plan had a second event for contacts; one event that names the identity
  proved enough, since the model reads a whole identity at a time.
- **One set of words.** The sentences of the lifecycle that both front
  ends say are constants and functions of `monolith_ui_model::words`; the
  CLI depends on `monolith-ui-model`, which reaches no toolkit, for them,
  for `Failure::message` and for `present::code_lines`. A change of a
  sentence changes both front ends.
- **The UI model.** The lifecycle dialogs are one dialog,
  `Dialog::Lifecycle`, whose `Flow` is the sheet, the move, the end, the
  recovery, a conflict or a backup, at a step (`model/lifecycle.rs`). It
  captures the identity it was opened for, closes when another identity
  is shown, takes no answer for another, and wipes a typed code when the
  step changes or the command succeeds. `Lifecycle` prints neither the
  code nor the sheet in its `Debug` form.

## 4. Components changed

| Crate | What changed |
| --- | --- |
| `monolith-storage` | reads a copy of a vault file made as a backup (bd2f6af) |
| `monolith-core` | the values of the lifecycle (`Recovery`, `IdentityStanding`, `KeyChange`, `ContactStanding`, `Room`, `RecoverySheet`, `RestoreProgress`, `ConflictEvidence`, `SheetError`, `BackupError`), `IdentityChanged`, the refusals of a message, a file or a card for a record that opens no session, backup and restore (47f2422) |
| `monolith-runtime` | forwards them; `Messenger::restore`, `profile_exists`, `save_new_file`, `MAX_BACKUP_LEN` (f34bd1b, 73fe91b) |
| `monolith-ui-kit` | `QrMatrix::encode_bytes`, `QrMatrix::version`, modules wiped on drop; `RowStatus::Conflict` and `Closed` (e53baf1) |
| `monolith-ui-model` | the lifecycle state, commands, outcomes and failures; `words`; `present::code_lines` (e3fe2b2) |
| `monolith-ui` | the screens of section 5, the notices of the identity and of the contacts, the settings rows, the welcome restore, the fixtures (e3fe2b2) |
| `monolith-desktop` | the bridge of the new commands, the conversion of the core's errors, the backup file read and written, the page to print (`print.rs`) (e3fe2b2); the material of the checks with phones (`examples/qr_material.rs`, 29faded) |
| `monolith-cli` | the user commands (`user.rs`), secret input (`secret.rs`) (0980afc, 9e07610, 99310ff) |
| fuzz targets | `ui_model_sequence` and `ui_present` build the new fields (e3fe2b2); `ui_model_sequence` names the new commands and dialog (3e25310) |
| `deny.toml`, `monolith-core` `tests/structure.rs` | the ban of `snow` (b2b3be3); the second `foldhash`, which only the tests bring, accepted by its version (dc2adf6) |

New dependencies: `rqrr` 0.11.0, for tests only (section 12), with
`g2p`, `g2gen`, `g2poly`, `lru` and a second `foldhash`; `rustix` with
its `termios` feature for the CLI on Unix, a crate already in the tree;
`zeroize`, already in the tree, for `monolith-ui-kit`.

## 5. Flows

### 5.1 Creating an identity

The six steps the brief asks for, on the desktop:

1. **Create.** "New identity" asks for a name only the user sees (the
   existing dialog).
2. **Recovery material.** The core makes the identity and its sheet in
   one step (Stage 3); nothing is chosen.
3. **The sheet.** The lifecycle dialog opens by itself on the
   explanation (`SheetStage::Explain`): what the sheet is for, that it is
   secret, that it is kept on paper away from the device and never
   photographed, and that a recovery also needs a backup. Only "Show my
   recovery sheet" reads it from the core (`Command::ShowSheet`); the code
   is never on screen before. The sheet (`SheetStage::Show`) shows a
   "Secret" banner that says it is not the card, its QR code, the
   identity, its fingerprint, the number of the sheet, and the code in
   lines of five groups of four, which cannot be selected or copied.
   "Save for printing" leads to the page to print (section 7.3).
4. **The check.** "I wrote it down" asks for the code
   (`SheetStage::Check`); spaces, dashes and small letters do not
   matter. A wrong code says so and keeps what was typed; a right one
   erases the sheet from the device (`SheetStage::Checked`).
5. **The backup.** The last screen says to keep the sheet apart and to
   make a backup now and after adding contacts, with "Make a backup" as
   its main action.
6. **The messenger.** "Done" closes the dialog on the new identity.

Later, at steps 3 to 4, closes the dialog and leaves a notice on the
identity (section 7.2). In a session that saves nothing the dialog does
not open and no notice is shown: nothing of the identity outlives the
window, so there is nothing to recover (decision D4).

On the command line, `identity new [name]` makes the identity and asks
"show", "later" or "decline"; "show" prints the sheet, waits for Enter,
clears the screen and the scrollback, and asks for the code back
(section 10).

### 5.2 The flows, screen by screen

| Flow | Desktop | CLI |
| --- | --- | --- |
| Sheet of a new identity | dialog opens after creation: explain, show, print, check, checked | `identity new` |
| Sheet left for later | notice on the identity, row in Settings > Identities > Recovery | `status`, `identity sheet <n>` |
| Sheet of a restored profile (not on this device) | explain says it, then check | `identity sheet <n>` asks the code |
| Declining the sheet | danger step with a box to tick | `identity sheet <n>`, "decline", then "decline" typed again |
| Moving to new keys | Settings > Identities > Recovery > Move to new keys: explain, code, new sheet | `identity move <n>` |
| Ending an identity | Settings > Identities > Recovery > End this identity: explain, box and code | `identity end <n>` |
| Deleting an identity (this device only) | Settings > Identities, confirmation | `identity delete <n>` |
| A contact that moved to new keys | notice in the conversation, count in its details | `contact show` (count) |
| A contact in conflict | danger notice in the conversation, details with the two events, remove | `contact list`, `contact show` with the two events, `contact remove` |
| A contact that ended its identity | notice in the conversation, mark in the list | `contact list`, `contact show` |
| A contact not followed for lack of room | warning in the conversation, which quota | `contact list`, `contact show` |
| Backing up the profile | Settings > Data > Back up your profile | `profile backup <new file>` |
| Restoring a profile | first start: Restore from a backup | `profile restore <backup file>` |
| Finishing a recovery | notice on the identity: progress, ask again, box, code, new sheet | `identity recover <n> [--wait <seconds>]` |
| A profile of an earlier version | the unlock screen says it, with the folder | `open_error` says it |

## 6. States of identities and contacts

What the core says (`IdentitySummary`, `ContactSummary`), and how each
front end says it. A state is never said by colour alone: each has its
words, and its mark has a text for screen readers.

| Of | State (core) | Desktop | CLI |
| --- | --- | --- | --- |
| identity | `Recovery::Waiting` | notice "Recovery sheet not checked"; Recovery row: "Not checked yet. Until you check it, it is kept on this device." | the same words in `status` and `identity list` |
| identity | `Recovery::WaitingElsewhere` | "Not checked yet, and not on this device. Type its code to check it." | the same words |
| identity | `Recovery::Confirmed` | "Checked. Keep it apart from this device, with a backup of your profile." | the same words |
| identity | `Recovery::Declined` | "Declined. This identity cannot be recovered if this device is lost." | the same words |
| identity | `IdentityStanding::Restoring` | warning notice "Recovery not finished", Finish recovery | "still uses the keys of the backup until you finish its recovery" |
| identity | restoring, second history (`conflict`) | danger notice "This identity cannot be recovered", Details | the evidence and the advice |
| identity | `IdentityStanding::Ended` | conversations say nothing can be sent from it | "You ended this identity." |
| contact | accepted, not verified | "Fingerprint not verified yet" in its details, no mark on its avatar | "Not verified." |
| contact | verified by the user | "Fingerprint verified" in its details, a small mark on its avatar | "Verified." |
| contact | waiting (no acceptance, or its card waits) | the existing waiting lines (`DESKTOP.md` section 6) | "Waiting for them to accept." |
| contact | `ContactStanding::Conflict` | "Two versions of their identity: nothing can be sent." | the same words |
| contact | `ContactStanding::Ended` | "They ended their identity: nothing can be sent." | the same words |
| contact | `ContactStanding::NotKept(Room::Contact)` | the history is longer than Monolith keeps for one contact | the same words |
| contact | `ContactStanding::NotKept(Room::Profile)` | the profile has no room left to follow their keys | the same words |
| contact | key changes since the first read of this run | info notice "moved to new keys ... nothing to do", Dismiss | count in `contact show` |

A contact's move to new keys is not an alarm: it is an info notice that
says there is nothing to do and no need to verify again, since the core
keeps the continuity of the identity (`IDENTITY_LIFECYCLE.md` section 8).
A conflict is a danger notice that cannot be dismissed. The two are never
said with the same words. A contact not followed for lack of room is a
warning, never called a conflict, and says which room is missing: the
quota of one contact (256 events, P14) or the profile (32 MiB, with its
reserve of 4 MiB for removals); it suggests only what helps, and nothing
is deleted on its own.

## 7. The recovery sheet

### 7.1 What it shows

- **The code:** 58 characters, in groups of four, five groups a line
  (`present::code_lines`); typed back with spaces, dashes and small
  letters ignored, as the core reads it.
- **The QR code:** the 109 bytes of `PROTOCOL.md` section 19.1, in byte
  mode at level M, which is version 7, 45 modules a side
  (`QrMatrix::encode_bytes`); tested in section 12. Monolith never scans
  it: it is there for the day the user recovers on a device with a
  camera, and the code is enough (decision D2).
- **What tells it apart:** the identity's name and compact fingerprint,
  and the number of the sheet: the number of moves to new keys made with
  a sheet, plus one, so that a newer sheet has a higher number. A
  recovery says which number to use at least (`words::sheet_to_use`).
- **What tells it from the card:** a warning banner titled "Secret" that
  says it is not the card and is never sent or shown; no `MONOLITH1:`
  text; no button to copy or share; the code cannot be selected. The
  card, in turn, is something to share ("Share this card with people you
  want to talk to"), and the CLI adds that it is not the recovery sheet.

### 7.2 Check, later, decline

- **Check** is the only way to confirm: the user types the code, and the
  core compares it with the sheet it holds (`confirm_kit`). A box to tick
  is not a check. Once it matches, the core erases the sheet; the window
  drops its copy and the QR matrix wipes its modules (`QrMatrix` drop).
- **Later** keeps the identity usable as the core allows, and leaves a
  notice on it that stays until the sheet is checked: "The recovery sheet
  of this identity has not been checked yet. Until it is, it is kept on
  this device, so whoever takes the device and its passphrase can take
  the identity." (`words::SHEET_WAITING`).
- **Decline** is a step of its own, reached by a quiet danger button "I
  do not want one", never preselected. It says: "If you decline, Monolith
  erases the sheet from this device and never shows it again. If this
  device is lost, stolen or broken, this identity cannot be recovered:
  you would need a new identity, and each contact would have to add it
  again. It can never move to new keys or be ended either; it can only be
  deleted from this device. This cannot be undone." The danger button
  stays disabled until the box "I understand that this identity can then
  never be recovered" is ticked, Back has the focus, so Enter destroys
  nothing, and leaving the step unticks the box. The CLI asks for
  "decline" typed in full, then again.

### 7.3 Printing

"Save for printing" writes a page of HTML as a new file the user names
(`monolith-desktop/src/print.rs`): the QR code in SVG at 0.8 mm a module
with `shape-rendering="crispEdges"` (42.4 mm with its quiet zone, section
12.3), the code in groups, the name, fingerprint and number, and the
warnings. It holds no script, font, image or address of anything outside
it; its content security policy forbids them. It is saved like a backup:
on this computer only, never over a file, synced before it is named
(`save_new_file`). Before it is saved, the dialog says what printing
costs (`words::PRINT`): delete the file and empty the trash after
printing; the print queue may keep a copy for a while, and a shared or
network printer longer; writing the code by hand avoids both; never save
it in a folder copied to other devices or the cloud. Writing the code by
hand is the first suggestion.

### 7.4 After a move to new keys or a recovery

The new sheet follows at once, by the same steps. Once checked, the
dialog says to destroy the old sheet, since it can no longer recover the
identity but could still be used to pass for the user with an old backup
(`words::SHEET_DESTROY_OLD`), and to make a new backup.

## 8. Backup and restore

- **What a backup is.** A copy of the vault file, made by the core under
  the disk lock and saved as a new file (`save_backup`). It holds the
  identities, contacts, invitations and settings, encrypted under the
  passphrase; never messages, files or recovery sheets
  (`IDENTITY_LIFECYCLE.md` section 6.3, `STORAGE.md` section 7). Both
  front ends say so in the same words (`words::BACKUP`), and that a
  recovery needs a backup and the newest sheet, kept apart
  (`words::BACKUP_AND_SHEET`). A session that saves nothing has no
  backup; its dialog says so and offers only Close.
- **Restoring.** Only where no profile is (`ProfileExists` otherwise).
  The backup, at most `MAX_BACKUP_LEN` (32 MiB) read, opens in memory
  under the passphrase it had; a classical backup is refused unchanged
  (`EarlierBackup`). The new profile is made in one creation, and every
  identity in it is restoring. Before it is done, the screen says what
  comes back and what does not (`words::RESTORE`).
- **Finishing a recovery** (`IDENTITY_LIFECYCLE.md` section 6.2). The
  identity, restoring, asks its contacts (`ask_contacts`), and the
  screen lists what each showed: "Alice showed key changes up to 2",
  never a percentage or a time. "Ask contacts again" and "Refresh" are
  there while contacts are offline. The sheet to use is the newest one
  made; the screen names the lowest number it can be from what the
  contacts showed, and the user ticks "This is the newest recovery sheet
  I have". Finishing needs at least one contact that showed its history:
  both front ends refuse it before that, as the UI model does
  (`a_recovery_needs_a_contact_reached_and_shows_the_new_sheet_once_finished`).
  Corrected after the close (section 23.3): what the front ends and the
  model wait for is a contact the core counts as reached, and the core
  counts every contact with a confirmed session, whether or not it
  showed the history. The list "Alice showed key changes up to 2" can
  therefore name a contact that showed nothing.
  The core's refusals are said in words: a sheet of another identity or
  mistyped, a sheet already used, a sheet of another key state, a sheet
  newer than what the contacts showed (ask again), no contact yet, a
  second history.
- **A second history** (own conflict) stops the recovery for good: the
  screen shows the two events and says to make a new identity and tell
  the contacts in person or by phone.
- **While restoring**, the identity talks to its contacts as the core
  allows: it uses the keys of the backup, which a thief may hold too, and
  it cannot move to new keys or end until it finishes. The notice says
  so; it does not say that nothing is sent, which would be false.
- **No backup at all**: no recovery; the welcome screen says that
  without the passphrase nothing can be recovered, not even from a
  backup, and the settings say where the profile exists.

## 9. Irreversible operations

| Operation | What is said first | Confirmation | Default |
| --- | --- | --- | --- |
| Decline the recovery sheet | section 7.2 | box ticked, then a danger button; CLI: "decline" typed twice | Back focused; never preselected |
| Move to new keys | what it replaces, that contacts follow on their own and need not verify again, that the newest sheet is needed and stops working after | the newest code typed | the code field has the focus: nothing happens without the code |
| End an identity | that contacts are told it is over, that it can never be used again, that what contacts received stays with them, that ending deletes nothing on their devices, how deleting and removing differ | box "I understand that this cannot be undone" and the newest code, then a danger button | Cancel focused at the first step; nothing without the box and the code |
| Delete an identity | that it is deleted from this device only, its contacts are not told, deleted data may stay on the disk | danger button; CLI: "delete" typed | Cancel focused |
| Remove or block a contact | the existing confirmations (`DESKTOP.md` section 6) | danger button; CLI: "remove" or "block" typed | Cancel focused |
| Finish a recovery | that it moves to new keys with the newest sheet | box "This is the newest recovery sheet I have" and the code | nothing without a contact reached, the box and the code |
| Restore a backup | what comes back and what does not | the passphrase of the backup | nothing is replaced: only where no profile is |

No front end promises a deletion on another device: ending says that
what contacts received stays with them (`words::END_COPIES`), and
deleting says that contacts are not told.

## 10. The command line

- `monolith --data-dir <folder> <command>`: the folder is required, and
  the CLI never guesses the desktop's folder. The commands, and the
  passphrase and codes, are listed by `monolith help` (`user::USAGE`).
- **Secrets.** The passphrase and every code are read by `secret::read`
  from a terminal with its echo off and a new line echoed (rustix
  `termios`), into a buffer wiped when dropped, and the echo is restored
  before the result is used. A secret is never an argument or an
  environment variable, so it is never in the shell's history or the
  process list. When the input is not a terminal, nothing is read. On
  Windows the echo cannot be turned off without unsafe code, which the
  workspace forbids, so the CLI reads no secret there and says to use the
  desktop (decision D11). The card of a contact is pasted when asked,
  not given as an argument, since an invitation card carries a capability.
- **The sheet.** Printed as its code only, in lines of five groups; after
  Enter, the screen and its scrollback are cleared with the terminal's
  escape sequence, when the output is a terminal. Its QR code is not
  printed: a terminal does not draw it at a size a phone reads reliably,
  and Monolith reads the code, never the QR.
- **Output of others' text.** Names and labels are shown with control
  characters and bidirectional marks escaped (`shown`).
- **Without a camera or a window**: every command works on a text
  terminal over SSH.

### 10.1 Desktop and command line

| Operation | Desktop | CLI | Note |
| --- | --- | --- | --- |
| Create, open a profile | yes | `profile create`; every command opens it | |
| A session that saves nothing | yes | no | one-shot commands keep nothing between them |
| Back up, restore | yes | `profile backup`, `profile restore` | |
| Profile of an earlier version | refused, said | refused, said | |
| New identity and its sheet | yes | `identity new` | |
| Sheet: check, later, decline | yes | `identity sheet` | |
| Sheet as a QR code | on screen and on the page to print | no | the code is enough |
| Page to print | yes | no | the CLI user writes the code down |
| Move to new keys, end, finish a recovery | yes | `identity move`, `end`, `recover` | |
| Delete an identity | yes | `identity delete` | |
| Own card | text and QR | text (`identity card`) | |
| Add a contact | paste, file, drop | `contact add`, pasted | |
| Verify a contact | yes | `contact verify`, `unverify` | |
| States, conflict evidence | yes | `contact list`, `contact show` | |
| Remove, block a contact | yes | `contact remove`, `block` | |
| Messages, file transfers, requests, invitations, request mode, unblocking | yes | no | open issue, section 18 |
| Tor status and checks | yes | `tor status`, `doctor` | as before |

The CLI of the baseline had no user commands; its development drivers
(`dev-node`, `dev-runtime`) read a passphrase from a file and are not a
user interface. Stage 4 gave the CLI the lifecycle, where the brief puts
its weight. A conversation needs a process that stays and shows what
arrives, which one-shot commands are not; that is a feature of its own,
left open in section 18.

## 11. Terms and why

| Term | Means | Why |
| --- | --- | --- |
| recovery sheet | the kit, on paper | a thing one keeps; "kit" and "key" mean nothing to most people |
| recovery code | its 58 characters | what is typed |
| sheet number N | the sheet's place in the history, plus one | tells an old sheet from the newest |
| move to new keys | a rotation | says what happens without "rotate"; contacts "follow on their own" |
| end this identity | an abandonment | final, and unlike "delete" |
| delete identity | removal from this device | the existing term; contacts are not told |
| remove contact | removal of a record | the existing term |
| backup | a copy of the profile file | the common word, with what it holds said each time |
| restore a backup | a new profile from a backup | the profile |
| finish recovery | the restore of an identity with its sheet | the identity, after the profile |
| two versions of their identity | a conflict | what it is, without "fork" or "duplicity" |
| ended their identity | an abandoned contact | |
| cannot follow their keys | a contact not kept for lack of room | never called a conflict |
| card | the public card, as before | never mixed with the sheet |

No screen of the normal path names ML-KEM, ML-DSA, X25519, a
handshake, a commitment, a key event log or a credential. The
fingerprint stays, as before, for verification in person or by phone.

## 12. QR codes

### 12.1 Generated locally

`qrcodegen` makes every code in the process (`monolith-ui-kit/src/qr.rs`);
nothing goes to a service. The card at version 9 (242 characters,
alphanumeric) or 10 (268, with a capability), the sheet at version 7, all
at level M.

### 12.2 Read back by another decoder

`rqrr` 0.11.0, a decoder written apart from `qrcodegen`, reads back what
Monolith draws and prints, as a development dependency only:

- `crates/monolith-ui/tests/qr.rs`: the window is rendered as egui draws
  it (`monolith-ui-snapshot`, 1180 by 760, scale 1 and 2, light and dark
  themes), turned to grey, and decoded: the own card (242 characters,
  version 9 or 10), the card of a new invitation (268), and the sheet
  (the 109 bytes, version 7); no screen but the sheet shows the sheet's
  QR code.
- `crates/monolith-desktop/tests/qr.rs`: the card of an identity made
  through the bridge and through the runtime, with and without a
  capability, drawn at 3, 4 and 8 pixels a module with the quiet zone,
  decoded at level M; the sheet as its 109 bytes at version 7, 45 modules,
  and the card never holding the code; the page to print parsed back from
  its SVG: 0.8 mm a module, 42.4 mm with the quiet zone, crisp edges, a
  white background of 53 modules, no dark module in the quiet zone, and
  decoded to the same 109 bytes, with the code in groups on the page.
- `crates/monolith-desktop/examples/qr_material.rs`: writes the material
  of section 17 and, before it ends, reads every code of the files it
  wrote back from their SVG: the sheet at 0.8 and 1.0 mm, the cards at
  0.6 and 0.8 mm, each to what it must hold, at its version and level M.

What these show: the codes hold what they should, at the version and
level of the spec, with a quiet zone, black on white or as the theme
draws them, and survive the drawing path. What they do not show: that a
phone reads them on a given screen or paper (section 17).

### 12.3 Sizes

The spec gives no physical size (decision D10). On screen, the widget
draws whole pixels, at least 3 a module, with the quiet zone, on a light
background in both themes; the tests above read it at 3 pixels. On
paper, proposed and to be validated with phones:

| Code | Version | Modules with quiet zone | Module | Side |
| --- | --- | --- | --- | --- |
| recovery sheet | 7 | 53 | 0.8 mm | 42.4 mm |
| card | 9 | 61 | 0.6 mm | 36.6 mm |
| card with a capability | 10 | 65 | 0.6 mm | 39.0 mm |

If a phone does not read one of them at once, the next sizes to try are
1.0 mm a module for the sheet (53.0 mm) and 0.8 mm for the cards (48.8
and 52.0 mm); the material of section 17 has both. Monolith prints only
the sheet. The card sizes are for a user who prints a card by other
means.

## 13. Tests

### 13.1 New and changed tests

| Where | Tests | What |
| --- | --- | --- |
| `monolith-core` `tests/lifecycle_front_end.rs` | 7 | the sheet until typed back, declining, a move that reaches the contact, an ended contact that takes nothing, a conflict with its two events, a backup restored and recovered with the last sheet, a classical backup refused |
| `monolith-core` `tests/runtime.rs`, `tests/transfers.rs`, `tests/tor_network.rs` | runtime options changed, same test functions | the runtime leaves the steps of a change of transport keys to the tests that take them one at a time (47f2422, b26d17e); section 20 |
| `monolith-core` `tests/structure.rs` | 1 new | `snow` in no lock file, manifest or build; the ban in `deny.toml`; its vectors kept as data |
| `monolith-storage` vault | 1 new | a backup opens with its passphrase and names its parameters |
| `monolith-runtime` | 1 new | a backup read up to the largest vault file |
| `monolith-ui-model` `tests/lifecycle.rs` | 15 | the sheet read once asked and forgotten once checked; a wrong code kept, wiped on a step back; declining only ticked; a move shows the new sheet; an end needs the box and the code; a recovery needs a contact, waits for the newest sheet, stops at a second history; what an identity asks said only where something is saved; nothing sent where the core keeps a contact or an identity closed; a move of a contact noticed once and never on the first read; restore and backup preconditions; answers of a dialog that went; nothing secret in `Debug` |
| `monolith-ui-model` `tests/properties.rs` | helpers changed, same test functions | the separate model of the runtime answers the commands of the lifecycle (a sheet for an identity it has); after every random step, the only dialog the model opened by itself is the sheet of an identity the user just made, at its first step, and every command, those of the lifecycle included, is one the user's step allowed |
| `monolith-ui-model` `words` | 3 | the sheet to use follows the furthest move shown; a contact's move needs no new verification; the words are plain ASCII |
| `monolith-ui-model` `present` | 1 new, 1 changed | the code of a sheet in groups of four, five groups a line |
| `monolith-ui` `tests/views.rs` | 11 new, 1 changed | the screens of the lifecycle rendered: the sheet explained before its code, told from the card; declining asks nothing unticked; a waiting sheet said in words, and nothing said once it is checked; ending told from deleting and removing; a conflict in words with no way to ignore it; ended and unfollowed contacts in words with a composer that sends nothing; a move of a contact noticed; the sheet to use and a second history; backup and restore; a profile of an earlier version named, left untouched and never said to open later; every lifecycle screen keeps its actions in the smallest window |
| `monolith-ui` `tests/qr.rs` | 4 | section 12.2 |
| `monolith-desktop` `tests/qr.rs` | 4 | section 12.2 |
| `monolith-desktop` `print` | 3 | the page of a sheet loads nothing; a name adds no markup; the code is 42.4 mm with its quiet zone |
| `monolith-desktop` `window` | 1 changed | identities with the fields of the lifecycle |
| `monolith-cli` | 15 new | parsing; secrets never from what is not a terminal, never an argument, nor an invitation card; the sheet shown, typed back, later, declined twice; move and end; delete told from end; backup and restore with the recovery and its sheet; a profile not found named before any passphrase; a contact added from a pasted card and verified only on "same"; others' text escaped |

No test was removed or weakened. The regression table is in
`REGRESSION.md` section 9 and `docs/regression/stage4-tests.tsv`.

### 13.2 The ban of `snow`

`deny.toml` lists `snow` under `[bans] deny`, with ADR 0016 as its
reason, so `cargo deny check` fails if any crate of the workspace brings
it back. `the_classical_noise_library_is_in_no_build_of_the_product_or_the_fuzz_targets`
checks what `cargo deny` does not see: the lock file of the fuzz project,
which is a workspace of its own, and every manifest. The vectors made
with `snow` stay as data in `research/pq-lab/results/vectors/snow-xk.txt`,
read by a test of the session, as the brief allows.

## 14. Walkthrough of the flows

The author went through every flow on the rendered screens (section 15)
and in the CLI tests, with these questions: does the user understand
what happens, what to do, and the consequences; can two operations be
confused; can the user stop before anything irreversible; is anything
shown that is of no use. This is not a study with users.

| Flow | Finding | Done |
| --- | --- | --- |
| First start | the welcome said that the profile is the only copy, which is false once backups exist | says where it exists and that without the passphrase nothing can be recovered, not even from a backup; "Restore from a backup" is a small button below |
| Creating an identity | the sheet could be read before the user knew what it is | the explanation first; the code only on request |
| The sheet | "recovery sheet" and "card" both carry a QR code | a "Secret" banner that says it is not the card, no card text, no copy; the card is offered to share, and the CLI says it is not the sheet |
| Check | a typo lost the code typed | the code stays, with the error under the field |
| Later | the risk of a sheet kept on the device was not said | the notice says who can take the identity until it is checked |
| Decline | a single click could decline | a step of its own, a box, Back focused |
| Move to new keys | "rotate" means nothing to most people | "Move to new keys"; contacts follow on their own |
| The old sheet | "it no longer works" invited keeping it | destroy it: it could still be used to pass for you |
| End | could be taken for delete | three lines tell ending, deleting and removing apart; nothing is deleted on contacts' devices |
| Delete (CLI) | missing, so ending was the only way out | `identity delete`, which points to `identity end` |
| A contact that moved | an alarm would train users to ignore warnings | an info notice: nothing to do |
| A conflict | a way to ignore it would defeat S76 | no such button: keep or remove |
| Not followed for lack of room | could be read as a conflict | a warning that names the room missing |
| Backup | a disabled "Save backup" in a session that saves nothing | only Close |
| Restore | the notice said a restored identity sends nothing, which the core does not do | says it still uses the backup's keys until the recovery is finished |
| Finishing a recovery | no contact reached was allowed by the model, refused only by the screen | the model refuses it too; the screen says at least one must answer |
| Card in the CLI | an invitation card as an argument lands in the shell's history | pasted when asked |
| A profile of an earlier version | the screen also said, as for any profile, to start Monolith again to open it, which this version never does | names the folder, says it is untouched and how to start anew, and no longer that it opens later (b01e0bc) |

## 15. Visual checks

The screens of the lifecycle were rendered with the fixtures of
`monolith-ui` (`cargo run -p monolith-ui --features fixtures --example
screens -- <folder>`), at 1180 by 760, 820 by 600 and 760 by 520, in the
light and dark themes, with synthetic identities, cards and sheets only:
`fixtures::SYNTHETIC_CODE` and `synthetic_sheet_qr` are made up, and so
are the cards, at the lengths of Protocol v1. Of the 121 screens of the
fixtures, 37 are new in Stage 4 and 16 of the others changed (the cards
of Protocol v1, the Recovery rows of the settings, the sentences on
backups); the review archive holds these 53, at the three sizes in both
themes, 318 pictures. Each was looked at for the questions of section
14, for the existing layout, type, colours and spacing, and for text cut
off; the view tests check that every lifecycle screen keeps its actions
in the smallest window, where the longer dialogs scroll. Two findings:
the checked sheet was pictured over a notice that it was not checked,
because the fixture did not read the identity again as the window does
once the check is durable (e28634d tried and f633b8d fixed the fixture,
with a view test that fails without it); and the screen of
a profile of an earlier version also said to start Monolith again to open
it (b01e0bc, section 14).

## 16. Regressions

`REGRESSION.md` section 9 and `docs/regression/stage4-tests.tsv` give
every test function of 9520cef a row: of 1665, 1662 are unchanged and 3
adapted, none removed, and 66 were added. Two of the adapted tests build
identities or contacts that now have the fields of the lifecycle and
assert what they did; one was renamed and asserts the new sentences,
since the welcome screen and the settings no longer say the profile is
the only copy once backups exist. No test function of the core, the
session, the identity, the protocol, the storage or the Tor adapter was
changed. Under unchanged test functions, three test files of the core now
set the runtime to leave the steps of a change of transport keys to the
test (`key_changes_by_hand`), since 47f2422 makes the runtime take them
on its own; the steps on their own are tested in
`tests/lifecycle_front_end.rs`. The dependencies a release build compiles are those of 9520cef,
with `unicode-segmentation` now reached by the CLI too.

## 17. Physical checks needed

PENDING USER VALIDATION. No phone has read a Monolith code yet. The
material, the procedure and the expected results are in the review
archive (section 21), in `qr-material/`; the example
`monolith-desktop/examples/qr_material.rs` writes the printable part of
it again from the synthetic values of the fixtures:

- `sheet-page.html`: the page to print of a synthetic sheet, as the
  client saves it (0.8 mm a module, 42.4 mm), and `sheet-larger.html`,
  the same code at 1.0 mm (53.0 mm);
- `cards.html`: the card and the card with a capability at 0.6 mm a
  module (36.6 and 39.0 mm) and at 0.8 mm (48.8 and 52.0 mm);
- `screen/`: the window drawing the sheet, the own card and a new
  invitation, light and dark, at scale 1 and 2;
- `expected.txt`: what each code must read as;
- `PROCEDURE.md`: the steps.

In short: at least two phones of different makers, with a reader that
works offline; each code read from a screen at 100 % zoom, then from
paper printed at 100 % and measured within 0.5 mm, in daylight and in
indoor light. Expected: the card reads as its text, starting with
`MONOLITH1:`, and the sheet as its 109 bytes, which most readers show as
unreadable text or in hexadecimal. If a code at the proposed size is not
read at once by every phone, the report says whether the larger one is;
that decides the sizes of section 12.3. The printed pages are destroyed
afterwards, as the page of the sheet asks.

## 18. Limits, residual risks and open issues

- **Copies of the sheet that are not wiped.** The window wipes its copy
  of the code and the QR modules, but `qrcodegen` keeps working copies it
  does not wipe, egui lays out the code as text it caches for a few
  frames, and the operating system may page any of them to disk. A
  screenshot or a screen recorder sees what the screen shows.
- **The terminal.** The CLI wipes its own buffer of a secret, not the
  buffer of the standard input; the scrollback is cleared by an escape
  sequence, which a terminal may ignore, and a multiplexer or a terminal
  log may keep what was shown. Interrupting the CLI while a secret is
  read leaves the echo off; `stty sane` restores it.
- **Printing.** Section 7.3: the file, the trash, the print queue and the
  printer may keep the page. The page says so, and writing by hand is the
  first suggestion.
- **A backup and a sheet together**, with the passphrase, take the
  identity: both front ends say to keep them apart.
- **While restoring**, the identity uses the backup's keys, which a thief
  may hold, until the recovery is finished (`IDENTITY_LIFECYCLE.md`
  section 6.2).
- **A contact's move to new keys** is noticed only when it happens while
  Monolith runs (D7); its count is always in the details.
- **The physical reading of QR codes** is not checked (section 17).
- **Open: messaging in the CLI.** Messages, file transfers, requests,
  invitations, the request mode and unblocking are in the desktop only;
  the CLI user commands of Stage 4 cover the lifecycle (section 10.1).
  Whether the product needs a terminal client for conversations is the
  owner's decision.
- **Open: the CLI on Windows** reads no secret (D11); the desktop is the
  front end there.
- **A restored identity without any contact.** As written at the
  close: "can never finish its recovery, since finishing needs a contact
  that showed its history; it stays usable as the core allows, and a new
  identity is the way out." That was wrong (section 23.3, O1): a contact
  added after the restore unlocks the recovery after one confirmed
  session, though it knows nothing of the identity's history. Only an
  identity that has no contact and adds none cannot finish.
- **A contact counted as reached without showing anything** (found
  after the close, section 23.3, O2): a contact of the backup that opens
  the session itself counts as reached with the head of the backup,
  whatever it holds, and the screen then names a used sheet as the one
  to use.
- **Commits that fail a check.** From 47f2422 to 29faded, one test of
  the core fails every time
  (`a_transfer_goes_on_over_a_session_of_the_new_key_of_its_contact`);
  b26d17e fixes the test, not the product. From e3fe2b2 to dc2adf6 the
  fuzz target `ui_model_sequence` does not compile, which 3e25310 fixes;
  from ecb9301 to e28634d `cargo deny` fails on the second `foldhash`,
  which dc2adf6 accepts (section 20). The history is not rewritten, so a bisection
  over these commits meets them.
- **The fuzz target of the UI model** builds the commands and the dialog
  of the lifecycle but its random actions do not open them; the
  property tests of `tests/properties.rs` do.
- **Not measured**: memory and time of the new screens with large
  vaults; the persistence of the vault stays off the window's thread, as
  before.

## 19. Decisions

| | Decision |
| --- | --- |
| D1 | the terms of section 11 |
| D2 | confirmation by the typed code only; Monolith shows QR codes and never scans them (P6-11) |
| D3 | the sheet is shown only after its explanation, on request |
| D4 | a session that saves nothing has no sheet flow, no recovery notice and no backup |
| D5 | the core refuses a message, a file or a card to a record that opens no session, instead of queueing it for ever |
| D6 | one event, `IdentityChanged`, for an identity and its contacts; the model reads the identity again |
| D7 | a contact's move to new keys is noticed by comparing reads within a run; not stored |
| D8 | a backup is a copy of the vault file, saved as a new file; a restore makes a new profile in one creation, every identity restoring |
| D9 | printing is a page of HTML saved as a new file, with its costs said first |
| D10 | the sizes of section 12.3, to be validated |
| D11 | the CLI reads secrets only from a terminal with its echo off; on Windows it reads none |
| D12 | a profile of an earlier version is named with its folder, left untouched, with the way to start anew |

## 20. Checks run

Local, on Windows x86_64, on a machine shared with other work, two jobs
and two test threads: Rust 1.95.0, Rust 1.87.0 for the MSRV, a nightly
of 2026-09-23 for the fuzz targets, cargo-deny 0.20.2, cargo-audit
0.22.1. No fuzzing campaign, no benchmark and no remote CI; the logs are
in the review archive (section 21).

The full run, on e28634d:

| Check | Result |
| --- | --- |
| `cargo fmt --all --check` | pass |
| `cargo clippy --workspace --all-targets --locked --features monolith-ui/fixtures -- -D warnings` | pass |
| `cargo test --workspace --locked --features monolith-ui/fixtures -- --test-threads=2` | 1730 passed, 0 failed, 3 ignored (two need the private Tor network, one is a measurement), in 91 test binaries |
| the screens of the fixtures (section 15) | 726 pictures: 121 screens, three sizes, two themes |
| `cargo doc --workspace --no-deps` with `-D warnings` | pass |
| `cargo build --release -p monolith-desktop -p monolith-cli` | pass |
| `tests/fuzz-seeds.sh` (every fuzz target built, its seeds replayed) | FAILED: `ui_model_sequence` did not compile; fixed by 3e25310 |
| `tests/fuzzing-refused.sh` | pass |
| `cargo deny check` | FAILED on the second `foldhash` (bans); accepted by dc2adf6 |
| `cargo audit`, and on `fuzz/Cargo.lock` | nothing reported: 460 and 90 crates |
| `cargo +1.87 check --workspace --all-targets` | pass |
| `cargo +1.87 test --workspace` (without the fixtures) | 1605 passed, 0 failed, 3 ignored, in 91 test binaries |

Run again on f633b8d, the last commit of code, for what changed after
the full run (`deny.toml`, the fuzz target, the fixtures and a view
test, none of which a build without the fixtures compiles):

| Check | Result |
| --- | --- |
| `cargo fmt --all --check` | pass |
| `cargo clippy --workspace --all-targets --locked --features monolith-ui/fixtures -- -D warnings` | pass |
| `cargo test -p monolith-ui --features fixtures` | 150 passed, 0 failed, in 8 test binaries |
| the screens of the fixtures | 726 pictures, those of the review archive |
| `cargo doc --workspace --no-deps` with `-D warnings` | pass |
| `tests/fuzz-seeds.sh` | pass: every target built, its seeds replayed |
| `cargo deny check` | pass: advisories, bans, licences, sources |
| `cargo audit`, and on `fuzz/Cargo.lock` | nothing reported |

Found by the checks and fixed:

- The first full run, on 29faded, found
  `a_transfer_goes_on_over_a_session_of_the_new_key_of_its_contact`
  failing, every time: 10 of 10 runs alone. It passed at 9520cef and at
  bd2f6af and failed from 47f2422, which makes the runtime take the steps
  of a change of transport keys on its own (P4-10). The test switches the
  change by hand and found it already finished, because its peer had
  switched once the contact was told of the new keys and finished once
  the contact dialed them. The product is right and the test was written
  for changes taken by hand: b26d17e sets the option that leaves the
  steps to the test, there and in the test over the private Tor network,
  which takes the same steps; the test then passed 5 of 5 runs alone and
  its binary 38 of 38. The automatic steps are tested in
  `tests/lifecycle_front_end.rs`.
- The fuzz target `ui_model_sequence` named every command and dialog in
  two matches and stopped compiling once the lifecycle added its own
  (3e25310); `ui_present` built.
- `cargo deny` counted the `foldhash` 0.2.0 that only the tests bring
  (dc2adf6, `DEPENDENCIES.md` section 4).
- Two pictures, a fixture and a sentence (section 15; b01e0bc,
  e28634d, f633b8d).

The commits up to b2b3be3 were each checked with `cargo check` and
`cargo clippy -D warnings` on every target with the fixtures, in a
worktree of their own, and so were those from 9e07610 to f633b8d: all
passed. The CLI was also checked with clippy for Linux, where it reads
secrets; it was not run on Linux.

Not run here: the fuzz targets beyond their seeds, the private Tor
network test, the clean-machine tests and the Linux packages; they
belong to Stage 5 and to the remote CI. The remote CI ran after the
close (section 23.1).

## 21. Review archive

Outside the repository, `monolith-stage4-review-<commit>.zip`, where
`<commit>` is the commit of this report. It holds this report, every
document the stage changed, the diff from 9520cef, the history of the
stage, the logs of section 20 with local paths replaced by `<repo>`,
`<work>`, `<home>` and `<winhome>`, the screens of the lifecycle at the
three window sizes in both themes, the material and the procedure of
section 17, and `MANIFEST.sha256`, the SHA-256 of every other file,
checked against the archive once it was written. Every identity, card,
sheet, name and message in it is synthetic; no profile, key or personal
data of anyone is in it.

## 22. Prerequisites of Stage 5

- The push of Stage 4 and its remote CI, when the owner authorizes them.
  Done after the close: run 50469042343, 15 of 15 (section 23.1).
- Stage 4.1, the recovery without contacts, which the owner placed
  before Stage 5.
- The physical checks of section 17, and the sizes of section 12.3
  confirmed or changed.
- The private Tor network test with the front ends: a rotation, an end,
  a conflict and a recovery between real nodes, as the brief of Stage 5
  sets them.
- The owner's decision on messaging in the CLI (section 18).
- The independent review of PQ-2, still required before Monolith is
  called fit for sensitive communication.

## 23. After the close of the implementation

This section was added on 2026-12-19, after the push, by the first
commit of Stage 4.1. Sections 1 to 22 describe the stage at its close;
where this section corrects them, the correction is also marked where
the statement stands.

### 23.1 Verified results

The local checks of section 20 stand as reported. The remote CI ran on
e723e49, the commit of this report, after the owner authorized the push:
run 50469042343, at the first attempt, 15 of 15 jobs passed, none run
again. From the logs of every job:

| Job | Result |
| --- | --- |
| `test` (Ubuntu, Rust 1.95.0 of `rust-toolchain.toml`) | 91 binaries: 1594 passed, 0 failed, 3 ignored |
| `stable` (Ubuntu, Rust 1.100.1) | 1594 passed, 0 failed, 3 ignored |
| `msrv` (Ubuntu, Rust 1.87: check of every target, then the tests) | 1594 passed, 0 failed, 3 ignored |
| `test-windows` (Windows Server 2025, Rust 1.95.0, with the fixtures of `monolith-ui`) | 1730 passed, 0 failed, 3 ignored, as in section 20 |
| `test-release` (`monolith-identity`, `monolith-protocol`, `monolith-session`) | 575 passed |
| `msrv-windows` | check of every target with Rust 1.87, no warning |
| `clippy`, `doc`, `fmt` | no warning |
| `fuzz-build` | 26 targets built, 212 seeds replayed (`ui_model_sequence` 4, `ui_present` 8); the four builds of `tests/fuzzing-refused.sh` refused |
| `deny` | advisories, bans, licences and sources ok |
| `audit` | 1662 advisories; 460 crates of `Cargo.lock` and 90 of `fuzz/Cargo.lock`, nothing reported |
| `p9s-windows-toolkit`, shards 1 to 3 | each 468 tests declared, 467 passed, 0 failed, 1 not run (K37, which needs VirtualBox and is allowed not to run); faults 97, 96 and 96 caught, 289 of 289; the intermittent M03 did not occur |

The Linux jobs run 136 tests fewer than `test-windows`: the view tests
that need the fixtures of `monolith-ui`, which only the Windows job
enables, and the tests for Windows only, less the tests for Unix only.
No job compiled `snow`: the logs have no line that downloads, checks or
compiles it, and the structural test
`the_classical_noise_library_is_in_no_build_of_the_product_or_the_fuzz_targets`
passed in `test`, `stable`, `msrv` and `test-windows`. The warning of a
yanked `pin-project-lite` 0.2.17 in the `audit` job comes from the lock
file of `cargo-audit` while it is installed; the workspace's lock holds
0.2.19.

### 23.2 Limits

Section 18 stands, with its bullet on a restored identity without
contacts corrected and one bullet added. The reading of the QR codes
with phones, on screen and on paper, is still PENDING USER VALIDATION
(section 17).

### 23.3 Observations after the close

Throwaway tests, run on 2026-12-19 in copies of the repository at
e723e49 and never committed, on the simulated Tor network of the tests of
the core (the helpers of `tests/lifecycle_front_end.rs`). None changed
any code; Stage 4.1 acts on both observations.

- **O1. A contact added after the restore unlocks the recovery.** A
  backup made before any contact was added: restored, its identity is
  refused the end of the recovery (`NotNow`), as section 18 said. The
  restored identity then adds a new contact, which accepts it; after one
  confirmed session the contact counts as reached, with the count of the
  backup's own log, and the recovery ends with the sheet of the backup.
  The contact knew nothing of the identity before the restore. With a
  move to new keys made on the lost device after the backup, the same
  path refuses the newest sheet (`NotCurrent`) and accepts the used one:
  the restored device signs a second history of the identity.
- **O2. A session the contact opened counts as reached.** A contact of
  the backup that holds a move made after the backup opens a session to
  the restored device, which answers with the backup's transport keys,
  the same keys that move kept. The core counts the contact as reached
  with the backup's count, though the contact was never shown the
  backup's credential and showed nothing of what it holds. While that
  session stands, asking the contacts does not dial the contact again, so
  the count stays. The newest sheet is then refused (`NotCurrent`), the
  used one is accepted, and the contact marks the identity in conflict.
  Condition 2 of `PROTOCOL.md` section 19.3 asks for the furthest head
  the contacts gave; the core takes a head no contact gave. The cause is
  in the core since Stage 3 (2eb3474): every confirmed session of a
  restoring identity counts, whichever side opened it and whenever the
  record was made.
