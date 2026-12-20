//! The commands for users (`docs/ARCHITECTURE.md` section 5): a profile in
//! the folder given with `--data-dir`, opened with its passphrase.
//!
//! They act through the runtime the desktop client uses, so the core alone
//! decides what is allowed, and they say what the desktop says, in its
//! words (`monolith_ui_model::words`, `monolith_ui_model::Failure`). A
//! secret is never an argument or an environment variable: the passphrase
//! and the code of a recovery sheet are typed when asked, at a terminal
//! that does not show them ([`crate::secret`]). Nothing needs a camera or a
//! window: a sheet is read and typed as its code.
//!
//! Identities are named by their number in `identity list`, contacts by
//! their number in `contact list`; a number follows the order of the list,
//! which a deletion changes.

use core::time::Duration;
use std::io::{BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};

use monolith_runtime::api::{
    self, BackupError, CommandError, ContactStanding as Standing, ContactSummary, IdentityStanding,
    IdentitySummary, Recovery, Room, SaveOutcome, SheetError,
};
use monolith_runtime::{MAX_BACKUP_LEN, Messenger, OpenError, TorBackend, local};
use monolith_ui_model::{Failure, present, words};
use zeroize::Zeroizing;

use crate::secret::{self, SecretError};

mod recovery;

/// How long `identity recover` waits for contacts by default, and at most.
const RECOVER_WAIT: u64 = 60;
const RECOVER_WAIT_MAX: u64 = 600;

/// How long the runtime has to close sessions when a command ends.
const SHUTDOWN: Duration = Duration::from_secs(10);

/// What a command reads and writes: the terminal, or a script in tests.
pub(crate) trait Console {
    /// Writes a line.
    fn say(&mut self, line: &str);
    /// Reads a line the user types, shown as it is typed; `None` once the
    /// input ended.
    fn ask(&mut self, prompt: &str) -> Option<String>;
    /// Reads a secret, not shown ([`secret::read`]).
    fn secret(&mut self, prompt: &str) -> Result<Zeroizing<String>, SecretError>;
    /// Clears the screen and what scrolled off it, once a sheet was written
    /// down.
    fn clear(&mut self);
}

/// The terminal of the process.
pub(crate) struct Terminal;

impl Console for Terminal {
    fn say(&mut self, line: &str) {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    }

    fn ask(&mut self, prompt: &str) -> Option<String> {
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(prompt.as_bytes());
        let _ = out.flush();
        drop(out);
        let mut line = String::new();
        match std::io::stdin().lock().read_line(&mut line) {
            Ok(0) | Err(_) => None,
            Ok(_) => Some(line.trim().to_owned()),
        }
    }

    fn secret(&mut self, prompt: &str) -> Result<Zeroizing<String>, SecretError> {
        secret::read(prompt)
    }

    fn clear(&mut self) {
        let mut out = std::io::stdout();
        if out.is_terminal() {
            // Erase the screen and the scrollback, and go to the top.
            let _ = out.write_all(b"\x1b[2J\x1b[3J\x1b[H");
            let _ = out.flush();
        }
    }
}

/// A user command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Order {
    CreateProfile,
    Backup(PathBuf),
    Restore(PathBuf),
    Check(PathBuf),
    Status,
    Identities,
    NewIdentity(Option<String>),
    ShowIdentity(usize),
    Card(usize),
    Sheet(usize),
    Move(usize),
    End(usize),
    Delete(usize),
    Recover { identity: usize, wait: u64 },
    StopWaiting(usize),
    Dismiss(usize),
    Contacts(usize),
    AddContact(usize),
    ShowContact(usize, usize),
    Verify(usize, usize, bool),
    Remove(usize, usize),
    Block(usize, usize),
    Keys(usize, usize),
}

/// The usage of the user commands.
pub(crate) const USAGE: &str = "\
Profile, in the folder given with --data-dir <folder>:
  profile create                 Make a new profile; asks for its passphrase
  profile backup <new file>      Save a backup of the profile as a new file
  profile restore <backup file>  Make the profile from a backup
  profile check <backup file>    Check a backup, and a recovery sheet, against
                                 this device; nothing is changed or sent
Identities, named by their number in identity list:
  status                         What needs you, identity by identity
  identity list                  The identities, with their recovery sheets
  identity new [name]            Make an identity and show its recovery sheet
  identity show <n>              Its fingerprints, sheet and moves to new keys
  identity card <n>              Its card, to give to the people you talk to
  identity sheet <n>             Check its recovery sheet, or decline it
  identity move <n>              Move it to new keys with its newest sheet
  identity end <n>               End it for good with its newest sheet
  identity delete <n>            Delete it from this device only
  identity recover <n> [--wait <seconds> | --now]
                                 Finish the recovery of a restored identity,
                                 or say where it stands
  identity recover <n> --stop-waiting
                                 Stop waiting for its earlier contacts
  identity recover <n> --dismiss Dismiss the notice of a recovery undone, or
                                 the summary of a recovery
Contacts of identity n, named by their number in contact list:
  contact list <n>               The contacts and their states
  contact add <n>                Add a contact from their card, pasted when asked
  contact show <n> <c>           Fingerprints, state, and the two versions of
                                 a contact in conflict
  contact verify <n> <c>         Mark as verified after comparing fingerprints
  contact unverify <n> <c>       Mark as not verified
  contact keys <n> <c>           Review new connection keys of a contact, and
                                 confirm them
  contact remove <n> <c>         Remove a contact
  contact block <n> <c>          Block a contact
The passphrase and recovery codes are typed when asked, never given as
arguments; on Windows the desktop app reads them instead.";

/// A number of a list, from 1.
fn number(word: &str) -> Option<usize> {
    word.parse().ok().filter(|n| *n > 0)
}

/// The user command `words` name, if they name one.
pub(crate) fn parse(words: &[&str]) -> Option<Order> {
    Some(match words {
        ["profile", "create"] => Order::CreateProfile,
        ["profile", "backup", file] => Order::Backup(PathBuf::from(file)),
        ["profile", "restore", file] => Order::Restore(PathBuf::from(file)),
        ["profile", "check", file] => Order::Check(PathBuf::from(file)),
        ["status"] => Order::Status,
        ["identity", "list"] => Order::Identities,
        ["identity", "new"] => Order::NewIdentity(None),
        ["identity", "new", name @ ..] => Order::NewIdentity(Some(name.join(" "))),
        ["identity", "show", n] => Order::ShowIdentity(number(n)?),
        ["identity", "card", n] => Order::Card(number(n)?),
        ["identity", "sheet", n] => Order::Sheet(number(n)?),
        ["identity", "move", n] => Order::Move(number(n)?),
        ["identity", "end", n] => Order::End(number(n)?),
        ["identity", "delete", n] => Order::Delete(number(n)?),
        ["identity", "recover", n] => Order::Recover {
            identity: number(n)?,
            wait: RECOVER_WAIT,
        },
        ["identity", "recover", n, "--now"] => Order::Recover {
            identity: number(n)?,
            wait: 0,
        },
        ["identity", "recover", n, "--stop-waiting"] => Order::StopWaiting(number(n)?),
        ["identity", "recover", n, "--dismiss"] => Order::Dismiss(number(n)?),
        ["identity", "recover", n, "--wait", seconds] => Order::Recover {
            identity: number(n)?,
            wait: seconds
                .parse()
                .ok()
                .filter(|wait| *wait <= RECOVER_WAIT_MAX)?,
        },
        ["contact", "list", n] => Order::Contacts(number(n)?),
        ["contact", "add", n] => Order::AddContact(number(n)?),
        ["contact", "show", n, c] => Order::ShowContact(number(n)?, number(c)?),
        ["contact", "verify", n, c] => Order::Verify(number(n)?, number(c)?, true),
        ["contact", "unverify", n, c] => Order::Verify(number(n)?, number(c)?, false),
        ["contact", "remove", n, c] => Order::Remove(number(n)?, number(c)?),
        ["contact", "block", n, c] => Order::Block(number(n)?, number(c)?),
        ["contact", "keys", n, c] => Order::Keys(number(n)?, number(c)?),
        _ => return None,
    })
}

/// A failure that was said to the user.
#[derive(Debug)]
pub(crate) struct Said;

type Done = Result<(), Said>;

/// Says `failure` and gives up.
fn fail(console: &mut dyn Console, failure: Failure) -> Said {
    console.say(failure.message());
    Said
}

/// Runs `order` on the profile in `dir`, with a Tor backend made by
/// `backend`. Returns once the runtime stopped.
pub(crate) async fn run<B: TorBackend + 'static>(
    console: &mut dyn Console,
    dir: &Path,
    order: Order,
    backend: impl FnOnce() -> B,
) -> Done {
    let messenger = match &order {
        Order::CreateProfile => create(console, dir, backend)?,
        Order::Restore(file) => restore(console, dir, file, backend)?,
        _ => open(console, dir, backend)?,
    };
    let done = act(console, &messenger, dir, order).await;
    messenger.shutdown(SHUTDOWN).await;
    done
}

/// Reads a secret, saying why when it cannot be read.
fn secret(console: &mut dyn Console, prompt: &str) -> Result<Zeroizing<String>, Said> {
    console.secret(prompt).map_err(|error| {
        console.say(error.message());
        Said
    })
}

fn create<B: TorBackend + 'static>(
    console: &mut dyn Console,
    dir: &Path,
    backend: impl FnOnce() -> B,
) -> Result<Messenger<B>, Said> {
    console.say(
        "Choose a passphrase. Your identities, contacts and messages are kept encrypted under \
         it. Without it nothing can be recovered, not even from a backup.",
    );
    let passphrase = secret(console, "Passphrase: ")?;
    let again = secret(console, "Passphrase again: ")?;
    if passphrase != again {
        console.say("The two passphrases differ.");
        return Err(Said);
    }
    if passphrase.is_empty() {
        return Err(fail(console, Failure::UnusablePassphrase));
    }
    let messenger = Messenger::create(dir, &passphrase, backend())
        .map_err(|error| fail(console, open_error(error)))?;
    console.say(&format!("Profile made in {}.", dir.display()));
    Ok(messenger)
}

fn open<B: TorBackend + 'static>(
    console: &mut dyn Console,
    dir: &Path,
    backend: impl FnOnce() -> B,
) -> Result<Messenger<B>, Said> {
    if !monolith_runtime::profile_exists(dir) {
        console.say(&format!(
            "There is no profile in {}. Make one with profile create, or restore a backup with \
             profile restore.",
            dir.display()
        ));
        return Err(Said);
    }
    let passphrase = secret(console, "Passphrase: ")?;
    Messenger::open(dir, &passphrase, backend()).map_err(|error| {
        let failure = open_error(error);
        console.say(failure.message());
        if matches!(failure, Failure::EarlierProfile | Failure::RecoveryNeeded) {
            console.say(&format!("The folder: {}", dir.display()));
        }
        Said
    })
}

fn restore<B: TorBackend + 'static>(
    console: &mut dyn Console,
    dir: &Path,
    file: &Path,
    backend: impl FnOnce() -> B,
) -> Result<Messenger<B>, Said> {
    console.say(words::RESTORE);
    let backup = read_backup(file).map_err(|failure| fail(console, failure))?;
    let passphrase = secret(console, "Passphrase of the backup: ")?;
    let messenger = Messenger::restore(dir, &backup, &passphrase, backend())
        .map_err(|error| fail(console, restore_error(error)))?;
    console.say(&format!("Profile restored in {}.", dir.display()));
    Ok(messenger)
}

/// The bytes of a backup file: a regular file of this computer of at most
/// [`MAX_BACKUP_LEN`] bytes, read as the desktop reads one.
fn read_backup(file: &Path) -> Result<Zeroizing<Vec<u8>>, Failure> {
    let (opened, metadata) = local::open_regular(file).map_err(|_| Failure::File)?;
    if metadata.len() > MAX_BACKUP_LEN {
        return Err(Failure::FileTooLarge);
    }
    let room = usize::try_from(metadata.len().saturating_add(1)).map_err(|_| Failure::File)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(room));
    opened
        .take(MAX_BACKUP_LEN.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| Failure::File)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_BACKUP_LEN {
        return Err(Failure::FileTooLarge);
    }
    Ok(bytes)
}

async fn act<B: TorBackend + 'static>(
    console: &mut dyn Console,
    messenger: &Messenger<B>,
    dir: &Path,
    order: Order,
) -> Done {
    let cli = Cli {
        messenger,
        dir: dir.display().to_string(),
    };
    match order {
        Order::CreateProfile => {
            cli.next(console, "Make an identity with:", "identity new");
            Ok(())
        }
        Order::Restore(_) => {
            cli.restored(console);
            Ok(())
        }
        Order::Backup(file) => cli.backup(console, &file).await,
        Order::Check(file) => cli.check_material(console, &file).await,
        Order::Status => {
            cli.status(console);
            Ok(())
        }
        Order::Identities => {
            cli.identities(console);
            Ok(())
        }
        Order::NewIdentity(name) => cli.new_identity(console, name.as_deref()).await,
        Order::ShowIdentity(n) => cli.show_identity(console, n),
        Order::Card(n) => cli.card(console, n).await,
        Order::Sheet(n) => {
            let identity = cli.identity(console, n)?;
            cli.sheet(console, n, &identity, Purpose::Waiting).await
        }
        Order::Move(n) => cli.move_keys(console, n).await,
        Order::End(n) => cli.end(console, n).await,
        Order::Delete(n) => cli.delete_identity(console, n).await,
        Order::Recover { identity, wait } => cli.recover(console, identity, wait).await,
        Order::StopWaiting(n) => cli.stop_waiting(console, n).await,
        Order::Dismiss(n) => cli.dismiss(console, n).await,
        Order::Contacts(n) => cli.contacts(console, n),
        Order::AddContact(n) => {
            // Pasted, never an argument: the card of an invitation carries
            // its capability, which stays out of the shell's history.
            let Some(card) = console.ask("Paste their card, then press Enter: ") else {
                return Err(Said);
            };
            let card = Zeroizing::new(card);
            cli.add_contact(console, n, card.trim()).await
        }
        Order::ShowContact(n, c) => cli.show_contact(console, n, c),
        Order::Verify(n, c, verified) => cli.verify(console, n, c, verified).await,
        Order::Remove(n, c) => cli.remove(console, n, c, false).await,
        Order::Block(n, c) => cli.remove(console, n, c, true).await,
        Order::Keys(n, c) => cli.keys(console, n, c).await,
    }
}

/// Why a recovery sheet is shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Purpose {
    Created,
    Waiting,
    Moved,
    Recovered,
}

impl Purpose {
    const fn opening(self) -> &'static str {
        match self {
            Self::Created => words::SHEET_CREATED,
            Self::Waiting => words::SHEET_WAITING,
            Self::Moved => words::SHEET_MOVED,
            Self::Recovered => words::SHEET_RECOVERED,
        }
    }
}

struct Cli<'a, B: TorBackend + 'static> {
    messenger: &'a Messenger<B>,
    /// The data folder, as given.
    dir: String,
}

impl<B: TorBackend + 'static> Cli<'_, B> {
    /// Says the command that comes next.
    fn next(&self, console: &mut dyn Console, lead: &str, command: &str) {
        console.say(lead);
        console.say(&format!("  monolith --data-dir {} {command}", self.dir));
    }

    /// Identity `n` of the list.
    fn identity(&self, console: &mut dyn Console, n: usize) -> Result<IdentitySummary, Said> {
        self.messenger
            .identities()
            .into_iter()
            .nth(n.saturating_sub(1))
            .ok_or_else(|| {
                console.say(&format!("There is no identity {n}; see identity list."));
                Said
            })
    }

    /// Identity `n` again, as it is now.
    fn again(
        &self,
        console: &mut dyn Console,
        identity: &IdentitySummary,
    ) -> Result<IdentitySummary, Said> {
        self.messenger
            .identities()
            .into_iter()
            .find(|summary| summary.identity == identity.identity)
            .ok_or_else(|| fail(console, Failure::NoSuchIdentity))
    }

    /// Contact `c` of identity `n`.
    fn contact(
        &self,
        console: &mut dyn Console,
        n: usize,
        c: usize,
    ) -> Result<(IdentitySummary, ContactSummary), Said> {
        let identity = self.identity(console, n)?;
        let contact = self
            .messenger
            .contacts(&identity.identity)
            .map_err(|error| fail(console, command_error(error)))?
            .into_iter()
            .nth(c.saturating_sub(1))
            .ok_or_else(|| {
                console.say(&format!(
                    "Identity {n} has no contact {c}; see contact list {n}."
                ));
                Said
            })?;
        Ok((identity, contact))
    }

    fn restored(&self, console: &mut dyn Console) {
        for (identity, n) in self.messenger.identities().iter().zip(1_usize..) {
            if identity.standing == IdentityStanding::Restoring {
                self.next(
                    console,
                    &format!(
                        "{} still uses the keys of the backup until you finish its recovery:",
                        identity_name(identity)
                    ),
                    &format!("identity recover {n}"),
                );
            }
        }
    }

    async fn backup(&self, console: &mut dyn Console, file: &Path) -> Done {
        console.say(words::BACKUP);
        console.say(words::BACKUP_AND_SHEET);
        if self.messenger.identities().iter().any(|identity| {
            matches!(
                identity.restore,
                api::RestoreState::Recovered | api::RestoreState::Telling
            )
        }) {
            console.say(words::BACKUP_WHILE_WAITING);
        }
        match self.messenger.save_backup(file).await {
            Ok(SaveOutcome::Saved) => {
                console.say("Backup saved. Keep it apart from your recovery sheets.");
                Ok(())
            }
            Ok(_) => {
                console.say(
                    "Backup saved, but Monolith could not make sure it is on the disk. Save it \
                     again before you rely on it.",
                );
                Err(Said)
            }
            Err(error) => Err(fail(console, backup_error(error))),
        }
    }

    fn status(&self, console: &mut dyn Console) {
        let identities = self.messenger.identities();
        if identities.is_empty() {
            self.next(console, "No identity yet. Make one with:", "identity new");
            return;
        }
        for (identity, n) in identities.iter().zip(1_usize..) {
            console.say(&format!("{n}  {}", identity_name(identity)));
            let mut quiet = true;
            if let Some(attention) = attention(identity) {
                console.say(&format!("   {attention}"));
                quiet = false;
            }
            for line in self.notices(identity, n) {
                console.say(&format!("   {line}"));
                quiet = false;
            }
            let contacts = self
                .messenger
                .contacts(&identity.identity)
                .unwrap_or_default();
            let blocked = contacts
                .iter()
                .filter(|contact| contact.standing != Standing::Active)
                .count();
            if blocked > 0 {
                console.say(&format!(
                    "   {blocked} of its contacts can be sent nothing; see contact list {n}."
                ));
                quiet = false;
            }
            let new_keys = contacts
                .iter()
                .filter(|contact| contact.connection_change.is_some())
                .count();
            if new_keys > 0 {
                console.say(&format!(
                    "   New connection keys of {} wait for your confirmation; see contact list \
                     {n}.",
                    if new_keys == 1 {
                        "1 contact".to_owned()
                    } else {
                        format!("{new_keys} contacts")
                    }
                ));
                quiet = false;
            }
            if quiet {
                console.say("   Nothing needs you.");
            }
        }
    }

    fn identities(&self, console: &mut dyn Console) {
        let identities = self.messenger.identities();
        if identities.is_empty() {
            self.next(console, "No identity yet. Make one with:", "identity new");
        }
        for (identity, n) in identities.iter().zip(1_usize..) {
            console.say(&format!("{n}  {}", identity_name(identity)));
            console.say(&format!("   Fingerprint: {}", identity.fingerprint));
            console.say(&format!(
                "   Recovery sheet: {}",
                words::recovery(
                    identity_standing(identity.standing),
                    recovery(identity.recovery)
                )
            ));
        }
    }

    async fn new_identity(&self, console: &mut dyn Console, name: Option<&str>) -> Done {
        let id = self
            .messenger
            .create_identity(name.filter(|name| !name.is_empty()))
            .await
            .map_err(|error| fail(console, command_error(error)))?;
        let identities = self.messenger.identities();
        let Some((identity, n)) = identities
            .into_iter()
            .zip(1_usize..)
            .find(|(summary, _)| summary.identity == id)
        else {
            return Err(fail(console, Failure::NoSuchIdentity));
        };
        console.say(&format!(
            "Made identity {n}, {}, fingerprint {}.",
            identity_name(&identity),
            identity.fingerprint
        ));
        let done = self.sheet(console, n, &identity, Purpose::Created).await;
        self.next(
            console,
            "Give your card to the people you talk to:",
            &format!("identity card {n}"),
        );
        done
    }

    fn show_identity(&self, console: &mut dyn Console, n: usize) -> Done {
        let identity = self.identity(console, n)?;
        console.say(&identity_name(&identity));
        console.say("Fingerprint, to compare in person or by phone:");
        for line in groups(&identity.full_fingerprint) {
            console.say(&format!("    {line}"));
        }
        console.say(&format!("Short form: {}", identity.fingerprint));
        if identity.standing != IdentityStanding::Ended {
            console.say(&format!("Connection code: {}", identity.connection_code));
            console.say(words::CONNECTION_CODE);
        }
        console.say(&format!(
            "Recovery sheet: {}",
            words::recovery(
                identity_standing(identity.standing),
                recovery(identity.recovery)
            )
        ));
        match identity.key_changes {
            0 => {}
            1 => console.say("It moved to new keys once."),
            moves => console.say(&format!("It moved to new keys {moves} times.")),
        }
        if identity.conflict {
            console.say(words::FINISH_OWN_CONFLICT);
        }
        self.recovery_lines(console, n, &identity);
        recovery::backup_lines(console, &identity);
        Ok(())
    }

    async fn card(&self, console: &mut dyn Console, n: usize) -> Done {
        let identity = self.identity(console, n)?;
        // The card shows the new state of a recovery: asked first, while
        // that is due (`docs/STAGE4_1_RECOVERY.md` section 4.3).
        let card = match self.messenger.own_card(&identity.identity) {
            Err(CommandError::ConfirmationDue) => {
                self.confirm_first(console, &identity).await?;
                self.messenger.own_card(&identity.identity)
            }
            other => other,
        }
        .map_err(|error| fail(console, command_error(error)))?;
        console.say(&card);
        console.say(
            "This is your card: give it to the people you want to talk to. It is not your \
             recovery sheet. Whoever adds it should compare your fingerprint with you, in person \
             or by phone.",
        );
        Ok(())
    }

    /// The recovery sheet of `identity` (number `n`): shown and checked,
    /// left for later, or declined (`docs/IDENTITY_LIFECYCLE.md` section
    /// 5.2). Nothing is decided without the user typing it.
    async fn sheet(
        &self,
        console: &mut dyn Console,
        n: usize,
        identity: &IdentitySummary,
        purpose: Purpose,
    ) -> Done {
        match identity.recovery {
            Recovery::Waiting => {}
            Recovery::WaitingElsewhere => {
                console.say("This device no longer holds the sheet: type its code to check it.");
                return self
                    .check(console, n, identity, purpose)
                    .await
                    .map_err(|_| Said);
            }
            _ => {
                console.say(&format!(
                    "Recovery sheet: {}",
                    words::recovery(
                        identity_standing(identity.standing),
                        recovery(identity.recovery)
                    )
                ));
                return Ok(());
            }
        }
        console.say(purpose.opening());
        if purpose == Purpose::Recovered && identity.undoable {
            console.say(words::SHEET_MAY_STOP);
        }
        for line in [
            words::SHEET_SECRET,
            words::SHEET_KEEP_APART,
            words::SHEET_NO_PHOTO,
            words::SHEET_NEEDS_BACKUP,
        ] {
            console.say(&format!("- {line}"));
        }
        console.say(words::SHEET_LATER);
        loop {
            // No answer is taken for another: declining is typed in full.
            match console
                .ask("Type show to see the sheet now, later to be reminded, or decline: ")
                .as_deref()
            {
                Some("show") => break,
                Some("decline") => return self.decline(console, n, identity).await,
                Some("later") | None => return self.later(console, n),
                Some(_) => console.say("Type show, later or decline."),
            }
        }
        loop {
            self.show_sheet(console, identity)?;
            match self.check(console, n, identity, purpose).await {
                Err(Shown::Again) => continue,
                Err(Shown::Said) => return Err(Said),
                Ok(()) => return Ok(()),
            }
        }
    }

    fn later(&self, console: &mut dyn Console, n: usize) -> Done {
        self.next(
            console,
            "The sheet waits on this device until you check it. To see it again:",
            &format!("identity sheet {n}"),
        );
        Ok(())
    }

    fn show_sheet(&self, console: &mut dyn Console, identity: &IdentitySummary) -> Done {
        let sheet = self
            .messenger
            .kit_sheet(&identity.identity)
            .map_err(|error| fail(console, sheet_error(error)))?;
        console.say("");
        console.say("YOUR RECOVERY SHEET");
        console.say(&format!("Secret. {}", words::SHEET_NOT_A_CARD));
        console.say(&format!("Identity: {}", identity_name(identity)));
        console.say(&format!("Fingerprint: {}", identity.fingerprint));
        console.say(&format!("Sheet: number {}", sheet.number));
        console.say("Recovery code:");
        for line in present::code_lines(&sheet.code).lines() {
            console.say(&format!("    {line}"));
        }
        console.say(words::SHEET_WRITE);
        for line in [
            words::SHEET_SECRET,
            words::SHEET_KEEP_APART,
            words::SHEET_NO_PHOTO,
        ] {
            console.say(&format!("- {line}"));
        }
        drop(sheet);
        let _ = console.ask("Press Enter once it is written down; the screen is then cleared.");
        console.clear();
        Ok(())
    }

    /// Asks for the code of the sheet and checks it.
    async fn check(
        &self,
        console: &mut dyn Console,
        n: usize,
        identity: &IdentitySummary,
        purpose: Purpose,
    ) -> Result<(), Shown> {
        let shown = identity.recovery == Recovery::Waiting;
        loop {
            console.say(words::SHEET_CHECK);
            let code = secret(console, "Recovery code: ")?;
            if code.trim().is_empty() {
                // Left for later, as the user chose.
                return Ok(self.later(console, n)?);
            }
            match self.messenger.confirm_kit(&identity.identity, &code).await {
                Ok(()) => {
                    console.say(words::SHEET_CHECKED);
                    if purpose == Purpose::Recovered && identity.undoable {
                        // The recovery can still be undone: the sheet used
                        // never works again, and any other one may yet be
                        // needed (`docs/STAGE4_1_RECOVERY.md` section 4.6).
                        console.say(&words::sheet_used(identity.key_changes));
                        console.say(words::SHEET_KEEP_OTHERS);
                        console.say(words::SHEET_MAY_STOP);
                    } else if matches!(purpose, Purpose::Moved | Purpose::Recovered) {
                        console.say(words::SHEET_DESTROY_OLD);
                    }
                    console.say(words::SHEET_KEEP);
                    self.next(console, "To make a backup:", "profile backup <new file>");
                    return Ok(());
                }
                Err(SheetError::Mistyped) => {
                    console.say(Failure::SheetMistyped.message());
                    let prompt = if shown {
                        "Type again to type it again, show to see the sheet again, or later: "
                    } else {
                        "Type again to type it again, or later: "
                    };
                    match console.ask(prompt).as_deref() {
                        Some("again") => {}
                        Some("show") if shown => return Err(Shown::Again),
                        _ => return Ok(self.later(console, n)?),
                    }
                }
                Err(error) => return Err(fail(console, sheet_error(error)).into()),
            }
        }
    }

    async fn decline(
        &self,
        console: &mut dyn Console,
        n: usize,
        identity: &IdentitySummary,
    ) -> Done {
        console.say(words::SHEET_DECLINE);
        let answer =
            console.ask("Type decline to decline the sheet, or anything else to keep it: ");
        if answer.as_deref() != Some("decline") {
            return self.later(console, n);
        }
        self.messenger
            .decline_kit(&identity.identity)
            .await
            .map_err(|error| fail(console, sheet_error(error)))?;
        console.say("Declined. Monolith erased the sheet from this device.");
        Ok(())
    }

    /// Moves identity `n` to new keys (`docs/IDENTITY_LIFECYCLE.md`
    /// section 6.1), then shows its new sheet.
    async fn move_keys(&self, console: &mut dyn Console, n: usize) -> Done {
        let identity = self.identity(console, n)?;
        waits_for_change(console, &identity)?;
        console.say(words::MOVE);
        for line in [words::MOVE_CONTACTS, words::MOVE_NEEDS] {
            console.say(&format!("- {line}"));
        }
        if console
            .ask("Type move to go on, or anything else to stop: ")
            .as_deref()
            != Some("move")
        {
            return Ok(());
        }
        console.say(words::MOVE_ENTER);
        let code = secret(console, "Recovery code: ")?;
        self.messenger
            .rotate(&identity.identity, &code)
            .await
            .map_err(|error| fail(console, sheet_error(error)))?;
        drop(code);
        console.say("Moved to new keys.");
        let identity = self.again(console, &identity)?;
        self.sheet(console, n, &identity, Purpose::Moved).await
    }

    /// Ends identity `n` for good (`docs/IDENTITY_LIFECYCLE.md` section 8).
    async fn end(&self, console: &mut dyn Console, n: usize) -> Done {
        let identity = self.identity(console, n)?;
        waits_for_change(console, &identity)?;
        console.say(words::END);
        for line in [words::END_COPIES, words::END_DELETE, words::END_REMOVE] {
            console.say(&format!("- {line}"));
        }
        if console
            .ask("Type end to end this identity for good, or anything else to stop: ")
            .as_deref()
            != Some("end")
        {
            return Ok(());
        }
        console.say(words::END_ENTER);
        let code = secret(console, "Recovery code: ")?;
        self.messenger
            .abandon(&identity.identity, &code)
            .await
            .map_err(|error| fail(console, sheet_error(error)))?;
        console.say("This identity is ended. Its contacts are told the next time they connect.");
        Ok(())
    }

    /// Finishes the recovery of restored identity `n`
    /// (`docs/IDENTITY_LIFECYCLE.md` sections 6.2 and 6.3): asks the
    /// contacts, waits `wait` seconds for them, says what they showed, and
    /// takes the newest sheet.
    async fn recover(&self, console: &mut dyn Console, n: usize, wait: u64) -> Done {
        let identity = self.identity(console, n)?;
        if identity.standing != IdentityStanding::Restoring {
            // Recovered already, or never restored: where it stands.
            if self.recovery_lines(console, n, &identity) {
                return Ok(());
            }
            console.say(
                "This identity was not restored from a backup: there is no recovery to finish.",
            );
            return Err(Said);
        }
        if identity.restore == api::RestoreState::Undone {
            self.recovery_lines(console, n, &identity);
        }
        console.say(words::FINISH);
        console.say(words::FINISH_CONTACTS);
        let asked = self
            .messenger
            .ask_contacts(&identity.identity)
            .map_err(|error| fail(console, command_error(error)))?;
        console.say(&match asked {
            0 => "No contact could be asked.".to_owned(),
            1 => "1 contact was asked.".to_owned(),
            n => format!("{n} contacts were asked."),
        });
        if wait > 0 {
            console.say(&format!("Waiting {wait} seconds for them to answer..."));
        }
        let mut said = Vec::new();
        for second in 0..=wait {
            if second > 0 {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            let progress = self
                .messenger
                .restore_progress(&identity.identity)
                .map_err(|error| fail(console, command_error(error)))?;
            for reached in &progress.reached {
                let line = words::reached(
                    &self.reached_name(&identity, reached),
                    reached.count.saturating_sub(1),
                );
                if !said.contains(&line) {
                    console.say(&format!("- {line}"));
                    said.push(line);
                }
            }
        }
        if let Some(evidence) = self
            .messenger
            .own_conflict(&identity.identity)
            .ok()
            .flatten()
        {
            console.say(words::FINISH_OWN_CONFLICT);
            evidence_lines(
                console,
                evidence.sequence,
                evidence.held.as_deref(),
                &evidence.other,
            );
            return Err(Said);
        }
        let progress = self
            .messenger
            .restore_progress(&identity.identity)
            .map_err(|error| fail(console, command_error(error)))?;
        // No contact has to be reached first: if the backup holds the
        // last move, the newest sheet finishes the recovery on this device
        // (`docs/STAGE4_1_RECOVERY.md` section 4.1, T4).
        if progress.reached.is_empty() {
            console.say(words::FINISH_NO_CONTACT);
        }
        console.say(&words::sheet_to_use(words::lowest_sheet(
            progress.held.saturating_sub(1),
            progress
                .reached
                .iter()
                .map(|reached| reached.count.saturating_sub(1)),
        )));
        console.say(words::FINISH_NEWEST);
        if console
            .ask("Type newest if it is the newest recovery sheet you have: ")
            .as_deref()
            != Some("newest")
        {
            return Err(Said);
        }
        let code = secret(console, "Recovery code: ")?;
        if let Err(error) = self
            .messenger
            .finish_restoring(&identity.identity, &code)
            .await
        {
            return Err(fail(
                console,
                finish_failure(self.messenger, &identity, error),
            ));
        }
        drop(code);
        console.say("Recovered.");
        let identity = self.again(console, &identity)?;
        let done = self.sheet(console, n, &identity, Purpose::Recovered).await;
        let identity = self.again(console, &identity)?;
        self.recovery_lines(console, n, &identity);
        done
    }

    /// The name of a contact that showed a restoring identity its log.
    fn reached_name(
        &self,
        identity: &IdentitySummary,
        reached: &monolith_runtime::api::Reached,
    ) -> String {
        reached
            .contact
            .and_then(|contact| {
                self.messenger
                    .contacts(&identity.identity)
                    .ok()?
                    .into_iter()
                    .find(|summary| summary.contact == contact)
            })
            .map_or_else(
                || reached.fingerprint.clone(),
                |contact| contact_name(&contact),
            )
    }

    fn contacts(&self, console: &mut dyn Console, n: usize) -> Done {
        let identity = self.identity(console, n)?;
        let contacts = self
            .messenger
            .contacts(&identity.identity)
            .map_err(|error| fail(console, command_error(error)))?;
        if contacts.is_empty() {
            self.next(
                console,
                "No contact yet. Add one from their card with:",
                &format!("contact add {n}"),
            );
        }
        for (contact, c) in contacts.iter().zip(1_usize..) {
            console.say(&format!("{c}  {}", contact_name(contact)));
            console.say(&format!("   Fingerprint: {}", contact.fingerprint));
            console.say(&format!("   {}", contact_state(contact)));
            if contact.connection_change.is_some() {
                console.say(&format!(
                    "   New connection keys wait for your confirmation: contact keys {n} {c}"
                ));
            }
        }
        Ok(())
    }

    async fn add_contact(&self, console: &mut dyn Console, n: usize, card: &str) -> Done {
        let identity = self.identity(console, n)?;
        // A contact added is shown the new state of a recovery: asked
        // first, while that is due (`docs/STAGE4_1_RECOVERY.md` section
        // 4.3).
        let added = match self.messenger.add_contact(&identity.identity, card).await {
            Err(CommandError::ConfirmationDue) => {
                self.confirm_first(console, &identity).await?;
                self.messenger.add_contact(&identity.identity, card).await
            }
            other => other,
        }
        .map_err(|error| fail(console, command_error(error)))?;
        let contacts = self
            .messenger
            .contacts(&identity.identity)
            .map_err(|error| fail(console, command_error(error)))?;
        let Some((contact, c)) = contacts
            .iter()
            .zip(1_usize..)
            .find(|(contact, _)| contact.contact == added.contact)
        else {
            return Err(fail(console, Failure::NoSuchContact));
        };
        console.say(&format!("Added contact {c}, {}.", contact_name(contact)));
        console.say(
            "A card does not prove who gave it. Compare this fingerprint with the one they read \
             to you, in person or by phone:",
        );
        for line in groups(&contact.full_fingerprint) {
            console.say(&format!("    {line}"));
        }
        self.next(
            console,
            "If every group is the same, mark them verified:",
            &format!("contact verify {n} {c}"),
        );
        Ok(())
    }

    fn show_contact(&self, console: &mut dyn Console, n: usize, c: usize) -> Done {
        let (identity, contact) = self.contact(console, n, c)?;
        console.say(&contact_name(&contact));
        console.say("Fingerprint, to compare in person or by phone:");
        for line in groups(&contact.full_fingerprint) {
            console.say(&format!("    {line}"));
        }
        console.say(&format!("Short form: {}", contact.fingerprint));
        console.say(&contact_state(&contact));
        match contact.standing {
            Standing::Conflict => {
                console.say(&format!("- {}", words::CONFLICT_BLOCKED));
                console.say(&format!("- {}", words::CONFLICT_TALK));
                match self
                    .messenger
                    .conflict(&identity.identity, &contact.contact)
                {
                    Ok(Some(evidence)) => evidence_lines(
                        console,
                        evidence.sequence,
                        evidence.held.as_deref(),
                        &evidence.other,
                    ),
                    Ok(None) => {}
                    Err(error) => return Err(fail(console, command_error(error))),
                }
            }
            Standing::NotKept(Room::Contact) => console.say(words::NOT_KEPT_CONTACT),
            Standing::NotKept(Room::Profile) => console.say(words::NOT_KEPT_PROFILE),
            _ => {}
        }
        if contact.connection_change.is_some() {
            console.say(&format!(
                "{}{}",
                contact_name(&contact),
                words::NEW_KEYS_NOTICE
            ));
            self.next(
                console,
                "Review them, and confirm them:",
                &format!("contact keys {n} {c}"),
            );
        }
        Ok(())
    }

    /// The new connection keys of contact `c` of identity `n`, shown, and
    /// confirmed only if `confirm` is typed (`docs/PROTOCOL.md` section
    /// 11.4, rule 5). Anything else, an empty line or the end of the input
    /// leaves them waiting. Exactly the keys shown are confirmed: if others
    /// arrived meanwhile, nothing is.
    async fn keys(&self, console: &mut dyn Console, n: usize, c: usize) -> Done {
        let (identity, contact) = self.contact(console, n, c)?;
        let Some(shown) = contact.connection_change.clone() else {
            console.say("No new connection keys of this contact wait for your confirmation.");
            return Ok(());
        };
        console.say(&format!("{}{}", contact_name(&contact), words::NEW_KEYS));
        console.say(words::NEW_KEYS_WHY);
        console.say(words::NEW_KEYS_CHECK);
        console.say(&format!("    {}", shown.code));
        if shown.from_card {
            console.say(&format!("- {}", words::NEW_KEYS_FROM_CARD));
        }
        if shown.new_address {
            console.say(&format!("- {}", words::NEW_KEYS_NEW_ADDRESS));
        }
        console.say(&format!("- {}", words::NEW_KEYS_MEANWHILE));
        if console
            .ask(
                "Type confirm if these are the new keys of your contact, or anything else to \
                 leave them waiting: ",
            )
            .as_deref()
            != Some("confirm")
        {
            console
                .say("Not confirmed. The new keys keep waiting, and so does everything you send.");
            return Ok(());
        }
        self.messenger
            .confirm_connection_change(&identity.identity, &contact.contact, &shown)
            .await
            .map_err(|error| fail(console, command_error(error)))?;
        console.say(words::NEW_KEYS_DONE);
        Ok(())
    }

    async fn verify(&self, console: &mut dyn Console, n: usize, c: usize, verified: bool) -> Done {
        let (identity, contact) = self.contact(console, n, c)?;
        if verified {
            console.say(
                "Compare this fingerprint with the one they read to you, in person or by phone:",
            );
            for line in groups(&contact.full_fingerprint) {
                console.say(&format!("    {line}"));
            }
            if console
                .ask("Type same if every group is the same: ")
                .as_deref()
                != Some("same")
            {
                console.say("Not marked as verified.");
                return Ok(());
            }
        }
        self.messenger
            .set_contact_verified(&identity.identity, &contact.contact, verified)
            .await
            .map_err(|error| fail(console, command_error(error)))?;
        console.say(if verified {
            "Marked as verified."
        } else {
            "Marked as not verified."
        });
        Ok(())
    }

    /// Deletes identity `n` from this device, told apart from ending it.
    async fn delete_identity(&self, console: &mut dyn Console, n: usize) -> Done {
        let identity = self.identity(console, n)?;
        console.say(&format!(
            "{}{}",
            identity_name(&identity),
            words::DELETE_IDENTITY
        ));
        if identity.standing == IdentityStanding::Active && identity.recovery != Recovery::Declined
        {
            self.next(
                console,
                "To tell your contacts that it is over, end it instead:",
                &format!("identity end {n}"),
            );
        }
        if console
            .ask("Type delete to go on, or anything else to stop: ")
            .as_deref()
            != Some("delete")
        {
            return Ok(());
        }
        self.messenger
            .delete_identity(&identity.identity)
            .await
            .map_err(|error| fail(console, command_error(error)))?;
        console.say("Deleted from this device.");
        Ok(())
    }

    async fn remove(&self, console: &mut dyn Console, n: usize, c: usize, block: bool) -> Done {
        let (identity, contact) = self.contact(console, n, c)?;
        let name = contact_name(&contact);
        let (said, word) = if block {
            (
                format!(
                    "{name} will not be able to reach you. Messages not yet delivered to them will \
                     not be sent. {STAYS}"
                ),
                "block",
            )
        } else {
            (
                format!(
                    "{name} is removed from your contacts. Messages not yet delivered to them will \
                     not be sent. {STAYS} To talk again, add their card again; ask them for it if \
                     you no longer have it."
                ),
                "remove",
            )
        };
        console.say(&said);
        if contact.waiting {
            // What Monolith keeps of a contact that waits in a recovery on
            // this device (`docs/STAGE4_1_RECOVERY.md` section 11.2).
            let others = self
                .messenger
                .contacts(&identity.identity)
                .map_err(|error| fail(console, command_error(error)))?
                .iter()
                .filter(|other| other.waiting && other.contact != contact.contact)
                .count();
            console.say(if others > 0 {
                words::REMOVE_WAITING
            } else {
                words::REMOVE_LAST_WAITING
            });
        }
        if console
            .ask(&format!("Type {word} to go on, or anything else to stop: "))
            .as_deref()
            != Some(word)
        {
            return Ok(());
        }
        let result = if block {
            self.messenger
                .block_contact(&identity.identity, &contact.contact)
                .await
        } else {
            self.messenger
                .delete_contact(&identity.identity, &contact.contact)
                .await
        };
        result.map_err(|error| fail(console, command_error(error)))?;
        console.say(if block { "Blocked." } else { "Removed." });
        Ok(())
    }
}

/// What the desktop says of the conversation of a contact once removed.
const STAYS: &str = "Your conversation stays on this device as \"Former contact\" and the start \
                     of their fingerprint, until you delete it.";

/// How a sheet flow ended.
enum Shown {
    /// The user asked to see the sheet again.
    Again,
    /// A failure was said.
    Said,
}

impl From<Said> for Shown {
    fn from(_: Said) -> Self {
        Self::Said
    }
}

/// The two events behind a conflict.
fn evidence_lines(console: &mut dyn Console, sequence: u64, held: Option<&str>, other: &str) {
    console.say(&format!("At move to new keys number {sequence}"));
    if let Some(held) = held {
        console.say("The version Monolith had:");
        console.say(&format!("    {held}"));
    }
    console.say("The other version:");
    console.say(&format!("    {other}"));
}

/// What needs the user about `identity`, if anything.
fn attention(identity: &IdentitySummary) -> Option<&'static str> {
    if identity.conflict {
        return Some(words::FINISH_OWN_CONFLICT);
    }
    match (identity.standing, identity.recovery) {
        (IdentityStanding::Ended, _) => Some("You ended this identity."),
        (IdentityStanding::Restoring, _) => Some(words::recovery(
            monolith_ui_model::IdentityStanding::Restoring,
            monolith_ui_model::Recovery::WaitingElsewhere,
        )),
        (_, Recovery::Waiting) => Some(words::SHEET_WAITING),
        (_, Recovery::WaitingElsewhere) => Some(words::recovery(
            monolith_ui_model::IdentityStanding::Active,
            monolith_ui_model::Recovery::WaitingElsewhere,
        )),
        _ => None,
    }
}

/// The name of an identity: its label, or the start of its fingerprint,
/// as the desktop names it.
fn identity_name(identity: &IdentitySummary) -> String {
    match identity.label.as_deref().filter(|label| !label.is_empty()) {
        Some(label) => shown(label),
        None => format!("Identity {}", present::first_group(&identity.fingerprint)),
    }
}

/// The name of a contact: its alias, or the start of its fingerprint.
fn contact_name(contact: &ContactSummary) -> String {
    match contact.alias.as_deref().filter(|alias| !alias.is_empty()) {
        Some(alias) => shown(alias),
        None => present::fallback_contact_name(&contact.fingerprint),
    }
}

/// A contact's state in a line: never a colour, always words.
fn contact_state(contact: &ContactSummary) -> String {
    let verified = if !contact.accepted {
        "Waiting for them to accept."
    } else if contact.verified {
        "Verified."
    } else {
        "Not verified."
    };
    match words::contact_standing(contact_standing(contact.standing), contact.key_changes) {
        Some(more) => format!("{verified} {more}"),
        None => verified.to_owned(),
    }
}

/// A fingerprint in its full form, five groups a line.
fn groups(fingerprint: &str) -> Vec<String> {
    fingerprint
        .split_whitespace()
        .collect::<Vec<_>>()
        .chunks(5)
        .map(|line| line.join(" "))
        .collect()
}

/// Text the user or a peer chose, made safe to write to a terminal: a
/// control character or a mark that reorders text is written escaped.
fn shown(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control()
                || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            {
                c.escape_unicode().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

const fn identity_standing(standing: IdentityStanding) -> monolith_ui_model::IdentityStanding {
    match standing {
        IdentityStanding::Active => monolith_ui_model::IdentityStanding::Active,
        IdentityStanding::Restoring => monolith_ui_model::IdentityStanding::Restoring,
        IdentityStanding::Ended => monolith_ui_model::IdentityStanding::Ended,
    }
}

const fn recovery(recovery: Recovery) -> monolith_ui_model::Recovery {
    match recovery {
        Recovery::Waiting => monolith_ui_model::Recovery::Waiting,
        Recovery::WaitingElsewhere => monolith_ui_model::Recovery::WaitingElsewhere,
        Recovery::Confirmed => monolith_ui_model::Recovery::Confirmed,
        Recovery::Declined => monolith_ui_model::Recovery::Declined,
    }
}

const fn contact_standing(standing: Standing) -> monolith_ui_model::ContactStanding {
    match standing {
        Standing::Active => monolith_ui_model::ContactStanding::Active,
        Standing::Conflict => monolith_ui_model::ContactStanding::Conflict,
        Standing::Ended => monolith_ui_model::ContactStanding::Ended,
        Standing::NotKept(Room::Contact) => {
            monolith_ui_model::ContactStanding::NotKept(monolith_ui_model::Room::Contact)
        }
        Standing::NotKept(Room::Profile) => {
            monolith_ui_model::ContactStanding::NotKept(monolith_ui_model::Room::Profile)
        }
    }
}

/// As the desktop says a profile that did not open
/// (`monolith-desktop/src/convert.rs`).
const fn open_error(error: OpenError) -> Failure {
    match error {
        OpenError::AuthenticationFailed => Failure::WrongPassphrase,
        OpenError::BadPassphrase => Failure::UnusablePassphrase,
        OpenError::Locked => Failure::InUse,
        OpenError::Permissions => Failure::UnsafePermissions,
        OpenError::RecoveryNeeded => Failure::RecoveryNeeded,
        OpenError::Invalid => Failure::Damaged,
        OpenError::Newer => Failure::NewerProfile,
        OpenError::ClassicalProfile => Failure::EarlierProfile,
        OpenError::Io => Failure::Disk,
        _ => Failure::Unexpected,
    }
}

const fn restore_error(error: OpenError) -> Failure {
    match error {
        OpenError::AuthenticationFailed | OpenError::Invalid => Failure::BackupDoesNotOpen,
        OpenError::ClassicalProfile => Failure::EarlierBackup,
        OpenError::Exists => Failure::ProfileExists,
        other => open_error(other),
    }
}

const fn backup_error(error: BackupError) -> Failure {
    match error {
        BackupError::NoProfile => Failure::NoProfileToBackUp,
        BackupError::Exists => Failure::FileExists,
        BackupError::Refused => Failure::SavePlaceRefused,
        BackupError::Full | BackupError::Io => Failure::Disk,
        BackupError::ShuttingDown => Failure::ShuttingDown,
        _ => Failure::Unexpected,
    }
}

const fn sheet_error(error: SheetError) -> Failure {
    match error {
        SheetError::UnknownIdentity => Failure::NoSuchIdentity,
        SheetError::Mistyped => Failure::SheetMistyped,
        SheetError::NotCurrent => Failure::SheetNotCurrent,
        SheetError::Used => Failure::SheetUsed,
        SheetError::NotNow => Failure::NotNow,
        SheetError::Full => Failure::ProfileFull,
        SheetError::Storage => Failure::Storage,
        SheetError::ShuttingDown => Failure::ShuttingDown,
        _ => Failure::Unexpected,
    }
}

/// Why the end of a restore was refused, as the desktop says it.
fn finish_failure<B: TorBackend + 'static>(
    messenger: &Messenger<B>,
    identity: &IdentitySummary,
    error: SheetError,
) -> Failure {
    match error {
        SheetError::NotCurrent => Failure::SheetAhead,
        SheetError::NotNow => {
            if messenger
                .own_conflict(&identity.identity)
                .ok()
                .flatten()
                .is_some()
            {
                Failure::OwnConflict
            } else {
                Failure::NotNow
            }
        }
        other => sheet_error(other),
    }
}

const fn command_error(error: CommandError) -> Failure {
    match error {
        CommandError::UnknownIdentity => Failure::NoSuchIdentity,
        CommandError::UnknownContact => Failure::NoSuchContact,
        CommandError::InvalidCard => Failure::InvalidCard,
        CommandError::InvalidText => Failure::InvalidText,
        CommandError::Full => Failure::Full,
        CommandError::Blocked => Failure::Blocked,
        CommandError::OwnIdentity => Failure::OwnCard,
        CommandError::Tor => Failure::Tor,
        CommandError::Storage => Failure::Storage,
        CommandError::ShuttingDown => Failure::ShuttingDown,
        CommandError::ContactEnded => Failure::ContactEndedCard,
        CommandError::NotNow => Failure::NotNow,
        CommandError::ConfirmationDue => Failure::ConfirmationDue,
        CommandError::NotTheChangeShown => Failure::NotTheChangeShown,
        _ => Failure::Unexpected,
    }
}

/// Refuses, saying why and what ends it, while a change of the connection
/// keys of `identity` is under way: a move to new keys and the end of the
/// identity wait for it (P-2). The sheet is not asked for.
fn waits_for_change(console: &mut dyn Console, identity: &IdentitySummary) -> Done {
    if identity.standing != IdentityStanding::Active || identity.key_change == api::KeyChange::None
    {
        return Ok(());
    }
    let telling = matches!(
        identity.restore,
        api::RestoreState::Recovered | api::RestoreState::Telling
    );
    console.say(words::not_while_changing(telling));
    Err(Said)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::collections::VecDeque;

    use monolith_tor::{MockNetwork, MockTorBackend};

    use super::*;

    const PASSPHRASE: &str = "correct horse battery";

    /// Typed instead of a secret: the code of the sheet shown last, in
    /// small letters and with dashes, which do not matter.
    const SHOWN_CODE: &str = "<the code shown>";

    /// A user who types what the test says, and what was said to them.
    #[derive(Default)]
    struct Script {
        answers: VecDeque<&'static str>,
        secrets: VecDeque<String>,
        said: Vec<String>,
        cleared: usize,
    }

    impl Script {
        fn new(answers: &[&'static str], secrets: &[&str]) -> Self {
            Self {
                answers: answers.iter().copied().collect(),
                secrets: secrets.iter().map(|secret| (*secret).to_owned()).collect(),
                ..Self::default()
            }
        }

        /// The code of the sheet shown last, as it was shown.
        fn shown_code(&self) -> Option<String> {
            let at = self
                .said
                .iter()
                .rposition(|line| line == "Recovery code:")?;
            Some(
                self.said[at.saturating_add(1)..]
                    .iter()
                    .take_while(|line| line.starts_with("    "))
                    .map(|line| line.trim())
                    .collect::<Vec<_>>()
                    .join(" "),
            )
        }

        fn all(&self) -> String {
            self.said.join("\n")
        }

        fn says(&self, part: &str) -> bool {
            self.said.iter().any(|line| line.contains(part))
        }
    }

    impl Console for Script {
        fn say(&mut self, line: &str) {
            self.said.push(line.to_owned());
        }

        fn ask(&mut self, prompt: &str) -> Option<String> {
            self.said.push(prompt.to_owned());
            self.answers.pop_front().map(str::to_owned)
        }

        fn secret(&mut self, prompt: &str) -> Result<Zeroizing<String>, SecretError> {
            self.said.push(prompt.to_owned());
            let secret = self.secrets.pop_front().ok_or(SecretError::Ended)?;
            if secret == SHOWN_CODE {
                let code = self.shown_code().expect("no sheet was shown");
                return Ok(Zeroizing::new(code.to_lowercase().replace(' ', "-")));
            }
            Ok(Zeroizing::new(secret))
        }

        fn clear(&mut self) {
            self.cleared = self.cleared.saturating_add(1);
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("monolith-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    /// Runs `words` as the user command they name, on the profile in
    /// `dir`, on `network`.
    fn run_on(network: &MockNetwork, dir: &Path, words: &[&str], script: &mut Script) -> Done {
        let order = parse(words).expect("not a user command");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let network = network.clone();
        runtime.block_on(run(script, dir, order, move || -> MockTorBackend {
            network.backend()
        }))
    }

    /// A profile in `dir` with one identity, "Personal", whose sheet was
    /// shown and checked. Returns the code of that sheet.
    fn profile_with_checked_sheet(network: &MockNetwork, dir: &Path) -> String {
        let mut script = Script::new(&[], &[PASSPHRASE, PASSPHRASE]);
        run_on(network, dir, &["profile", "create"], &mut script).unwrap();
        let mut script = Script::new(&["show", ""], &[PASSPHRASE, SHOWN_CODE]);
        run_on(network, dir, &["identity", "new", "Personal"], &mut script).unwrap();
        assert!(script.says(words::SHEET_CHECKED), "{}", script.all());
        script.shown_code().unwrap()
    }

    #[test]
    fn a_new_identity_shows_its_sheet_and_checks_the_code_typed_back() {
        let network = MockNetwork::new();
        let dir = scratch("new");
        let mut script = Script::new(&[], &[PASSPHRASE, PASSPHRASE]);
        run_on(&network, &dir, &["profile", "create"], &mut script).unwrap();
        assert!(script.says("Without it nothing can be recovered"));

        let mut script = Script::new(&["show", ""], &[PASSPHRASE, SHOWN_CODE]);
        run_on(
            &network,
            &dir,
            &["identity", "new", "Personal"],
            &mut script,
        )
        .unwrap();
        // The steps of the desktop, in its words: what the sheet is before
        // it is shown, the sheet, the check, then the backup.
        let all = script.all();
        let order = [
            words::SHEET_CREATED,
            "YOUR RECOVERY SHEET",
            words::SHEET_NOT_A_CARD,
            "Sheet: number 1",
            words::SHEET_WRITE,
            words::SHEET_CHECK,
            words::SHEET_CHECKED,
            words::SHEET_KEEP,
            "profile backup <new file>",
            "identity card 1",
        ];
        let mut from = 0;
        for part in order {
            let at = all[from..]
                .find(part)
                .unwrap_or_else(|| panic!("{part:?} in {all}"));
            from += at + part.len();
        }
        // Shown once, then the screen was cleared.
        let code = script.shown_code().unwrap();
        assert_eq!(code.replace(' ', "").len(), 58, "{code}");
        let first_line = code.split(' ').take(5).collect::<Vec<_>>().join(" ");
        assert_eq!(all.matches(&first_line).count(), 1, "{all}");
        assert_eq!(script.cleared, 1);
        assert!(!script.says(words::SHEET_DESTROY_OLD));

        let mut script = Script::new(&[], &[PASSPHRASE]);
        run_on(&network, &dir, &["identity", "list"], &mut script).unwrap();
        assert!(script.says("1  Personal"));
        assert!(script.says("Recovery sheet: Checked."), "{}", script.all());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_mistyped_code_is_said_and_leaves_the_sheet_waiting() {
        let network = MockNetwork::new();
        let dir = scratch("mistyped");
        let mut script = Script::new(&[], &[PASSPHRASE, PASSPHRASE]);
        run_on(&network, &dir, &["profile", "create"], &mut script).unwrap();
        let wrong = "A".repeat(58);
        let mut script = Script::new(&["show", "", "later"], &[PASSPHRASE, &wrong]);
        run_on(&network, &dir, &["identity", "new"], &mut script).unwrap();
        assert!(
            script.says(Failure::SheetMistyped.message()),
            "{}",
            script.all()
        );
        assert!(!script.says(words::SHEET_CHECKED));
        // The code typed is never said back.
        assert!(script.said.iter().all(|line| !line.contains(&wrong)));
        assert!(script.says("identity sheet 1"));

        // Typed again later, from the sheet shown again.
        let mut script = Script::new(&["show", ""], &[PASSPHRASE, SHOWN_CODE]);
        run_on(&network, &dir, &["identity", "sheet", "1"], &mut script).unwrap();
        assert!(script.says(words::SHEET_WAITING));
        assert!(script.says(words::SHEET_CHECKED), "{}", script.all());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn declining_is_typed_in_full_and_never_taken_for_another_answer() {
        let network = MockNetwork::new();
        let dir = scratch("decline");
        let mut script = Script::new(&[], &[PASSPHRASE, PASSPHRASE]);
        run_on(&network, &dir, &["profile", "create"], &mut script).unwrap();
        // An empty answer, a yes and a decline taken back decline nothing.
        let mut script = Script::new(&["", "yes", "decline", "no"], &[PASSPHRASE]);
        run_on(&network, &dir, &["identity", "new"], &mut script).unwrap();
        assert!(script.says("Type show, later or decline."));
        assert!(script.says(words::SHEET_DECLINE));
        assert!(!script.says("Declined."));
        let mut script = Script::new(&[], &[PASSPHRASE]);
        run_on(&network, &dir, &["identity", "list"], &mut script).unwrap();
        assert!(
            script.says("Recovery sheet: Not checked yet."),
            "{}",
            script.all()
        );

        let mut script = Script::new(&["decline", "decline"], &[PASSPHRASE]);
        run_on(&network, &dir, &["identity", "sheet", "1"], &mut script).unwrap();
        assert!(script.says("Declined. Monolith erased the sheet from this device."));
        let mut script = Script::new(&[], &[PASSPHRASE]);
        run_on(&network, &dir, &["identity", "list"], &mut script).unwrap();
        assert!(script.says("Recovery sheet: Declined."), "{}", script.all());
        // Nothing to move or end with any more.
        let mut script = Script::new(&["move"], &[PASSPHRASE, &"A".repeat(58)]);
        assert!(run_on(&network, &dir, &["identity", "move", "1"], &mut script).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_move_to_new_keys_takes_the_newest_sheet_and_shows_the_next() {
        let network = MockNetwork::new();
        let dir = scratch("move");
        let first = profile_with_checked_sheet(&network, &dir);

        // Stopped before the code is asked: nothing moves.
        let mut script = Script::new(&["no"], &[PASSPHRASE]);
        run_on(&network, &dir, &["identity", "move", "1"], &mut script).unwrap();
        assert!(script.says(words::MOVE));
        assert!(!script.says("Recovery code: "));

        let mut script = Script::new(&["move", "show", ""], &[PASSPHRASE, &first, SHOWN_CODE]);
        run_on(&network, &dir, &["identity", "move", "1"], &mut script).unwrap();
        let all = script.all();
        assert!(all.contains("Moved to new keys."), "{all}");
        assert!(all.contains(words::SHEET_MOVED));
        assert!(all.contains("Sheet: number 2"));
        assert!(all.contains(words::SHEET_DESTROY_OLD));

        // The first sheet signed its move: it signs nothing more.
        let mut script = Script::new(&["move"], &[PASSPHRASE, &first]);
        assert!(run_on(&network, &dir, &["identity", "move", "1"], &mut script).is_err());
        assert!(
            script.says(Failure::SheetUsed.message()),
            "{}",
            script.all()
        );
        let mut script = Script::new(&[], &[PASSPHRASE]);
        run_on(&network, &dir, &["identity", "show", "1"], &mut script).unwrap();
        assert!(
            script.says("It moved to new keys once."),
            "{}",
            script.all()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ending_an_identity_is_typed_twice_and_said_apart_from_deleting_it() {
        let network = MockNetwork::new();
        let dir = scratch("end");
        let code = profile_with_checked_sheet(&network, &dir);
        let mut script = Script::new(&["end"], &[PASSPHRASE, &code]);
        run_on(&network, &dir, &["identity", "end", "1"], &mut script).unwrap();
        for part in [
            words::END,
            words::END_COPIES,
            words::END_DELETE,
            words::END_REMOVE,
        ] {
            assert!(script.says(part), "{part}");
        }
        assert!(script.says("This identity is ended."), "{}", script.all());
        let mut script = Script::new(&[], &[PASSPHRASE]);
        run_on(&network, &dir, &["status"], &mut script).unwrap();
        assert!(script.says("You ended this identity."), "{}", script.all());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deleting_an_identity_is_typed_and_offers_to_end_it_instead() {
        let network = MockNetwork::new();
        let dir = scratch("delete");
        let _ = profile_with_checked_sheet(&network, &dir);
        // Anything but "delete" keeps it.
        let mut script = Script::new(&["yes"], &[PASSPHRASE]);
        run_on(&network, &dir, &["identity", "delete", "1"], &mut script).unwrap();
        assert!(
            script.says(&format!("Personal{}", words::DELETE_IDENTITY)),
            "{}",
            script.all()
        );
        assert!(script.says("To tell your contacts that it is over, end it instead:"));
        assert!(!script.says("Deleted from this device."));
        let mut script = Script::new(&["delete"], &[PASSPHRASE]);
        run_on(&network, &dir, &["identity", "delete", "1"], &mut script).unwrap();
        assert!(script.says("Deleted from this device."), "{}", script.all());
        let mut script = Script::new(&[], &[PASSPHRASE]);
        assert!(run_on(&network, &dir, &["identity", "show", "1"], &mut script).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_backup_restores_a_profile_whose_identities_wait_for_their_recovery() {
        let network = MockNetwork::new();
        let dir = scratch("backup");
        let _ = profile_with_checked_sheet(&network, &dir);
        let place = scratch("backup-file");
        std::fs::create_dir_all(&place).unwrap();
        let file = place.join("monolith-profile.backup");
        let file_arg = file.to_str().unwrap();
        let mut script = Script::new(&[], &[PASSPHRASE]);
        run_on(
            &network,
            &dir,
            &["profile", "backup", file_arg],
            &mut script,
        )
        .unwrap();
        assert!(script.says(words::BACKUP));
        assert!(script.says("Backup saved."), "{}", script.all());
        // Never over a file.
        let mut script = Script::new(&[], &[PASSPHRASE]);
        assert!(
            run_on(
                &network,
                &dir,
                &["profile", "backup", file_arg],
                &mut script
            )
            .is_err()
        );
        assert!(script.says(Failure::FileExists.message()));

        let restored = scratch("restored");
        let mut script = Script::new(&[], &["not the passphrase"]);
        assert!(
            run_on(
                &network,
                &restored,
                &["profile", "restore", file_arg],
                &mut script
            )
            .is_err()
        );
        assert!(
            script.says(Failure::BackupDoesNotOpen.message()),
            "{}",
            script.all()
        );
        let mut script = Script::new(&[], &[PASSPHRASE]);
        run_on(
            &network,
            &restored,
            &["profile", "restore", file_arg],
            &mut script,
        )
        .unwrap();
        assert!(script.says(words::RESTORE));
        assert!(
            script
                .says("Personal still uses the keys of the backup until you finish its recovery:"),
            "{}",
            script.all()
        );

        // No contact to show the identity its history: the device can
        // finish on its own, once the user says the sheet is the newest.
        let mut script = Script::new(&[], &[PASSPHRASE]);
        let words = ["identity", "recover", "1", "--wait", "0"];
        assert!(run_on(&network, &restored, &words, &mut script).is_err());
        assert!(script.says(words::FINISH));
        assert!(script.says("No contact could be asked."));
        assert!(script.says(words::FINISH_NO_CONTACT), "{}", script.all());
        assert!(!script.says("Recovery code: "));
        for dir in [dir, place, restored] {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// The card of identity 1 of the profile in `dir`.
    fn card_of(network: &MockNetwork, dir: &Path) -> &'static str {
        let mut script = Script::new(&[], &[PASSPHRASE]);
        run_on(network, dir, &["identity", "card", "1"], &mut script).unwrap();
        let card = script
            .said
            .iter()
            .find(|line| line.starts_with("MONOLITH1:"))
            .unwrap()
            .clone();
        Box::leak(card.into_boxed_str())
    }

    /// A backup of the profile in `dir`, as a new file in its own folder.
    fn backup_of(network: &MockNetwork, dir: &Path, name: &str) -> (PathBuf, &'static str) {
        let place = scratch(name);
        std::fs::create_dir_all(&place).unwrap();
        let file = place.join("monolith-profile.backup");
        let file_arg: &'static str = Box::leak(file.to_str().unwrap().to_owned().into_boxed_str());
        let mut script = Script::new(&[], &[PASSPHRASE]);
        run_on(network, dir, &["profile", "backup", file_arg], &mut script).unwrap();
        assert!(script.says("Backup saved."), "{}", script.all());
        (place, file_arg)
    }

    #[test]
    fn the_ways_of_a_recovery_are_words_of_their_own() {
        assert_eq!(
            parse(&["identity", "recover", "2", "--now"]),
            Some(Order::Recover {
                identity: 2,
                wait: 0
            })
        );
        assert_eq!(
            parse(&["identity", "recover", "2", "--stop-waiting"]),
            Some(Order::StopWaiting(2))
        );
        assert_eq!(
            parse(&["identity", "recover", "2", "--dismiss"]),
            Some(Order::Dismiss(2))
        );
        assert_eq!(
            parse(&["profile", "check", "old.backup"]),
            Some(Order::Check(PathBuf::from("old.backup")))
        );
        // No option answers a question for the user.
        for words in [
            &["identity", "recover", "2", "--now", "5"][..],
            &["identity", "recover", "2", "--stop-waiting", "yes"],
            &["identity", "recover", "2", "--yes"],
            &["identity", "card", "2", "yes"],
            &["profile", "check", "old.backup", "KQ7MZ4RT2WPLXNEB"],
        ] {
            assert_eq!(parse(words), None, "{words:?}");
        }
    }

    #[test]
    fn a_recovery_with_a_contact_waiting_asks_yes_before_it_shows_and_before_it_stops_waiting() {
        let network = MockNetwork::new();
        let (ours, theirs) = (scratch("rec-ours"), scratch("rec-theirs"));
        let code = profile_with_checked_sheet(&network, &ours);
        let code: &'static str = Box::leak(code.into_boxed_str());
        let _ = profile_with_checked_sheet(&network, &theirs);
        let card = card_of(&network, &theirs);
        let mut script = Script::new(&[card], &[PASSPHRASE]);
        run_on(&network, &ours, &["contact", "add", "1"], &mut script).unwrap();
        let (place, file) = backup_of(&network, &ours, "rec-file");
        let restored = scratch("rec-restored");
        let mut script = Script::new(&[], &[PASSPHRASE]);
        run_on(
            &network,
            &restored,
            &["profile", "restore", file],
            &mut script,
        )
        .unwrap();

        // Finished on this device with no contact reached (T4): the sheet
        // used is named, the others kept while it can be undone.
        let mut script = Script::new(&["newest", "show", ""], &[PASSPHRASE, code, SHOWN_CODE]);
        let words = ["identity", "recover", "1", "--now"];
        run_on(&network, &restored, &words, &mut script).unwrap();
        assert!(script.says(words::FINISH_NO_CONTACT), "{}", script.all());
        assert!(script.says("Recovered."));
        assert!(script.says(words::SHEET_MAY_STOP));
        assert!(script.says(&words::sheet_used(1)), "{}", script.all());
        assert!(script.says(words::SHEET_KEEP_OTHERS));
        assert!(!script.says(words::SHEET_DESTROY_OLD));
        assert!(script.says(words::NOT_TOLD_RISK));

        // What needs the user: the contact not told, and a new backup.
        let mut script = Script::new(&[], &[PASSPHRASE]);
        run_on(&network, &restored, &["status"], &mut script).unwrap();
        assert!(script.says(words::NOT_TOLD_RISK), "{}", script.all());
        assert!(script.says(words::BACKUP_ASKED));
        let mut script = Script::new(&[], &[PASSPHRASE]);
        run_on(&network, &restored, &["identity", "show", "1"], &mut script).unwrap();
        assert!(script.says("Earlier contacts:"), "{}", script.all());
        assert!(script.says(words::BACKUP_CANNOT_KNOW));

        // The card would show the new state: only yes goes on.
        for answers in [&["no"][..], &[""], &[]] {
            let mut script = Script::new(answers, &[PASSPHRASE]);
            let words = ["identity", "card", "1"];
            assert!(run_on(&network, &restored, &words, &mut script).is_err());
            assert!(
                script.says("1 earlier contact is not told yet"),
                "{}",
                script.all()
            );
            assert!(script.says("Not done."));
            assert!(!script.says("MONOLITH1:"));
        }
        let mut script = Script::new(&["yes"], &[PASSPHRASE]);
        run_on(&network, &restored, &["identity", "card", "1"], &mut script).unwrap();
        assert!(script.says("MONOLITH1:"), "{}", script.all());
        // Asked once for this recovery.
        let mut script = Script::new(&[], &[PASSPHRASE]);
        run_on(&network, &restored, &["identity", "card", "1"], &mut script).unwrap();
        assert!(script.says("MONOLITH1:"));
        assert!(!script.says("not told yet"));

        // Removing or blocking the contact that waits says first that it is
        // the last one, and that nothing of it is kept (section 11.2).
        for verb in ["remove", "block"] {
            let mut script = Script::new(&["no"], &[PASSPHRASE]);
            run_on(
                &network,
                &restored,
                &["contact", verb, "1", "1"],
                &mut script,
            )
            .unwrap();
            assert!(script.says(words::REMOVE_LAST_WAITING), "{}", script.all());
            assert!(!script.says(words::REMOVE_WAITING));
        }

        // The end of the wait names who waits; only yes ends it, and an
        // empty line or the end of the input stops it.
        let words = ["identity", "recover", "1", "--stop-waiting"];
        for answers in [&["no"][..], &[""], &[]] {
            let mut script = Script::new(answers, &[PASSPHRASE]);
            assert!(run_on(&network, &restored, &words, &mut script).is_err());
            assert!(script.says("Still waiting:"), "{}", script.all());
            assert!(script.says("    - Contact "));
            assert!(script.says(words::END_WAIT[0]));
            assert!(script.says("Still waiting. Nothing changed."));
        }
        let mut script = Script::new(&["yes"], &[PASSPHRASE]);
        run_on(&network, &restored, &words, &mut script).unwrap();
        assert!(script.says(words::END_WAIT_DONE), "{}", script.all());
        // Nobody waits any more: a removal says nothing of a recovery.
        let mut script = Script::new(&["no"], &[PASSPHRASE]);
        run_on(
            &network,
            &restored,
            &["contact", "remove", "1", "1"],
            &mut script,
        )
        .unwrap();
        assert!(
            script.says("is removed from your contacts"),
            "{}",
            script.all()
        );
        assert!(!script.says(words::REMOVE_LAST_WAITING));

        // The summary stays until it is dismissed.
        let mut script = Script::new(&[], &[PASSPHRASE]);
        run_on(&network, &restored, &["status"], &mut script).unwrap();
        assert!(
            script.says("0 told, 0 removed by you, 1 no longer waited for"),
            "{}",
            script.all()
        );
        let mut script = Script::new(&[], &[PASSPHRASE]);
        let words = ["identity", "recover", "1", "--dismiss"];
        run_on(&network, &restored, &words, &mut script).unwrap();
        assert!(script.says("Dismissed."));
        let mut script = Script::new(&[], &[PASSPHRASE]);
        run_on(&network, &restored, &["status"], &mut script).unwrap();
        assert!(!script.says("no longer waited for"), "{}", script.all());
        for dir in [ours, theirs, place, restored] {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// Waits, in real time, until `condition` holds, for up to a minute.
    async fn until(condition: impl Fn() -> bool) {
        for _ in 0..1200 {
            if condition() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the condition did not come about");
    }

    /// The runtime of a test that drives two profiles at once.
    fn block_on<F: core::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    #[test]
    fn new_connection_keys_are_reviewed_and_confirmed_only_when_typed() {
        // P-4 through the user commands (`docs/PROTOCOL.md` section 11.4,
        // rule 5): Alice and Bob are contacts; Alice recovers on a new
        // device while Bob is offline and stops waiting for him. Bob comes
        // back: his list, his status and the contact say that new keys
        // wait; anything but confirm leaves them waiting; confirm takes
        // exactly them, with the code Alice's identity shows.
        let network = MockNetwork::new();
        let (alice, bob) = (scratch("keys-alice"), scratch("keys-bob"));
        let code = profile_with_checked_sheet(&network, &alice);
        let _ = profile_with_checked_sheet(&network, &bob);
        block_on(async {
            let a = Messenger::open(&alice, PASSPHRASE, network.backend()).unwrap();
            let b = Messenger::open(&bob, PASSPHRASE, network.backend()).unwrap();
            let a_id = a.identities()[0].identity;
            let b_id = b.identities()[0].identity;
            b.set_request_mode(&b_id, api::RequestMode::Open)
                .await
                .unwrap();
            let card = b.own_card(&b_id).unwrap();
            let at_b = a.add_contact(&a_id, &card).await.unwrap().contact;
            a.send_message(&a_id, &at_b, "hello").await.unwrap();
            until(|| !b.requests(&b_id).unwrap().is_empty()).await;
            let request = b.requests(&b_id).unwrap().remove(0);
            b.accept_request(&request.request).await.unwrap();
            until(|| {
                a.messages(&a_id, &at_b, None, 10).unwrap()[0].status
                    == api::MessageStatus::Delivered
            })
            .await;
            a.shutdown(SHUTDOWN).await;
            b.shutdown(SHUTDOWN).await;
        });
        let (place, file) = backup_of(&network, &alice, "keys-file");
        let restored = scratch("keys-restored");
        let mut script = Script::new(&[], &[PASSPHRASE]);
        let words = ["profile", "restore", file];
        run_on(&network, &restored, &words, &mut script).unwrap();
        // Bob offline: Alice finishes the recovery and stops waiting.
        let mut script = Script::new(&["newest", "later"], &[PASSPHRASE, &code]);
        let words = ["identity", "recover", "1", "--now"];
        run_on(&network, &restored, &words, &mut script).unwrap();
        let mut script = Script::new(&["yes"], &[PASSPHRASE]);
        let words = ["identity", "recover", "1", "--stop-waiting"];
        run_on(&network, &restored, &words, &mut script).unwrap();
        assert!(script.says(words::END_WAIT_DONE), "{}", script.all());
        let mut script = Script::new(&[], &[PASSPHRASE]);
        run_on(&network, &restored, &["identity", "show", "1"], &mut script).unwrap();
        let alice_code = script
            .said
            .iter()
            .find_map(|line| line.strip_prefix("Connection code: "))
            .unwrap()
            .to_owned();
        // Both online: Alice reaches Bob with her new keys.
        block_on(async {
            let a = Messenger::open(&restored, PASSPHRASE, network.backend()).unwrap();
            let b = Messenger::open(&bob, PASSPHRASE, network.backend()).unwrap();
            let a_id = a.identities()[0].identity;
            let b_id = b.identities()[0].identity;
            until(|| a.service_state(&a_id) == Ok(api::ServiceState::Available)).await;
            until(|| b.service_state(&b_id) == Ok(api::ServiceState::Available)).await;
            let _ = a.ask_contacts(&a_id);
            until(|| {
                b.contacts(&b_id)
                    .unwrap()
                    .iter()
                    .any(|contact| contact.connection_change.is_some())
            })
            .await;
            a.shutdown(SHUTDOWN).await;
            b.shutdown(SHUTDOWN).await;
        });

        let mut script = Script::new(&[], &[PASSPHRASE]);
        run_on(&network, &bob, &["status"], &mut script).unwrap();
        assert!(
            script.says("New connection keys of 1 contact wait for your confirmation"),
            "{}",
            script.all()
        );
        let mut script = Script::new(&[], &[PASSPHRASE]);
        run_on(&network, &bob, &["contact", "list", "1"], &mut script).unwrap();
        assert!(script.says("contact keys 1 1"), "{}", script.all());
        let mut script = Script::new(&[], &[PASSPHRASE]);
        run_on(&network, &bob, &["contact", "show", "1", "1"], &mut script).unwrap();
        assert!(script.says(words::NEW_KEYS_NOTICE), "{}", script.all());
        // Anything but confirm, an empty line or the end of the input
        // leaves them waiting.
        for answers in [&["yes"][..], &[""], &[]] {
            let mut script = Script::new(answers, &[PASSPHRASE]);
            run_on(&network, &bob, &["contact", "keys", "1", "1"], &mut script).unwrap();
            assert!(script.says(words::NEW_KEYS_CHECK), "{}", script.all());
            assert!(
                script.says(&format!("    {alice_code}")),
                "{}",
                script.all()
            );
            assert!(script.says(words::NEW_KEYS_MEANWHILE));
            assert!(script.says("Not confirmed."));
        }
        let mut script = Script::new(&["confirm"], &[PASSPHRASE]);
        run_on(&network, &bob, &["contact", "keys", "1", "1"], &mut script).unwrap();
        assert!(script.says(words::NEW_KEYS_DONE), "{}", script.all());
        let mut script = Script::new(&[], &[PASSPHRASE]);
        run_on(&network, &bob, &["contact", "list", "1"], &mut script).unwrap();
        assert!(!script.says("contact keys"), "{}", script.all());
        let mut script = Script::new(&[], &[PASSPHRASE]);
        run_on(&network, &bob, &["contact", "keys", "1", "1"], &mut script).unwrap();
        assert!(script.says("No new connection keys of this contact wait"));
        for dir in [alice, bob, place, restored] {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn moving_or_ending_waits_for_a_change_of_keys_and_says_what_ends_it() {
        // P-2: while earlier contacts of a recovery wait, neither asks for
        // the sheet; each says why and what to do.
        let network = MockNetwork::new();
        let (ours, theirs) = (scratch("p2-ours"), scratch("p2-theirs"));
        let code = profile_with_checked_sheet(&network, &ours);
        let _ = profile_with_checked_sheet(&network, &theirs);
        let card = card_of(&network, &theirs);
        let mut script = Script::new(&[card], &[PASSPHRASE]);
        run_on(&network, &ours, &["contact", "add", "1"], &mut script).unwrap();
        let (place, file) = backup_of(&network, &ours, "p2-file");
        let restored = scratch("p2-restored");
        let mut script = Script::new(&[], &[PASSPHRASE]);
        let words = ["profile", "restore", file];
        run_on(&network, &restored, &words, &mut script).unwrap();
        let mut script = Script::new(&["newest", "later"], &[PASSPHRASE, &code]);
        let words = ["identity", "recover", "1", "--now"];
        run_on(&network, &restored, &words, &mut script).unwrap();
        for verb in ["move", "end"] {
            let mut script = Script::new(&[verb], &[PASSPHRASE, SHOWN_CODE]);
            let done = run_on(&network, &restored, &["identity", verb, "1"], &mut script);
            assert!(done.is_err());
            assert!(script.says(words::NOT_WHILE_TELLING), "{}", script.all());
            assert!(!script.says("Recovery code:"));
        }
        for dir in [ours, theirs, place, restored] {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn a_backup_and_a_sheet_are_checked_against_the_device_with_nothing_changed() {
        let network = MockNetwork::new();
        let dir = scratch("check");
        let code = profile_with_checked_sheet(&network, &dir);
        let code: &'static str = Box::leak(code.into_boxed_str());
        let (place, file) = backup_of(&network, &dir, "check-file");
        let words = ["profile", "check", file];
        // The backup alone: an empty line types no code.
        let mut script = Script::new(&[], &[PASSPHRASE, PASSPHRASE, ""]);
        run_on(&network, &dir, &words, &mut script).unwrap();
        assert!(script.says(words::CHECK));
        assert!(
            script.says("The same as on this device. It has all your contacts."),
            "{}",
            script.all()
        );
        assert!(script.says(words::CHECK_CANNOT));
        // With its sheet, the newest one.
        let mut script = Script::new(&[], &[PASSPHRASE, PASSPHRASE, code]);
        run_on(&network, &dir, &words, &mut script).unwrap();
        assert!(
            script.says("Sheet number 1 of Personal: the newest this device knows."),
            "{}",
            script.all()
        );
        assert!(script.says(words::check_finishes(true)));
        // Another passphrase opens nothing.
        let mut script = Script::new(&[], &[PASSPHRASE, "not the passphrase", ""]);
        assert!(run_on(&network, &dir, &words, &mut script).is_err());
        assert!(
            script.says(Failure::BackupDoesNotOpen.message()),
            "{}",
            script.all()
        );
        for dir in [dir, place] {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn a_card_added_is_not_verified_until_the_fingerprints_are_compared() {
        let network = MockNetwork::new();
        let (ours, theirs) = (scratch("ours"), scratch("theirs"));
        let _ = profile_with_checked_sheet(&network, &ours);
        let _ = profile_with_checked_sheet(&network, &theirs);
        let mut script = Script::new(&[], &[PASSPHRASE]);
        run_on(&network, &theirs, &["identity", "card", "1"], &mut script).unwrap();
        let card = script.said[script
            .said
            .iter()
            .position(|line| line.starts_with("MONOLITH1:"))
            .unwrap()]
        .clone();
        assert_eq!(card.len(), 242, "{card}");

        let card: &'static str = Box::leak(card.into_boxed_str());
        let mut script = Script::new(&[card], &[PASSPHRASE]);
        run_on(&network, &ours, &["contact", "add", "1"], &mut script).unwrap();
        assert!(script.says("Paste their card, then press Enter: "));
        assert!(script.says("Added contact 1, Contact "), "{}", script.all());
        assert!(script.says("A card does not prove who gave it."));
        let mut script = Script::new(&[], &[PASSPHRASE]);
        run_on(&network, &ours, &["contact", "list", "1"], &mut script).unwrap();
        assert!(
            script.says("Waiting for them to accept."),
            "{}",
            script.all()
        );

        // Anything but "same" marks nothing.
        let mut script = Script::new(&["yes"], &[PASSPHRASE]);
        run_on(
            &network,
            &ours,
            &["contact", "verify", "1", "1"],
            &mut script,
        )
        .unwrap();
        assert!(script.says("Not marked as verified."));
        let mut script = Script::new(&["same"], &[PASSPHRASE]);
        run_on(
            &network,
            &ours,
            &["contact", "verify", "1", "1"],
            &mut script,
        )
        .unwrap();
        assert!(script.says("Marked as verified."));

        let mut script = Script::new(&["remove"], &[PASSPHRASE]);
        run_on(
            &network,
            &ours,
            &["contact", "remove", "1", "1"],
            &mut script,
        )
        .unwrap();
        assert!(script.says("Removed."), "{}", script.all());
        let mut script = Script::new(&[], &[PASSPHRASE]);
        assert!(run_on(&network, &ours, &["contact", "show", "1", "1"], &mut script).is_err());
        for dir in [ours, theirs] {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn a_folder_without_a_profile_is_said_before_any_passphrase_is_asked() {
        let network = MockNetwork::new();
        let dir = scratch("none");
        let mut script = Script::new(&[], &[]);
        assert!(run_on(&network, &dir, &["identity", "list"], &mut script).is_err());
        assert!(script.says("There is no profile in"), "{}", script.all());
        assert!(!script.says("Passphrase: "));
    }

    #[test]
    fn a_wrong_passphrase_is_said_as_the_desktop_says_it() {
        let network = MockNetwork::new();
        let dir = scratch("wrong");
        let mut script = Script::new(&[], &[PASSPHRASE, PASSPHRASE]);
        run_on(&network, &dir, &["profile", "create"], &mut script).unwrap();
        let mut script = Script::new(&[], &["wrong"]);
        assert!(run_on(&network, &dir, &["status"], &mut script).is_err());
        assert!(script.says(Failure::WrongPassphrase.message()));
        // Two different passphrases make no profile.
        let other = scratch("differ");
        let mut script = Script::new(&[], &[PASSPHRASE, "another"]);
        assert!(run_on(&network, &other, &["profile", "create"], &mut script).is_err());
        assert!(script.says("The two passphrases differ."));
        assert!(!monolith_runtime::profile_exists(&other));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_secret_is_never_an_argument() {
        assert_eq!(parse(&["profile", "create"]), Some(Order::CreateProfile));
        for words in [
            &["profile", "create", PASSPHRASE][..],
            &["identity", "move", "1", "KQ7MZ4RT2WPLXNEB"],
            &["identity", "end", "1", "KQ7MZ4RT2WPLXNEB"],
            &["identity", "sheet", "1", "KQ7MZ4RT2WPLXNEB"],
            &["identity", "recover", "1", "KQ7MZ4RT2WPLXNEB"],
            &["profile", "restore", "backup", PASSPHRASE],
            &["identity", "recover", "1", "--wait", "601"],
            &["identity", "show", "0"],
            // A card is pasted when asked: an invitation carries a capability.
            &["contact", "add", "1", "MONOLITH1:OAQNCFVWUUCXTCEV"],
        ] {
            assert_eq!(parse(words), None, "{words:?}");
        }
        assert_eq!(
            parse(&["identity", "new", "Work", "and", "travel"]),
            Some(Order::NewIdentity(Some("Work and travel".to_owned())))
        );
    }

    #[test]
    fn names_are_written_safely_to_a_terminal() {
        let name = shown("Bob\u{1b}[31m red\u{202e}gnp.exe\u{7}");
        assert!(!name.contains('\u{1b}') && !name.contains('\u{202e}') && !name.contains('\u{7}'));
        assert!(name.starts_with("Bob\\u{1b}[31m red"), "{name}");
        assert_eq!(shown("Alice Martin"), "Alice Martin");
    }

    #[test]
    fn a_full_fingerprint_is_shown_five_groups_a_line() {
        let full = "AF3K 72PQ 9XZT M4LB D8EV 61RC KQ7M Z4RT 2WPL XNEB 6D3H VC5J AYSG";
        assert_eq!(
            groups(full),
            [
                "AF3K 72PQ 9XZT M4LB D8EV",
                "61RC KQ7M Z4RT 2WPL XNEB",
                "6D3H VC5J AYSG"
            ]
        );
    }
}
