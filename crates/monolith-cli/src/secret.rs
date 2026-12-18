//! Secrets typed at a terminal: the passphrase of a profile and the code of
//! a recovery sheet. They are read only from a terminal that does not show
//! what is typed, never from an argument, an environment variable or a
//! pipe, so that no shell history, process list or script holds them.
//!
//! On Unix the terminal stops echoing for the one line, and echoes it again
//! afterwards. On Windows a console can be silenced only through calls this
//! project does not make (its crates forbid unsafe code), so a secret is
//! not read there: the desktop client is the front end on Windows.

use zeroize::Zeroizing;

/// Room for the longest line a secret field takes: a passphrase of 256
/// characters of four bytes, and its line end, so that the line read is
/// not copied around as it grows.
const CAPACITY: usize = 1100;

/// Why a secret was not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SecretError {
    /// Standard input is not a terminal: a secret is never read from a
    /// pipe or a file.
    #[cfg_attr(not(unix), allow(dead_code))]
    NotATerminal,
    /// The terminal cannot be kept from showing what is typed here.
    Unsupported,
    /// Nothing was typed before the input ended.
    #[cfg_attr(not(unix), allow(dead_code))]
    Ended,
}

impl SecretError {
    /// The sentence the user reads.
    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::NotATerminal => {
                "A passphrase or a recovery code is read only from a terminal, where it is not \
                 shown, never from a pipe or a file."
            }
            Self::Unsupported => {
                "This console cannot hide what is typed, so Monolith reads no passphrase or \
                 recovery code here. Use the desktop app on this computer."
            }
            Self::Ended => "Nothing was typed.",
        }
    }
}

/// Reads one line from the terminal without showing it, after writing
/// `prompt`. The line end is not part of the secret.
#[cfg(unix)]
pub(crate) fn read(prompt: &str) -> Result<Zeroizing<String>, SecretError> {
    use rustix::termios::{self, LocalModes, OptionalActions};
    use std::io::{BufRead, Write};

    let stdin = std::io::stdin();
    if !termios::isatty(&stdin) {
        return Err(SecretError::NotATerminal);
    }
    let saved = termios::tcgetattr(&stdin).map_err(|_| SecretError::Unsupported)?;
    let mut quiet = saved.clone();
    quiet.local_modes.remove(LocalModes::ECHO);
    // The line end is still shown, so the next line starts below.
    quiet.local_modes.insert(LocalModes::ECHONL);
    termios::tcsetattr(&stdin, OptionalActions::Flush, &quiet)
        .map_err(|_| SecretError::Unsupported)?;
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(prompt.as_bytes());
    let _ = out.flush();
    drop(out);
    let mut line = Zeroizing::new(String::with_capacity(CAPACITY));
    let read = stdin.lock().read_line(&mut line);
    // Shown again whatever the read did.
    let _ = termios::tcsetattr(&stdin, OptionalActions::Now, &saved);
    match read {
        Ok(0) | Err(_) => Err(SecretError::Ended),
        Ok(_) => Ok(without_line_end(line)),
    }
}

/// See the Unix version: no secret is read on this system.
#[cfg(not(unix))]
pub(crate) fn read(_prompt: &str) -> Result<Zeroizing<String>, SecretError> {
    let _ = CAPACITY;
    Err(SecretError::Unsupported)
}

/// The line without its line end, in place.
#[cfg_attr(not(unix), allow(dead_code))]
fn without_line_end(mut line: Zeroizing<String>) -> Zeroizing<String> {
    while line.ends_with(['\n', '\r']) {
        line.pop();
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_line_end_is_not_part_of_the_secret() {
        let line = Zeroizing::new("correct horse\r\n".to_owned());
        assert_eq!(without_line_end(line).as_str(), "correct horse");
        let line = Zeroizing::new("ends here".to_owned());
        assert_eq!(without_line_end(line).as_str(), "ends here");
    }

    #[test]
    fn no_secret_is_read_from_what_is_not_a_terminal() {
        // Tests run with standard input from a pipe or from nothing.
        #[cfg(unix)]
        if !rustix::termios::isatty(std::io::stdin()) {
            assert_eq!(read("Passphrase: "), Err(SecretError::NotATerminal));
        }
        #[cfg(not(unix))]
        assert_eq!(read("Passphrase: "), Err(SecretError::Unsupported));
    }
}
