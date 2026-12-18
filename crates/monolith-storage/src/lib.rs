//! State storage.
//!
//! The storage design is in `docs/STORAGE.md` and
//! `docs/adr/0005-storage-encryption.md`. This crate stores typed records
//! handed to it by `monolith-core`. It never interprets peer input and never
//! changes protocol state on its own.
//!
//! - [`vault`]: the vault file of `docs/STORAGE.md` section 3: Argon2id,
//!   a wrapped random vault key, XChaCha20-Poly1305 over the payload with
//!   the whole header as associated data, and the atomic replace.
//! - [`v1`]: what the payload holds, one set of records per local
//!   identity, with the logs of the identities and their contacts.
//! - [`record`]: the durable identifiers of identities and contact
//!   records.
//! - [`kits`]: the file of the recovery kits that wait for the user's
//!   confirmation, beside the vault.
//! - [`dir`]: the directory of a vault, on disk with its lock and its
//!   permission checks, or in memory with a model of what a crash leaves.
//! - [`messages`]: the message store file of
//!   `docs/adr/0008-message-store.md`, beside the vault, under a key
//!   derived from the vault key.
//! - [`message_records`]: what the message store holds: the conversations
//!   of each local identity, their queued, delivered and received
//!   messages.
//! - [`blob`]: the staged data of a transfer, encrypted segment by segment
//!   (`docs/adr/0014-transfer-staging.md`).
//! - [`transfers`]: the transfer store, the records of every transfer of
//!   the installation, built as the message store is.
//! - [`ephemeral`]: the in-memory directory where an ephemeral installation
//!   stages its transfers, writing nothing to disk.
//! - [`local`]: whether a path the user gave names a file of this computer,
//!   and how such a file is opened to be read.
//! - [`export`]: a received file saved as a new file where the user chose.
//!
//! This is the only crate that writes files.

// Tests build their own inputs and do arithmetic and indexing on them.
#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

pub mod blob;
pub mod dir;
#[cfg(unix)]
mod disk_unix;
#[cfg(windows)]
mod disk_windows;
pub mod ephemeral;
pub mod export;
pub mod kits;
pub mod local;
pub mod message_records;
pub mod messages;
pub mod record;
pub mod transfers;
pub mod v1;
pub mod vault;

use core::fmt;

/// Whether identity and contact state survives the end of the process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StateMode {
    /// State lives in memory and is gone when the process exits. This is a
    /// supported mode of operation, not a degraded one, and it is the default
    /// on Tails.
    Ephemeral,
    /// State is kept in an encrypted vault file chosen by the user.
    Persistent,
}

/// Whether chat history is kept. Independent of [`StateMode::Persistent`]:
/// keeping an identity does not imply keeping conversations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HistoryPolicy {
    /// Messages are held in memory for the running session only.
    None,
    /// Messages are kept in encrypted storage.
    Encrypted,
}

impl HistoryPolicy {
    /// Returns true if this history policy can be combined with `mode`.
    ///
    /// Encrypted history needs a persistent vault to hold its key.
    pub const fn is_valid_with(self, mode: StateMode) -> bool {
        !matches!((self, mode), (Self::Encrypted, StateMode::Ephemeral))
    }
}

/// Why a storage operation failed.
///
/// The variants carry no paths and no stored content.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StorageError {
    /// No vault exists at the configured location.
    NotFound,
    /// Another process holds the vault lock.
    Locked,
    /// The passphrase is wrong or the vault was modified. The two cases are
    /// deliberately indistinguishable. Of the message store, whose key the
    /// vault holds: the store was modified.
    AuthenticationFailed,
    /// The vault header is malformed or outside the accepted parameter range,
    /// or the payload does not validate.
    BadFormat,
    /// The vault was written by a newer format or payload version.
    UnsupportedVersion,
    /// The operating system reported an I/O failure.
    Io,
    /// The operation is not available in the current state mode.
    NotAvailable,
    /// A vault, or a file that is about to be created, already exists.
    Exists,
    /// The data directory or a vault file is a symbolic link, belongs to
    /// another user, or is accessible to others (`docs/STORAGE.md` section
    /// 3.7).
    Permissions,
    /// The vault does not authenticate, and a complete `vault.new` next to
    /// it does. Nothing was changed; the user decides.
    RecoveryNeeded,
    /// A file or a count is larger than its limit.
    TooLarge,
    /// The passphrase is empty or too long.
    BadPassphrase,
    /// The key derivation failed.
    Kdf,
    /// The random source of the operating system failed.
    Randomness,
    /// An internal step failed that does not depend on the stored data.
    Internal,
    /// The file system has no space left for the write or the reservation.
    Full,
    /// Another process holds the file, for the moment or for good.
    Busy,
    /// The data directory holds the vault of a build of the classical
    /// protocol (format version 1), recognized by the first ten bytes of
    /// its file (`docs/DESIGN_QUESTIONS.md`, PQ-17). Nothing further was
    /// read, and nothing was changed or removed: such a profile cannot be
    /// used by this build.
    ClassicalProfile,
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotFound => "vault not found",
            Self::Locked => "vault is locked by another process",
            Self::AuthenticationFailed => "wrong passphrase or modified vault",
            Self::BadFormat => "vault format error",
            Self::UnsupportedVersion => "unsupported vault version",
            Self::Io => "I/O error",
            Self::NotAvailable => "not available in this storage mode",
            Self::Exists => "vault already exists",
            Self::Permissions => "data directory or vault is not private to this user",
            Self::RecoveryNeeded => "vault damaged; a newer copy needs confirmation",
            Self::TooLarge => "vault too large",
            Self::BadPassphrase => "passphrase empty or too long",
            Self::Kdf => "key derivation failed",
            Self::Randomness => "random source failed",
            Self::Internal => "internal storage error",
            Self::Full => "no space left",
            Self::Busy => "file held by another process",
            Self::ClassicalProfile => "profile of an earlier, unreleased build; it cannot be used",
        })
    }
}

impl core::error::Error for StorageError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_requires_a_persistent_vault() {
        assert!(HistoryPolicy::None.is_valid_with(StateMode::Ephemeral));
        assert!(HistoryPolicy::None.is_valid_with(StateMode::Persistent));
        assert!(HistoryPolicy::Encrypted.is_valid_with(StateMode::Persistent));
        assert!(!HistoryPolicy::Encrypted.is_valid_with(StateMode::Ephemeral));
    }
}
