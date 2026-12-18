//! The identifiers and the file data that message bodies carry: those of
//! [`crate::v1::body::Message`], `docs/PROTOCOL.md` section 8.

use core::fmt;

use monolith_identity::redact::REDACTED;

use crate::ProtocolError;
use crate::limits::{MAX_FILE_CHUNK_LEN, MESSAGE_ID_LEN, TRANSFER_ID_LEN};

/// Identifier of a chat message, chosen at random by its sender.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct MessageId([u8; MESSAGE_ID_LEN]);

impl MessageId {
    /// Wraps identifier bytes. They must come from a CSPRNG.
    pub const fn from_bytes(bytes: [u8; MESSAGE_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the identifier bytes.
    pub const fn as_bytes(&self) -> &[u8; MESSAGE_ID_LEN] {
        &self.0
    }
}

impl fmt::Debug for MessageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MessageId({REDACTED})")
    }
}

/// Identifier of a file transfer, chosen at random by the offerer.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TransferId([u8; TRANSFER_ID_LEN]);

impl TransferId {
    /// Wraps identifier bytes. They must come from a CSPRNG.
    pub const fn from_bytes(bytes: [u8; TRANSFER_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the identifier bytes.
    pub const fn as_bytes(&self) -> &[u8; TRANSFER_ID_LEN] {
        &self.0
    }
}

impl fmt::Debug for TransferId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TransferId({REDACTED})")
    }
}

/// One piece of file data.
#[derive(Clone, PartialEq, Eq)]
pub struct FileChunk {
    transfer: TransferId,
    data: Vec<u8>,
}

impl FileChunk {
    /// Builds a chunk. The data must be 1 to [`MAX_FILE_CHUNK_LEN`] bytes.
    pub fn new(transfer: TransferId, data: Vec<u8>) -> Result<Self, ProtocolError> {
        if data.is_empty() {
            return Err(ProtocolError::InvalidValue);
        }
        if data.len() > MAX_FILE_CHUNK_LEN {
            return Err(ProtocolError::FieldTooLong);
        }
        Ok(Self { transfer, data })
    }

    /// Returns the transfer this chunk belongs to.
    pub const fn transfer(&self) -> &TransferId {
        &self.transfer
    }

    /// Returns the file data.
    pub fn data(&self) -> &[u8] {
        &self.data
    }
}

impl fmt::Debug for FileChunk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FileChunk({REDACTED})")
    }
}
