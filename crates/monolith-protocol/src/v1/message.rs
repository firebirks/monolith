//! Message type registry.

use super::SessionState;

/// Message types of Monolith Protocol v1.
///
/// The numeric codes are part of the wire format; see `docs/PROTOCOL.md`
/// section 8. Code 0x0001 is not assigned: identities are established by
/// the handshake, and no message exists for that.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MessageType {
    /// Announces that the sender is closing the session.
    Close,
    /// Keepalive probe.
    Ping,
    /// Answer to a Ping.
    Pong,
    /// Request to become a contact.
    ContactRequest,
    /// Tells the peer that the sender holds it as an accepted contact. Sent
    /// at the start of every session between contacts.
    ContactAccept,
    /// Chat text.
    ChatMessage,
    /// Confirms that a chat message was received and validated.
    MessageAck,
    /// Display name and profile text of the sender.
    Profile,
    /// The sender's current credential with the last events of its log.
    EndpointUpdate,
    /// Asks for a page of the receiver's log.
    LogRequest,
    /// A page of a log.
    LogPage,
    /// Offer to send a file.
    FileOffer,
    /// Accepts a file offer.
    FileAccept,
    /// Declines a file offer.
    FileReject,
    /// One piece of file data.
    FileChunk,
    /// Ends a transfer and carries the digest of the file.
    FileComplete,
    /// Aborts a transfer from either side.
    FileAbort,
}

impl MessageType {
    /// Every message type, in code order.
    pub const ALL: [Self; 17] = [
        Self::Close,
        Self::Ping,
        Self::Pong,
        Self::ContactRequest,
        Self::ContactAccept,
        Self::ChatMessage,
        Self::MessageAck,
        Self::Profile,
        Self::EndpointUpdate,
        Self::LogRequest,
        Self::LogPage,
        Self::FileOffer,
        Self::FileAccept,
        Self::FileReject,
        Self::FileChunk,
        Self::FileComplete,
        Self::FileAbort,
    ];

    /// Returns the wire code of this message type.
    pub const fn code(self) -> u16 {
        match self {
            Self::Close => 0x0002,
            Self::Ping => 0x0003,
            Self::Pong => 0x0004,
            Self::ContactRequest => 0x0010,
            Self::ContactAccept => 0x0011,
            Self::ChatMessage => 0x0020,
            Self::MessageAck => 0x0021,
            Self::Profile => 0x0030,
            Self::EndpointUpdate => 0x0031,
            Self::LogRequest => 0x0032,
            Self::LogPage => 0x0033,
            Self::FileOffer => 0x0040,
            Self::FileAccept => 0x0041,
            Self::FileReject => 0x0042,
            Self::FileChunk => 0x0043,
            Self::FileComplete => 0x0044,
            Self::FileAbort => 0x0045,
        }
    }

    /// Returns the message type for a wire code, if the code is assigned.
    pub const fn from_code(code: u16) -> Option<Self> {
        Some(match code {
            0x0002 => Self::Close,
            0x0003 => Self::Ping,
            0x0004 => Self::Pong,
            0x0010 => Self::ContactRequest,
            0x0011 => Self::ContactAccept,
            0x0020 => Self::ChatMessage,
            0x0021 => Self::MessageAck,
            0x0030 => Self::Profile,
            0x0031 => Self::EndpointUpdate,
            0x0032 => Self::LogRequest,
            0x0033 => Self::LogPage,
            0x0040 => Self::FileOffer,
            0x0041 => Self::FileAccept,
            0x0042 => Self::FileReject,
            0x0043 => Self::FileChunk,
            0x0044 => Self::FileComplete,
            0x0045 => Self::FileAbort,
            _ => return None,
        })
    }

    /// Returns true if a peer may send this message while the session is in
    /// `state`.
    ///
    /// This is the gate behind invariant S19: before the peer is
    /// authenticated nothing is accepted but the pages of its log, and until
    /// a session is confirmed as a contact session the peer can do nothing
    /// but ask or confirm.
    ///
    /// A LogPage is legal only where one is due, which the state alone does
    /// not say ([`super::frame::Expected`]). Here it is legal in the states
    /// where one can be due to any side.
    pub const fn may_be_received_in(self, state: SessionState) -> bool {
        match state {
            SessionState::Connecting
            | SessionState::Fetch
            | SessionState::CryptoHandshake
            | SessionState::IdentityAuth
            | SessionState::Closing
            | SessionState::Closed => false,
            SessionState::LogExchange => matches!(self, Self::LogPage),
            SessionState::AuthenticatedUnknown => {
                matches!(
                    self,
                    Self::ContactRequest | Self::ContactAccept | Self::Close | Self::LogPage
                )
            }
            // ContactRequest and ContactAccept may still arrive after
            // confirmation when messages cross. They are validated like any
            // other message and then change nothing.
            SessionState::AuthenticatedContact => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_round_trip() {
        for message in MessageType::ALL {
            assert_eq!(MessageType::from_code(message.code()), Some(message));
        }
    }

    #[test]
    fn codes_are_unique_and_ordered() {
        for pair in MessageType::ALL.windows(2) {
            assert!(pair[0].code() < pair[1].code());
        }
    }

    #[test]
    fn unassigned_codes_are_rejected() {
        let assigned: Vec<u16> = MessageType::ALL.iter().map(|m| m.code()).collect();
        for code in 0..=u16::MAX {
            if !assigned.contains(&code) {
                assert_eq!(MessageType::from_code(code), None);
            }
        }
    }

    #[test]
    fn nothing_is_accepted_before_the_peer_is_authenticated() {
        for message in MessageType::ALL {
            for state in [
                SessionState::Connecting,
                SessionState::Fetch,
                SessionState::CryptoHandshake,
                SessionState::IdentityAuth,
            ] {
                assert!(!message.may_be_received_in(state));
            }
            assert_eq!(
                message.may_be_received_in(SessionState::LogExchange),
                message == MessageType::LogPage
            );
        }
    }

    #[test]
    fn the_code_of_the_former_identity_proof_is_not_assigned() {
        assert_eq!(MessageType::from_code(0x0001), None);
        assert_eq!(MessageType::from_code(0x0000), None);
        assert_eq!(MessageType::from_code(0x0002), Some(MessageType::Close));
    }

    #[test]
    fn a_confirmed_session_accepts_every_message_type() {
        for message in MessageType::ALL {
            assert!(message.may_be_received_in(SessionState::AuthenticatedContact));
        }
    }

    #[test]
    fn unknown_peers_cannot_send_application_data() {
        let allowed = [
            MessageType::ContactRequest,
            MessageType::ContactAccept,
            MessageType::Close,
            MessageType::LogPage,
        ];
        for message in MessageType::ALL {
            assert_eq!(
                message.may_be_received_in(SessionState::AuthenticatedUnknown),
                allowed.contains(&message)
            );
        }
    }

    #[test]
    fn nothing_is_accepted_while_closing_or_closed() {
        for message in MessageType::ALL {
            assert!(!message.may_be_received_in(SessionState::Closing));
            assert!(!message.may_be_received_in(SessionState::Closed));
        }
    }
}
