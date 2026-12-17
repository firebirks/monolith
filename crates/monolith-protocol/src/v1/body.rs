//! Message bodies.
//!
//! [`Message`] is one decoded protocol message. The layouts are those of
//! `docs/PROTOCOL.md` section 8. Decoding a body checks every field against
//! its limit and rejects anything left over, so a body has exactly one
//! encoding and `decode` followed by `encode_body` gives back the input.
//!
//! This module does not decide whether a message is allowed at a given
//! moment. That is the job of the state gate in the frame decoder and of
//! [`super::session`].

use core::fmt;

use monolith_identity::v1::KeyLog;

use super::card::{CARD_LEN, Card};
use super::credential::{CREDENTIAL_LEN, Credential};
use super::page::{LogPage, PagePlace};
use super::{MessageType, V1Error};
use crate::ProtocolError;
use crate::body::{FileChunk, MessageId, TransferId};
use crate::card::InvitationCapability;
use crate::codec::{Reader, Writer};
use crate::limits::{
    DIGEST_LEN, MAX_CHAT_TEXT_LEN, MAX_DISPLAY_NAME_LEN, MAX_FILE_CHUNK_LEN, MAX_FILE_SIZE,
    MAX_FILENAME_LEN, MAX_INTRODUCTION_TEXT_LEN, MAX_PROFILE_TEXT_LEN, PING_NONCE_LEN,
};
use crate::text::{ChatText, DisplayName, Filename, IntroductionText, ProfileText};

/// A request to become a contact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactRequest {
    /// The sender's own card. It carries no invitation capability. The
    /// receiver must check it against the credential that authenticated the
    /// session; that is done by [`super::session::Session`].
    pub card: Card,
    /// The invitation capability copied from the receiver's card, if any.
    pub invitation: Option<InvitationCapability>,
    /// The name the sender suggests for itself. Untrusted.
    pub display_name: DisplayName,
    /// A short text for the receiving user. Untrusted.
    pub introduction: IntroductionText,
}

/// The sender's current credential with the last events of its log (section
/// 8.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointUpdate {
    credential: Credential,
    page: LogPage,
}

impl EndpointUpdate {
    /// The update of an identity whose log is `log` and whose last
    /// credential is `credential`: under the head of the log, or, after the
    /// abandonment, under an earlier key state (section 16.4).
    pub fn new(log: &KeyLog, credential: &Credential) -> Result<Self, V1Error> {
        if *credential.identity() != log.identity() {
            return Err(V1Error::WrongIdentity);
        }
        if !log.head().is_abandoned() && credential.key_state() != log.head().head() {
            return Err(V1Error::NotHead);
        }
        Ok(Self {
            credential: credential.clone(),
            page: LogPage::of_log(log.events(), PagePlace::Update)?,
        })
    }

    /// The credential. Not verified: the receiver holds the log that says
    /// with which keys, once it took the page.
    pub const fn credential(&self) -> &Credential {
        &self.credential
    }

    /// The last events of the sender's log, at most 7.
    pub const fn page(&self) -> &LogPage {
        &self.page
    }
}

/// One decoded protocol message.
///
/// The `Debug` output is the message type and nothing of the content.
#[derive(Clone, PartialEq, Eq)]
pub enum Message {
    /// The sender is closing the session.
    Close,
    /// Keepalive probe.
    Ping([u8; PING_NONCE_LEN]),
    /// Answer to a Ping with the same nonce.
    Pong([u8; PING_NONCE_LEN]),
    /// Request to become a contact.
    ContactRequest(Box<ContactRequest>),
    /// The sender holds the receiver as an accepted contact.
    ContactAccept,
    /// Chat text.
    ChatMessage {
        /// Identifier of the message.
        id: MessageId,
        /// The text.
        text: ChatText,
    },
    /// The message with this identifier was received and handed on.
    MessageAck(MessageId),
    /// The sender's profile.
    Profile {
        /// Suggested display name. Untrusted.
        display_name: DisplayName,
        /// Profile text. Untrusted.
        profile_text: ProfileText,
    },
    /// The sender's current credential and the last events of its log.
    EndpointUpdate(Box<EndpointUpdate>),
    /// Asks for the page of the receiver's own log that starts at this
    /// sequence number.
    LogRequest(u64),
    /// A page of a log, in the shape of the place where it is due.
    LogPage(Box<LogPage>),
    /// Offer to send a file.
    FileOffer {
        /// Identifier of the transfer.
        transfer: TransferId,
        /// Exact size of the file in bytes.
        size: u64,
        /// Display name of the file. Never a path.
        filename: Filename,
    },
    /// The receiver has accepted an offer and holds its first `offset`
    /// bytes durably (`PROTOCOL.md` section 13).
    FileAccept {
        /// Identifier of the transfer.
        transfer: TransferId,
        /// Bytes of the file the receiver holds; the offerer sends from
        /// here. At most [`MAX_FILE_SIZE`].
        offset: u64,
    },
    /// The receiver declines an offer.
    FileReject(TransferId),
    /// File data.
    FileChunk(FileChunk),
    /// End of a transfer, with the SHA-256 of the whole file.
    FileComplete {
        /// Identifier of the transfer.
        transfer: TransferId,
        /// SHA-256 of the file.
        digest: [u8; DIGEST_LEN],
    },
    /// Either side ends a transfer.
    FileAbort(TransferId),
}

impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Message")
            .field(&self.message_type())
            .finish()
    }
}

impl Message {
    /// Returns the type of this message.
    pub const fn message_type(&self) -> MessageType {
        match self {
            Self::Close => MessageType::Close,
            Self::Ping(_) => MessageType::Ping,
            Self::Pong(_) => MessageType::Pong,
            Self::ContactRequest(_) => MessageType::ContactRequest,
            Self::ContactAccept => MessageType::ContactAccept,
            Self::ChatMessage { .. } => MessageType::ChatMessage,
            Self::MessageAck(_) => MessageType::MessageAck,
            Self::Profile { .. } => MessageType::Profile,
            Self::EndpointUpdate(_) => MessageType::EndpointUpdate,
            Self::LogRequest(_) => MessageType::LogRequest,
            Self::LogPage(_) => MessageType::LogPage,
            Self::FileOffer { .. } => MessageType::FileOffer,
            Self::FileAccept { .. } => MessageType::FileAccept,
            Self::FileReject(_) => MessageType::FileReject,
            Self::FileChunk(_) => MessageType::FileChunk,
            Self::FileComplete { .. } => MessageType::FileComplete,
            Self::FileAbort(_) => MessageType::FileAbort,
        }
    }

    /// Encodes the body of this message.
    ///
    /// Text fields, chunks, cards, credentials and pages are validated by
    /// their own types. Two things are not, because the variants that hold
    /// them have public fields: the card of a request must carry no
    /// invitation capability, and the size in a file offer and the offset in
    /// a file acceptance
    /// must not exceed [`MAX_FILE_SIZE`]. This fails with
    /// [`ProtocolError::InvalidValue`] for a message that breaks either
    /// rule, so such a message cannot be put on the wire.
    pub fn encode_body(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut writer = Writer::new();
        match self {
            Self::Close | Self::ContactAccept => {}
            Self::Ping(nonce) | Self::Pong(nonce) => writer.raw(nonce),
            Self::ContactRequest(request) => {
                if request.card.capability().is_some() {
                    return Err(ProtocolError::InvalidValue);
                }
                writer.raw(&request.card.encode());
                writer.presence(request.invitation.is_some());
                if let Some(capability) = &request.invitation {
                    writer.raw(capability.expose());
                }
                writer.bytes(request.display_name.as_bytes(), MAX_DISPLAY_NAME_LEN)?;
                writer.bytes(request.introduction.as_bytes(), MAX_INTRODUCTION_TEXT_LEN)?;
            }
            Self::ChatMessage { id, text } => {
                writer.raw(id.as_bytes());
                writer.bytes(text.as_bytes(), MAX_CHAT_TEXT_LEN)?;
            }
            Self::MessageAck(id) => writer.raw(id.as_bytes()),
            Self::Profile {
                display_name,
                profile_text,
            } => {
                writer.bytes(display_name.as_bytes(), MAX_DISPLAY_NAME_LEN)?;
                writer.bytes(profile_text.as_bytes(), MAX_PROFILE_TEXT_LEN)?;
            }
            Self::EndpointUpdate(update) => {
                writer.raw(&update.credential.encode());
                writer.raw(&update.page.encode());
            }
            Self::LogRequest(from) => writer.u64(*from),
            Self::LogPage(page) => writer.raw(&page.encode()),
            Self::FileOffer {
                transfer,
                size,
                filename,
            } => {
                if *size > MAX_FILE_SIZE {
                    return Err(ProtocolError::InvalidValue);
                }
                writer.raw(transfer.as_bytes());
                writer.u64(*size);
                writer.bytes(filename.as_bytes(), MAX_FILENAME_LEN)?;
            }
            Self::FileAccept { transfer, offset } => {
                if *offset > MAX_FILE_SIZE {
                    return Err(ProtocolError::InvalidValue);
                }
                writer.raw(transfer.as_bytes());
                writer.u64(*offset);
            }
            Self::FileReject(transfer) | Self::FileAbort(transfer) => {
                writer.raw(transfer.as_bytes());
            }
            Self::FileChunk(chunk) => {
                writer.raw(chunk.transfer().as_bytes());
                writer.bytes(chunk.data(), MAX_FILE_CHUNK_LEN)?;
            }
            Self::FileComplete { transfer, digest } => {
                writer.raw(transfer.as_bytes());
                writer.raw(digest);
            }
        }
        Ok(writer.into_bytes())
    }

    /// Decodes the body of a message of the given type.
    ///
    /// The whole body must be consumed. A body that is shorter or longer
    /// than its fields require is rejected.
    ///
    /// `page` is the place of the page that is due
    /// ([`super::frame::Expected::page`]). A LogPage is decoded for that
    /// place, and is not permitted where none is due.
    pub fn decode(
        message_type: MessageType,
        body: &[u8],
        page: Option<PagePlace>,
    ) -> Result<Self, ProtocolError> {
        let mut reader = Reader::new(body);
        let message = match message_type {
            MessageType::Close => Self::Close,
            MessageType::Ping => Self::Ping(reader.array()?),
            MessageType::Pong => Self::Pong(reader.array()?),
            MessageType::ContactRequest => {
                // The short form: the one without a capability, by its
                // length and its flags.
                let card = Card::decode(reader.take(CARD_LEN)?)?;
                let invitation = if reader.presence()? {
                    Some(InvitationCapability::from_bytes(reader.array()?))
                } else {
                    None
                };
                let display_name = DisplayName::from_bytes(reader.bytes(0, MAX_DISPLAY_NAME_LEN)?)?;
                let introduction =
                    IntroductionText::from_bytes(reader.bytes(0, MAX_INTRODUCTION_TEXT_LEN)?)?;
                Self::ContactRequest(Box::new(ContactRequest {
                    card,
                    invitation,
                    display_name,
                    introduction,
                }))
            }
            MessageType::ContactAccept => Self::ContactAccept,
            MessageType::ChatMessage => {
                let id = MessageId::from_bytes(reader.array()?);
                let text = ChatText::from_bytes(reader.bytes(1, MAX_CHAT_TEXT_LEN)?)?;
                Self::ChatMessage { id, text }
            }
            MessageType::MessageAck => Self::MessageAck(MessageId::from_bytes(reader.array()?)),
            MessageType::Profile => {
                let display_name = DisplayName::from_bytes(reader.bytes(0, MAX_DISPLAY_NAME_LEN)?)?;
                let profile_text = ProfileText::from_bytes(reader.bytes(0, MAX_PROFILE_TEXT_LEN)?)?;
                Self::Profile {
                    display_name,
                    profile_text,
                }
            }
            MessageType::EndpointUpdate => {
                let credential = Credential::decode(reader.take(CREDENTIAL_LEN)?)?;
                let page = LogPage::decode(reader.take(reader.remaining())?, PagePlace::Update)?;
                Self::EndpointUpdate(Box::new(EndpointUpdate { credential, page }))
            }
            MessageType::LogRequest => Self::LogRequest(reader.u64()?),
            MessageType::LogPage => {
                let place = page.ok_or(ProtocolError::MessageNotPermitted)?;
                let page = LogPage::decode(reader.take(reader.remaining())?, place)?;
                Self::LogPage(Box::new(page))
            }
            MessageType::FileOffer => {
                let transfer = TransferId::from_bytes(reader.array()?);
                let size = reader.u64()?;
                if size > MAX_FILE_SIZE {
                    return Err(ProtocolError::InvalidValue);
                }
                let filename = Filename::from_bytes(reader.bytes(1, MAX_FILENAME_LEN)?)?;
                Self::FileOffer {
                    transfer,
                    size,
                    filename,
                }
            }
            MessageType::FileAccept => {
                let transfer = TransferId::from_bytes(reader.array()?);
                let offset = reader.u64()?;
                if offset > MAX_FILE_SIZE {
                    return Err(ProtocolError::InvalidValue);
                }
                Self::FileAccept { transfer, offset }
            }
            MessageType::FileReject => Self::FileReject(TransferId::from_bytes(reader.array()?)),
            MessageType::FileChunk => {
                let transfer = TransferId::from_bytes(reader.array()?);
                let data = reader.bytes(1, MAX_FILE_CHUNK_LEN)?.to_vec();
                Self::FileChunk(FileChunk::new(transfer, data)?)
            }
            MessageType::FileComplete => {
                let transfer = TransferId::from_bytes(reader.array()?);
                let digest = reader.array()?;
                Self::FileComplete { transfer, digest }
            }
            MessageType::FileAbort => Self::FileAbort(TransferId::from_bytes(reader.array()?)),
        };
        reader.finish()?;
        Ok(message)
    }
}

#[cfg(test)]
mod tests {
    use super::super::limits::MAX_UNCONFIRMED_BODY_LEN;
    use super::super::testing::{ALICE, BOB};
    use super::*;

    fn card(invitation: bool) -> Card {
        ALICE.card(0, 1, 3, 1, invitation.then_some(7))
    }

    /// The update of Alice after `events` events.
    fn update(events: u8) -> Message {
        let credential = ALICE.credential(events - 1, 1, 1, 1);
        let update = EndpointUpdate::new(&ALICE.log(events), credential.credential());
        Message::EndpointUpdate(Box::new(update.unwrap()))
    }

    /// The place of the page in [`samples`].
    const DUE: Option<PagePlace> = Some(PagePlace::At(1));

    fn page() -> Message {
        let page = LogPage::of_log(ALICE.log(2).events(), PagePlace::At(1)).unwrap();
        Message::LogPage(Box::new(page))
    }

    fn decode(message_type: MessageType, body: &[u8]) -> Result<Message, ProtocolError> {
        Message::decode(message_type, body, DUE)
    }

    fn transfer() -> TransferId {
        TransferId::from_bytes([0x33; 16])
    }

    fn id() -> MessageId {
        MessageId::from_bytes([0x44; 16])
    }

    /// One message of every type, at ordinary sizes.
    fn samples() -> Vec<Message> {
        vec![
            Message::Close,
            Message::Ping([1; 8]),
            Message::Pong([1; 8]),
            Message::ContactRequest(Box::new(ContactRequest {
                card: card(false),
                invitation: Some(InvitationCapability::from_bytes([5; 16])),
                display_name: DisplayName::new("Alice").unwrap(),
                introduction: IntroductionText::new("We met at the conference.").unwrap(),
            })),
            Message::ContactRequest(Box::new(ContactRequest {
                card: card(false),
                invitation: None,
                display_name: DisplayName::new("").unwrap(),
                introduction: IntroductionText::new("").unwrap(),
            })),
            Message::ContactAccept,
            Message::ChatMessage {
                id: id(),
                text: ChatText::new("hello\nworld").unwrap(),
            },
            Message::MessageAck(id()),
            Message::Profile {
                display_name: DisplayName::new("Alice").unwrap(),
                profile_text: ProfileText::new("away until Monday").unwrap(),
            },
            update(1),
            Message::LogRequest(5),
            page(),
            Message::FileOffer {
                transfer: transfer(),
                size: 12_345,
                filename: Filename::new("notes.txt").unwrap(),
            },
            Message::FileAccept {
                transfer: transfer(),
                offset: 64_490,
            },
            Message::FileReject(transfer()),
            Message::FileChunk(FileChunk::new(transfer(), vec![0xAB; 100]).unwrap()),
            Message::FileComplete {
                transfer: transfer(),
                digest: [0x55; 32],
            },
            Message::FileAbort(transfer()),
        ]
    }

    #[test]
    fn samples_cover_every_message_type() {
        let covered: Vec<MessageType> = samples().iter().map(Message::message_type).collect();
        for message_type in MessageType::ALL {
            assert!(covered.contains(&message_type), "{message_type:?}");
        }
    }

    #[test]
    fn every_message_round_trips() {
        for message in samples() {
            let body = message.encode_body().unwrap();
            let decoded = decode(message.message_type(), &body).unwrap();
            assert_eq!(decoded, message);
            assert_eq!(decoded.encode_body().unwrap(), body);
        }
    }

    #[test]
    fn body_sizes_match_the_specification() {
        let size = |message: &Message| message.encode_body().unwrap().len();
        let all = samples();
        assert_eq!(size(&Message::Close), 0);
        assert_eq!(size(&Message::Ping([0; 8])), 8);
        assert_eq!(size(&Message::ContactAccept), 0);
        assert_eq!(size(&Message::MessageAck(id())), 16);
        assert_eq!(size(&update(1)), 12_535);
        assert_eq!(size(&update(3)), 12_535 + 2 * 7446);
        assert_eq!(size(&Message::LogRequest(0)), 8);
        assert_eq!(size(&page()), 7456);
        assert_eq!(
            size(&Message::FileAccept {
                transfer: transfer(),
                offset: 0
            }),
            24
        );
        assert_eq!(size(&Message::FileReject(transfer())), 16);
        assert_eq!(
            size(&Message::FileComplete {
                transfer: transfer(),
                digest: [0; 32]
            }),
            48
        );
        // Smallest and largest contact request.
        assert_eq!(size(&all[4]), 150);
        let largest = Message::ContactRequest(Box::new(ContactRequest {
            card: card(false),
            invitation: Some(InvitationCapability::from_bytes([5; 16])),
            display_name: DisplayName::new(&"a".repeat(64)).unwrap(),
            introduction: IntroductionText::new(&"b".repeat(512)).unwrap(),
        }));
        // 64 one-byte characters; the byte limit of 128 needs wider ones.
        assert_eq!(size(&largest), 806 - 64);
        let widest = Message::ContactRequest(Box::new(ContactRequest {
            card: card(false),
            invitation: Some(InvitationCapability::from_bytes([5; 16])),
            display_name: DisplayName::new(&"\u{e9}".repeat(64)).unwrap(),
            introduction: IntroductionText::new(&"b".repeat(512)).unwrap(),
        }));
        assert_eq!(size(&widest), MAX_UNCONFIRMED_BODY_LEN);
    }

    #[test]
    fn truncated_bodies_are_rejected() {
        for message in samples() {
            let body = message.encode_body().unwrap();
            if body.is_empty() {
                continue;
            }
            let short = &body[..body.len() - 1];
            assert!(
                decode(message.message_type(), short).is_err(),
                "{:?}",
                message.message_type()
            );
        }
    }

    #[test]
    fn trailing_bytes_are_rejected() {
        for message in samples() {
            let mut body = message.encode_body().unwrap();
            body.push(0);
            assert!(
                decode(message.message_type(), &body).is_err(),
                "{:?}",
                message.message_type()
            );
        }
    }

    #[test]
    fn empty_messages_reject_any_body() {
        assert_eq!(
            decode(MessageType::Close, &[0]),
            Err(ProtocolError::BadMessageLength)
        );
        assert_eq!(
            decode(MessageType::ContactAccept, &[0]),
            Err(ProtocolError::BadMessageLength)
        );
    }

    #[test]
    fn chat_text_field_limits() {
        let mut body = vec![0x44; 16];
        body.extend_from_slice(&[0, 0]);
        assert_eq!(
            decode(MessageType::ChatMessage, &body),
            Err(ProtocolError::InvalidValue)
        );

        // Declared length one over the maximum, with no data behind it. The
        // declared length alone is enough to reject.
        let mut body = vec![0x44; 16];
        body.extend_from_slice(&u16::try_from(MAX_CHAT_TEXT_LEN + 1).unwrap().to_be_bytes());
        assert_eq!(
            decode(MessageType::ChatMessage, &body),
            Err(ProtocolError::FieldTooLong)
        );

        let longest = Message::ChatMessage {
            id: id(),
            text: ChatText::new(&"a".repeat(MAX_CHAT_TEXT_LEN)).unwrap(),
        };
        let body = longest.encode_body().unwrap();
        assert_eq!(body.len(), 16 + 2 + MAX_CHAT_TEXT_LEN);
        assert_eq!(decode(MessageType::ChatMessage, &body), Ok(longest));
    }

    #[test]
    fn invalid_text_in_a_body_is_rejected() {
        let mut body = vec![0x44; 16];
        body.extend_from_slice(&[0, 2, 0xff, 0xfe]);
        assert_eq!(
            decode(MessageType::ChatMessage, &body),
            Err(ProtocolError::InvalidUtf8)
        );

        let mut body = vec![0x33; 16];
        body.extend_from_slice(&0_u64.to_be_bytes());
        body.extend_from_slice(&[0, 3]);
        body.extend_from_slice(b"a/b");
        assert_eq!(
            decode(MessageType::FileOffer, &body),
            Err(ProtocolError::ForbiddenCharacter)
        );
    }

    #[test]
    fn file_offer_size_is_bounded() {
        let mut body = vec![0x33; 16];
        body.extend_from_slice(&(MAX_FILE_SIZE + 1).to_be_bytes());
        body.extend_from_slice(&[0, 1, b'a']);
        assert_eq!(
            decode(MessageType::FileOffer, &body),
            Err(ProtocolError::InvalidValue)
        );

        let mut body = vec![0x33; 16];
        body.extend_from_slice(&MAX_FILE_SIZE.to_be_bytes());
        body.extend_from_slice(&[0, 1, b'a']);
        assert!(decode(MessageType::FileOffer, &body).is_ok());

        let too_big = Message::FileOffer {
            transfer: transfer(),
            size: MAX_FILE_SIZE + 1,
            filename: Filename::new("a").unwrap(),
        };
        assert_eq!(too_big.encode_body(), Err(ProtocolError::InvalidValue));
    }

    #[test]
    fn file_accept_offset_is_bounded() {
        let mut body = vec![0x33; 16];
        body.extend_from_slice(&(MAX_FILE_SIZE + 1).to_be_bytes());
        assert_eq!(
            decode(MessageType::FileAccept, &body),
            Err(ProtocolError::InvalidValue)
        );

        let mut body = vec![0x33; 16];
        body.extend_from_slice(&MAX_FILE_SIZE.to_be_bytes());
        assert!(decode(MessageType::FileAccept, &body).is_ok());

        // The layout of version 1 before Phase 8, the identifier alone, is
        // too short now.
        assert_eq!(
            decode(MessageType::FileAccept, &[0x33; 16]),
            Err(ProtocolError::BadMessageLength)
        );

        let too_big = Message::FileAccept {
            transfer: transfer(),
            offset: MAX_FILE_SIZE + 1,
        };
        assert_eq!(too_big.encode_body(), Err(ProtocolError::InvalidValue));
    }

    #[test]
    fn file_chunk_limits() {
        assert_eq!(
            FileChunk::new(transfer(), Vec::new()),
            Err(ProtocolError::InvalidValue)
        );
        assert_eq!(
            FileChunk::new(transfer(), vec![0; MAX_FILE_CHUNK_LEN + 1]),
            Err(ProtocolError::FieldTooLong)
        );
        let full =
            Message::FileChunk(FileChunk::new(transfer(), vec![9; MAX_FILE_CHUNK_LEN]).unwrap());
        let body = full.encode_body().unwrap();
        assert_eq!(body.len(), crate::limits::MAX_MESSAGE_BODY_LEN);
        assert_eq!(decode(MessageType::FileChunk, &body), Ok(full));

        let mut empty = vec![0x33; 16];
        empty.extend_from_slice(&[0, 0]);
        assert_eq!(
            decode(MessageType::FileChunk, &empty),
            Err(ProtocolError::InvalidValue)
        );
    }

    #[test]
    fn presence_byte_must_be_zero_or_one() {
        let request = &samples()[4];
        let mut body = request.encode_body().unwrap();
        assert_eq!(body[145], 0);
        body[145] = 2;
        assert_eq!(
            decode(MessageType::ContactRequest, &body),
            Err(ProtocolError::InvalidValue)
        );
    }

    #[test]
    fn a_card_with_an_invitation_is_rejected_inside_messages() {
        let Message::ContactRequest(mut request) = samples().swap_remove(4) else {
            panic!("sample 4 is a contact request");
        };
        let plain = Message::ContactRequest(request.clone())
            .encode_body()
            .unwrap();
        request.card = card(true);
        assert_eq!(
            Message::ContactRequest(request).encode_body(),
            Err(ProtocolError::InvalidValue)
        );
        // The card with a capability is 16 bytes longer than the field. Its
        // first 145 bytes do not form a valid card.
        let mut body = card(true).encode().to_vec();
        body.extend_from_slice(&plain[CARD_LEN..]);
        assert!(decode(MessageType::ContactRequest, &body).is_err());
        body.drain(CARD_LEN..CARD_LEN + 16);
        assert_eq!(body.len(), plain.len());
        assert!(decode(MessageType::ContactRequest, &body).is_err());
    }

    #[test]
    fn an_update_is_of_one_identity_and_ends_at_its_head() {
        let credential = |events: u8| ALICE.credential(events - 1, 1, 1, 1);
        let new = |log: &KeyLog, events| EndpointUpdate::new(log, credential(events).credential());
        // Under the head, with the last 7 events at most.
        let update = new(&ALICE.log(9), 9).unwrap();
        assert_eq!(update.page().count(), 9);
        assert_eq!(update.page().first_sequence(), 2);
        assert_eq!(update.page().events().len(), 7);
        assert_eq!(update.credential(), credential(9).credential());
        // Not under an earlier state, nor with another's log.
        assert_eq!(new(&ALICE.log(2), 1).err(), Some(V1Error::NotHead));
        assert_eq!(new(&BOB.log(1), 1).err(), Some(V1Error::WrongIdentity));
        // After the abandonment the last credential is what there is.
        let ended = ALICE.ended(2);
        let update = new(&ended, 2).unwrap();
        assert_eq!(update.page().count(), 3);
    }

    #[test]
    fn a_page_is_decoded_for_the_place_where_it_is_due() {
        let body = page().encode_body().unwrap();
        let at = |place| Message::decode(MessageType::LogPage, &body, place);
        assert_eq!(at(Some(PagePlace::At(1))), Ok(page()));
        // Past the end of the log is its last event.
        assert_eq!(at(Some(PagePlace::At(9))), Ok(page()));
        assert_eq!(at(None), Err(ProtocolError::MessageNotPermitted));
        for elsewhere in [
            PagePlace::At(0),
            PagePlace::InitiatorFirst,
            PagePlace::Update,
        ] {
            assert_eq!(at(Some(elsewhere)), Err(ProtocolError::InvalidValue));
        }
        // The page of an update is the one of an update, wherever a page is
        // due.
        let body = update(1).encode_body().unwrap();
        for place in [None, DUE] {
            assert_eq!(
                Message::decode(MessageType::EndpointUpdate, &body, place),
                Ok(update(1))
            );
        }
    }

    #[test]
    fn debug_output_shows_no_content() {
        // Nothing but the type: no text, no nonce, no digest, no size, no
        // identifier.
        for message in samples() {
            assert_eq!(
                format!("{message:?}"),
                format!("Message({:?})", message.message_type())
            );
        }
        let request = samples().swap_remove(3);
        let Message::ContactRequest(request) = request else {
            panic!("sample 3 is a contact request");
        };
        let text = format!("{request:?}");
        assert!(!text.contains("Alice"));
        assert!(!text.contains("conference"));
        assert!(!text.contains("5, 5"));
        assert_eq!(
            format!("{:?}", FileChunk::new(transfer(), vec![0xAB; 4]).unwrap()),
            "FileChunk([redacted])"
        );
    }

    #[test]
    fn oracle_3_no_message_states_a_reason() {
        // T-ORACLE-3. The messages that exist before a session is confirmed
        // are Close, ContactRequest and ContactAccept. Close and
        // ContactAccept have empty bodies and accept no other, so they
        // cannot say why. A ContactRequest carries only its sender's own
        // card, name and introduction. There is no message that says
        // "blocked", "former contact" or "not in the contact list".
        use super::super::{SessionState, frame::Expected};

        let unconfirmed: Vec<MessageType> = MessageType::ALL
            .into_iter()
            .filter(|message| Expected::from(SessionState::AuthenticatedUnknown).permits(*message))
            .collect();
        assert_eq!(
            unconfirmed,
            [
                MessageType::Close,
                MessageType::ContactRequest,
                MessageType::ContactAccept
            ]
        );

        for message in [Message::Close, Message::ContactAccept] {
            assert_eq!(message.encode_body().unwrap(), Vec::<u8>::new());
            for byte in 0..=255_u8 {
                assert!(decode(message.message_type(), &[byte]).is_err());
            }
        }
    }
}
