//! Message body decoder: for every message type, arbitrary bytes either fail
//! or decode to a message that encodes back to exactly the same bytes.
//!
//! The first input byte selects the message type. For a LogPage the next
//! eight bytes are the sequence number at which a page is due (big endian,
//! `docs/PROTOCOL.md` section 8.10); the rest is the body.

#![no_main]

use libfuzzer_sys::fuzz_target;
use monolith_protocol::v1::body::Message;
use monolith_protocol::v1::{MessageType, PagePlace};

fuzz_target!(|data: &[u8]| {
    let Some((selector, rest)) = data.split_first() else {
        return;
    };
    let types = MessageType::ALL;
    let message_type = types[usize::from(*selector) % types.len()];
    let (page, body) = if message_type == MessageType::LogPage {
        let Some((from, body)) = rest.split_first_chunk::<8>() else {
            return;
        };
        (Some(PagePlace::At(u64::from_be_bytes(*from))), body)
    } else {
        (None, rest)
    };
    if let Ok(message) = Message::decode(message_type, body, page) {
        assert_eq!(message.message_type(), message_type);
        assert_eq!(message.encode_body().as_deref(), Ok(body));
    }
});
