//! The card (`docs/PROTOCOL.md` sections 11.1 to 11.3).

use core::fmt;

use monolith_identity::redact::REDACTED;
use monolith_identity::v1::{IDENTITY_LEN, Identity, SUITE, label, labelled_hash};
use monolith_identity::{EndpointEpoch, ONION_SERVICE_KEY_LEN, OnionServiceKey, base32};
use zeroize::Zeroizing;

use super::credential::Credential;
use super::{ENDPOINT_ONION_V3, V1Error};
use crate::card::InvitationCapability;
use crate::codec::{Reader, Writer};
use crate::limits::{INVITATION_CAPABILITY_LEN, MAX_CONTACT_CARD_TEXT_LEN};

/// Length of a card without an invitation capability.
pub const CARD_LEN: usize = 145;

/// Length of a card with an invitation capability.
pub const CARD_WITH_CAPABILITY_LEN: usize = CARD_LEN + INVITATION_CAPABILITY_LEN;

/// The prefix of the text form. The "1" is the version of the card.
pub const CARD_TEXT_PREFIX: &str = "MONOLITH1:";

/// The version byte of a card.
const CARD_VERSION: u8 = 0x01;

/// Flag bit 0: the capability is present.
const FLAG_CAPABILITY: u8 = 0x01;

/// Length of the check bytes.
const CHECK_LEN: usize = 4;

/// A card that passed the validation of section 11.2: an unverified claim
/// about an identity, its key state, transport commitment, epoch and
/// endpoint, taken as true only when a credential that matches it verified
/// with the identity's log (section 11.6).
#[derive(Clone, PartialEq, Eq)]
pub struct Card {
    identity: Identity,
    key_state: [u8; 32],
    transport_commitment: [u8; 32],
    epoch: EndpointEpoch,
    endpoint: OnionServiceKey,
    capability: Option<InvitationCapability>,
}

impl Card {
    /// The card of a credential, with or without an invitation capability.
    /// A card is made from a credential the identity signed, so it states
    /// what the credential states.
    pub fn for_credential(
        credential: &Credential,
        capability: Option<InvitationCapability>,
    ) -> Self {
        Self {
            identity: *credential.identity(),
            key_state: *credential.key_state(),
            transport_commitment: credential.transport().commitment(),
            epoch: credential.epoch(),
            endpoint: *credential.endpoint(),
            capability,
        }
    }

    /// The same statement with another invitation capability, or with none.
    pub fn with_capability(&self, capability: Option<InvitationCapability>) -> Self {
        Self {
            capability,
            ..self.clone()
        }
    }

    /// The binary form: 145 bytes, 161 with a capability.
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut writer = Writer::with_capacity(CARD_WITH_CAPABILITY_LEN);
        writer.u8(CARD_VERSION);
        writer.u8(SUITE);
        writer.raw(self.identity.as_bytes());
        writer.raw(&self.key_state);
        writer.raw(&self.transport_commitment);
        writer.u64(self.epoch.get());
        writer.raw(&ENDPOINT_ONION_V3);
        writer.raw(self.endpoint.as_bytes());
        match &self.capability {
            Some(capability) => {
                writer.u8(FLAG_CAPABILITY);
                writer.raw(capability.expose());
            }
            None => writer.u8(0),
        }
        let mut bytes = Zeroizing::new(writer.into_bytes());
        let check = check_bytes(&bytes);
        bytes.extend_from_slice(&check);
        bytes
    }

    /// Validates a binary card, in the order of section 11.2; the first
    /// failure rejects it:
    ///
    /// 1. the length is 145 or 161 bytes;
    /// 2. the version is 0x01 and the suite is 0x01;
    /// 3. the endpoint type is 0x03 and its length 32;
    /// 4. the check bytes match;
    /// 5. the flags are 0x00 with a length of 145, 0x01 with 161;
    /// 6. the epoch is at least 1;
    /// 7. the endpoint is a valid onion service key.
    pub fn decode(bytes: &[u8]) -> Result<Self, V1Error> {
        if bytes.len() != CARD_LEN && bytes.len() != CARD_WITH_CAPABILITY_LEN {
            return Err(V1Error::Length);
        }
        let (body, check) = bytes
            .split_last_chunk::<CHECK_LEN>()
            .ok_or(V1Error::Length)?;
        let mut reader = Reader::new(body);
        let version = read::<1>(&mut reader)?;
        let suite = read::<1>(&mut reader)?;
        let identity = Identity::from_bytes(read::<IDENTITY_LEN>(&mut reader)?);
        let key_state = read::<32>(&mut reader)?;
        let transport_commitment = read::<32>(&mut reader)?;
        let epoch = u64::from_be_bytes(read(&mut reader)?);
        let endpoint_type = read::<2>(&mut reader)?;
        let endpoint = read::<ONION_SERVICE_KEY_LEN>(&mut reader)?;
        let [flags] = read::<1>(&mut reader)?;
        let capability = if reader.remaining() == INVITATION_CAPABILITY_LEN {
            Some(InvitationCapability::from_bytes(read(&mut reader)?))
        } else {
            None
        };
        reader.finish().map_err(|_| V1Error::Length)?;

        if version != [CARD_VERSION] || suite != [SUITE] {
            return Err(V1Error::Version);
        }
        if endpoint_type != ENDPOINT_ONION_V3 {
            return Err(V1Error::Endpoint);
        }
        if *check != check_bytes(body) {
            return Err(V1Error::CheckBytes);
        }
        let expected_flags = if capability.is_some() {
            FLAG_CAPABILITY
        } else {
            0
        };
        if flags != expected_flags {
            return Err(V1Error::Flags);
        }
        let epoch = EndpointEpoch::new(epoch).map_err(|_| V1Error::Epoch)?;
        let endpoint = OnionServiceKey::from_bytes(&endpoint)?;
        Ok(Self {
            identity,
            key_state,
            transport_commitment,
            epoch,
            endpoint,
            capability,
        })
    }

    /// The text form, `"MONOLITH1:" || base32(card)`, upper case, no
    /// padding: 242 characters, 268 with a capability.
    pub fn to_text(&self) -> Zeroizing<String> {
        let binary = self.encode();
        let encoded = Zeroizing::new(base32::encode(&binary));
        let mut text = Zeroizing::new(String::with_capacity(
            CARD_TEXT_PREFIX.len().saturating_add(encoded.len()),
        ));
        text.push_str(CARD_TEXT_PREFIX);
        text.push_str(&encoded);
        text
    }

    /// Parses the text form (section 11.3): input longer than
    /// `MAX_CONTACT_CARD_TEXT_LEN` bytes is rejected; ASCII space, tab, CR
    /// and LF are removed wherever they occur; letters are accepted in
    /// either case; any other character, a wrong prefix, or unused trailing
    /// bits that are not zero reject the input. The bytes are then
    /// validated as in section 11.2.
    pub fn from_text(input: &str) -> Result<Self, V1Error> {
        if input.len() > MAX_CONTACT_CARD_TEXT_LEN {
            return Err(V1Error::TooLong);
        }
        let mut compact = Zeroizing::new(String::with_capacity(input.len()));
        for character in input.chars() {
            match character {
                ' ' | '\t' | '\r' | '\n' => {}
                c if c.is_ascii_graphic() => compact.push(c),
                _ => return Err(V1Error::Encoding),
            }
        }
        let (prefix, encoded) = compact
            .split_at_checked(CARD_TEXT_PREFIX.len())
            .ok_or(V1Error::Encoding)?;
        if !prefix.eq_ignore_ascii_case(CARD_TEXT_PREFIX) {
            return Err(V1Error::Encoding);
        }
        let bytes = Zeroizing::new(
            base32::decode(encoded, CARD_WITH_CAPABILITY_LEN).map_err(|_| V1Error::Encoding)?,
        );
        Self::decode(&bytes)
    }

    /// The identity.
    pub const fn identity(&self) -> &Identity {
        &self.identity
    }

    /// The key state: the digest of the event the credential is under.
    pub const fn key_state(&self) -> &[u8; 32] {
        &self.key_state
    }

    /// The transport commitment of the credential.
    pub const fn transport_commitment(&self) -> &[u8; 32] {
        &self.transport_commitment
    }

    /// The epoch of the credential.
    pub const fn epoch(&self) -> EndpointEpoch {
        self.epoch
    }

    /// The endpoint.
    pub const fn endpoint(&self) -> &OnionServiceKey {
        &self.endpoint
    }

    /// The invitation capability, if the card carries one.
    pub const fn capability(&self) -> Option<&InvitationCapability> {
        self.capability.as_ref()
    }
}

fn read<const N: usize>(reader: &mut Reader<'_>) -> Result<[u8; N], V1Error> {
    reader.array::<N>().map_err(|_| V1Error::Length)
}

/// The first 4 bytes of `H("MONOLITH-V1-CARD-CHECK", card before the check
/// bytes)`.
fn check_bytes(body: &[u8]) -> [u8; CHECK_LEN] {
    let hash = labelled_hash(label::CARD_CHECK, &[body]);
    *hash.first_chunk::<CHECK_LEN>().unwrap_or(&[0; CHECK_LEN])
}

impl fmt::Debug for Card {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Card({REDACTED})")
    }
}
