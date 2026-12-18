//! The payload of a vault of format 2: the records of Monolith Protocol v1,
//! one set per local identity (`docs/STORAGE.md` section 3.4).
//!
//! The layout follows the wire format: big-endian integers, presence bytes
//! for optional fields, and one valid encoding for every value. Events,
//! credentials and secrets have fixed lengths and are stored as they are;
//! cards and texts carry a 16-bit length.
//!
//! ```text
//! payload    u16 version (3), u32 records length, records, zero padding
//! records    u16 identity count, identity*
//! identity   u8 tag (2), identity id [16], identity [32], restoring u8,
//!            kit u8 (0 waiting, 1 confirmed, 2 declined), log, presence + event (second history),
//!            presence + authority secret [64], transport secret [96],
//!            credential [5079], presence + onion secret [64],
//!            presence + retired commitment [32],
//!            presence + change, request mode u8, presence + label,
//!            u8 invitation count, invitation*, u16 contact count, contact*,
//!            u16 blocked count, identity [32]*,
//!            u16 declined count, identity [32]* (oldest first)
//! log        u32 event count, event [7446]*
//! change     transport secret [96], credential [5079], switched u8
//! invitation capability [16], presence + label
//! contact    contact id [16], kind u8 (1 requested, 2 accepted),
//!            identity [32], dial endpoint [32], log, presence + event (second history),
//!            presence + not kept (count u64, head [32], abandoned u8),
//!            active, presence + credential (authorized successor),
//!            presence + credential (pending successor), imported u8,
//!            presence + retired commitment [32], presence + capability [16],
//!            presence + card (imported), verified u8, presence + alias,
//!            announced u8, promoted u8
//! active     1, card | 2, credential [5079]
//! card       u16 length, the card as on the wire
//! label      u16 length, display-name text
//! ```
//!
//! Nothing is read on trust (`docs/SECURITY_INVARIANTS.md` S81, C9 of the
//! Stage 3 plan): a log is decoded event by event and verified from its
//! inception ([`KeyLog::new`]), so that only a valid log makes a key state;
//! a second history is checked against it; every credential verifies under
//! the event of that log it names; the records of contacts are rebuilt with
//! [`HeldIdentity::restore`]; an authority secret, if there is one, has to
//! be the one of the head. A reader that meets a version or a tag it does not know refuses the
//! payload, and every count is checked against what is left of it before
//! anything is allocated.
//!
//! What is not here: the rotation keys of a recovery kit, which a backup
//! never holds (S80; [`crate::kits`]), and the requests in the queue, which
//! live in memory.

use core::fmt;
use std::collections::HashSet;

use monolith_identity::redact::Redacted;
use monolith_identity::v1::{
    COMPOSITE_SECRET_KEY_LEN, CompositeSecretKey, EVENT_LEN, IDENTITY_LEN, Identity, KeyEvent,
    KeyLog, SecondHistory,
};
use monolith_identity::{ONION_SERVICE_KEY_LEN, OnionServiceKey};
use monolith_protocol::card::InvitationCapability;
use monolith_protocol::codec::{Reader, Writer};
use monolith_protocol::contact::RequestMode;
use monolith_protocol::limits::{
    INVITATION_CAPABILITY_LEN, MAX_ACTIVE_INVITATIONS, MAX_DISPLAY_NAME_LEN, MAX_VAULT_FILE_LEN,
};
use monolith_protocol::text::DisplayName;
use monolith_protocol::v1::limits::VAULT_USER_RESERVE;
use monolith_protocol::v1::{
    ActiveCredential, CARD_LEN, CARD_WITH_CAPABILITY_LEN, CREDENTIAL_LEN, Card, Credential,
    Credentials, HeldIdentity, NotKept, RecordKind, VerifiedCredential,
};
use zeroize::Zeroizing;

use crate::StorageError;
use crate::record::{ContactId, IdentityId, ONION_SECRET_LEN, RECORD_ID_LEN, ceiling};
use crate::vault::{HEADER_LEN, PADDING_BLOCK};

/// The payload version of a vault of format 2. Versions 1 and 2 were those
/// of the classical vault, which this build does not read.
pub const PAYLOAD_VERSION: u16 = 3;

/// The tag of an identity record.
const IDENTITY_TAG: u8 = 2;

/// Length of the secret of a pair of transport keys: the X25519 secret and
/// the seed of the ML-KEM-1024 pair (`monolith-session`).
pub const TRANSPORT_SECRET_LEN: usize = 32 + 64;

/// Length of a transport commitment.
const COMMITMENT_LEN: usize = 32;

/// The largest payload a vault file holds: what is left of
/// `MAX_VAULT_FILE_LEN` after the header and the tag, in whole blocks of
/// padding.
pub const MAX_PAYLOAD_LEN: usize = (MAX_FILE_LEN - HEADER_LEN - 16) / PADDING_BLOCK * PADDING_BLOCK;

/// [`MAX_VAULT_FILE_LEN`] in the type of lengths in memory.
const MAX_FILE_LEN: usize = 32 * 1024 * 1024;

/// The largest payload that a change a peer causes, or a new contact, may
/// leave: the rest is kept for the user's own changes (P14). A change of
/// the user's own, a rotation, a block or the removal of a contact, may use
/// it up to [`MAX_PAYLOAD_LEN`].
pub const MAX_PEER_PAYLOAD_LEN: usize = MAX_PAYLOAD_LEN - VAULT_USER_RESERVE;

/// What each contact counts beyond its encoding, so that the evidence of a
/// second history or the head of a log that was not kept always fits: a
/// contact that a peer can only close never needs more room than it was
/// given (P14).
pub const CONTACT_RESERVE: usize = EVENT_LEN + NOT_KEPT_LEN;

/// The head of a log that was not kept, as stored.
const NOT_KEPT_LEN: usize = 8 + 32 + 1;

/// What the payload counts before its identities: version, length and the
/// count of identities.
pub const PAYLOAD_ACCOUNTED_BASE: usize = 2 + 4 + 2;

/// What a blocked or declined identity counts.
pub const LISTED_ACCOUNTED_LEN: usize = IDENTITY_LEN;

/// What a local identity counts without its contacts and the identities it
/// blocked or declined, with `events` events in its log: every part of it
/// that is not its log at its largest (a change of transport keys, the
/// evidence of a second history, the label, a full set of invitations), so
/// that only a change of its log needs room (P14).
pub const fn identity_accounted_len(events: usize) -> usize {
    const FIXED: usize = 1
        + RECORD_ID_LEN
        + IDENTITY_LEN
        + 1
        + 1
        + 4
        + (1 + EVENT_LEN)
        + (1 + COMPOSITE_SECRET_KEY_LEN)
        + TRANSPORT_SECRET_LEN
        + CREDENTIAL_LEN
        + (1 + ONION_SECRET_LEN)
        + (1 + COMMITMENT_LEN)
        + (1 + TRANSPORT_SECRET_LEN + CREDENTIAL_LEN + 1)
        + 1
        + (1 + 2 + MAX_DISPLAY_NAME_LEN)
        + 1
        + MAX_ACTIVE_INVITATIONS * (INVITATION_CAPABILITY_LEN + 1 + 2 + MAX_DISPLAY_NAME_LEN)
        + 2
        + 2
        + 2;
    FIXED.saturating_add(events.saturating_mul(EVENT_LEN))
}

/// What the record of a contact counts against the limits of P14: its
/// length without the evidence of a second history and the head of a log
/// not kept, and [`CONTACT_RESERVE`] for them, so that marking a contact
/// never needs more room than it had.
pub fn contact_accounted_len(held: &HeldIdentity, alias: Option<&DisplayName>) -> usize {
    total(&[contact_base_len(held, alias), CONTACT_RESERVE])
}

const _: () = assert!(MAX_FILE_LEN as u64 == MAX_VAULT_FILE_LEN);
const _: () = assert!(MAX_PAYLOAD_LEN.is_multiple_of(PADDING_BLOCK));
const _: () = assert!(MAX_PAYLOAD_LEN + HEADER_LEN + 16 <= MAX_FILE_LEN);
const _: () = assert!(MAX_PEER_PAYLOAD_LEN < MAX_PAYLOAD_LEN);

/// Everything a vault holds.
#[derive(Debug, Default)]
pub struct Contents {
    /// The local identities, each with everything that belongs to it.
    pub identities: Vec<StoredIdentity>,
}

/// A local identity and everything that belongs to it.
///
/// `Debug` prints no secret.
pub struct StoredIdentity {
    /// The durable identifier of the identity.
    pub id: IdentityId,
    /// The identity's own log, verified from its inception.
    pub log: KeyLog,
    /// A second history of the identity that a contact showed while the
    /// device restored it (`docs/PROTOCOL.md` section 19.3, condition 3).
    pub conflict: Option<SecondHistory>,
    /// The identity was restored from a backup and signs nothing until the
    /// conditions of section 19.3 hold.
    pub restoring: bool,
    /// What the user did with the kit of the head of [`Self::log`].
    pub kit: KitState,
    /// The authority keys of the head of [`Self::log`]. `None` once the
    /// identity is abandoned, and on a device restored from a backup once
    /// it took a later head from a contact: it signs nothing with the keys
    /// of the backup.
    pub authority: Option<CompositeSecretKey>,
    /// The secret of the transport keys that answer now.
    pub transport: Zeroizing<[u8; TRANSPORT_SECRET_LEN]>,
    /// The credential of those keys, under an event of [`Self::log`].
    pub credential: VerifiedCredential,
    /// The secret key of the Onion Service, in Tor's format, once Tor has
    /// returned it.
    pub onion_secret: Option<Zeroizing<[u8; ONION_SECRET_LEN]>>,
    /// The commitment to the transport keys retired last, which a fetch
    /// request may still name (section 18.2).
    pub retired: Option<[u8; COMMITMENT_LEN]>,
    /// A change of the local transport keys in progress (section 11.4).
    pub change: Option<StoredChange>,
    /// Which requests from strangers are considered.
    pub request_mode: RequestMode,
    /// The local label of the identity. Never sent.
    pub label: Option<DisplayName>,
    /// The active set of invitation capabilities.
    pub invitations: Vec<StoredInvitation>,
    /// Requested and accepted contacts.
    pub contacts: Vec<StoredContact>,
    /// Blocked identities.
    pub blocked: Vec<Identity>,
    /// Declined identities, oldest first.
    pub declined: Vec<Identity>,
}

/// What the user did with the recovery kit made for the head of a local
/// identity's log (`docs/IDENTITY_LIFECYCLE.md` section 5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KitState {
    /// The kit waits for the user. Its secret is in the kit file
    /// ([`crate::kits`]), if that still holds it.
    Waiting,
    /// The user confirmed the kit; the device holds no rotation key.
    Confirmed,
    /// The user declined the kit; the identity can never rotate, be
    /// recovered or be abandoned.
    Declined,
}

/// A change of the local transport keys in progress (`docs/PROTOCOL.md`
/// section 11.4). `Debug` prints no secret.
pub struct StoredChange {
    /// The secret of the new transport keys.
    pub transport: Zeroizing<[u8; TRANSPORT_SECRET_LEN]>,
    /// Their credential, under the same event as the current one or a later
    /// one.
    pub credential: VerifiedCredential,
    /// The identity answers with the new keys (step 4).
    pub switched: bool,
}

/// One member of the active set of invitation capabilities.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredInvitation {
    /// The capability.
    pub capability: InvitationCapability,
    /// Its local label. Never part of a card or sent.
    pub label: Option<DisplayName>,
}

/// A requested or accepted contact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredContact {
    /// The durable identifier of the record.
    pub id: ContactId,
    /// [`RecordKind::Requested`] or [`RecordKind::Accepted`].
    pub kind: RecordKind,
    /// What is held of the identity: its log, a conflict, its credentials,
    /// a card imported and not yet fetched, the head of a log not kept.
    pub held: HeldIdentity,
    /// The endpoint the user confirmed for dialing (`docs/PROTOCOL.md`
    /// section 11.4, dialing): only a credential that states it is dialed.
    pub dial: OnionServiceKey,
    /// The user verified the fingerprint out of band.
    pub verified: bool,
    /// The user's local name for the contact. Never sent.
    pub alias: Option<DisplayName>,
    /// The credential of a change of the local transport keys was sent to
    /// this contact on a confirmed session of the old keys.
    pub announced: bool,
    /// This contact confirmed a session made with the new local keys.
    pub promoted: bool,
}

impl fmt::Debug for StoredIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredIdentity")
            .field("id", &self.id)
            .field("log", &self.log)
            .field("conflict", &self.conflict)
            .field("restoring", &self.restoring)
            .field("kit", &self.kit)
            .field("authority", &self.authority)
            .field("transport", &Redacted::new(()))
            .field("credential", &self.credential)
            .field(
                "onion_secret",
                &self.onion_secret.as_ref().map(|_| Redacted::new(())),
            )
            .field("retired", &self.retired.is_some())
            .field("change", &self.change)
            .field("request_mode", &self.request_mode)
            .field("label", &self.label)
            .field("invitations", &self.invitations)
            .field("contacts", &self.contacts)
            .field("blocked", &self.blocked.len())
            .field("declined", &self.declined.len())
            .finish()
    }
}

impl fmt::Debug for StoredChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredChange")
            .field("transport", &Redacted::new(()))
            .field("credential", &self.credential)
            .field("switched", &self.switched)
            .finish()
    }
}

fn format<E>(_: E) -> StorageError {
    StorageError::BadFormat
}

fn put_label(writer: &mut Writer, label: Option<&DisplayName>) -> Result<(), StorageError> {
    writer.presence(label.is_some());
    if let Some(label) = label {
        writer
            .bytes(label.as_bytes(), MAX_DISPLAY_NAME_LEN)
            .map_err(|_| StorageError::TooLarge)?;
    }
    Ok(())
}

fn get_label(reader: &mut Reader<'_>) -> Result<Option<DisplayName>, StorageError> {
    if !reader.presence().map_err(format)? {
        return Ok(None);
    }
    let bytes = reader.bytes(0, MAX_DISPLAY_NAME_LEN).map_err(format)?;
    DisplayName::from_bytes(bytes).map(Some).map_err(format)
}

/// The sum of the lengths of the parts of a record. No record comes near
/// the largest `usize`; a sum that did would not be encoded.
fn total(parts: &[usize]) -> usize {
    parts.iter().fold(0, |sum, part| sum.saturating_add(*part))
}

fn label_len(label: Option<&DisplayName>) -> usize {
    total(&[
        1,
        label.map_or(0, |label| total(&[2, label.as_bytes().len()])),
    ])
}

fn put_card(writer: &mut Writer, card: &Card) -> Result<(), StorageError> {
    writer
        .bytes(&card.encode(), CARD_WITH_CAPABILITY_LEN)
        .map_err(|_| StorageError::TooLarge)
}

fn get_card(reader: &mut Reader<'_>) -> Result<Card, StorageError> {
    let bytes = reader
        .bytes(CARD_LEN, CARD_WITH_CAPABILITY_LEN)
        .map_err(format)?;
    Card::decode(bytes).map_err(format)
}

fn card_len(card: &Card) -> usize {
    total(&[
        2,
        if card.capability().is_some() {
            CARD_WITH_CAPABILITY_LEN
        } else {
            CARD_LEN
        },
    ])
}

fn get_flag(reader: &mut Reader<'_>) -> Result<bool, StorageError> {
    reader.presence().map_err(format)
}

fn count_u16(count: usize, max: usize) -> Result<u16, StorageError> {
    if count > max {
        return Err(StorageError::TooLarge);
    }
    u16::try_from(count).map_err(|_| StorageError::TooLarge)
}

fn get_count(reader: &mut Reader<'_>, max: usize) -> Result<usize, StorageError> {
    let count = usize::from(reader.u16().map_err(format)?);
    if count > max {
        return Err(StorageError::BadFormat);
    }
    Ok(count)
}

fn get_u32(reader: &mut Reader<'_>) -> Result<usize, StorageError> {
    let value = u32::from_be_bytes(reader.array().map_err(format)?);
    usize::try_from(value).map_err(format)
}

fn put_u32(writer: &mut Writer, value: usize) -> Result<(), StorageError> {
    let value = u32::try_from(value).map_err(|_| StorageError::TooLarge)?;
    writer.raw(&value.to_be_bytes());
    Ok(())
}

/// Whether `bytes` can be a stored secret or identifier: not all zero, as
/// no random source gives and an unfilled buffer does.
fn usable(bytes: &[u8]) -> bool {
    bytes.iter().any(|byte| *byte != 0)
}

fn get_secret<const N: usize>(reader: &mut Reader<'_>) -> Result<Zeroizing<[u8; N]>, StorageError> {
    let bytes = Zeroizing::new(reader.array::<N>().map_err(format)?);
    if !usable(bytes.as_slice()) {
        return Err(StorageError::BadFormat);
    }
    Ok(bytes)
}

fn get_id(reader: &mut Reader<'_>) -> Result<[u8; RECORD_ID_LEN], StorageError> {
    let bytes = reader.array::<RECORD_ID_LEN>().map_err(format)?;
    if !usable(&bytes) {
        return Err(StorageError::BadFormat);
    }
    Ok(bytes)
}

fn get_identity(reader: &mut Reader<'_>) -> Result<Identity, StorageError> {
    reader
        .array::<IDENTITY_LEN>()
        .map(Identity::from_bytes)
        .map_err(format)
}

fn put_log(writer: &mut Writer, log: Option<&KeyLog>) -> Result<(), StorageError> {
    let events = log.map_or(&[][..], KeyLog::events);
    put_u32(writer, events.len())?;
    for event in events {
        writer.raw(&event.encode());
    }
    Ok(())
}

/// Reads a log and verifies it from its inception as the log of
/// `identity`. `None` for a count of zero.
fn get_log(reader: &mut Reader<'_>, identity: &Identity) -> Result<Option<KeyLog>, StorageError> {
    let count = get_u32(reader)?;
    if count == 0 {
        return Ok(None);
    }
    // Nothing is allocated for events that are not there.
    if count > reader.remaining() / EVENT_LEN {
        return Err(StorageError::BadFormat);
    }
    let mut events = Vec::with_capacity(count);
    for _ in 0..count {
        let bytes = reader.take(EVENT_LEN).map_err(format)?;
        events.push(KeyEvent::decode(bytes).map_err(format)?);
    }
    KeyLog::new(identity, events).map(Some).map_err(format)
}

fn log_len(log: Option<&KeyLog>) -> usize {
    total(&[
        4,
        log.map_or(0, |log| log.events().len().saturating_mul(EVENT_LEN)),
    ])
}

fn put_conflict(writer: &mut Writer, conflict: Option<&SecondHistory>) {
    writer.presence(conflict.is_some());
    if let Some(conflict) = conflict {
        writer.raw(&conflict.event().encode());
    }
}

/// Reads the evidence of a second history and checks it against `log`.
fn get_conflict(
    reader: &mut Reader<'_>,
    log: Option<&KeyLog>,
) -> Result<Option<SecondHistory>, StorageError> {
    if !reader.presence().map_err(format)? {
        return Ok(None);
    }
    let event = KeyEvent::decode(reader.take(EVENT_LEN).map_err(format)?).map_err(format)?;
    let log = log.ok_or(StorageError::BadFormat)?;
    log.second_history(event).map(Some).map_err(format)
}

fn put_credential(writer: &mut Writer, credential: &VerifiedCredential) {
    writer.raw(&credential.credential().encode());
}

/// Reads a credential and verifies it under the event of `log` it names.
fn get_credential(
    reader: &mut Reader<'_>,
    log: Option<&KeyLog>,
) -> Result<VerifiedCredential, StorageError> {
    let credential =
        Credential::decode(reader.take(CREDENTIAL_LEN).map_err(format)?).map_err(format)?;
    let log = log.ok_or(StorageError::BadFormat)?;
    let state = log
        .position(credential.key_state())
        .and_then(|sequence| log.state_at(sequence))
        .ok_or(StorageError::BadFormat)?;
    credential.verify_under(&state).map_err(format)
}

fn put_optional_credential(writer: &mut Writer, credential: Option<&VerifiedCredential>) {
    writer.presence(credential.is_some());
    if let Some(credential) = credential {
        put_credential(writer, credential);
    }
}

fn get_optional_credential(
    reader: &mut Reader<'_>,
    log: Option<&KeyLog>,
) -> Result<Option<VerifiedCredential>, StorageError> {
    if reader.presence().map_err(format)? {
        get_credential(reader, log).map(Some)
    } else {
        Ok(None)
    }
}

fn put_optional<const N: usize>(writer: &mut Writer, value: Option<&[u8; N]>) {
    writer.presence(value.is_some());
    if let Some(value) = value {
        writer.raw(value);
    }
}

fn get_optional<const N: usize>(reader: &mut Reader<'_>) -> Result<Option<[u8; N]>, StorageError> {
    if reader.presence().map_err(format)? {
        reader.array::<N>().map(Some).map_err(format)
    } else {
        Ok(None)
    }
}

fn optional_len(present: bool, len: usize) -> usize {
    total(&[1, if present { len } else { 0 }])
}

const fn request_mode_code(mode: RequestMode) -> u8 {
    match mode {
        RequestMode::Invitation => 0,
        RequestMode::Open => 1,
        RequestMode::Closed => 2,
    }
}

fn get_request_mode(reader: &mut Reader<'_>) -> Result<RequestMode, StorageError> {
    match reader.u8().map_err(format)? {
        0 => Ok(RequestMode::Invitation),
        1 => Ok(RequestMode::Open),
        2 => Ok(RequestMode::Closed),
        _ => Err(StorageError::BadFormat),
    }
}

fn kind_code(kind: RecordKind) -> Result<u8, StorageError> {
    match kind {
        RecordKind::Requested => Ok(1),
        RecordKind::Accepted => Ok(2),
        RecordKind::None | RecordKind::Declined | RecordKind::Blocked => {
            Err(StorageError::Internal)
        }
    }
}

fn get_kind(reader: &mut Reader<'_>) -> Result<RecordKind, StorageError> {
    match reader.u8().map_err(format)? {
        1 => Ok(RecordKind::Requested),
        2 => Ok(RecordKind::Accepted),
        _ => Err(StorageError::BadFormat),
    }
}

fn put_identities(writer: &mut Writer, list: &[Identity], max: usize) -> Result<(), StorageError> {
    writer.u16(count_u16(list.len(), max)?);
    for identity in list {
        writer.raw(identity.as_bytes());
    }
    Ok(())
}

fn get_identities(reader: &mut Reader<'_>, max: usize) -> Result<Vec<Identity>, StorageError> {
    let count = get_count(reader, max)?;
    let mut list = Vec::with_capacity(count.min(reader.remaining() / IDENTITY_LEN));
    let mut seen = HashSet::with_capacity(list.capacity());
    for _ in 0..count {
        let identity = get_identity(reader)?;
        if !seen.insert(identity) {
            return Err(StorageError::BadFormat);
        }
        list.push(identity);
    }
    Ok(list)
}

impl Contents {
    /// Encodes the payload, without padding.
    ///
    /// Fails with [`StorageError::TooLarge`] if a count is above its ceiling
    /// or the payload above [`MAX_PAYLOAD_LEN`], and with
    /// [`StorageError::Internal`] for a contact whose kind is not requested
    /// or accepted.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, StorageError> {
        let len = self.encoded_len();
        if len > MAX_PAYLOAD_LEN {
            return Err(StorageError::TooLarge);
        }
        let mut payload = Writer::with_capacity(len);
        payload.u16(PAYLOAD_VERSION);
        put_u32(&mut payload, len.saturating_sub(6))?;
        payload.u16(count_u16(self.identities.len(), ceiling::LOCAL_IDENTITIES)?);
        for identity in &self.identities {
            identity.encode(&mut payload)?;
        }
        let payload = Zeroizing::new(payload.into_bytes());
        if payload.len() != len {
            return Err(StorageError::Internal);
        }
        Ok(payload)
    }

    /// The length of [`Self::encode`], computed without encoding.
    pub fn encoded_len(&self) -> usize {
        self.identities
            .iter()
            .map(StoredIdentity::encoded_len)
            .fold(6 + 2, usize::saturating_add)
    }

    /// What the payload counts against the limits of P14: its length, and
    /// [`CONTACT_RESERVE`] for every contact.
    pub fn accounted_len(&self) -> usize {
        self.identities
            .iter()
            .map(StoredIdentity::accounted_len)
            .fold(PAYLOAD_ACCOUNTED_BASE, usize::saturating_add)
    }

    /// Decodes a payload, verifying every log, evidence and credential in
    /// it. Padding after the records must be zero.
    ///
    /// Fails with [`StorageError::UnsupportedVersion`] for a payload
    /// version this build does not know and with [`StorageError::BadFormat`]
    /// for anything that does not validate.
    pub fn decode(payload: &[u8]) -> Result<Self, StorageError> {
        let mut reader = Reader::new(payload);
        if reader.u16().map_err(format)? != PAYLOAD_VERSION {
            return Err(StorageError::UnsupportedVersion);
        }
        let len = get_u32(&mut reader)?;
        let records = reader.take(len).map_err(format)?;
        if reader.peek().iter().any(|byte| *byte != 0) {
            return Err(StorageError::BadFormat);
        }
        let mut reader = Reader::new(records);
        let count = get_count(&mut reader, ceiling::LOCAL_IDENTITIES)?;
        let mut identities: Vec<StoredIdentity> = Vec::with_capacity(count);
        let mut contact_ids = HashSet::new();
        for _ in 0..count {
            let identity = StoredIdentity::decode(&mut reader)?;
            // An identifier names one identity and one contact record, in
            // the whole vault, and an identity is held once.
            let repeated = identities.iter().any(|held| {
                held.id == identity.id || held.log.identity() == identity.log.identity()
            });
            if repeated
                || !identity
                    .contacts
                    .iter()
                    .all(|contact| contact_ids.insert(contact.id))
            {
                return Err(StorageError::BadFormat);
            }
            identities.push(identity);
        }
        reader.finish().map_err(format)?;
        Ok(Self { identities })
    }
}

impl StoredIdentity {
    fn encode(&self, writer: &mut Writer) -> Result<(), StorageError> {
        writer.u8(IDENTITY_TAG);
        writer.raw(self.id.as_bytes());
        writer.raw(self.log.identity().as_bytes());
        writer.presence(self.restoring);
        writer.u8(match self.kit {
            KitState::Waiting => 0,
            KitState::Confirmed => 1,
            KitState::Declined => 2,
        });
        put_log(writer, Some(&self.log))?;
        put_conflict(writer, self.conflict.as_ref());
        writer.presence(self.authority.is_some());
        if let Some(authority) = &self.authority {
            writer.raw(authority.to_seed().as_slice());
        }
        writer.raw(self.transport.as_slice());
        put_credential(writer, &self.credential);
        put_optional(writer, self.onion_secret.as_deref());
        put_optional(writer, self.retired.as_ref());
        writer.presence(self.change.is_some());
        if let Some(change) = &self.change {
            writer.raw(change.transport.as_slice());
            put_credential(writer, &change.credential);
            writer.presence(change.switched);
        }
        writer.u8(request_mode_code(self.request_mode));
        put_label(writer, self.label.as_ref())?;
        writer.u8(u8::try_from(self.invitations.len())
            .ok()
            .filter(|count| usize::from(*count) <= ceiling::ACTIVE_INVITATIONS)
            .ok_or(StorageError::TooLarge)?);
        for invitation in &self.invitations {
            writer.raw(invitation.capability.expose());
            put_label(writer, invitation.label.as_ref())?;
        }
        writer.u16(count_u16(self.contacts.len(), ceiling::CONTACTS)?);
        for contact in &self.contacts {
            contact.encode(writer)?;
        }
        put_identities(writer, &self.blocked, ceiling::BLOCKED_IDENTITIES)?;
        put_identities(writer, &self.declined, ceiling::DECLINED_IDENTITIES)
    }

    /// The length of everything but the contacts.
    pub fn own_len(&self) -> usize {
        let invitations = self
            .invitations
            .iter()
            .map(|invitation| {
                total(&[
                    INVITATION_CAPABILITY_LEN,
                    label_len(invitation.label.as_ref()),
                ])
            })
            .fold(0, usize::saturating_add);
        total(&[
            1,
            RECORD_ID_LEN,
            IDENTITY_LEN,
            1,
            1,
            log_len(Some(&self.log)),
            optional_len(self.conflict.is_some(), EVENT_LEN),
            optional_len(self.authority.is_some(), COMPOSITE_SECRET_KEY_LEN),
            TRANSPORT_SECRET_LEN,
            CREDENTIAL_LEN,
            optional_len(self.onion_secret.is_some(), ONION_SECRET_LEN),
            optional_len(self.retired.is_some(), COMMITMENT_LEN),
            optional_len(
                self.change.is_some(),
                total(&[TRANSPORT_SECRET_LEN, CREDENTIAL_LEN, 1]),
            ),
            1,
            label_len(self.label.as_ref()),
            1,
            invitations,
            2,
            2,
            self.blocked.len().saturating_mul(IDENTITY_LEN),
            2,
            self.declined.len().saturating_mul(IDENTITY_LEN),
        ])
    }

    fn encoded_len(&self) -> usize {
        self.contacts
            .iter()
            .map(StoredContact::encoded_len)
            .fold(self.own_len(), usize::saturating_add)
    }

    /// What the identity counts against the limits of P14: its own part at
    /// its largest but for its log ([`identity_accounted_len`]), every
    /// contact as [`contact_accounted_len`] counts it, and every blocked or
    /// declined identity.
    pub fn accounted_len(&self) -> usize {
        let listed = self
            .blocked
            .len()
            .saturating_add(self.declined.len())
            .saturating_mul(LISTED_ACCOUNTED_LEN);
        self.contacts.iter().map(StoredContact::accounted_len).fold(
            identity_accounted_len(self.log.events().len()).saturating_add(listed),
            usize::saturating_add,
        )
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, StorageError> {
        if reader.u8().map_err(format)? != IDENTITY_TAG {
            return Err(StorageError::BadFormat);
        }
        let id = IdentityId::from_bytes(get_id(reader)?)?;
        let identity = get_identity(reader)?;
        let restoring = get_flag(reader)?;
        let kit = match reader.u8().map_err(format)? {
            0 => KitState::Waiting,
            1 => KitState::Confirmed,
            2 => KitState::Declined,
            _ => return Err(StorageError::BadFormat),
        };
        let log = get_log(reader, &identity)?.ok_or(StorageError::BadFormat)?;
        let conflict = get_conflict(reader, Some(&log))?;
        let authority = if get_flag(reader)? {
            let seed = Zeroizing::new(reader.array::<COMPOSITE_SECRET_KEY_LEN>().map_err(format)?);
            Some(CompositeSecretKey::from_seed(&seed).map_err(format)?)
        } else {
            None
        };
        // The authority keys are the head's. There are none once the
        // identity is abandoned, and none on a device restored from a
        // backup once it learned a later head: those of the backup sign
        // nothing more.
        let matches = match (&authority, log.head().authority_keys()) {
            (Some(secret), Some(public)) => secret.public_key() == public,
            (Some(_), None) => false,
            (None, _) => true,
        };
        if !matches {
            return Err(StorageError::BadFormat);
        }
        let transport = get_secret::<TRANSPORT_SECRET_LEN>(reader)?;
        let credential = get_credential(reader, Some(&log))?;
        let onion_secret = if get_flag(reader)? {
            Some(get_secret::<ONION_SECRET_LEN>(reader)?)
        } else {
            None
        };
        let retired = get_optional::<COMMITMENT_LEN>(reader)?;
        let change = if get_flag(reader)? {
            let transport = get_secret::<TRANSPORT_SECRET_LEN>(reader)?;
            let credential = get_credential(reader, Some(&log))?;
            let switched = get_flag(reader)?;
            Some(StoredChange {
                transport,
                credential,
                switched,
            })
        } else {
            None
        };
        let request_mode = get_request_mode(reader)?;
        let label = get_label(reader)?;
        let invitation_count = usize::from(reader.u8().map_err(format)?);
        if invitation_count > ceiling::ACTIVE_INVITATIONS {
            return Err(StorageError::BadFormat);
        }
        let mut invitations: Vec<StoredInvitation> = Vec::with_capacity(invitation_count);
        for _ in 0..invitation_count {
            let capability = InvitationCapability::from_bytes(
                reader
                    .array::<INVITATION_CAPABILITY_LEN>()
                    .map_err(format)?,
            );
            if invitations.iter().any(|held| held.capability == capability) {
                return Err(StorageError::BadFormat);
            }
            let label = get_label(reader)?;
            invitations.push(StoredInvitation { capability, label });
        }
        let contact_count = get_count(reader, ceiling::CONTACTS)?;
        let mut contacts: Vec<StoredContact> = Vec::new();
        let mut held = HashSet::new();
        for _ in 0..contact_count {
            let contact = StoredContact::decode(reader)?;
            let of = *contact.held.identity();
            if of == identity || !held.insert(of) {
                return Err(StorageError::BadFormat);
            }
            contacts.push(contact);
        }
        let blocked = get_identities(reader, ceiling::BLOCKED_IDENTITIES)?;
        let declined = get_identities(reader, ceiling::DECLINED_IDENTITIES)?;
        Ok(Self {
            id,
            log,
            conflict,
            restoring,
            kit,
            authority,
            transport,
            credential,
            onion_secret,
            retired,
            change,
            request_mode,
            label,
            invitations,
            contacts,
            blocked,
            declined,
        })
    }
}

impl StoredContact {
    fn encode(&self, writer: &mut Writer) -> Result<(), StorageError> {
        let held = &self.held;
        let credentials = held.credentials();
        writer.raw(self.id.as_bytes());
        writer.u8(kind_code(self.kind)?);
        writer.raw(held.identity().as_bytes());
        writer.raw(self.dial.as_bytes());
        put_log(writer, held.log())?;
        put_conflict(writer, held.conflict());
        writer.presence(held.not_kept().is_some());
        if let Some(not_kept) = held.not_kept() {
            writer.u64(not_kept.count);
            writer.raw(&not_kept.head);
            writer.presence(not_kept.abandoned);
        }
        match credentials.active() {
            ActiveCredential::Card(card) => {
                writer.u8(1);
                put_card(writer, card)?;
            }
            ActiveCredential::Credential(credential) => {
                writer.u8(2);
                put_credential(writer, credential);
            }
        }
        put_optional_credential(writer, credentials.authorized_successor());
        put_optional_credential(writer, credentials.pending_successor());
        writer.presence(credentials.pending_was_imported());
        put_optional(writer, credentials.retired());
        put_optional(
            writer,
            credentials.invitation().map(InvitationCapability::expose),
        );
        writer.presence(held.imported_card().is_some());
        if let Some(card) = held.imported_card() {
            put_card(writer, card)?;
        }
        writer.presence(self.verified);
        put_label(writer, self.alias.as_ref())?;
        writer.presence(self.announced);
        writer.presence(self.promoted);
        Ok(())
    }

    /// The length of the encoding of the record.
    pub fn encoded_len(&self) -> usize {
        let marks = [
            self.held.conflict().map_or(0, |_| EVENT_LEN),
            self.held.not_kept().map_or(0, |_| NOT_KEPT_LEN),
        ];
        total(&[
            contact_base_len(&self.held, self.alias.as_ref()),
            total(&marks),
        ])
    }

    /// What the record counts against the limits of P14
    /// ([`contact_accounted_len`]).
    pub fn accounted_len(&self) -> usize {
        contact_accounted_len(&self.held, self.alias.as_ref())
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, StorageError> {
        let id = ContactId::from_bytes(get_id(reader)?)?;
        let kind = get_kind(reader)?;
        let identity = get_identity(reader)?;
        let dial =
            OnionServiceKey::from_bytes(&reader.array::<32>().map_err(format)?).map_err(format)?;
        let log = get_log(reader, &identity)?;
        let conflict = get_conflict(reader, log.as_ref())?;
        let not_kept = if get_flag(reader)? {
            Some(NotKept {
                count: reader.u64().map_err(format)?,
                head: reader.array::<32>().map_err(format)?,
                abandoned: get_flag(reader)?,
            })
        } else {
            None
        };
        let active = match reader.u8().map_err(format)? {
            1 => ActiveCredential::Card(Box::new(get_card(reader)?)),
            2 => ActiveCredential::Credential(Box::new(get_credential(reader, log.as_ref())?)),
            _ => return Err(StorageError::BadFormat),
        };
        let authorized = get_optional_credential(reader, log.as_ref())?;
        let pending = get_optional_credential(reader, log.as_ref())?;
        let pending_imported = get_flag(reader)?;
        let retired = get_optional::<COMMITMENT_LEN>(reader)?;
        let invitation = get_optional::<INVITATION_CAPABILITY_LEN>(reader)?
            .map(InvitationCapability::from_bytes);
        let imported = if get_flag(reader)? {
            Some(get_card(reader)?)
        } else {
            None
        };
        let credentials = Credentials::restore(
            active,
            authorized,
            pending,
            pending_imported,
            retired,
            invitation,
            log.as_ref(),
        )
        .map_err(format)?;
        if *credentials.identity() != identity {
            return Err(StorageError::BadFormat);
        }
        let held = HeldIdentity::restore(log, conflict, credentials, imported, not_kept)
            .map_err(format)?;
        let verified = get_flag(reader)?;
        let alias = get_label(reader)?;
        let announced = get_flag(reader)?;
        let promoted = get_flag(reader)?;
        Ok(Self {
            id,
            kind,
            held,
            dial,
            verified,
            alias,
            announced,
            promoted,
        })
    }
}

/// The length of the record of a contact without the evidence of a second
/// history and the head of a log not kept, their presence bytes included.
fn contact_base_len(held: &HeldIdentity, alias: Option<&DisplayName>) -> usize {
    {
        let credentials = held.credentials();
        let active = match credentials.active() {
            ActiveCredential::Card(card) => card_len(card),
            ActiveCredential::Credential(_) => CREDENTIAL_LEN,
        };
        total(&[
            RECORD_ID_LEN,
            1,
            IDENTITY_LEN,
            ONION_SERVICE_KEY_LEN,
            log_len(held.log()),
            1,
            1,
            1,
            active,
            optional_len(credentials.authorized_successor().is_some(), CREDENTIAL_LEN),
            optional_len(credentials.pending_successor().is_some(), CREDENTIAL_LEN),
            1,
            optional_len(credentials.retired().is_some(), COMMITMENT_LEN),
            optional_len(
                credentials.invitation().is_some(),
                INVITATION_CAPABILITY_LEN,
            ),
            1,
            held.imported_card().map_or(0, card_len),
            1,
            label_len(alias),
            1,
            1,
        ])
    }
}

#[cfg(test)]
mod tests;
