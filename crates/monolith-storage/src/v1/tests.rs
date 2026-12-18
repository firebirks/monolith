//! The records of a vault of format 2: what is written is read back, every
//! log, piece of evidence and credential is verified again when it is read,
//! and what does not verify is refused.

use monolith_identity::v1::{CompositeSecretKey, KeyEvent, KeyLog, RecoveryKit};
use monolith_identity::{EndpointEpoch, OnionServiceKey};
use monolith_protocol::v1::{Card, LogChange, VerifiedCredential};
use monolith_session::v1::TransportSecretKeys;

use super::*;

/// The keys and events of one identity, made from a seed byte.
#[derive(Clone, Copy)]
struct History(u8);

const ALICE: History = History(0x10);
const BOB: History = History(0x51);
const CAROL: History = History(0x77);

impl History {
    fn seed<const N: usize>(self, n: u8, salt: u8) -> [u8; N] {
        let mut seed = [self.0 ^ salt; N];
        for half in seed.chunks_mut(32) {
            half[0] = n;
        }
        seed
    }

    fn authority(self, n: u8) -> CompositeSecretKey {
        CompositeSecretKey::from_seed(&self.seed(n, 0)).unwrap()
    }

    fn kit(self, n: u8) -> RecoveryKit {
        RecoveryKit::from_secret(&self.seed(n, 0x33)).unwrap()
    }

    /// The logs of 1 to `count` events.
    fn logs(self, count: u8) -> Vec<KeyLog> {
        let inception = KeyEvent::inception(&self.authority(0), &self.kit(0)).unwrap();
        let mut logs = vec![KeyLog::of_inception(inception).unwrap()];
        for n in 1..count {
            let before = logs.last().unwrap();
            let event = KeyEvent::rotation(
                before.head(),
                &self.kit(n - 1),
                self.authority(n).public_key(),
                &self.kit(n),
            )
            .unwrap();
            logs.push(before.followed_by(event).unwrap());
        }
        logs
    }

    /// A second event 1, signed with the first kit by somebody who holds it.
    fn forked(self, first: &KeyLog) -> KeyLog {
        let other = History(self.0 ^ 0xFF);
        let event = KeyEvent::rotation(
            first.head(),
            &self.kit(0),
            other.authority(9).public_key(),
            &other.kit(9),
        )
        .unwrap();
        first.followed_by(event).unwrap()
    }

    fn endpoint(self) -> OnionServiceKey {
        let key = CompositeSecretKey::from_seed(&self.seed(0, 0x3C)).unwrap();
        OnionServiceKey::from_bytes(key.public_key().ed25519_component()).unwrap()
    }

    /// A credential under the last event of `log`, with the transport keys
    /// of `key` at `epoch`.
    fn credential(self, log: &KeyLog, key: u8, epoch: u64) -> VerifiedCredential {
        let n = u8::try_from(log.count() - 1).unwrap();
        Credential::issue(
            log.head(),
            &self.authority(n),
            EndpointEpoch::new(epoch).unwrap(),
            transport(key).public_keys(),
            &self.endpoint(),
        )
        .unwrap()
    }
}

fn transport_seed(key: u8) -> [u8; TRANSPORT_SECRET_LEN] {
    let mut seed = [key ^ 0xA5; TRANSPORT_SECRET_LEN];
    seed[32..].fill(key ^ 0x5A);
    seed
}

fn transport(key: u8) -> TransportSecretKeys {
    TransportSecretKeys::from_seed(&transport_seed(key)).unwrap()
}

fn id<T>(byte: u8, make: fn([u8; RECORD_ID_LEN]) -> Result<T, StorageError>) -> T {
    make([byte; RECORD_ID_LEN]).unwrap()
}

fn contact(byte: u8, kind: RecordKind, held: HeldIdentity) -> StoredContact {
    StoredContact {
        id: id(byte, ContactId::from_bytes),
        kind,
        held,
        dial: History(byte).endpoint(),
        verified: byte.is_multiple_of(2),
        alias: Some(DisplayName::new("Bob").unwrap()),
        announced: false,
        promoted: byte.is_multiple_of(3),
    }
}

/// Alice with three events, a change of transport keys under way, and three
/// contacts: Bob accepted with a log that was not kept, Carol requested by
/// her card alone, and the forked identity in conflict.
fn contents() -> Contents {
    let alice = ALICE.logs(3);
    let log = alice[2].clone();
    let bob = BOB.logs(3);
    let mut held_bob =
        HeldIdentity::of_request(bob[0].clone(), BOB.credential(&bob[0], 2, 1)).unwrap();
    held_bob.mark_not_kept(&bob[2]).unwrap();
    let carol = CAROL.logs(1);
    let card = Card::for_credential(
        CAROL.credential(&carol[0], 3, 1).credential(),
        Some(InvitationCapability::from_bytes(
            [9; INVITATION_CAPABILITY_LEN],
        )),
    );
    let held_carol = HeldIdentity::of_card(&card);
    let forked = History(0x22);
    let first = forked.logs(2);
    let mut held_forked =
        HeldIdentity::of_request(first[1].clone(), forked.credential(&first[1], 4, 1)).unwrap();
    assert_eq!(
        held_forked.take_log(&forked.forked(&first[0])),
        Ok(LogChange::Conflict)
    );
    Contents {
        identities: vec![StoredIdentity {
            id: id(1, IdentityId::from_bytes),
            credential: ALICE.credential(&log, 1, 1),
            log,
            conflict: None,
            restoring: false,
            kit: KitState::Waiting,
            authority: Some(ALICE.authority(2)),
            transport: Zeroizing::new(transport_seed(1)),
            onion_secret: Some(Zeroizing::new([0x44; ONION_SECRET_LEN])),
            retired: Some([0x55; COMMITMENT_LEN]),
            change: Some(StoredChange {
                transport: Zeroizing::new(transport_seed(5)),
                credential: ALICE.credential(&alice[2], 5, 2),
                switched: true,
            }),
            request_mode: RequestMode::Open,
            label: Some(DisplayName::new("Work").unwrap()),
            invitations: vec![StoredInvitation {
                capability: InvitationCapability::from_bytes([7; INVITATION_CAPABILITY_LEN]),
                label: None,
            }],
            contacts: vec![
                contact(2, RecordKind::Accepted, held_bob),
                contact(3, RecordKind::Requested, held_carol),
                contact(4, RecordKind::Accepted, held_forked),
            ],
            blocked: vec![Identity::from_bytes([0x66; IDENTITY_LEN])],
            declined: vec![
                Identity::from_bytes([0x67; IDENTITY_LEN]),
                Identity::from_bytes([0x68; IDENTITY_LEN]),
            ],
        }],
    }
}

/// Where `needle` begins in `haystack`.
fn find(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
        .unwrap()
}

fn encoded(contents: &Contents) -> Vec<u8> {
    contents.encode().unwrap().to_vec()
}

#[test]
fn contents_are_read_back_as_they_were_written() {
    let contents = contents();
    let payload = encoded(&contents);
    let read = Contents::decode(&payload).unwrap();
    // One valid encoding: what was read encodes to the same bytes.
    assert_eq!(encoded(&read), payload);
    let (written, read) = (&contents.identities[0], &read.identities[0]);
    assert_eq!(read.log, written.log);
    assert_eq!(read.credential, written.credential);
    assert_eq!(read.contacts, written.contacts);
    assert_eq!(
        read.authority.as_ref().map(|key| key.public_key()),
        written.authority.as_ref().map(|key| key.public_key())
    );
    // Padding of zero bytes is ignored, anything else is not.
    let mut padded = payload.clone();
    padded.resize(payload.len() + 100, 0);
    assert!(Contents::decode(&padded).is_ok());
    padded[payload.len() + 50] = 1;
    assert_eq!(
        Contents::decode(&padded).err(),
        Some(StorageError::BadFormat)
    );
}

#[test]
fn lengths_are_computed_without_encoding() {
    let mut contents = contents();
    let len = encoded(&contents).len();
    assert_eq!(contents.encoded_len(), len);
    // Each contact counts its reserve, without the marks it holds.
    let identity = &contents.identities[0];
    let marks: usize = identity
        .contacts
        .iter()
        .map(|contact| contact.encoded_len() + CONTACT_RESERVE - contact.accounted_len())
        .sum();
    assert_eq!(marks, NOT_KEPT_LEN + EVENT_LEN);
    let contacts: usize = identity
        .contacts
        .iter()
        .map(StoredContact::accounted_len)
        .sum();
    assert_eq!(
        contacts,
        identity
            .contacts
            .iter()
            .map(StoredContact::encoded_len)
            .sum::<usize>()
            + 3 * CONTACT_RESERVE
            - marks
    );
    // The identity's own part counts at its largest but for its log.
    let listed = (identity.blocked.len() + identity.declined.len()) * IDENTITY_LEN;
    assert_eq!(
        contents.accounted_len(),
        PAYLOAD_ACCOUNTED_BASE + identity_accounted_len(3) + listed + contacts
    );
    assert!(contents.accounted_len() > len);
    // Without contacts and the change.
    let identity = &mut contents.identities[0];
    identity.contacts.clear();
    identity.change = None;
    identity.onion_secret = None;
    identity.label = None;
    assert_eq!(contents.encoded_len(), encoded(&contents).len());
    assert!(contents.encoded_len() < contents.accounted_len());
    assert_eq!(
        Contents::default().encoded_len(),
        encoded(&Contents::default()).len()
    );
}

#[test]
fn an_identity_at_its_largest_counts_no_more_than_it_is_given() {
    let mut contents = contents();
    let identity = &mut contents.identities[0];
    identity.contacts.clear();
    identity.blocked.clear();
    identity.declined.clear();
    // 64 scalar values of two bytes: the longest name in bytes.
    let name = DisplayName::new(&"\u{e9}".repeat(MAX_DISPLAY_NAME_LEN / 2)).unwrap();
    identity.label = Some(name.clone());
    identity.conflict = Some(
        identity
            .log
            .second_history(ALICE.forked(&ALICE.logs(1)[0]).events()[1].clone())
            .unwrap(),
    );
    identity.invitations = (0..MAX_ACTIVE_INVITATIONS)
        .map(|n| StoredInvitation {
            capability: InvitationCapability::from_bytes(
                [u8::try_from(n).unwrap(); INVITATION_CAPABILITY_LEN],
            ),
            label: Some(name.clone()),
        })
        .collect();
    let identity = &contents.identities[0];
    assert_eq!(
        identity.own_len(),
        identity_accounted_len(identity.log.events().len())
    );
    assert_eq!(contents.accounted_len(), encoded(&contents).len());
}

#[test]
fn every_log_and_credential_is_verified_when_it_is_read() {
    let contents = contents();
    let payload = encoded(&contents);
    let identity = &contents.identities[0];
    let bob = identity.contacts[0].held.log().unwrap();

    // A byte of an event of a contact's log, of the identity's own log, of
    // the evidence of a conflict, or of a credential.
    let conflict = identity.contacts[2]
        .held
        .conflict()
        .unwrap()
        .event()
        .encode();
    let changed = [
        find(&payload, &bob.events()[0].encode()) + EVENT_LEN - 1,
        find(&payload, &identity.log.events()[1].encode()) + 100,
        find(&payload, &conflict) + EVENT_LEN - 1,
        find(&payload, &identity.credential.credential().encode()) + CREDENTIAL_LEN - 1,
    ];
    for at in changed {
        let mut bad = payload.clone();
        bad[at] ^= 1;
        assert_eq!(
            Contents::decode(&bad).err(),
            Some(StorageError::BadFormat),
            "byte {at}"
        );
    }

    // A credential under an event the log does not hold.
    let later = BOB.credential(&BOB.logs(2)[1], 2, 1);
    let held = identity.contacts[0]
        .held
        .credentials()
        .active()
        .credential()
        .unwrap();
    let mut bad = payload.clone();
    let at = find(&payload, &held.credential().encode());
    bad[at..at + CREDENTIAL_LEN].copy_from_slice(&later.credential().encode());
    assert_eq!(Contents::decode(&bad).err(), Some(StorageError::BadFormat));
}

#[test]
fn the_authority_keys_are_those_of_the_head() {
    let mut contents = contents();
    contents.identities[0].authority = Some(ALICE.authority(1));
    assert_eq!(
        Contents::decode(&encoded(&contents)).err(),
        Some(StorageError::BadFormat)
    );
    // None at all: an identity restored from a backup that learned a later
    // head keeps none, and signs nothing.
    contents.identities[0].authority = None;
    let read = Contents::decode(&encoded(&contents)).unwrap();
    assert!(read.identities[0].authority.is_none());
}

#[test]
fn a_count_is_checked_against_what_is_left_before_anything_is_allocated() {
    // Signatures differ from one signing to the next: one set of records.
    let contents = contents();
    let payload = encoded(&contents);
    let identity = &contents.identities[0];
    // The count of the first contact's log, made as large as it goes.
    let first = identity.contacts[0].held.log().unwrap().events()[0].encode();
    let at = find(&payload, &first) - 4;
    assert_eq!(payload[at..at + 4], 1_u32.to_be_bytes());
    let mut bad = payload.clone();
    bad[at..at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(Contents::decode(&bad).err(), Some(StorageError::BadFormat));
    // Truncated anywhere.
    for len in [0, 1, 5, 7, payload.len() / 2, payload.len() - 1] {
        assert!(Contents::decode(&payload[..len]).is_err(), "{len}");
    }
}

#[test]
fn another_version_or_a_repeated_record_is_refused() {
    let payload = encoded(&contents());
    for version in [1_u16, 2, 4] {
        let mut other = payload.clone();
        other[..2].copy_from_slice(&version.to_be_bytes());
        assert_eq!(
            Contents::decode(&other).err(),
            Some(StorageError::UnsupportedVersion)
        );
    }
    // Two contacts with one identifier, or of one identity.
    let mut contents = contents();
    let contacts = &mut contents.identities[0].contacts;
    contacts[1].id = contacts[0].id;
    assert_eq!(
        Contents::decode(&encoded(&contents)).err(),
        Some(StorageError::BadFormat)
    );
    let mut contents = self::contents();
    let copy = contents.identities[0].contacts[0].held.clone();
    contents.identities[0].contacts[1].held = copy;
    assert_eq!(
        Contents::decode(&encoded(&contents)).err(),
        Some(StorageError::BadFormat)
    );
    // A blocked identity listed twice.
    let mut contents = self::contents();
    contents.identities[0]
        .blocked
        .push(Identity::from_bytes([0x66; IDENTITY_LEN]));
    assert_eq!(
        Contents::decode(&encoded(&contents)).err(),
        Some(StorageError::BadFormat)
    );
}

#[test]
fn the_largest_payload_and_every_ceiling_hold() {
    assert_eq!(MAX_PAYLOAD_LEN, 32 * 1024 * 1024 - PADDING_BLOCK);
    assert_eq!(MAX_PEER_PAYLOAD_LEN, MAX_PAYLOAD_LEN - 4 * 1024 * 1024);
    let mut contents = contents();
    let blocked = (0..ceiling::BLOCKED_IDENTITIES)
        .map(|n| {
            let mut bytes = [0x80; IDENTITY_LEN];
            bytes[..8].copy_from_slice(&(n as u64).to_be_bytes());
            Identity::from_bytes(bytes)
        })
        .collect::<Vec<_>>();
    contents.identities[0].blocked = blocked;
    assert!(contents.encode().is_ok());
    contents.identities[0]
        .blocked
        .push(Identity::from_bytes([1; IDENTITY_LEN]));
    assert_eq!(contents.encode().err(), Some(StorageError::TooLarge));
}

#[test]
fn debug_output_shows_no_secret() {
    let contents = contents();
    let text = format!("{contents:?}");
    let secrets = [
        hex(&transport_seed(1)[..8]),
        hex(&transport_seed(5)[..8]),
        hex(&[0x44; 8]),
    ];
    for secret in secrets {
        assert!(!text.contains(&secret), "{secret}");
    }
    assert!(!text.contains("68, 68, 68"));
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
