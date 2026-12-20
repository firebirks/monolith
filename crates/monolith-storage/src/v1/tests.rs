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
        recovery: ContactRecovery::default(),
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
            recovery: RecoveryRecords::default(),
        }],
    }
}

/// The sheets of a full list, from `number` on.
fn sheets(count: usize, number: u64) -> Sheets {
    Sheets {
        listed: (0..count as u64)
            .map(|n| (number + n, 1_800_000_000_000 + n * 1000))
            .collect(),
        earlier: 3,
    }
}

/// The backups of a full list.
fn backups(count: usize) -> Backups {
    Backups {
        listed: (0..count as u64)
            .map(|n| 1_800_000_000_500 + n * 1000)
            .collect(),
        earlier: 2,
    }
}

/// [`contents`] with every record of version 4: Alice recovered on this
/// device from a backup at her first event, her rotation from the second
/// one signed, Bob pending, Carol added since the restore and pending, two
/// removed contacts, a drop before, the summary of an earlier recovery,
/// the marks of a backup and a request.
fn recovered() -> Contents {
    let mut contents = contents();
    let alice = ALICE.logs(3);
    let identity = &mut contents.identities[0];
    identity.recovery = RecoveryRecords {
        open: Some(StoredRecovery {
            backup: ALICE.credential(&alice[0], 1, 1),
            rotated_from: 2,
            shown: false,
            round: Round::Begun,
            salt: [0x5C; DIGEST_LEN],
            removed: vec![[0xD1; DIGEST_LEN], [0xD2; DIGEST_LEN]],
            sheets: sheets(2, 3),
            backups: backups(1),
        }),
        drop: Some(StoredDrop {
            time: 1_799_000_000_000,
            sheets: sheets(1, 2),
            backups: backups(3),
        }),
        summary: Some(RecoverySummary {
            told: 4,
            removed: 1,
            not_waited: 2,
        }),
        backup: Some(BackupMarks {
            time: 1_800_000_009_000,
            log_count: 3,
            transport: [0x7E; COMMITMENT_LEN],
            stage: RecoveryStage::Telling,
            added: 1,
            removed: 2,
        }),
        request: BackupRequest::Postponed,
    };
    identity.contacts[0].recovery = ContactRecovery {
        pending: true,
        earlier: true,
        since_restore: false,
        shown: None,
    };
    identity.contacts[1].recovery = ContactRecovery {
        pending: true,
        earlier: true,
        since_restore: true,
        shown: None,
    };
    identity.contacts[2].recovery = ContactRecovery {
        pending: false,
        earlier: true,
        since_restore: false,
        shown: None,
    };
    contents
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
    // Every record of version 4 at its largest, with two digests, which
    // are counted as they are made.
    let mut records = recovered().identities[0].recovery.clone();
    if let Some(open) = &mut records.open {
        open.sheets = sheets(LISTED_SHEETS, 3);
        open.backups = backups(LISTED_BACKUPS);
    }
    if let Some(drop) = &mut records.drop {
        drop.sheets = sheets(LISTED_SHEETS, 2);
        drop.backups = backups(LISTED_BACKUPS);
    }
    identity.recovery = records;
    let identity = &contents.identities[0];
    assert_eq!(
        identity.own_len(),
        identity_accounted_len(identity.log.events().len()) + 2 * DIGEST_LEN
    );
    assert_eq!(contents.accounted_len(), encoded(&contents).len());
    // A head shown is a mark the contact's reserve covers.
    let mut contact = recovered().identities[0].contacts[0].clone();
    let before = contact.accounted_len();
    contact.recovery.shown = Some(ShownHead {
        count: 2,
        by_pages: true,
    });
    contact.recovery.pending = false;
    contact.recovery.earlier = false;
    assert_eq!(contact.accounted_len(), before);
    assert_eq!(
        contact.encoded_len() + CONTACT_RESERVE - contact.accounted_len(),
        NOT_KEPT_LEN + 8
    );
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
    for version in [1_u16, 2, 5] {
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
fn the_lists_of_a_recovery_keep_the_most_recent_and_count_the_others() {
    // Criterion 25 (`docs/STAGE4_1_RECOVERY.md` section 15, point 3.3):
    // 17 sheets and 33 backups, all at one time. The 16 and 32 most recent
    // are kept and the earlier ones counted, and the times strictly
    // increase. A sheet whose number is not above the last adds nothing.
    let mut sheets = Sheets::default();
    for number in 2..=18 {
        sheets.push(number, 1_000);
    }
    assert_eq!(sheets.listed.len(), LISTED_SHEETS);
    assert_eq!(sheets.earlier, 1);
    assert_eq!(sheets.listed[0].0, 3);
    assert!(
        sheets
            .listed
            .windows(2)
            .all(|pair| pair[0].0 < pair[1].0 && pair[0].1 < pair[1].1)
    );
    let before = sheets.clone();
    sheets.push(18, 5_000);
    sheets.push(4, 5_000);
    assert_eq!(sheets, before);
    let mut backups = Backups::default();
    for _ in 0..33 {
        backups.push(1_000);
    }
    assert_eq!(backups.listed.len(), LISTED_BACKUPS);
    assert_eq!(backups.earlier, 1);
    assert!(backups.listed.windows(2).all(|pair| pair[0] < pair[1]));
}

#[test]
fn the_state_of_a_recovery_is_read_back_as_it_was_written() {
    let contents = recovered();
    let payload = encoded(&contents);
    assert_eq!(payload[..2], PAYLOAD_VERSION.to_be_bytes());
    assert_eq!(contents.encoded_len(), payload.len());
    let read = Contents::decode(&payload).unwrap();
    assert_eq!(encoded(&read), payload);
    let (written, read) = (&contents.identities[0], &read.identities[0]);
    assert_eq!(read.recovery, written.recovery);
    assert_eq!(read.contacts, written.contacts);
    // A restoring identity: the heads its contacts showed.
    let mut contents = self::contents();
    let identity = &mut contents.identities[0];
    identity.restoring = true;
    identity.change = None;
    identity.contacts[0].recovery.shown = Some(ShownHead {
        count: 3,
        by_pages: true,
    });
    identity.contacts[1].recovery = ContactRecovery {
        since_restore: true,
        shown: Some(ShownHead {
            count: 1,
            by_pages: false,
        }),
        ..ContactRecovery::default()
    };
    let payload = encoded(&contents);
    assert_eq!(contents.encoded_len(), payload.len());
    let read = Contents::decode(&payload).unwrap();
    assert_eq!(read.identities[0].contacts, contents.identities[0].contacts);
}

#[test]
fn a_payload_of_version_3_is_read_and_written_as_version_4() {
    let contents = contents();
    let old = contents.encode_version_3().unwrap();
    assert_eq!(old[..2], PAYLOAD_VERSION_3.to_be_bytes());
    let read = Contents::decode(&old).unwrap();
    assert_eq!(read.identities[0].recovery, RecoveryRecords::default());
    assert!(
        read.identities[0]
            .contacts
            .iter()
            .all(|contact| contact.recovery == ContactRecovery::default())
    );
    // One valid encoding in each version.
    assert_eq!(read.encode_version_3().unwrap().as_slice(), old.as_slice());
    let new = encoded(&read);
    assert_eq!(new, encoded(&contents));
    assert_eq!(new[..2], PAYLOAD_VERSION.to_be_bytes());
    // Version 4 adds one byte per contact and the records of the identity.
    assert_eq!(
        new.len(),
        old.len() + contents.identities[0].contacts.len() + 5
    );
    // Version 3 has no place for the state of a recovery.
    assert_eq!(
        recovered().encode_version_3().err(),
        Some(StorageError::Internal)
    );
    let mut contents = self::contents();
    contents.identities[0].contacts[0].recovery.since_restore = true;
    contents.identities[0].restoring = true;
    contents.identities[0].change = None;
    assert_eq!(
        contents.encode_version_3().err(),
        Some(StorageError::Internal)
    );
}

#[test]
fn a_state_no_recovery_makes_is_refused() {
    let refused = |contents: &Contents, what: &str| {
        assert_eq!(
            Contents::decode(&encoded(contents)).err(),
            Some(StorageError::BadFormat),
            "{what}"
        );
    };
    let alice = ALICE.logs(3);
    // A pending or earlier contact with no recovery in progress.
    for (pending, earlier) in [(true, true), (false, true)] {
        let mut contents = contents();
        contents.identities[0].contacts[0].recovery.pending = pending;
        contents.identities[0].contacts[0].recovery.earlier = earlier;
        refused(&contents, "pending without a recovery");
    }
    // A contact added since the restore of an identity neither restoring
    // nor recovered, and a head shown to an identity that is not restoring.
    let mut contents = contents();
    contents.identities[0].contacts[0].recovery.since_restore = true;
    refused(&contents, "added since a restore");
    let mut contents = recovered();
    contents.identities[0].contacts[2].recovery.shown = Some(ShownHead {
        count: 1,
        by_pages: false,
    });
    refused(&contents, "head shown while recovered");
    // A recovery of other transport keys, of a credential under no event of
    // the log, or rotated from a head it does not hold.
    let mut contents = recovered();
    contents.identities[0]
        .recovery
        .open
        .as_mut()
        .unwrap()
        .backup = ALICE.credential(&alice[0], 2, 1);
    refused(&contents, "other transport keys");
    for rotated_from in [0, 3, 4] {
        let mut contents = recovered();
        contents.identities[0]
            .recovery
            .open
            .as_mut()
            .unwrap()
            .rotated_from = rotated_from;
        refused(&contents, "rotated from");
    }
    // Restoring again after a backup saved while recovered: no rotation
    // since.
    let mut contents = recovered();
    let identity = &mut contents.identities[0];
    identity.restoring = true;
    identity.change = None;
    identity.recovery.open.as_mut().unwrap().rotated_from = 3;
    assert!(Contents::decode(&encoded(&contents)).is_ok());
    // A repeated digest, lists that do not increase.
    let mut contents = recovered();
    let open = contents.identities[0].recovery.open.as_mut().unwrap();
    open.removed[1] = open.removed[0];
    refused(&contents, "repeated digest");
    let mut contents = recovered();
    let open = contents.identities[0].recovery.open.as_mut().unwrap();
    open.sheets.listed[1].1 = open.sheets.listed[0].1;
    refused(&contents, "sheet times");
    let mut contents = recovered();
    let open = contents.identities[0].recovery.open.as_mut().unwrap();
    open.sheets.listed[1].0 = open.sheets.listed[0].0;
    refused(&contents, "sheet numbers");
    let mut contents = recovered();
    let drop = contents.identities[0].recovery.drop.as_mut().unwrap();
    drop.backups.listed[2] = drop.backups.listed[1];
    refused(&contents, "backup times");
}

#[test]
fn every_byte_of_the_state_of_a_recovery_is_checked() {
    let contents = recovered();
    let payload = encoded(&contents);
    let records = contents.identities[0].recovery.encoded_len();
    // The records of the identity end the payload: presence of the
    // recovery, the backup's credential, rotated from, shown, round, salt.
    let start = payload.len() - records;
    let credential = start + 1;
    let round = credential + CREDENTIAL_LEN + 8 + 1;
    let salt = round + 1;
    let digests = salt + DIGEST_LEN;
    let request = payload.len() - 1;
    // The marks of the last backup end with the stage and two counts.
    let stage = request - 4 - 4 - 1;
    assert_eq!(payload[stage], 2);
    let mut undone = payload.clone();
    undone[stage] = 3;
    let read = Contents::decode(&undone).unwrap();
    assert_eq!(
        read.identities[0].recovery.backup.unwrap().stage,
        RecoveryStage::Undone
    );
    for (at, value, what) in [
        (stage, 4, "stage"),
        (start, 2, "presence"),
        (
            credential + CREDENTIAL_LEN - 1,
            payload[credential + CREDENTIAL_LEN - 1] ^ 1,
            "credential",
        ),
        (round, 3, "round"),
        (request, 3, "request"),
    ] {
        let mut bad = payload.clone();
        bad[at] = value;
        assert_eq!(
            Contents::decode(&bad).err(),
            Some(StorageError::BadFormat),
            "{what}"
        );
    }
    // A salt of zeros.
    let mut bad = payload.clone();
    bad[salt..salt + DIGEST_LEN].fill(0);
    assert_eq!(Contents::decode(&bad).err(), Some(StorageError::BadFormat));
    // A count of digests larger than what is left.
    let mut bad = payload.clone();
    bad[digests..digests + 2].copy_from_slice(&1000_u16.to_be_bytes());
    assert_eq!(Contents::decode(&bad).err(), Some(StorageError::BadFormat));
    // A list longer than its bound.
    let sheets = digests + 2 + 2 * DIGEST_LEN;
    let mut bad = payload.clone();
    bad[sheets] = u8::try_from(LISTED_SHEETS + 1).unwrap();
    assert_eq!(Contents::decode(&bad).err(), Some(StorageError::BadFormat));
    // A flag byte of a contact that no recovery makes: an unknown flag,
    // pages without a head, pending without being an earlier contact.
    let bob = &contents.identities[0].contacts[0];
    let flags = find(&payload, bob.id.as_bytes()) + bob.encoded_len() - 1;
    assert_eq!(payload[flags], PENDING | EARLIER);
    for value in [PENDING | EARLIER | 32, BY_PAGES, PENDING] {
        let mut bad = payload.clone();
        bad[flags] = value;
        assert_eq!(
            Contents::decode(&bad).err(),
            Some(StorageError::BadFormat),
            "{value}"
        );
    }
    // A summary over the ceiling is neither written nor read.
    let mut contents = recovered();
    contents.identities[0].recovery.summary = Some(RecoverySummary {
        told: 1001,
        removed: 0,
        not_waited: 0,
    });
    assert_eq!(contents.encode().err(), Some(StorageError::TooLarge));
}

#[test]
fn debug_output_shows_no_secret() {
    let contents = recovered();
    let text = format!("{contents:?}");
    let secrets = [
        hex(&transport_seed(1)[..8]),
        hex(&transport_seed(5)[..8]),
        hex(&[0x44; 8]),
        hex(&[0x5C; 8]),
    ];
    for secret in secrets {
        assert!(!text.contains(&secret), "{secret}");
    }
    assert!(!text.contains("68, 68, 68"));
    // Neither the salt nor a digest.
    assert!(!text.contains("92, 92, 92"));
    assert!(!text.contains("209, 209, 209"));
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
