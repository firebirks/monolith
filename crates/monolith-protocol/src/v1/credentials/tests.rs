use proptest::prelude::*;

use super::super::testing::{ALICE, ALICE_FORKED, BOB, History, MALLORY, capability, transport};
use super::*;

/// The transport keys of Alice's credentials, by name.
const T1: u8 = 1;
const T2: u8 = 2;
const T3: u8 = 3;

/// A credential of Alice under her inception, at her usual endpoint.
fn alice(key: u8, epoch: u64) -> VerifiedCredential {
    alice_at(key, epoch, 1)
}

fn alice_at(key: u8, epoch: u64, place: u8) -> VerifiedCredential {
    ALICE.credential(0, key, epoch, place)
}

/// Her log with the inception alone.
fn log() -> KeyLog {
    ALICE.log(1)
}

/// The credentials of a contact whose active credential is `active`, whose
/// requests carry `invitation`.
fn held_with(active: VerifiedCredential, invitation: Option<u8>) -> Credentials {
    Credentials {
        invitation: invitation.map(capability),
        ..Credentials::of_credential(active)
    }
}

fn held(active: VerifiedCredential) -> Credentials {
    held_with(active, None)
}

/// The operations of the classical tests, with Alice's log.
impl Credentials {
    fn admit(&mut self, it: &VerifiedCredential) -> Result<CredentialChange, V1Error> {
        self.apply(&log(), it, Source::Proven)
    }

    fn announce(
        &mut self,
        it: &VerifiedCredential,
        session: &VerifiedCredential,
    ) -> Result<CredentialChange, V1Error> {
        self.apply(&log(), it, Source::Announced(session))
    }

    fn confirm(&mut self, it: &VerifiedCredential) -> Result<CredentialChange, V1Error> {
        self.apply(&log(), it, Source::Confirmed)
    }

    /// The credential behind a card imported for an accepted contact.
    fn import(
        &mut self,
        it: &VerifiedCredential,
        with: Option<u8>,
    ) -> Result<CredentialChange, V1Error> {
        let with = with.map(capability);
        self.apply(
            &log(),
            it,
            Source::Imported(Holding::Accepted, with.as_ref()),
        )
    }

    /// The same for a requested one.
    fn replace(
        &mut self,
        it: &VerifiedCredential,
        with: Option<u8>,
    ) -> Result<CredentialChange, V1Error> {
        let with = with.map(capability);
        self.apply(
            &log(),
            it,
            Source::Imported(Holding::Requested, with.as_ref()),
        )
    }

    fn fetch(&mut self, it: &VerifiedCredential) -> Result<CredentialChange, V1Error> {
        self.apply(&log(), it, Source::Fetched)
    }

    fn active_credential(&self) -> &VerifiedCredential {
        self.active.credential().unwrap()
    }
}

fn commitment(key: u8) -> Keys {
    transport(key).commitment()
}

fn check(credentials: &Credentials, log: &KeyLog) {
    let active = credentials.active().statement(log);
    let successors = [
        credentials.authorized_successor(),
        credentials.pending_successor(),
    ];
    for credential in successors.into_iter().flatten() {
        let (active, it) = (active.unwrap(), Statement::of(credential));
        assert_eq!(credential.identity(), credentials.identity());
        assert!(active.position < it.position);
        assert_ne!(active.keys, it.keys);
        assert_ne!(Some(it.keys), credentials.retired());
    }
    if let [Some(a), Some(p)] = successors {
        let (a, p) = (Statement::of(a), Statement::of(p));
        assert_ne!(a.keys, p.keys);
        assert!(a.position < p.position);
    }
    assert_ne!(
        Some(credentials.active().transport_commitment()),
        credentials.retired()
    );
    assert!(!credentials.pending_was_imported() || credentials.pending_successor().is_some());
}

#[test]
fn the_card_of_a_new_contact_stands_until_its_credential_arrives() {
    let card = ALICE.card(0, T1, 1, 1, Some(0xC4));
    let credentials = Credentials::of_card(&card);
    assert!(credentials.active().credential().is_none());
    assert_eq!(credentials.active().card(), card.with_capability(None));
    assert_eq!(credentials.identity(), card.identity());
    assert_eq!(credentials.invitation(), Some(&capability(0xC4)));
    assert!(credentials.authorized_successor().is_none());
    assert!(credentials.pending_successor().is_none());
    assert!(credentials.retired().is_none());
    assert!(credentials.states_active_keys(&alice(T1, 1)));
    assert!(!credentials.states_active_keys(&alice(T2, 2)));
    assert!(!credentials.states_active_keys(&MALLORY.credential(0, T1, 1, 1)));

    // The credential of the card, or a newer one with its keys, from any
    // source that can bring one, takes its place.
    for it in [alice(T1, 1), alice_at(T1, 2, 2)] {
        for source in [Source::Fetched, Source::Proven] {
            let mut credentials = credentials.clone();
            assert_eq!(
                credentials.apply(&log(), &it, source),
                Ok(CredentialChange::Advanced)
            );
            assert_eq!(credentials.active_credential(), &it);
            assert!(credentials.retired().is_none());
            assert_eq!(credentials.invitation(), Some(&capability(0xC4)));
            check(&credentials, &log());
        }
    }
    // Other keys at the card's endpoint are pending, and the card stays.
    let mut other = credentials.clone();
    assert_eq!(other.fetch(&alice(T2, 2)), Ok(CredentialChange::Pending));
    assert_eq!(other.active(), credentials.active());
    assert_eq!(other.pending_successor(), Some(&alice(T2, 2)));
    check(&other, &log());
    assert_eq!(other.confirm(&alice(T2, 2)), Ok(CredentialChange::Promoted));
    assert_eq!(other.retired(), Some(&commitment(T1)));
    // Another statement at the card's position is a conflict.
    let mut other = credentials;
    assert_eq!(other.fetch(&alice(T2, 1)), Ok(CredentialChange::Conflict));
}

#[test]
fn a_card_that_names_an_event_the_log_does_not_hold_is_compared_with_nothing() {
    let credentials = Credentials::of_card(&ALICE.card(1, T1, 1, 1, None));
    for source in [Source::Fetched, Source::Proven] {
        assert_eq!(
            credentials.evaluate(&log(), &alice(T1, 1), source),
            Err(V1Error::UnknownKeyState)
        );
        // Neither does the second history that left hers before it.
        assert_eq!(
            credentials.evaluate(
                &ALICE_FORKED.log(2),
                &ALICE_FORKED.credential(1, T1, 1, 1),
                source
            ),
            Err(V1Error::UnknownKeyState)
        );
    }
}

#[test]
fn the_active_keys_are_admitted_and_older_credentials_of_other_keys_are_not() {
    let mut credentials = held(alice(T1, 3));
    assert_eq!(
        credentials.admit(&alice(T1, 3)),
        Ok(CredentialChange::Unchanged)
    );
    assert_eq!(
        credentials.admit(&alice(T1, 2)),
        Ok(CredentialChange::Superseded)
    );
    assert_eq!(
        credentials.admit(&alice(T2, 2)),
        Ok(CredentialChange::Stale)
    );
    assert_eq!(
        credentials.admit(&alice(T2, 3)),
        Ok(CredentialChange::Conflict)
    );
    assert_eq!(
        credentials.admit(&alice_at(T1, 3, 2)),
        Ok(CredentialChange::Conflict)
    );
    assert_eq!(
        credentials.admit(&MALLORY.credential(0, T1, 3, 1)),
        Err(V1Error::WrongIdentity)
    );
    assert_eq!(credentials, held(alice(T1, 3)));
}

#[test]
fn an_older_credential_with_the_active_keys_is_the_contact() {
    // The holder of the active keys shows an older credential: the contact,
    // with a credential that is not taken.
    let mut credentials = held(alice_at(T1, 3, 2));
    let before = credentials.clone();
    assert_eq!(
        credentials.admit(&alice(T1, 1)),
        Ok(CredentialChange::Superseded)
    );
    assert_eq!(credentials, before);
    assert!(credentials.states_active_keys(&alice(T1, 1)));
    // An older credential of other keys is still stale. An older one of the
    // active keys is superseded from every source.
    assert_eq!(
        credentials.admit(&alice(T2, 2)),
        Ok(CredentialChange::Stale)
    );
    assert_eq!(
        credentials.announce(&alice(T1, 2), &alice(T1, 3)),
        Ok(CredentialChange::Superseded)
    );
    for change in [
        credentials.import(&alice(T1, 2), None),
        credentials.replace(&alice(T1, 2), None),
        credentials.fetch(&alice(T1, 2)),
    ] {
        assert_eq!(change, Ok(CredentialChange::Superseded));
    }
    assert_eq!(credentials, before);
}

#[test]
fn a_newer_credential_with_the_active_keys_advances_them() {
    // An endpoint change: the transport keys stay.
    let mut credentials = held(alice(T1, 1));
    let moved = alice_at(T1, 2, 2);
    assert_eq!(credentials.admit(&moved), Ok(CredentialChange::Advanced));
    assert_eq!(credentials.active_credential(), &moved);
    assert!(credentials.retired().is_none());
    assert!(credentials.states_active_keys(&alice(T1, 1)));
    // The previous statement is older now; its keys are still active.
    assert_eq!(
        credentials.admit(&alice(T1, 1)),
        Ok(CredentialChange::Superseded)
    );
    check(&credentials, &log());
}

#[test]
fn a_successor_announced_through_the_active_keys_is_authorized() {
    // Test A of the credential binding review. A session made with T1
    // delivers the credential of T2. T2 is authorized; T1 stays active and
    // keeps working.
    let mut credentials = held(alice(T1, 1));
    let session = alice(T1, 1);
    assert_eq!(
        credentials.announce(&alice(T2, 2), &session),
        Ok(CredentialChange::Authorized)
    );
    assert_eq!(credentials.authorized_successor(), Some(&alice(T2, 2)));
    assert_eq!(credentials.active_credential(), &alice(T1, 1));
    assert!(credentials.states_active_keys(&session));
    assert_eq!(
        credentials.admit(&alice(T1, 1)),
        Ok(CredentialChange::Unchanged)
    );
    // The same announcement again changes nothing, one at its position that
    // says otherwise is a conflict.
    assert_eq!(
        credentials.announce(&alice(T2, 2), &session),
        Ok(CredentialChange::Unchanged)
    );
    assert_eq!(
        credentials.announce(&alice_at(T2, 2, 2), &session),
        Ok(CredentialChange::Conflict)
    );
    assert_eq!(
        credentials.announce(&alice(T3, 2), &session),
        Ok(CredentialChange::Conflict)
    );
    // A newer announcement replaces the authorized successor.
    assert_eq!(
        credentials.announce(&alice(T3, 3), &session),
        Ok(CredentialChange::Authorized)
    );
    assert_eq!(credentials.authorized_successor(), Some(&alice(T3, 3)));
    assert_eq!(
        credentials.announce(&alice(T2, 2), &session),
        Ok(CredentialChange::Stale)
    );
    check(&credentials, &log());
}

#[test]
fn proven_keys_older_than_the_announced_successor_are_stale() {
    // T1 is active, T2 of epoch 2 was announced and then replaced by T3 of
    // epoch 3. A peer that proves T2 holds keys the identity has
    // superseded: they are not held as pending. Keys newer than T3 are.
    let mut credentials = held(alice(T1, 1));
    let session = alice(T1, 1);
    credentials.announce(&alice(T2, 2), &session).unwrap();
    credentials.announce(&alice(T3, 3), &session).unwrap();
    let before = credentials.clone();
    assert_eq!(
        credentials.admit(&alice(T2, 2)),
        Ok(CredentialChange::Stale)
    );
    assert_eq!(credentials, before);
    assert_eq!(
        credentials.admit(&alice(4, 4)),
        Ok(CredentialChange::Pending)
    );
    assert_eq!(credentials.pending_successor(), Some(&alice(4, 4)));
    check(&credentials, &log());
}

#[test]
fn a_proven_successor_is_promoted_and_the_old_keys_retired() {
    // Tests B, C and D of the credential binding review.
    let mut credentials = held(alice(T1, 1));
    let old_session = alice(T1, 1);
    credentials.announce(&alice(T2, 2), &old_session).unwrap();
    assert_eq!(
        credentials.admit(&alice(T2, 2)),
        Ok(CredentialChange::Promoted)
    );
    assert_eq!(credentials.active_credential(), &alice(T2, 2));
    assert_eq!(credentials.retired(), Some(&commitment(T1)));
    assert!(credentials.authorized_successor().is_none());
    // A session made with T1 no longer stands for Alice, and a new one is
    // refused, with any credential that states T1.
    assert!(!credentials.states_active_keys(&old_session));
    assert!(credentials.states_active_keys(&alice(T2, 2)));
    for epoch in [1, 9] {
        assert_eq!(
            credentials.admit(&alice(T1, epoch)),
            Ok(CredentialChange::Stale)
        );
    }
    assert_eq!(
        credentials.announce(&alice(T3, 3), &old_session),
        Ok(CredentialChange::NoContinuity)
    );
    check(&credentials, &log());
}

#[test]
fn a_successor_credential_older_than_the_announced_one_is_stale() {
    let mut credentials = held(alice(T1, 1));
    credentials.announce(&alice(T2, 3), &alice(T1, 1)).unwrap();
    // The keys of the successor with an older statement.
    assert_eq!(
        credentials.admit(&alice(T2, 2)),
        Ok(CredentialChange::Stale)
    );
    assert_eq!(
        credentials.admit(&alice_at(T2, 3, 2)),
        Ok(CredentialChange::Conflict)
    );
    assert_eq!(credentials.active_credential(), &alice(T1, 1));
    // A newer statement for the authorized keys is proven and promoted.
    assert_eq!(
        credentials.admit(&alice_at(T2, 4, 2)),
        Ok(CredentialChange::Promoted)
    );
    assert_eq!(credentials.active_credential(), &alice_at(T2, 4, 2));
    check(&credentials, &log());
}

#[test]
fn newer_keys_without_continuity_are_only_pending() {
    // Test E of the credential binding review. Whoever holds Alice's
    // authority keys, and not T1, signs a credential for T2 and completes a
    // handshake with it.
    let mut credentials = held(alice(T1, 1));
    assert_eq!(
        credentials.admit(&alice(T2, 2)),
        Ok(CredentialChange::Pending)
    );
    assert_eq!(credentials.pending_successor(), Some(&alice(T2, 2)));
    // Nothing else moved: T1 is active and is not locked out.
    assert_eq!(credentials.active_credential(), &alice(T1, 1));
    assert!(credentials.retired().is_none());
    assert!(credentials.states_active_keys(&alice(T1, 1)));
    assert!(!credentials.states_active_keys(&alice(T2, 2)));
    assert_eq!(
        credentials.admit(&alice(T1, 1)),
        Ok(CredentialChange::Unchanged)
    );
    // Presenting it again keeps it pending. A higher epoch does not help.
    for (key, epoch, pending) in [(T2, 2, (T2, 2)), (T3, 50, (T3, 50)), (T2, 3, (T3, 50))] {
        assert_eq!(
            credentials.admit(&alice(key, epoch)),
            Ok(CredentialChange::Pending)
        );
        assert_eq!(
            credentials.pending_successor(),
            Some(&alice(pending.0, pending.1))
        );
    }
    assert_eq!(credentials.active_credential(), &alice(T1, 1));
    check(&credentials, &log());
}

#[test]
fn a_pending_successor_takes_over_only_when_confirmed() {
    // Test F of the credential binding review.
    let mut credentials = held(alice(T1, 1));
    credentials.admit(&alice(T2, 2)).unwrap();
    // Only the credential that is pending can be confirmed.
    for other in [alice(T3, 2), alice(T2, 3), alice_at(T2, 2, 2)] {
        assert_eq!(credentials.confirm(&other), Err(V1Error::NotThatCredential));
    }
    assert_eq!(
        credentials.confirm(&MALLORY.credential(0, T2, 2, 1)),
        Err(V1Error::WrongIdentity)
    );
    assert_eq!(credentials.active_credential(), &alice(T1, 1));

    assert_eq!(
        credentials.confirm(&alice(T2, 2)),
        Ok(CredentialChange::Promoted)
    );
    assert_eq!(credentials.active_credential(), &alice(T2, 2));
    assert_eq!(credentials.retired(), Some(&commitment(T1)));
    assert!(credentials.pending_successor().is_none());
    assert!(!credentials.states_active_keys(&alice(T1, 1)));
    assert_eq!(
        credentials.confirm(&alice(T2, 2)),
        Err(V1Error::NotThatCredential)
    );
    check(&credentials, &log());

    // Nothing to confirm without a pending credential.
    let mut fresh = held(alice(T1, 1));
    assert_eq!(
        fresh.confirm(&alice(T1, 1)),
        Err(V1Error::NotThatCredential)
    );
}

#[test]
fn credentials_of_another_identity_never_become_successors() {
    // Test G of the credential binding review. A credential with a bad
    // signature never reaches this type, which takes verified ones only.
    let mut credentials = held(alice(T1, 1));
    let foreign = MALLORY.credential(0, T2, 2, 1);
    assert_eq!(credentials.admit(&foreign), Err(V1Error::WrongIdentity));
    assert_eq!(
        credentials.announce(&foreign, &alice(T1, 1)),
        Err(V1Error::WrongIdentity)
    );
    assert_eq!(
        credentials.announce(&alice(T2, 2), &MALLORY.credential(0, T1, 1, 1)),
        Err(V1Error::WrongIdentity)
    );
    assert_eq!(
        credentials.import(&foreign, None),
        Err(V1Error::WrongIdentity)
    );
    assert_eq!(
        credentials.replace(&foreign, None),
        Err(V1Error::WrongIdentity)
    );
    assert_eq!(credentials.fetch(&foreign), Err(V1Error::WrongIdentity));
    // Nor does one judged with another identity's log.
    assert_eq!(
        credentials.apply(&MALLORY.log(1), &alice(T1, 1), Source::Proven),
        Err(V1Error::WrongIdentity)
    );
    assert_eq!(credentials, held(alice(T1, 1)));
}

#[test]
fn an_announcement_needs_a_session_made_with_the_active_keys() {
    let mut credentials = held(alice(T1, 1));
    // A session with other keys of Alice: pending ones, or ones that were
    // never held.
    credentials.admit(&alice(T2, 2)).unwrap();
    assert_eq!(
        credentials.announce(&alice(T3, 3), &alice(T2, 2)),
        Ok(CredentialChange::NoContinuity)
    );
    assert!(credentials.authorized_successor().is_none());
    // Through the active keys the same credential is authorized. The
    // pending one of epoch 2 is older than the successor the identity has
    // now announced through its active keys, so it is dropped.
    assert_eq!(
        credentials.announce(&alice(T3, 3), &alice(T1, 1)),
        Ok(CredentialChange::Authorized)
    );
    assert!(credentials.pending_successor().is_none());
    assert_eq!(
        credentials.admit(&alice(T2, 2)),
        Ok(CredentialChange::Stale)
    );
    // A pending credential newer than the successor stays a separate
    // candidate.
    assert_eq!(
        credentials.admit(&alice(T2, 3)),
        Ok(CredentialChange::Conflict)
    );
    assert_eq!(
        credentials.admit(&alice(4, 4)),
        Ok(CredentialChange::Pending)
    );
    assert_eq!(credentials.pending_successor(), Some(&alice(4, 4)));
    // An announcement of newer keys through the active ones supersedes the
    // pending ones.
    assert_eq!(
        credentials.announce(&alice(T2, 4), &alice(T1, 1)),
        Ok(CredentialChange::Authorized)
    );
    assert_eq!(credentials.authorized_successor(), Some(&alice(T2, 4)));
    assert!(credentials.pending_successor().is_none());
    check(&credentials, &log());
}

#[test]
fn a_newer_active_credential_drops_successors_it_supersedes() {
    let mut credentials = held(alice(T1, 1));
    credentials.announce(&alice(T2, 2), &alice(T1, 1)).unwrap();
    credentials.admit(&alice(T3, 3)).unwrap();
    // Alice moves on with T1 at epoch 3: the successor of epoch 2 is gone,
    // the pending credential of epoch 3 too.
    assert_eq!(
        credentials.admit(&alice_at(T1, 3, 2)),
        Ok(CredentialChange::Advanced)
    );
    assert!(credentials.authorized_successor().is_none());
    assert!(credentials.pending_successor().is_none());
    check(&credentials, &log());
}

#[test]
fn importing_for_an_accepted_contact_never_replaces_the_keys() {
    let mut credentials = held_with(alice(T1, 1), Some(1));
    // An endpoint change is taken.
    let moved = alice_at(T1, 2, 2);
    assert_eq!(
        credentials.import(&moved, None),
        Ok(CredentialChange::Advanced)
    );
    assert_eq!(credentials.active_credential(), &moved);
    // New keys are only pending, and a capability does not change.
    assert_eq!(
        credentials.import(&alice_at(T2, 3, 2), Some(2)),
        Ok(CredentialChange::Pending)
    );
    assert_eq!(credentials.active_credential(), &moved);
    assert_eq!(credentials.invitation(), Some(&capability(1)));
    assert_eq!(
        credentials.import(&moved, Some(3)),
        Ok(CredentialChange::Unchanged)
    );
    assert_eq!(credentials.invitation(), Some(&capability(1)));
    // The keys of the authorized successor change nothing.
    credentials.announce(&alice_at(T3, 4, 2), &moved).unwrap();
    assert_eq!(
        credentials.import(&alice_at(T3, 5, 2), None),
        Ok(CredentialChange::Unchanged)
    );
    assert_eq!(
        credentials.authorized_successor(),
        Some(&alice_at(T3, 4, 2))
    );
    assert_eq!(
        credentials.import(&alice(T1, 1), None),
        Ok(CredentialChange::Superseded)
    );
    check(&credentials, &log());
}

#[test]
fn a_pending_credential_of_a_peer_does_not_keep_out_the_users_own() {
    // Whoever copied the authority keys presents a credential with a huge
    // epoch. The user later imports the card Alice handed over out of band,
    // with a lower epoch, and confirms its credential.
    let mut credentials = held(alice(T1, 1));
    let planted = alice(T3, u64::MAX);
    assert_eq!(credentials.admit(&planted), Ok(CredentialChange::Pending));
    assert_eq!(
        credentials.import(&alice(T2, 2), None),
        Ok(CredentialChange::Pending)
    );
    assert_eq!(credentials.pending_successor(), Some(&alice(T2, 2)));
    assert_eq!(
        credentials.confirm(&planted),
        Err(V1Error::NotThatCredential)
    );
    assert_eq!(
        credentials.confirm(&alice(T2, 2)),
        Ok(CredentialChange::Promoted)
    );
    assert_eq!(credentials.active_credential(), &alice(T2, 2));
    check(&credentials, &log());
}

#[test]
fn a_presented_credential_does_not_displace_the_users_pending_one() {
    let mut credentials = held(alice(T1, 1));
    assert_eq!(
        credentials.import(&alice(T2, 2), None),
        Ok(CredentialChange::Pending)
    );
    assert!(credentials.pending_was_imported());
    // A larger epoch, presented in a handshake or brought by a fetch.
    for source in [Source::Proven, Source::Fetched] {
        assert_eq!(
            credentials.apply(&log(), &alice(T3, u64::MAX), source),
            Ok(CredentialChange::Pending)
        );
        assert_eq!(credentials.pending_successor(), Some(&alice(T2, 2)));
    }
    assert_eq!(
        credentials.confirm(&alice(T2, 2)),
        Ok(CredentialChange::Promoted)
    );
    assert!(!credentials.pending_was_imported());
    check(&credentials, &log());

    // A presented credential replaces a presented one when it is newer.
    let mut credentials = held(alice(T1, 1));
    credentials.admit(&alice(T2, 2)).unwrap();
    assert!(!credentials.pending_was_imported());
    credentials.admit(&alice(T3, 3)).unwrap();
    assert_eq!(credentials.pending_successor(), Some(&alice(T3, 3)));
}

#[test]
fn a_credential_at_the_position_of_the_successor_that_says_otherwise_is_a_conflict() {
    // Alice announced T2 at epoch 2. A credential of epoch 2 that keeps T1,
    // or names T3, is a second statement for that position.
    let mut credentials = held(alice(T1, 1));
    credentials.announce(&alice(T2, 2), &alice(T1, 1)).unwrap();
    let before = credentials.clone();
    let same_position = alice_at(T1, 2, 2);
    for change in [
        credentials.admit(&same_position),
        credentials.announce(&same_position, &alice(T1, 1)),
        credentials.import(&same_position, None),
        credentials.fetch(&same_position),
        credentials.admit(&alice(T3, 2)),
    ] {
        assert_eq!(change, Ok(CredentialChange::Conflict));
    }
    assert_eq!(credentials, before);
    // A later credential with the active keys still moves on, and drops the
    // successor it supersedes.
    assert_eq!(
        credentials.admit(&alice_at(T1, 3, 2)),
        Ok(CredentialChange::Advanced)
    );
    assert!(credentials.authorized_successor().is_none());
    check(&credentials, &log());
}

#[test]
fn importing_for_a_requested_contact_replaces_the_credential() {
    // P10: the same statement with another capability replaces the
    // capability, in every direction.
    let mut credentials = held_with(alice(T1, 1), Some(1));
    for with in [Some(2), None, Some(3)] {
        assert_eq!(
            credentials.replace(&alice(T1, 1), with),
            Ok(CredentialChange::Unchanged)
        );
        assert_eq!(credentials.invitation(), with.map(capability).as_ref());
    }
    // A newer credential with the same keys advances, with other keys it
    // takes over and retires the previous ones.
    assert_eq!(
        credentials.replace(&alice_at(T1, 2, 2), None),
        Ok(CredentialChange::Advanced)
    );
    assert_eq!(credentials.invitation(), None);
    assert_eq!(
        credentials.replace(&alice_at(T2, 3, 2), Some(4)),
        Ok(CredentialChange::Promoted)
    );
    assert_eq!(credentials.retired(), Some(&commitment(T1)));
    assert_eq!(credentials.invitation(), Some(&capability(4)));
    // Older, contradicting and retired credentials change nothing.
    let before = credentials.clone();
    for (it, change) in [
        (alice_at(T1, 9, 2), CredentialChange::Stale),
        (alice_at(T2, 2, 2), CredentialChange::Superseded),
        (alice_at(T3, 3, 2), CredentialChange::Conflict),
    ] {
        assert_eq!(credentials.replace(&it, Some(9)), Ok(change));
    }
    assert_eq!(credentials, before);
    check(&credentials, &log());
}

#[test]
fn a_simultaneous_change_of_keys_on_both_sides_completes() {
    // Alice changes T1 for T2 while Bob changes U1 for U2. Both keep the old
    // keys until the successors are exchanged. Each side's view of the other
    // is a `Credentials`.
    const U1: u8 = 11;
    const U2: u8 = 12;
    let bob = |key: u8, epoch: u64| BOB.credential(0, key, epoch, 2);
    let at_alice = |held: &mut Credentials, it: &VerifiedCredential, source: Source<'_>| {
        held.apply(&BOB.log(1), it, source).unwrap()
    };
    let mut alice_at_bob = held(alice(T1, 1));
    let mut bob_at_alice = held(bob(U1, 1));

    // A session between T1 and U1, in either direction, carries both
    // EndpointUpdates.
    assert_eq!(
        alice_at_bob.announce(&alice(T2, 2), &alice(T1, 1)),
        Ok(CredentialChange::Authorized)
    );
    assert_eq!(
        at_alice(
            &mut bob_at_alice,
            &bob(U2, 2),
            Source::Announced(&bob(U1, 1))
        ),
        CredentialChange::Authorized
    );
    // Alice dials Bob's active keys U1 with her new keys T2: Bob promotes
    // T2, and for Alice U1 are still the active keys.
    assert_eq!(
        alice_at_bob.admit(&alice(T2, 2)),
        Ok(CredentialChange::Promoted)
    );
    assert_eq!(
        at_alice(&mut bob_at_alice, &bob(U1, 1), Source::Proven),
        CredentialChange::Unchanged
    );
    // Bob dials Alice's new active keys T2 with U2: Alice promotes U2.
    assert_eq!(
        at_alice(&mut bob_at_alice, &bob(U2, 2), Source::Proven),
        CredentialChange::Promoted
    );
    assert_eq!(
        alice_at_bob.admit(&alice(T2, 2)),
        Ok(CredentialChange::Unchanged)
    );
    assert_eq!(alice_at_bob.retired(), Some(&commitment(T1)));
    assert_eq!(bob_at_alice.retired(), Some(&commitment(U1)));
    check(&alice_at_bob, &log());
    check(&bob_at_alice, &BOB.log(1));
}

#[test]
fn a_change_of_keys_without_the_old_ones_fails_safely() {
    // Both drop the old keys before either successor credential has reached
    // the other. The new keys arrive without continuity: pending, no
    // standing, nothing taken over. Recovery is a card exchanged out of
    // band and confirmed.
    let mut alice_at_bob = held(alice(T1, 1));
    assert_eq!(
        alice_at_bob.admit(&alice(T2, 2)),
        Ok(CredentialChange::Pending)
    );
    assert_eq!(alice_at_bob.active_credential(), &alice(T1, 1));
    assert_eq!(
        alice_at_bob.import(&alice(T2, 2), None),
        Ok(CredentialChange::Pending)
    );
    assert_eq!(
        alice_at_bob.confirm(&alice(T2, 2)),
        Ok(CredentialChange::Promoted)
    );
    assert!(alice_at_bob.states_active_keys(&alice(T2, 2)));
}

// The order under key states, and following a rotation (section 11.4).

#[test]
fn only_a_credential_under_the_head_counts() {
    let credentials = held(alice(T1, 1));
    let two = ALICE.log(2);
    for source in [
        Source::Proven,
        Source::Fetched,
        Source::Imported(Holding::Accepted, None),
        Source::Imported(Holding::Requested, None),
        Source::Announced(&alice(T1, 1)),
        Source::Confirmed,
    ] {
        // Under the state before the head, even the active credential.
        assert_eq!(
            credentials.evaluate(&two, &alice(T1, 1), source),
            Err(V1Error::NotHead)
        );
        // Under a state the log has not reached.
        assert_eq!(
            credentials.evaluate(&log(), &ALICE.credential(1, T1, 1, 1), source),
            Err(V1Error::NotHead)
        );
        // Under the head of a second history.
        assert_eq!(
            credentials.evaluate(&two, &ALICE_FORKED.credential(1, T1, 1, 1), source),
            Err(V1Error::NotHead)
        );
    }
}

#[test]
fn a_later_key_state_is_newer_than_any_epoch_under_an_earlier_one() {
    // A thief of the authority keys planted the largest epoch under the
    // inception. The owner rotated; the credential of epoch 1 is newer.
    let mut credentials = held(alice(T1, u64::MAX));
    let two = ALICE.log(2);
    credentials.follow_rotation();
    assert_eq!(
        credentials.apply(&two, &ALICE.credential(1, T1, 1, 1), Source::Proven),
        Ok(CredentialChange::Advanced)
    );
    assert_eq!(
        credentials.active_credential(),
        &ALICE.credential(1, T1, 1, 1)
    );
    // And so is a planted successor, which stays powerless.
    let mut credentials = held(alice(T1, 1));
    credentials
        .announce(&alice(T3, u64::MAX), &alice(T1, 1))
        .unwrap();
    credentials.follow_rotation();
    assert_eq!(
        credentials.apply(
            &two,
            &ALICE.credential(1, T2, 1, 1),
            Source::Announced(&alice(T1, 1))
        ),
        Ok(CredentialChange::Authorized)
    );
    assert_eq!(
        credentials.authorized_successor(),
        Some(&ALICE.credential(1, T2, 1, 1))
    );
    check(&credentials, &two);
}

#[test]
fn following_a_rotation_keeps_the_keys_and_drops_the_pending_ones() {
    let mut credentials = held(alice(T1, 1));
    credentials.announce(&alice(T2, 2), &alice(T1, 1)).unwrap();
    credentials.admit(&alice(T3, 3)).unwrap();
    credentials.follow_rotation();
    let two = ALICE.log(2);
    assert!(credentials.pending_successor().is_none());
    assert_eq!(credentials.authorized_successor(), Some(&alice(T2, 2)));
    assert_eq!(credentials.active_credential(), &alice(T1, 1));
    check(&credentials, &two);

    // The authorized keys, proven with a credential under the new head, are
    // promoted.
    let mut proven = credentials.clone();
    assert_eq!(
        proven.apply(&two, &ALICE.credential(1, T2, 1, 1), Source::Proven),
        Ok(CredentialChange::Promoted)
    );
    assert_eq!(proven.retired(), Some(&commitment(T1)));
    // Brought by a fetch they can be dialed again, and are not promoted.
    for source in [
        Source::Fetched,
        Source::Imported(Holding::Accepted, Some(&capability(1))),
    ] {
        let mut fetched = credentials.clone();
        assert_eq!(
            fetched.apply(&two, &ALICE.credential(1, T2, 1, 1), source),
            Ok(CredentialChange::Authorized)
        );
        assert_eq!(
            fetched.authorized_successor(),
            Some(&ALICE.credential(1, T2, 1, 1))
        );
        assert_eq!(fetched.active_credential(), &alice(T1, 1));
        // Only once per key state: a fetch does not move it further.
        assert_eq!(
            fetched.apply(&two, &ALICE.credential(1, T2, 2, 1), source),
            Ok(CredentialChange::Unchanged)
        );
        assert_eq!(
            fetched.authorized_successor(),
            Some(&ALICE.credential(1, T2, 1, 1))
        );
    }
    // The dropped keys are judged again: pending when they are presented.
    assert_eq!(
        credentials.apply(&two, &ALICE.credential(1, T3, 2, 1), Source::Proven),
        Ok(CredentialChange::Pending)
    );
}

#[test]
fn retired_keys_stay_retired_under_a_later_key_state() {
    let mut credentials = held(alice(T1, 1));
    credentials.announce(&alice(T2, 2), &alice(T1, 1)).unwrap();
    credentials.admit(&alice(T2, 2)).unwrap();
    credentials.follow_rotation();
    let two = ALICE.log(2);
    for source in [
        Source::Proven,
        Source::Fetched,
        Source::Announced(&alice(T2, 2)),
        Source::Imported(Holding::Requested, None),
    ] {
        assert_eq!(
            credentials.apply(&two, &ALICE.credential(1, T1, 9, 1), source),
            Ok(CredentialChange::Stale)
        );
    }
}

#[test]
fn a_card_is_classified_before_its_credential_is_fetched() {
    let mut credentials = held(alice(T1, 3));
    credentials.announce(&alice(T2, 5), &alice(T1, 3)).unwrap();
    let relation = |log: Option<&KeyLog>, card: &Card| credentials.card_relation(log, card);
    let one = log();
    for (card, expected) in [
        (ALICE.card(0, T1, 3, 1, Some(4)), Some(Relation::Same)),
        (
            ALICE.card(0, T1, 2, 1, None),
            Some(Relation::OlderActiveKeys),
        ),
        (
            ALICE.card(0, T1, 4, 1, None),
            Some(Relation::NewerActiveKeys),
        ),
        (ALICE.card(0, T3, 2, 1, None), Some(Relation::Stale)),
        (ALICE.card(0, T3, 3, 1, None), Some(Relation::Conflict)),
        (
            ALICE.card(0, T2, 5, 1, None),
            Some(Relation::Successor { same: true }),
        ),
        (ALICE.card(0, T3, 6, 1, None), Some(Relation::NewKeys)),
        // Under an event the log does not hold: newer, or not hers.
        (ALICE.card(1, T1, 1, 1, None), None),
        (ALICE_FORKED.card(1, T3, 1, 1, None), None),
    ] {
        assert_eq!(relation(Some(&one), &card), Ok(expected));
    }
    assert_eq!(
        relation(Some(&one), &MALLORY.card(0, T1, 3, 1, None)),
        Err(V1Error::WrongIdentity)
    );
    // Without a log only the card that is held is known.
    let credentials = Credentials::of_card(&ALICE.card(0, T1, 1, 1, None));
    assert_eq!(
        credentials.card_relation(None, &ALICE.card(0, T1, 1, 1, Some(1))),
        Ok(Some(Relation::Same))
    );
    assert_eq!(
        credentials.card_relation(None, &ALICE.card(0, T1, 2, 1, None)),
        Ok(None)
    );
}

/// One event in the life of the credentials of Alice.
#[derive(Clone, Debug)]
enum Event {
    Admit(u8, u64),
    Announce(u8, u64, u8),
    Confirm(u8, u64),
    Import(u8, u64),
    Replace(u8, u64),
    Fetch(u8, u64),
    Rotate,
}

fn event() -> impl Strategy<Value = Event> {
    let key = 1_u8..5;
    let epoch = 1_u64..7;
    prop_oneof![
        4 => (key.clone(), epoch.clone()).prop_map(|(k, e)| Event::Admit(k, e)),
        4 => (key.clone(), epoch.clone(), 1_u8..5).prop_map(|(k, e, s)| Event::Announce(k, e, s)),
        4 => (key.clone(), epoch.clone()).prop_map(|(k, e)| Event::Confirm(k, e)),
        4 => (key.clone(), epoch.clone()).prop_map(|(k, e)| Event::Import(k, e)),
        4 => (key.clone(), epoch.clone()).prop_map(|(k, e)| Event::Replace(k, e)),
        4 => (key, epoch).prop_map(|(k, e)| Event::Fetch(k, e)),
        1 => Just(Event::Rotate),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn the_active_keys_change_only_through_continuity_or_the_user(
        events in proptest::collection::vec(event(), 1..24),
    ) {
        // Whatever happens: the active position never goes down, the
        // invariants hold, and the active keys change only by promoting an
        // authorized successor that is proven, by confirming the pending
        // one, or by a replacement the user made for a contact that had not
        // accepted.
        let mut head = 0_u8;
        let mut credentials = held(alice(1, 1));
        for event in events {
            let before = credentials.clone();
            let log = ALICE.log(head + 1);
            let now = |key: &u8, epoch: &u64| ALICE.credential(head, *key, *epoch, 1);
            let change = match &event {
                Event::Admit(key, epoch) => {
                    credentials.apply(&log, &now(key, epoch), Source::Proven)
                }
                Event::Announce(key, epoch, session) => {
                    credentials.apply(&log, &now(key, epoch), Source::Announced(&now(session, &1)))
                }
                Event::Confirm(key, epoch) => {
                    credentials.apply(&log, &now(key, epoch), Source::Confirmed)
                }
                Event::Import(key, epoch) => credentials.apply(
                    &log,
                    &now(key, epoch),
                    Source::Imported(Holding::Accepted, None),
                ),
                Event::Replace(key, epoch) => credentials.apply(
                    &log,
                    &now(key, epoch),
                    Source::Imported(Holding::Requested, None),
                ),
                Event::Fetch(key, epoch) => {
                    credentials.apply(&log, &now(key, epoch), Source::Fetched)
                }
                Event::Rotate => {
                    if head < 3 {
                        head += 1;
                        credentials.follow_rotation();
                        prop_assert_eq!(credentials.active(), before.active());
                        prop_assert_eq!(
                            credentials.authorized_successor(),
                            before.authorized_successor()
                        );
                        prop_assert_eq!(credentials.retired(), before.retired());
                        prop_assert!(credentials.pending_successor().is_none());
                    }
                    check(&credentials, &ALICE.log(head + 1));
                    continue;
                }
            };
            check(&credentials, &log);
            let position = |it: &Credentials| it.active().statement(&log).unwrap().position;
            prop_assert!(position(&before) <= position(&credentials));
            let keys_changed = before.active().transport_commitment()
                != credentials.active().transport_commitment();
            prop_assert_eq!(keys_changed, change == Ok(CredentialChange::Promoted));
            if keys_changed {
                let new_keys = credentials.active().transport_commitment();
                let allowed = match &event {
                    Event::Admit(..) => before
                        .authorized_successor()
                        .is_some_and(|it| it.transport_commitment() == new_keys),
                    Event::Confirm(..) => before
                        .pending_successor()
                        .is_some_and(|it| it.transport_commitment() == new_keys),
                    Event::Replace(..) => true,
                    _ => false,
                };
                prop_assert!(allowed, "{:?}", event);
                prop_assert_eq!(
                    credentials.retired(),
                    Some(before.active().transport_commitment())
                );
            }
            // Nothing but these changes leaves the credentials as they
            // were.
            if !matches!(
                change,
                Ok(CredentialChange::Advanced
                    | CredentialChange::Authorized
                    | CredentialChange::Pending
                    | CredentialChange::Promoted)
            ) {
                prop_assert_eq!(&credentials, &before);
            }
        }
    }
}

/// The exhaustive table of [`Credentials::evaluate`], against a model
/// written from `docs/PROTOCOL.md` section 11.4 with plain numbers.
mod table {
    use super::*;
    use std::collections::HashMap;

    /// A credential of the model: transport keys, position, endpoint. The
    /// position counts 1 to 3 under the inception, epoch 1 to 3, and 4 to 7
    /// under the rotation, epoch 1 to 4: the head.
    type M = (u8, u64, u8);

    const HEAD: u64 = 4;

    fn credential((key, position, place): M) -> VerifiedCredential {
        if position < HEAD {
            ALICE.credential(0, key, position, place)
        } else {
            ALICE.credential(1, key, position - HEAD + 1, place)
        }
    }

    fn head() -> KeyLog {
        ALICE.log(2)
    }

    /// The credentials of the model.
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Model {
        active: M,
        authorized: Option<M>,
        pending: Option<M>,
        imported: bool,
        retired: Option<u8>,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    enum Src {
        Proven,
        AnnouncedActive,
        AnnouncedOther,
        Fetched,
        ImportedRequested,
        ImportedAccepted,
        Confirmed,
    }

    const SOURCES: [Src; 7] = [
        Src::Proven,
        Src::AnnouncedActive,
        Src::AnnouncedOther,
        Src::Fetched,
        Src::ImportedRequested,
        Src::ImportedAccepted,
        Src::Confirmed,
    ];

    impl Model {
        /// Rules 1 to 5 of section 11.4, as a receiver applies them to a
        /// credential of the identity.
        fn relation(&self, c: M) -> Relation {
            let (key, position, _) = c;
            if self.retired == Some(key) {
                return Relation::Stale;
            }
            let (akey, aposition, _) = self.active;
            if position < aposition {
                return if key == akey {
                    Relation::OlderActiveKeys
                } else {
                    Relation::Stale
                };
            }
            if position == aposition {
                return if c == self.active {
                    Relation::Same
                } else {
                    Relation::Conflict
                };
            }
            if let Some(a) = self.authorized {
                if position == a.1 && c != a {
                    return Relation::Conflict;
                }
            }
            if key == akey {
                return Relation::NewerActiveKeys;
            }
            match self.authorized {
                Some(a) if key == a.0 => {
                    if position < a.1 {
                        Relation::Stale
                    } else {
                        Relation::Successor { same: c == a }
                    }
                }
                Some(a) if position <= a.1 => Relation::Stale,
                _ => Relation::NewKeys,
            }
        }

        fn valid_successor(&self, c: M) -> bool {
            c.1 > self.active.1 && c.0 != self.active.0 && Some(c.0) != self.retired
        }

        fn prune(&mut self) {
            if !self.authorized.is_some_and(|a| self.valid_successor(a)) {
                self.authorized = None;
            }
            let authorized = self.authorized;
            if !self.pending.is_some_and(|p| {
                self.valid_successor(p) && authorized.is_none_or(|a| a.0 != p.0 && a.1 < p.1)
            }) {
                self.pending = None;
            }
            self.imported &= self.pending.is_some();
        }

        fn promote(&mut self, c: M) {
            self.retired = Some(self.active.0);
            self.active = c;
            self.authorized = None;
            self.prune();
        }

        /// What the event does, and the model after it. `None` for an event
        /// that fails.
        fn step(&self, c: M, src: Src) -> Option<(CredentialChange, Model)> {
            let mut next = self.clone();
            if src == Src::AnnouncedOther {
                return Some((CredentialChange::NoContinuity, next));
            }
            if src == Src::Confirmed {
                if self.pending != Some(c) {
                    return None;
                }
                next.promote(c);
                return Some((CredentialChange::Promoted, next));
            }
            let change = match self.relation(c) {
                Relation::Same => CredentialChange::Unchanged,
                Relation::OlderActiveKeys => CredentialChange::Superseded,
                Relation::Conflict => CredentialChange::Conflict,
                Relation::Stale => CredentialChange::Stale,
                Relation::NewerActiveKeys => {
                    next.active = c;
                    next.prune();
                    CredentialChange::Advanced
                }
                Relation::Successor { same } => match src {
                    Src::Proven | Src::ImportedRequested => {
                        next.promote(c);
                        CredentialChange::Promoted
                    }
                    Src::AnnouncedActive if !same => {
                        next.authorized = Some(c);
                        next.prune();
                        CredentialChange::Authorized
                    }
                    Src::Fetched | Src::ImportedAccepted
                        if self.authorized.is_some_and(|a| a.1 < HEAD) =>
                    {
                        next.authorized = Some(c);
                        next.prune();
                        CredentialChange::Authorized
                    }
                    _ => CredentialChange::Unchanged,
                },
                Relation::NewKeys => match src {
                    Src::Proven | Src::Fetched => {
                        let keep = self.pending.is_some_and(|p| self.imported || p.1 >= c.1);
                        if !keep {
                            next.pending = Some(c);
                            next.imported = false;
                        }
                        next.prune();
                        CredentialChange::Pending
                    }
                    Src::AnnouncedActive => {
                        next.authorized = Some(c);
                        next.prune();
                        CredentialChange::Authorized
                    }
                    Src::ImportedAccepted => {
                        next.pending = Some(c);
                        next.imported = true;
                        next.prune();
                        CredentialChange::Pending
                    }
                    _ => {
                        next.promote(c);
                        CredentialChange::Promoted
                    }
                },
            };
            Some((change, next))
        }
    }

    const KEYS: [u8; 6] = [1, 2, 3, 4, 5, 6];

    /// Every credential of the universe.
    fn universe() -> HashMap<M, VerifiedCredential> {
        let mut made = HashMap::new();
        for key in KEYS {
            for position in 1..=7 {
                for place in 1..=2 {
                    let m = (key, position, place);
                    made.insert(m, credential(m));
                }
            }
        }
        made
    }

    fn credentials_of(
        made: &HashMap<M, VerifiedCredential>,
        model: &Model,
    ) -> Result<Credentials, V1Error> {
        Credentials::restore(
            ActiveCredential::Credential(Box::new(made[&model.active].clone())),
            model.authorized.map(|c| made[&c].clone()),
            model.pending.map(|c| made[&c].clone()),
            model.imported,
            model.retired.map(commitment),
            None,
            Some(&head()),
        )
    }

    /// The keys and the endpoint of the model for what the credentials of
    /// the universe state. Computed once: deriving keys is slow in
    /// unoptimized builds.
    struct Names {
        keys: HashMap<Keys, u8>,
        places: Vec<(OnionServiceKey, u8)>,
    }

    impl Names {
        fn new() -> Self {
            Self {
                keys: KEYS.into_iter().map(|key| (commitment(key), key)).collect(),
                places: (1..=2)
                    .map(|place| (super::super::super::testing::endpoint(place), place))
                    .collect(),
            }
        }

        fn credential(&self, it: &VerifiedCredential) -> M {
            let place = self
                .places
                .iter()
                .find(|(endpoint, _)| endpoint == it.endpoint())
                .unwrap()
                .1;
            let position = if it.sequence() == 0 {
                it.epoch().get()
            } else {
                it.epoch().get() + HEAD - 1
            };
            (self.keys[it.transport_commitment()], position, place)
        }

        fn model(&self, credentials: &Credentials) -> Model {
            Model {
                active: self.credential(credentials.active_credential()),
                authorized: credentials
                    .authorized_successor()
                    .map(|c| self.credential(c)),
                pending: credentials.pending_successor().map(|c| self.credential(c)),
                imported: credentials.pending_was_imported(),
                retired: credentials.retired().map(|retired| self.keys[retired]),
            }
        }
    }

    /// Every state the model allows with the active credential (1, 2, 1),
    /// which is under the inception, and (1, 4, 1), the first one under the
    /// head. A pending credential is under the head.
    fn states() -> Vec<Model> {
        let mut states = Vec::new();
        for active in [(1, 2, 1), (1, 4, 1)] {
            let mut successors = vec![None];
            for key in [2, 3, 4] {
                for position in [3, 5, 6] {
                    for place in [1, 2] {
                        successors.push(Some((key, position, place)));
                    }
                }
            }
            for authorized in &successors {
                for pending in &successors {
                    if pending.is_some_and(|p| p.1 < HEAD) {
                        continue;
                    }
                    for imported in [false, true] {
                        for retired in [None, Some(4), Some(5)] {
                            let model = Model {
                                active,
                                authorized: *authorized,
                                pending: *pending,
                                imported,
                                retired,
                            };
                            let mut pruned = model.clone();
                            pruned.prune();
                            if pruned == model {
                                states.push(model);
                            }
                        }
                    }
                }
            }
        }
        states
    }

    #[test]
    fn restore_accepts_exactly_the_states_of_the_invariants() {
        let made = universe();
        let names = Names::new();
        let states = states();
        assert!(states.len() > 300, "{}", states.len());
        for model in &states {
            let credentials = credentials_of(&made, model).unwrap();
            assert_eq!(&names.model(&credentials), model);
            check(&credentials, &head());
        }
        // States that break an invariant are refused.
        let sound = Model {
            active: (1, 4, 1),
            authorized: None,
            pending: None,
            imported: false,
            retired: None,
        };
        assert!(credentials_of(&made, &sound).is_ok());
        let broken = [
            // A successor not newer than the active credential.
            Model {
                authorized: Some((2, 4, 1)),
                ..sound.clone()
            },
            // A successor of the active keys.
            Model {
                authorized: Some((1, 5, 1)),
                ..sound.clone()
            },
            // Two successors at one position, and of the same keys.
            Model {
                authorized: Some((2, 5, 1)),
                pending: Some((3, 5, 1)),
                ..sound.clone()
            },
            Model {
                authorized: Some((2, 5, 1)),
                pending: Some((2, 6, 1)),
                ..sound.clone()
            },
            // A successor of the retired keys.
            Model {
                pending: Some((4, 5, 1)),
                retired: Some(4),
                ..sound.clone()
            },
            // The mark of an import without a pending credential.
            Model {
                imported: true,
                ..sound.clone()
            },
            // The active keys as the retired ones.
            Model {
                retired: Some(1),
                ..sound.clone()
            },
            // A pending credential under an event before the head.
            Model {
                active: (1, 2, 1),
                pending: Some((2, 3, 1)),
                ..sound
            },
        ];
        for model in broken {
            assert_eq!(
                credentials_of(&made, &model),
                Err(V1Error::InvalidRecord),
                "{model:?}"
            );
        }
    }

    #[test]
    fn restore_refuses_credentials_the_log_does_not_hold() {
        let active = || ActiveCredential::Credential(Box::new(alice(T1, 1)));
        let restore = |active, authorized, log: Option<&KeyLog>| {
            Credentials::restore(active, authorized, None, false, None, None, log).map(|_| ())
        };
        assert_eq!(restore(active(), None, Some(&log())), Ok(()));
        let cases: [(ActiveCredential, Option<VerifiedCredential>, Option<KeyLog>); 5] = [
            // No log, another identity's, and one that stops before.
            (active(), None, None),
            (active(), None, Some(MALLORY.log(1))),
            (
                ActiveCredential::Credential(Box::new(ALICE.credential(1, T1, 1, 1))),
                None,
                Some(log()),
            ),
            // A successor of a second history, and of another identity.
            (
                active(),
                Some(ALICE_FORKED.credential(1, T2, 1, 1)),
                Some(ALICE.log(2)),
            ),
            (active(), Some(MALLORY.credential(0, T2, 2, 1)), Some(log())),
        ];
        for (n, (active, authorized, log)) in cases.into_iter().enumerate() {
            assert_eq!(
                restore(active, authorized, log.as_ref()),
                Err(V1Error::InvalidRecord),
                "{n}"
            );
        }
        // A card stands without a log, and without its capability.
        let card = |with| ActiveCredential::Card(Box::new(ALICE.card(0, T1, 1, 1, with)));
        assert_eq!(restore(card(None), None, None), Ok(()));
        assert_eq!(
            restore(card(Some(1)), None, None),
            Err(V1Error::InvalidRecord)
        );
        // With a successor it needs the event the card names.
        let successor = Some(ALICE.credential(1, T2, 1, 1));
        assert_eq!(
            restore(card(None), successor.clone(), Some(&ALICE.log(2))),
            Ok(())
        );
        let unknown = ActiveCredential::Card(Box::new(ALICE.card(2, T1, 1, 1, None)));
        assert_eq!(
            restore(unknown, successor, Some(&ALICE.log(2))),
            Err(V1Error::InvalidRecord)
        );
    }

    #[test]
    fn every_credential_from_every_source_in_every_state() {
        let made = universe();
        let names = Names::new();
        let log = head();
        let session_active = made[&(1, 4, 1)].clone();
        let session_other = made[&(6, 4, 1)].clone();
        let capability = capability(9);
        let mut seen = HashMap::new();
        for model in states() {
            let credentials = credentials_of(&made, &model).unwrap();
            for (&c, it) in made.iter().filter(|(c, _)| c.1 >= HEAD) {
                for src in SOURCES {
                    let source = match src {
                        Src::Proven => Source::Proven,
                        Src::AnnouncedActive => Source::Announced(&session_active),
                        Src::AnnouncedOther => Source::Announced(&session_other),
                        Src::Fetched => Source::Fetched,
                        Src::ImportedRequested => {
                            Source::Imported(Holding::Requested, Some(&capability))
                        }
                        Src::ImportedAccepted => {
                            Source::Imported(Holding::Accepted, Some(&capability))
                        }
                        Src::Confirmed => Source::Confirmed,
                    };
                    let evaluation = credentials.evaluate(&log, it, source);
                    let Some((change, next_model)) = model.step(c, src) else {
                        assert_eq!(evaluation, Err(V1Error::NotThatCredential));
                        continue;
                    };
                    let evaluation = evaluation.unwrap();
                    assert_eq!(evaluation.change, change, "{model:?} {c:?} {src:?}");
                    if !matches!(src, Src::AnnouncedOther | Src::Confirmed) {
                        assert_eq!(evaluation.relation, Some(model.relation(c)));
                    }
                    let next = evaluation
                        .next()
                        .cloned()
                        .unwrap_or_else(|| credentials.clone());
                    assert_eq!(names.model(&next), next_model, "{model:?} {c:?} {src:?}");
                    check(&next, &log);
                    // The capability a request carries changes only by an
                    // import for a requested contact that takes the
                    // statement.
                    let takes_capability = src == Src::ImportedRequested
                        && matches!(
                            change,
                            CredentialChange::Unchanged
                                | CredentialChange::Advanced
                                | CredentialChange::Promoted
                        );
                    assert_eq!(next.invitation(), takes_capability.then_some(&capability));
                    // No rollback, from any source: the active position
                    // never goes down, the retired keys never come back,
                    // and the active keys change only by a promotion that
                    // retires the previous ones.
                    assert!(next_model.active.1 >= model.active.1);
                    if let Some(retired) = credentials.retired() {
                        assert_ne!(next.active().transport_commitment(), retired);
                    }
                    let previous = credentials.active().transport_commitment();
                    let keys_changed = next.active().transport_commitment() != previous;
                    assert_eq!(keys_changed, change == CredentialChange::Promoted);
                    assert_eq!(evaluation.retires().is_some(), keys_changed);
                    if keys_changed {
                        assert_eq!(next.retired(), Some(previous));
                        assert_eq!(evaluation.retires(), Some(previous));
                        // Only a proven successor, a confirmed pending
                        // credential or the user's own card for a requested
                        // contact takes over.
                        let allowed = match src {
                            Src::Proven => model.authorized.is_some_and(|a| a.0 == c.0),
                            Src::Confirmed => model.pending == Some(c),
                            Src::ImportedRequested => true,
                            _ => false,
                        };
                        assert!(allowed, "{model:?} {c:?} {src:?}");
                    }
                    *seen.entry((src, change)).or_insert(0_u32) += 1;
                    // Evaluating changes nothing; applying makes the
                    // evaluated change.
                    let mut applied = credentials.clone();
                    assert_eq!(applied.apply(&log, it, source), Ok(change));
                    assert_eq!(applied, next);
                }
            }
        }
        // Every outcome of the table occurred. Under the head nothing is
        // older than an active credential under an earlier key state, so
        // `Superseded` is left to the tests above.
        for (src, change) in [
            (Src::Proven, CredentialChange::Unchanged),
            (Src::Proven, CredentialChange::Advanced),
            (Src::Proven, CredentialChange::Promoted),
            (Src::Proven, CredentialChange::Pending),
            (Src::Proven, CredentialChange::Conflict),
            (Src::Proven, CredentialChange::Stale),
            (Src::AnnouncedActive, CredentialChange::Authorized),
            (Src::AnnouncedActive, CredentialChange::Unchanged),
            (Src::AnnouncedOther, CredentialChange::NoContinuity),
            (Src::Fetched, CredentialChange::Pending),
            (Src::Fetched, CredentialChange::Authorized),
            (Src::Fetched, CredentialChange::Unchanged),
            (Src::ImportedAccepted, CredentialChange::Pending),
            (Src::ImportedAccepted, CredentialChange::Unchanged),
            (Src::ImportedAccepted, CredentialChange::Authorized),
            (Src::ImportedRequested, CredentialChange::Promoted),
            (Src::Confirmed, CredentialChange::Promoted),
        ] {
            assert!(seen.contains_key(&(src, change)), "{src:?} {change:?}");
        }
    }

    #[test]
    fn the_same_credential_has_the_same_relation_whatever_its_source() {
        // Other keys, newer than the active credential and older than the
        // announced successor, are stale from every source, and nothing
        // changes.
        let mut credentials = held(alice(T1, 3));
        credentials.announce(&alice(T2, 6), &alice(T1, 3)).unwrap();
        let it = alice(T3, 5);
        for source in [
            Source::Proven,
            Source::Announced(&alice(T1, 3)),
            Source::Fetched,
            Source::Imported(Holding::Requested, None),
            Source::Imported(Holding::Accepted, None),
        ] {
            let evaluation = credentials.evaluate(&super::log(), &it, source).unwrap();
            assert_eq!(evaluation.relation, Some(Relation::Stale));
            assert_eq!(evaluation.change, CredentialChange::Stale);
            assert!(evaluation.next().is_none());
        }
    }
}

/// A credential of a history that nothing in this file holds is never equal
/// to Alice's.
#[test]
fn credentials_are_equal_if_they_state_the_same() {
    let it = alice(T1, 1);
    // Signed again, with another signature.
    let again = |history: History| history.credential(0, T1, 1, 1);
    assert_eq!(it, again(ALICE));
    assert_ne!(it, again(MALLORY));
    assert_ne!(it, alice(T1, 2));
    assert_ne!(it, alice(T2, 1));
    assert_ne!(it, alice_at(T1, 1, 2));
    assert_ne!(
        ALICE.credential(1, T1, 1, 1),
        ALICE_FORKED.credential(1, T1, 1, 1)
    );
}
