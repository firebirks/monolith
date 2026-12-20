//! The bridge against a runtime on the mock Tor network: commands are
//! answered with the handles they carry, handles of one identity name
//! nothing of another, a number of something gone is not given again, and
//! the runtime stops when the window goes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use monolith_desktop::bridge::{Bridge, Setup};
use monolith_tor::{MockNetwork, MockTorBackend};
use monolith_ui_model::{
    Command, CommandId, Failure, Outcome, ProfileOnDisk, RequestMode, RuntimeEvent,
    SHARED_CARD_LABEL, UiBlockedId, UiIdentityId, UiInvitationId, UiRequestId, Update,
};
use zeroize::Zeroizing;

const PATIENCE: Duration = Duration::from_secs(60);

struct Driver {
    bridge: Bridge,
    next: u64,
    events: Vec<RuntimeEvent>,
    wakes: Arc<AtomicUsize>,
}

impl Driver {
    fn start(network: &MockNetwork, data_dir: Option<PathBuf>) -> Self {
        let wakes = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&wakes);
        let network = network.clone();
        let bridge = Bridge::start(
            Setup {
                data_dir,
                backend: Box::new(move || network.backend()),
                shutdown_deadline: Duration::from_secs(2),
                close_wait: Duration::from_secs(10),
            },
            Arc::new(move || {
                counter.fetch_add(1, Ordering::Relaxed);
            }),
        )
        .unwrap();
        Self {
            bridge,
            next: 0,
            events: Vec::new(),
            wakes,
        }
    }

    /// The next update that is not an event; events are kept.
    fn update(&mut self) -> Update {
        let deadline = Instant::now() + PATIENCE;
        loop {
            match self.bridge.try_update() {
                Some(Update::Event(event)) => self.events.push(event),
                Some(update) => return update,
                None => {
                    assert!(Instant::now() < deadline, "no update came");
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
        }
    }

    /// Sends `command` and waits for its answer.
    fn ask(&mut self, command: Command) -> Outcome {
        self.next += 1;
        let id = CommandId::new(self.next);
        self.bridge.send(id, command);
        match self.update() {
            Update::Done { command, outcome } => {
                assert_eq!(command, id, "an answer to another command");
                outcome
            }
            other => panic!("not an answer: {other:?}"),
        }
    }

    /// Waits for an event that `wanted` accepts.
    fn wait_event(&mut self, wanted: impl Fn(&RuntimeEvent) -> bool) {
        let deadline = Instant::now() + PATIENCE;
        loop {
            if let Some(index) = self.events.iter().position(&wanted) {
                self.events.remove(index);
                return;
            }
            match self.bridge.try_update() {
                Some(Update::Event(event)) => self.events.push(event),
                Some(other) => panic!("not an event: {other:?}"),
                None => {
                    assert!(
                        Instant::now() < deadline,
                        "the event did not come: {:?}",
                        self.events
                    );
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
        }
    }

    fn identity(&mut self, name: &str) -> UiIdentityId {
        match self.ask(Command::CreateIdentity {
            name: Some(name.to_owned()),
        }) {
            Outcome::IdentityCreated(identity) => identity,
            other => panic!("{other:?}"),
        }
    }

    fn invitation(&mut self, identity: UiIdentityId) -> (UiInvitationId, Zeroizing<String>) {
        match self.ask(Command::CreateInvitation {
            identity,
            label: Some("For Dana".to_owned()),
        }) {
            Outcome::InvitationCreated { invitation, card } => (invitation, card),
            other => panic!("{other:?}"),
        }
    }
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("monolith-bridge-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn start_without_saving(driver: &mut Driver) {
    assert!(matches!(driver.update(), Update::Started { .. }));
    assert_eq!(
        driver.ask(Command::StartWithoutSaving),
        Outcome::ProfileOpen {
            ephemeral: true,
            message_store_missing: false,
        }
    );
}

#[test]
fn a_session_is_answered_command_by_command() {
    let network = MockNetwork::new();
    let dir = scratch("session");
    let mut driver = Driver::start(&network, Some(dir.clone()));
    assert_eq!(
        driver.update(),
        Update::Started {
            profile: ProfileOnDisk::Absent,
            location: dir.display().to_string(),
        }
    );
    // Before a profile is open, nothing else is done.
    assert_eq!(
        driver.ask(Command::LoadIdentities),
        Outcome::Failed(Failure::Unexpected)
    );
    // No vault: an empty passphrase is refused before anything is read,
    // and opening finds nothing.
    assert_eq!(
        driver.ask(Command::CreateProfile {
            passphrase: Zeroizing::new(String::new()),
        }),
        Outcome::Failed(Failure::UnusablePassphrase)
    );
    assert_eq!(
        driver.ask(Command::OpenProfile {
            passphrase: Zeroizing::new("correct horse".to_owned()),
        }),
        Outcome::Failed(Failure::Unexpected)
    );
    assert_eq!(
        driver.ask(Command::StartWithoutSaving),
        Outcome::ProfileOpen {
            ephemeral: true,
            message_store_missing: false,
        }
    );
    assert!(!dir.exists(), "a session without saving wrote to the disk");

    let personal = driver.identity("Personal");
    match driver.ask(Command::LoadIdentities) {
        Outcome::Identities(list) => {
            assert_eq!(list.len(), 1);
            assert_eq!(list[0].id, personal);
            assert_eq!(list[0].name.as_deref(), Some("Personal"));
        }
        other => panic!("{other:?}"),
    }
    match driver.ask(Command::LoadIdentity(personal)) {
        Outcome::Identity(snapshot) => {
            assert_eq!(snapshot.identity, personal);
            assert!(snapshot.contacts.is_empty());
            assert!(snapshot.requests.is_empty());
            assert_eq!(snapshot.request_mode, RequestMode::Invitation);
        }
        other => panic!("{other:?}"),
    }
    let own = match driver.ask(Command::OwnCard(personal)) {
        Outcome::Card(card) => card,
        other => panic!("{other:?}"),
    };
    assert!(own.starts_with("MONOLITH"));
    assert_eq!(
        driver.ask(Command::AddContact {
            identity: personal,
            card: own.clone(),
            name: None,
        }),
        Outcome::Failed(Failure::OwnCard)
    );

    let (invitation, card) = driver.invitation(personal);
    assert_eq!(
        driver.ask(Command::InvitationCard(invitation)),
        Outcome::Card(card)
    );
    assert_eq!(
        driver.ask(Command::SetRequestMode {
            identity: personal,
            mode: RequestMode::Closed,
        }),
        Outcome::Done
    );
    match driver.ask(Command::LoadIdentity(personal)) {
        Outcome::Identity(snapshot) => {
            assert_eq!(snapshot.request_mode, RequestMode::Closed);
            // The card read above is that of an invitation made for it.
            let labels: Vec<_> = snapshot
                .invitations
                .iter()
                .map(|view| view.label.as_deref())
                .collect();
            assert_eq!(labels, [Some(SHARED_CARD_LABEL), Some("For Dana")]);
            assert_eq!(snapshot.invitations[1].id, invitation);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        driver.ask(Command::RevokeInvitation {
            invitation,
            discard_requests: true,
        }),
        Outcome::Revoked { discarded: 0 }
    );
    assert_eq!(
        driver.ask(Command::InvitationCard(invitation)),
        Outcome::Failed(Failure::NoSuchInvitation)
    );

    assert_eq!(driver.ask(Command::DeleteIdentity(personal)), Outcome::Done);
    driver.wait_event(|event| *event == RuntimeEvent::IdentityClosed(personal));
    assert_eq!(
        driver.ask(Command::LoadIdentity(personal)),
        Outcome::Failed(Failure::NoSuchIdentity)
    );

    assert_eq!(driver.ask(Command::Shutdown), Outcome::Done);
    assert_eq!(driver.update(), Update::Stopped);
    assert!(driver.wakes.load(Ordering::Relaxed) > 0);
}

#[test]
fn a_handle_of_one_identity_names_nothing_of_another() {
    let network = MockNetwork::new();
    let mut driver = Driver::start(&network, None);
    start_without_saving(&mut driver);
    let alice = driver.identity("Alice");
    let bob = driver.identity("Bob");

    // Alice asks Bob through his invitation; the request leaves with her
    // first message (P6-6).
    let (bob_invitation, card) = driver.invitation(bob);
    let at_alice = match driver.ask(Command::AddContact {
        identity: alice,
        card: card.clone(),
        name: Some("Bob".to_owned()),
    }) {
        Outcome::ContactAdded {
            contact,
            invitation: true,
        } => contact,
        other => panic!("{other:?}"),
    };
    assert_eq!(at_alice.identity(), alice);
    assert!(matches!(
        driver.ask(Command::Send {
            contact: at_alice,
            text: "hello Bob".to_owned(),
        }),
        Outcome::MessageQueued(_)
    ));
    driver.wait_event(|event| {
        *event
            == RuntimeEvent::RequestReceived {
                identity: bob,
                queued: true,
            }
    });
    let request = match driver.ask(Command::LoadIdentity(bob)) {
        Outcome::Identity(snapshot) => {
            assert_eq!(snapshot.requests.len(), 1);
            let request = &snapshot.requests[0];
            assert_eq!(request.id.identity(), bob);
            assert_eq!(request.invitation, Some(bob_invitation));
            request.id
        }
        other => panic!("{other:?}"),
    };

    // The same numbers, said of Alice, name nothing.
    let foreign_request = UiRequestId::new(alice, request.handle());
    let foreign_invitation = UiInvitationId::new(alice, bob_invitation.handle());
    for command in [
        Command::AcceptRequest {
            request: foreign_request,
            name: None,
        },
        Command::DeclineRequest(foreign_request),
        Command::BlockRequest(foreign_request),
    ] {
        assert_eq!(driver.ask(command), Outcome::Failed(Failure::NoSuchRequest));
    }
    assert_eq!(
        driver.ask(Command::InvitationCard(foreign_invitation)),
        Outcome::Failed(Failure::NoSuchInvitation)
    );
    assert_eq!(
        driver.ask(Command::RevokeInvitation {
            invitation: foreign_invitation,
            discard_requests: true,
        }),
        Outcome::Failed(Failure::NoSuchInvitation)
    );
    // A number never given names nothing either.
    assert_eq!(
        driver.ask(Command::DeclineRequest(UiRequestId::new(bob, u64::MAX))),
        Outcome::Failed(Failure::NoSuchRequest)
    );

    // Bob's own handle works, once.
    let contact = match driver.ask(Command::AcceptRequest {
        request,
        name: Some("Alice".to_owned()),
    }) {
        Outcome::RequestAccepted(contact) => contact,
        other => panic!("{other:?}"),
    };
    assert_eq!(contact.identity(), bob);
    assert_eq!(
        driver.ask(Command::AcceptRequest {
            request,
            name: None
        }),
        Outcome::Failed(Failure::NoSuchRequest)
    );
    match driver.ask(Command::LoadIdentity(bob)) {
        Outcome::Identity(snapshot) => {
            assert!(snapshot.requests.is_empty());
            let named = snapshot
                .contacts
                .iter()
                .find(|view| view.id == contact)
                .unwrap();
            assert_eq!(named.name.as_deref(), Some("Alice"));
        }
        other => panic!("{other:?}"),
    }
    // A message to the new contact is queued, under Bob's handle.
    match driver.ask(Command::Send {
        contact,
        text: "hello".to_owned(),
    }) {
        Outcome::MessageQueued(message) => assert_eq!(message.contact(), contact),
        other => panic!("{other:?}"),
    }
    match driver.ask(Command::LoadMessages { contact, limit: 50 }) {
        Outcome::Messages {
            contact: answered,
            messages,
            complete,
        } => {
            assert_eq!(answered, contact);
            assert!(complete);
            // Alice's first message may arrive before or after Bob's;
            // every message is of this conversation.
            assert!(
                messages
                    .iter()
                    .any(|view| view.text == "hello" && view.status.outgoing())
            );
            assert!(messages.iter().all(|view| view.id.contact() == contact));
        }
        other => panic!("{other:?}"),
    }
}

/// The card of the responder of `docs/vectors/protocol-v1.txt`: a valid
/// card without an invitation, as Monolith shared before its own card was
/// an invitation, of an identity outside this installation.
const PLAIN_CARD: &str = "MONOLITH1:AEAQUAKQE3XI25P6J2OQDMXM64FDKYZ7K2ROCMLKMQQCE2QEBLKNSQZRDL6PHN4DGKFXAURT7TJPW5BTKSZFDGK76XAELUNSETVAMXXVT26EWMUI4RGCG2GMY7XDMHEZGJXU7DMVLQRQCVDFYNETUSZQFE2PSAAAAAAAAAAAAEBSBEU5NVXC5UM6K5RXEQ5NLQW53OZM64F7PQOYBOIVFADWS5UWWKG3AAPJOEUM";

#[test]
fn a_contact_added_says_whether_its_card_was_an_invitation() {
    let network = MockNetwork::new();
    let mut driver = Driver::start(&network, None);
    start_without_saving(&mut driver);
    let alice = driver.identity("Alice");
    let bob = driver.identity("Bob");
    let carol = driver.identity("Carol");
    let (_, invitation) = driver.invitation(bob);
    let own_card = |driver: &mut Driver, identity| match driver.ask(Command::OwnCard(identity)) {
        Outcome::Card(card) => card,
        other => panic!("{other:?}"),
    };
    let carol_card = own_card(&mut driver, carol);
    let add = |driver: &mut Driver, owner: UiIdentityId, card: &str| match driver.ask(
        Command::AddContact {
            identity: owner,
            card: Zeroizing::new(card.to_owned()),
            name: None,
        },
    ) {
        Outcome::ContactAdded {
            contact,
            invitation,
        } => {
            assert_eq!(contact.identity(), owner);
            (contact, invitation)
        }
        other => panic!("{other:?}"),
    };
    let (bob_at_alice, invited) = add(&mut driver, alice, &invitation);
    assert!(invited);
    // The card an identity shares as its own is an invitation.
    let (carol_at_alice, invited) = add(&mut driver, alice, &carol_card);
    assert!(invited);
    let (plain_at_alice, invited) = add(&mut driver, alice, PLAIN_CARD);
    assert!(!invited);
    let flags = |driver: &mut Driver| match driver.ask(Command::LoadIdentity(alice)) {
        Outcome::Identity(snapshot) => {
            let of = |contact| {
                let view = snapshot
                    .contacts
                    .iter()
                    .find(|view| view.id == contact)
                    .unwrap();
                (view.invitation, view.accepted)
            };
            (of(bob_at_alice), of(carol_at_alice), of(plain_at_alice))
        }
        other => panic!("{other:?}"),
    };
    assert_eq!(
        flags(&mut driver),
        ((true, false), (true, false), (false, false))
    );

    // Carol revokes the invitation of her card, which her list names, and
    // shares a new one. Alice's request through the revoked one is
    // dropped, as one without an invitation is; once Carol adds Alice's
    // card too and writes, the two are contacts, as before.
    let shared = match driver.ask(Command::LoadIdentity(carol)) {
        Outcome::Identity(snapshot) => {
            assert_eq!(snapshot.invitations.len(), 1);
            assert_eq!(
                snapshot.invitations[0].label.as_deref(),
                Some(SHARED_CARD_LABEL)
            );
            snapshot.invitations[0].id
        }
        other => panic!("{other:?}"),
    };
    assert_eq!(own_card(&mut driver, carol), carol_card);
    assert_eq!(
        driver.ask(Command::RevokeInvitation {
            invitation: shared,
            discard_requests: false,
        }),
        Outcome::Revoked { discarded: 0 }
    );
    assert_ne!(own_card(&mut driver, carol), carol_card);
    assert!(matches!(
        driver.ask(Command::Send {
            contact: carol_at_alice,
            text: "hello Carol".to_owned(),
        }),
        Outcome::MessageQueued(_)
    ));
    let alice_card = own_card(&mut driver, alice);
    let (alice_at_carol, invited) = add(&mut driver, carol, &alice_card);
    assert!(invited);
    assert!(matches!(
        driver.ask(Command::Send {
            contact: alice_at_carol,
            text: "hello Alice".to_owned(),
        }),
        Outcome::MessageQueued(_)
    ));
    driver.wait_event(|event| *event == RuntimeEvent::ContactAccepted(carol_at_alice));
    assert_eq!(
        flags(&mut driver),
        ((true, false), (true, true), (false, false))
    );
}

#[test]
fn closing_the_window_stops_the_runtime() {
    let network = MockNetwork::new();
    let mut driver = Driver::start(&network, None);
    start_without_saving(&mut driver);
    let _ = driver.identity("Personal");
    let started = Instant::now();
    drop(driver);
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[test]
fn a_runtime_thread_that_panics_is_said_to_have_stopped() {
    // The backend is made when a profile starts; this one cannot be, and
    // the thread of the runtime unwinds without a word.
    let mut bridge = Bridge::start(
        Setup {
            data_dir: None,
            backend: Box::new(|| -> MockTorBackend { panic!("no backend") }),
            shutdown_deadline: Duration::from_secs(2),
            close_wait: Duration::from_secs(10),
        },
        Arc::new(|| {}),
    )
    .unwrap();
    bridge.send(CommandId::new(1), Command::StartWithoutSaving);
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut updates = Vec::new();
    while !updates.contains(&Update::Stopped) {
        match bridge.try_update() {
            Some(update) => updates.push(update),
            None => {
                assert!(Instant::now() < deadline, "silence after {updates:?}");
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }
    assert!(matches!(updates.first(), Some(Update::Started { .. })));
    assert_eq!(updates.last(), Some(&Update::Stopped));
    assert_eq!(updates.len(), 2, "{updates:?}");
    // It is said once.
    for _ in 0..10 {
        assert_eq!(bridge.try_update(), None);
    }
}

#[test]
fn a_runtime_thread_that_panics_wakes_the_window() {
    // An idle window draws no frame until it is woken: the thread wakes it
    // as it unwinds, and by then its end can be seen.
    let unwinding = Arc::new(AtomicBool::new(false));
    let (panics, seen) = (Arc::clone(&unwinding), Arc::clone(&unwinding));
    let woken = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&woken);
    let mut bridge = Bridge::start(
        Setup {
            data_dir: None,
            backend: Box::new(move || -> MockTorBackend {
                panics.store(true, Ordering::SeqCst);
                panic!("no backend")
            }),
            shutdown_deadline: Duration::from_secs(2),
            close_wait: Duration::from_secs(10),
        },
        Arc::new(move || {
            if seen.load(Ordering::SeqCst) {
                counter.fetch_add(1, Ordering::SeqCst);
            }
        }),
    )
    .unwrap();
    bridge.send(CommandId::new(1), Command::StartWithoutSaving);
    let deadline = Instant::now() + Duration::from_secs(20);
    while woken.load(Ordering::SeqCst) == 0 {
        assert!(
            Instant::now() < deadline,
            "the thread ended without waking the window"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(matches!(bridge.try_update(), Some(Update::Started { .. })));
    assert_eq!(bridge.try_update(), Some(Update::Stopped));
}

#[test]
fn messages_are_read_in_pages_up_to_the_limit() {
    let network = MockNetwork::new();
    let mut driver = Driver::start(&network, None);
    start_without_saving(&mut driver);
    let alice = driver.identity("Alice");
    let bob = driver.identity("Bob");
    let (_, card) = driver.invitation(bob);
    let contact = match driver.ask(Command::AddContact {
        identity: alice,
        card: card.clone(),
        name: None,
    }) {
        Outcome::ContactAdded {
            contact,
            invitation: true,
        } => contact,
        other => panic!("{other:?}"),
    };
    for number in 0..12 {
        assert!(matches!(
            driver.ask(Command::Send {
                contact,
                text: format!("message {number}"),
            }),
            Outcome::MessageQueued(_)
        ));
    }
    let texts = |outcome: Outcome| match outcome {
        Outcome::Messages {
            messages, complete, ..
        } => (
            messages
                .into_iter()
                .map(|view| view.text)
                .collect::<Vec<_>>(),
            complete,
        ),
        other => panic!("{other:?}"),
    };
    let (newest, complete) = texts(driver.ask(Command::LoadMessages { contact, limit: 5 }));
    assert_eq!(newest.first().unwrap(), "message 7");
    assert_eq!(newest.last().unwrap(), "message 11");
    assert!(!complete);
    let (all, complete) = texts(driver.ask(Command::LoadMessages { contact, limit: 12 }));
    assert_eq!(all.len(), 12);
    assert!(complete);
    let before = match driver.ask(Command::LoadMessages { contact, limit: 1 }) {
        Outcome::Messages { messages, .. } => messages[0].id.sequence(),
        other => panic!("{other:?}"),
    };
    let (earlier, complete) = texts(driver.ask(Command::LoadEarlier {
        contact,
        before,
        limit: 3,
    }));
    assert_eq!(earlier, ["message 8", "message 9", "message 10"]);
    assert!(!complete);
}

#[test]
fn a_blocked_person_is_unblocked_by_a_number_of_their_identity_once() {
    let network = MockNetwork::new();
    let mut driver = Driver::start(&network, None);
    start_without_saving(&mut driver);
    let alice = driver.identity("Alice");
    let bob = driver.identity("Bob");
    let fingerprint = match driver.ask(Command::LoadIdentities) {
        Outcome::Identities(list) => {
            let view = list.iter().find(|view| view.id == alice).unwrap();
            view.fingerprint.clone()
        }
        other => panic!("{other:?}"),
    };
    let card = match driver.ask(Command::OwnCard(alice)) {
        Outcome::Card(card) => card,
        other => panic!("{other:?}"),
    };
    // Bob adds Alice and blocks her.
    let block = |driver: &mut Driver| {
        let contact = match driver.ask(Command::AddContact {
            identity: bob,
            card: card.clone(),
            name: Some("Alice".to_owned()),
        }) {
            Outcome::ContactAdded { contact, .. } => contact,
            other => panic!("{other:?}"),
        };
        assert_eq!(driver.ask(Command::BlockContact(contact)), Outcome::Done);
        match driver.ask(Command::LoadIdentity(bob)) {
            Outcome::Identity(snapshot) => {
                assert!(snapshot.contacts.is_empty());
                assert_eq!(snapshot.blocked.len(), 1);
                let view = &snapshot.blocked[0];
                assert_eq!(view.id.identity(), bob);
                assert_eq!(view.fingerprint, fingerprint);
                assert!(view.full_fingerprint.starts_with(&fingerprint));
                view.id
            }
            other => panic!("{other:?}"),
        }
    };
    let blocked = block(&mut driver);
    match driver.ask(Command::LoadIdentity(alice)) {
        Outcome::Identity(snapshot) => assert!(snapshot.blocked.is_empty()),
        other => panic!("{other:?}"),
    }

    // The same number, said of Alice, names nothing; nor does a number
    // never given.
    assert_eq!(
        driver.ask(Command::Unblock(UiBlockedId::new(alice, blocked.handle()))),
        Outcome::Failed(Failure::NotBlocked)
    );
    assert_eq!(
        driver.ask(Command::Unblock(UiBlockedId::new(bob, u64::MAX))),
        Outcome::Failed(Failure::NotBlocked)
    );
    // Bob's own number unblocks her: not blocked, and not a contact.
    assert_eq!(driver.ask(Command::Unblock(blocked)), Outcome::Done);
    // Asked again before Bob is read: the runtime refuses it.
    assert_eq!(
        driver.ask(Command::Unblock(blocked)),
        Outcome::Failed(Failure::NotBlocked)
    );
    match driver.ask(Command::LoadIdentity(bob)) {
        Outcome::Identity(snapshot) => {
            assert!(snapshot.blocked.is_empty());
            assert!(snapshot.contacts.is_empty());
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        driver.ask(Command::Unblock(blocked)),
        Outcome::Failed(Failure::NotBlocked)
    );
    // Blocked again, she has another number; the old one names nothing.
    let again = block(&mut driver);
    assert_ne!(again, blocked);
    assert_eq!(
        driver.ask(Command::Unblock(blocked)),
        Outcome::Failed(Failure::NotBlocked)
    );
    assert_eq!(driver.ask(Command::Unblock(again)), Outcome::Done);
}

/// What the bridge says of `identity` now.
fn snapshot(driver: &mut Driver, identity: UiIdentityId) -> monolith_ui_model::IdentitySnapshot {
    match driver.ask(Command::LoadIdentity(identity)) {
        Outcome::Identity(snapshot) => *snapshot,
        other => panic!("{other:?}"),
    }
}

/// What the bridge says of `identity` once `holds` holds of it.
fn until_snapshot(
    driver: &mut Driver,
    identity: UiIdentityId,
    holds: impl Fn(&monolith_ui_model::IdentitySnapshot) -> bool,
) -> monolith_ui_model::IdentitySnapshot {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let read = snapshot(driver, identity);
        if holds(&read) {
            return read;
        }
        assert!(Instant::now() < deadline, "it did not come about");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_file_goes_from_one_identity_to_another_through_the_bridge_and_is_saved() {
    use monolith_ui_model::{TransferStatus, UiContactId, UiTransferId};
    let network = MockNetwork::new();
    let mut driver = Driver::start(&network, None);
    start_without_saving(&mut driver);
    let alice = driver.identity("Alice");
    let bob = driver.identity("Bob");
    // Alice and Bob become contacts: an invitation of Bob, Alice's first
    // message, Bob's acceptance.
    let (_, card) = driver.invitation(bob);
    let at_alice = match driver.ask(Command::AddContact {
        identity: alice,
        card,
        name: Some("Bob".to_owned()),
    }) {
        Outcome::ContactAdded { contact, .. } => contact,
        other => panic!("{other:?}"),
    };
    assert!(matches!(
        driver.ask(Command::Send {
            contact: at_alice,
            text: "hello".to_owned(),
        }),
        Outcome::MessageQueued(_)
    ));
    driver.wait_event(|event| {
        matches!(event, RuntimeEvent::RequestReceived { identity, queued: true } if *identity == bob)
    });
    let request = snapshot(&mut driver, bob).requests[0].id;
    let at_bob = match driver.ask(Command::AcceptRequest {
        request,
        name: None,
    }) {
        Outcome::RequestAccepted(contact) => contact,
        other => panic!("{other:?}"),
    };
    driver.wait_event(
        |event| matches!(event, RuntimeEvent::ContactAccepted(contact) if *contact == at_alice),
    );

    // A file on the disk, offered by its path; the bridge only passes it on.
    let dir = scratch("file");
    std::fs::create_dir_all(&dir).unwrap();
    let source = dir.join("notes.txt");
    let data: Vec<u8> = (0..300_000_u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&source, &data).unwrap();
    let offered = match driver.ask(Command::OfferFile {
        contact: at_alice,
        path: source.clone(),
    }) {
        Outcome::TransferOffered(transfer) => transfer,
        other => panic!("{other:?}"),
    };
    assert_eq!(offered.contact(), at_alice);
    driver.wait_event(|event| {
        matches!(event, RuntimeEvent::TransferOffered(transfer) if transfer.contact() == at_bob)
    });
    let incoming = snapshot(&mut driver, bob)
        .transfers
        .into_iter()
        .find(|view| view.incoming)
        .unwrap();
    assert_eq!(incoming.name, "notes.txt");
    assert_eq!(incoming.size, data.len() as u64);
    assert_eq!(incoming.status, TransferStatus::Offered);

    // Its number under another contact, or another identity, names nothing.
    let handle = incoming.id.handle();
    for forged in [
        UiTransferId::new(at_alice, handle),
        UiTransferId::new(UiContactId::new(alice, at_bob.record()), handle),
        // Bob's own number, under a record of Bob that is not this one: a
        // contact removed and made again.
        UiTransferId::new(UiContactId::new(bob, [0x42; 16]), handle),
    ] {
        assert_eq!(
            driver.ask(Command::AcceptTransfer(forged)),
            Outcome::Failed(Failure::NoSuchTransfer)
        );
    }
    assert_eq!(
        driver.ask(Command::AcceptTransfer(incoming.id)),
        Outcome::Done
    );
    until_snapshot(&mut driver, bob, |read| {
        read.transfers
            .iter()
            .any(|view| view.id == incoming.id && view.status == TransferStatus::Received)
    });
    until_snapshot(&mut driver, alice, |read| {
        read.transfers
            .iter()
            .any(|view| view.id == offered && view.status == TransferStatus::Completed)
    });

    // Saved where the user says, after the place suggested.
    match driver.ask(Command::SavePlace(incoming.id)) {
        Outcome::SavePlace { transfer, place } => {
            assert_eq!(transfer, incoming.id);
            let name = place.file_name().unwrap().to_string_lossy().into_owned();
            assert!(name.starts_with("notes"), "{name}");
        }
        other => panic!("{other:?}"),
    }
    let destination = dir.join("saved.txt");
    std::fs::write(dir.join("taken.txt"), b"mine").unwrap();
    assert_eq!(
        driver.ask(Command::SaveTransfer {
            transfer: incoming.id,
            destination: dir.join("taken.txt"),
        }),
        Outcome::Failed(Failure::FileExists)
    );
    assert_eq!(
        driver.ask(Command::SaveTransfer {
            transfer: incoming.id,
            destination: destination.clone(),
        }),
        Outcome::Saved {
            transfer: incoming.id,
            confirmed: true,
        }
    );
    assert_eq!(std::fs::read(&destination).unwrap(), data);
    assert_eq!(std::fs::read(dir.join("taken.txt")).unwrap(), b"mine");
    // A folder is not a file to send: refused as the runtime refuses it.
    assert_eq!(
        driver.ask(Command::OfferFile {
            contact: at_alice,
            path: dir.clone(),
        }),
        Outcome::Failed(Failure::FileNotSendable)
    );
    assert_eq!(driver.ask(Command::Shutdown), Outcome::Done);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Runs `future` on a runtime of the calling thread, as the command line
/// does.
fn block_on<F: core::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

/// Waits until `condition` holds, for at most `PATIENCE`.
async fn until(condition: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !condition() {
        assert!(Instant::now() < deadline, "it did not come about");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[test]
fn new_connection_keys_of_a_contact_are_confirmed_through_the_bridge_exactly_as_shown() {
    // P-4 as the desktop reaches it (`docs/STAGE4_1_RECOVERY.md` section
    // 4.7): Alice and Bob talk. Alice recovers on a new device while Bob
    // is offline, and stops waiting for him. Bob opens his profile in the
    // desktop: his record of Alice shows new connection keys, with the
    // code her identity shows. Keys other than those shown are refused and
    // change nothing; confirmed as shown, the same record goes on and a
    // message Alice queued for him arrives.
    use monolith_runtime::{Messenger, api};
    use std::sync::mpsc;

    const PASSPHRASE: &str = "correct horse battery";
    const SHUTDOWN: Duration = Duration::from_secs(10);
    let network = MockNetwork::new();
    let alice_dir = scratch("keys-alice");
    let bob_dir = scratch("keys-bob");
    let restored_dir = scratch("keys-restored");
    let place = scratch("keys-backup");
    std::fs::create_dir_all(&place).unwrap();
    let backup = place.join("monolith-profile.backup");

    let (alice, at_bob, code) = block_on(async {
        let a = Messenger::create(&alice_dir, PASSPHRASE, network.backend()).unwrap();
        let b = Messenger::create(&bob_dir, PASSPHRASE, network.backend()).unwrap();
        let alice = a.create_identity(Some("Alice")).await.unwrap();
        let bob = b.create_identity(Some("Bob")).await.unwrap();
        let code = a.kit_sheet(&alice).unwrap().code.to_string();
        a.confirm_kit(&alice, &code).await.unwrap();
        b.set_request_mode(&bob, api::RequestMode::Open)
            .await
            .unwrap();
        let card = b.own_card(&bob).unwrap();
        let at_bob = a.add_contact(&alice, &card).await.unwrap().contact;
        a.send_message(&alice, &at_bob, "hello").await.unwrap();
        until(|| !b.requests(&bob).unwrap().is_empty()).await;
        let request = b.requests(&bob).unwrap().remove(0);
        let at_alice = b.accept_request(&request.request).await.unwrap();
        b.set_contact_verified(&bob, &at_alice, true).await.unwrap();
        until(|| {
            a.messages(&alice, &at_bob, None, 10).unwrap()[0].status
                == api::MessageStatus::Delivered
        })
        .await;
        a.save_backup(&backup).await.unwrap();
        a.shutdown(SHUTDOWN).await;
        b.shutdown(SHUTDOWN).await;
        (alice, at_bob, code)
    });

    // Alice's new device, on a thread of its own while Bob uses the
    // desktop: she finishes the recovery with Bob offline, stops waiting
    // for him, writes to him, and asks her contacts for a session until
    // the test ends.
    let bytes = std::fs::read(&backup).unwrap();
    let (said, heard) = mpsc::channel();
    let (stop, stopped) = mpsc::channel::<()>();
    let alice_network = network.clone();
    let alice_restored = restored_dir.clone();
    let alice_thread = std::thread::spawn(move || {
        block_on(async {
            let a =
                Messenger::restore(&alice_restored, &bytes, PASSPHRASE, alice_network.backend())
                    .unwrap();
            let _ = a.ask_contacts(&alice);
            a.finish_restoring(&alice, &code).await.unwrap();
            assert_eq!(a.pending_contacts(&alice).unwrap(), vec![at_bob]);
            a.finish_key_change(&alice).await.unwrap();
            assert!(a.pending_contacts(&alice).unwrap().is_empty());
            a.send_message(&alice, &at_bob, "after the recovery")
                .await
                .unwrap();
            let summary = a
                .identities()
                .into_iter()
                .find(|summary| summary.identity == alice)
                .unwrap();
            said.send(summary.connection_code).unwrap();
            while stopped.try_recv().is_err() {
                let _ = a.ask_contacts(&alice);
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            a.shutdown(SHUTDOWN).await;
        });
    });
    let alice_code = heard.recv_timeout(PATIENCE).unwrap();

    let mut driver = Driver::start(&network, Some(bob_dir.clone()));
    assert_eq!(
        driver.update(),
        Update::Started {
            profile: ProfileOnDisk::Exists,
            location: bob_dir.display().to_string(),
        }
    );
    assert_eq!(
        driver.ask(Command::OpenProfile {
            passphrase: Zeroizing::new(PASSPHRASE.to_owned()),
        }),
        Outcome::ProfileOpen {
            ephemeral: false,
            message_store_missing: false,
        }
    );
    let bob = match driver.ask(Command::LoadIdentities) {
        Outcome::Identities(list) => list[0].id,
        other => panic!("{other:?}"),
    };
    let waiting = until_snapshot(&mut driver, bob, |snapshot| {
        snapshot.contacts[0].connection_change.is_some()
    });
    let contact = waiting.contacts[0].id;
    let shown = waiting.contacts[0].connection_change.clone().unwrap();
    assert_eq!(shown.code, alice_code);
    assert!(!shown.from_card);
    assert!(!shown.new_address);
    assert!(waiting.contacts[0].verified);

    // Keys other than those shown are refused, and change nothing.
    let mut other = shown.clone();
    other.key_state += 1;
    assert_eq!(
        driver.ask(Command::ConfirmConnectionChange {
            contact,
            shown: other,
        }),
        Outcome::Failed(Failure::NotTheChangeShown)
    );
    let still = snapshot(&mut driver, bob);
    assert_eq!(still.contacts[0].connection_change, Some(shown.clone()));

    // Confirmed as shown: the same record goes on, and Alice's message
    // arrives in its conversation.
    assert_eq!(
        driver.ask(Command::ConfirmConnectionChange { contact, shown }),
        Outcome::Done
    );
    let confirmed = until_snapshot(&mut driver, bob, |snapshot| {
        snapshot.contacts[0].connection_change.is_none()
    });
    assert_eq!(confirmed.contacts.len(), 1);
    assert_eq!(confirmed.contacts[0].id, contact);
    assert!(confirmed.contacts[0].verified);
    let deadline = Instant::now() + PATIENCE;
    loop {
        match driver.ask(Command::LoadMessages { contact, limit: 50 }) {
            Outcome::Messages { messages, .. }
                if messages
                    .iter()
                    .any(|view| view.text == "after the recovery" && !view.status.outgoing()) =>
            {
                break;
            }
            Outcome::Messages { .. } => {}
            other => panic!("{other:?}"),
        }
        assert!(Instant::now() < deadline, "the message did not arrive");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(driver.ask(Command::Shutdown), Outcome::Done);
    stop.send(()).unwrap();
    alice_thread.join().unwrap();
    for dir in [alice_dir, bob_dir, restored_dir, place] {
        let _ = std::fs::remove_dir_all(&dir);
    }
}
