# Security invariants

These statements must hold in every build, on every platform, against every
peer. A change that weakens one of them is a security change and needs the
review described in `docs/ARCHITECTURE.md` section 9.

Status: the invariants of Monolith Protocol v1, specified in Stage 1 of
`docs/IMPLEMENTATION_PLAN.md`, before the code of Stages 2 and 3, which
the product implements since Stage 3 (2026-12-18). S1 to S72 were written
for the classical baseline, the unreleased design that Protocol v1
replaced. They keep their numbers and their titles
(adapted only where a term changed). Monolith Protocol v1 leaves some of
them as they were and extends others; the extension is stated in the entry,
under "Protocol v1". S73 to S82 are new and have a part of their own at the
end. The protocol is `docs/PROTOCOL.md`; a section number in an entry is a
section of that document.

Terms. The identity is the digest of the inception event of a key event
log (PROTOCOL.md sections 10 and 16). The authority keys are the composite
ML-DSA-65 + Ed25519 keys of the head of that log; they sign key events and
credentials. The transport keys are an X25519 key and an ML-KEM-1024 key.
A card is the unsigned anchor a user hands over; a credential is the signed
statement of transport keys and endpoint under a key state (PROTOCOL.md
section 11).

The mechanisms and tests that the "Tests" lines name (functions, types,
tests, fuzz targets, mutation faults, paths in `crates/`) are those of the
classical baseline. Stage 3 of `docs/IMPLEMENTATION_PLAN.md` replaced the
classical session with Protocol v1, and `docs/regression/stage3-tests.tsv`
maps every test of the baseline to its test in the product, as unchanged,
adapted, replaced or removed (`REGRESSION.md` section 8). A mutation fault
of the baseline that no longer applies is retired in
`mutation/faults.py`, with its reason. The "Product tests" lines name the
tests of Protocol v1 in the product, with the faults of the list `STAGE3`
(V1 to V28, `mutation/README.md`). A test of the lab model in
`research/pq-lab` that an entry names is evidence of the design, not of
the product.

The invariants are grouped by topic, so the numbers are not in order.
S29 to S52 were added after the first list was written; S53 to S57 (the
messaging runtime), S58 to S62 (the desktop client) and S63 to S72 (file
transfer) with their phases; S73 to S82 are the invariants of Monolith
Protocol v1.

| Part | Invariants |
| --- | --- |
| Network | S1 to S6, S8 |
| Identity and contacts | S7, S9, S33, S36, S47 to S52, S38 |
| Local identities | S39 to S46 |
| Messages | S53 to S57 |
| Desktop client | S58 to S62 |
| File transfer | S63 to S72 |
| Protocol and parsing | S10, S11, S19, S26, S27, S30 |
| Resources | S12, S13 |
| Data handling | S14 to S16, S28, S29 |
| Cryptography and secrets | S17, S18, S34, S35, S37 |
| Platform | S25, S31, S32 |
| Monolith Protocol v1 | S73 to S82 |

What the crates implement today, which is the classical baseline. In the
protocol core: the frame and field bounds of
S10, S11 and S26, the state gate of S19, the single encoding of S30, the
text and filename rules behind S14, S15 and S20, the message logic of S7,
S23 and S24, the card check of S33, the credential rules of S36 and S48
and the part of S38 that cards and sessions hold. In the session layer:
the pinning of S9, the handshake bounds of S10, the randomness of S17, the
redaction of S18 for its own types, the typed session of S19 and S21, S34,
S35 and S37, and the local party of S47. In the Tor adapter and the core,
since Phase 3: S1 to S3 and S5, the command set of S6, the connection
budgets of S12, the withdrawal of S49 and the admission of S50 up to the
contact store, the message 3 gate of S51, the deadlines and single end of
S52, and the parts of S42, S43, S45 and S46 named in their entries.
Since Phase 4, the contact store and the vault: S7, S28 and S31 for the
vault, S36 and S48 to S51 through the store, S38 and S39 to S46, and S17
for the new users of the random source. Since Phase 5, the messaging
runtime: S53 to S57, and the parts of S12, S18 and S32 named in their
entries. Since Phase 6, the desktop client: S58 to S62, and the parts of
S15, S16, S25 and S29 named in their entries. Since Phase 8, file
transfer: S63 to S72, and S13 and S14 as their entries now say. None of
the extensions marked "Protocol v1" and none of S73 to S82 is implemented
in the product yet.

Each invariant names the mechanism that enforces it and the tests that check
it. "Mechanism" means a structural property of the code (a type, a single
choke point, a missing capability), not a convention that reviewers have to
remember. Where the mechanism of Protocol v1 is not written yet, the entry
names the section of PROTOCOL.md that specifies it.

Test area names refer to `docs/TEST_PLAN.md`.

## Network

### S1. No connection silently falls back to clearnet

- Mechanism: only `monolith-tor` contains socket code. The standard
  library and tokio could open sockets anywhere (Cargo unifies tokio's
  `net` feature across the workspace), so `clippy.toml` bans the socket
  constructors that take an address argument, and every UDP socket type,
  in every crate; the two uses in `monolith-tor`, the SOCKS and control
  connection and the loopback listener, pass a `SocketAddr` and are
  allowed where they are. The only way to obtain a peer stream
  is `TorBackend::connect_onion` or `OnionService::accept`. `SystemTorBackend`
  opens exactly two kinds of connection: to the configured SOCKS endpoint and
  to the configured control endpoint, and binds one listener per
  published service, on 127.0.0.1. An `Endpoint` is a loopback address or an absolute socket
  path; anything else is refused when the configuration is read (the
  Whonix-Gateway address belongs to the platform adapter of Whonix).
  `Endpoint` is opaque: only its validating constructors make one, and the
  connection code checks the rule again. A failed SOCKS connection is an
  error, never a trigger for another transport.
- Tests: T-NET-1 (`tests/network/fail-closed.sh`: every network system
  call of the onion connection paths and of `monolith tor status`, with
  SOCKS present, absent, and in a namespace with only loopback, goes to a
  configured loopback endpoint), the backend tests against scripted
  servers (`monolith-tor/tests/system.rs`: no SOCKS endpoint, no
  connection; an onion failure is an error), the core tests on the mock
  (a dial without SOCKS reaches nothing), `config::tests` (non-loopback
  endpoints refused). Only `monolith-tor` enables tokio's `net` feature
  and contains socket code.

### S2. All peer connections go through a Tor backend

- Mechanism: same choke point as S1. `connect_onion` takes an
  `OnionServiceKey`, not a hostname or an IP address, so there is no value a
  caller could pass that names a clearnet host. The fetch of PROTOCOL.md
  section 18 runs on the stream that `connect_onion` returned, before the
  handshake; it opens no connection of its own.
- Tests: T-NET-1, API review of `TorBackend`: no function of the trait
  takes a host name, an address or a port; the port is
  `ONION_VIRTUAL_PORT`.

### S3. Onion names are never resolved by the operating system

- Mechanism: the backend builds the `.onion` name from the 32-byte key and
  sends it inside the SOCKS5 request as a domain name (address type 0x03).
  No Monolith crate calls a resolver API. `ToSocketAddrs::to_socket_addrs`
  and `tokio::net::lookup_host` are banned by `clippy.toml`; endpoints are
  `SocketAddr` values or paths, so the socket calls never see a name.
- Tests: T-NET-1 (no UDP socket and nothing naming port 53 in the system
  call trace, also in a namespace without DNS), T-SOCKS-1 (`socks::tests`
  and `system.rs`: the request carries address type 0x03 and the literal
  `.onion` name, which a local resolution could not have produced).

### S4. Tails and Whonix builds never launch a second Tor

- Mechanism: no Monolith crate contains code to start a Tor process, and no
  backend embeds one. `SystemTorBackend` can only connect to an existing Tor.
  A future `ArtiBackend` is a separate crate behind a cargo feature that
  distribution builds for Tails and Whonix do not enable, and it refuses to
  start when platform detection reports Tails or Whonix.
- Tests: T-PLAT-TAILS and T-PLAT-WHONIX matrices (process list contains one
  tor), build check that the Tails and Whonix packages do not contain the
  Arti feature.

### S5. Monolith does not change Tor's anonymity configuration

- Mechanism: the control client can send only the commands listed in
  `docs/TOR_CONTROL_SURFACE.md` section 1. Commands are values of a closed
  enum; there is no "send raw command" API. Section 4 of that document
  lists what is never sent, including `SETCONF` and `SIGNAL`.
- Tests: T-CTRL-1 (`system.rs`: a recording control server sees only the
  allowlisted lines, byte for byte), `command::tests` (the exact bytes of
  every command; no forbidden flag in either `ADD_ONION` form), fuzz
  target `tor_control_reply` (64 arbitrary key bytes never add a line).

### S6. The Tor control interface is least-privilege

- Mechanism: the allowlist in `docs/TOR_CONTROL_SURFACE.md` is the complete
  set of commands Monolith can emit. The onion-grater profiles in
  `integrations/` add only that set. On Tails the Monolith profile is the
  whole filter for the Monolith process, so the restriction is also
  enforced from outside. On Whonix the Gateway applies the union of its
  default profile and every enabled profile to all Workstations; the limit
  enforced from outside is that union, not Monolith's set alone.
- Tests: T-CTRL-1, T-PLAT-WHONIX (commands outside the profile are refused
  by the Gateway).

### S8. A peer never makes Monolith connect to a third party on unauthenticated input

- Mechanism: outbound connections are made only to the endpoint in a
  contact record. A contact record is created from a contact card the user
  imported, or from a contact request the user accepted. Its endpoint
  changes only through a credential of the identity that verifies under
  the log held of it and that the rules of PROTOCOL.md section 11.4 admit
  (rule F4: continuity from a session of the active keys, or the user).
  The fetch of section 18 goes only to the endpoint of a card the user
  imported, on a dial the user caused. No protocol message carries an
  address that is dialed as a side effect of receiving it: a responder
  never dials the endpoint of the card or credential it read in message 3,
  which nothing has verified (section 4.7). There is no back-connection
  step in the handshake.
- Residual: a contact can sign a credential that names an Onion Service it
  does not control. Monolith will then dial that service; the handshake
  fails because the service cannot prove the transport keys of the
  credential. See THREAT_MODEL section 4, adversary B.
- Tests: T-PROTO-STATE (no message type triggers a dial), T-ENDPOINT-1.
- Lab model (design evidence, not product tests): `tests/hybrid.rs`
  (`an_endpoint_that_is_not_the_identity_cannot_answer_for_it`: a stream
  redirected to another service gives a log or credential that fails the
  check).

## Identity and contacts

### S7. Unknown peers never modify the permanent contact database

- Mechanism: the contact store of each local identity creates a record
  in two operations, both the local user's: importing a card
  (`LocalIdentity::import`) and accepting a pending request
  (`accept_request`). The user answers a request by its handle
  (`RequestId`, bound to the identity instance), so an answer is to the
  request the user was shown and to no later request of the same sender.
  A session with an identity the user has not added
  has write access to one thing: the bounded in-memory queue of pending
  requests (`Requests`), which is never written to the vault. For an
  identity the user did add, the peer's ContactAccept or ContactRequest
  can complete the acceptance the user started (`MarkAccepted`, applied
  by `LocalIdentity::apply` under the lock of the contact and only while
  the session stands); it cannot create a record.
- Protocol v1: unchanged in shape. A log and a credential that a fetch
  brings are stored only for a contact the user creates by importing a
  card or accepting a request (PROTOCOL.md sections 16.3 and 18.4). A
  responder stores nothing of an initiator before its credential verifies
  with its log; for an identity it does not hold it keeps the verified log
  in memory with the session, for the request that may be queued, and
  nothing of it is written to the vault (section 4.7). The one thing a
  stranger's pages can change in what the responder holds is a conflict
  mark on a record it already holds, which the events prove whoever brings
  them (section 16.3, S76).
- Tests: T-CONTACT-1 (request flood leaves the contact store
  byte-identical), T-PROTO-STATE, `tests/credentials.rs` in the core
  (`a_stranger_request_reaches_the_queue_and_nothing_durable`: the vault
  is unchanged), `tests/invitations.rs`.

### S9. Identity changes for an existing contact are never accepted silently

- Mechanism: the identity is the digest of the inception event of a key
  event log (PROTOCOL.md sections 10 and 16.1) and never changes. No
  operation replaces the identity of a contact; the user who wants another
  one deletes the contact and adds the new identity as a new contact. An
  outbound handshake has one input that names the peer, the credential
  held of the contact with the log it was verified against (section 11.6).
  `HandshakeInitiator::start` puts the identity of that credential into
  the prologue (section 4.1) and its transport keys, an X25519 key and an
  ML-KEM-1024 key, into the Noise pre-message. An endpoint that does not
  hold both transport keys, or that is another identity by its own
  account, cannot produce a message 2 that verifies. The initiator then
  stops with `IdentityMismatch`. It has sent 3184 bytes that carry nothing
  of its identity (section 4.4), and it sends nothing more on that stream.
  There is no function that continues such a handshake and no parameter
  that makes the check optional. The session logic holds the dialed
  identity and refuses to be authenticated as any other, so a session
  never turns into one with an unknown or a different peer. After a failed
  message 2 the initiator may fetch on a new stream (section 18); what
  verifies is judged by section 11.4, and a mismatch that remains is
  reported to the user and never resolved automatically.
- Protocol v1: a rotation of the authority keys is a change of key state
  within the identity, not a change of identity. It is accepted only as
  the log verifies: each event after the inception is signed by the
  rotation keys the event before it committed to (section 16.2), so a
  holder of authority keys, current or past, signs no event (S82). A
  second valid history of one identity, two different events at one
  sequence number, is duplicity (section 16.3):
  the contact is marked in conflict, every session of the identity is
  withdrawn, and nothing of the identity is trusted until the user decides
  (S76).
- Tests: T-ID-1 (mismatch is a hard failure), T-ID-2 (no code path updates a
  pinned key), T-HS-PIN (`tests::handshake`: an endpoint without the
  transport key, a second message from another handshake, a card that
  names another party's transport key).
- Lab model (design evidence, not product tests):
  `tests/hybrid_transcript.rs`
  (`another_prologue_or_other_responder_keys_fail_at_the_first_message`,
  `every_changed_byte_fails_at_its_own_message`), `tests/hybrid.rs`
  (`a_log_verifies_from_its_inception_and_the_identity_is_its_digest`,
  `a_thief_of_the_current_keys_cannot_rotate`,
  `only_the_pre_rotated_keys_rotate_and_their_signature_is_required`,
  `two_histories_of_one_identity_are_duplicity_and_stay_so`).
- Product tests: `monolith-protocol::v1::credentials`
  (`the_active_keys_change_only_through_continuity_or_the_user`,
  `newer_keys_without_continuity_are_only_pending`),
  `monolith-protocol::v1::contact`
  (`a_second_history_marks_the_record_for_good`), `monolith-identity::v1`
  (`a_rotation_that_breaks_a_rule_is_refused`,
  `a_second_history_is_found_at_any_depth`); `monolith-core`
  `tests/lifecycle.rs` (`a_contact_follows_a_rotation_from_the_pages_of_a_dial`,
  `a_second_history_marks_the_contact_in_conflict_for_good_and_ends_its_sessions`);
  mutation faults V3 and V25.

### S33. The keys of an identity are never the same key

- Mechanism: key separation, for every key of PROTOCOL.md section 10.6 and
  every component of it: the authority keys (a composite of an ML-DSA-65
  and an Ed25519 key), the rotation keys, the transport keys (an
  X25519 and an ML-KEM-1024 key) and the Onion Service key. They are
  generated independently, each from bytes of its own, and held in
  different types (`IdentityPublicKey`, `TransportPublicKey` and
  `OnionServiceKey` in the baseline). The authority keys sign the
  credentials of their key state, and those of the inception the
  inception, and nothing else; the rotation keys sign the one event that
  leaves their state and nothing else (S82); no session code holds
  either. The two components of a composite are made for it and used for
  nothing else (section 10.5). The rotation keys are derived from the
  secret of the recovery kit and never from another key, and no key is
  both an authority key and a rotation key (sections 10.6, 16.2 and
  19.1). A
  credential in which the endpoint is the Ed25519 component of the
  authority keys of the head, or in which the X25519 transport key is the
  Montgomery form of that component or of the endpoint, is refused by the
  check of section 11.6 (rule 6), and signing refuses to issue one, so the
  protocol never carries a statement that one key serves two domains. The
  check catches reuse that a credential can show; it cannot catch keys
  derived from one secret by other means.
- Tests: T-CARD (validly signed cards with each coincidence; signing such
  cards), fuzz target `contact_card`.
- Lab model (design evidence, not product tests): `tests/hybrid.rs`
  (`a_component_made_outside_the_composite_does_not_verify_inside_it`).
- Product tests: `monolith-protocol::v1`
  (`issued_credentials_verify_and_refuse_what_they_must`: a credential
  with each coincidence of rule 6 is neither signed nor taken;
  `a_receiver_refuses_credentials_by_rules_3_to_6`),
  `monolith-identity::v1` (`keys_that_share_one_component_are_refused`,
  `shared_components_are_detected`), fuzz target `v1_credential`.

### S36. A card or credential of another key that is older than the active one, one that contradicts it, a log in conflict, and the retired key never open a contact session

- Mechanism: the stale-card rule, half of rule F4. Every card of a known
  identity is judged by one function, `contact::decide`, from the kind of
  record, the credentials and the reason the card is looked at: the card
  presented in a handshake or the one that was dialed, an EndpointUpdate,
  an import, a confirmation. `Credentials::relation` classifies the card
  the same way whatever its source: a card of another key older than the
  active card or than the authorized successor, a card with the epoch of
  the active card or of the authorized successor that states something
  else, a card of the authorized key older than the announced one, or the
  retired key is stale or a conflict, and gives `StaleCard`, which the
  session logic treats on the same code path as an identity that is not a
  contact. Only the key retired last is remembered; a key retired earlier
  is refused in its old cards by their epochs, and a newer card stating
  it is a new key without continuity (S48). The contact store holds the
  credentials and calls `decide` under the lock of the contact
  (`PeerRecord::admit` and `import` call it too), and neither
  `InboundPeer` nor `OutboundPeer` can be turned into a session without
  it. The credentials are stored in the vault and restored as they were,
  the retired key included, so a restart does not forget it.
- Residual: a party with no record of the identity, or one that never
  promoted the successor, has nothing newer to compare with.
- Protocol v1: the rule is extended from keys to key states. What is
  judged is a credential (section 11.5), checked with the log held of the
  identity (section 11.6) before the rules of section 11.4 apply. A
  credential of a superseded key state (rule 4: it must name the head),
  one under a head the contact has not reached, one of another identity's
  log, and one of an identity whose record is in conflict (section 16.3)
  are refused and open no session. A log older than the one held changes
  nothing and never rolls back; a log that conflicts with it puts the
  record in conflict (S76). Credentials are ordered by the sequence
  number of their key state, then by epoch, within the verified history
  held, and epochs start at 1 under each key state (section 11.4): a
  credential under a later key state is newer than every one under an
  earlier state, so an epoch planted by whoever copied the authority keys
  of a superseded state never blocks the owner. The standing tables of
  section 6.2 and the transitions of section 11.4 are unchanged in shape,
  with positions in place of epochs. A card is only the anchor: what it
  names counts once a credential and a log verify against it; at a first
  contact the card stands for the active credential.
- Tests: T-STALE (`session::tests`, `credential::tests`,
  `tests::contacts`: a retired transport key, also with a higher epoch,
  against a contact that promoted the new one; a dialed card whose key
  was retired meanwhile; the property tests of the standing table and of
  the credential transitions), `credential::tests::table` (every relation
  from every source against a model written from `PROTOCOL.md` section
  11.4), `contact::tests`, `tests/store.rs` in the core (the retired key
  after a restart), fuzz targets `credential_sequence` and
  `contact_store`, mutation faults CS1 to CS6.
- Lab model (design evidence, not product tests): `tests/hybrid.rs`
  (`a_credential_must_be_signed_under_the_head_of_the_log`,
  `an_older_epoch_than_the_card_is_a_rollback_and_a_newer_one_a_successor`,
  `a_credential_under_a_head_the_contact_has_not_reached_is_refused`,
  `substituted_keys_or_another_identity_are_refused`,
  `a_contact_follows_rotations_and_ignores_older_views`).
- Product tests: `monolith-session::v1::product::contacts`
  (`a_card_older_than_the_active_one_opens_a_contact_session_only_with_the_active_key`,
  `a_card_that_contradicts_the_pinned_one_does_not_open_a_contact_session`,
  `a_retired_transport_key_is_useless_against_a_contact_that_knows_the_new_one`,
  `a_dialed_credential_that_was_superseded_meanwhile_gives_no_contact_session`),
  `monolith-protocol::v1::credentials`
  (`only_a_credential_under_the_head_counts`),
  `monolith-protocol::v1::contact`
  (`a_log_that_was_not_kept_closes_the_record_until_it_is_held`);
  `monolith-core` `dialplan::tests::a_record_that_opens_no_session_plans_nothing`,
  `identity::tests` (`a_contact_whose_log_finds_no_room_opens_no_session_and_stays`,
  `a_dial_whose_newer_credential_finds_no_room_opens_no_session`,
  `a_fetched_log_that_finds_no_room_is_not_kept_and_nothing_is_dialed`),
  `contacts::tests::a_log_past_the_quota_of_a_contact_is_not_kept_and_the_log_held_stays_whole`,
  `tests/lifecycle.rs`
  (`a_second_history_marks_the_contact_in_conflict_for_good_and_ends_its_sessions`);
  mutation faults V5, V27 and V28.

### S47. A local party belongs to one local identity

- Mechanism: rule F2, half B. `LocalParty::issue` is the only way to make
  a party: it signs the party's credential (PROTOCOL.md section 11.5) with
  the current authority keys of the identity that are passed in, for the
  transport keys that are passed in and under the head of that identity's
  log, and decodes the result as a receiver would, with the checks of
  section 11.6 against that log. There is no constructor that takes a
  credential, so a credential from outside, one signed by another identity
  and naming the local transport keys included, cannot become the local
  credential. The authority keys are borrowed for the signature and not
  kept. Protocol v1: unchanged in shape.
- Tests: `key::tests` (the party's card is signed by its own identity key
  and states its own transport key; key separation is checked), the
  `compile_fail` example on `LocalParty` (adopting a card does not
  compile), `tests::handshake` (a party acts only as the identity that
  signed its card, as responder and as initiator), mutation faults K2 to
  K4.
- Lab model (design evidence, not product tests): `tests/hybrid.rs`
  (`a_log_and_a_credential_verify_against_their_card`,
  `substituted_keys_or_another_identity_are_refused`).
- Product tests: `monolith-session::v1`
  (`a_local_credential_states_the_local_transport_keys`,
  `v1::product::handshake::a_local_side_is_under_the_head_of_its_own_log`);
  `monolith-core` `tests/identities.rs`
  (`t_mi_8_every_dial_names_its_identity`,
  `t_mi_10_a_session_of_one_identity_changes_nothing_at_another`),
  `tests/structure.rs` (`no_party_of_a_local_identity_leaves_the_core`);
  mutation fault V8.

### S48. Newer transport keys never replace the active ones without continuity or the user

- Mechanism: rule F4. `Credentials` is the only holder of which key stands
  for a contact. A newer card with another key becomes the authorized
  successor only through `Credentials::announce` on a session that was
  authenticated with the active key, and the active key only when a
  handshake proves it (`Credentials::admit`). Any other newer key is
  pending: the session gets `Standing::PendingSuccessor`, which the
  session logic treats as an identity that is not a contact, and the key
  takes over only through `Credentials::confirm` with exactly the card
  that is pending. A card the user imported is never displaced from the
  pending slot by a presented one. An import for an accepted contact
  (`Credentials::import`) never replaces the key. Every transition that replaces the key retires
  the previous one. A copied set of authority keys alone therefore cannot
  take a contact over or lock the holder of the active keys out: it cannot
  rotate the authority keys (S9), and a successor credential it signs
  under the current head takes over only through the rules above. Since Phase 4
  every entry point applies one table (`Credentials::evaluate`), so an
  import and an admission cannot judge one card two ways, and the store
  applies the change under the lock of the contact and makes it durable
  before anything that depends on it is used. On the side that rotates,
  the successor is announced, and the new key answers, dials and is
  handed out, only once that step is in the vault, so a crash never
  leaves a contact with keys the identity no longer holds. An
  announcement counts for the switch only once its link wrote it on the
  session it was made for (`Link::announce` returns the `Sent` that
  `mark_announced` takes), and a confirmation of the new key only for
  the record its session was admitted for.
- Residual: a holder of the authority keys and the active transport keys
  can produce continuity and is indistinguishable from the identity
  (`THREAT_MODEL.md` adversary Q). It signs no key event without the
  recovery kit (S80, S82).
- Protocol v1: unchanged (rule F4 on credentials, PROTOCOL.md section
  11.4). Continuity comes from a session authenticated under both key
  families (section 4.9), and an EndpointUpdate carries the credential
  with a page of the log (section 8.8). A rotation of the authority keys
  is stored, with its credential, in one durable write before any of them
  answers, dials or is handed out (section 16.4, S31). On a rotation
  (section 11.4, "Following a rotation") the active transport keys stay
  active and an authorized successor's keys stay authorized, but neither
  is used until a credential under the new head states them, which only
  the holder of the new state's authority keys can sign; a pending
  successor is dropped and the retired keys stay retired, so a rotation
  never puts transport keys in place without continuity or the user. A
  device restored from a backup signs no credential under its backup's
  key state; it rotates with the kit first (section 11.4, "Restoring a
  backup").
- Tests: `credential::tests` (the transitions of the review, simultaneous
  rotation, the property test that the key changes only through
  continuity or the user, the exhaustive table), `tests::contacts`,
  `tests::credentials`, `tests/store.rs` in the core
  (`promoting_a_successor_is_atomic`, `an_announced_successor_is_atomic`),
  `tests/credentials.rs` (`the_new_key_reaches_no_peer_before_it_is_durable`,
  `a_rotation_ends_only_after_a_durable_switch`), mutation faults CR1 to
  CR9, CS1 to CS6, CS49, CS50 and CS54.
- Lab model (design evidence, not product tests): `tests/hybrid.rs`
  (`an_older_epoch_than_the_card_is_a_rollback_and_a_newer_one_a_successor`,
  `a_rotation_reveals_the_kit_and_never_makes_its_keys_authority_keys`).
- Product tests: `monolith-protocol::v1::credentials`
  (`the_active_keys_change_only_through_continuity_or_the_user`,
  `a_proven_successor_is_promoted_and_the_old_keys_retired`,
  `a_pending_successor_takes_over_only_when_confirmed`); `monolith-core`
  `tests/credentials.rs`
  (`the_new_keys_reach_no_peer_before_they_are_durable`,
  `a_change_ends_only_after_a_durable_switch`),
  `identity::tests::a_rotation_answers_and_is_handed_out_only_once_it_is_durable`;
  mutation fault V14.

### S49. A session of a retired transport key or of a superseded key state delivers nothing after the retirement

- Mechanism: `Credentials::authorizes` says whether the card of a session
  still states the active key. When a key is retired, every session that
  was admitted as a contact's and for which it turns false is withdrawn
  before anything else is done with the contact:
  `AuthenticatedSession::withdraw` drops its standing and ends it with
  Close, and nothing it receives afterwards is delivered. Each link has a
  `Withdrawal`, which the admission function keeps with the session in
  the same step as the admission and which is handed out nowhere else;
  withdrawing it stops delivery before the next frame is taken from the
  buffer, wakes a link that waits for the peer, ends a write in progress
  without a Close, and makes every later call on the link fail at once.
  Deleting or blocking the record of an identity withdraws its sessions
  the same way. `Withdrawal::is_ended` tells the store which links are
  gone, including those whose admission failed. Sessions admitted with another standing are left
  on the path of a stranger, so that their end does not show the peer
  that it is held as a contact. The duplicate rule takes for each session
  whether its key is current (`duplicate::Contender`), and a session that
  is not loses before the preference is looked at. The contact store
  keeps the withdrawal of every session admitted as a contact's in the
  slot of that contact, and after every change of the slot withdraws
  each one that no longer stands, in the same step: a promotion, a
  block, a deletion, a confirmation, any later transition. A failed
  write of the vault withdraws every session of the installation. A
  dial or an answer that is cancelled while its admission is made
  durable ends its withdrawal, so the store does not keep the session.
- Protocol v1: extended to key states. When a log extension moves the head
  of a contact (PROTOCOL.md section 16.3), every session of the identity
  made under the previous head is withdrawn, and only credentials under
  the new head open sessions from then on. When the record is put in
  conflict or abandoned, every session of the identity is withdrawn. What
  `Credentials::authorizes` says becomes whether the credential of a
  session is under the head and states the active transport keys (section
  11.4). The withdrawal itself, the slot of the contact and the duplicate
  rule are unchanged.
- Residual: a message the link returned before the withdrawal is the
  caller's to judge: what it would change in the contact state is
  applied by `LocalIdentity::apply` under the lock of the contact and only
  while the session still stands (`ARCHITECTURE.md` section 1.2).
- Tests: `session::tests` (a withdrawn session delivers nothing),
  `duplicate::tests`, `tests::credentials` (the session of the old key
  after a promotion; the duplicate rule), `tests/credentials.rs` in the
  core (a link with a buffered and an unread message, a waiting link, a
  link withdrawn before it was polled, a withdrawal seen first by a send;
  a stale session is not withdrawn; ended links; a failed admission;
  `blocking_or_deleting_a_contact_withdraws_its_open_links`,
  `a_failed_installation_admits_nobody`), `tests/store.rs`
  (`a_block_that_races_an_admission_leaves_no_contact_session_standing`),
  the unit tests of `link` (a withdrawal during a pending send), the
  private network test (steps 6 to 8), `tests/credentials.rs`
  (`a_dial_cancelled_while_its_admission_is_made_durable_leaves_no_session`),
  mutation faults CR10 to CR17, CR34, CS8 to CS10 and CS53.
- Lab model (design evidence, not product tests): `tests/hybrid.rs`
  (`a_contact_follows_rotations_and_ignores_older_views`,
  `two_histories_of_one_identity_are_duplicity_and_stay_so`).
- Product tests: on a head that moves,
  `monolith-session::v1::product::credentials`
  (`a_rotation_during_a_session_withdraws_it_and_the_next_one_stands`,
  `a_change_of_keys_through_the_active_ones_retires_them_and_their_sessions`),
  `monolith-protocol::v1::session`
  (`a_withdrawn_session_ends_and_delivers_nothing`), `monolith-core`
  `tests/credentials.rs`
  (`a_change_of_keys_withdraws_the_link_of_the_retired_keys`),
  `tests/runtime.rs` (`a_rotation_is_sent_on_the_session_that_runs`); on
  a conflict, `tests/lifecycle.rs`
  (`a_second_history_marks_the_contact_in_conflict_for_good_and_ends_its_sessions`);
  on an abandonment, `tests/runtime.rs`
  (`an_abandonment_is_sent_on_the_session_that_runs_and_ends_it`,
  `an_abandoned_identity_closes_its_sessions_whatever_the_contact_does`);
  mutation faults V1, V2, V18, V19 and V20.

### S50. A session is admitted against the contact state of that moment

- Mechanism: `link::dial` and `link::answer` hold no contact state. They
  take the local identity and admit the peer through its contact store
  once, when the peer is authenticated: the dial budget, the Tor stream
  and the handshake messages that authenticate the peer are behind it.
  The store takes the lock of the contact, looks the record up as it is
  then, decides, applies the change of the credentials and keeps the
  `Withdrawal` of the link in that one step, and nothing in the step
  waits. A retirement after that point withdraws the session (S49).
- Protocol v1: unchanged. The record the admission reads includes the log
  head and the conflict mark (PROTOCOL.md sections 6.2 and 16.3).
- Tests: `tests/credentials.rs` in the core (a key retired while a dial
  is in progress gives no contact session; a key retired while the
  admission is made durable), `tests/store.rs` (concurrent operations on
  one contact are one of their serial orders), `tests::contacts`,
  mutation faults H16, CS11.

### S51. The local identity goes in message 3 only to a key that may learn it

- Mechanism: a dial admits the responder after message 2 and writes
  message 3, which carries the local identity, card and credential, only if
  `Admission::may_learn_local_identity` holds for the standing of the
  session the admission function returned, not for the admission it
  returned beside it: the proven key stands, as of that moment, for an
  identity held as a requested or accepted contact. That is decided on
  the transport key and the credentials, not on a card object: an older
  card of the active key qualifies; a pending or retired key, a key
  older than the announced successor, a contradicting card, and a
  deleted, declined or blocked identity do not. The write races the
  withdrawal of the session: a withdrawal before or during it ends the
  dial and the session. A refused dial returns `LinkError::Refused` with
  the admission, so a conflict stays visible to the local side; the peer
  sees the stream close, as for a failed handshake.
  What is dialed at all is a card the dial plan of the contact names when
  the dial starts (PROTOCOL.md section 11.4): a contact's, of the active
  key or its announced successor, at the endpoints the user confirmed.
  Any other card, and any card of an identity that is not a contact,
  fails before a stream is opened. A refusal after message 2 therefore
  comes from a record that changed while the dial was in progress.
  Since Phase 4 message 3 does not exist before that decision:
  `HandshakeInitiator::read_message_2` returns the authenticated
  responder (`OutboundPeer`), and `OutboundPeer::admit` makes message 3
  only for a standing that may learn the local identity. The contact
  store is the only production caller of `admit`, and before `link::dial`
  writes message 3 the state the admission depended on is durable.
- Residual: bytes the stream accepted before a withdrawal cannot be
  called back. The first 48 bytes of message 3 carry the local transport
  key, which identifies the local side to a responder that knows its
  card. A local stream takes the 6872 bytes in one write in practice.
- Consequence: an outbound session is always a contact's, and none takes
  a slot of `MAX_UNKNOWN_SESSIONS`.
- Protocol v1: strengthened. The responder is authenticated by both key
  families before message 3 is written: message 2 is readable only by a
  holder of both transport secret keys (PROTOCOL.md section 4.9), and
  message 3 is sealed so that only that holder can read the initiator's
  transport keys, card and credential. The dial is made only from the
  credential the dial plan names, under the head of the log held, and not
  to a contact in conflict or abandoned (section 4.4, check 1). The rest
  of the entry is unchanged.
- Tests: `tests/credentials.rs` in the core (withdrawal right after the
  admission, an older card of the active key, a conflicting card, a
  record deleted, declined or blocked during the dial, a full budget for
  strangers, a promotion whose message 3 cannot be written, a pending key,
  a key older than the announced successor, an admission returned that
  contradicts the session, the conflict reported locally, a key retired
  while the admission is made durable), the unit tests of `link` (a
  withdrawal before and during a stalled write of message 3), the tests
  of `handshake` in the session crate (no message 3 for a standing that
  may not learn the local identity), `tests/structure.rs` in the core
  (only the store admits an outbound peer; `link::dial` writes the
  message 3 of a granted admission once), `tests/credentials.rs`
  (`a_card_the_dial_plan_does_not_name_is_not_dialed`; the refusals above
  are reached by changing the record while the dial waits for message
  2), mutation faults CR18, CR22 to CR24, CR35, CR40, CS15, CS16, CS108,
  CS111 and CS112.
- Lab model (design evidence, not product tests):
  `tests/hybrid_transcript.rs`
  (`another_prologue_or_other_responder_keys_fail_at_the_first_message`,
  `reflection_and_interleaving_fail`); the ProVerif model of the handshake
  (`research/pq-lab/formal/RESULTS.md`): the secrecy of the initiator's
  identity holds with either key family broken, and fails only with both.
- Product tests: `monolith-session::v1::product::handshake`
  (`message_3_is_made_only_for_a_responder_that_may_learn_the_local_identity`,
  `a_record_that_changes_during_the_handshake_is_judged_as_it_is_after_message_2`,
  `a_dropped_admission_leaves_no_session_and_a_failed_message_4_neither`)
  and the `compile_fail` examples of `OutboundPeer` and `Message3`;
  `monolith-core` `tests/credentials.rs`
  (`a_contact_imported_again_during_the_dial_gets_no_message_3`,
  `a_contact_deleted_or_blocked_during_the_dial_gets_no_message_3`,
  `keys_retired_while_the_admission_is_made_durable_get_no_message_3`,
  `pending_keys_do_not_receive_message_3`,
  `keys_older_than_the_announced_successor_get_nothing`),
  `link::tests::message_3_is_not_written_once_the_dial_is_withdrawn`,
  `tests/structure.rs`
  (`only_the_contact_store_admits_a_responder_and_only_dial_writes_message_3`).

### S52. Every session ends at its deadlines and on every failure

- Mechanism: `AuthenticatedSession::deadline` gives the earliest deadline
  of a session: a begun frame within `FRAME_READ_TIMEOUT` of its first
  byte, the next complete frame within `IDLE_TIMEOUT`, the age limit, and
  in `AuthenticatedUnknown` `UNKNOWN_SESSION_TIMEOUT` and, for a peer
  that is not a contact, `UNKNOWN_FIRST_MESSAGE_TIMEOUT`; a Close the
  session logic decided on a message it received is due at once. Bytes
  of an incomplete frame move none of them. `Link::receive` waits for
  that moment alongside the stream and the withdrawal, so a deadline
  fires while bytes are awaited, and a message that ends the session,
  the first one of a stranger or a Close from the peer, ends the link
  before it is returned. The end of the stream, a read or write error, a
  deadline, a withdrawal, a violation and such a message all end the
  link through one path: the session is over, its slot for strangers
  goes back, the stream is shut down once, within its bound, and every
  later call, `close` included, fails or returns at once without waiting
  for the stream again. The slot of an inbound stranger follows the
  standing of the session, not the admission returned beside it.
- Tests: `tests::deadlines` in the session crate, the unit tests of
  `link` (a frame sent a byte at a time, a stranger that sends nothing or
  sends its first message, a Close from the peer, an unconfirmed
  session, read and write errors, later calls on a link that is over,
  a stream whose shutdown never completes),
  `tests/link.rs` in the core (the slot of a stranger whatever the
  admission says), fuzz target `session_frames` (partial frames, expiry
  at the deadline it works out itself), mutation faults CR16, CR25 to
  CR33 and CR39.
- Protocol v1: extended to the fetch and to the initiator's log. The fetch
  of a stream ends within `FETCH_TIMEOUT` and one stage more for each
  answer that asked for another (PROTOCOL.md section 18.5), and a stream
  that has not sent a full request, or a page of the initiator's log,
  within `HANDSHAKE_TIMEOUT` and one stage more for each complete page
  before it (sections 4.5 and 4.7) ends, without a Close, through the
  same single end. Bytes of a page or of an answer move no deadline, and
  no deadline begins again (P13, `RESOURCE_LIMITS.md` section 4).
- Product tests, with a simulated clock:
  `monolith-protocol::v1::limits::tests::the_deadlines_grow_by_stages_up_to_their_maxima`;
  `monolith-session::v1::product::stages` (the page that another
  follows, the refused page, the bytes of a page, the late or changed
  answer, `a_stream_takes_at_most_151_seconds_before_its_session`),
  `v1::product::handshake::a_stalled_handshake_times_out`,
  `v1::product::stream::a_stalled_fetch_times_out`; `monolith-core`
  `tests/link.rs` (`a_silent_peer_is_dropped_after_the_handshake_timeout`).

### S38. An invitation capability admits a request and does nothing else

- Mechanism: a capability is the input of one decision, whether a
  ContactRequest from a peer that is not a contact goes into the queue
  (PROTOCOL.md section 12, step 3), and that decision is taken after the
  Close. The handshake, `PeerRecord::admit` and `evaluate_card` do not
  read it, and nothing the receiver sends depends on it, so it cannot
  authenticate a peer and cannot change what a peer sees. The handshake
  only carries it from the card held of the peer into the session, for
  the request. Cards of one identity that differ only in their capability are
  one statement to `evaluate_card`. A session sends only the capability
  of the card it holds of the peer. Revoking a capability removes it from
  the active set and touches nothing else: no contact record, session,
  key or history refers to the capability a contact once used. The
  contact store of each identity holds its active set, at most
  `MAX_ACTIVE_INVITATIONS`, compares a capability with every member in
  constant time, and stores the set in the vault; a capability is durable
  before the card that carries it is returned, and a revocation is
  durable before it is reported.
- Tests: `card::tests` (cards that differ only in their capability are
  each valid and do not conflict; a capability is not part of what is
  pinned), `tests::contacts` (a capability changes nothing a requester can
  see; a request carries the capability of the card held of the peer and
  no other), T-ORACLE-1, T-INV-1 to T-INV-11 (`tests/invitations.rs` in
  the core), `tests/store.rs`
  (`creating_and_revoking_an_invitation_are_atomic`), the private
  network test (step 8), mutation faults CS18 to CS21.
- Protocol v1: unchanged. The capability is in the card, outside the
  signed credential (PROTOCOL.md sections 11.1 and 12.2): cards that
  differ only in their capability state the same credential, and a
  capability is no part of what a log or a credential covers.

## Local identities

An installation may hold several local identities (`ARCHITECTURE.md`
section 1.1). The mechanisms below are held by the contact store, the
installation and the vault of Phase 4, and by the Tor adapter of Phase 3.

### S39. Each local identity has its own inception, authority, transport and Onion Service keys

- Mechanism: every key of an identity is generated from the CSPRNG for
  that identity alone and held only in its context; S33 separates the
  keys within one identity. The installation refuses to create or
  restore an identity whose inception (the identity), authority keys,
  transport keys, transport keys in rotation or Onion Service key equals
  one held by another local identity, and a vault that holds two such
  identities is refused when it is opened, so the keys of one identity are
  never held by two contexts (that would be a form of multi-device, which
  Monolith Protocol v1 does not have). Tor
  refuses to publish a key it already holds, and so does the mock
  backend.
- Tests: T-MI-1 and T-MI-9 (`tests/identities.rs` in the core),
  `tests/store.rs` (`identities_restored_or_created_never_share_a_key`),
  mutation fault CS23.

### S40. Contact state belongs to one local identity

- Mechanism: every record of an accepted, requested, blocked, declined or
  former contact, a pending request, a verification mark or a local alias
  is keyed by the local identity and the remote identity. No store
  function takes a remote identity alone. Accepting, blocking or deleting
  a peer for one identity changes nothing for another. A block list for
  all identities, if one is ever offered, is a separate record and an
  explicit choice. Each `LocalIdentity` has its own contact store, and
  every operation is a method of one identity; `link::answer` and
  `link::dial` take the identity a link is for. The store that admits a
  session binds the session's withdrawal to itself in the admission step,
  and an identity applies what arrived on a session only if its own store
  admitted it, and only what a link received (`link::Arrived`, which only
  `Link::receive` makes and which carries its session, so a caller can
  neither make the actions of a message nor apply the message of one
  session as another's), only for the very record that admitted the
  session (a record deleted and made again does not track it), and
  once (`StoreError::AlreadyApplied` after that): a session of A handed
  to B, or to an identity made again from A's keys, is refused
  (`StoreError::OtherIdentity`).
  The vault holds the records of each identity apart. A deletion names
  the instance it deletes (`Installation::delete_identity` takes the
  `LocalIdentity`, matched as that object, not by its keys), so a handle
  kept of an earlier instance deletes nothing of a later one. Deleting
  an identity closes it before it leaves the installation: it refuses
  every change and admission, its waits for durability fail, it holds no
  Onion Service key, and its accept loop and supervisor end and remove
  its service; nothing it held is written again. It hands out nothing
  that holds or uses a secret: no party to dial or answer with
  (`answering_party` fails, `dial_plan` is `None`, so `dial` and `answer`
  fail before a stream or a handshake), no card signed for a capability,
  no capability, no Onion Service secret.
  The copies of its secret bytes are erased and its capabilities and
  pending requests dropped when it is closed. A party handed out before,
  to a handshake in progress, keeps its transport keys until it is
  dropped, and so does the party the identity object itself holds, until
  the last reference to that object is gone; no getter hands it out after
  the deletion (best effort, `CRYPTOGRAPHY.md` section 8). A dial that
  was waiting for its slot when the identity was deleted opens no stream,
  and a session that outlives its identity applies nothing to it.
  Closing an installation, by dropping its last handle, closes every
  identity in it the same way, at once: a handle of an identity, a link,
  a supervisor or a task that outlives the installation holds no
  authority. Its state stays in the vault; a write already under way
  ends on its own, holding the vault and nothing of the installation.
- Protocol v1: the log, the credential, the conflict mark and the progress
  of a fetch that a contact record holds (PROTOCOL.md section 16.3) are
  part of that record, keyed by the local identity and the remote identity
  like the rest.
- Tests: T-MI-2 and T-MI-3 (`tests/identities.rs`), the private network
  test (step 8: two identities of one node hold one peer differently),
  `tests/identities.rs` and `tests/supervisor.rs` (a deleted identity
  admits nobody, changes nothing, hands out no secret, and is taken
  down), T-MI-10, `identity::tests` (among them
  `a_message_of_an_ended_link_changes_no_contact_made_again`),
  `tests/structure.rs` (no party leaves the core; only what a link
  received is applied), `tests/invitations.rs`
  (`what_arrived_counts_once`), mutation faults CS46 to CS48, CS60 to
  CS63, CS95, CS100, CS106, CS107, CS113 and CS116 to CS118.

### S41. An invitation capability admits requests only to the identity that issued it

- Mechanism: each local identity has its own active set (PROTOCOL.md
  section 12.3). A request is compared only with the set of the identity
  whose service it reached, and revoking changes only that set. There is
  no lookup across the sets of all identities. The handle of a member
  (`InvitationId`) names the instance of the identity that holds it, a
  number drawn at random when the instance is made: another identity, or
  another instance of the same keys, finds nothing for it, so it neither
  exports nor revokes a member of its own through a handle of another.
- Tests: T-MI-4 and T-MI-11 (`tests/identities.rs`), mutation fault CS96.

### S42. Stream isolation is per local identity and contact

- Mechanism: the backend makes an `IsolationGroup` from 16 CSPRNG bytes
  and keeps none. Each `LocalIdentity` keeps one group per remote
  identity (`LocalIdentity::isolation`), in memory only, and `link::dial`
  takes it from the identity, so two local identities never share a
  group, also for the same contact. A group is never derived from a key,
  an address, a name or a label (`TOR_INTEGRATION.md` section 3.2).
- Tests: `secret::tests` (groups are random and distinct),
  `tests/link.rs` (two local identities dial the same contact, each with
  its own group; T-MI-5), mutation fault CS22.

### S43. An inbound stream belongs to the identity whose service it reached

- Mechanism: each publication has its own control connection, listener
  and handle, and `serve` runs the accept loop of one service. The core
  runs that loop, under the supervisor of one identity, with that
  identity. No code looks up "the" local identity
  for a stream, and a stream is never tried against several identities.
  An Onion Service key belongs to one identity. Where a platform profile
  fixes the target port, this holds only while one identity receives
  streams (`TOR_INTEGRATION.md` section 4.3).
- Tests: `tests/system.rs` (two publications coexist, and a stream reaches
  only the service it was sent to), `tests/link.rs` (each local identity
  answers at its own service, and a card of one identity that names the
  service of another gets no session; T-MI-6), `tests/supervisor.rs`
  (the supervisors of two identities do not touch each other).
- Protocol v1: unchanged. The fetch of a service answers only for the
  identity of that service, with that identity's log and credentials
  (PROTOCOL.md section 18.2).

### S44. A peer of one local identity learns nothing about the others

- Mechanism: no message, field or card names a local identity other than
  the one of the session (S24), a credential is signed by one identity and
  states only its own endpoints, and a peer is answered only with what
  that identity holds. A fetch is answered from the log and credentials
  of the identity of that service alone (PROTOCOL.md section 18.2). Peers are never told the number of local
  identities, their labels or their state. What one identity sends does
  not depend on another's records; shared resources are the residual of
  `THREAT_MODEL.md` adversary S.
- Tests: T-MI-7 (`tests/identities.rs`: strangers at one identity change
  nothing at another).

### S45. Every outbound connection names the local identity it is made for

- Mechanism: `link::dial` takes the local identity the dial is for, and
  from it the party, the admission and the isolation group. There is no
  default identity and no global place one could come from. The dial
  scheduler, when it comes, queues each dial with its local identity.
- Tests: review of the signature of `link::dial`; T-MI-8
  (`tests/identities.rs`).

### S46. No local identity is process-wide state

- Mechanism: no static, global or thread-local value holds a key, a card,
  a party, contact state, a capability, a service or an isolation group;
  every function that needs one takes it as an argument or from the
  context of one identity. Process-wide are only the Tor backend and its
  status, the runtime, the configuration and the process-wide budget
  ceilings. An `Installation` is a value that holds its identities;
  `dev-chat` makes one identity per run as a test aid.
- Tests: `tests/structure.rs` in the core (no static item and no
  thread-local in the production code of any crate); review.

## Messages

The messaging runtime of Phase 5 (`adr/0007-delivery-semantics.md`,
`adr/0008-message-store.md`, `adr/0009-session-manager.md`).

### S53. A message is acknowledged only once the receiver holds it durably

- Mechanism: `LocalIdentity::take_in` stores a ChatMessage in the
  conversation of the contact record its session stands for, with the
  duplicate check in the same locked step, and returns only once that
  step is durable in the message store. The runtime sends the MessageAck
  only after it returned, on the session the message came on; a message
  that was not stored (a limit, a failed write, a session that no longer
  stands) is not acknowledged. A failed write of the message store stops
  every storing and every acknowledgement until the process starts again,
  ends every session and every scheduler, and is reported as an event.
- Tests: `tests/messages.rs` (a receiver that crashes before the message
  is durable acknowledges nothing; one that crashes after takes the retry
  in as a duplicate), `tests/runtime.rs` (a lost acknowledgement; a failed
  message store ends every session and attempt; a failed vault ends every
  attempt; a failed vault is reported at once and refuses a send; an
  identity deleted while a send waits fails nothing), `tests/structure.rs`,
  mutation faults MR1, MR33, MR34, MR44 and MR51 to MR53.

### S54. Delivery is recorded only by the acknowledgement of the contact record the message was queued for

- Mechanism: `MessageState::acknowledge` looks the identifier up among the
  outbound messages of one conversation, named by the durable identifier
  of the local identity and of the contact record that the session of the
  acknowledgement stands for, read under the lock of the contact. A
  written frame, an established session or anything else never marks a
  message delivered, an acknowledgement of an unknown identifier changes
  nothing, and a delivered message never becomes queued again. The
  sender has one message in flight per contact and sends the next only
  once the delivery of the previous is durable. A message in flight when
  its session ends stays queued and is not reported delivered.
- Tests: `tests/messages.rs` (an acknowledgement reaches only the
  conversation of its session; the identities of one installation keep
  their messages apart; what arrived on a link that ended counts for
  nothing; the queue is first in, first out), `tests/runtime.rs` (a
  session that ends with a message in flight reports nothing delivered;
  a message in flight is sent once and waited for from then),
  `tests/structure.rs`, `messages::tests`, fuzz target `message_sequence`,
  the property tests `tests/message_model.rs` and `tests/runtime_model.rs`,
  mutation faults MR2, MR4, MR5, MR17, MR28, MR29, MR30, MR37 and MR47.

### S55. A received message is stored at most once in its conversation

- Mechanism: the lookup of the identifier, among the messages the
  conversation holds and the identifiers of received messages the user
  deleted, and the insertion are one transition under the lock of the
  message state. Both are in the message store, so a restart keeps them.
- Tests: `tests/messages.rs` (concurrent copies of one message are stored
  once; a retry after a restart of the receiver), `messages::tests`,
  `tests/runtime.rs`, fuzz target `message_sequence`, mutation faults MR3
  and MR20.

### S56. Messages belong to one contact record of one local identity

- Mechanism: a conversation is named by the durable identifiers of the
  local identity and of the contact record (`IdentityId`, `ContactId`,
  16 random bytes kept in the vault); a contact deleted or blocked and
  made again, or an identity deleted and restored from its keys, gets new
  ones and starts with nothing. At opening the message store is matched
  against the vault: the messages of an identity that is gone are
  dropped, a conversation of a record that is gone is kept ended and its
  queue is never sent, and one of a record of another identity is
  refused. A scheduler, a session and a command act for the record they
  were started for and end when it is no longer the current one; blocking
  or deleting a contact cuts a delay or a dial of its scheduler short. A
  session leaves the session manager when its task ends, also when the
  accept loop of its service aborts it, and a runtime whose last handle is
  dropped stops. Nothing of an identity being deleted enters the message
  state after its messages were removed.
- Tests: `tests/messages.rs` (a contact made again does not inherit the
  queue; a deleted identity restored from its keys has no messages;
  blocking ends the record), `tests/runtime.rs` (a contact made again is
  not dialed for the old queue; a blocked contact gets nothing; blocking
  or deleting ends the attempt in progress), `messages::tests`
  (reconciling), unit tests in `identity.rs`, mutation faults MR7, MR8,
  MR21 to MR24, MR35, MR36, MR38, MR43 and MR48.

### S57. A queued message is not lost to a crash, a restart or a session that ends

- Mechanism: a message is reported queued only once it is durable in the
  message store and its contact record in the vault, and sent only once
  it is durable (`LocalIdentity::next_to_send`); it stays queued
  until its acknowledgement is durable, and is sent again from the head
  of the queue on the next session, also when its acknowledgement did
  not come in time (`MESSAGE_ACK_TIMEOUT`). Every attempt goes through
  the Tor backend, with the reconnect delays, which grow while the peer
  does not acknowledge. The message store is written like the vault, so a
  crash leaves the state before or after a change, and one that does not
  open is not repaired. A vault opened without its store gets an empty
  one and reports that its messages are not there; a vault of Phase 4
  beside a store with messages is refused. A send whose caller stops
  waiting completes.
- Tests: `tests/messages.rs` (a crash at every step of queueing; a
  sender that crashes before sending, after writing, before the delivery
  is durable; a delivered message stays delivered), `messages.rs` in
  `monolith-storage` (a crash at every step of a write), `tests/runtime.rs`
  (a restarted sender delivers what it had queued; delivery resumes once
  Tor is back), `tests/messages.rs` (a queued message is offered for
  sending only once it is durable; a missing store is reported; a crash
  while the store is made), `tests/structure.rs`, `tests/runtime.rs` (a
  send its caller stops waiting for completes; growing delays), mutation
  faults MR6, MR9, MR15, MR16, MR18, MR26, MR31, MR32, MR39 to MR42, MR45,
  MR46, MR49, MR54 and MR55.

## Desktop client

Since Phase 6 (`DESKTOP.md`, `adr/0011-ui-security-boundary.md`).

### S58. The desktop window holds no object of the core

- Mechanism: the crates of the window (`monolith-ui-model`,
  `monolith-ui-kit`, `monolith-ui`) depend on no other Monolith crate, so
  they cannot name a local identity, a link, a session, a key, a
  capability or the vault. `monolith-desktop` uses `Messenger` and the
  plain values of `monolith_runtime::api` only, and turns them into
  handles of the UI model; the `Messenger` stays on the bridge's thread.
- Tests: `crates/monolith-desktop/tests/boundary.rs` (every path of the
  dependency graph of the UI crates; the desktop reaches the core only
  through the runtime).

### S59. A late or stale answer or event never acts on another identity, contact record, request or invitation

- Mechanism: everything is named by opaque handles that hold the durable
  identifiers of the runtime, or, for requests, invitations and blocked
  people, a number the bridge gives once and checks against the identity
  on every use. A command carries the handles it acts on; an answer is
  applied only to the command in flight that it names; a dialog acts on
  the handles it captured when it opened. Events only make the model read
  again.
- Tests: `crates/monolith-ui-model/tests/model.rs` (the scenarios of the
  brief's section 42), `tests/properties.rs` (random sequences against a
  model of the runtime), `crates/monolith-desktop/tests/bridge.rs` (a
  number of one identity names nothing of another, against the runtime),
  fuzz target `ui_model_sequence`, mutation faults UI1, UI2, UI4, UI7 to
  UI13 and UI17 to UI20.

### S60. Delivered is shown only for what the runtime reports delivered

- Mechanism: a message is drawn with the status of the runtime's answer for
  that message handle and nothing else; an event of delivery makes the
  model read the conversation again, it does not mark a message. A draft
  is cleared only when the runtime reports the message durably queued.
- Tests: `tests/model.rs`
  (`a_delivered_status_comes_only_from_the_runtime_and_never_from_a_position`,
  `a_draft_goes_only_once_the_runtime_queued_it`), the scenarios of
  `crates/monolith-desktop/examples/scenarios.rs` (offline, Tor down),
  mutation faults UI3, UI5 and UI6.

### S61. The desktop client adds no network path and opens no URL

- Mechanism: the client reaches peers only through the runtime (S2). It
  has no HTTP client, no update check, no telemetry and no link preview.
  eframe compiles a URL opener; the window removes every request to open
  a URL from each frame before eframe sees it. The sockets the window
  library opens are those of the local display server and accessibility
  bus.
- Tests: `window::tests::no_url_leaves_a_frame`, ban list in `deny.toml`,
  mutation fault UI16.

### S62. The client shows and keeps no runtime error text, secret or message outside its screens

- Mechanism: every error of the runtime is mapped to a fixed sentence
  (`Failure`); `Debug` of commands, outcomes and views prints no
  passphrase, card, name or text. The passphrase lives in a buffer that is
  wiped, in a field that keeps no undo history. Since Stage 4 the same
  holds for the code of a recovery sheet, typed or shown: it is read from
  the core only when the user asks to see it, shown in text that cannot
  be selected or copied, dropped with its QR modules wiped once checked
  or closed, and printed by no `Debug`; the CLI reads it, and the
  passphrase, only from a terminal with its echo off, never from an
  argument or the environment (`STAGE4_FRONTENDS.md` sections 7 and 10). The client writes no log;
  its settings file holds the window size, the theme, reduced motion and
  the Tor endpoints, one validated line each.
- Tests: `tests/model.rs` (`no_secret_or_text_is_printed_by_debug`,
  `a_failure_is_told_in_its_sentence_never_in_its_debug_form`), the text
  field tests of `monolith-ui-kit`, `config::tests`; since Stage 4,
  `tests/lifecycle.rs` (`neither_the_code_nor_the_sheet_is_printed_by_debug`,
  `a_mistyped_code_stays_to_be_corrected_and_a_step_back_wipes_it`),
  `monolith-cli` `secret::tests`
  (`no_secret_is_read_from_what_is_not_a_terminal`) and `user::tests`
  (`a_secret_is_never_an_argument`); mutation faults UI14, UI15, UI22 and
  UI31.

## File transfer

The file transfers of Phase 8 (`adr/0013-file-transfer.md`,
`adr/0014-transfer-staging.md`). The state machine is
`crates/monolith-core/src/transfers.rs`, the rules of a session are
`exchange.rs`, the sessions that act on them are `runtime/transfer.rs`,
the staging is `blobs.rs` and `monolith-storage/src/blob.rs`, and the save
is `monolith-storage/src/export.rs`. The mutation faults FT1 to FT62 are
listed in `mutation/README.md`.

### S63. A transfer belongs to one local identity, one contact record and one direction

- Mechanism: a transfer is keyed by the durable identifiers of its local
  identity and its contact record, its direction and the identifier the
  offerer drew (`transfers::Key`). The same 16 bytes under two contact
  records or in two directions are two transfers. An offer of the peer
  under the identifier of a transfer this side holds for that contact is a
  violation, on any session: it records nothing, and the transfer of this
  side goes on. The handle a front end
  holds (`TransferRef`) names the same four values, and every read,
  command and event of an identity acts on its own transfers only. A
  contact deleted or blocked and made again gets a new contact record and
  inherits nothing. A transfer of a record the vault no longer holds, or
  of another identity, is dropped when the installation opens. Blocking or
  deleting a contact cancels or removes its transfers and frees their
  blobs, and an identity being deleted keeps none.
- Tests: `transfers::tests`
  (`a_contact_made_again_inherits_nothing`,
  `reconciling_drops_what_the_vault_no_longer_holds_and_refuses_another_owner`,
  `a_blocked_contact_has_its_transfers_cancelled_and_a_deleted_one_loses_them`),
  `tests/transfers.rs`
  (`a_deleted_contact_loses_its_transfers_and_a_contact_made_again_inherits_none`,
  `blocking_the_sender_stops_the_transfer_and_nothing_revives_it`),
  `tests/transfer_restarts.rs`
  (`a_deleted_identity_leaves_no_transfer_and_no_blob`,
  `an_identity_deleted_while_its_file_is_staged_gets_no_offer_and_keeps_no_blob`),
  `tests/tor_network.rs`
  (`a_transfer_goes_on_across_a_key_rotation_and_a_contact_made_again_inherits_nothing`,
  against the private network), the models `tests/transfer_model.rs` and
  `transfers::tests::model`, fuzz target `transfer_sequence` (two
  identities with two contact records each, both directions) and
  `transfer_store` (no two records with one key or one blob),
  `monolith-ui-model/tests/transfers.rs`
  (`late_events_and_answers_of_one_identity_change_nothing_shown_of_another`,
  `an_offer_is_told_only_for_the_identity_shown_and_not_in_its_own_conversation`,
  `a_decision_names_its_transfer_and_one_no_longer_listed_asks_for_nothing`),
  `transfers::tests`
  (`an_offer_of_the_peer_under_an_identifier_of_this_side_is_a_violation`),
  `tests/transfer_restarts.rs`
  (`an_offer_of_the_peer_under_the_identifier_of_a_transfer_of_this_side_ends_the_session`,
  `a_crash_at_any_step_of_a_block_leaves_nothing_of_the_contact_live_or_saveable`:
  a block is durable in the vault before the transfers are cancelled in
  their store, and a crash between the two leaves nothing of the contact
  live or saveable, since the vault no longer holds its record),
  mutation faults FT21, FT28, FT39, FT44, FT55, FT56 and FT67.

### S64. An ended transfer never goes on

- Mechanism: the transitions of `transfers.rs` are a table, each with the
  authority that makes it. None leaves rejected, expired, cancelled,
  failed, complete or delivered, with one exception: an outgoing transfer
  cancelled at the sender becomes delivered when the receiver's
  completion, with the digest staged, arrives. A cancellation never takes
  back bytes the receiver holds. A rejected or cancelled transfer is
  answered, not accepted, when it is offered again. A transfer that ended
  on a session is remembered there with what may still cross it
  (`exchange.rs`): that is discarded, anything beyond it is a violation.
  The record of an ended incoming transfer stays for
  `ENDED_TRANSFER_RETENTION` so that a repeated offer finds it, and room
  is never made from a record whose answer the peer may still need. A
  transfer that ends while its session waits (for a sync, the
  verification of its file, a write to be durable) is never answered by
  what that session read before: a completion is written only if it was
  recorded, an acknowledgement only while the transfer is still accepted,
  an offer only while it is still to offer, and an answer only if it is
  the same once durable. A transfer cancelled and taken off the list at
  once is ended on the session it went on.
- Tests: `transfers::tests`
  (`a_rejection_or_an_abort_of_the_peer_ends_the_offer`,
  `a_receiver_that_completed_before_reading_a_cancellation_delivered_the_file`,
  `a_rejected_expired_cancelled_or_failed_offer_is_answered_for_good`,
  `room_is_made_from_ended_records_in_the_order_of_the_adr_and_never_from_others`),
  `exchange::tests`
  (`chunks_on_the_way_when_this_side_ended_a_transfer_are_discarded_within_the_window`,
  `a_completion_that_crossed_a_cancellation_of_this_side_still_counts_once`),
  `tests/transfers.rs`
  (`a_rejected_offer_ends_on_both_sides_and_is_never_offered_again`,
  `a_receiver_that_completed_before_it_read_a_cancellation_holds_the_file`),
  `tests/transfer_restarts.rs`
  (`a_cancellation_of_the_sender_that_meets_the_completion_ends_completed_in_every_order`,
  `a_cancellation_while_the_file_is_verified_is_never_answered_with_a_completion`,
  `a_cancellation_while_the_progress_is_synced_is_never_answered_with_an_acceptance`,
  `a_transfer_cancelled_while_the_offers_wait_to_be_durable_is_not_offered`,
  `an_answer_that_changed_while_it_was_made_durable_is_not_written`,
  `a_transfer_cancelled_and_removed_at_once_while_it_goes_is_ended_on_its_session`),
  `tests/transfer_model.rs` (an ended transfer never goes on, across every
  crash; the one exception is the cancelled outgoing transfer that the
  receiver had completed), fuzz target `transfer_sequence`, mutation
  faults FT8, FT9, FT15, FT57, FT63, FT64, FT69, FT72 and FT73. The waits
  were found by the reviews of Phase 8 and fixed before the verification;
  FT63, FT64, FT69, FT72 and FT73 restore them.

### S65. A file is received only whole and verified, and completed at the sender only by the receiver's acknowledgement of that file

- Mechanism: an incoming transfer becomes complete only when its whole
  size is staged durably and the SHA-256 of the staged bytes equals the
  digest the offerer declared in its FileComplete; a digest that differs
  fails the transfer for good. A FileComplete before every byte arrived is
  a violation. An outgoing transfer becomes delivered only by a
  FileComplete of the receiver carrying the digest of the staged file;
  another digest fails it. The reader of a blob checks the digest again
  when a received file is saved.
- Tests: `tests/transfers.rs`
  (`a_file_that_does_not_match_its_digest_fails_and_is_never_offered_as_received`,
  `a_completion_before_every_byte_arrived_ends_the_session`),
  `transfers::tests` (`a_completion_with_another_digest_fails_the_transfer`),
  `exchange::tests`
  (`a_completion_of_the_offerer_counts_only_with_every_byte_received`),
  `tests/transfer_restarts.rs`
  (`whatever_a_sender_sends_a_file_is_shown_received_only_whole_and_verified`,
  `a_received_file_whose_staged_copy_is_damaged_or_missing_fails_when_it_is_saved`),
  `monolith-storage` blob tests
  (`the_reader_fails_at_the_end_when_the_digest_differs`), mutation faults
  FT7, FT10, FT31, FT36 and FT54.

### S66. The interface is shown only what is durable

- Mechanism: `Transfers::show` gives a front end the records the transfer
  store holds as the last write that completed left them (`Written`),
  never a change whose write is under way or only applied in memory: a
  completion, a cancellation or an offer that a crash could still take
  back is not listed. Without a vault, where the state is durable, it
  reads the state. Events are notifications and the queries are the
  truth. A command is reported done only once its generation is durable.
- Tests: `tests/transfer_restarts.rs`
  (`what_is_shown_of_a_transfer_is_durable_and_no_crash_takes_it_back`,
  `a_crash_at_any_step_of_receiving_shows_nothing_it_takes_back_and_the_file_completes_whole`),
  `tests/transfer_model.rs` (what was shown stays shown across every
  crash, at once and at a later step of the storage, under every
  outcome), fuzz target `transfer_sequence` (a restart lists the same
  transfers with the same statuses), mutation fault FT45. A transfer shown
  in a state a crash can still take back was found by the model tests of
  Phase 8 and fixed before the verification; FT45 restores it.

### S67. A message to the peer derived from the state is written only once that state is durable

- Mechanism: an offer, an acceptance, a rejection, a cancellation or a
  completion is read from the transfer store, never kept by a session, and
  written only after `Transfers::settled` returned, that is, after every
  change applied so far is durable (`runtime/transfer.rs`, `files_write`).
  A FileAccept never counts what a sync of the blob did not cover, and a
  completion is acknowledged only once it is recorded. A change of state
  that a file message causes is durable before the next frame is read.
  That the peer read a message is recorded only from a Pong that answers a
  Ping written after it.
- Tests: `tests/transfer_restarts.rs`
  (`an_offer_the_receiver_read_is_held_by_the_sender_after_a_crash_at_any_step`,
  `a_decision_the_sender_read_is_held_by_the_receiver_after_a_crash_at_any_step`,
  `a_cancellation_the_receiver_read_is_held_by_the_sender_after_a_crash_at_any_step`,
  `a_receiver_that_crashes_after_its_completion_acknowledges_it_again_with_one_file`,
  `a_transfer_store_that_cannot_be_written_stops_everything_until_a_restart`),
  `tests/transfers.rs`
  (`a_pong_confirms_what_its_ping_followed_and_nothing_written_after_it`),
  mutation faults FT22, FT23, FT27, FT34 and FT51 to FT53. FT51 to FT53
  are the code as it was before it was fixed: the three sweeps found it.

### S68. A chunk goes only after an acceptance on the same session, from the offset accepted, within the window

- Mechanism: `Exchange` keeps what one session knows. A FileChunk is taken
  only for an offer of the peer that this side accepted on this session,
  at the offset of the next byte, with no gap and no overlap, and of
  exactly `min(L, bytes left)` bytes. The offerer writes a chunk only
  after a FileAccept of the receiver on the session, from the offset of
  that acceptance, and no more than `FILE_WINDOW_CHUNKS` chunks beyond the
  last offset acknowledged, one transfer at a time. The offsets
  acknowledged on a session never go down, are whole chunks or the size,
  and never pass the bytes written on it. A chunk beyond the size, or for
  a transfer that was never accepted, ends the session (S13).
- Tests: `exchange::tests`
  (`chunks_follow_the_acceptance_with_no_gap_and_no_overlap_to_the_size`,
  `an_acceptance_offset_that_is_stale_future_misaligned_or_of_another_transfer_is_refused`,
  `the_offerer_writes_at_most_the_window_beyond_the_acknowledged_offset`,
  `one_transfer_sends_at_a_time_the_one_accepted_first`),
  `tests/transfers.rs`
  (`the_sender_never_has_more_than_the_window_beyond_what_the_receiver_acknowledged`,
  `an_acknowledgement_that_is_misaligned_beyond_what_was_sent_or_of_another_transfer_ends_the_session`,
  `a_transfer_resumes_from_what_the_receiver_holds_and_nothing_else`,
  `a_sender_that_resumes_from_another_offset_than_the_receiver_never_completes`),
  `tests/transfer_restarts.rs`
  (`a_sender_that_ignores_the_window_stages_no_more_than_the_file_and_holds_up_no_chat`),
  mutation faults FT1 to FT6 and FT62.

### S69. Staged data is encrypted, each segment under a nonce of its own

- Mechanism: a persistent installation keeps nothing of a file in
  plaintext at rest, and an ephemeral one writes nothing to disk. A blob
  is a sequence of segments, each sealed with XChaCha20-Poly1305 under a
  key derived for that blob and a 24-byte nonce drawn for that write, so a
  segment that is changed, moved or taken from another blob does not
  open. The only plaintext file Monolith writes is the one the user saves
  (S70).
- Tests: `monolith-storage/tests/transfer_format.rs`
  (`every_segment_the_code_writes_has_a_nonce_of_its_own_and_no_plaintext_shows`,
  `a_blob_built_by_the_adr_opens_and_is_pinned`,
  `a_blob_the_code_writes_opens_by_the_adr`) and the blob tests of
  `monolith-storage`
  (`a_segment_changed_moved_or_taken_from_another_blob_does_not_authenticate`,
  `after_a_crash_the_scan_stops_at_the_first_segment_that_does_not_authenticate`),
  mutation faults FT32 and FT60.

### S70. A received file is saved only as a new file, in a place the user chose

- Mechanism: the runtime saves, so that every front end saves the same
  way (`export::save_new`). The place is a path the user chose and one of
  this computer; the name a peer gave is at most a suggestion. The file is
  written to a temporary file that is created only if no file has its
  name, synced, and given its name without replacing anything (a hard
  link, or a rename that keeps an existing name); a folder that allows
  neither is refused before anything is written. A source that fails
  leaves no file and no temporary file. The name offered for a local path
  is its last component made valid, never the folders above it.
- Tests: `monolith-storage/tests/export.rs`
  (`an_existing_name_is_never_replaced`,
  `a_name_taken_while_the_file_is_written_is_not_replaced`,
  `a_source_that_fails_midway_or_at_its_end_leaves_nothing`,
  `a_place_that_is_not_a_folder_of_this_computer_is_refused_before_anything_is_written`,
  `a_name_a_peer_suggests_saves_in_the_folder_chosen_and_nowhere_else`),
  `tests/transfers.rs`
  (`a_file_offered_by_its_path_is_sent_as_staged_and_saved_where_the_user_chooses`,
  `a_file_of_a_unicode_name_deep_in_folders_is_offered_and_saved_under_that_name`),
  `tests/transfer_restarts.rs`
  (`a_save_cut_short_by_a_crash_is_reported_and_the_file_kept`), the tests
  of `text.rs` in `monolith-protocol`
  (`a_local_name_is_offered_as_its_last_component_made_valid` and the save
  names), mutation faults FT33, FT35, FT36 and FT61. FT61 is the Unix
  case; on Windows a hard link refuses an existing name, which
  `tests/export.rs` checks.

### S71. A remote file name is shown as data

- Mechanism: a file name from the peer is a `Filename` (S14), kept as a
  display string. The interface draws it with control characters, invisible
  characters and marks that turn direction made visible (`<U+001B>`), on a
  line of its own in the card of the transfer; no sentence of the
  interface carries it.
- Tests: `monolith-ui-model/tests/transfers.rs`
  (`a_file_name_is_drawn_with_its_control_characters_shown`), the property
  test `the_model_shows_what_the_runtime_said_and_acts_on_what_was_named`
  in `monolith-ui-model/tests/properties.rs` (a name drawn on one line with
  no control character and no mark that hides text or turns its
  direction), mutation fault FT49.

### S72. The transfer guarantees integrity, not that the content is safe

- Mechanism: what is guaranteed is that the received bytes are exactly
  those the sender declared: the size offered and a digest it declared
  (S65). The digest comes from the sender, so it says nothing about what
  the file is or whether the sender is honest. Monolith never opens,
  previews, executes or follows a received file (S16), and nothing in the
  interface says that a file is safe.
- Tests: `tests/transfer_restarts.rs`
  (`whatever_a_sender_sends_a_file_is_shown_received_only_whole_and_verified`:
  the file is the one its sender declared, whole; nothing in the test says
  it is safe), and the tests of S65 and S16.

## Protocol and parsing

### S10. Every network read has a strict upper bound before allocation

- Mechanism: the four handshake messages have fixed sizes, 3184, 3184,
  6872 and 1600 bytes (PROTOCOL.md section 4.2), and the handshake
  functions take them as arrays of exactly that size; `MessageBuffer`
  collects exactly that many bytes from the stream and not one more. A
  fetch request is 56 bytes (section 18.3). A transport frame is read by
  first reading its 2-byte length, rejecting values outside the range
  allowed in the current state, and then filling a buffer for exactly that
  length. The length was checked first, so the buffer is never larger than
  the limit of the state: one padding block before a session is confirmed,
  the padded size of a page of at most 8 events in LogExchange, one
  maximum frame after. The two reads whose size the peer states are
  bounded before the allocation too: the length of a fetch answer must be
  5121 + 7446 x n with n from 1 to 8 (section 18.4), at most 64693 bytes
  with its own length, and a page whose length is not 10 + 7446 x n, or
  whose count of events is 0 or above 8, is refused before any signature
  is checked (section 17.1). No other allocation size comes from peer
  input. A log has no length bound but is never read whole: a connection
  takes at most 64 events before its session is confirmed and 64 on the
  confirmed session, a page at a time (section 17.4).
- Tests: T-FRAME-1 to T-FRAME-6, fuzz targets `frame_stream`,
  `frame_plaintext`, `handshake_responder`, `handshake_initiator` and
  `session_frames`.
- Lab model (design evidence, not product tests): `tests/hybrid.rs`
  (`a_page_holds_at_most_eight_consecutive_events_and_is_checked_before_any_signature`,
  `a_log_has_no_length_bound_and_is_followed_across_connections`),
  `tests/hybrid_transcript.rs` (`a_truncated_or_extended_message_fails`).
- Product tests: the fuzz targets `v1_fetch`, `v1_log_page`,
  `v1_key_event`, `v1_credential`, `v1_card`, `v1_kit`,
  `v1_handshake_initiator` and `v1_handshake_responder`;
  `monolith-session::v1`
  (`the_length_of_an_answer_is_checked_before_it_is_read`,
  `messages_of_the_wrong_length_are_refused`), `monolith-protocol::v1`
  (`malformed_pages_are_refused_before_any_signature`),
  `monolith-storage::v1`
  (`a_count_is_checked_against_what_is_left_before_anything_is_allocated`).

### S11. Every protocol field has an explicit maximum

- Mechanism: PROTOCOL.md gives a maximum for every field. The decoder takes
  the maximum as a required argument for every variable-size read; there is
  no unbounded read function. All maxima live in
  `monolith_protocol::limits`.
- Protocol v1: the new maxima are those of PROTOCOL.md sections 16.1
  (event, 7446 bytes), 11.5 (credential, 5079 bytes), 17.1 and 17.4 (8
  events a page, 7 in an EndpointUpdate, 64 events a connection before
  admission, 64 a confirmed session), 18 (8 fetch requests a stream, an
  answer of at most 64689
  bytes after its length) and 19.2 (the forms of the kit), with the values
  of `RESOURCE_LIMITS.md`.
- Lab model (design evidence, not product tests): `tests/hybrid.rs`
  (`a_page_holds_at_most_eight_consecutive_events_and_is_checked_before_any_signature`).
- Product tests: the fixed sizes, `monolith-protocol::v1`
  (`cards_are_validated_in_order`,
  `malformed_credentials_do_not_decode_in_order`),
  `monolith-identity::v1` (`malformed_events_do_not_decode`,
  `kits_read_wrongly_are_refused`), `monolith-session::v1`
  (`messages_of_the_wrong_length_are_refused`); the counts at their
  maximum and one past it, `monolith-protocol::v1::session`
  (`a_session_takes_64_events_and_then_ends_with_close`,
  `a_second_or_a_ninth_log_request_of_the_peer_is_a_violation`),
  `monolith-protocol::v1::follow` (`at_most_64_missing_events_are_sent`),
  `monolith-protocol::v1` (`a_page_at_the_end_of_the_numbers_has_a_shape`),
  `monolith-identity::v1::event`
  (`a_sequence_number_past_the_last_is_refused`),
  `monolith-identity::v1::composite`
  (`a_context_longer_than_255_bytes_is_refused`),
  `monolith-session::v1::product::stream`
  (`a_stream_gives_eight_answers_and_then_reads_message_1`),
  `monolith-storage::v1` (`the_largest_payload_and_every_ceiling_hold`).
- Tests: T-FIELD-* (max and max+1 for every field), property tests.

### S19. Application data is accepted only in an authenticated state

- Mechanism: before a peer is authenticated there is nothing that could
  take a frame. The handshake types have no function for frames; only
  `AuthenticatedSession` has, and only a completed handshake yields one.
  On a session, `MessageType::may_be_received_in(SessionState)` is
  evaluated for every frame before its body is parsed, and again by
  `Session::receive`, which is the only producer of the `Deliver` action
  and produces it in `AuthenticatedContact` alone. In the other direction
  `AuthenticatedSession::send` encrypts a message only if the session
  logic allows it in the current state, and after a session was confirmed
  by the peer only once the local ContactAccept has gone out, because the
  peer takes application messages only after that. The application-side handler type
  that can only be constructed for a confirmed session comes with
  `monolith-core`.
- Tests: `message::tests`, T-PROTO-STATE (arbitrary event sequences in the
  property tests and in the `session_sequence` fuzz target), `tests::frames`
  (a chat message before confirmation, sent and received), fuzz target
  `handshake_responder` (nothing is delivered before confirmation, under
  the records none, blocked, requested and accepted).
- Protocol v1: unchanged in shape. For the responder "authenticated" now
  means after the initiator's first frame after message 4 decrypts (its
  ML-KEM transport key is proven by that frame, whose key depends on the
  secret the responder encapsulated to it in message 4) and its log
  and credential have verified (PROTOCOL.md sections 4.7 and 4.9). Until
  then the session is in LogExchange (section 7), which accepts nothing
  but LogPage frames from the initiator, and nothing is delivered or
  changed for the peer. A LogPage frame the responder sends to a restoring
  initiator (section 4.8) is taken only by an initiator that marked itself
  as restoring, and is otherwise a violation.
- Product tests: `monolith-protocol::v1::session`
  (`nothing_is_accepted_before_authentication`,
  `oracle_5_nothing_but_confirmation_messages_before_confirmation`,
  `a_restoring_identity_takes_pages_only_as_the_first_frames`),
  `monolith-session::v1`
  (`with_x25519_broken_an_impersonator_of_the_initiator_is_never_confirmed`,
  `v1::product::frames::application_messages_are_refused_before_the_session_is_confirmed`,
  `v1::product::handshake::a_session_exists_only_after_every_page_was_written`);
  `monolith-core` `tests/link.rs`
  (`a_stranger_through_a_valid_tor_stream_gets_only_a_close`); mutation
  fault V9.

### S26. The parser never buffers an attacker-controlled amount of data

- Mechanism: the largest unit the parser holds is one frame (S10): at most
  a fetch answer of 64693 bytes, read after its length was checked, in
  Protocol v1. No message spans frames. A log is read one page at a time,
  and one connection gives at most 64 events before admission and 64 on
  its session (PROTOCOL.md section 17.4).
  File data is written to disk chunk by chunk; chat text fits in one
  frame.
- Tests: T-RES-1 (memory high-water mark under hostile input), fuzzing with
  an allocation limit.

### S27. Malformed input causes bounded failure

- Mechanism: decoders return `ProtocolError`; the workspace lints forbid
  `unwrap`, `expect`, `panic!`, unchecked indexing and unchecked
  arithmetic in non-test code. Each session runs in its own supervised
  task, so a bug that still panics ends one session, is counted, and does
  not take the process down. State is written only after validation (S28).
  In Protocol v1 the work a peer can cause is bounded too: at most 8
  composite verifications for a page, 64 events before admission and one
  credential, and 64 events on a confirmed session (PROTOCOL.md sections
  4.5 and 17.4), and an invalid page changes nothing and ends the
  connection (section 17.2).
- Tests: all fuzz targets, T-MAL-*.

### S30. Signed structures have exactly one valid encoding

- Mechanism: cards, credentials, key events, log pages, fetch requests and
  answers and the forms of the recovery kit are fixed-layout byte strings
  with no optional ordering, no maps and no variable-width integers
  (PROTOCOL.md sections 11, 16, 17, 18 and 19). The decoder accepts
  exactly one encoding of each value and rejects trailing bytes. The bytes
  that are signed are built field by field by a dedicated function,
  separate from the transport encoder (sections 11.5 and 16.1), so a
  change to the transport layout cannot change what a signature covers. A
  composite signature has one encoding, 3373 bytes, and one that has
  another length is invalid (section 10.5). No identifier or digest covers
  signature bytes (S74).
- Tests: T-CARD-* (bit flips, trailing bytes, non-canonical base32),
  property tests.
- Lab model (design evidence, not product tests): `tests/hybrid.rs`
  (`the_card_is_compact_canonical_and_catches_typing_errors`,
  `the_card_is_version_1_and_a_card_of_the_classical_baseline_is_refused`),
  `tests/protocol_vectors.rs` (`the_pages_hold_the_logs`).
- Product tests: the card, `monolith-protocol` `tests/properties.rs`
  (`cards_round_trip_in_both_forms`, `a_card_with_a_forged_field_is_rejected`,
  `a_well_formed_card_with_other_check_bytes_is_rejected`) and
  `v1::tests::cards_are_validated_in_order`; the credential,
  `v1::tests::the_responder_credential_decodes_verifies_and_encodes_back`
  and `malformed_credentials_do_not_decode_in_order`; the event and the
  kit, `monolith-identity::v1` (`malformed_events_do_not_decode`,
  `an_event_changed_after_signing_is_refused`,
  `a_non_canonical_ed25519_scalar_in_a_composite_is_refused`,
  `an_ed25519_r_of_small_order_or_not_canonical_is_refused`,
  `the_kits_are_reproduced_in_both_forms`, `kits_read_wrongly_are_refused`);
  the page, `monolith-protocol::v1` (`the_pages_are_reproduced`,
  `malformed_pages_are_refused_before_any_signature`); the fuzz targets
  `v1_card`, `v1_credential`, `v1_key_event`, `v1_kit` and `v1_log_page`;
  mutation fault V23.

## Resources

### S12. All queues and channels are bounded

- Mechanism: every queue capacity is a constant in `limits`.
  `clippy.toml` bans `tokio::sync::mpsc::unbounded_channel`. The network
  layer of Phase 3 holds no queue of its own: a link reads into one fixed
  buffer and reads again only when the session has taken it, and the
  accept loop's tasks are bounded by the handshake budget. The queue of
  pending contact requests of an identity is bounded in total and per
  capability (`MAX_PENDING_CONTACT_REQUESTS`,
  `MAX_PENDING_REQUESTS_PER_INVITATION`), and evicted strangers whose
  links have not ended are bounded by the budget for strangers. Since
  Phase 5 the message store is bounded per contact, per identity and in
  total (`MAX_QUEUED_MESSAGES_PER_CONTACT`,
  `MAX_QUEUED_MESSAGES_PER_IDENTITY`, `MAX_QUEUED_MESSAGE_BYTES`,
  `MAX_CONVERSATION_STORE_LEN`, `MAX_STORED_MESSAGES`,
  `MAX_MESSAGE_STORE_FILE_LEN`), every limit checked before anything is
  stored, and the events of the runtime go through a broadcast of
  `MAX_UI_EVENTS` that drops for a slow consumer and tells it so.
- Tests: lint in CI, T-RES-3, the core tests of the accept loop (a flood
  beyond `MAX_INBOUND_HANDSHAKES` is closed, not queued), T-INV-5 and
  T-INV-6, `strangers::tests`, mutation faults CS20, CS26 and CS27;
  `messages::tests` and `tests/messages.rs` for the limits of the message
  store, mutation faults MR12 to MR14.

### S13. File transfer is always offered and explicitly accepted

- Mechanism: a FileChunk is valid only for a transfer identifier that is in
  the `Accepted` state, and that state is entered only by a user command.
  A chunk for a transfer that was never accepted is a violation and closes
  the session. A chunk for a transfer that has already ended is discarded.
  In Phase 7 (P7-4) the runtime, which transferred no file, rejected every
  offer at once and remembered it as ended on its session. Since Phase 8
  an offer within the limits is recorded and waits for the user, who
  accepts only when a place and room to stage are free; an offer above the
  limits is rejected without a record, and one not decided within
  `FILE_OFFER_TIMEOUT` expires. A chunk is taken only after the
  acceptance written on the same session (S68), and every other file
  message for an identifier the session did not offer ends the session.
  A peer of Phase 7 still rejects every offer, and chat goes on.
- Tests: T-FILE-1, T-FILE-2; `transfers::tests`
  (`accepting_needs_a_free_place_and_room_to_stage`,
  `an_offer_above_the_limits_is_refused_without_a_record`),
  `exchange::tests`
  (`a_file_message_for_a_transfer_never_offered_on_the_session_is_a_violation`),
  `tests/transfers.rs`
  (`an_offer_not_decided_in_time_expires_and_the_sender_learns_it`,
  `offers_above_the_pending_limit_of_a_contact_are_rejected_without_a_record`,
  `a_peer_of_phase_7_rejects_the_offer_and_chat_goes_on`,
  `a_sender_of_phase_8_sends_a_peer_of_phase_7_nothing_that_ends_its_session`),
  `tests/runtime.rs`
  (`a_file_offer_is_rejected_at_once_and_what_crosses_it_is_discarded`
  and the two after it, for an offer above `MAX_TRANSFER_SIZE`); mutation
  faults HR17 to HR20, FT6, FT13 and FT58.

## Data handling

### S14. Remote filenames are data, never filesystem paths

- Mechanism: the received filename is validated, stored as a display
  string, and never passed to a filesystem call. Incoming data is written to
  a file whose name Monolith generates. The final name is chosen by the user
  in a save dialog (or derived from the sanitized display name inside a
  directory the user chose) and created with exclusive-create semantics.
  Since Phase 8 a staged blob is named by an identifier Monolith draws
  (`blob.rs`: a prefix and 32 lower case hexadecimal digits), and the save
  is S70.
- Tests: T-FILE-NAME-*, fuzz target `text_fields`; the tests of S70 and S71
  for what the save and the screen do with a name; `monolith-storage`
  blob test `a_blob_name_is_the_prefix_and_32_lower_case_hexadecimal_digits`.

### S15. Remote text is data, never markup or code

- Mechanism: text fields are validated UTF-8 with control characters
  rejected at the protocol layer. Front ends render them with plain-text
  widgets; no markup parser is linked. The CLI escapes control and
  non-printing characters before writing to a terminal. Since Phase 6 the
  desktop client draws peer text as plain text after
  `monolith_ui_model::present::prepare`, which bounds it (RESOURCE_LIMITS
  section 10) and draws direction controls and other invisible format
  characters as visible marks; a request's name and introduction are
  the sender's words, never made a title. Since Phase 7 (P7-2) they are
  shown in a box of their words, each under a label of the client, and
  never inside a sentence of the client, so that no quotation mark can
  close them and go on as the client; a name in a sentence of the client
  (a contact's, which can be the name a request suggested, an
  identity's, an invitation's) is a span of its own, drawn in the strong
  style and never between quotation marks the client adds.
- Tests: T-TEXT-*, T-INJ-*; `present.rs` tests, fuzz target `ui_present`,
  `requests::tests`, `prose::tests`, the request card test of
  `monolith-ui-kit`, mutation faults UI29 and HR5 to HR8.

### S16. No received URL, file or resource is opened automatically

- Mechanism: no Monolith crate depends on an HTTP client, an image decoder,
  a URL opener or a file-type sniffer. Front ends offer "copy" for links.
  Since Phase 6 the desktop links eframe's URL opener and never lets it
  act (S61); a card file is read only when the user names it or drops it.
  eframe and arboard link the PNG decoder of `image`, for window icons and
  clipboard images: the desktop builds its icon from pixels and takes only
  text from the clipboard, so no peer data reaches it, and `deny.toml`
  allows `image` only under those two crates.
- Tests: ban list in `deny.toml`, T-NET-1, mutation fault UI16.

### S29. Displaying a message causes no network or filesystem access

- Mechanism: follows from S15 and S16; rendering is a pure function of the
  validated text. In the desktop client, drawing is egui's layout of that
  text with fonts loaded at start.
- Tests: T-NET-1 while rendering hostile messages; fuzz target
  `ui_present`.

### S28. Unvalidated network input is never persisted as configuration

- Mechanism: storage accepts typed records only. Every record type that can
  hold peer-supplied text is built by a validating constructor. There is no
  text configuration file whose lines are assembled from field values. The
  vault payload (`STORAGE.md` section 3.4) is binary, each value of it is
  decoded through the constructor of its type, and a payload that does
  not decode in full is refused as a whole; pending requests, the only
  peer-supplied text a stranger can send, are never stored.
- Tests: T-INJ-* (newline, delimiter, SQL, path and escape-sequence
  injection through every text field).

## Cryptography and secrets

### S17. Cryptographic randomness comes only from a CSPRNG

- Mechanism: the operating system source is read through `getrandom`,
  and only there: in `monolith-session` by `TransportSecretKey::generate`
  and by the random source that the resolver hands to the Noise library
  for the ephemeral keys of a handshake; in `monolith-tor` for the
  isolation tokens and the SAFECOOKIE client nonce (and, in the mock
  backend for tests, for mock keys); in `monolith-core` for the identity
  seeds and transport keys of new identities and of a rotation, for
  invitation capabilities, for the instance number of each identity
  object (`new_instance`, which the handles of that instance carry), and
  for the jitter of the publication supervisor, which is not secret; in
  `monolith-storage` for the KDF salt, the vault key and the nonces of
  the vault; in `monolith-cli` for the message identifiers of the
  development commands. No other generator crate gives Monolith a value.
  Non-cryptographic generator crates are banned by `deny.toml`, with one
  exception since Phase 6: on Linux the executor of the accessibility bus
  under the desktop's window stack (`async-executor`, `futures-lite`,
  `piper`) uses `fastrand` to vary the order in which it polls its tasks,
  and `deny.toml` allows it only under those crates. Third-party crates
  that read the operating system source for their own use (`ahash` seeds
  its hash keys from `getrandom`) are listed in `DEPENDENCIES.md`. A failure of the source fails the operation; there is no
  fallback. In Protocol v1 the same source and the same rule
  cover the ephemeral X25519 and ML-KEM keys and the random input of every
  encapsulation of a handshake, the nonces and salts of the fetch, the seeds
  of the authority, transport and rotation keys and the secret of the kit, and
  the 32 random bytes of every hedged ML-DSA signature (PROTOCOL.md
  sections 4.1, 10.3 to 10.6, 18 and 19.1). A
  handshake with fixed ephemeral keys can be built only in the tests of
  that crate and in a build made with `--cfg fuzzing`; no cargo feature
  enables it, so it cannot be switched on through a dependency. The
  session crate refuses to compile with that configuration unless the
  manifest of the fuzz project asks for it, and both programs refuse it
  always, each through a `compile_error!`; `tests/fuzzing-refused.sh` makes
  the builds and checks that they are refused. `TransportSecretKey::from_bytes`
  refuses 32 zero bytes, which is what a buffer that the source never
  filled holds.
- Tests: `resolver::tests` (the source fills its buffer, two keys differ,
  a failing source leaves no key), `key::tests` (two generated transport
  keys differ, 32 zero bytes are not a key), `tests::handshake` (two
  handshakes differ in every message, a failing source fails the
  handshake), T-RNG-1, T-RNG-2, `structure.rs`
  `no_program_can_be_built_with_the_configuration_of_the_fuzz_targets`.

### S18. Secrets and sensitive values do not appear in ordinary logs

- Mechanism: types that hold secrets, message content, onion addresses,
  authority keys, fingerprints, filenames, capabilities and isolation tokens
  do not derive `Debug` and do not implement `Display`. Their hand-written
  `Debug` prints `[redacted]`, or sizes and a type name where that is all
  there is to say. A type that is made only of such types may derive
  `Debug`, because the fields print themselves. A buffer of secret bytes
  (`Zeroizing<[u8; N]>`) is not such a type: it prints its bytes, so a
  type that holds one implements `Debug` by hand (the stored identity and
  rotation of `monolith_storage::record`). Error types carry no peer
  data. See `monolith_identity::redact`. The handshake and session types
  print `[redacted]`; a session prints its state, its frame and byte
  counters and whether it failed.
  The session crate has no logging at all and returns no key material from
  any function. Since Phase 5 the views of a message (`EntryView`,
  `MessageView`) and the stored entries print neither the text nor the
  identifier, the events of the runtime carry no message text, and the
  key of the message store prints `[redacted]`.
- Protocol v1: unchanged. The new types are secret or identifying and get
  a redacted `Debug` the same way: the authority, rotation and
  transport keys, the kit and its forms, the log and its events, the
  credential, the pages and the fetch request and answer.
- Tests: unit tests per type (among them `messages::tests` and
  `api::tests` for message text, mutation fault MR19), T-LOG-1 (run the
  malicious-peer suite with logging at maximum verbosity and search the
  output for every secret and every peer-supplied string used by the
  suite).

### S34. Session keys and ephemeral keys never leave the session objects

- Mechanism: the ephemeral private keys (X25519 and ML-KEM-1024), the KEM
  shared secrets, the chaining key and the cipher keys of a session exist
  only inside the Noise state that a handshake or session object owns. No
  function of `monolith-session` returns them, no type that holds them can
  be serialized or cloned, and the crate has no storage and no logging.
  There is no resumption, no pre-shared key and no ticket, so nothing of
  one session is input to another. A session drops its cipher keys when it
  ends, not when its object is dropped. The transport private keys, the
  X25519 and the ML-KEM-1024 key, are the only secrets of the session
  layer that outlive a session; they are held in types that erase them on
  drop and are passed to the Noise engine by reference. Protocol v1: the
  engine is Monolith's own (ADR 0015) and erases the chaining key at
  `Split()`, as soon as the cipher states are derived from it, and the
  rest of the handshake state when the handshake ends; the handshake hash,
  which is not secret, is all that remains.
- Residual: erasure is best effort. In the classical baseline the Noise
  library does not erase what it holds itself; in Protocol v1 whether the
  post-quantum libraries clear their internal state is checked at Stage 2
  (`CRYPTOGRAPHY.md` section 8).
- Tests: review of the public API of `monolith-session`; `Debug` tests of
  every type, among them what a session returns (`tests::frames`);
  `tests::frames` (the keys are gone after a violation, after a Close in
  either direction and after the stream closed).

### S35. A failure tells the peer nothing but that the stream closed

- Mechanism: the handshake functions return a message to send or an error,
  never both. `AuthenticatedSession::receive` returns an error and no
  frame. The protocol has no error message, and Close has an empty body
  and is not sent after a violation. What went wrong is a value for local
  use that carries no data from the peer; the caller closes the stream.
- Protocol v1: extended to the fetch and to the initiator's log. A fetch
  request that matches no credential, a handshake message that fails a
  check and a page that is invalid are each answered by the close of the
  stream and nothing else (PROTOCOL.md sections 4.5, 17.2 and 18.2). The
  one thing the responder sends before it has admitted an initiator is the
  pages of section 4.8, which S79 states.
- Lab model (design evidence, not product tests):
  `tests/hybrid_transcript.rs`
  (`every_changed_byte_fails_at_its_own_message`); the same close after
  the same work in the probe of S79.
- Product tests: `monolith-session::v1`
  (`a_message_1_for_another_identity_or_other_keys_fails`,
  `every_part_of_message_1_is_authenticated`,
  `handshake_messages_of_another_handshake_or_sent_back_are_refused`),
  `v1::product::stream`
  (`a_request_under_the_retired_card_is_answered_with_the_current_credential`:
  a request under a card that is not answered is read as the start of a
  message 1), `v1::product::contacts`
  (`peers_that_are_not_contacts_see_the_same_bytes_whatever_the_reason`);
  `monolith-core` `tests/link.rs`
  (`reaching_the_onion_service_does_not_authenticate_another_identity`).
  Every error of `link::dial` and `link::answer` ends the stream through
  one `within`, which writes nothing on a failure.
- Tests: T-ORACLE-4, `tests::handshake` and `tests::frames` (every failure
  returns an error and nothing to write), fuzz targets `handshake_responder`
  and `session_frames`.

### S37. A session ends at its limits, and nothing changes the limits

- Mechanism: `AuthenticatedSession` counts frames and ciphertext bytes in
  each direction and knows when it was established. `send` refuses every
  message but Close once the age, frame or byte limit is reached, and
  always leaves room for one Close. `receive` treats a frame beyond the
  frame or byte limit as a violation, and a frame that arrives once
  `SESSION_CLOSE_GRACE` has passed after the age limit as well. A file
  transfer extends the age limit only while it is active, and only if it
  was active before the limit was reached. The limits are constants of the protocol: a product build has
  no function that sets them. There is no rekey and no way to reset a
  counter; a new session is a new handshake.
- Tests: T-LIMIT (`tests::frames` with reduced limits, the property test
  that a session never sends more than its limits), fuzz target
  `session_frames` with the age limit of the protocol (from the limit on
  nothing but Close is sent, and a frame after the grace is a violation).

## Platform

### S25. Tails persistence is opt-in and explicit

- Mechanism: on Tails the default state mode is `Ephemeral`. A persistent
  vault is created only by a user command that names a location, and only
  inside the Persistent Storage mount. Monolith writes nothing to disk in
  ephemeral mode. The desktop client (P6-16) offers a profile only at
  `/home/amnesia/Persistent/monolith`, shown before it is created, while
  the Persistent Storage is mounted, refuses any other path, keeps its
  settings there or nowhere, and says for the whole of a session that
  saves nothing that it saves nothing.
- Tests: T-PLAT-TAILS (filesystem diff after an ephemeral session);
  `places::tests` in the desktop.

### S31. Critical state changes are atomic

- Mechanism: the vault is replaced by write-to-temporary, fsync, rename,
  fsync-directory, and created under another name and linked into place.
  The authority keys are never modified in place; every write produces a
  complete new file that carries them, with the whole installation in it.
  The contact store applies a change in memory under the lock of the
  contact and stamps it with a generation; whatever grants on the basis of
  the change (message 3, a returned link, the success of a user command)
  waits until that generation is in the vault, and a failed write fails
  the installation closed. A new invitation capability is listed, put
  into a card and admits requests only once its generation is durable,
  also when its creation was cancelled; so is a new local identity
  listed, and the successor card of a rotation shown. A crash loses only
  changes nothing has used.
  The write is a job on the blocking pool that puts the vault back and
  publishes its outcome however the waiting task ends, so a cancelled
  wait loses neither the vault nor the lock of its directory, and the
  snapshot it writes is one cut through each identity (keys, rotation
  and the progress made for it, settings, active set, contact store),
  never an operation half done, and never the progress of one rotation
  with another. When the write fails, the job itself withdraws
  every session, whether or not a waiter is left; when changes came after
  its snapshot, it writes again before it publishes its outcome (up to
  four writes while a waiter is left, which then starts the next write
  itself if changes are left; on until nothing is left when nobody waits),
  so a change is written also when its waiter was cancelled or nothing
  waits for it while the installation is open, and the job holds
  nothing once its outcome is out (a wait that looks as it ends starts
  no write for what it wrote). A
  waiter cancelled in the instant the job decides leaves its change to the
  next write. A later write that fails does not take back what an earlier
  one made durable, and a wait reads the failure before what is durable,
  so it reports a generation the failing job wrote as durable; a failure
  is recorded before the vault is back, so no write follows it, and
  every session is withdrawn before any waiter learns the outcome. An installation closed while changes are still
  being written keeps the lock of its directory until that write ends.
  What an admission records without a session following (a refused dial,
  an answer or a dial without a slot) is made durable before the refusal
  is returned.
- Protocol v1: extended. A log, a credential, a conflict mark, fetched
  keys and the progress of a fetch are durable before they are used
  (PROTOCOL.md sections 16.3, 17.4 and 18.4). A rotation is one durable
  write of the event, the new authority keys, the credential and the new
  kit, made before any of them answers, dials, is sent or is handed out
  (section 16.4), so a rotation and its new kit are durable before the new
  keys are used.
- Product tests, each stopped at every step of its writes under every
  crash outcome: `monolith-core` `tests/store.rs`
  (`rotating_with_the_kit_is_atomic`, `abandoning_is_atomic`,
  `taking_a_rotation_from_the_pages_of_a_dial_is_atomic`,
  `taking_an_abandonment_from_a_fetch_is_atomic`,
  `beginning_a_change_of_keys_is_atomic`), `monolith-storage`
  `kits::tests::a_crash_at_any_step_of_a_write_leaves_the_kits_before_or_after_it`;
  that what the pages proved is durable when the handshake ends on them,
  `tests/lifecycle.rs`
  (`a_second_history_marks_the_contact_in_conflict_for_good_and_ends_its_sessions`);
  mutation faults V25 and V26.
- Tests: T-CRASH (`vault::tests`: a write or a creation stopped at every
  step leaves the old or the new vault, with every combination of what a
  crash keeps; `tests/store.rs`: every critical change stopped at every
  step of its write), `tests/store.rs`
  (`a_restart_reproduces_the_durable_state_exactly`), `persist::tests`
  (a cancelled wait, a failed write, many waiters on many threads),
  `contacts::tests` (snapshots taken while operations run at the bounds),
  `tests/credentials.rs`
  (`a_failed_write_withdraws_every_session_even_when_nobody_waits`),
  `tests/invitations.rs`
  (`an_invitation_is_handed_out_only_once_it_is_durable`),
  `requests::tests`, `tests/credentials.rs` (`what_a_refused_dial_...`
  and the three tests after it: what a refusal recorded survives a
  restart), `persist::tests`
  (`a_change_is_written_though_its_waiter_was_cancelled_during_a_write`),
  `identity::tests` (a snapshot taken while one rotation ends and the
  next begins, at a hook between its reads; rotations, marks and
  snapshots on several threads), `contacts::tests`
  (`the_progress_of_a_rotation_counts_only_for_that_rotation`),
  `tests/credentials.rs` (`the_progress_of_one_rotation_...`,
  `the_progress_of_a_rotation_survives_...`), `persist::tests`
  (`a_wait_sees_what_a_failing_job_made_durable`,
  `a_wait_finds_the_vault_back_once_its_outcome_is_out`), mutation faults
  CS13 to CS15, CS35, CS36, CS45, CS51, CS55, CS64, CS65, CS68 to CS72,
  CS77 to CS80, CS114, CS115 and CS123.

### S32. No hidden network traffic

- Mechanism: Monolith has no update check, telemetry, crash reporting or
  time synchronization. The only traffic it causes is peer sessions and the
  Tor control and SOCKS exchanges needed for them. Since Phase 5 a contact
  is dialed only while it has queued messages, no Ping is sent to keep a
  session alive (one is sent only to probe a duplicate session), and a
  session with nothing to carry is closed after `SESSION_LINGER`
  (`adr/0009-session-manager.md`). Protocol v1: unchanged. The fetch
  (PROTOCOL.md section 18.4) happens only as part of a dial that the user
  caused, and an answer to a fetch is made only to a request.
- Tests: ban list in `deny.toml`; T-NET-1 for a dial and for the CLI
  without Tor. T-NET-1 has no idle step: the idle run of
  `docs/TEST_PLAN.md` section 11 (no traffic besides Tor's own) has no
  test yet. `tests/runtime.rs` in the core checks that a runtime dials
  nobody without a queued message and closes an idle session (mutation
  fault MR25).

## Monolith Protocol v1

The invariants that Monolith Protocol v1 adds. None exists in the classical
baseline. The mechanism of each is the sections of `docs/PROTOCOL.md` that
realize it; the code of Stages 2 and 3 of `docs/IMPLEMENTATION_PLAN.md`
implements them. A test named from `research/pq-lab` runs the lab model of
the design and shows that the design has the property; it is not a test of
the product. Each entry names the product tests.

### S73. No path accepts a key, a card, a credential, a key event or a session on one family alone

- Rationale: the guarantees of the protocol hold if either family of
  primitives holds, the classical (X25519, Ed25519) or the post-quantum
  (ML-KEM, ML-DSA). A path that accepted on one family would give the
  guarantee of that family alone.
- Mechanism: every signature is a composite signature that is valid only
  if both components verify; there is no mode that checks one (PROTOCOL.md
  section 10.5). A key event and a credential carry one (sections 16.1 and
  11.5), and the commitment to the rotation keys covers the whole composite
  public key. A transport key is a pair, an X25519 and an ML-KEM-1024 key,
  each of which must be valid (sections 10.2 and 10.3), and the transport
  commitment of a card and of a credential covers both (section 11.1). A
  session is authenticated by both families: message 2 proves both
  transport secret keys of the responder, and the initiator's keys are
  proven by message 3 (X25519) and by the first frame after message 4
  (ML-KEM), so the responder admits nothing before both (section 4.9).
  The types hold that order: after message 4 the responder has an
  `UnconfirmedPeer`, which can neither send nor say who the initiator
  claims to be; the first frame that opens gives a `ClaimedPeer`, which
  cannot send either; its `follow` gives an `InboundLog`, which reads
  every page; only `InboundLog::authenticate`, with the head of the
  initiator's log, gives an `InboundPeer`; and only its `admit` gives the
  `AuthenticatedSession`, the one value that holds the cipher states with
  the peer's credential.
- Residual: the composite is unforgeable if either component is, and no
  more (RFC 10073); ML-DSA-65 is category 3 where ML-KEM-1024 is category
  5.
- Tests: lab model (design evidence, not product tests): `tests/hybrid.rs`
  (`a_composite_signature_needs_both_components_from_the_same_keys`,
  `a_component_made_outside_the_composite_does_not_verify_inside_it`),
  `tests/composite.rs`
  (`the_composite_matches_the_test_vector_of_rfc_10073`),
  `tests/matrix.rs`
  (`hybrid_xk_with_a_hybrid_card_needs_both_families_of_each_kind`,
  `a_classical_card_is_the_weak_link_of_a_hybrid_handshake`,
  `every_construction_holds_when_nothing_is_broken_and_falls_when_everything_is`),
  and the ProVerif model of the handshake
  (`research/pq-lab/formal/RESULTS.md`): with X25519 broken and with
  ML-KEM broken the secrecy of the initiator's identity and both
  correspondences hold, and with both broken ProVerif finds the expected
  attack. The model leaves out signatures, the log and the fetch. Product
  tests: `with_x25519_broken_an_impersonator_of_the_initiator_is_never_confirmed`,
  `confirmed_keys_are_not_an_authenticated_identity` and
  `only_the_initiator_s_first_frame_of_this_session_confirms` of
  `monolith-session::v1`, with the `compile_fail` examples of the two
  responder states; for signatures, `a_malformed_ml_dsa_half_in_a_composite_is_refused`
  and `an_ed25519_r_of_small_order_or_not_canonical_is_refused` of
  `monolith-identity::v1`. In the product: `monolith-core` `tests/link.rs`
  (`a_tor_stream_carries_an_authenticated_exchange_both_ways`), the
  `compile_fail` examples of `AuthenticatedSession` and `UnconfirmedPeer`;
  mutation fault V23.

### S74. No identifier or digest covers signature bytes

- Rationale: RFC 10073 claims existential unforgeability and not strong
  unforgeability: a second valid signature over the same message may
  exist. A digest that covered a signature would let one event or
  credential have two identifiers.
- Mechanism: the digest of a key event is taken over its signed bytes,
  never over its signature (PROTOCOL.md section 16.1), so the identity,
  the digest that the next event names and the digests that cards and kits
  name do not depend on a signature. The protocol identifies nothing by
  the bytes of a signature, never compares signatures, and computes every
  digest over signed bytes (section 10.5). A held event is checked by its
  signature, not by its digest alone (section 17.2, rule 3).
- Tests: lab model: `tests/hybrid.rs`
  (`the_digest_of_an_event_does_not_depend_on_its_signature`,
  `a_responder_that_holds_the_whole_log_still_verifies_every_page`: an
  event whose signature was spoiled keeps its digest and is caught only by
  the verification), `tests/protocol_vectors.rs`
  (`the_events_form_a_valid_log_that_the_kits_rotate_and_abandon`).
  Product tests: `monolith-identity::v1::log`
  (`a_page_of_held_events_changes_nothing_and_is_verified_all_the_same`,
  `an_event_alone_shows_its_identity_and_its_signature`),
  `monolith-identity::v1` (`an_event_changed_after_signing_is_refused`),
  `monolith-protocol::v1::credentials`
  (`credentials_are_equal_if_they_state_the_same`).

### S75. The fetch answers only a holder of the card, and its answer is sealed under a key that no other answer uses

- Rationale: the fetch hands out an identity's log and credential, which
  are not secret from its contacts and must not be a service to anyone who
  has only an onion address; and no key and nonce pair may seal two
  plaintexts.
- Mechanism: a request carries a tag under a key derived from the identity
  and the transport commitment of the card (PROTOCOL.md section 18.1); the
  responder checks the tag in constant time under each credential it
  accepts for fetching, and answers nothing and closes if none matches, so
  a request without the card is not told apart from a broken one (section
  18.2). Each answer is sealed under a key derived from the card
  commitments, the request and a fresh 16-byte salt, with the request as
  associated data, so no two answers share a key. What the responder
  answers depends only on the request and on its own log and credentials.
  The initiator checks the length of an answer before it reads the rest,
  and checks the log and the credential against the card before it stores
  anything (sections 18.4 and 11.6): a stream redirected to another
  service gives an answer that fails. A responder answers at most 8
  requests on a stream (section 18.3). This is not access control: whoever
  holds the card can fetch (section 4.6).
- Tests: lab model: `tests/hybrid.rs`
  (`the_fetch_answers_only_a_holder_of_the_card`,
  `every_answer_is_sealed_under_its_own_key`,
  `an_endpoint_that_is_not_the_identity_cannot_answer_for_it`,
  `a_retired_credential_still_fetches_until_it_is_dropped`,
  `a_server_that_rolls_back_is_refused`), `tests/protocol_vectors.rs`
  (`the_fetch_request_and_answer_reproduce_and_open`). The cost of
  refusing an invalid fetch request is 2.6 microseconds, median of 201
  runs (`research/pq-lab/results/bench-hybrid-windows.md`). Product tests:
  `monolith-session::v1` (`the_recorded_fetch_reproduces_and_opens`,
  `a_request_under_another_credential_or_altered_is_refused`,
  `an_answer_opens_only_for_its_request_and_its_credential`,
  `the_length_of_an_answer_is_checked_before_it_is_read`),
  `v1::product::stream` (every test there, among them
  `an_answer_with_the_log_of_another_identity_is_refused`,
  `a_stream_gives_eight_answers_and_then_reads_message_1` and
  `an_answer_that_is_changed_replayed_or_made_under_another_card_is_refused`);
  `monolith-protocol::v1::contact`
  (`a_first_fetch_is_judged_against_the_card`,
  `a_fetch_for_an_imported_card_must_reach_the_key_state_it_names`);
  `monolith-core` `tests/lifecycle.rs`
  (`a_contact_learns_an_abandonment_from_a_fetch`),
  `dialplan::tests::keys_a_handshake_did_not_prove_are_fetched_again`;
  fuzz target `v1_fetch`; mutation faults V21 (a second check), V22 and
  V24.

### S76. A contact in conflict trusts nothing of the identity until the user decides, and no later log clears it

- Rationale: two valid histories of one identity show that one key state
  signed both. No later event can tell which history the owner meant, so
  no automatic choice is safe.
- Mechanism: a valid event that differs from the held one at a sequence
  number marks the record in conflict; every session of the identity is
  withdrawn (S49), the identity opens no session, no credential of it is
  taken and no page is taken, and the user is shown both events
  (PROTOCOL.md sections 16.3 and 17.2). The initiator does not dial a
  contact in conflict (section 4.4), a credential of such a record is
  refused (section 11.6, rule 1), and a responder sends the pages of
  section 4.8 only if the record is not in conflict. The mark is durable
  (S31), stored in one write with the event that set it, which is the
  evidence the user is shown beside the held one, and no log clears it:
  the user may only delete the record. The mark is set only by an event
  that names the held event before it, carries the keys that event
  committed to and verifies with them; an event that fails its checks
  never sets it, whatever else its page holds (section 17.2). The events
  prove the duplicity whoever brings them, so the mark is set whatever the
  standing of the peer that brought them (section 4.7).
- Residual: first seen decides, and two contacts may hold different
  histories (`IDENTITY_LIFECYCLE.md` section 7). Whoever holds a copy of a
  used kit sheet can sign a second event at the state it made; contacts
  past that state mark the conflict, and contacts behind it may follow
  the second history (PROTOCOL.md section 16.5; accepted by the owner,
  ADR 0019, R1). Authority keys sign no such event (S82).
- Tests: lab model: `tests/hybrid.rs`
  (`two_histories_of_one_identity_are_duplicity_and_stay_so`,
  `a_history_that_parted_earlier_is_found_by_asking_back`,
  `a_second_history_below_the_head_is_proven_by_the_held_event_before_it`,
  `a_page_of_another_identity_or_a_forged_event_is_refused`,
  `a_gap_a_reordering_or_another_identity_breaks_the_chain`). Product
  tests: `monolith-identity::v1::log`
  (`a_second_history_is_found_at_any_depth`,
  `evidence_is_checked_against_the_log_it_stands_beside`,
  `an_abandonment_beside_a_held_rotation_is_a_second_history`),
  `monolith-protocol::v1::follow`
  (`a_second_history_is_found_and_every_page_still_read`,
  `a_fetch_finds_where_two_histories_parted`),
  `monolith-protocol::v1::contact`
  (`a_second_history_marks_the_record_for_good`,
  `evidence_is_marked_only_where_it_proves_something`),
  `monolith-session::v1::product`
  (`handshake::a_second_history_in_the_pages_is_a_finding_and_no_session`,
  `stream::a_fetch_that_meets_a_second_history_is_evidence_and_no_log`);
  `monolith-core` `tests/lifecycle.rs`
  (`a_second_history_marks_the_contact_in_conflict_for_good_and_ends_its_sessions`),
  `dialplan::tests::a_record_that_opens_no_session_plans_nothing`;
  since Stage 4, what a front end can do of such a record:
  `tests/lifecycle_front_end.rs`
  (`a_contact_in_conflict_shows_the_two_events_and_can_only_be_removed`),
  `monolith-ui-model` `tests/lifecycle.rs`
  (`nothing_is_sent_where_the_core_keeps_a_contact_or_an_identity_closed`),
  `monolith-ui` `tests/views.rs`
  (`a_contact_in_conflict_is_said_in_words_and_offers_no_way_to_ignore_it`);
  mutation faults V3 and V25.

### S77. A device never signs a key event at a sequence number it has seen signed

- Rationale: a device restored from an old backup that rotated again with
  a used kit would sign a second history of its own identity, which every
  contact would take for duplicity.
- Mechanism: a device signs an event only at the sequence number that
  follows the head it holds, and never at one at which it has seen an
  event signed (PROTOCOL.md section 16.4). A device restored from a backup
  rotates only under the necessary conditions of section 19.3 (no second
  history shown, the kit matching the furthest head a contact showed, or
  the backup's head when none did, the user's confirmation that the kit is
  the last one); it need not have reached a contact. A head counts only if
  a contact of the backup admitted a session the device opened with the
  backup's credential, or a contact sent the pages of section 4.8. The
  device shows its rotation to a contact that section 19.3 calls pending
  only at a check of that contact, made after it dialed every pending
  contact once; a contact stops being pending only as section 19.3 says,
  and one the user stopped waiting for is reached without a check. A check
  that shows a later event makes the device drop everything it signed
  since the restore if no peer was shown any of it, and otherwise show
  nothing more to the pending contacts. A kit that names an event it holds
  that is not the head is a used kit and is refused
  (`IDENTITY_LIFECYCLE.md` sections 6.2 and 6.3). A device that marked
  itself as restoring, or that dialed a pending contact, takes those pages
  only as the first frames from the responder (section 4.8).
- Residual: the invariant is about events the device has seen. The
  furthest head its contacts showed is a lower bound of the identity's
  head, and a rotation made before any contact showed one rests on the
  backup's head and the user's word. If a later event exists, the device's
  rotation is a second event at that sequence number. It is dropped if a
  check shows the later event before any peer was shown anything signed
  since the restore. Otherwise the pending contacts are shown nothing
  more, and the user is told; a contact that sees both through another
  device, or that was added after the rotation while it held the later
  event, marks the identity in conflict (S76). The contacts the user
  stopped waiting for, and one deleted or blocked as the last pending
  contact and added again, are shown the rotation without a check, and
  mark the identity in conflict if they hold the later event. A device
  with no backup holds no key that a contact accepts and cannot recover
  the identity (`IDENTITY_LIFECYCLE.md` section 6.2).
- Tests: lab model: `tests/hybrid.rs`
  (`a_device_restored_from_an_old_backup_must_not_rotate_with_a_used_kit`,
  `a_stolen_device_is_recovered_from_the_kit_and_the_thief_is_left_behind`),
  `tests/protocol_vectors.rs`
  (`the_kits_name_their_events_and_give_the_committed_keys`). Product
  tests: `monolith-core`
  `identity::tests::a_device_shown_a_second_history_of_itself_signs_no_event_there`,
  `tests/lifecycle.rs`
  (`a_restored_identity_learns_its_head_from_a_contact_and_rotates_with_the_last_kit`,
  `a_sheet_that_does_not_name_the_head_signs_nothing`),
  `monolith-protocol::v1::session`
  (`a_restoring_identity_takes_pages_only_as_the_first_frames`); mutation
  faults V9, V11, V12, V13, V16 and V17.

### S78. Every received ML-KEM key passes the FIPS 203 checks before it is used or stored

- Rationale: a key that is not reduced decodes to another key than it
  encodes, and a sender may choose it to make two parties disagree or to
  attack the encapsulation.
- Mechanism: an encapsulation key is 1568 bytes and passes the modulus
  check of FIPS 203 section 7.2, and a ciphertext is 1568 bytes
  (PROTOCOL.md section 10.3). The rule applies to the ML-KEM transport key
  in a credential and in message 3, and to the ephemeral ML-KEM keys in
  messages 1 and 2; a key that fails is refused before it is used or
  stored. A credential is decoded with that check before section 11.6
  looks at it (section 11.5, rule 4). Decapsulation uses implicit
  rejection and nothing branches on the validity of a ciphertext. A side
  keeps the seed of each of its own ML-KEM key pairs and never loads a
  decapsulation key from anywhere else.
- Tests: lab model: `tests/vectors.rs`
  (`ml_kem_1024_matches_wycheproof_and_the_fips_203_input_checks`: the
  ML-KEM-1024 vectors of Wycheproof and the CCTV keys that are not
  reduced), `tests/clatter_vectors.rs`
  (`the_hybrid_xk_gives_the_bytes_of_clatter`). Product tests:
  `ml_kem_1024_keys_of_the_cctv_list_fail_the_modulus_check`,
  `invalid_ephemeral_keys_are_refused` and
  `invalid_static_keys_in_message_3_are_refused` of
  `monolith-session::v1`.

### S79. Before the initiator is authenticated, nothing the responder sends depends on what it holds of the initiator, and every event the initiator sends is verified, held or not

- Rationale: a responder that answered differently for an identity it
  knows would tell anyone who holds a card, which is not a secret, whether
  the responder knows that identity and at which state, and that is
  contact information.
- Mechanism: message 4 is empty, and the initiator's log is sent in pages
  from the inception whatever the responder holds, a function of the
  initiator's own log alone (PROTOCOL.md sections 4.2 and 4.7). The
  responder reads every page, their number fixed by the first page's
  count, and verifies every event, the held ones included, before it
  checks the credential. Before the credential verifies it sends nothing
  but the end of the connection and changes nothing it holds but a
  conflict mark (S76) or the abandonment of an identity it holds, both
  proven by the events alone (section 16.4); after an abandonment it ends
  the connection as on any failure. It never dials the endpoint of message 3 (S8). A
  prober sees the same close after the same work whether the responder
  knows the identity or not. What a fetch answers depends only on the
  request and the responder's own log (section 18.2). In the engine,
  message 4 is written by the step that reads message 3, before the caller
  learns anything about the initiator, and the states up to the
  authentication have no method that sends. The engine shows the claimed
  identity once the first frame has opened, because the caller needs it
  to take the pages; `InboundLog` then reads every page and verifies
  every event, whatever the record of the identity holds, before
  `authenticate` looks at the credential.
- Residual: two exceptions, stated in PROTOCOL.md. First, section 4.8: a
  responder sends the events that follow the initiator's pages, then
  Close, to a peer that proved the transport keys of a credential of the
  identity under a key state the responder holds other than the head,
  after every page agreed with what it holds and the credential verified
  with the keys of that state, and only if the record is not in conflict
  and not abandoned; it admits nothing and stores nothing. What it shows,
  and nothing more, is that it holds a record of the identity that is
  neither in conflict nor abandoned, and its count of the identity's log
  with the events after the peer's last one. The peer is a holder of the
  transport keys of a past credential of the identity, or of the
  authority keys of a past key state, with which it can sign one; with
  both signature families broken, anyone who holds the identity's log
  (`THREAT_MODEL.md` section 10.2, accepted by the owner, ADR 0018
  decision 2).
  Second, section 4.7: for a log longer than 64 events whose events before
  the last 64 the responder does not hold, the responder reads every page,
  ends the connection and keeps nothing, and the initiator learns by the
  timing of that close whether the responder holds the early part of its
  log; it applies to initiators with a log of more than 64 events
  (`THREAT_MODEL.md` section 10.2).
- Tests: lab model: `tests/hybrid.rs`
  (`what_the_initiator_sends_does_not_depend_on_what_the_responder_holds`,
  `a_responder_that_holds_the_whole_log_still_verifies_every_page`,
  `the_responder_takes_the_initiator_log_from_its_pages`). Measured in the
  lab (`research/pq-lab/results/bench-hybrid-windows.md`, median of 201
  runs): a page of 8 events costs 2820 microseconds verified from nothing
  and 2776 offered to a contact that holds it. The two exceptions have no
  lab test. Product tests: the `compile_fail` examples of
  `ResponderUnconfirmed` and `ResponderConfirmed`, and
  `an_initiator_behind_its_own_log_gets_pages_and_no_session` for what the
  engine does of the first exception; `monolith-protocol::v1::follow`
  (`pages_that_are_not_taken_are_verified_all_the_same`,
  `a_device_on_another_branch_gets_no_answer_behind_the_log`),
  `monolith-session::v1::product::handshake`
  (`a_record_that_changes_while_the_pages_arrive_decides_at_the_admission`,
  `an_initiator_behind_its_log_gets_its_events_and_then_close`,
  `only_an_initiator_behind_its_own_log_gets_that_answer`), the
  `compile_fail` examples of `UnconfirmedPeer`,
  `v1::product::contacts::peers_that_are_not_contacts_see_the_same_bytes_whatever_the_reason`;
  mutation fault V7.

### S80. The device holds rotation keys only between the making of a kit and its confirmation or refusal, and no backup holds them

- Rationale: the rotation keys are what a rotation, a recovery and an
  abandonment need; whoever holds them can take the identity over, so
  they must not stay on the device or in anything copied from it.
- Mechanism: the rotation keys are derived from the secret of the
  recovery kit (PROTOCOL.md section 19.1) and live, after the user has
  confirmed the kit, in the kit alone (section 10.6). The device keeps
  them from the making of a kit until the user confirms or refuses it, and
  a rotation stores the new kit only until that confirmation (section
  16.4). A backup never holds them (`IDENTITY_LIFECYCLE.md` section 5.2).
  A kit is used only to rotate or to abandon, and only against the
  commitment of the head the device holds (section 19.3).
- Residual: before the kit is confirmed the device holds the rotation
  keys; a user who declines the kit has an identity that can never
  rotate. A used sheet holds rotation keys that sign no credential but can
  sign a second event at the state it made (S82).
- Tests: lab model: `tests/hybrid.rs`
  (`the_device_erases_the_rotation_keys_once_the_kit_is_confirmed`,
  `a_rotation_reveals_the_kit_and_never_makes_its_keys_authority_keys`,
  `without_a_kit_the_identity_cannot_rotate_recover_or_be_abandoned`,
  `the_kit_gives_the_committed_keys_and_its_forms_catch_typing_errors`).
  Product tests: `monolith-core` `tests/store.rs`
  (`a_copy_of_the_vault_holds_no_rotation_keys`,
  `rotating_with_the_kit_is_atomic`), `tests/lifecycle.rs`
  (`a_rotation_with_the_kit_moves_the_head_and_reissues_the_credential_under_it`),
  `monolith-storage` `kits::tests`
  (`kits_are_written_read_and_removed`,
  `a_kit_file_opens_under_its_key_only_and_unchanged`,
  `an_identity_has_the_kit_of_its_head_and_the_kit_of_its_rotation_and_no_more`);
  since Stage 4, the front ends: `monolith-core`
  `tests/lifecycle_front_end.rs`
  (`a_new_identity_shows_its_sheet_until_the_user_types_it_back`,
  `a_declined_sheet_is_erased_and_never_shown_again`,
  `a_backup_restores_a_restoring_profile_that_recovers_with_the_last_sheet`),
  `monolith-ui-model` `tests/lifecycle.rs`
  (`the_sheet_is_read_once_asked_and_forgotten_once_checked`);
  mutation faults V15 and V26.

### S81. Every event a contact takes is verified from the inception of its own copy of the log, and no state is taken on trust

- Rationale: a checkpoint or a trusted summary of a log would let whoever
  supplies it choose the state of the identity.
- Mechanism: a side that holds nothing of an identity takes only a page
  that starts at the inception, whose digest is the identity it expects,
  and verifies it event by event (PROTOCOL.md sections 16.2 and 17.2). An
  event at a held sequence number is verified too (rule 3). A valid
  signature alone never puts an event in the history: an event is in it
  only when it was verified in the chain from the inception, or when its
  digest is the held digest at its sequence number (section 17.2). A page
  that answers a request must be the whole page asked for (section 17.1),
  so a sender cannot stall a side with pages that add nothing:
  `LogPage::decode` takes the place the page was sent (`PagePlace`) and
  refuses any other shape, and no page can be decoded without one. A page
  is taken whole, in one durable write, or not at all. The verifier
  needs a state of fixed size, 2088 bytes, and no event is taken without
  it; what a connection bounds is the work, 8 events a page, 64 before
  admission and 64 on a confirmed session (section 17.4), not the length of the log, and nothing of the
  log is skipped. What a side kept as progress of a fetch is what it
  verified. A credential under a head the side has not reached is refused
  (section 11.6).
- Tests: lab model: `tests/hybrid.rs`
  (`a_log_verifies_from_its_inception_and_the_identity_is_its_digest`,
  `a_gap_a_reordering_or_another_identity_breaks_the_chain`,
  `a_page_of_another_identity_or_a_forged_event_is_refused`,
  `a_log_has_no_length_bound_and_is_followed_across_connections`,
  `an_answer_must_be_the_whole_page_asked_for`,
  `a_credential_under_a_head_the_contact_has_not_reached_is_refused`),
  `tests/protocol_vectors.rs`
  (`the_events_form_a_valid_log_that_the_kits_rotate_and_abandon`,
  `the_pages_hold_the_logs`). Following 64 events in one connection costs
  19641 microseconds, 57 of them verified, median of 201 runs
  (`research/pq-lab/results/bench-hybrid-windows.md`). Product tests:
  `a_log_with_a_gap_or_an_event_of_another_identity_is_refused` of
  `monolith-identity::v1`; `a_page_asked_for_holds_every_event_it_can`,
  `the_pages_of_the_initiator_are_its_last_64_events_once_each` and the
  other tests of page shapes of `monolith-protocol::v1`;
  `an_answer_holds_the_page_its_request_asks_for` of
  `monolith-session::v1`. What a contact takes and stores:
  `monolith-protocol::v1::contact`
  (`progress_of_a_fetch_is_kept_before_the_card_is_reached`,
  `a_stored_record_is_checked_as_a_whole`),
  `monolith-session::v1::product::stream`
  (`verified_progress_survives_a_stream_that_breaks_off`),
  `monolith-storage::v1`
  (`every_log_and_credential_is_verified_when_it_is_read`); `monolith-core`
  `tests/lifecycle.rs` (`a_contact_follows_a_rotation_from_the_pages_of_a_dial`),
  `tests/store.rs` (`taking_a_rotation_from_the_pages_of_a_dial_is_atomic`).

### S82. Authority keys and rotation keys are kept apart

- Rationale: if the keys that sign credentials also signed key events, a
  thief of the device or of a backup could make a second history of the
  identity, and a used kit would sign credentials of the state it made
  (PROTOCOL.md section 21, P15; ADR 0019).
- Mechanism: authority keys come from the operating system's random
  source, never from a kit, and sign the credentials of their key state;
  those of the inception also sign the inception, the one event an
  authority key signs (PROTOCOL.md section 16.1). Rotation keys are
  derived from a kit (section 19.1) and sign one event, the one that
  leaves the state that committed to them and reveals them; they never
  sign a credential. Every verifier refuses an event whose rotation keys
  share a component with the authority keys of the state they leave or
  are committed to again, whose new authority keys share a component
  with the rotation keys or with the authority keys of the state left,
  or whose authority keys are the keys it commits to, the inception
  included (section 16.2). No proof of possession of new authority keys
  is asked: a credential names its identity and key state, so naming
  keys one does not hold gains nothing (ADR 0019).
- Residual: the checks see the event and the state it leaves; reuse of
  keys further back in the log is the controller's to avoid, and keys
  from the random source and fresh kits avoid it. A copy of a used kit
  sheet still signs a second event at the state it made (S76; ADR 0019,
  R1).
- Tests: lab model: `tests/hybrid.rs`
  (`the_authority_keys_of_a_state_sign_no_event_but_a_used_kit_signs_a_second_one`,
  `a_rotation_reveals_the_kit_and_never_makes_its_keys_authority_keys`,
  `a_thief_of_the_current_keys_cannot_rotate`), `tests/p15.rs` (option A
  beside option C, point by point, and the checks of the keys kept
  apart), `tests/protocol_vectors.rs`
  (`the_events_form_a_valid_log_that_the_kits_rotate_and_abandon`,
  `the_credentials_and_cards_verify_with_their_logs`). Product tests:
  `keys_that_share_one_component_are_refused`,
  `a_rotation_that_breaks_a_rule_is_refused` and
  `an_inception_that_commits_to_nothing_is_refused` of
  `monolith-identity::v1`; the fuzz target `v1_key_event` signs events
  that break these rules.
