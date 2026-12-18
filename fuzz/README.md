# Fuzzing

A `cargo fuzz` project for the protocol core, the session layer, the Tor
adapter's parsers, the vault payload, the contact store, the message
store payload, the message state machine, and the presentation and state
of the desktop client. It is
not a member of the main workspace: it needs a nightly toolchain and has
its own lock file.

Every target calls the same sans-IO code the application uses; there is no
test-only parsing path. The targets of the handshake and the fetch, and
`session_frames`, run real hybrid handshakes and real encryption. So that
an input behaves the same way twice, they run the handshake with the
recorded randomness of `docs/vectors/handshake-v1.txt`. The functions that
allow this exist in `monolith-session` only when it is compiled with
`--cfg fuzzing`, which `cargo fuzz` sets, and in that crate's own tests.
Protocol v1 is the only protocol: there is no target for a classical
format.

## Targets

| Target | Input | Property |
| --- | --- | --- |
| `base32` | text | fails, or decodes to bytes that encode back to the same text |
| `message_body` | type selector, for a LogPage the sequence number it is due at, body | fails, or decodes to a message that encodes to the same bytes |
| `frame_plaintext` | state selector (with whether a page is due), mode, then a plaintext or the parts of one | fails, or yields a message type that may arrive in that state and a body that re-encode to the input; an undamaged frame is accepted exactly when its type may arrive and its length is one the state takes |
| `frame_stream` | state, piece size, mode, then a byte stream or records to build one from | fails, or yields payloads of legal length; never holds more than one frame; undamaged frames all come out again |
| `text_fields` | bytes | every validator accepts exactly what the rules of PROTOCOL.md section 9 accept, written out a second time in the target, and keeps accepted text byte for byte; save names are single safe path components |
| `session_sequence` | progress and direction, standing, events: messages carrying the credential of the handshake, a later one of the peer, one of another identity or one of the peer with other keys, and close, block, remove, stream closed, a LogRequest sent | no application data before confirmation; no backward transition; the session keeps the credential it was authenticated with; a request whose card does not state that credential, or an update of another identity, is always a violation; nothing is sent that `may_send` forbids; no session asks to restore the local log; identities that are not contacts look alike, a contact with a stale credential or a pending successor among them |
| `credential_sequence` | events: a handshake, an announcement on a session of chosen keys, a confirmation, a fetch, an import for an accepted or a requested contact, each with one of 72 credentials of the responder of the vectors under the head of its log | the invariants of the credentials hold and every state is one `Credentials::restore` accepts under that log; the active epoch never goes down; before each event the credential has the same relation whatever its source, and evaluating it changes nothing; the active keys change exactly on a promotion, and only by a proven authorized successor, a confirmed pending one or an import for a requested contact; a promotion retires the previous keys; only the very pending credential is confirmed; what changes nothing leaves the state as it was; an announcement on a session of other keys changes nothing |
| `contact_store` | operations of the user on three remote identities: import, confirm an endpoint for dialing, block, unblock, delete, mark verified, each with one of 80 cards of that identity | the store of a local identity returns and holds exactly what a model built on `HeldIdentity` alone returns and holds; a record held by a card holds no credential and no log; the endpoint dialed is always one the identity stated; the verification mark does not outlive its record |
| `vault_payload` | the plaintext payload of a vault | fails, or decodes to contents within every limit whose encoding, followed by the zero padding, is the input, and which decode again to the same contents |
| `message_store` | the plaintext payload of a message store | fails, or decodes to contents within every limit of `RESOURCE_LIMITS.md` section 5, in increasing order of identity, conversation and sequence, whose encoding with the zero padding is the input and decodes to the same contents; the state loaded from them encodes to the same contents, with the length it accounts for |
| `transfer_sequence` | four-byte operations on the transfers of two local identities with two contact records each, both ways: offers of the user and of the peer, the user's acceptances, rejections, cancellations and removals, the peer's acceptances, completions (right digest or not), rejections and cancellations, staged bytes, verified completions, failures, hours or days passing, contacts blocked or deleted, identities removed, restarts through the encoded store | every transfer listed belongs to its identity; statuses move only along the table of ADR 0013, each with its authority (received after an acceptance and a verified completion, completed after a completion with the staged digest, expired only after the offer timeout, and so on), written in the target; bytes within the size, all of them when received or completed; pending and active transfers and waiting offers within the limits of a contact; a removed transfer not listed again while its record lasts; a restart lists the same transfers with the same statuses |
| `transfer_store` | the plaintext payload of a transfer store | fails, or decodes to records that keep every rule of ADR 0014 (at most `MAX_TRANSFER_RECORDS`, each with the flags, reason, blob, digest and deadline its direction and state allow, no two with one key or one blob), whose encoding with the zero padding is the input and decodes to the same records |
| `message_sequence` | operations on two local identities with two contact records each: queue, queue naming another peer, receive, acknowledge, delete a conversation, remove an identity, restart through the encoded payload | the message state holds and returns exactly what a model written in the target holds and returns; the head of every queue is its oldest queued message; the encoding has the length the state accounts for; a delivered message never becomes queued again while its conversation lives |
| `session_frames` | piece size, then operations: send, deliver, deliver part of a frame, change a byte, drop, repeat, inject, close, block, remove the contact, lose the stream, withdraw, let time pass, expire at the next deadline | on two sessions connected by a hybrid handshake: a message is delivered only if the peer sent it, once and in order; nothing is delivered from a direction that was interfered with, or after the age limit and its grace; a violation occurs only there; from the age limit on nothing but Close is sent; every way of ending a session sends the same Close; a begun frame that does not complete within `FRAME_READ_TIMEOUT` of its first byte, or no complete frame for `IDLE_TIMEOUT`, ends the session without a Close, the age limit with one; a session that expired or failed stays over |
| `tor_control_reply` | piece size, then bytes from a control endpoint | the parser keeps every line, line count and reply size limit, an error is final, every reply has one status code and is never an event; each interpretation (PROTOCOLINFO, AUTHCHALLENGE, GETINFO, ADD_ONION) is consistent, and a private key appears only in the new-key form; 64 arbitrary key bytes never add a line to `ADD_ONION` |
| `socks_reply` | bytes from a SOCKS proxy after a CONNECT | a reply is complete exactly when its address type's bytes have arrived, never longer than `MAX_SOCKS_REPLY_LEN`; shorter prefixes are incomplete, not wrong; an error stays an error whatever follows |
| `ui_present` | selector byte (expand, preview limit, no local name), then text | no panic; no invisible or direction-changing character reaches the output as itself, only as its `<U+XXXX>` mark (the class is written out in the target from `PROTOCOL.md` section 9); a text of at most 16 characters comes out exactly as the rules say; an unexpanded message is a prefix of the expanded one, holds fewer lines than `MAX_RENDERED_MESSAGE_LINES` and is collapsed exactly when lines were left out; a preview is one line within its limit, is the line itself when nothing is cut and ends in an ellipsis when something is; `sendable` agrees with a second statement (not only white space, at most `MAX_MESSAGE_BYTES`); the name helpers return the local name or the fallback built from the first group of the fingerprint |
| `ui_model_sequence` | five-byte steps: user actions (select identity or conversation, dialogs, drafts, send), commands taken, answers to commands with any outcome built from small pools of handles of two identities, every kind of runtime event, stop, start | no panic; the identity shown is a listed one; a selected conversation belongs to its identity; every command taken carries the handles of one identity and a number above the one before; commands and notices stay within a constant times the steps; an answer to a number never issued, or already answered, changes nothing (everything the public accessors of the model show is equal before and after) |
| `v1_key_event` | the bytes of a Protocol v1 key event, or (shorter than 64 bytes) the recipe of one that the target builds and signs: state, kind, identity, sequence number, previous digest, authority keys, rotation keys, commitment, signer and context, each chosen from the responder's or wrong | an event built from a recipe is accepted exactly when section 16.2 says so, written a second time in the target over the choices; an accepted one gives the state it describes; arbitrary bytes: fails, or decodes to an event that encodes to the same bytes and whose signed bytes are its first 4073 bytes; it is accepted as an inception, or applied after the responder's inception or rotation, only if it is a genuine event of `docs/vectors/protocol-v1.txt` |
| `v1_log_page` | the place of a page, then its bytes, or the count, first sequence number and number of events of a page the target builds | a built page is taken exactly when its shape is the one section 17.1 fixes for the place, written a second time in the target; any other page fails, or decodes to 1 to 8 events in that shape that encode to the same bytes; its events verify as a log only if they are a prefix of a genuine log of the vectors |
| `v1_kit` | form selector, then a QR form, typed text, a QR form without its check bytes, which the target adds, or the secret of a kit | a QR form with right check bytes decodes exactly when its length and version are right; the typed text of a secret reads back under its identity and not under another; the QR form fails or decodes to a sheet that encodes to the same bytes; typed text fails or names a kit whose own typed text reads back to it; either matches the head of the responder's log only if it is the kit that log commits to |
| `v1_card` | form selector, then a binary card, its text, or a binary card without its check bytes, which the target adds | a card with right check bytes decodes exactly when section 11.2 says so, written a second time in the target, and states its bytes; any other fails, or decodes to a card that encodes to the same bytes (145 bytes, or 161 with a capability); text parses to a card whose canonical text parses to the same card |
| `v1_credential` | the bytes of a credential, or (shorter than 64 bytes) the recipe of one that the target builds and signs: the log, identity, key state, epoch, X25519 key, ML-KEM key, endpoint, signer and context, with keys that are not canonical, of small order, or the other curve form of the authority or endpoint key | a credential built from a recipe decodes and verifies exactly when sections 11.5 and 11.6 say so, written a second time in the target; arbitrary bytes: fails, or decodes to a credential that encodes to the same bytes; under the head of a party's log it verifies only if it is that party's genuine credential |
| `v1_fetch` | mode, then a request, an answer, the damage to the recorded answer, or a position and a page of up to 8 events that the target seals | a request is accepted only with the tag its nonce and position give; the length of an answer is checked before its bytes are read; an answer opens only if it is the recorded one; the recorded answer opens, and fails with any byte changed; a sealed page opens exactly when it is the page at the position asked for |
| `v1_handshake_responder` | mode, then messages 1 and 3 and the initiator's first frame, the damage to the recorded ones, or an arbitrary payload for a valid message 3 | the recorded messages complete the handshake with the recorded messages 2 and 4 and are confirmed by the recorded frame, and fail with any byte changed; an accepted payload, arbitrary ones included, has a card without a capability, of another identity than the responder's, that agrees with its credential field by field, and a credential that states the keys Noise received; the initiator is authenticated only with its genuine credential |
| `v1_handshake_initiator` | mode, then messages 2 and 4 or the damage to the recorded ones | message 3 is written only after a message 2 that Noise accepts, which only the recorded responder can make; the recorded messages complete the handshake with the recorded message 3 and handshake hash, and fail with any byte changed |

The property all of them share: for arbitrary input the code either rejects
it or produces a valid bounded value, without a panic, without an allocation
sized by the input, and without an unbounded loop.

The text a user imports as a contact or invitation card in the desktop
client (pasted, or read from a file) goes to the same parser as every other
card, so `v1_card` covers that boundary and the desktop has no target of
its own for it. The drawing code (egui) is not fuzzed.

`frame_plaintext` and `frame_stream` have a second input mode. Random
bytes almost never form a padded frame, so in that mode the target builds
valid input and then damages one byte if the input says so. The handshake
and fetch targets damage the recorded messages in the same way. The first
lines of each target file describe its input layout.

Four Protocol v1 targets build their input too: `v1_key_event` and
`v1_credential` from a recipe, which they sign with the keys of the
vectors, and `v1_card` and `v1_kit` by adding the check bytes. A mutated
event or credential never carries a valid signature, so without this the
rules that are checked with or after one were not reached.

## Seeds

`seeds/<target>/` holds valid inputs for each target: the events, pages,
kits, cards, credentials and fetch messages of the vectors, one body and
one frame of every message type, streams of frames, text samples, event
sequences for the session logic and the credentials, the recorded messages
of a handshake, and operation lists for the frame and store targets.
Without them the fuzzer cannot get past a signature check, a padding check
or an authentication tag.

The seeds are generated, not written by hand. Tests build them from
fixed values and fail if a committed seed is not what the current code
produces: `fuzz_seeds` in `monolith-protocol` for `base32`,
`message_body`, `frame_plaintext`, `frame_stream`, `text_fields`,
`session_sequence` and `credential_sequence`; `v1::seeds` in
`monolith-session` for the eight `v1_` targets, from the vectors of
`docs/vectors/`, and for `session_frames`; `fuzz_seeds` in `monolith-tor`
for the two Tor targets; `fuzz_seeds` in `monolith-storage` for
`vault_payload`, `message_store` and `transfer_store`; `fuzz_seeds` in
`monolith-core` for `contact_store`, `message_sequence` and
`transfer_sequence`; and `fuzz_seeds` in `monolith-ui-model` for
`ui_present` and `ui_model_sequence`. After a format change:

    MONOLITH_WRITE_FUZZ_SEEDS=1 cargo test -p monolith-protocol --test fuzz_seeds
    MONOLITH_WRITE_FUZZ_SEEDS=1 cargo test -p monolith-session v1::seeds
    MONOLITH_WRITE_FUZZ_SEEDS=1 cargo test -p monolith-tor --test fuzz_seeds
    MONOLITH_WRITE_FUZZ_SEEDS=1 cargo test -p monolith-storage --test fuzz_seeds
    MONOLITH_WRITE_FUZZ_SEEDS=1 cargo test -p monolith-core --test fuzz_seeds
    MONOLITH_WRITE_FUZZ_SEEDS=1 cargo test -p monolith-ui-model --test fuzz_seeds

The working corpus that a run produces goes to `corpus/<target>/`, which is
not committed.

## Running

    cargo install cargo-fuzz
    cd fuzz
    cargo +nightly fuzz run <target> corpus/<target> seeds/<target> -- -malloc_limit_mb=64 -timeout=5

The first directory is where new inputs are written; the second is read
only. Add `-max_total_time=<seconds>` for a bounded run. The allocation
limit is deliberately far below the default, so that an allocation sized by
input shows up as a failure.

On Windows the address sanitizer runtime that ships with the MSVC toolchain
(`clang_rt.asan_dynamic-x86_64.dll`) has to be on `PATH`.

To build the targets and run every committed seed once, without
instrumentation and without fuzzing, as CI does:

    bash tests/fuzz-seeds.sh

## Status

Stage 3 removed the classical protocol, and with it `contact_card` and
`contact_card_text` (whose boundary `v1_card` covers), `handshake_responder`
and `handshake_initiator` (`v1_handshake_responder` and
`v1_handshake_initiator`) and their fixtures, `session_fixtures.rs`
(`v1_fixtures.rs`). `message_body`, `frame_plaintext`, `frame_stream`,
`session_sequence`, `credential_sequence`, `contact_store` and
`session_frames` were written again for Protocol v1, and `vault_payload`
and `message_sequence` follow its identities. Twenty-six targets remain.
How each was run in Stage 3 is recorded in `docs/STAGE3_INTEGRATION.md`;
the runs of the paragraphs below were of the targets as they were then.

Stage 2.1 changed these targets on 2026-12-17: `v1_log_page` and `v1_fetch`
build pages of every shape, `v1_key_event` and `v1_credential` build and
sign their input from a recipe, `v1_card` and `v1_kit` add the check bytes,
and the two handshake targets follow the new types of the engine. Each ran
20 to 30 seconds from its seeds on Windows under the address sanitizer
without a failure (`v1_log_page` 65 thousand executions, `v1_fetch` 11
thousand, `v1_handshake_responder` 7.7 thousand, `v1_handshake_initiator` 6
thousand, `v1_key_event` 9 thousand, `v1_credential` 7 thousand, `v1_card`
1.7 million, `v1_kit` 83 thousand). One rule removed from each of the event,
credential and card checks was found by the seeds alone. These runs show
that the targets work. The 10 minutes per target below were run before the
change and have not been repeated.

Stage 2 of Protocol v1 added the eight `v1_` targets, for the decoders of
`monolith-identity::v1` and `monolith-protocol::v1` and for the handshake
engine and fetch of `monolith-session::v1`; `fuzz_targets/v1_fixtures.rs`
holds their fixtures, read from `docs/vectors/`. Each ran for 30 seconds
from its seeds on Windows under the address sanitizer on 2026-12-14
(`v1_key_event` 30 thousand executions, `v1_log_page` 49 thousand,
`v1_kit` 618 thousand, `v1_card` 1.6 million, `v1_credential` 30
thousand, `v1_fetch` 12 thousand, `v1_handshake_responder` 8 thousand,
`v1_handshake_initiator` 4 thousand), without a failure. After the
review of Stage 2 gave `v1_handshake_responder` a mode in which the
payload of message 3 is arbitrary, it and the two other changed targets
ran 30 seconds again (`v1_handshake_responder` 9.7 thousand executions,
`v1_fetch` 12.7 thousand, `v1_handshake_initiator` 4.9 thousand),
without a failure. Those runs showed that the targets work.

The time the plan's acceptance criterion for Stage 2 asks for was set by
the owner on 2026-12-14 at 10 minutes per target. On commit d80d7ca each
target ran 10 minutes from its seeds, one at a time, on Windows under the
address sanitizer, without a failure and without an artifact:

| Target | Executions | Corpus at the end |
| --- | ---: | ---: |
| `v1_key_event` | 806 041 | 93 |
| `v1_log_page` | 1 211 985 | 106 |
| `v1_kit` | 20 459 836 | 112 |
| `v1_card` | 65 499 142 | 128 |
| `v1_credential` | 1 044 113 | 120 |
| `v1_fetch` | 387 915 | 12 |
| `v1_handshake_responder` | 302 133 | 66 |
| `v1_handshake_initiator` | 180 297 | 54 |

The machine ran other work at the same time, which changes the number of
executions, not the outcome.

Before Stage 3 there were twenty-two targets of the classical protocol
(`fuzz_targets/session_fixtures.rs`, now removed, held fixtures they
shared); Phase 4 added `vault_payload` and
`contact_store` and extended `credential_sequence`, Phase 5 added
`message_store` and `message_sequence`, and Phase 6 `ui_present` and
`ui_model_sequence`. Phase 7 added none: `ui_present` now covers the
larger set of marks and `message_store` holds the decoder to the
ceilings of the store (`docs/DESIGN_QUESTIONS.md` P7-22). Phase 8
added `transfer_sequence` and `transfer_store`. The first run of
`ui_present` in the final verification of Phase 8 (on `f7f8d81`) failed
on a text starting with two NUL characters: `present.rs` has shown the
C0 and C1 controls and DEL as marks since `082e1d6`, and the list of the
target did not have them yet. The list now follows `PROTOCOL.md` section
9 for them too, and the seed `controls.bin` holds them. In that
verification the other twenty-one ran for 25 seconds each, and
`transfer_sequence`, `transfer_store`, `message_body`, `text_fields` and
`ui_model_sequence` for 600 seconds each (1.06, 77.5, 10.5, 30.9 and
2.19 million executions), without a failure; `ui_present`, on
`7d31573`, ran 25 and 600 seconds (0.94 million executions) without one
(`docs/DESIGN_QUESTIONS.md` 15.5). In the final
verification of Phase 7 (on `740b671`) each of the twenty ran for 26
seconds, and `ui_present`, `message_store`, `message_sequence`,
`session_sequence` and `ui_model_sequence` for 600 seconds each (1.1,
8.4, 0.09, 7.5 and 2.0 million executions), without a failure
(`docs/DESIGN_QUESTIONS.md` 14.3). In that of Phase 6 (on `68ac655`)
each of the twenty ran for 26 seconds, and `ui_present` and
`ui_model_sequence` for 600 seconds each (1.2 and 2.4 million
executions), without a failure (`docs/DESIGN_QUESTIONS.md` 13.3). In
that of Phase 5 (on `91bf22c`) each of the eighteen ran for 25 seconds,
and `message_store`, `message_sequence`, `vault_payload` and
`contact_store` for 600 seconds each, without a failure
(`docs/DESIGN_QUESTIONS.md` 12.8). During Phase 4 the three ran for 60
seconds each from their seeds; `contact_store` found a confirmation for
a blocked identity that was reported as the wrong card instead of not
found, fixed in `1897a71`. In the final verification of Phase 4 (on
`970316f`) each of the sixteen ran for 25 seconds, and
`credential_sequence`, `contact_store`, `vault_payload`,
`session_frames`, the two handshake targets and the two Tor parsers for
600 seconds each, without a failure (`docs/DESIGN_QUESTIONS.md` 11.6).
In that of Phase 3 (on `2f27dcb`) the fourteen targets of then ran for
25 seconds each and six of them for 900 seconds, without a failure
(`docs/DESIGN_QUESTIONS.md` 10.4). Before that, the targets were run
from their seeds for short smoke tests only, last for all of them at the
end of Phase 2. The eight targets of the protocol core make between 77
thousand and 12 million executions in that time. The three session
targets make between 4 thousand and 16 thousand, because every execution
runs a handshake under the address sanitizer. After they gained time and
records, `session_frames` and `handshake_responder` also ran for 150
seconds each (25 thousand and 94 thousand executions), without a
failure. That shows the targets work. It is not a fuzzing campaign.

Phase 6 added `ui_present` and `ui_model_sequence`. Each ran for 60
seconds from its seeds on Linux under the address sanitizer (about 105
thousand executions for `ui_present`, 225 thousand for `ui_model_sequence`
in the last run, after the fixes below). The first runs of `ui_present`
found three faults in `monolith-ui-model`, all fixed with a regression
test in `present.rs`: a preview cut at a space had no ellipsis, a preview
with only white space after its last word had one, and a text whose lines
end in carriage return and line feed was never collapsed, because the two
form one grapheme cluster that was not counted as a line.
`ui_model_sequence` found nothing in its runs. Before the final
verification of Phase 6 the other targets were not run again for it. That
shows the two targets work. It is not a fuzzing campaign.

Not done yet:

- Long runs with a kept corpus, and a scheduled job.
- Targets for code that does not exist yet: the vault header.

## Rules for targets

- A target calls the decoder the application uses.
- Stateful targets compare what a peer can observe across the cases that
  must look alike.
- A check that restates a rule is written independently of the code it
  checks.
- Every crash becomes a regression test in the crate that owns the code.
