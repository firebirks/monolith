# pq-lab measurements of Monolith Protocol v1 (hybrid)

Target: windows x86_64; processor: AMD64 Family 25 Model 68 Stepping 1, AuthenticAMD.

## Sizes (bytes)

| Item | Bytes | Text chars | QR version L / M / Q |
| --- | ---: | ---: | --- |
| card, no capability | 145 | 242 | 8 / 9 / 11 |
| card with a capability | 161 | 268 | 8 / 10 / 12 |
| recovery kit, QR code (binary) | 109 | | 6 / 7 / 9 |
| recovery kit, typed form | | 58 | 3 / 3 / 4 |
| composite public key (ML-DSA-65 + Ed25519) | 1984 | | |
| composite signature | 3373 | | |
| key event | 7446 | | |
| credential | 5079 | | |
| log page, 1 event(s) | 7456 | | |
| log page, 2 event(s) | 14902 | | |
| log page, 4 event(s) | 29794 | | |
| log page, 8 event(s) | 59578 | | |
| message 3 payload: card and credential | 5224 | | |
| fetch request | 56 | | |
| fetch answer, page of 1 event(s) and credential | 12567 | | |
| fetch answer, page of 8 event(s) and credential | 64689 | | |
| most one connection carries in pages: 64 events | 476624 | | |
| what a contact keeps of an identity: the state | 2088 | | |
| and for each event of its log: the event and its digest | 7478 | | |

## Handshake messages and the initiator's log (hybrid XK, ML-KEM-1024)

| Connection | Messages 1-4 / log frames (bytes) | Total | Cells of 498 |
| --- | --- | ---: | ---: |
| first contact, initiator's log of 1 event | 3184 / 3184 / 6872 / 1600 / 7472 | 22312 | 48 |
| reconnection, initiator's log of 1 event | 3184 / 3184 / 6872 / 1600 / 7472 | 22312 | 48 |
| first contact, initiator's log of 8 events | 3184 / 3184 / 6872 / 1600 / 59594 | 74434 | 152 |

## CPU (median microseconds, 201 runs)

CPU: the run before ADR 0019, kept. ADR 0019 adds 1984 bytes to what an
event signature covers (4095 signed bytes instead of 2111) and no
operation. A rerun on 2026-12-07, with another workload on this machine,
measured the single operations about 1.6 times slower, those ADR 0019
does not touch included (refusing a message 1: 175 against 112 us), and
the operations on pages as before (a page of 8 events: 2755 and 2538 us
against 2820; a connection of 64 events: 19867 against 19641).

| Operation | us |
| --- | ---: |
| composite sign (ML-DSA-65 + Ed25519) | 444 |
| composite verify | 184 |
| derive the rotation keys from a recovery kit | 329 |
| make a fetch request | 1 |
| answer a valid fetch request (seal a page of 1 event and the credential) | 11 |
| refuse an invalid fetch request (two credentials accepted) | 2.6 |
| open a fetch answer and verify its page of 1 event and credential | 561 |
| verify a page of 8 events (the most one page asks) | 2820 |
| offer a page of 8 events the contact already holds (every signature checked) | 2776 |
| follow a log for one connection: 64 events taken, 57 verified (the most one connection asks) | 19641 |
| reconnection: handshake, initiator's log of 1 known event and credential verified | 2087 |
| first contact: fetch answer opened and verified, handshake, initiator's page of 1 event and credential verified | 1753 |
| responder: read a valid message 1 and write message 2 | 304 |
| responder: refuse a random message 1 of the right length | 112 |

## Memory

A responder handshake waiting for message 3 holds 15.3 KiB on the heap (100 held at once: 1530 KiB). The keys of the responder are shared in the product; here each state holds its own copy, so this is an upper bound.

Following a log for one connection (64 events taken, 57 kept) peaks at 534 KiB on the heap above what was held before: the events kept, with their digests, and one page at a time.

