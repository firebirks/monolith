# pq-lab measurements of the version 2 candidate

Target: windows x86_64; processor: AMD64 Family 25 Model 68 Stepping 1, AuthenticAMD.

## Sizes (bytes)

| Item | Bytes | Text chars | QR version L / M / Q |
| --- | ---: | ---: | --- |
| card, no capability | 145 | 242 | 8 / 9 / 11 |
| card with a capability | 161 | 268 | 8 / 10 / 12 |
| key event | 7420 | | |
| credential | 6397 | | |
| bundle, 1 event(s) | 13819 | | |
| bundle, 2 event(s) | 21239 | | |
| bundle, 4 event(s) | 36079 | | |
| bundle, 8 event(s) | 65759 | | |
| bundle, 16 event(s) | 125119 | | |
| fetch request | 48 | | |
| fetch answer, 1 event | 13851 | | |

## Handshake messages (hybrid XK, ML-KEM-1024)

| Message 3 carries | Messages (bytes) | Total | Cells of 498 |
| --- | --- | ---: | ---: |
| the initiator's whole bundle (1 event) | 3184 / 3184 / 15467 / 1600 | 23435 | 50 |
| the initiator's compact card only | 3184 / 3184 / 1793 / 1600 | 9761 | 22 |

## CPU (median microseconds, 201 runs)

| Operation | us |
| --- | ---: |
| make a fetch request | 1 |
| answer a valid fetch request (seal the bundle) | 30 |
| refuse an invalid fetch request (two credentials served) | 3.9 |
| open and verify a fetched bundle, 1 event | 1388 |
| verify a bundle of 16 events | 11178 |
| reconnection: whole handshake, both sides, compact card in message 3 | 2085 |
| first contact: fetch answer opened and verified, then the handshake with the initiator's bundle verified | 4522 |
| responder: read a valid message 1 and write message 2 | 704 |
| responder: refuse a random message 1 of the right length | 250 |

## Memory

A responder handshake waiting for message 3 holds 15.3 KiB on the heap (100 held at once: 1530 KiB). The keys of the responder are shared in the product; here each state holds its own copy, so this is an upper bound.

