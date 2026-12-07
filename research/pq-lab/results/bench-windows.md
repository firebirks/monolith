# pq-lab measurements

Target: windows x86_64; processor: AMD64 Family 25 Model 68 Stepping 1, AuthenticAMD.

## Primitives (median microseconds, 2001 runs)

| Primitive | Key generation | Encapsulate / sign / DH | Decapsulate / verify |
| --- | ---: | ---: | ---: |
| X25519 | 16.7 | 48.2 | NaN |
| Ed25519 | 18.1 | 19.6 | 48.1 |
| ML-KEM-768 | 34.6 | 30.5 | 39.6 |
| ML-KEM-1024 | 57.5 | 46.6 | 59.8 |
| ML-DSA-44 (hedged) | 186.8 | 229.8 | 85.4 |
| ML-DSA-65 (hedged) | 268.0 | 409.4 | 240.4 |
| ML-DSA-87 (hedged) | 463.1 | 576.6 | 397.2 |

## Handshakes (301 runs each, median; message 3 carries a payload of the size of the initiator's card and what checks it, see `card_payload_len`; the responder's time includes verifying the card)

| Construction | Messages (bytes) | Total | Cells (498 / 488) | Initiator us | Responder us | Heap peak KiB |
| --- | --- | ---: | --- | ---: | ---: | ---: |
| XK, Ed25519 card (today) | 48 / 48 / 251 | 347 | 3 / 3 | 283 | 348 | 1.1 |
| XKhfs ML-KEM-768, Ed25519 card | 1248 / 1152 / 251 | 2651 | 7 / 7 | 409 | 429 | 10.4 |
| XKhfs ML-KEM-1024, Ed25519 card | 1632 / 1632 / 251 | 3515 | 9 / 9 | 482 | 456 | 14.0 |
| XKhfs ML-KEM-768, hybrid card ML-DSA-65 | 1248 / 1152 / 5545 | 7945 | 18 / 18 | 399 | 476 | 70.2 |
| pqXK ML-KEM-768, Ed25519 card | 2304 / 1120 / 1435 / 1120 | 5979 | 14 / 14 | 275 | 289 | 24.4 |
| pqXK ML-KEM-768, hybrid card ML-DSA-65 | 2304 / 1120 / 6697 / 1120 | 11241 | 25 / 25 | 284 | 544 | 82.2 |
| hybridXK ML-KEM-768, Ed25519 card | 2336 / 1152 / 1483 / 1120 | 6091 | 14 / 15 | 557 | 551 | 24.6 |
| hybridXK ML-KEM-768, hybrid card ML-DSA-65 | 2336 / 1152 / 6745 / 1120 | 11353 | 25 / 25 | 469 | 647 | 82.3 |
| hybridXK ML-KEM-1024, hybrid card ML-DSA-87 | 3200 / 1632 / 9087 / 1600 | 15519 | 34 / 34 | 722 | 1088 | 126.1 |
| hybridIK ML-KEM-768, hybrid card ML-DSA-65 | 9065 / 2256 | 11321 | 24 / 24 | 640 | 928 | 84.5 |

## Card layouts (one endpoint, with an invitation capability)

| Layout | Card bytes | Text chars | QR (text) L / M / Q | QR (binary) M | Fetched before first contact |
| --- | ---: | ---: | --- | --- | ---: |
| v1 today (Ed25519, X25519) | 187 | 310 | 9 / 10 / 13 | 10 | 0 |
| full: Ed25519+ML-DSA-44, X25519+MLKEM768 | 5104 | 8177 | none / none / none | none | 0 |
| full: Ed25519+ML-DSA-44, X25519+MLKEM1024 | 5488 | 8791 | none / none / none | none | 0 |
| full: Ed25519+ML-DSA-65, X25519+MLKEM768 | 6633 | 10623 | none / none / none | none | 0 |
| full: Ed25519+ML-DSA-65, X25519+MLKEM1024 | 7017 | 11238 | none / none / none | none | 0 |
| full: Ed25519+ML-DSA-87, X25519+MLKEM768 | 8591 | 13756 | none / none / none | none | 0 |
| full: Ed25519+ML-DSA-87, X25519+MLKEM1024 | 8975 | 14370 | none / none / none | none | 0 |
| commitment + Ed25519 signature (ML-DSA-44, MLKEM768) | 220 | 362 | 10 / 11 / 14 | 11 | 4916 |
| commitments only (ML-DSA-44, MLKEM768) | 124 | 209 | 7 / 8 / 10 | 8 | 5044 |
| commitment + Ed25519 signature (ML-DSA-65, MLKEM768) | 220 | 362 | 10 / 11 / 14 | 11 | 6445 |
| commitments only (ML-DSA-65, MLKEM768) | 124 | 209 | 7 / 8 / 10 | 8 | 6573 |
| commitment + Ed25519 signature (ML-DSA-87, MLKEM768) | 220 | 362 | 10 / 11 / 14 | 11 | 8403 |
| commitments only (ML-DSA-87, MLKEM768) | 124 | 209 | 7 / 8 / 10 | 8 | 8531 |

