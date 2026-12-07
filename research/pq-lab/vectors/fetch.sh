#!/bin/sh
# Downloads the independent test vectors that tests/vectors.rs checks, at
# the commits they were taken from, and verifies their SHA-256.
#
#   Wycheproof (C2SP): https://github.com/C2SP/wycheproof
#   CCTV (C2SP):       https://github.com/C2SP/CCTV
#   RFC 10073:         https://www.rfc-editor.org/rfc/rfc10073.txt
#                      (Appendix E, read by tests/composite.rs)
set -eu
cd "$(dirname "$0")"
wy=https://raw.githubusercontent.com/C2SP/wycheproof/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1
cctv=https://raw.githubusercontent.com/C2SP/CCTV/b88c4b206254ac543df240097e0f1fcc6a664821
for f in x25519_test.json ed25519_test.json chacha20_poly1305_test.json \
    mlkem_1024_test.json mlkem_1024_encaps_test.json mlkem_1024_keygen_seed_test.json \
    mldsa_65_verify_test.json mldsa_65_sign_seed_test.json \
    mldsa_87_verify_test.json mldsa_87_sign_seed_test.json; do
    curl -fsSL -o "$f" "$wy/$f"
done
curl -fsSL -o cctv_mlkem1024_modulus.txt.gz "$cctv/ML-KEM/modulus/ML-KEM-1024.txt.gz"
curl -fsSL -o rfc10073.txt https://www.rfc-editor.org/rfc/rfc10073.txt
sha256sum -c SHA256SUMS
