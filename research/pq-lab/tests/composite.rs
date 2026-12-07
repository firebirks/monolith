//! The composite signature of the model (`src/hybrid.rs`) against the test
//! vector of RFC 10073 Appendix E for `id-MLDSA65-Ed25519-SHA512`. The RFC
//! text is downloaded and checksummed by `vectors/fetch.sh`; this test
//! reads the JSON of the appendix out of it.
//!
//! The ML-DSA component of RFC 10073 is hedged, so a signature made here
//! cannot equal the RFC's; it must verify under the RFC's public key. The
//! Ed25519 component is deterministic and must equal the RFC's byte for
//! byte.

use pq_lab::hybrid::{Authority, AuthorityPublic, COMPOSITE_SIG_LEN, composite_verify};
use serde_json::Value;

const TC_ID: &str = "id-MLDSA65-Ed25519-SHA512";

/// The JSON object of Appendix E: the lines from its first `{` to the next
/// unindented heading, without page headers, footers and blank lines.
fn appendix_e() -> Value {
    let path = format!("{}/vectors/rfc10073.txt", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|_| panic!("{path} missing: run vectors/fetch.sh"));
    let lines: Vec<&str> = text.lines().collect();
    let start = lines
        .iter()
        .position(|l| l.starts_with("Appendix E.  Test Vectors"))
        .expect("Appendix E");
    let begin = (start..lines.len())
        .find(|&i| lines[i].trim() == "{")
        .expect("the JSON object");
    let mut joined = String::new();
    for l in &lines[begin..] {
        let s = l.replace('\u{c}', "");
        if s.starts_with("RFC 10073 ") || s.contains("[Page ") || s.trim().is_empty() {
            continue;
        }
        let mut chars = s.chars();
        if matches!((chars.next(), chars.next()), (Some(a), Some(b)) if a.is_ascii_uppercase() && b.is_ascii_lowercase())
        {
            break;
        }
        joined.push_str(s.trim());
    }
    // Cut at the end of the top-level object.
    let (mut depth, mut in_str, mut end) = (0, false, None);
    for (i, c) in joined.char_indices() {
        match c {
            '"' => in_str = !in_str,
            '{' if !in_str => depth += 1,
            '}' if !in_str => {
                depth -= 1;
                if depth == 0 {
                    end = Some(i + 1);
                    break;
                }
            }
            _ => {}
        }
    }
    serde_json::from_str(&joined[..end.expect("a closed object")]).unwrap()
}

fn b64(v: &Value) -> Vec<u8> {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0u32);
    for c in v.as_str().unwrap().bytes().filter(|&c| c != b'=') {
        let x = A.iter().position(|&a| a == c).expect("base64") as u32;
        acc = (acc << 6) | x;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

#[test]
fn the_composite_matches_the_test_vector_of_rfc_10073() {
    let doc = appendix_e();
    let (m, ctx) = (b64(&doc["m"]), b64(&doc["ctx"]));
    let case = doc["tests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["tcId"] == TC_ID)
        .expect("the test case of the pair");
    let (pk, sk, s, s_ctx) = (
        b64(&case["pk"]),
        b64(&case["sk"]),
        b64(&case["s"]),
        b64(&case["sWithContext"]),
    );
    assert_eq!(
        (pk.len(), sk.len(), s.len(), s_ctx.len()),
        (1984, 64, COMPOSITE_SIG_LEN, COMPOSITE_SIG_LEN)
    );
    let public = AuthorityPublic::decode(&pk).unwrap();

    // The private key in the RFC's format gives the RFC's public key.
    let authority = Authority::from_private(sk.as_slice().try_into().unwrap());
    assert_eq!(authority.public().encode(), pk);

    // The RFC's signatures verify, each with its own context only.
    assert!(composite_verify(&public, b"", &m, &s));
    assert!(composite_verify(&public, &ctx, &m, &s_ctx));
    assert!(!composite_verify(&public, &ctx, &m, &s));
    assert!(!composite_verify(&public, b"", &m, &s_ctx));
    assert!(!composite_verify(&public, b"", b"another message", &s));
    for i in [0, 1000, 3308, 3309, 3372] {
        let mut bad = s.clone();
        bad[i] ^= 1;
        assert!(!composite_verify(&public, b"", &m, &bad), "byte {i}");
    }

    // Signatures made here: the Ed25519 component equals the RFC's, and
    // the whole verifies under the RFC's public key.
    for (c, rfc) in [(&b""[..], &s), (&ctx[..], &s_ctx)] {
        let mine = authority.sign(c, &m);
        assert_eq!(mine[3309..], rfc[3309..], "Ed25519 is deterministic");
        assert_ne!(mine[..3309], rfc[..3309], "ML-DSA is hedged");
        assert!(composite_verify(&public, c, &m, &mine));
    }
}
