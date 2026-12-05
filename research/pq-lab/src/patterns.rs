//! The handshake patterns under study, in the token language of `noise.rs`.
//!
//! In every pattern the initiator knows the responder's static keys from
//! its card before the first message, as in the product's XK.

use crate::noise::Pattern;
use crate::noise::PreKey::{ResponderS, ResponderSpq};
use crate::noise::Token::{E, E1, Ee, Ekem, Ekem1, Epq, Es, Psk, S, Se, Skem, SkemH, Spq, Ss};

/// Noise XK: the classical baseline.
///
///     <- s
///     ...
///     -> e, es
///     <- e, ee
///     -> s, se
pub const XK: Pattern = Pattern {
    name: "XK",
    pre: &[ResponderS],
    messages: &[&[E, Es], &[E, Ee], &[S, Se]],
};

/// Noise XK with the HFS modifier, tokens placed as `snow` 0.10.0 places
/// them (`apply_hfs_modifier`): `e1` after the DH of the first message,
/// `ekem1` after `ee`.
///
///     <- s
///     ...
///     -> e, es, e1
///     <- e, ee, ekem1
///     -> s, se
pub const XK_HFS: Pattern = Pattern {
    name: "XKhfs",
    pre: &[ResponderS],
    messages: &[&[E, Es, E1], &[E, Ee, Ekem1], &[S, Se]],
};

/// pqXK of PQNoise (KEM only), in the lab's tokens: `E1` is PQNoise's `e`,
/// `Ekem1` its `ekem`, `Spq` its `s`, `Skem` its `skem`.
///
///     <- s
///     ...
///     -> skem, e
///     <- ekem
///     -> s
///     <- skem
pub const PQ_XK: Pattern = Pattern {
    name: "pqXK",
    pre: &[ResponderSpq],
    messages: &[&[Skem, E1], &[Ekem1], &[Spq], &[Skem]],
};

/// The shape of the hybrid XK of the `clatter` crate (`noise_hybrid_xk`),
/// where `e` and `s` stand for an X25519 key and an ML-KEM key together.
/// The lab processes it with its own token rules, so its bytes are not
/// those of `clatter`.
///
///     <- s
///     ...
///     -> skem, e, es
///     <- ekem, e, ee
///     -> s, se
///     <- skem
pub const HYBRID_XK: Pattern = Pattern {
    name: "hybridXK",
    pre: &[ResponderS, ResponderSpq],
    messages: &[&[Skem, E, E1, Es], &[Ekem1, E, Ee], &[S, Spq, Se], &[Skem]],
};

/// A hybrid IK in the same manner: Noise IK (`-> e, es, s, ss` / `<- e, ee,
/// se`) with the KEM tokens of pqIK (`-> skem, e, s` / `<- ekem, skem`)
/// placed as the hybrid XK above places them. Two messages: the initiator's
/// card travels in the first, protected by the responder's static keys and
/// not by any ephemeral key, and the responder authenticates the initiator
/// when the initiator's first transport frame decrypts. This exact token
/// order is the lab's; it is not taken from a specification.
///
///     <- s
///     ...
///     -> skem, e, es, s, ss
///     <- ekem, skem, e, ee, se
pub const HYBRID_IK: Pattern = Pattern {
    name: "hybridIK",
    pre: &[ResponderS, ResponderSpq],
    messages: &[&[Skem, E, E1, Es, S, Spq, Ss], &[Ekem1, Skem, E, Ee, Se]],
};

/// Version 2 candidate: the hybrid XK of `clatter` 2.3.0 (`noise_hybrid_xk`),
/// token for token and with its token semantics (`Epq`, `Ekem`, `SkemH`):
/// `e` sends the X25519 key and then the ML-KEM key, both in clear.
///
///     <- s
///     ...
///     -> skem, e, es
///     <- ekem, e, ee
///     -> s, se
///     <- skem
pub const MONOLITH_HYBRID_XK: Pattern = Pattern {
    name: "hybridXK",
    pre: &[ResponderS, ResponderSpq],
    messages: &[
        &[SkemH, E, Epq, Es],
        &[Ekem, E, Epq, Ee],
        &[S, Spq, Se],
        &[SkemH],
    ],
};

/// The first-contact alternative that needs no key fetch: the hybrid XX of
/// `clatter` with a PSK at position 0, the PSK derived from the
/// responder's card so that only a holder of the card gets an answer.
///
///     -> psk, e
///     <- ekem, e, ee, s, es
///     -> skem, s, se
///     <- skem
pub const MONOLITH_HYBRID_XX_PSK0: Pattern = Pattern {
    name: "hybridXXpsk0",
    pre: &[],
    messages: &[
        &[Psk, E, Epq],
        &[Ekem, E, Epq, Ee, S, Spq, Es],
        &[SkemH, S, Spq, Se],
        &[SkemH],
    ],
};
