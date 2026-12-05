//! Compromise experiments: honest sessions, and attackers that use the
//! oracles of `oracle.rs` for the families an experiment declares broken.
//!
//! Every experiment runs real primitives. Only the hardness of the broken
//! families is replaced, by a lookup of the secret behind a public key.

use crate::card::{CardKind, Identity, LabCard, TransportCard, TransportKeys};
use crate::noise::{
    Handshake, Keys, NoiseError, Pattern, PreKey, Protocol, Role, SymmetricState, Token,
};
use crate::oracle::{self, Family};
use crate::prims::{DH_LEN, DhKeypair, KemAlg, KemKeypair, SigAlg, SigKeypair};

/// A construction: a protocol and the card that certifies its keys.
#[derive(Clone, Debug)]
pub struct Construction {
    /// Name in reports.
    pub label: &'static str,
    /// Handshake.
    pub protocol: Protocol,
    /// Card.
    pub card: CardKind,
}

impl Construction {
    /// The size of the payload of message 3 in the product's terms: the
    /// initiator's card, and for a hybrid identity what the responder needs
    /// to check it (the ML-DSA key and signature; the KEM key travels in
    /// its own token). A classical card with a static KEM key commits to
    /// it with 32 bytes.
    pub fn card_payload_len(&self) -> usize {
        match self.card {
            CardKind::Classic => 187 + if self.static_kem().is_some() { 32 } else { 0 },
            CardKind::Hybrid(sig) => 220 + sig.pk_len() + sig.sig_len(),
        }
    }

    /// The KEM of the static transport key, if the pattern has one.
    pub fn static_kem(&self) -> Option<KemAlg> {
        let uses = self.protocol.pattern.pre.contains(&PreKey::ResponderSpq)
            || self
                .protocol
                .pattern
                .messages
                .iter()
                .any(|m| m.contains(&Token::Spq));
        if uses { self.protocol.kem } else { None }
    }
}

/// A user: identity, transport keys and the card that binds them.
#[derive(Clone)]
pub struct Party {
    /// Identity keys.
    pub identity: Identity,
    /// Transport keys.
    pub transport: TransportKeys,
    /// The card.
    pub card: LabCard,
}

impl Party {
    /// A fresh party for `c`.
    pub fn new(c: &Construction) -> Self {
        let identity = Identity::generate(c.card);
        let transport = TransportKeys::generate(c.static_kem());
        let card = LabCard::issue(c.card, &identity, &TransportCard::from(&transport), 1);
        Self {
            identity,
            transport,
            card,
        }
    }
}

/// The prologue: a label and the responder's fingerprint, as the product
/// puts its label and the responder's identity key there.
fn prologue(responder: &LabCard) -> Vec<u8> {
    let mut p = b"LAB-SESSION-V2".to_vec();
    p.extend_from_slice(&responder.fingerprint());
    p
}

/// The pre-shared key of the patterns that have one: derived from the
/// responder's card, so that only a holder of the card can make a first
/// message the responder answers. Not a secret from anyone who holds the
/// card.
pub fn card_psk(responder: &LabCard) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::new()
        .chain_update(b"LAB-CARD-PSK-V2")
        .chain_update(responder.fingerprint())
        .finalize()
        .into()
}

fn initiator_keys(own: &TransportKeys, peer: &LabCard) -> Keys {
    Keys {
        s: Some(own.dh.clone()),
        spq: own.kem.clone(),
        rs: Some(peer.dh_pk),
        rspq: peer.kem_pk.clone(),
        psk: Some(card_psk(peer)),
    }
}

fn responder_keys(own: &TransportKeys, card: &LabCard) -> Keys {
    Keys {
        s: Some(own.dh.clone()),
        spq: own.kem.clone(),
        rs: None,
        rspq: None,
        psk: Some(card_psk(card)),
    }
}

/// The payload of each handshake message: the initiator's card goes with
/// the initiator's static keys (message 3 of XK, as in the product).
fn payload(pattern: &Pattern, index: usize, initiator: &LabCard) -> Vec<u8> {
    if index == pattern.card_message() {
        initiator.signed_bytes()
    } else {
        Vec::new()
    }
}

/// What the initiator checks about the responder: in a pattern where the
/// responder's static keys arrive in the handshake (no pre-message), they
/// must be the keys its card states, before anything else is sent.
pub fn initiator_checks_responder(protocol: &Protocol, hs: &Handshake, card: &LabCard) -> bool {
    if !protocol.pattern.pre.is_empty() {
        return true;
    }
    hs.remote_static() == Some(card.dh_pk) && hs.remote_static_pq() == card.kem_pk.as_deref()
}

/// What the responder checks about the initiator once the card arrives:
/// the card verifies, and its transport keys are those the handshake
/// authenticated.
fn responder_accepts(card: &LabCard, hs: &Handshake, protocol: &Protocol) -> bool {
    if !card.verify() {
        return false;
    }
    if protocol.pattern.uses_dh() && hs.remote_static() != Some(card.dh_pk) {
        return false;
    }
    if let Some(pq) = hs.remote_static_pq() {
        if card.kem_pk.as_deref() != Some(pq) {
            return false;
        }
    }
    true
}

/// A recorded session.
pub struct Transcript {
    /// The handshake messages in order.
    pub messages: Vec<Vec<u8>>,
    /// The handshake payloads in clear, for comparison.
    pub payloads: Vec<Vec<u8>>,
    /// One transport frame from each side: initiator first.
    pub frames: [Vec<u8>; 2],
}

/// The transport plaintexts of the recorded frames.
pub const FRAME_TEXT: [&[u8]; 2] = [b"hello from the initiator", b"hello from the responder"];

/// Runs an honest session between `initiator` (who holds `responder`'s
/// card) and `responder`. The responder carries the initiator's card in
/// the third message; the initiator's card must check out at the responder.
pub fn honest_session(
    c: &Construction,
    initiator: &Party,
    responder: &Party,
) -> Result<Transcript, NoiseError> {
    let pro = prologue(&responder.card);
    let mut i = Handshake::new(
        Role::Initiator,
        c.protocol.clone(),
        &pro,
        initiator_keys(&initiator.transport, &responder.card),
    )?;
    let mut r = Handshake::new(
        Role::Responder,
        c.protocol.clone(),
        &pro,
        responder_keys(&responder.transport, &responder.card),
    )?;
    let mut messages = Vec::new();
    let mut payloads = Vec::new();
    for index in 0..c.protocol.pattern.messages.len() {
        let p = payload(&c.protocol.pattern, index, &initiator.card);
        let (from, to) = if index % 2 == 0 {
            (&mut i, &mut r)
        } else {
            (&mut r, &mut i)
        };
        let m = from.write(&p)?;
        let got = to.read(&m)?;
        assert_eq!(got, p);
        if index == 1 {
            assert!(initiator_checks_responder(&c.protocol, &i, &responder.card));
        }
        messages.push(m);
        payloads.push(p);
    }
    assert!(responder_accepts(&initiator.card, &r, &c.protocol));
    let mut ti = i.into_transport()?;
    let mut tr = r.into_transport()?;
    let f0 = ti.send.encrypt_with_ad(&[], FRAME_TEXT[0]);
    let f1 = tr.send.encrypt_with_ad(&[], FRAME_TEXT[1]);
    assert_eq!(tr.recv.decrypt_with_ad(&[], &f0)?, FRAME_TEXT[0]);
    assert_eq!(ti.recv.decrypt_with_ad(&[], &f1)?, FRAME_TEXT[1]);
    Ok(Transcript {
        messages,
        payloads,
        frames: [f0, f1],
    })
}

// ------------------------------------------------------------- passive

/// What a passive observer recovered from a transcript.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Passive {
    /// For each handshake message, whether its payload was read.
    pub payloads: Vec<bool>,
    /// Whether the transport frames were read.
    pub frames: bool,
    /// The message that carries the initiator's card.
    pub card_message: usize,
}

impl Passive {
    /// Whether the initiator's card (its identity) was read.
    pub fn identity(&self) -> bool {
        self.payloads[self.card_message]
    }
}

#[derive(Default)]
struct Seen {
    e: [Option<[u8; DH_LEN]>; 2],
    s: [Option<[u8; DH_LEN]>; 2],
    e1: [Option<Vec<u8>>; 2],
    spq: [Option<Vec<u8>>; 2],
}

fn dh_by_oracle(a: Option<[u8; DH_LEN]>, b: Option<[u8; DH_LEN]>) -> Option<[u8; DH_LEN]> {
    let (a, b) = (a?, b?);
    for (mine, theirs) in [(a, b), (b, a)] {
        if let Some(secret) = oracle::recover(Family::X25519, &mine) {
            let secret: [u8; DH_LEN] = secret.try_into().ok()?;
            return DhKeypair::from_secret(secret).dh(&theirs).ok();
        }
    }
    None
}

fn decap_by_oracle(kem: KemAlg, public: Option<&Vec<u8>>, ct: &[u8]) -> Option<[u8; 32]> {
    let seed = oracle::recover(Family::MlKem, public?)?;
    KemKeypair::from_seed(kem, seed.try_into().ok()?)
        .decapsulate(ct)
        .ok()
}

fn take<'m>(rest: &mut &'m [u8], len: usize) -> Option<&'m [u8]> {
    if rest.len() < len {
        return None;
    }
    let (head, tail) = rest.split_at(len);
    *rest = tail;
    Some(head)
}

/// Replays a recorded session as an observer who knows both cards and can
/// ask the oracles. It stops at the first token it cannot follow.
pub fn observe(c: &Construction, responder: &LabCard, t: &Transcript) -> Passive {
    let pattern: &Pattern = &c.protocol.pattern;
    let mut ss = SymmetricState::new(&c.protocol.name());
    ss.mix_hash(&prologue(responder));
    let mut seen = Seen::default();
    for pre in pattern.pre {
        match pre {
            PreKey::ResponderS => {
                ss.mix_hash(&responder.dh_pk);
                seen.s[1] = Some(responder.dh_pk);
            }
            PreKey::ResponderSpq => {
                let pk = responder.kem_pk.clone().expect("a static KEM key");
                ss.mix_hash(&pk);
                seen.spq[1] = Some(pk);
            }
        }
    }
    let psk_pattern = pattern.messages.iter().any(|m| m.contains(&Token::Psk));
    let mut payloads = vec![false; pattern.messages.len()];
    let mut followed = true;
    'messages: for (index, message) in t.messages.iter().enumerate() {
        let sender = index % 2;
        let other = 1 - sender;
        let mut rest = message.as_slice();
        for &token in pattern.messages[index] {
            let step = (|| -> Option<()> {
                match token {
                    Token::E => {
                        let e: [u8; DH_LEN] = take(&mut rest, DH_LEN)?.try_into().ok()?;
                        ss.mix_hash(&e);
                        if psk_pattern {
                            ss.mix_key(&e);
                        }
                        seen.e[sender] = Some(e);
                    }
                    Token::Epq => {
                        let kem = c.protocol.kem?;
                        let pk = take(&mut rest, kem.pk_len())?.to_vec();
                        ss.mix_hash(&pk);
                        if psk_pattern {
                            ss.mix_key(&pk);
                        }
                        seen.e1[sender] = Some(pk);
                    }
                    Token::Ekem => {
                        let kem = c.protocol.kem?;
                        let ct = take(&mut rest, kem.ct_len())?.to_vec();
                        ss.mix_hash(&ct);
                        ss.mix_key(&decap_by_oracle(kem, seen.e1[other].as_ref(), &ct)?);
                    }
                    Token::SkemH => {
                        let kem = c.protocol.kem?;
                        let sealed = take(&mut rest, ss.sealed_len(kem.ct_len()))?;
                        let ct = ss.decrypt_and_hash(sealed).ok()?;
                        ss.mix_key_and_hash(&decap_by_oracle(kem, seen.spq[other].as_ref(), &ct)?);
                    }
                    Token::Psk => ss.mix_key_and_hash(&card_psk(responder)),
                    Token::S => {
                        let sealed = take(&mut rest, ss.sealed_len(DH_LEN))?;
                        let s = ss.decrypt_and_hash(sealed).ok()?;
                        seen.s[sender] = Some(s.try_into().ok()?);
                    }
                    Token::Ee => ss.mix_key(&dh_by_oracle(seen.e[0], seen.e[1])?),
                    Token::Es => ss.mix_key(&dh_by_oracle(seen.e[0], seen.s[1])?),
                    Token::Se => ss.mix_key(&dh_by_oracle(seen.s[0], seen.e[1])?),
                    Token::Ss => ss.mix_key(&dh_by_oracle(seen.s[0], seen.s[1])?),
                    Token::E1 | Token::Spq => {
                        let kem = c.protocol.kem?;
                        let sealed = take(&mut rest, ss.sealed_len(kem.pk_len()))?;
                        let pk = ss.decrypt_and_hash(sealed).ok()?;
                        if token == Token::E1 {
                            seen.e1[sender] = Some(pk);
                        } else {
                            seen.spq[sender] = Some(pk);
                        }
                    }
                    Token::Ekem1 | Token::Skem => {
                        let kem = c.protocol.kem?;
                        let sealed = take(&mut rest, ss.sealed_len(kem.ct_len()))?;
                        let ct = ss.decrypt_and_hash(sealed).ok()?;
                        let recipient = if token == Token::Ekem1 {
                            &seen.e1[other]
                        } else {
                            &seen.spq[other]
                        };
                        ss.mix_key(&decap_by_oracle(kem, recipient.as_ref(), &ct)?);
                    }
                }
                Some(())
            })();
            if step.is_none() {
                followed = false;
                break 'messages;
            }
        }
        match ss.decrypt_and_hash(rest) {
            Ok(p) if p == t.payloads[index] => payloads[index] = true,
            _ => {
                followed = false;
                break;
            }
        }
    }
    let frames = followed && {
        let (mut i2r, mut r2i) = ss.split();
        i2r.decrypt_with_ad(&[], &t.frames[0])
            .is_ok_and(|p| p == FRAME_TEXT[0])
            && r2i
                .decrypt_with_ad(&[], &t.frames[1])
                .is_ok_and(|p| p == FRAME_TEXT[1])
    };
    Passive {
        payloads,
        frames,
        card_message: pattern.card_message(),
    }
}

// -------------------------------------------------------------- active

/// The victim's transport keys as an attacker holds them: the secrets the
/// oracles give, and for the others the victim's genuine public key over a
/// secret of the attacker's own. The attacker presents the right public
/// keys everywhere; it fails only where a secret is used.
fn recovered_transport(card: &LabCard, kem: Option<KemAlg>) -> TransportKeys {
    let dh = oracle::recover(Family::X25519, &card.dh_pk)
        .and_then(|s| <[u8; DH_LEN]>::try_from(s).ok())
        .map(DhKeypair::from_secret)
        .unwrap_or_else(|| {
            let mut kp = DhKeypair::generate();
            kp.public = card.dh_pk;
            kp
        });
    let kem = match (kem, &card.kem_pk) {
        (Some(alg), Some(pk)) => Some(
            oracle::recover(Family::MlKem, pk)
                .and_then(|s| <[u8; 64]>::try_from(s).ok())
                .map(|seed| KemKeypair::from_seed(alg, seed))
                .unwrap_or_else(|| {
                    let mut kp = KemKeypair::generate(alg);
                    kp.public.clone_from(pk);
                    kp
                }),
        ),
        _ => None,
    };
    TransportKeys { dh, kem }
}

/// An attacker answers an honest initiator who dials the victim's card,
/// with whatever the oracles give for the victim's transport keys.
/// Success: the initiator completes the handshake and reads a frame of
/// the attacker.
pub fn impersonate_responder(c: &Construction, initiator: &Party, victim: &Party) -> (bool, bool) {
    let fake = recovered_transport(&victim.card, c.static_kem());
    let pro = prologue(&victim.card);
    let mut leaked = false;
    let mut run = || -> Result<bool, NoiseError> {
        let mut i = Handshake::new(
            Role::Initiator,
            c.protocol.clone(),
            &pro,
            initiator_keys(&initiator.transport, &victim.card),
        )?;
        let mut a = Handshake::new(
            Role::Responder,
            c.protocol.clone(),
            &pro,
            responder_keys(&fake, &victim.card),
        )?;
        for index in 0..c.protocol.pattern.messages.len() {
            let p = payload(&c.protocol.pattern, index, &initiator.card);
            if index % 2 == 0 {
                let got = a.read(&i.write(&p)?)?;
                if index == c.protocol.pattern.card_message()
                    && got == initiator.card.signed_bytes()
                {
                    leaked = true;
                }
            } else {
                i.read(&a.write(&p)?)?;
                if index == 1 && !initiator_checks_responder(&c.protocol, &i, &victim.card) {
                    return Ok(false);
                }
            }
        }
        let mut ti = i.into_transport()?;
        let mut ta = a.into_transport()?;
        let frame = ta.send.encrypt_with_ad(&[], b"attacker");
        Ok(ti.recv.decrypt_with_ad(&[], &frame).is_ok())
    };
    let accepted = run().unwrap_or(false);
    (accepted, leaked)
}

/// An attacker dials an honest responder in the name of the victim, with
/// the victim's genuine card and whatever the oracles give for its
/// transport keys. Success: the responder accepts the card and reads a
/// frame of the attacker (key confirmation, which the KEM patterns need).
pub fn impersonate_initiator(c: &Construction, victim: &Party, responder: &Party) -> bool {
    let fake = recovered_transport(&victim.card, c.static_kem());
    let pro = prologue(&responder.card);
    let run = || -> Result<bool, NoiseError> {
        let mut a = Handshake::new(
            Role::Initiator,
            c.protocol.clone(),
            &pro,
            initiator_keys(&fake, &responder.card),
        )?;
        let mut r = Handshake::new(
            Role::Responder,
            c.protocol.clone(),
            &pro,
            responder_keys(&responder.transport, &responder.card),
        )?;
        for index in 0..c.protocol.pattern.messages.len() {
            let p = payload(&c.protocol.pattern, index, &victim.card);
            if index % 2 == 0 {
                r.read(&a.write(&p)?)?;
            } else {
                a.read(&r.write(&p)?)?;
            }
        }
        if !responder_accepts(&victim.card, &r, &c.protocol) {
            return Ok(false);
        }
        let mut ta = a.into_transport()?;
        let mut tr = r.into_transport()?;
        let frame = ta.send.encrypt_with_ad(&[], b"attacker");
        Ok(tr.recv.decrypt_with_ad(&[], &frame).is_ok())
    };
    run().unwrap_or(false)
}

/// An attacker issues a card in the victim's identity for transport keys
/// of its own. Success: the card verifies.
pub fn forge_card(c: &Construction, victim: &Party) -> bool {
    let ed = oracle::recover(Family::Ed25519, &victim.card.ed_pk)
        .and_then(|s| <[u8; 32]>::try_from(s).ok())
        .map(|seed| SigKeypair::from_seed(SigAlg::Ed25519, seed));
    let pq = match c.card {
        CardKind::Classic => Some(None),
        CardKind::Hybrid(alg) => {
            oracle::recover(Family::MlDsa, victim.card.pq_pk.as_ref().expect("hybrid"))
                .and_then(|s| <[u8; 32]>::try_from(s).ok())
                .map(|seed| Some(SigKeypair::from_seed(alg, seed)))
        }
    };
    let (Some(ed), Some(pq)) = (ed, pq) else {
        // Without every secret the attacker can only sign with keys of its
        // own, under the victim's public keys.
        let mut forged = LabCard::issue(
            c.card,
            &Identity::generate(c.card),
            &TransportCard::from(&TransportKeys::generate(c.static_kem())),
            2,
        );
        forged.ed_pk.clone_from(&victim.card.ed_pk);
        forged.pq_pk.clone_from(&victim.card.pq_pk);
        return forged.verify();
    };
    let identity = Identity { ed, pq };
    let forged = LabCard::issue(
        c.card,
        &identity,
        &TransportCard::from(&TransportKeys::generate(c.static_kem())),
        2,
    );
    forged.ed_pk == victim.card.ed_pk && forged.pq_pk == victim.card.pq_pk && forged.verify()
}

// ------------------------------------------------------------- matrix

/// The outcome of one construction under one set of broken families.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// What a passive recorder reads.
    pub passive: Passive,
    /// Whether an active attacker passes as the responder.
    pub as_responder: bool,
    /// Whether an active attacker posing as the responder read the
    /// initiator's card (its identity), whether or not the handshake then
    /// completed.
    pub card_to_active: bool,
    /// Whether an active attacker passes as the initiator.
    pub as_initiator: bool,
    /// Whether an attacker forges a card in the victim's identity.
    pub forge: bool,
}

/// A scenario: the families broken, and whether the responder's static
/// transport keys were stolen after the recorded session.
#[derive(Clone, Debug)]
pub struct Scenario {
    /// Name in reports.
    pub name: &'static str,
    /// Families broken.
    pub broken: Vec<Family>,
    /// The responder's static keys stolen (key compromise, not a break).
    pub steal_responder: bool,
}

/// Runs every attack on `c` in scenario `s`. Fresh parties each time.
pub fn run(c: &Construction, s: &Scenario) -> Outcome {
    oracle::clear();
    let alice = Party::new(c);
    let bob = Party::new(c);
    let t = honest_session(c, &alice, &bob).expect("an honest session completes");
    if s.steal_responder {
        oracle::steal(&bob.card.dh_pk);
        if let Some(pk) = &bob.card.kem_pk {
            oracle::steal(pk);
        }
    }
    oracle::with_broken(&s.broken, || {
        let (as_responder, card_to_active) = impersonate_responder(c, &alice, &bob);
        Outcome {
            passive: observe(c, &bob.card, &t),
            as_responder,
            card_to_active,
            as_initiator: impersonate_initiator(c, &alice, &bob),
            forge: forge_card(c, &alice),
        }
    })
}

/// The constructions of the study.
pub fn constructions() -> Vec<Construction> {
    use crate::patterns::{
        HYBRID_IK, HYBRID_XK, MONOLITH_HYBRID_XK, MONOLITH_HYBRID_XX_PSK0, PQ_XK, XK, XK_HFS,
    };
    let p = |pattern: Pattern, kem: Option<KemAlg>| Protocol { pattern, kem };
    vec![
        Construction {
            label: "XK, Ed25519 card (classical baseline)",
            protocol: p(XK, None),
            card: CardKind::Classic,
        },
        Construction {
            label: "XKhfs ML-KEM-768, Ed25519 card",
            protocol: p(XK_HFS, Some(KemAlg::MlKem768)),
            card: CardKind::Classic,
        },
        Construction {
            label: "XKhfs ML-KEM-1024, Ed25519 card",
            protocol: p(XK_HFS, Some(KemAlg::MlKem1024)),
            card: CardKind::Classic,
        },
        Construction {
            label: "XKhfs ML-KEM-768, hybrid card ML-DSA-65",
            protocol: p(XK_HFS, Some(KemAlg::MlKem768)),
            card: CardKind::Hybrid(SigAlg::MlDsa65),
        },
        Construction {
            label: "pqXK ML-KEM-768, Ed25519 card",
            protocol: p(PQ_XK, Some(KemAlg::MlKem768)),
            card: CardKind::Classic,
        },
        Construction {
            label: "pqXK ML-KEM-768, hybrid card ML-DSA-65",
            protocol: p(PQ_XK, Some(KemAlg::MlKem768)),
            card: CardKind::Hybrid(SigAlg::MlDsa65),
        },
        Construction {
            label: "hybridXK ML-KEM-768, Ed25519 card",
            protocol: p(HYBRID_XK, Some(KemAlg::MlKem768)),
            card: CardKind::Classic,
        },
        Construction {
            label: "hybridXK ML-KEM-768, hybrid card ML-DSA-65",
            protocol: p(HYBRID_XK, Some(KemAlg::MlKem768)),
            card: CardKind::Hybrid(SigAlg::MlDsa65),
        },
        Construction {
            label: "hybridXK ML-KEM-1024, hybrid card ML-DSA-87",
            protocol: p(HYBRID_XK, Some(KemAlg::MlKem1024)),
            card: CardKind::Hybrid(SigAlg::MlDsa87),
        },
        Construction {
            label: "hybridIK ML-KEM-768, hybrid card ML-DSA-65",
            protocol: p(HYBRID_IK, Some(KemAlg::MlKem768)),
            card: CardKind::Hybrid(SigAlg::MlDsa65),
        },
        Construction {
            label: "Protocol v1 hybridXK ML-KEM-1024, hybrid card ML-DSA-65",
            protocol: p(MONOLITH_HYBRID_XK, Some(KemAlg::MlKem1024)),
            card: CardKind::Hybrid(SigAlg::MlDsa65),
        },
        Construction {
            label: "Protocol v1 alternative hybridXXpsk0 ML-KEM-1024, hybrid card ML-DSA-65",
            protocol: p(MONOLITH_HYBRID_XX_PSK0, Some(KemAlg::MlKem1024)),
            card: CardKind::Hybrid(SigAlg::MlDsa65),
        },
    ]
}

/// The scenarios of the study.
pub fn scenarios() -> Vec<Scenario> {
    let mut all: Vec<Scenario> = families()
        .into_iter()
        .map(|(name, broken)| Scenario {
            name,
            broken,
            steal_responder: false,
        })
        .collect();
    all.push(Scenario {
        name: "K: responder keys stolen",
        broken: vec![],
        steal_responder: true,
    });
    all
}

fn families() -> Vec<(&'static str, Vec<Family>)> {
    vec![
        ("none broken", vec![]),
        ("A: X25519", vec![Family::X25519]),
        ("B: Ed25519", vec![Family::Ed25519]),
        ("C: X25519 + Ed25519", vec![Family::X25519, Family::Ed25519]),
        ("D: ML-KEM", vec![Family::MlKem]),
        ("E: ML-DSA", vec![Family::MlDsa]),
        ("D+E: ML-KEM + ML-DSA", vec![Family::MlKem, Family::MlDsa]),
        ("A+D: both KEM/DH", vec![Family::X25519, Family::MlKem]),
        ("B+E: both signatures", vec![Family::Ed25519, Family::MlDsa]),
        (
            "all four",
            vec![
                Family::X25519,
                Family::Ed25519,
                Family::MlKem,
                Family::MlDsa,
            ],
        ),
    ]
}
