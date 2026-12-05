//! Lab cards: identities, transport keys, the signatures that bind them, and
//! the sizes of candidate card layouts.
//!
//! The hybrid signature follows the shape of the composite ML-DSA of RFC
//! 10073: both components sign one message representative
//!
//!     M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)
//!
//! with the label also given as the ML-DSA context, and a card is valid
//! only if both components verify. It is a measurement stand-in, not an
//! implementation of the RFC (no OIDs, and the lab's Ed25519 prefixes the
//! context length).

use sha2::{Digest, Sha256, Sha512};

use crate::prims::{self, DhKeypair, KemAlg, KemKeypair, SigAlg, SigKeypair};

/// The composite prefix of RFC 10073.
const COMPOSITE_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";

/// How a card is signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardKind {
    /// Ed25519 alone, as the card of the classical baseline.
    Classic,
    /// Ed25519 and an ML-DSA parameter set, both required.
    Hybrid(SigAlg),
}

impl CardKind {
    fn label(self) -> &'static [u8] {
        match self {
            Self::Classic => b"LAB-CARD-ED25519",
            Self::Hybrid(SigAlg::MlDsa44) => b"LAB-CARD-MLDSA44-ED25519-SHA512",
            Self::Hybrid(SigAlg::MlDsa65) => b"LAB-CARD-MLDSA65-ED25519-SHA512",
            Self::Hybrid(_) => b"LAB-CARD-MLDSA87-ED25519-SHA512",
        }
    }
}

/// The long-term signing keys of an identity.
#[derive(Clone)]
pub struct Identity {
    /// Ed25519 key pair.
    pub ed: SigKeypair,
    /// ML-DSA key pair of a hybrid identity.
    pub pq: Option<SigKeypair>,
}

impl Identity {
    /// A fresh identity of `kind`.
    pub fn generate(kind: CardKind) -> Self {
        let pq = match kind {
            CardKind::Classic => None,
            CardKind::Hybrid(alg) => Some(SigKeypair::generate(alg)),
        };
        Self {
            ed: SigKeypair::generate(SigAlg::Ed25519),
            pq,
        }
    }
}

/// The transport keys a card certifies.
#[derive(Clone)]
pub struct TransportKeys {
    /// Static X25519 key pair.
    pub dh: DhKeypair,
    /// Static ML-KEM key pair, for patterns that authenticate with a KEM.
    pub kem: Option<KemKeypair>,
}

impl TransportKeys {
    /// Fresh transport keys.
    pub fn generate(kem: Option<KemAlg>) -> Self {
        Self {
            dh: DhKeypair::generate(),
            kem: kem.map(KemKeypair::generate),
        }
    }
}

/// A lab card.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LabCard {
    /// How it is signed.
    pub kind: CardKind,
    /// Ed25519 identity public key.
    pub ed_pk: Vec<u8>,
    /// ML-DSA identity public key, for a hybrid card.
    pub pq_pk: Option<Vec<u8>>,
    /// Static X25519 transport key.
    pub dh_pk: [u8; 32],
    /// Static ML-KEM transport key, if the suite has one.
    pub kem_pk: Option<Vec<u8>>,
    /// Epoch.
    pub epoch: u64,
    /// Ed25519 signature.
    pub sig_ed: Vec<u8>,
    /// ML-DSA signature, for a hybrid card.
    pub sig_pq: Option<Vec<u8>>,
}

fn put(out: &mut Vec<u8>, field: &[u8]) {
    out.extend_from_slice(&(field.len() as u32).to_be_bytes());
    out.extend_from_slice(field);
}

impl LabCard {
    /// The bytes the identity signs: a label, then every field with its
    /// length, so that no two cards share them.
    pub fn signed_bytes(&self) -> Vec<u8> {
        let mut out = b"LAB-CONTACT-CARD-V2".to_vec();
        put(&mut out, self.kind.label());
        put(&mut out, &self.ed_pk);
        put(&mut out, self.pq_pk.as_deref().unwrap_or(&[]));
        put(&mut out, &self.dh_pk);
        put(&mut out, self.kem_pk.as_deref().unwrap_or(&[]));
        put(&mut out, &self.epoch.to_be_bytes());
        out
    }

    fn representative(&self) -> Vec<u8> {
        let label = self.kind.label();
        let mut m = COMPOSITE_PREFIX.to_vec();
        m.extend_from_slice(label);
        m.push(0);
        m.extend_from_slice(&Sha512::digest(self.signed_bytes()));
        m
    }

    /// Issues a card with the identity's keys over `transport`.
    pub fn issue(
        kind: CardKind,
        identity: &Identity,
        transport: &TransportCard,
        epoch: u64,
    ) -> Self {
        let mut card = Self {
            kind,
            ed_pk: identity.ed.public.clone(),
            pq_pk: identity.pq.as_ref().map(|k| k.public.clone()),
            dh_pk: transport.dh_pk,
            kem_pk: transport.kem_pk.clone(),
            epoch,
            sig_ed: Vec::new(),
            sig_pq: None,
        };
        let m = card.representative();
        card.sig_ed = identity.ed.sign(b"", &m);
        card.sig_pq = identity.pq.as_ref().map(|k| k.sign(kind.label(), &m));
        card
    }

    /// Whether every signature the kind requires verifies.
    pub fn verify(&self) -> bool {
        let m = self.representative();
        if !prims::verify(SigAlg::Ed25519, &self.ed_pk, b"", &m, &self.sig_ed) {
            return false;
        }
        match self.kind {
            CardKind::Classic => self.pq_pk.is_none() && self.sig_pq.is_none(),
            CardKind::Hybrid(alg) => match (&self.pq_pk, &self.sig_pq) {
                (Some(pk), Some(sig)) => prims::verify(alg, pk, self.kind.label(), &m, sig),
                _ => false,
            },
        }
    }

    /// The fingerprint: every identity key and the kind, with a label.
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"LAB-FINGERPRINT-V2");
        h.update(self.kind.label());
        h.update(&self.ed_pk);
        if let Some(pk) = &self.pq_pk {
            h.update(pk);
        }
        h.finalize().into()
    }
}

/// The public transport keys a card states.
#[derive(Clone)]
pub struct TransportCard {
    /// Static X25519 key.
    pub dh_pk: [u8; 32],
    /// Static ML-KEM key.
    pub kem_pk: Option<Vec<u8>>,
}

impl From<&TransportKeys> for TransportCard {
    fn from(keys: &TransportKeys) -> Self {
        Self {
            dh_pk: keys.dh.public,
            kem_pk: keys.kem.as_ref().map(|k| k.public.clone()),
        }
    }
}

// ------------------------------------------------------------ card layouts

/// A candidate binary card layout, for size measurements.
#[derive(Clone, Debug)]
pub struct Layout {
    /// Name in reports.
    pub name: String,
    /// The fields and their sizes.
    pub fields: Vec<(&'static str, usize)>,
    /// What must be fetched before the first handshake, in bytes (0 if
    /// the card carries everything).
    pub bundle: usize,
}

impl Layout {
    /// Total card size in bytes.
    pub fn len(&self) -> usize {
        self.fields.iter().map(|(_, n)| n).sum()
    }

    /// Whether the layout has no fields.
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }
}

/// The card of the classical baseline, with an invitation capability.
pub fn layout_classical() -> Layout {
    Layout {
        name: "classical baseline (Ed25519, X25519)".into(),
        fields: vec![
            ("version", 1),
            ("identity Ed25519", 32),
            ("transport X25519", 32),
            ("epoch", 8),
            ("endpoint count", 1),
            ("onion key", 32),
            ("flags", 1),
            ("capability", 16),
            ("Ed25519 signature", 64),
        ],
        bundle: 0,
    }
}

/// Every key and both signatures on the card.
pub fn layout_full(sig: SigAlg, kem: KemAlg) -> Layout {
    Layout {
        name: format!("full: Ed25519+{}, X25519+{}", sig.name(), kem.name()),
        fields: vec![
            ("version", 1),
            ("suite", 1),
            ("identity Ed25519", 32),
            ("identity ML-DSA", sig.pk_len()),
            ("transport X25519", 32),
            ("transport ML-KEM", kem.pk_len()),
            ("epoch", 8),
            ("endpoint count", 1),
            ("onion key", 32),
            ("flags", 1),
            ("capability", 16),
            ("Ed25519 signature", 64),
            ("ML-DSA signature", sig.sig_len()),
        ],
        bundle: 0,
    }
}

/// The classical keys and the Ed25519 signature on the card, and a 32-byte
/// commitment to the post-quantum keys, which are fetched with the ML-DSA
/// signature before the first handshake.
pub fn layout_commit_signed(sig: SigAlg, kem: KemAlg) -> Layout {
    Layout {
        name: format!(
            "commitment + Ed25519 signature ({}, {})",
            sig.name(),
            kem.name()
        ),
        fields: vec![
            ("version", 1),
            ("suite", 1),
            ("identity Ed25519", 32),
            ("commitment to PQ keys", 32),
            ("transport X25519", 32),
            ("epoch", 8),
            ("endpoint count", 1),
            ("onion key", 32),
            ("flags", 1),
            ("capability", 16),
            ("Ed25519 signature", 64),
        ],
        bundle: sig.pk_len() + kem.pk_len() + sig.sig_len(),
    }
}

/// Only commitments and routing on the card: the identity commitment (the
/// fingerprint) and a commitment to the transport keys. Every key and both
/// signatures are fetched before the first handshake.
pub fn layout_commit_only(sig: SigAlg, kem: KemAlg) -> Layout {
    Layout {
        name: format!("commitments only ({}, {})", sig.name(), kem.name()),
        fields: vec![
            ("version", 1),
            ("suite", 1),
            ("identity commitment", 32),
            ("transport commitment", 32),
            ("epoch", 8),
            ("endpoint count", 1),
            ("onion key", 32),
            ("flags", 1),
            ("capability", 16),
        ],
        bundle: 32 + sig.pk_len() + 32 + kem.pk_len() + 64 + sig.sig_len(),
    }
}

/// RFC 4648 base32, upper case, no padding.
pub fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let (mut buffer, mut bits) = (0u32, 0u32);
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// The text form of a card: a prefix and base32.
pub fn text_form(card: &[u8]) -> String {
    format!("MONOLITH1:{}", base32(card))
}

/// The smallest QR version that holds `data` at `level`, if any.
pub fn qr_version(data: &[u8], level: qrcode::EcLevel) -> Option<i16> {
    match qrcode::QrCode::with_error_correction_level(data, level)
        .ok()?
        .version()
    {
        qrcode::Version::Normal(v) | qrcode::Version::Micro(v) => Some(v),
    }
}
