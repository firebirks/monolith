//! Thin wrappers over the primitives under study, with fixed byte encodings.
//!
//! Every key pair is made from a seed drawn from the operating system and
//! registered with the compromise oracle (`oracle.rs`).

use ed25519_dalek::Signer as _;
use ml_dsa::{MlDsa44, MlDsa65, MlDsa87, MlDsaParams};
use ml_kem::kem::{Decapsulate as _, KeyExport as _};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::oracle::{self, Family};

/// Errors of the lab primitives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrimError {
    /// An encoding of the wrong length or an invalid key.
    Encoding,
    /// A Diffie-Hellman result of all zeros (a small-order point).
    WeakDh,
}

/// Fills a fixed array from the operating system source.
pub fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).expect("operating system randomness");
    out
}

// ---------------------------------------------------------------- X25519

/// Length of an X25519 key and of its output.
pub const DH_LEN: usize = 32;

/// An X25519 key pair.
#[derive(Clone)]
pub struct DhKeypair {
    secret: [u8; DH_LEN],
    /// The public key.
    pub public: [u8; DH_LEN],
}

impl DhKeypair {
    /// A fresh key pair, registered with the oracle.
    pub fn generate() -> Self {
        let kp = Self::from_secret(random());
        oracle::register(Family::X25519, &kp.public, &kp.secret);
        kp
    }

    /// The key pair of a known secret (used by an attacker that recovered it).
    pub fn from_secret(secret: [u8; DH_LEN]) -> Self {
        let public = PublicKey::from(&StaticSecret::from(secret)).to_bytes();
        Self { secret, public }
    }

    /// X25519 with the remote public key; an all-zero result is refused.
    pub fn dh(&self, their: &[u8; DH_LEN]) -> Result<[u8; DH_LEN], PrimError> {
        let shared = StaticSecret::from(self.secret).diffie_hellman(&PublicKey::from(*their));
        if !shared.was_contributory() {
            return Err(PrimError::WeakDh);
        }
        Ok(shared.to_bytes())
    }
}

// ---------------------------------------------------------------- ML-KEM

/// The ML-KEM parameter sets under study (FIPS 203).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KemAlg {
    /// ML-KEM-768, security category 3.
    MlKem768,
    /// ML-KEM-1024, security category 5.
    MlKem1024,
}

/// Length of an ML-KEM shared secret.
pub const KEM_SS_LEN: usize = 32;

impl KemAlg {
    /// The name used in protocol names. Never "Kyber": the lab runs FIPS 203.
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlKem768 => "MLKEM768",
            Self::MlKem1024 => "MLKEM1024",
        }
    }
    /// Encapsulation key length.
    pub const fn pk_len(self) -> usize {
        match self {
            Self::MlKem768 => 1184,
            Self::MlKem1024 => 1568,
        }
    }
    /// Ciphertext length.
    pub const fn ct_len(self) -> usize {
        match self {
            Self::MlKem768 => 1088,
            Self::MlKem1024 => 1568,
        }
    }
}

/// An ML-KEM key pair: its 64-byte seed (FIPS 203 d || z), for the oracle,
/// and the expanded decapsulation key, for use.
#[derive(Clone)]
pub struct KemKeypair {
    /// The parameter set.
    pub alg: KemAlg,
    seed: [u8; 64],
    dk: KemSecret,
    /// The encapsulation key.
    pub public: Vec<u8>,
}

#[derive(Clone)]
enum KemSecret {
    K768(Box<ml_kem::ml_kem_768::DecapsulationKey>),
    K1024(Box<ml_kem::ml_kem_1024::DecapsulationKey>),
}

macro_rules! kem_encap {
    ($set:ident, $name:ident) => {
        fn $name(public: &[u8], m: &[u8; 32]) -> Result<(Vec<u8>, [u8; 32]), PrimError> {
            let key = public.try_into().map_err(|_| PrimError::Encoding)?;
            let ek = ml_kem::$set::EncapsulationKey::new(key).map_err(|_| PrimError::Encoding)?;
            let (ct, ss) = ek.encapsulate_deterministic(&(*m).into());
            Ok((ct.to_vec(), ss.into()))
        }
    };
}

kem_encap!(ml_kem_768, kem768_encap);
kem_encap!(ml_kem_1024, kem1024_encap);

impl KemKeypair {
    /// A fresh key pair, registered with the oracle.
    pub fn generate(alg: KemAlg) -> Self {
        let kp = Self::from_seed(alg, random());
        oracle::register(Family::MlKem, &kp.public, &kp.seed);
        kp
    }

    /// The key pair of a known seed.
    pub fn from_seed(alg: KemAlg, seed: [u8; 64]) -> Self {
        let (dk, public) = match alg {
            KemAlg::MlKem768 => {
                let dk = ml_kem::ml_kem_768::DecapsulationKey::from_seed(seed.into());
                let public = dk.encapsulation_key().to_bytes().to_vec();
                (KemSecret::K768(Box::new(dk)), public)
            }
            KemAlg::MlKem1024 => {
                let dk = ml_kem::ml_kem_1024::DecapsulationKey::from_seed(seed.into());
                let public = dk.encapsulation_key().to_bytes().to_vec();
                (KemSecret::K1024(Box::new(dk)), public)
            }
        };
        Self {
            alg,
            seed,
            dk,
            public,
        }
    }

    /// Decapsulates `ct`.
    pub fn decapsulate(&self, ct: &[u8]) -> Result<[u8; KEM_SS_LEN], PrimError> {
        let ss = match &self.dk {
            KemSecret::K768(dk) => dk.decapsulate_slice(ct),
            KemSecret::K1024(dk) => dk.decapsulate_slice(ct),
        };
        Ok(ss.map_err(|_| PrimError::Encoding)?.into())
    }
}

/// Encapsulates to `public` with the randomness `m` (FIPS 203 ML-KEM.Encaps_internal).
pub fn encapsulate_with(
    alg: KemAlg,
    public: &[u8],
    m: &[u8; 32],
) -> Result<(Vec<u8>, [u8; KEM_SS_LEN]), PrimError> {
    match alg {
        KemAlg::MlKem768 => kem768_encap(public, m),
        KemAlg::MlKem1024 => kem1024_encap(public, m),
    }
}

/// Encapsulates to `public`: the ciphertext and the shared secret.
pub fn encapsulate(alg: KemAlg, public: &[u8]) -> Result<(Vec<u8>, [u8; KEM_SS_LEN]), PrimError> {
    let m: [u8; 32] = random();
    match alg {
        KemAlg::MlKem768 => kem768_encap(public, &m),
        KemAlg::MlKem1024 => kem1024_encap(public, &m),
    }
}

// ---------------------------------------------------------------- signatures

/// The signature algorithms under study.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigAlg {
    /// Ed25519 (RFC 8032), strict verification.
    Ed25519,
    /// ML-DSA-44 (FIPS 204), security category 2.
    MlDsa44,
    /// ML-DSA-65, security category 3.
    MlDsa65,
    /// ML-DSA-87, security category 5.
    MlDsa87,
}

impl SigAlg {
    /// Public key length.
    pub const fn pk_len(self) -> usize {
        match self {
            Self::Ed25519 => 32,
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }
    /// Signature length.
    pub const fn sig_len(self) -> usize {
        match self {
            Self::Ed25519 => 64,
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }
    /// The family the oracle knows it by.
    pub const fn family(self) -> Family {
        match self {
            Self::Ed25519 => Family::Ed25519,
            _ => Family::MlDsa,
        }
    }
    /// Name in reports.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ed25519 => "Ed25519",
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }
}

/// A signing key pair: its 32-byte seed, for the oracle, and the expanded
/// signing key, for use.
#[derive(Clone)]
pub struct SigKeypair {
    /// The algorithm.
    pub alg: SigAlg,
    seed: [u8; 32],
    sk: SigSecret,
    /// The public key.
    pub public: Vec<u8>,
}

#[derive(Clone)]
enum SigSecret {
    Ed(Box<ed25519_dalek::SigningKey>),
    D44(Box<ml_dsa::ExpandedSigningKey<MlDsa44>>),
    D65(Box<ml_dsa::ExpandedSigningKey<MlDsa65>>),
    D87(Box<ml_dsa::ExpandedSigningKey<MlDsa87>>),
}

fn mldsa_expand<P: MlDsaParams>(seed: &[u8; 32]) -> (Box<ml_dsa::ExpandedSigningKey<P>>, Vec<u8>) {
    let sk = ml_dsa::ExpandedSigningKey::<P>::from_seed(&(*seed).into());
    let public = sk.verifying_key().encode().to_vec();
    (Box::new(sk), public)
}

fn mldsa_sign<P: MlDsaParams>(
    sk: &ml_dsa::ExpandedSigningKey<P>,
    ctx: &[u8],
    msg: &[u8],
) -> Vec<u8> {
    mldsa_sign_rnd(sk, ctx, msg, random())
}

/// ML-DSA signing with a given `rnd`: fresh random bytes are the hedged
/// signing of FIPS 204 section 3.4, all zero bytes its deterministic
/// variant, which only the test vectors use. M' = 0 || len(ctx) || ctx || M.
fn mldsa_sign_rnd<P: MlDsaParams>(
    sk: &ml_dsa::ExpandedSigningKey<P>,
    ctx: &[u8],
    msg: &[u8],
    rnd: [u8; 32],
) -> Vec<u8> {
    let sig = sk.sign_internal(&[&[0u8], &[ctx.len() as u8], ctx, msg], &rnd.into());
    sig.encode().to_vec()
}

fn mldsa_verify<P: MlDsaParams>(public: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (public.try_into(), sig.try_into()) else {
        return false;
    };
    let vk = ml_dsa::VerifyingKey::<P>::decode(pk);
    let Some(sig) = ml_dsa::Signature::<P>::decode(sig) else {
        return false;
    };
    vk.verify_with_context(msg, ctx, &sig)
}

impl SigKeypair {
    /// A fresh key pair, registered with the oracle.
    pub fn generate(alg: SigAlg) -> Self {
        let kp = Self::from_seed(alg, random());
        oracle::register(alg.family(), &kp.public, &kp.seed);
        kp
    }

    /// The key pair of a known seed.
    pub fn from_seed(alg: SigAlg, seed: [u8; 32]) -> Self {
        let (sk, public) = match alg {
            SigAlg::Ed25519 => {
                let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
                let public = sk.verifying_key().to_bytes().to_vec();
                (SigSecret::Ed(Box::new(sk)), public)
            }
            SigAlg::MlDsa44 => {
                let (sk, public) = mldsa_expand::<MlDsa44>(&seed);
                (SigSecret::D44(sk), public)
            }
            SigAlg::MlDsa65 => {
                let (sk, public) = mldsa_expand::<MlDsa65>(&seed);
                (SigSecret::D65(sk), public)
            }
            SigAlg::MlDsa87 => {
                let (sk, public) = mldsa_expand::<MlDsa87>(&seed);
                (SigSecret::D87(sk), public)
            }
        };
        Self {
            alg,
            seed,
            sk,
            public,
        }
    }

    /// Signs `msg` under the domain `ctx`. Ed25519 has no context string, so
    /// the context is prefixed to the message there, with its length.
    pub fn sign(&self, ctx: &[u8], msg: &[u8]) -> Vec<u8> {
        match &self.sk {
            SigSecret::Ed(sk) => sk.sign(&ed_message(ctx, msg)).to_bytes().to_vec(),
            SigSecret::D44(sk) => mldsa_sign(sk, ctx, msg),
            SigSecret::D65(sk) => mldsa_sign(sk, ctx, msg),
            SigSecret::D87(sk) => mldsa_sign(sk, ctx, msg),
        }
    }
}

impl SigKeypair {
    /// ML-DSA-65 with the deterministic variant of FIPS 204 (`rnd` all
    /// zero), so that a signature can be written down as a test vector.
    /// Verification does not depend on `rnd`. Panics for any other
    /// algorithm.
    pub fn sign_mldsa65_deterministic(&self, ctx: &[u8], msg: &[u8]) -> Vec<u8> {
        match &self.sk {
            SigSecret::D65(sk) => mldsa_sign_rnd(sk, ctx, msg, [0; 32]),
            _ => panic!("not an ML-DSA-65 key"),
        }
    }

    /// Ed25519 over `msg` as it is, with no context prefix: the traditional
    /// component of a composite signature (RFC 10073 signs M' directly).
    /// Panics for any other algorithm.
    pub fn sign_ed25519_raw(&self, msg: &[u8]) -> Vec<u8> {
        match &self.sk {
            SigSecret::Ed(sk) => sk.sign(msg).to_bytes().to_vec(),
            _ => panic!("not an Ed25519 key"),
        }
    }
}

/// Strict Ed25519 verification of `msg` as it is.
pub fn verify_ed25519_raw(public: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (<[u8; 32]>::try_from(public), <[u8; 64]>::try_from(sig)) else {
        return false;
    };
    ed25519_dalek::VerifyingKey::from_bytes(&pk).is_ok_and(|vk| {
        vk.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(&sig))
            .is_ok()
    })
}

fn ed_message(ctx: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(1 + ctx.len() + msg.len());
    m.push(ctx.len() as u8);
    m.extend_from_slice(ctx);
    m.extend_from_slice(msg);
    m
}

/// Verifies `sig` over `msg` under the domain `ctx`; strict for Ed25519.
pub fn verify(alg: SigAlg, public: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    match alg {
        SigAlg::Ed25519 => {
            let (Ok(pk), Ok(sig)) = (<[u8; 32]>::try_from(public), <[u8; 64]>::try_from(sig))
            else {
                return false;
            };
            let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&pk) else {
                return false;
            };
            let sig = ed25519_dalek::Signature::from_bytes(&sig);
            vk.verify_strict(&ed_message(ctx, msg), &sig).is_ok()
        }
        SigAlg::MlDsa44 => mldsa_verify::<MlDsa44>(public, ctx, msg, sig),
        SigAlg::MlDsa65 => mldsa_verify::<MlDsa65>(public, ctx, msg, sig),
        SigAlg::MlDsa87 => mldsa_verify::<MlDsa87>(public, ctx, msg, sig),
    }
}
