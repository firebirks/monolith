//! Compromise oracles: a controlled stand-in for "this primitive is broken".
//!
//! Every key pair the lab generates is registered here, public key to
//! secret. An attacker in an experiment may ask for the secret behind a
//! public key, and gets it only if the family of that key is marked broken
//! for the experiment. That models an adversary who can solve the hard
//! problem of one family (a discrete logarithm, a module lattice problem)
//! for any key it sees, at no cost. It does not model partial breaks,
//! side channels or implementation bugs.
//!
//! Honest code never calls [`recover`]. Only the attacker code of
//! `scenario.rs` does.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

/// A family of asymmetric primitives that an experiment can declare broken.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Family {
    /// X25519 Diffie-Hellman.
    X25519,
    /// Ed25519 signatures.
    Ed25519,
    /// ML-KEM, every parameter set.
    MlKem,
    /// ML-DSA, every parameter set.
    MlDsa,
}

/// Secrets by family and public key.
type Secrets = HashMap<(Family, Vec<u8>), Vec<u8>>;

thread_local! {
    static BROKEN: RefCell<HashSet<Family>> = RefCell::new(HashSet::new());
    static SECRETS: RefCell<Secrets> = RefCell::new(HashMap::new());
    static STOLEN: RefCell<HashSet<Vec<u8>>> = RefCell::new(HashSet::new());
}

/// Records a key pair. Called by every key generation of `prims.rs`.
pub fn register(family: Family, public: &[u8], secret: &[u8]) {
    SECRETS.with(|s| {
        s.borrow_mut()
            .insert((family, public.to_vec()), secret.to_vec());
    });
}

/// The secret behind `public`, if `family` is broken in this experiment or
/// this one key was stolen.
pub fn recover(family: Family, public: &[u8]) -> Option<Vec<u8>> {
    if !is_broken(family) && !STOLEN.with(|s| s.borrow().contains(public)) {
        return None;
    }
    SECRETS.with(|s| s.borrow().get(&(family, public.to_vec())).cloned())
}

/// Whether `family` is broken in this experiment.
pub fn is_broken(family: Family) -> bool {
    BROKEN.with(|b| b.borrow().contains(&family))
}

/// Runs `f` with exactly `families` broken, then restores the previous set.
pub fn with_broken<T>(families: &[Family], f: impl FnOnce() -> T) -> T {
    let previous = BROKEN.with(|b| b.replace(families.iter().copied().collect()));
    let out = f();
    BROKEN.with(|b| *b.borrow_mut() = previous);
    out
}

/// Marks one key as stolen: its secret is given out whatever the family.
/// That models key compromise (theft from a device), not a broken family.
pub fn steal(public: &[u8]) {
    STOLEN.with(|s| s.borrow_mut().insert(public.to_vec()));
}

/// Forgets every registered key pair and every stolen key.
pub fn clear() {
    SECRETS.with(|s| s.borrow_mut().clear());
    STOLEN.with(|s| s.borrow_mut().clear());
}
