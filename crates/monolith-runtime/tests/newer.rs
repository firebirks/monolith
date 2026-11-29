//! A profile written by a newer version of Monolith is refused as such and
//! left as it was: it is not called damaged, which would advise the user to
//! set it aside and start again.
//!
//! A data directory on disk, the in-memory Tor.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use core::time::Duration;
use std::path::{Path, PathBuf};

use monolith_runtime::{Messenger, OpenError};
use monolith_tor::{MockNetwork, MockTorBackend};

const PASSPHRASE: &str = "correct horse battery staple";

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("monolith-runtime-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let resolved = std::fs::canonicalize(&dir).unwrap();
    let text = resolved.to_string_lossy().into_owned();
    text.strip_prefix(r"\\?\")
        .map_or(resolved.clone(), PathBuf::from)
}

/// Opens the data directory at `dir` once the messenger that had it let go
/// of its lock.
async fn open(network: &MockNetwork, dir: &Path) -> Result<Messenger<MockTorBackend>, OpenError> {
    for _ in 0..600 {
        match Messenger::open(dir, PASSPHRASE, network.backend()) {
            Err(OpenError::Locked) => tokio::time::sleep(Duration::from_millis(100)).await,
            other => return other,
        }
    }
    panic!("the data directory stayed locked");
}

/// Raises the format version of the file `name` in `dir` (a big-endian
/// `u16` at bytes 8 and 9 of the vault and of each store) by one, and
/// returns what the file then holds.
fn raise_version(dir: &Path, name: &str) -> Vec<u8> {
    let path = dir.join(name);
    let mut bytes = std::fs::read(&path).unwrap();
    let version = u16::from_be_bytes([bytes[8], bytes[9]]);
    bytes[8..10].copy_from_slice(&(version + 1).to_be_bytes());
    std::fs::write(&path, &bytes).unwrap();
    bytes
}

#[test]
fn a_profile_of_a_newer_version_is_refused_as_newer_and_left_as_it_was() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap()
        .block_on(async {
            let network = MockNetwork::new();
            for name in ["vault", "messages", "transfers"] {
                // Monolith makes the profile folder itself, readable by the
                // user alone; one made by the test may be open to others.
                let scratch = scratch(&format!("newer-{name}"));
                let dir = scratch.join("profile");
                let messenger = Messenger::create(&dir, PASSPHRASE, network.backend()).unwrap();
                messenger.create_identity(Some("Personal")).await.unwrap();
                messenger.shutdown(Duration::from_secs(3)).await;
                drop(messenger);
                // The profile opens as this build wrote it.
                let messenger = open(&network, &dir).await.unwrap();
                messenger.shutdown(Duration::from_secs(3)).await;
                drop(messenger);

                let newer = raise_version(&dir, name);
                assert_eq!(
                    open(&network, &dir).await.err(),
                    Some(OpenError::Newer),
                    "{name}"
                );
                assert_eq!(std::fs::read(dir.join(name)).unwrap(), newer, "{name}");
                let _ = std::fs::remove_dir_all(&scratch);
            }
        });
}
