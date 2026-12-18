//! The kit file: the secrets of the recovery kits that wait for the user's
//! confirmation (`docs/PROTOCOL.md` sections 16.4 and 19,
//! `docs/IDENTITY_LIFECYCLE.md` section 5.2).
//!
//! A kit's secret derives the rotation keys of a key state. The device keeps
//! it from the making of the kit until the user confirms or declines it, and
//! no backup holds it (S80): the vault file is a backup of every identity it
//! holds, so the secret is kept here, in a file of its own beside it. A
//! rotation writes this file before the vault that holds its event, so the
//! event is never durable without its kit; a kit whose head never became
//! durable matches no head, and is dropped when the file is next read. Until
//! then an identity has two kits here: the kit of its head, if it still
//! waits, and the kit of the rotation. Rotations are made one at a time, so
//! the file holds at most one kit more than there are identities. A
//! confirmed or declined kit is removed by writing the file again, and the
//! file is removed once it holds none.
//!
//! The payload is encrypted with XChaCha20-Poly1305 under a key that
//! HKDF-SHA256 derives from the vault key
//! ([`crate::vault::Vault::kit_file_key`]), with the whole header as
//! associated data, and padded to one size whatever it holds.
//!
//! ```text
//! offset  size  field
//! 0       8     magic "MNLTKIT" 0x00
//! 8       2     format version (1)
//! 10      2     reserved (0)
//! 12      24    nonce
//! 36      4     payload length, tag included
//! 40      n     payload
//!
//! payload       u8 count (at most 9), kit*, zero padding to 1024 bytes
//! kit           identity id [16], kit secret [32]
//! ```

use core::fmt;

use monolith_identity::v1::KIT_SECRET_LEN;
use monolith_protocol::limits::MAX_LOCAL_IDENTITIES;
use zeroize::Zeroizing;

use crate::StorageError;
use crate::dir::{KITS, KITS_NEW, VaultDir};
use crate::record::{IdentityId, RECORD_ID_LEN};
use crate::vault::{open_with, seal_with};

/// The first eight bytes of a kit file.
const MAGIC: [u8; 8] = *b"MNLTKIT\0";

/// The format version this build writes and reads.
pub const FORMAT_VERSION: u16 = 1;

const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;

/// The header, up to the payload.
const HEADER_LEN: usize = 40;

/// The plaintext of every kit file, whatever it holds.
const PLAINTEXT_LEN: usize = 1024;

/// The length of one kit in the payload.
const KIT_LEN: usize = RECORD_ID_LEN + KIT_SECRET_LEN;

/// The length of every kit file.
pub const FILE_LEN: usize = HEADER_LEN + PLAINTEXT_LEN + TAG_LEN;

/// The most kits a file holds: one for every identity and the kit of the
/// one rotation being made.
const MAX_KITS: usize = MAX_LOCAL_IDENTITIES + 1;

/// The most kits a file holds for one identity: the kit of its head and the
/// kit of its rotation.
const MAX_KITS_PER_IDENTITY: usize = 2;

// The count and every kit.
const _: () = assert!(MAX_KITS * KIT_LEN < PLAINTEXT_LEN);

/// The key of a kit file. Erased when dropped; prints nothing.
pub struct KitFileKey(Zeroizing<[u8; KEY_LEN]>);

impl KitFileKey {
    pub(crate) const fn new(key: Zeroizing<[u8; KEY_LEN]>) -> Self {
        Self(key)
    }

    /// A key made from fixed bytes, for tests. A file sealed under it
    /// protects nothing.
    #[doc(hidden)]
    pub fn from_bytes_for_testing(bytes: [u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }
}

impl fmt::Debug for KitFileKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KitFileKey([redacted])")
    }
}

/// The secret of a kit that waits for the user, and the identity it is for.
/// Erased when dropped; `Debug` prints no secret.
pub struct PendingKit {
    /// The local identity.
    pub identity: IdentityId,
    /// The secret of the kit (`monolith_identity::v1::RecoveryKit`).
    pub secret: Zeroizing<[u8; KIT_SECRET_LEN]>,
}

impl fmt::Debug for PendingKit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingKit")
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

fn field<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], StorageError> {
    bytes
        .get(offset..offset.checked_add(N).ok_or(StorageError::BadFormat)?)
        .and_then(|slice| slice.try_into().ok())
        .ok_or(StorageError::BadFormat)
}

/// Reads the kits of the kit file in `dir`: none if there is no file. A
/// `kits.new` that a write left behind is removed first: the write did not
/// complete, so nothing that followed it was written, and the file before
/// it holds what is valid.
///
/// Fails with [`StorageError::AuthenticationFailed`] for a file that does
/// not authenticate under `key`, which is never removed or overwritten.
pub fn read<D: VaultDir>(dir: &D, key: &KitFileKey) -> Result<Vec<PendingKit>, StorageError> {
    if dir.read(KITS_NEW, FILE_LEN as u64)?.is_some() {
        dir.remove(KITS_NEW)?;
        dir.sync()?;
    }
    let Some(file) = dir.read(KITS, FILE_LEN as u64)? else {
        return Ok(Vec::new());
    };
    decode(key, &file)
}

/// Replaces the kit file in `dir` with one that holds `kits`, or removes it
/// if there are none: the new file is written as `kits.new`, flushed,
/// renamed to `kits`, and the directory flushed. Once this returns the kits
/// are durable, and a vault that depends on them may be written.
pub fn write<D: VaultDir>(
    dir: &D,
    key: &KitFileKey,
    kits: &[PendingKit],
) -> Result<(), StorageError> {
    if dir.read(KITS_NEW, FILE_LEN as u64)?.is_some() {
        dir.remove(KITS_NEW)?;
    }
    if kits.is_empty() {
        if dir.read(KITS, FILE_LEN as u64)?.is_some() {
            dir.remove(KITS)?;
        }
        return dir.sync();
    }
    let file = encode(key, kits)?;
    dir.write_new(KITS_NEW, &file)?;
    dir.rename(KITS_NEW, KITS)?;
    dir.sync()
}

fn encode(key: &KitFileKey, kits: &[PendingKit]) -> Result<Vec<u8>, StorageError> {
    if kits.len() > MAX_KITS {
        return Err(StorageError::TooLarge);
    }
    let mut payload = Zeroizing::new(Vec::with_capacity(PLAINTEXT_LEN + TAG_LEN));
    payload.push(u8::try_from(kits.len()).map_err(|_| StorageError::TooLarge)?);
    for kit in kits {
        payload.extend_from_slice(kit.identity.as_bytes());
        payload.extend_from_slice(kit.secret.as_slice());
    }
    payload.resize(PLAINTEXT_LEN, 0);
    let mut nonce = [0_u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| StorageError::Randomness)?;
    let mut header = Vec::with_capacity(FILE_LEN);
    header.extend_from_slice(&MAGIC);
    header.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
    header.extend_from_slice(&[0, 0]);
    header.extend_from_slice(&nonce);
    header.extend_from_slice(
        &u32::try_from(PLAINTEXT_LEN + TAG_LEN)
            .map_err(|_| StorageError::Internal)?
            .to_be_bytes(),
    );
    seal_with(&key.0, &nonce, &header, &mut payload)?;
    let mut file = header;
    file.extend_from_slice(&payload);
    Ok(file)
}

fn decode(key: &KitFileKey, file: &[u8]) -> Result<Vec<PendingKit>, StorageError> {
    if file.len() != FILE_LEN || field::<8>(file, 0)? != MAGIC {
        return Err(StorageError::BadFormat);
    }
    let version = u16::from_be_bytes(field(file, 8)?);
    if version > FORMAT_VERSION {
        return Err(StorageError::UnsupportedVersion);
    }
    let length = u32::from_be_bytes(field(file, 36)?);
    if version != FORMAT_VERSION
        || field::<2>(file, 10)? != [0, 0]
        || usize::try_from(length).ok() != Some(PLAINTEXT_LEN + TAG_LEN)
    {
        return Err(StorageError::BadFormat);
    }
    let nonce: [u8; NONCE_LEN] = field(file, 12)?;
    let header = file.get(..HEADER_LEN).ok_or(StorageError::BadFormat)?;
    let mut payload = Zeroizing::new(
        file.get(HEADER_LEN..)
            .ok_or(StorageError::BadFormat)?
            .to_vec(),
    );
    open_with(&key.0, &nonce, header, &mut payload)?;
    let (count, rest) = payload.split_first().ok_or(StorageError::BadFormat)?;
    let count = usize::from(*count);
    if count > MAX_KITS {
        return Err(StorageError::BadFormat);
    }
    let (kits, padding) = rest.split_at(count * KIT_LEN);
    if padding.iter().any(|byte| *byte != 0) {
        return Err(StorageError::BadFormat);
    }
    let mut read: Vec<PendingKit> = Vec::with_capacity(count);
    for kit in kits.chunks_exact(KIT_LEN) {
        let (id, secret) = kit.split_at(RECORD_ID_LEN);
        let identity = IdentityId::from_bytes(id.try_into().map_err(|_| StorageError::BadFormat)?)?;
        if read.iter().filter(|held| held.identity == identity).count() >= MAX_KITS_PER_IDENTITY {
            return Err(StorageError::BadFormat);
        }
        let secret: [u8; KIT_SECRET_LEN] =
            secret.try_into().map_err(|_| StorageError::BadFormat)?;
        read.push(PendingKit {
            identity,
            secret: Zeroizing::new(secret),
        });
    }
    Ok(read)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dir::{CrashOutcome, MemoryDir};

    fn key() -> KitFileKey {
        KitFileKey::from_bytes_for_testing([7; KEY_LEN])
    }

    fn kit(id: u8, secret: u8) -> PendingKit {
        PendingKit {
            identity: IdentityId::from_bytes([id; RECORD_ID_LEN]).unwrap(),
            secret: Zeroizing::new([secret; KIT_SECRET_LEN]),
        }
    }

    fn secrets(kits: &[PendingKit]) -> Vec<(IdentityId, [u8; KIT_SECRET_LEN])> {
        kits.iter().map(|kit| (kit.identity, *kit.secret)).collect()
    }

    #[test]
    fn kits_are_written_read_and_removed() {
        let dir = MemoryDir::new();
        assert!(read(&dir, &key()).unwrap().is_empty());
        let kits = [kit(1, 0x11), kit(2, 0x22)];
        write(&dir, &key(), &kits).unwrap();
        assert_eq!(secrets(&read(&dir, &key()).unwrap()), secrets(&kits));
        // One size whatever the file holds.
        assert_eq!(dir.read(KITS, u64::MAX).unwrap().unwrap().len(), FILE_LEN);
        write(&dir, &key(), &kits[..1]).unwrap();
        assert_eq!(dir.read(KITS, u64::MAX).unwrap().unwrap().len(), FILE_LEN);
        assert_eq!(secrets(&read(&dir, &key()).unwrap()), secrets(&kits[..1]));
        write(&dir, &key(), &[]).unwrap();
        assert_eq!(dir.read(KITS, u64::MAX).unwrap(), None);
        assert!(read(&dir, &key()).unwrap().is_empty());
    }

    #[test]
    fn an_identity_has_the_kit_of_its_head_and_the_kit_of_its_rotation_and_no_more() {
        // A rotation from a kit that still waits writes both: the vault
        // that names the new head comes after this file.
        let dir = MemoryDir::new();
        let both = [kit(1, 0x11), kit(2, 0x22), kit(1, 0x33)];
        write(&dir, &key(), &both).unwrap();
        assert_eq!(secrets(&read(&dir, &key()).unwrap()), secrets(&both));
        // One kit for every identity and one more.
        let mut full: Vec<PendingKit> = (1..=8).map(|id| kit(id, id)).collect();
        full.push(kit(1, 0x44));
        write(&dir, &key(), &full).unwrap();
        assert_eq!(read(&dir, &key()).unwrap().len(), MAX_KITS);
        full.push(kit(2, 0x55));
        assert_eq!(write(&dir, &key(), &full), Err(StorageError::TooLarge));
        // A third kit of one identity is not a file this code writes.
        let three = [kit(1, 0x11), kit(1, 0x22), kit(1, 0x33)];
        let file = encode(&key(), &three).unwrap();
        assert_eq!(decode(&key(), &file).err(), Some(StorageError::BadFormat));
    }

    #[test]
    fn a_kit_file_opens_under_its_key_only_and_unchanged() {
        let dir = MemoryDir::new();
        write(&dir, &key(), &[kit(1, 0x11)]).unwrap();
        let other = KitFileKey::from_bytes_for_testing([8; KEY_LEN]);
        assert_eq!(
            read(&dir, &other).err(),
            Some(StorageError::AuthenticationFailed)
        );
        let good = dir.read(KITS, u64::MAX).unwrap().unwrap();
        for at in [0, 9, 11, 12, 37, HEADER_LEN, FILE_LEN - 1] {
            let mut bad = good.clone();
            bad[at] ^= 1;
            assert!(decode(&key(), &bad).is_err(), "byte {at}");
        }
        assert!(decode(&key(), &good[..FILE_LEN - 1]).is_err());
        // What does not open is never removed.
        assert!(read(&dir, &other).is_err());
        assert_eq!(dir.read(KITS, u64::MAX).unwrap(), Some(good));
    }

    #[test]
    fn a_crash_at_any_step_of_a_write_leaves_the_kits_before_or_after_it() {
        let before = [kit(1, 0x11)];
        let after = [kit(1, 0x11), kit(2, 0x22)];
        for (from, to) in [(&before[..], &after[..]), (&after[..], &[][..])] {
            for outcome in CrashOutcome::ALL {
                let mut step = 0;
                loop {
                    let dir = MemoryDir::new();
                    write(&dir, &key(), from).unwrap();
                    dir.crash_at(dir.steps() + step);
                    let written = write(&dir, &key(), to);
                    let crashed = dir.crashed();
                    let survived = dir.restart(outcome);
                    let found = secrets(&read(&survived, &key()).unwrap());
                    assert!(
                        found == secrets(from) || found == secrets(to),
                        "{outcome:?} {step}"
                    );
                    assert_eq!(survived.read(KITS_NEW, u64::MAX).unwrap(), None);
                    if written.is_ok() && !crashed {
                        assert_eq!(found, secrets(to), "{outcome:?} {step}");
                        break;
                    }
                    step += 1;
                }
            }
        }
    }
}
