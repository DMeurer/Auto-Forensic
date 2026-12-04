//! BitLocker volumes decrypted through the family crate `bitlocker-core` (piece D3, af's fork,
//! which adds unlocking with a VMK): unlocked with a volume master key file (as dislocker's
//! `--vmk` reads it), a 48-digit recovery password or a `.BEK` startup key. AES-CBC with and
//! without the diffuser and AES-XTS are read; the crate refuses methods it has no oracle for.
//! Sectors a used-space-only encryption never wrote hold zeros, not ciphertext, and read as
//! zeros (D4, the fork again).
//! The decrypted volume reads like any other, so its file system opens as usual.

use crate::volumes::{Listing, content_of};
use af_core::bytes::{ByteSource, Locator, MapBack, SourceReader};
use af_fmt_volume::Content;
use bitlocker::{BitLockerVolume, DecryptedVolume};
use std::io;
use std::sync::{Arc, Mutex};

/// What unlocks a volume. No `Debug`, so a key can't reach a log by accident.
#[derive(Clone)]
pub enum Key {
    /// The 32-byte volume master key.
    Vmk(Vec<u8>),
    /// The 48-digit recovery password, with or without dashes.
    RecoveryPassword(String),
    /// The bytes of a `.BEK` startup key file.
    StartupKey(Vec<u8>),
}

impl Key {
    /// What kind of key this is, for messages: never the key itself.
    pub fn name(&self) -> &'static str {
        match self {
            Key::Vmk(_) => "VMK",
            Key::RecoveryPassword(_) => "recovery password",
            Key::StartupKey(_) => "startup key",
        }
    }
}

/// For each BitLocker volume of `listing`, its ID and the index of the first of `keys` that
/// unlocks it (D5). Volumes none of them unlocks are left out.
pub fn match_keys(listing: &Listing, keys: &[Key]) -> Vec<(String, usize)> {
    listing
        .volumes
        .iter()
        .filter(|v| v.content == Content::BitLocker)
        .filter_map(|v| {
            let fits = keys
                .iter()
                .position(|k| Decrypted::unlock(v.view.clone(), k).is_ok())?;
            Some((v.id.clone(), fits))
        })
        .collect()
}

/// Reads each BitLocker volume of `listing` that `key_for` has a key for decrypted: its view
/// becomes the plaintext, its content what the plaintext holds, and `unlocked` names the key's
/// kind (D5). A key that doesn't unlock its volume fails.
pub fn unlock_listed(
    listing: &mut Listing,
    key_for: impl Fn(&str) -> Option<Key>,
) -> io::Result<()> {
    for v in &mut listing.volumes {
        if v.content != Content::BitLocker {
            continue;
        }
        let Some(key) = key_for(&v.id) else {
            continue;
        };
        let d = Decrypted::unlock(v.view.clone(), &key).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("volume {}: its {} doesn't unlock it: {e}", v.id, key.name()),
            )
        })?;
        v.view = Arc::new(d);
        v.content = content_of(&*v.view)?;
        v.unlocked = Some(key.name());
    }
    Ok(())
}

/// A BitLocker volume read decrypted.
pub struct Decrypted {
    volume: Mutex<DecryptedVolume<SourceReader>>,
    len: u64,
    parent: Arc<dyn ByteSource>,
    locator: Locator,
}

impl Decrypted {
    /// Unlocks the BitLocker volume `src` with `key`. A wrong key fails, and says which key
    /// didn't verify; nothing is ever read from a volume the key doesn't fit.
    pub fn unlock(src: Arc<dyn ByteSource>, key: &Key) -> io::Result<Self> {
        let r = SourceReader::new(src.clone());
        let volume = match key {
            Key::Vmk(k) => BitLockerVolume::unlock_with_vmk(r, k),
            Key::RecoveryPassword(p) => BitLockerVolume::unlock_with_recovery_password(r, p),
            Key::StartupKey(b) => BitLockerVolume::unlock_with_startup_key(r, b),
        }
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok(Self {
            len: volume.volume_size(),
            volume: Mutex::new(volume),
            locator: src.locator().child("decrypt.bitlocker", "0"),
            parent: src,
        })
    }
}

impl ByteSource for Decrypted {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.len {
            return Ok(0);
        }
        let want = buf
            .len()
            .min(usize::try_from(self.len - offset).unwrap_or(usize::MAX));
        self.volume
            .lock()
            .map_err(|_| io::Error::other("BitLocker reader poisoned"))?
            .read_at(offset, &mut buf[..want])
            .map_err(io::Error::other)?;
        Ok(want)
    }

    fn locator(&self) -> &Locator {
        &self.locator
    }

    fn parent(&self) -> Option<&Arc<dyn ByteSource>> {
        Some(&self.parent)
    }

    fn map_back(&self, offset: u64) -> MapBack {
        if offset < self.len {
            MapBack::Transformed
        } else {
            MapBack::OutOfRange
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use af_fmt_volume::{Content, HEAD_LEN, detect};
    use std::path::{Path, PathBuf};

    const EXAM: &str = "/mnt/hgfs/VM_sharedFolder/DF/prufung";

    fn open(name: &str) -> Arc<dyn ByteSource> {
        let f = PathBuf::from(EXAM).join(name);
        crate::ewf::open_image(&[f], Locator::root("source.image", name))
            .unwrap()
            .into()
    }

    /// The exam's `bitlocker.E01` unlocked with its `vmk.dat` reads like `unlocker.E01`, which
    /// stage 0 decrypted with dislocker: an NTFS, equal at 1 MiB from the start and at 64 spread
    /// 64 KiB reads. Of those, the ones BitLocker never wrote (used-space-only encryption, D4)
    /// read as the zeros they hold, not decrypted noise. A wrong VMK is refused.
    #[test]
    fn exam_volume_unlocked_with_its_vmk_reads_like_dislocker() {
        if !Path::new(EXAM).join("bitlocker.E01").is_file() {
            return;
        }
        let locked = open("bitlocker.E01");
        let plain = open("unlocker.E01");
        let wrong = Decrypted::unlock(locked.clone(), &Key::Vmk(vec![0; 32])).err();
        assert!(wrong.is_some_and(|e| e.to_string().contains("FVEK")));
        let vmk = std::fs::read(Path::new(EXAM).join("vmk.dat")).unwrap();
        let d = Decrypted::unlock(locked.clone(), &Key::Vmk(vmk)).unwrap();
        let mut head = vec![0; HEAD_LEN];
        d.read_exact_at(0, &mut head).unwrap();
        assert_eq!(detect(&head), Content::Ntfs);
        let mut cases = vec![(0u64, 1usize << 20)];
        cases.extend((1..=64).map(|i| ((d.len() / 65 * i) & !0xFFFF, 1 << 16)));
        let (mut written, mut unwritten) = (0, 0);
        for (at, len) in cases {
            let (mut c, mut got, mut want) = (vec![0; len], vec![0; len], vec![0; len]);
            locked.read_exact_at(at, &mut c).unwrap();
            if c.iter().all(|&b| b == 0) {
                unwritten += 1;
            } else {
                written += 1;
            }
            d.read_exact_at(at, &mut got).unwrap();
            plain.read_exact_at(at, &mut want).unwrap();
            assert!(got == want, "differs at {at:#x}");
        }
        assert_eq!((written, unwritten), (15, 50));
    }
}
