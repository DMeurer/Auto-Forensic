//! BitLocker keys of a project (piece D5): `<project>/keys.txt`, never the database or an
//! export. One line per unlocked volume: source ID, volume ID, kind and value, separated by
//! spaces. A VMK or a `.BEK` startup key is written as hex, a recovery password as given. Only
//! the owner may read the file (on Unix), and a source's lines go when the source is removed.

use af_core::ids::SourceId;
use af_host::bitlocker::Key;
use std::io::{self, Write};
use std::path::Path;

/// The keys file inside a project folder.
pub const KEYS_FILE: &str = "keys.txt";

const HEADER: &str = "# BitLocker keys of this af project: anyone with this file can decrypt the volumes.\n\
# source volume kind value\n";

/// The keys of a project. No `Debug`, so a key can't reach a log by accident.
#[derive(Default, Clone)]
pub struct Keys(Vec<(SourceId, String, Key)>);

impl Keys {
    /// The project's keys; none when it has no keys file.
    pub fn load(project: &Path) -> io::Result<Self> {
        let text = match std::fs::read_to_string(project.join(KEYS_FILE)) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e),
        };
        let mut keys = Self::default();
        for (n, line) in text.lines().enumerate() {
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            // The line itself never goes into the error: it holds a key.
            let bad = || {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{KEYS_FILE} line {}: not `source volume kind value`", n + 1),
                )
            };
            let [source, volume, kind, value] = line
                .split_whitespace()
                .collect::<Vec<_>>()
                .try_into()
                .map_err(|_| bad())?;
            let source = u128::from_str_radix(source, 16).map_err(|_| bad())?;
            let key = match kind {
                "vmk" => Key::Vmk(unhex(value).ok_or_else(bad)?),
                "startup" => Key::StartupKey(unhex(value).ok_or_else(bad)?),
                "recovery" => Key::RecoveryPassword(value.into()),
                _ => return Err(bad()),
            };
            keys.add(SourceId(source), volume, key);
        }
        Ok(keys)
    }

    /// The key for a source's volume.
    pub fn get(&self, source: SourceId, volume: &str) -> Option<&Key> {
        self.0
            .iter()
            .find(|(s, v, _)| *s == source && v == volume)
            .map(|(_, _, k)| k)
    }

    pub fn add(&mut self, source: SourceId, volume: &str, key: Key) {
        self.0.push((source, volume.into(), key));
    }

    /// Drops a source's keys; whether it had any.
    pub fn remove_source(&mut self, source: SourceId) -> bool {
        let before = self.0.len();
        self.0.retain(|(s, _, _)| *s != source);
        self.0.len() != before
    }

    /// Writes the keys file anew, readable by its owner only.
    pub fn save(&self, project: &Path) -> io::Result<()> {
        let mut text = HEADER.to_string();
        for (source, volume, key) in &self.0 {
            let (kind, value) = match key {
                Key::Vmk(b) => ("vmk", crate::source::hex(b)),
                Key::StartupKey(b) => ("startup", crate::source::hex(b)),
                Key::RecoveryPassword(p) => ("recovery", p.clone()),
            };
            text.push_str(&format!("{source} {volume} {kind} {value}\n"));
        }
        // Written beside and renamed over, so a crash leaves the old file or the new one.
        let tmp = project.join(format!("{KEYS_FILE}.new"));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        // shortcut(AF-59): owner-only on Unix; on Windows the file takes the folder's ACL, set an owner-only one when af is used there with keys.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut f = options.open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, project.join(KEYS_FILE))
    }
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(k: Option<&Key>) -> Option<Vec<u8>> {
        match k? {
            Key::Vmk(b) | Key::StartupKey(b) => Some(b.clone()),
            Key::RecoveryPassword(p) => Some(p.as_bytes().to_vec()),
        }
    }

    #[test]
    fn keys_are_written_read_back_and_removed_with_their_source() {
        let dir = tempfile::tempdir().unwrap();
        assert!(
            Keys::load(dir.path())
                .unwrap()
                .get(SourceId(1), "whole")
                .is_none()
        );
        let (a, b) = (SourceId(0xa1), SourceId(0xb2));
        let mut keys = Keys::default();
        keys.add(a, "whole", Key::Vmk((0..32).collect()));
        keys.add(b, "2", Key::RecoveryPassword("111111-222222".into()));
        keys.add(b, "3", Key::StartupKey(vec![0xff, 0]));
        keys.save(dir.path()).unwrap();

        let back = Keys::load(dir.path()).unwrap();
        assert_eq!(bytes(back.get(a, "whole")), Some((0..32).collect()));
        assert_eq!(bytes(back.get(b, "2")), Some(b"111111-222222".to_vec()));
        assert!(matches!(back.get(b, "3"), Some(Key::StartupKey(k)) if k == &[0xff, 0]));
        assert!(back.get(a, "2").is_none());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join(KEYS_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        let mut back = back;
        assert!(back.remove_source(b));
        assert!(!back.remove_source(b));
        back.save(dir.path()).unwrap();
        let left = Keys::load(dir.path()).unwrap();
        assert!(left.get(a, "whole").is_some() && left.get(b, "2").is_none());
    }

    #[test]
    fn a_bad_line_is_named_without_its_key() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(KEYS_FILE),
            "# c\n1 whole vmk 0g1234secret\n",
        )
        .unwrap();
        let e = Keys::load(dir.path()).err().unwrap().to_string();
        assert_eq!(e, "keys.txt line 2: not `source volume kind value`");
    }
}
