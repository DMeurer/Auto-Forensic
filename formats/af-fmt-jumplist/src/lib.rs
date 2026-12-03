//! Windows Jump Lists from bytes (piece U11).
//!
//! An automatic destinations file (`<AppID>.automaticDestinations-ms`) is a compound file: a
//! `DestList` stream lists the entries (most recent first, with when each was last used, the
//! machine and droids, pinned or not, and from Windows 10 on how often it was used), and a
//! stream named by each entry's number in hex holds its shortcut. A custom destinations file
//! (`.customDestinations-ms`) is the app's own list: shortcuts back to back between category
//! headers, found by their header as JLECmd finds them.

use af_fmt_lnk::{Link, Tracker};
use std::io::{Cursor, Read};

/// An automatic destinations file.
#[derive(Debug, Clone, PartialEq)]
pub struct Automatic {
    /// 1 on Windows 7 and 8, 3 or 4 from Windows 10 on.
    pub version: u32,
    /// The number the last entry was given.
    pub last_entry: u32,
    /// In `DestList` order, the most recently used first.
    pub entries: Vec<Entry>,
    /// Shortcut streams no `DestList` entry names (JLECmd's `--withDir`).
    pub unlisted: Vec<String>,
}

/// One `DestList` entry and its shortcut.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub number: u32,
    /// Its place in the list, 0 the most recent (JLECmd's MRU).
    pub mru: usize,
    /// The path or URL the entry names.
    pub path: String,
    /// When it was last used (FILETIME).
    pub last_used: u64,
    pub pinned: bool,
    /// How often it was used (Windows 10 on).
    pub interactions: Option<u32>,
    /// The machine and droids the entry carries, as a shortcut's tracker block has them.
    pub tracker: Tracker,
    /// The shortcut in its stream.
    pub link: Result<Link, String>,
}

/// Reads an automatic destinations file.
pub fn automatic(data: &[u8]) -> Result<Automatic, String> {
    let mut cf = cfb::CompoundFile::open(Cursor::new(data)).map_err(|e| e.to_string())?;
    let has_list = cf.is_stream("/DestList");
    let mut stream = |name: &str| -> Result<Vec<u8>, String> {
        let mut s = cf.open_stream(name).map_err(|e| format!("{name}: {e}"))?;
        let mut buf = vec![];
        s.read_to_end(&mut buf)
            .map_err(|e| format!("{name}: {e}"))?;
        Ok(buf)
    };
    // An app's list Windows made but never filled has no DestList: no entries.
    let list = if has_list {
        stream("/DestList")?
    } else {
        vec![0; 32]
    };
    let b = Bytes(&list);
    let version = b.u32(0)?;
    let count = b.u32(4)?;
    let last_entry = b.u32(16)?;
    let mut entries = vec![];
    let mut at = 32;
    for mru in 0..count as usize {
        let guid = |o: usize| -> Result<[u8; 16], String> {
            b.get(at + o, 16)?
                .try_into()
                .map_err(|_| "short GUID".into())
        };
        let tracker = af_fmt_lnk::droids(
            b.get(at + 72, 16)?,
            &guid(8)?,
            &guid(24)?,
            &guid(40)?,
            &guid(56)?,
        );
        // Windows 7 and 8 have an 8-byte entry number and no use count.
        let (number, path_at, interactions) = if version >= 3 {
            (b.u32(at + 88)?, at + 128, Some(b.u32(at + 116)?))
        } else {
            (b.u32(at + 88)?, at + 112, None)
        };
        let chars = usize::from(b.u16(path_at)?);
        let path = utf16(b.get(path_at + 2, chars * 2)?);
        let pin = b.u32(at + 108)?;
        let link = stream(&format!("/{number:x}")).and_then(|d| af_fmt_lnk::read(&d));
        entries.push(Entry {
            number,
            mru,
            path,
            last_used: b.u64(at + 100)?,
            pinned: pin != u32::MAX,
            interactions,
            tracker,
            link,
        });
        // Windows 10 entries end with 4 more bytes.
        at = path_at + 2 + chars * 2 + if version >= 3 { 4 } else { 0 };
    }
    let listed: Vec<String> = entries.iter().map(|e| format!("{:x}", e.number)).collect();
    let unlisted = cf
        .read_root_storage()
        .filter(|e| e.is_stream() && !e.name().starts_with("DestList"))
        .map(|e| e.name().to_string())
        .filter(|n| !listed.contains(n))
        .collect();
    Ok(Automatic {
        version,
        last_entry,
        entries,
        unlisted,
    })
}

/// The shortcut header: its size and `ShellLink`'s class ID.
const LINK_HEADER: [u8; 20] = [
    0x4C, 0, 0, 0, 0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46,
];

/// The shortcuts of a custom destinations file, in order; an empty list has none.
pub fn custom(data: &[u8]) -> Vec<Result<Link, String>> {
    let starts: Vec<usize> = data
        .windows(LINK_HEADER.len())
        .enumerate()
        .filter(|(_, w)| *w == LINK_HEADER)
        .map(|(i, _)| i)
        .collect();
    starts
        .iter()
        .enumerate()
        .map(|(i, &s)| af_fmt_lnk::read(&data[s..starts.get(i + 1).copied().unwrap_or(data.len())]))
        .collect()
}

/// UTF-16LE.
fn utf16(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    String::from_utf16_lossy(&units)
}

/// Bounds-checked little-endian reads.
#[derive(Clone, Copy)]
struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn get(self, at: usize, len: usize) -> Result<&'a [u8], String> {
        self.0
            .get(at..at.checked_add(len).ok_or("offset overflow")?)
            .ok_or_else(|| format!("DestList ends before byte {}", at + len))
    }
    fn u16(self, at: usize) -> Result<u16, String> {
        Ok(u16::from_le_bytes(
            self.get(at, 2)?.try_into().expect("2 bytes"),
        ))
    }
    fn u32(self, at: usize) -> Result<u32, String> {
        Ok(u32::from_le_bytes(
            self.get(at, 4)?.try_into().expect("4 bytes"),
        ))
    }
    fn u64(self, at: usize) -> Result<u64, String> {
        Ok(u64::from_le_bytes(
            self.get(at, 8)?.try_into().expect("8 bytes"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_custom_list_has_no_shortcuts() {
        // The 24-byte file Windows leaves for an app with no tasks.
        assert!(custom(&[2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xAB, 0xFB, 0xBF, 0xBA]).is_empty());
    }

    /// A Windows 10 list (DestList version 4) with one pinned entry and its shortcut, plus a
    /// shortcut stream no entry names.
    #[test]
    fn a_windows_10_list_reads_its_entry_and_shortcut() {
        use std::io::Write;
        let mut link = LINK_HEADER.to_vec();
        link.resize(0x4C, 0);
        link[0x1C..0x24].copy_from_slice(&134_209_761_868_128_675u64.to_le_bytes());
        link.extend([0u8; 4]); // no extra data blocks
        let path: Vec<u8> = "F:\\key.txt"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let mut list = vec![0u8; 32];
        list[0..4].copy_from_slice(&4u32.to_le_bytes());
        list[4..8].copy_from_slice(&1u32.to_le_bytes());
        list[16..20].copy_from_slice(&7u32.to_le_bytes());
        let mut e = vec![0u8; 128];
        e[72..79].copy_from_slice(b"desktop");
        e[88..92].copy_from_slice(&0xau32.to_le_bytes());
        e[100..108].copy_from_slice(&134_209_761_868_128_675u64.to_le_bytes());
        e[108..112].copy_from_slice(&0u32.to_le_bytes()); // pinned in place 0
        e[116..120].copy_from_slice(&3u32.to_le_bytes());
        list.extend(e);
        list.extend(u16::try_from(path.len() / 2).unwrap().to_le_bytes());
        list.extend(&path);
        list.extend([0u8; 4]);
        let mut cf = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
        for (name, data) in [("/DestList", &list), ("/a", &link), ("/b", &link)] {
            cf.create_stream(name).unwrap().write_all(data).unwrap();
        }
        let bytes = cf.into_inner().into_inner();
        let a = automatic(&bytes).unwrap();
        assert_eq!(
            (a.version, a.last_entry, a.unlisted.clone()),
            (4, 7, vec!["b".into()])
        );
        let e = &a.entries[0];
        assert_eq!(
            (e.number, e.mru, e.path.as_str(), e.pinned, e.interactions),
            (10, 0, "F:\\key.txt", true, Some(3))
        );
        assert_eq!(e.tracker.machine_id, "desktop");
        assert_eq!(e.last_used, 134_209_761_868_128_675);
        assert_eq!(e.link.as_ref().unwrap().created, 134_209_761_868_128_675);
        assert_eq!(custom(&[&b"head"[..], &link, &link].concat()).len(), 2);
    }

    #[test]
    fn not_a_compound_file_is_an_error() {
        assert!(automatic(b"not a jump list").is_err());
    }
}
