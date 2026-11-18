//! FAT12, FAT16, FAT32 and exFAT as an [`af_core::fs::FileSystem`] (piece U1), on our fork of
//! `fat-core`.
//!
//! An entry is a directory slot: its [`FileId`] (`fat.entry`) is the first cluster of the
//! folder that holds it and the slot's index there, so a deleted entry keeps its own ID. The
//! root has an empty value. `all()` walks the tree from the root, into deleted folders too.
//!
//! Times stay raw: FAT keeps local time without a zone (`dos_local`), the access time is a date
//! only, and exFAT may add the offset from UTC, which then makes the zone known.

use af_core::bytes::{ByteSource, Extent, ExtentSource, ExtentTarget, SourceReader};
use af_core::fs::{
    Entry, EntryKind, EntryName, FileSystem, FsInfo, StreamInfo, StreamName, TimeName, TimeRole,
};
use af_core::ids::FileId;
use af_core::names::Kind;
use af_core::path::{CasePolicy, Name};
use af_core::time::{Precision, Time, Zone};
use fat::{FatError, FatFs, FatVariant, Node, RawTimestamp};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::sync::Arc;

/// FAT's directory attribute bits that make an entry a long-name piece or a volume label.
const ATTR_VOLUME_LABEL: u32 = 0x08;

/// A FAT or exFAT volume.
pub struct Fat {
    fs: FatFs<SourceReader>,
    volume: Arc<dyn ByteSource>,
    info: FsInfo,
    exfat: bool,
    /// Each folder's first cluster to the folder's own ID, for parents. The root's clusters
    /// (and FAT12/16's fixed root marker) map to the root.
    folders: HashMap<u32, FileId>,
}

fn err(e: FatError) -> io::Error {
    match e {
        FatError::Io { op, source } => io::Error::new(source.kind(), format!("{op}: {source}")),
        e => io::Error::new(io::ErrorKind::InvalidData, e.to_string()),
    }
}

fn kind(name: &str) -> Kind {
    Kind::new(name).expect("a valid built-in name")
}

fn text(s: &str) -> Name {
    Name::from_text(s, af_core::path::NameKind::Utf16)
}

fn root_id() -> FileId {
    FileId {
        scheme: kind("fat.entry"),
        value: vec![],
    }
}

fn file_id(id: fat::FileId) -> FileId {
    match id {
        fat::FileId::Root => root_id(),
        fat::FileId::Entry { dir_cluster, index } => {
            let mut value = dir_cluster.to_le_bytes().to_vec();
            value.extend(index.to_le_bytes());
            FileId {
                scheme: kind("fat.entry"),
                value,
            }
        }
    }
}

fn native(id: &FileId) -> Option<fat::FileId> {
    if id.scheme.as_str() != "fat.entry" {
        return None;
    }
    match id.value.as_slice() {
        [] => Some(fat::FileId::Root),
        [a, b, c, d, i, j] => Some(fat::FileId::Entry {
            dir_cluster: u32::from_le_bytes([*a, *b, *c, *d]),
            index: u16::from_le_bytes([*i, *j]),
        }),
        _ => None,
    }
}

/// The folder an entry's ID says holds it.
fn dir_cluster(id: fat::FileId) -> Option<u32> {
    match id {
        fat::FileId::Root => None,
        fat::FileId::Entry { dir_cluster, .. } => Some(dir_cluster),
    }
}

/// Time names: (name, role, precision) for FAT and for exFAT.
const FAT_TIMES: [(&str, TimeRole, Precision); 3] = [
    ("fat.created", TimeRole::Created, Precision::TEN_MS),
    ("fat.modified", TimeRole::Modified, Precision::TWO_SECONDS),
    ("fat.accessed", TimeRole::Accessed, Precision::DAY),
];
const EXFAT_TIMES: [(&str, TimeRole, Precision); 3] = [
    ("exfat.created", TimeRole::Created, Precision::TEN_MS),
    ("exfat.modified", TimeRole::Modified, Precision::TEN_MS),
    ("exfat.accessed", TimeRole::Accessed, Precision::TWO_SECONDS),
];

/// A FAT time from its stored words: the creation time has a 10 ms count, the modification time
/// none, the access time is a date.
fn fat_time(role: TimeRole, r: &RawTimestamp) -> Time {
    match role {
        TimeRole::Created => Time::from_dos_local(r.date, r.time, Some(r.tenths)),
        TimeRole::Accessed => Time::from_dos_local_date(r.date),
        _ => Time::from_dos_local(r.date, r.time, None),
    }
}

/// An exFAT time: creation and modification have a 10 ms count, access none; each may carry
/// its offset from UTC.
fn exfat_time(role: TimeRole, r: &RawTimestamp) -> Time {
    let count = (role != TimeRole::Accessed).then_some(r.tenths);
    let t = Time::from_dos_local(r.date, r.time, count);
    match r.utc_offset_minutes {
        Some(m) => t.with_local_offset(m, false),
        None => t,
    }
}

/// The boot sector's volume serial as eight hex digits, and its label unless it is the
/// `NO NAME` placeholder (exFAT keeps its label in the root folder instead).
fn boot_fields(boot: &[u8], variant: FatVariant) -> (Option<String>, Option<String>) {
    let (serial_at, label_at) = match variant {
        FatVariant::ExFat => (100, None),
        FatVariant::Fat32 => (0x43, Some(0x47)),
        _ => (0x27, Some(0x2B)),
    };
    let serial = boot
        .get(serial_at..serial_at + 4)
        .map(|b| format!("{:08X}", u32::from_le_bytes([b[0], b[1], b[2], b[3]])));
    let label = label_at
        .and_then(|at| boot.get(at..at + 11))
        .map(|b| String::from_utf8_lossy(b).trim_end().to_string())
        .filter(|l| !l.is_empty() && l != "NO NAME");
    (serial, label)
}

impl Fat {
    /// Opens the FAT or exFAT volume in `volume`, such as a partition view.
    pub fn open(volume: Arc<dyn ByteSource>) -> io::Result<Self> {
        let fs = FatFs::open(SourceReader::new(volume.clone())).map_err(err)?;
        let variant = fs.variant();
        let exfat = variant == FatVariant::ExFat;
        let mut boot = vec![0u8; 512];
        volume.read_exact_at(0, &mut boot)?;
        let (serial, boot_label) = boot_fields(&boot, variant);
        let (name, times) = match variant {
            FatVariant::Fat12 => ("fs.fat12", FAT_TIMES),
            FatVariant::Fat16 => ("fs.fat16", FAT_TIMES),
            FatVariant::Fat32 => ("fs.fat32", FAT_TIMES),
            FatVariant::ExFat => ("fs.exfat", EXFAT_TIMES),
        };
        let mut fat = Self {
            fs,
            volume,
            info: FsInfo {
                kind: kind(name),
                case: CasePolicy::Insensitive,
                label: None,
                serial,
                time_names: times
                    .iter()
                    .map(|(n, role, precision)| TimeName {
                        name: kind(n),
                        role: *role,
                        precision: *precision,
                        zone: Zone::Unknown,
                    })
                    .collect(),
                finds_deleted: true,
            },
            exfat,
            folders: HashMap::new(),
        };
        let root = fat.fs.read_dir(fat::FileId::Root).map_err(err)?;
        // The root's entries name it by its first cluster (or FAT12/16's fixed-root marker).
        for n in &root {
            if let Some(c) = dir_cluster(n.id) {
                fat.folders.insert(c, root_id());
            }
        }
        fat.folders
            .insert(fat.fs.geometry().root_cluster, root_id());
        let label = root
            .iter()
            .find(|n| n.is_volume_label && !n.is_deleted)
            .map(|n| n.name.trim_end().to_string());
        fat.info.label = label.or(boot_label);
        // Folders by first cluster; a live folder wins over a deleted one with the same start.
        let mut found: Vec<(u32, FileId, bool)> = fat
            .walk()
            .into_iter()
            .filter(|n| n.is_dir && n.first_cluster >= 2)
            .map(|n| (n.first_cluster, file_id(n.id), !n.is_deleted))
            .collect();
        found.sort_by_key(|(_, _, live)| *live);
        for (c, id, _) in found {
            fat.folders.insert(c, id);
        }
        Ok(fat)
    }

    /// Every entry below the root, folders first in breadth, live and deleted, without `.`,
    /// `..`, long-name pieces and the volume label. A folder is read once even if two entries
    /// point at it.
    fn walk(&self) -> Vec<Node> {
        let mut out = vec![];
        let mut seen = HashSet::new();
        let mut queue = VecDeque::from([fat::FileId::Root]);
        while let Some(dir) = queue.pop_front() {
            // A deleted folder's clusters may be gone: what can't be read is left out.
            let Ok(nodes) = self.fs.read_dir(dir) else {
                continue;
            };
            for n in nodes {
                if n.is_volume_label || n.attributes & ATTR_VOLUME_LABEL != 0 && !self.exfat {
                    continue;
                }
                if n.name == "." || n.name == ".." {
                    continue;
                }
                if n.is_dir && n.first_cluster >= 2 && seen.insert(n.first_cluster) {
                    queue.push_back(n.id);
                }
                out.push(n);
            }
        }
        out
    }

    fn build(&self, n: &Node) -> Entry {
        let id = file_id(n.id);
        let parent = dir_cluster(n.id)
            .and_then(|c| self.folders.get(&c).cloned())
            .unwrap_or_else(root_id);
        let mut names = vec![EntryName {
            parent: parent.clone(),
            name: text(&n.name),
            kind: kind(if self.exfat {
                "exfat.name"
            } else {
                "fat.name.long"
            }),
            alias: false,
        }];
        if !self.exfat && !n.short_name.is_empty() && n.short_name != n.name {
            names.push(EntryName {
                parent,
                name: text(&n.short_name),
                kind: kind("fat.name.short"),
                alias: true,
            });
        }
        let (table, convert): (_, fn(TimeRole, &RawTimestamp) -> Time) = if self.exfat {
            (EXFAT_TIMES, exfat_time)
        } else {
            (FAT_TIMES, fat_time)
        };
        let times = table
            .iter()
            .zip([n.created_raw, n.modified_raw, n.accessed_raw])
            .filter_map(|((name, role, _), raw)| Some((kind(name), convert(*role, &raw?))))
            .collect();
        let streams = if n.is_dir {
            vec![]
        } else {
            vec![StreamInfo {
                name: StreamName::Default,
                kind: kind("fs.data"),
                size: n.size,
            }]
        };
        Entry {
            id,
            kind: if n.is_dir {
                EntryKind::Folder
            } else {
                EntryKind::File
            },
            names,
            times,
            allocated: !n.is_deleted,
            recovered: n.is_deleted.then(|| kind("fat.dir.deleted_entry")),
            streams,
            attrs: {
                let mut a = vec![
                    (kind("fat.attributes"), format!("0x{:02X}", n.attributes)),
                    (kind("fat.first_cluster"), n.first_cluster.to_string()),
                ];
                // A deleted file's FAT entries are free: its content is read as contiguous
                // clusters up to its size, which may be wrong for a fragmented file.
                if n.is_deleted && !n.is_dir {
                    a.push((kind("fat.content"), "assumed contiguous".into()));
                }
                a
            },
        }
    }

    fn root_entry(&self) -> Entry {
        Entry {
            id: root_id(),
            kind: EntryKind::Folder,
            names: vec![],
            times: vec![],
            allocated: true,
            recovered: None,
            streams: vec![],
            attrs: vec![],
        }
    }
}

impl FileSystem for Fat {
    fn info(&self) -> &FsInfo {
        &self.info
    }

    fn root(&self) -> FileId {
        root_id()
    }

    fn entry(&self, id: &FileId) -> io::Result<Option<Entry>> {
        match native(id) {
            None => Ok(None),
            Some(fat::FileId::Root) => Ok(Some(self.root_entry())),
            Some(n) => match self.fs.meta(n) {
                Ok(node) if !node.is_volume_label => Ok(Some(self.build(&node))),
                // A slot that holds no entry (past its folder's end) is no entry, not an error.
                Ok(_) | Err(FatError::Corrupt(_)) => Ok(None),
                Err(e) => Err(err(e)),
            },
        }
    }

    fn list(&self, dir: &FileId) -> io::Result<Vec<(Name, FileId)>> {
        let Some(d) = native(dir) else {
            return Ok(vec![]);
        };
        let nodes = self.fs.read_dir(d).map_err(err)?;
        let mut out = vec![];
        for n in nodes {
            if n.is_deleted || n.is_volume_label || n.name == "." || n.name == ".." {
                continue;
            }
            let id = file_id(n.id);
            // The 8.3 name is listed too, as lookups find it.
            if !self.exfat && !n.short_name.is_empty() && n.short_name != n.name {
                out.push((text(&n.short_name), id.clone()));
            }
            out.push((text(&n.name), id));
        }
        Ok(out)
    }

    fn all(&self) -> Box<dyn Iterator<Item = io::Result<Entry>> + '_> {
        let root = std::iter::once(Ok(self.root_entry()));
        Box::new(root.chain(self.walk().into_iter().map(move |n| Ok(self.build(&n)))))
    }

    fn open(&self, id: &FileId, stream: &StreamName) -> io::Result<Option<Arc<dyn ByteSource>>> {
        if *stream != StreamName::Default {
            return Ok(None);
        }
        let Some(n) = native(id) else {
            return Ok(None);
        };
        let node = match self.fs.meta(n) {
            Ok(node) => node,
            Err(FatError::Corrupt(_)) => return Ok(None),
            Err(e) => return Err(err(e)),
        };
        if node.is_dir {
            return Ok(None);
        }
        let mut extents = vec![];
        let mut at = 0u64;
        for (off, len) in self.fs.runs(n).map_err(err)? {
            extents.push(Extent {
                start: at,
                len,
                target: ExtentTarget::Parent(off),
            });
            at += len;
        }
        // A size past the clusters the reader found reads as nothing more: the source ends there.
        let tag = match n {
            fat::FileId::Root => "root".to_string(),
            fat::FileId::Entry { dir_cluster, index } => format!("{dir_cluster}-{index}"),
        };
        let loc = self
            .volume
            .locator()
            .child("fs.file", &format!("fat.entry={tag}"));
        Ok(Some(Arc::new(ExtentSource::new(
            self.volume.clone(),
            extents,
            loc,
        )?)))
    }
}
