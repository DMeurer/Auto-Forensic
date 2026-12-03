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

/// The byte ranges a FAT or exFAT volume uses (system area and allocated clusters), for checking
/// an earlier file system beneath it (U8).
pub fn used_ranges(volume: Arc<dyn ByteSource>) -> io::Result<Vec<(u64, u64)>> {
    Ok(FatFs::open(SourceReader::new(volume))
        .map_err(err)?
        .used_ranges())
}

/// A folder to read: through an entry, with whether its clusters must be checked (a deleted
/// folder, or any folder of an earlier file system, may hold other data now), or at a cluster no
/// entry points at (an orphan, checked when found).
enum Dir {
    Id(fat::FileId, bool),
    Cluster(u32),
}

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
    /// What became of each deleted file's clusters (U4, U6).
    reuse: HashMap<FileId, Reuse>,
    /// An earlier file system found under the current one (U8): none of its entries is
    /// allocated any more.
    earlier: bool,
    /// For an earlier file system: the byte ranges the current ones use, sorted.
    written_over: Vec<(u64, u64)>,
    /// The boot sector's OEM name and what its boot code says, on the root entry for U9.
    boot: Vec<(Kind, String)>,
}

/// Who holds a deleted file's clusters now.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Reuse {
    /// `recoverable`, `moved`, `renamed`, `partly overwritten` or `overwritten`.
    content: &'static str,
    /// The live file it was moved to, or the files written over it.
    by: Vec<FileId>,
}

/// An ID as `fs.timeline` writes it into a record's locator (`fat.entry:<hex>`).
fn id_text(id: &FileId) -> String {
    let hex: String = id.value.iter().map(|b| format!("{b:02x}")).collect();
    format!("{}:{hex}", id.scheme)
}

/// When an entry was written on this volume, as one number that sorts like the time: its
/// creation time (date word, time word, 10 ms count). Not the modification time, which a copy
/// keeps from its source.
fn stamp(n: &Node) -> Option<u64> {
    n.created_raw
        .filter(|r| r.date != 0)
        .map(|r| (u64::from(r.date) << 24) | (u64::from(r.time) << 8) | u64::from(r.tenths))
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

/// The parent of an entry whose folder no entry points at: its folder's cluster with a slot
/// that holds nothing.
fn orphan_parent(id: fat::FileId) -> FileId {
    let cluster = dir_cluster(id).unwrap_or(0);
    file_id(fat::FileId::Entry {
        dir_cluster: cluster,
        index: u16::MAX,
    })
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

/// The boot sector's OEM name (`fat.oem_name`, who formatted it says `MSDOS5.0`, `mkfs.fat`,
/// `android`) and the text in its boot code (`fat.boot_code`: Windows' `BOOTMGR` messages,
/// mkfs.fat's "This is not a bootable disk"), or `empty` when the code is all zeros (exfatprogs).
fn boot_attrs(boot: &[u8], variant: FatVariant) -> Vec<(Kind, String)> {
    let code = match variant {
        FatVariant::ExFat => boot.get(120..510),
        FatVariant::Fat32 => boot.get(90..510),
        _ => boot.get(62..510),
    }
    .unwrap_or_default();
    let text = if code.iter().all(|&b| b == 0) {
        "empty".to_string()
    } else {
        code.split(|b| !(0x20..0x7f).contains(b))
            .filter(|run| run.len() >= 6)
            .map(|run| String::from_utf8_lossy(run).trim().to_string())
            .collect::<Vec<_>>()
            .join("; ")
    };
    let oem = String::from_utf8_lossy(boot.get(3..11).unwrap_or_default())
        .trim_end()
        .to_string();
    vec![(kind("fat.oem_name"), oem), (kind("fat.boot_code"), text)]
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
    /// Opens an earlier file system found under the current one (U8): its entries are read as
    /// it had them, and none is allocated, as the volume is now someone else's. `written_over`
    /// are the byte ranges (from this volume's start) the file systems on top use: a file there
    /// is marked as overwritten by the current file system.
    pub fn open_earlier(
        volume: Arc<dyn ByteSource>,
        written_over: &[(u64, u64)],
    ) -> io::Result<Self> {
        let mut fat = Self::open(volume)?;
        fat.earlier = true;
        fat.written_over = written_over.to_vec();
        fat.written_over.sort_unstable();
        Ok(fat)
    }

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
            reuse: HashMap::new(),
            earlier: false,
            written_over: vec![],
            boot: boot_attrs(&boot, variant),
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
        let nodes = fat.walk();
        // Folders by first cluster; a live folder wins over a deleted one with the same start.
        let mut found: Vec<(u32, FileId, bool)> = nodes
            .iter()
            .filter(|n| n.is_dir && n.first_cluster >= 2)
            .map(|n| (n.first_cluster, file_id(n.id), !n.is_deleted))
            .collect();
        found.sort_by_key(|(_, _, live)| *live);
        for (c, id, _) in found {
            fat.folders.insert(c, id);
        }
        fat.reuse = fat.reuse_of(&nodes);
        Ok(fat)
    }

    /// For each deleted file, who holds its clusters now (U4, U6). A live file with the same
    /// first cluster and size is where it was moved (Windows moves within a volume by writing a
    /// new entry and deleting the old one), or renamed when in the same folder. Otherwise every live entry, and every deleted file
    /// written to the volume later (created later), that has one of its clusters wrote over it.
    /// shortcut(AF-43): compares every deleted file with every entry; index clusters if a large card
    /// gets slow.
    fn reuse_of(&self, nodes: &[Node]) -> HashMap<FileId, Reuse> {
        let g = self.fs.geometry();
        let size = u64::from(g.cluster_size).max(1);
        let clusters = |n: &Node| -> Vec<(u64, u64)> {
            self.fs
                .runs(n.id)
                .unwrap_or_default()
                .into_iter()
                .filter(|(off, _)| *off >= g.data_start)
                .map(|(off, len)| {
                    let a = (off - g.data_start) / size;
                    (a, a + len.div_ceil(size))
                })
                .collect()
        };
        let all: Vec<(&Node, Vec<(u64, u64)>)> = nodes
            .iter()
            .filter(|n| n.first_cluster >= 2)
            .map(|n| (n, clusters(n)))
            .collect();
        let mut out = HashMap::new();
        for (d, mine) in all
            .iter()
            .filter(|(n, _)| n.is_deleted && !n.is_dir && n.size > 0)
        {
            let total: u64 = mine.iter().map(|(a, b)| b - a).sum();
            if total == 0 {
                continue;
            }
            let moved = all.iter().find(|(l, _)| {
                !l.is_deleted && !l.is_dir && l.first_cluster == d.first_cluster && l.size == d.size
            });
            if let Some((l, _)) = moved {
                // In the same folder it is a rename, as L11 counts on NTFS: mostly programs and
                // Windows Update writing through a temporary name.
                let content = if dir_cluster(l.id) == dir_cluster(d.id) {
                    "renamed"
                } else {
                    "moved"
                };
                out.insert(
                    file_id(d.id),
                    Reuse {
                        content,
                        by: vec![file_id(l.id)],
                    },
                );
                continue;
            }
            let mut covered = vec![];
            let mut by = vec![];
            for (o, theirs) in &all {
                let later = !o.is_deleted
                    || (!o.is_dir && matches!((stamp(o), stamp(d)), (Some(a), Some(b)) if a > b));
                if o.id == d.id || !later {
                    continue;
                }
                let before = covered.len();
                for &(a, b) in mine {
                    for &(c, e) in theirs {
                        if a.max(c) < b.min(e) {
                            covered.push((a.max(c), b.min(e)));
                        }
                    }
                }
                if covered.len() > before {
                    by.push(file_id(o.id));
                }
            }
            covered.sort_unstable();
            let mut taken = 0;
            let mut run: Option<(u64, u64)> = None;
            for (a, b) in covered {
                run = match run {
                    Some((x, y)) if a <= y => Some((x, y.max(b))),
                    Some((x, y)) => {
                        taken += y - x;
                        Some((a, b))
                    }
                    None => Some((a, b)),
                };
            }
            taken += run.map_or(0, |(x, y)| y - x);
            let content = match taken {
                0 => "recoverable",
                t if t >= total => "overwritten",
                _ => "partly overwritten",
            };
            out.insert(file_id(d.id), Reuse { content, by });
        }
        out
    }

    /// Every entry below the root, folders first in breadth, live and deleted, without `.`,
    /// `..`, long-name pieces and the volume label; then the orphans (U5): entries in free
    /// clusters that read as a folder no walk reaches, and below them. A folder is read once even
    /// if two entries point at it.
    fn walk(&self) -> Vec<Node> {
        let mut out = vec![];
        let mut seen = HashSet::new();
        let mut queue = VecDeque::from([Dir::Id(fat::FileId::Root, self.earlier)]);
        // Orphans come after the tree, so a folder the tree reaches is never taken for one.
        let mut orphans = None;
        // Every cluster of the folders read, so the search doesn't find them again.
        let mut covered: HashSet<u32> = HashSet::new();
        loop {
            let Some(dir) = queue.pop_front() else {
                if orphans.is_some() {
                    break;
                }
                // An earlier file system's FAT is no one's now: search its allocated clusters too.
                let found = self
                    .fs
                    .directory_like_clusters(!self.earlier)
                    .unwrap_or_default();
                queue.extend(
                    found
                        .iter()
                        .filter(|c| !covered.contains(c))
                        .map(|&c| Dir::Cluster(c)),
                );
                orphans = Some(found);
                continue;
            };
            let read = match dir {
                Dir::Id(id, checked) => {
                    covered.extend(self.clusters(id));
                    if checked {
                        self.fs.read_dir_checked(id)
                    } else {
                        self.fs.read_dir(id)
                    }
                }
                Dir::Cluster(c) if seen.insert(c) && covered.insert(c) => self.fs.read_dir_at(c),
                Dir::Cluster(_) => continue,
            };
            // A deleted folder's clusters may be gone: what can't be read is left out.
            let Ok(nodes) = read else {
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
                    queue.push_back(Dir::Id(n.id, n.is_deleted || self.earlier));
                }
                out.push(n);
            }
        }
        out
    }

    /// How much of an earlier file's data the current file systems use: `all` or `partly`.
    fn current_over(&self, n: &Node) -> Option<&'static str> {
        let runs = self.fs.runs(n.id).ok()?;
        let total: u64 = runs.iter().map(|(_, l)| l).sum();
        let mut hit = 0u64;
        for (a, l) in &runs {
            for (b, m) in &self.written_over {
                let (lo, hi) = ((*a).max(*b), (a + l).min(b + m));
                hit += hi.saturating_sub(lo);
            }
        }
        match hit {
            0 => None,
            h if h >= total => Some("all"),
            _ => Some("partly"),
        }
    }

    /// The clusters of an entry's data (a folder's: its chain), by their numbers.
    fn clusters(&self, id: fat::FileId) -> Vec<u32> {
        let g = self.fs.geometry();
        let size = u64::from(g.cluster_size).max(1);
        self.fs
            .runs(id)
            .unwrap_or_default()
            .into_iter()
            .filter(|(off, _)| *off >= g.data_start)
            .flat_map(|(off, len)| {
                let first = (off - g.data_start) / size + 2;
                (first..first + len.div_ceil(size)).filter_map(|c| u32::try_from(c).ok())
            })
            .collect()
    }

    fn build(&self, n: &Node) -> Entry {
        let id = file_id(n.id);
        let parent = dir_cluster(n.id)
            .and_then(|c| self.folders.get(&c).cloned())
            // An orphan's folder is unknown: an ID with no entry, so its path is `<orphan>/…`.
            .unwrap_or_else(|| orphan_parent(n.id));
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
            allocated: !n.is_deleted && !self.earlier,
            recovered: if self.earlier {
                Some(kind("fat.earlier_file_system"))
            } else {
                n.is_deleted.then(|| kind("fat.dir.deleted_entry"))
            },
            streams,
            attrs: {
                let mut a = vec![
                    (kind("fat.attributes"), format!("0x{:02X}", n.attributes)),
                    (kind("fat.first_cluster"), n.first_cluster.to_string()),
                ];
                // In the earlier file system the entry was live or already deleted.
                if self.earlier {
                    let state = if n.is_deleted { "deleted" } else { "live" };
                    a.push((kind("fat.earlier_state"), state.into()));
                    if !n.is_dir
                        && let Some(c) = self.current_over(n)
                    {
                        a.push((kind("fat.overwritten_by_current"), c.into()));
                    }
                }
                // A deleted file's FAT entries are free: its content is read as contiguous
                // clusters up to its size, which may be wrong for a fragmented file.
                if n.is_deleted && !n.is_dir {
                    a.push((kind("fat.clusters"), "assumed contiguous".into()));
                }
                if let Some(r) = self.reuse.get(&file_id(n.id)) {
                    a.push((kind("fat.content"), r.content.into()));
                    if !r.by.is_empty() {
                        let by = r.by.iter().map(id_text).collect::<Vec<_>>().join(", ");
                        let key = match r.content {
                            "moved" => "fat.moved_to",
                            "renamed" => "fat.renamed_to",
                            _ => "fat.overwritten_by",
                        };
                        a.push((kind(key), by));
                    }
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
            attrs: self.boot.clone(),
        }
    }
}

/// af's own views of a volume (U7), in the `fat.view` scheme: the first byte says which, the
/// rest is the real entry's `fat.entry` value. `<unallocated>` is every free cluster in order,
/// `<slack>/…` mirrors every live folder and holds each live file whose last cluster has a tail.
const UNALLOCATED: u8 = 1;
const SLACK_FILE: u8 = 2;
/// `<slack>` itself (no rest), or its mirror of a real folder.
const SLACK_DIR: u8 = 3;

fn view_id(tag: u8, of: &FileId) -> FileId {
    let mut value = vec![tag];
    value.extend(&of.value);
    FileId {
        scheme: kind("fat.view"),
        value,
    }
}

/// A view entry: no times, so no events; allocated, as nothing else claims these bytes.
fn view_entry(
    id: FileId,
    folder: bool,
    name: Name,
    parent: FileId,
    size: u64,
    what: String,
) -> Entry {
    Entry {
        id,
        kind: if folder {
            EntryKind::Folder
        } else {
            EntryKind::File
        },
        names: vec![EntryName {
            parent,
            name,
            kind: kind("fs.name"),
            alias: false,
        }],
        times: vec![],
        allocated: true,
        recovered: None,
        streams: if folder {
            vec![]
        } else {
            vec![StreamInfo {
                name: StreamName::Default,
                kind: kind("fs.data"),
                size,
            }]
        },
        attrs: vec![(kind("fat.view"), what)],
    }
}

impl Fat {
    /// The free clusters and the sectors after the last cluster as byte ranges, in order, as
    /// TSK's `blkls` gives them. None for exFAT
    /// or an earlier file system.
    /// shortcut(AF-22): exFAT keeps its free clusters in its allocation bitmap, which the fork doesn't
    /// read yet; add it with exFAT orphans.
    fn free_ranges(&self) -> Option<Vec<(u64, u64)>> {
        if self.exfat || self.earlier {
            return None;
        }
        let g = self.fs.geometry();
        // The sectors after the last cluster are no one's either (TSK's `blkls` gives them too).
        let end = (g.total_sectors * u64::from(g.bytes_per_sector)).min(self.volume.len());
        let (mut out, mut at) = (vec![], g.data_start);
        for (s, l) in self.fs.used_ranges() {
            if s > at && at < end {
                out.push((at, s.min(end) - at));
            }
            at = at.max(s + l);
        }
        if at < end {
            out.push((at, end - at));
        }
        Some(out)
    }

    /// A live file's slack: the bytes after its data up to the end of its last cluster.
    /// shortcut(AF-23): deleted files have none, as their clusters are only assumed.
    fn slack(&self, n: &Node) -> Option<(u64, u64)> {
        if n.is_dir || n.is_deleted || self.earlier {
            return None;
        }
        let size = u64::from(self.fs.geometry().cluster_size);
        let (off, len) = *self.fs.runs(n.id).ok()?.last()?;
        let tail = len % size;
        (tail != 0).then(|| (off + len, size - tail))
    }

    fn unallocated_entry(&self) -> Option<Entry> {
        let size = self.free_ranges()?.iter().map(|(_, l)| l).sum();
        Some(view_entry(
            view_id(UNALLOCATED, &root_id()),
            false,
            text("<unallocated>"),
            root_id(),
            size,
            "free clusters".into(),
        ))
    }

    fn slack_root(&self) -> Entry {
        view_entry(
            view_id(SLACK_DIR, &root_id()),
            true,
            text("<slack>"),
            root_id(),
            0,
            "file slack".into(),
        )
    }

    /// `real`'s mirror under `<slack>`: its long name in its folder's mirror.
    fn mirror(&self, tag: u8, real: &Entry, size: u64, what: String) -> Option<Entry> {
        let n = real.names.iter().find(|n| !n.alias)?;
        Some(view_entry(
            view_id(tag, &real.id),
            tag == SLACK_DIR,
            n.name.clone(),
            view_id(SLACK_DIR, &n.parent),
            size,
            what,
        ))
    }

    fn slack_entry(&self, n: &Node) -> Option<Entry> {
        let (_, len) = self.slack(n)?;
        let real = self.build(n);
        self.mirror(
            SLACK_FILE,
            &real,
            len,
            format!("slack of {}", id_text(&real.id)),
        )
    }

    /// The views after the walk: `<unallocated>`, `<slack>` with a mirror of every live folder
    /// (parents first, as the walk goes in breadth), then the files that have slack.
    fn views(&self, nodes: &[Node], entries: &[Entry]) -> Vec<Entry> {
        if self.earlier {
            return vec![];
        }
        let mut out: Vec<Entry> = self.unallocated_entry().into_iter().collect();
        out.push(self.slack_root());
        out.extend(
            entries
                .iter()
                .filter(|e| e.kind == EntryKind::Folder && e.allocated && e.id != root_id())
                .filter_map(|e| {
                    self.mirror(SLACK_DIR, e, 0, format!("slack in {}", id_text(&e.id)))
                }),
        );
        out.extend(nodes.iter().filter_map(|n| self.slack_entry(n)));
        out
    }

    fn view(&self, id: &FileId) -> io::Result<Option<Entry>> {
        let Some((&tag, rest)) = id.value.split_first() else {
            return Ok(None);
        };
        let real = FileId {
            scheme: kind("fat.entry"),
            value: rest.to_vec(),
        };
        if self.earlier {
            return Ok(None);
        }
        Ok(match (tag, rest.is_empty()) {
            (UNALLOCATED, true) => self.unallocated_entry(),
            (SLACK_DIR, true) => Some(self.slack_root()),
            (SLACK_DIR, false) => self
                .entry(&real)?
                .filter(|e| e.kind == EntryKind::Folder && e.allocated)
                .and_then(|e| {
                    self.mirror(SLACK_DIR, &e, 0, format!("slack in {}", id_text(&e.id)))
                }),
            (SLACK_FILE, false) => match native(&real).map(|n| self.fs.meta(n)) {
                Some(Ok(node)) => self.slack_entry(&node),
                _ => None,
            },
            _ => None,
        })
    }

    /// A view's bytes: its ranges of the volume, one after the other.
    fn view_bytes(&self, id: &FileId) -> io::Result<Option<Arc<dyn ByteSource>>> {
        let ranges = match id.value.split_first() {
            Some((&UNALLOCATED, [])) => self.free_ranges(),
            Some((&SLACK_FILE, rest)) => native(&FileId {
                scheme: kind("fat.entry"),
                value: rest.to_vec(),
            })
            .and_then(|n| self.fs.meta(n).ok())
            .and_then(|node| self.slack(&node))
            .map(|r| vec![r]),
            _ => None,
        };
        let Some(ranges) = ranges else {
            return Ok(None);
        };
        let hex: String = id.value.iter().map(|b| format!("{b:02x}")).collect();
        let loc = self
            .volume
            .locator()
            .child("fs.file", &format!("fat.view={hex}"));
        Ok(Some(Arc::new(ExtentSource::new(
            self.volume.clone(),
            extents(ranges),
            loc,
        )?)))
    }
}

/// Byte ranges of the volume laid end to end.
fn extents(ranges: Vec<(u64, u64)>) -> Vec<Extent> {
    let mut at = 0;
    ranges
        .into_iter()
        .map(|(off, len)| {
            let e = Extent {
                start: at,
                len,
                target: ExtentTarget::Parent(off),
            };
            at += len;
            e
        })
        .collect()
}

impl FileSystem for Fat {
    fn info(&self) -> &FsInfo {
        &self.info
    }

    fn root(&self) -> FileId {
        root_id()
    }

    fn entry(&self, id: &FileId) -> io::Result<Option<Entry>> {
        if id.scheme.as_str() == "fat.view" {
            return self.view(id);
        }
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
        // An earlier file system has no allocated entries to list.
        if self.earlier {
            return Ok(vec![]);
        }
        let mirror = dir.scheme.as_str() == "fat.view";
        let real = match dir.value.split_first() {
            Some((&SLACK_DIR, rest)) if mirror => FileId {
                scheme: kind("fat.entry"),
                value: rest.to_vec(),
            },
            _ if mirror => return Ok(vec![]),
            _ => dir.clone(),
        };
        let Some(d) = native(&real) else {
            return Ok(vec![]);
        };
        let nodes = self.fs.read_dir(d).map_err(err)?;
        let mut out = vec![];
        for n in nodes {
            if n.is_deleted || n.is_volume_label || n.name == "." || n.name == ".." {
                continue;
            }
            let id = file_id(n.id);
            if mirror {
                // Under `<slack>`: every live folder, and the files that have slack.
                if n.is_dir {
                    out.push((text(&n.name), view_id(SLACK_DIR, &id)));
                } else if self.slack(&n).is_some() {
                    out.push((text(&n.name), view_id(SLACK_FILE, &id)));
                }
                continue;
            }
            // The 8.3 name is listed too, as lookups find it.
            if !self.exfat && !n.short_name.is_empty() && n.short_name != n.name {
                out.push((text(&n.short_name), id.clone()));
            }
            out.push((text(&n.name), id));
        }
        if !mirror && d == fat::FileId::Root {
            out.extend(
                self.unallocated_entry()
                    .into_iter()
                    .chain([self.slack_root()])
                    .map(|e| (e.names[0].name.clone(), e.id)),
            );
        }
        Ok(out)
    }

    fn all(&self) -> Box<dyn Iterator<Item = io::Result<Entry>> + '_> {
        let nodes = self.walk();
        let mut out: Vec<Entry> = std::iter::once(self.root_entry())
            .chain(nodes.iter().map(|n| self.build(n)))
            .collect();
        out.extend(self.views(&nodes, &out));
        Box::new(out.into_iter().map(Ok))
    }

    fn open(&self, id: &FileId, stream: &StreamName) -> io::Result<Option<Arc<dyn ByteSource>>> {
        if *stream != StreamName::Default {
            return Ok(None);
        }
        if id.scheme.as_str() == "fat.view" {
            return self.view_bytes(id);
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
        let extents = extents(self.fs.runs(n).map_err(err)?);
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
