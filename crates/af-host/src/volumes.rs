//! The volumes of an image or device (pieces I7–I10): partitions, the stretches between them,
//! or the whole disk when it has no table (I9). Each is a view of the source, readable like it.
//!
//! A partition whose content is unknown is searched for a table of its own, so a GPT inside an
//! MBR partition (dfVFS `gpt_in_mbr.raw`) lists its partitions as `1/1`.
//!
//! The space between partitions is searched for the boot sector of an earlier FAT or exFAT file
//! system (U8): a card or stick partitioned again keeps the old one there, as the Android SD card
//! keeps the FAT16 Windows made at sector 135 before Android's at 2048. Each is listed as
//! `earlier1`, `earlier2`, ..., spanning what its boot sector says, over the volumes made since.

use af_core::bytes::{ByteSource, ExtentSource};
use af_fmt_volume::partition::{Scheme, gaps, read_table};
use af_fmt_volume::{Content, HEAD_LEN, detect};
use std::io;
use std::sync::Arc;

pub struct Volume {
    /// `whole` without a table; else the partition number (`1`, `5`), `gap1`, ..., with the
    /// containing partition first for nested tables (`1/1`).
    pub id: String,
    /// Bytes from the start of the source.
    pub start: u64,
    pub len: u64,
    /// The table entry, such as `mbr 0x0c FAT32`, or `unallocated`.
    pub description: String,
    pub content: Content,
    pub view: Arc<dyn ByteSource>,
    /// The kind of key a BitLocker volume was decrypted with ([`crate::bitlocker::unlock_listed`]);
    /// its `view` and `content` are then the plaintext's.
    pub unlocked: Option<&'static str>,
}

#[derive(Default)]
pub struct Listing {
    /// Ordered by start.
    pub volumes: Vec<Volume>,
    /// What was odd about the tables.
    pub notes: Vec<String>,
}

/// Lists the volumes of a source.
pub fn list(src: Arc<dyn ByteSource>) -> io::Result<Listing> {
    let mut out = Listing::default();
    walk(&src, 0, "", &mut out)?;
    earlier(&src, &mut out)?;
    out.volumes.sort_by_key(|v| v.start);
    Ok(out)
}

/// How far into a gap the search for an earlier boot sector goes: tables leave at most a few
/// MiB before the first partition.
/// shortcut(AF-51): a large unpartitioned stretch is searched only at its start; search all of it
/// with the deep search jobs (5d).
const EARLIER_SEARCH: u64 = 64 * 1024 * 1024;

/// FAT and exFAT boot sectors in the gaps between partitions, as volumes of their own.
fn earlier(src: &Arc<dyn ByteSource>, out: &mut Listing) -> io::Result<()> {
    let gaps: Vec<(String, u64, u64)> = out
        .volumes
        .iter()
        .filter(|v| v.id.starts_with("gap"))
        .map(|v| (v.id.clone(), v.start, v.len))
        .collect();
    let mut sector = [0u8; 512];
    for (gap, start, len) in gaps {
        for at in (start..start + len.min(EARLIER_SEARCH)).step_by(512) {
            if src.read_at(at, &mut sector)? < 512
                || sector[510..512] != [0x55, 0xAA]
                || !matches!(sector[0], 0xEB | 0xE9)
            {
                continue;
            }
            let mut head = vec![0u8; HEAD_LEN.min((src.len() - at) as usize)];
            src.read_exact_at(at, &mut head)?;
            let content = detect(&head);
            if !matches!(
                content,
                Content::Fat12 | Content::Fat16 | Content::Fat32 | Content::ExFat
            ) {
                continue;
            }
            let claimed = claimed_len(&sector, content);
            let vlen = claimed.min(src.len() - at);
            if vlen == 0 {
                continue;
            }
            let n = out
                .volumes
                .iter()
                .filter(|v| v.id.starts_with("earlier"))
                .count()
                + 1;
            let id = format!("earlier{n}");
            let view: Arc<dyn ByteSource> = Arc::new(ExtentSource::slice(
                src.clone(),
                at,
                vlen,
                src.locator().child("volume.earlier", &n.to_string()),
            )?);
            let oem = String::from_utf8_lossy(&sector[3..11])
                .trim_end()
                .to_string();
            out.volumes.push(Volume {
                id,
                start: at,
                len: vlen,
                description: format!(
                    "earlier file system: boot sector in {gap} at sector {} ({oem})",
                    at / 512
                ),
                content,
                view,
                unlocked: None,
            });
        }
    }
    Ok(())
}

/// The bytes a FAT or exFAT boot sector says its volume has.
fn claimed_len(b: &[u8], content: Content) -> u64 {
    let le16 = |o: usize| u64::from(u16::from_le_bytes([b[o], b[o + 1]]));
    let le32 = |o: usize| u64::from(u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]));
    if content == Content::ExFat {
        let sectors = u64::from_le_bytes(b[72..80].try_into().expect("eight bytes"));
        return sectors.saturating_mul(1u64 << b[108].min(12));
    }
    let sectors = if le16(19) != 0 { le16(19) } else { le32(32) };
    sectors.saturating_mul(le16(11))
}

fn walk(src: &Arc<dyn ByteSource>, base: u64, prefix: &str, out: &mut Listing) -> io::Result<()> {
    let len = src.len();
    let mut read = |off: u64, buf: &mut [u8]| src.read_exact_at(off, buf);
    let t = read_table(&mut read, len)?;
    let name = |n: String| {
        if prefix.is_empty() {
            n
        } else {
            format!("{prefix}/{n}")
        }
    };
    out.notes.extend(t.notes.iter().map(|n| {
        if prefix.is_empty() {
            n.clone()
        } else {
            format!("in {prefix}: {n}")
        }
    }));
    if t.scheme == Scheme::None {
        if prefix.is_empty() {
            out.volumes.push(Volume {
                id: "whole".into(),
                start: 0,
                len,
                description: "no partition table".into(),
                content: content_of(&**src)?,
                view: src.clone(),
                unlocked: None,
            });
        }
        return Ok(());
    }
    let mut cut = |kind: &str, id: String, start: u64, plen: u64, description: String| {
        let step = id.rsplit('/').next().unwrap_or(&id).to_string();
        let plen = plen.min(len.saturating_sub(start));
        let view: Arc<dyn ByteSource> = Arc::new(ExtentSource::slice(
            src.clone(),
            start,
            plen,
            src.locator().child(kind, &step),
        )?);
        let content = content_of(&*view)?;
        out.volumes.push(Volume {
            id,
            start: base + start,
            len: plen,
            description,
            content,
            view: view.clone(),
            unlocked: None,
        });
        io::Result::Ok((view, content))
    };
    let mut nested = Vec::new();
    for p in &t.partitions {
        let id = name(p.number.to_string());
        let desc = format!("{} {} {}", t.scheme.name(), p.kind, p.description);
        let (view, content) = cut(
            "volume.partition",
            id.clone(),
            p.start,
            p.len,
            desc.trim_end().into(),
        )?;
        // Two levels at most: a table pointing at itself would otherwise recurse for ever.
        if content == Content::Unknown && prefix.is_empty() && !view.is_empty() {
            nested.push((view, base + p.start, id));
        }
    }
    for (i, (s, l)) in gaps(&t.partitions, len).into_iter().enumerate() {
        cut(
            "volume.gap",
            name(format!("gap{}", i + 1)),
            s,
            l,
            "unallocated".into(),
        )?;
    }
    for (view, at, id) in nested {
        walk(&view, at, &id, out)?;
    }
    Ok(())
}

pub(crate) fn content_of(src: &dyn ByteSource) -> io::Result<Content> {
    let mut head = vec![0u8; (HEAD_LEN as u64).min(src.len()) as usize];
    src.read_exact_at(0, &mut head)?;
    Ok(detect(&head))
}

#[cfg(test)]
mod tests {
    use super::*;
    use af_core::bytes::Locator;
    use std::path::PathBuf;

    fn home(rel: &str) -> PathBuf {
        PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(rel)
    }

    fn open(path: PathBuf) -> Option<Arc<dyn ByteSource>> {
        path.is_file().then(|| {
            Arc::from(crate::ewf::open_image(&[path], Locator::root("source.image", "t")).unwrap())
        })
    }

    fn ids(l: &Listing) -> Vec<(String, u64, u64, Content)> {
        l.volumes
            .iter()
            .map(|v| (v.id.clone(), v.start / 512, v.len / 512, v.content))
            .collect()
    }

    /// I10: the GPT inside MBR partition 1 is listed as 1/1, at its place on the whole disk.
    #[test]
    fn a_gpt_inside_an_mbr_partition_is_listed_nested() {
        let Some(src) = open(home("af-stage3/evidence/dfvfs/gpt_in_mbr.raw")) else {
            return;
        };
        let l = list(src.clone()).unwrap();
        let v = ids(&l);
        assert!(
            v.contains(&("1".into(), 128, 8192, Content::Unknown)),
            "{v:?}"
        );
        let inner = l
            .volumes
            .iter()
            .find(|v| v.id == "1/1")
            .expect("nested partition");
        assert_eq!((inner.start / 512, inner.len / 512), (128 + 2048, 128));
        // The view reads the disk's bytes at that place.
        let (mut a, mut b) = (vec![0u8; 4096], vec![0u8; 4096]);
        inner.view.read_exact_at(0, &mut a).unwrap();
        src.read_exact_at(inner.start, &mut b).unwrap();
        assert_eq!(a, b);
        assert!(l.notes.is_empty(), "{:?}", l.notes);
    }

    /// I9: a stick without a table is one volume at offset 0.
    #[test]
    fn a_bare_stick_opens_at_offset_0() {
        let Some(src) = open(home("af-stage3/fixtures/fat32.img")) else {
            return;
        };
        let v = ids(&list(src.clone()).unwrap());
        assert_eq!(v, [("whole".into(), 0, src.len() / 512, Content::Fat32)]);
    }

    /// I9: the Windows-made stick has an MBR with one FAT32 partition at sector 63 (`mmls`).
    #[test]
    fn the_windows_stick_has_fat32_behind_an_mbr() {
        let Some(src) = open(PathBuf::from(
            "/mnt/hgfs/VM_sharedFolder/DF/various/USB-Stick images/FAT32-Win.E01",
        )) else {
            return;
        };
        let v = ids(&list(src).unwrap());
        assert_eq!(
            v,
            [
                ("gap1".into(), 0, 63, Content::Unknown),
                ("1".into(), 63, 3_932_097, Content::Fat32)
            ]
        );
    }

    /// I8: LoneWolf's four GPT partitions match `mmls` (start and length in sectors).
    #[test]
    fn the_sd_card_has_an_earlier_fat16_in_its_gap() {
        let Some(sd) = open(PathBuf::from(
            "/mnt/hgfs/VM_sharedFolder/DF/Gemacht/prvt/s3-mini-sd.E01",
        )) else {
            return;
        };
        let l = list(sd).unwrap();
        assert_eq!(
            ids(&l),
            [
                ("gap1".into(), 0, 2048, Content::Unknown),
                ("earlier1".into(), 135, 3_858_489, Content::Fat16),
                ("1".into(), 2048, 3_860_480, Content::Fat16),
            ]
        );
    }

    #[test]
    fn lonewolf_gpt_matches_mmls() {
        let dir = PathBuf::from("/mnt/hgfs/VM_sharedFolder/DF/various/LoneWolf");
        let files: Vec<PathBuf> = (1..=9)
            .map(|i| dir.join(format!("LoneWolf.E{i:02}")))
            .collect();
        if !files.iter().all(|f| f.is_file()) {
            return;
        }
        let src: Arc<dyn ByteSource> =
            Arc::from(crate::ewf::open_image(&files, Locator::root("source.image", "t")).unwrap());
        let l = list(src).unwrap();
        let parts: Vec<_> = ids(&l)
            .into_iter()
            .filter(|v| !v.0.starts_with("gap"))
            .map(|v| (v.0, v.1, v.2))
            .collect();
        let want = [
            ("1", 2048, 1_021_952),
            ("2", 1_024_000, 202_752),
            ("3", 1_226_752, 32_768),
            ("4", 1_259_520, 998_955_008),
        ];
        assert_eq!(parts, want.map(|(i, s, n)| (i.to_string(), s, n)));
        assert!(l.notes.is_empty(), "{:?}", l.notes);
    }
}
