//! U1 on the generated FAT16, FAT32 and exFAT fixtures (`cargo xtask fixtures ~/af-stage3/fixtures`,
//! I2) and the two sticks Windows formatted (`DF/various/USB-Stick images`, stage 1 T5): each
//! passes af-core's file system check, and its live files hash as TSK's `icat` gives them. Skips
//! an image that is missing. `AF_DUMP=<folder>` writes each listing there for a comparison with
//! TSK's `fls` and `icat`.

use af_core::bytes::{ByteSource, Locator};
use af_core::fs::{FileSystem, StreamName, check, paths};
use af_fs_fat::Fat;
use std::path::PathBuf;
use std::sync::Arc;

fn open(file: PathBuf, volume: &str) -> Option<Fat> {
    if !file.is_file() {
        return None;
    }
    let img: Arc<dyn ByteSource> = Arc::from(
        af_host::ewf::open_image(&[file], Locator::root("source.image", "stick")).unwrap(),
    );
    let vols = af_host::volumes::list(img).unwrap();
    let v = vols.volumes.iter().find(|v| v.id == volume).unwrap();
    Some(Fat::open(v.view.clone()).unwrap())
}

fn fixture(name: &str) -> Option<Fat> {
    let dir =
        PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join("af-stage3/fixtures");
    open(dir.join(name), "whole")
}

fn windows(name: &str) -> Option<Fat> {
    let dir = PathBuf::from("/mnt/hgfs/VM_sharedFolder/DF/various/USB-Stick images");
    open(dir.join(name), "1")
}

/// Every entry as `path<TAB>live or deleted<TAB>size<TAB>sha256` (files), sorted.
fn listing(fs: &Fat) -> Vec<String> {
    let mut out = vec![];
    for e in fs.all() {
        let e = e.unwrap();
        let Some(s) = e.streams.first() else {
            continue;
        };
        let src = fs.open(&e.id, &StreamName::Default).unwrap().unwrap();
        let sha = af_host::ewf::sha256_of(&*src).unwrap();
        for p in paths(fs, &e).unwrap() {
            let state = if e.allocated { "live" } else { "deleted" };
            out.push(format!(
                "{}\t{state}\t{}\t{}\t{sha}",
                p.display(),
                s.size,
                src.len()
            ));
        }
    }
    out.sort();
    out
}

fn dump(name: &str, lines: &[String]) {
    if let Some(dir) = std::env::var_os("AF_DUMP") {
        std::fs::write(
            PathBuf::from(dir).join(format!("{name}.tsv")),
            lines.join("\n") + "\n",
        )
        .unwrap();
    }
}

#[test]
fn every_stick_passes_the_check() {
    let all = [
        ("fat16", fixture("fat16.img")),
        ("fat32", fixture("fat32.img")),
        ("exfat", fixture("exfat.img")),
        ("FAT32-Win", windows("FAT32-Win.E01")),
        ("ExFAT-Win", windows("ExFAT-Win.E01")),
    ];
    for (name, fs) in all {
        let Some(fs) = fs else { continue };
        let report = check(&fs).unwrap();
        assert!(report.problems.is_empty(), "{name}: {:#?}", report.problems);
        dump(name, &listing(&fs));
    }
}

/// What TSK recovers from the deleted entries (stage 1, T5): on FAT32-Win the 10 long names it
/// lists (the 5 others Windows stored as short names only, so their first letter is lost), and
/// where a file's clusters are still free, the same content. The generated FAT32 stick's
/// `Geburtstag.jpg` is its truth file's.
#[test]
fn deleted_files_as_tsk_recovers_them() {
    let deleted = |lines: &[String]| -> Vec<(String, String)> {
        lines
            .iter()
            .filter_map(|l| {
                let f: Vec<&str> = l.split('\t').collect();
                (f[1] == "deleted").then(|| (f[0].to_string(), f[4].to_string()))
            })
            .collect()
    };
    if let Some(fs) = windows("FAT32-Win.E01") {
        let d = deleted(&listing(&fs));
        assert_eq!(d.len(), 15);
        assert_eq!(d.iter().filter(|(p, _)| !p.contains('?')).count(), 10);
        let sha = |path: &str| d.iter().find(|(p, _)| p == path).map(|(_, s)| s.as_str());
        let bild1 = "b34387db331f859843a9a26bc27e9a874488dbe7008d15182bc8b504d69c289a";
        assert_eq!(sha("/Bild1.jpeg"), Some(bild1));
        assert_eq!(sha("/images/Bild1.jpeg"), Some(bild1));
    }
    if let Some(fs) = windows("ExFAT-Win.E01") {
        let d = deleted(&listing(&fs));
        assert_eq!(d.len(), 3);
        assert!(d.contains(&(
            "/images/handy.jpg".into(),
            "6bcdbece13205a5feebeef82aee0efd2afd3cc2bf9986d4bb1eab245f495c66e".into()
        )));
    }
    if let Some(fs) = fixture("fat32.img") {
        assert!(deleted(&listing(&fs)).contains(&(
            "/Geburtstag.jpg".into(),
            "9301ce18588cd797a861aa65703512608d82c8489d1e657b56f7ce4d80463f48".into()
        )));
    }
}

/// Windows writes exFAT times with their offset from UTC (+60 min on these sticks): the zone is
/// then known and the key is UTC; FAT keeps local time in an unknown zone.
#[test]
fn exfat_offsets_make_the_zone_known() {
    use af_core::time::Zone;
    let check = |fs: &Fat, name: &str, want: fn(&Zone) -> bool| {
        let e = fs
            .all()
            .map(Result::unwrap)
            .find(|e| e.times.iter().any(|(k, _)| k.as_str() == name))
            .unwrap();
        let (_, t) = e.times.iter().find(|(k, _)| k.as_str() == name).unwrap();
        assert!(want(&t.zone), "{name}: {:?}", t.zone);
    };
    if let Some(fs) = windows("ExFAT-Win.E01") {
        check(&fs, "exfat.modified", |z| {
            *z == Zone::KnownLocal { offset_min: 60 }
        });
    }
    if let Some(fs) = windows("FAT32-Win.E01") {
        check(&fs, "fat.modified", |z| *z == Zone::Unknown);
    }
}

/// U4 and U6 on FAT32-Win (stage 1, T5): 8 deleted entries are leftovers of a move into
/// `images/` (same first cluster and size as a live file there); `Bild.jpg`, in the root and in
/// `images/`, is partly overwritten by `passwödder.txt`, written later and deleted too; the
/// intact deleted photos are recoverable. ExFAT-Win's `Bild.jpg` is partly overwritten as well.
#[test]
fn deleted_files_say_who_holds_their_clusters() {
    let content = |fs: &Fat| -> Vec<(String, String, String)> {
        let mut out = vec![];
        for e in fs.all().map(Result::unwrap).filter(|e| !e.allocated) {
            let attr = |k: &str| {
                e.attrs
                    .iter()
                    .find(|(n, _)| n.as_str() == k)
                    .map(|(_, v)| v.clone())
            };
            let Some(c) = attr("fat.content") else {
                continue;
            };
            let by = attr("fat.moved_to")
                .or_else(|| attr("fat.overwritten_by"))
                .and_then(|id| {
                    fs.all()
                        .map(Result::unwrap)
                        .find(|o| id == format!("fat.entry:{}", hex(&o.id)))
                })
                .map(|o| paths(fs, &o).unwrap()[0].display())
                .unwrap_or_default();
            out.push((paths(fs, &e).unwrap()[0].display(), c, by));
        }
        out.sort();
        out
    };
    if let Some(fs) = windows("FAT32-Win.E01") {
        let c = content(&fs);
        let moved: Vec<_> = c.iter().filter(|(_, s, _)| s == "moved").collect();
        assert_eq!(moved.len(), 8, "{c:#?}");
        assert!(moved.iter().all(|(_, _, to)| to.starts_with("/images/")));
        for p in ["/Bild.jpg", "/images/Bild.jpg"] {
            assert!(
                c.contains(&(
                    p.into(),
                    "partly overwritten".into(),
                    "/passwödder.txt".into()
                )),
                "{c:#?}"
            );
        }
        for p in ["/Bild1.jpeg", "/images/Bild1.jpeg", "/passwödder.txt"] {
            assert!(c.contains(&(p.into(), "recoverable".into(), String::new())));
        }
    }
    if let Some(fs) = windows("ExFAT-Win.E01") {
        let c = content(&fs);
        assert!(c.contains(&(
            "/images/Bild.jpg".into(),
            "partly overwritten".into(),
            "/passwödder.txt".into()
        )));
    }
}

fn hex(id: &af_core::ids::FileId) -> String {
    id.value.iter().map(|b| format!("{b:02x}")).collect()
}

/// U5 on real cards: the orphan search finds no folder of the current file system on the
/// Android SD card (`DF/Gemacht/prvt/s3-mini-sd.E01`): the 4,426 orphans TSK lists there belong
/// to an earlier FAT16 that Windows made at sector 135 (U8). Its entries pass the check.
#[test]
fn the_sd_cards_file_system_has_no_orphans() {
    let file = PathBuf::from("/mnt/hgfs/VM_sharedFolder/DF/Gemacht/prvt/s3-mini-sd.E01");
    let Some(fs) = open(file, "1") else { return };
    let report = check(&fs).unwrap();
    assert!(report.problems.is_empty(), "{:#?}", report.problems);
    assert_eq!(report.entries, 11, "5 entries and the U7 views");
    let orphans = fs
        .all()
        .map(Result::unwrap)
        .filter(|e| paths(&fs, e).unwrap().iter().any(|p| p.orphan))
        .count();
    assert_eq!(orphans, 0);
}

/// U8 on the Android SD card: the gap before Android's FAT16 (sector 2048) still holds the
/// boot sector, FATs and root folder of the FAT16 Windows made at sector 135. Read as a volume
/// of its own it gives the card's earlier folders with their paths (`/DCIM/Camera`, `/WhatsApp`),
/// 4,560 entries, among them 4,415 of the 4,426 orphans TSK lists flat (the other 11 have
/// garbage names). Its live photos read whole, where TSK reads them 1,408 sectors off; files the
/// current FAT16 has written over are marked.
#[test]
fn the_sd_card_keeps_an_earlier_fat16() {
    let file = PathBuf::from("/mnt/hgfs/VM_sharedFolder/DF/Gemacht/prvt/s3-mini-sd.E01");
    if !file.is_file() {
        return;
    }
    let img: Arc<dyn ByteSource> =
        Arc::from(af_host::ewf::open_image(&[file], Locator::root("source.image", "sd")).unwrap());
    let vols = af_host::volumes::list(img).unwrap();
    let old = vols.volumes.iter().find(|v| v.id == "earlier1").unwrap();
    assert_eq!((old.start, old.content.name()), (135 * 512, "fat16"));
    assert!(
        old.description
            .ends_with("boot sector in gap1 at sector 135 (MSDOS5.0)")
    );
    let now = vols.volumes.iter().find(|v| v.id == "1").unwrap();
    let over: Vec<(u64, u64)> = af_fs_fat::used_ranges(now.view.clone())
        .unwrap()
        .into_iter()
        .map(|(at, len)| (now.start + at - old.start, len))
        .collect();
    let fs = Fat::open_earlier(old.view.clone(), &over).unwrap();
    let report = check(&fs).unwrap();
    assert!(report.problems.is_empty(), "{:#?}", report.problems);
    let entries: Vec<_> = fs.all().map(Result::unwrap).collect();
    assert_eq!(entries.len(), 4_561, "the root and 4,560 entries");
    // Below its root, nothing of it is allocated now.
    assert!(
        entries
            .iter()
            .filter(|e| e.id != fs.root())
            .all(|e| !e.allocated)
    );
    let attr = |e: &af_core::fs::Entry, k: &str| {
        e.attrs
            .iter()
            .find(|(n, _)| n.as_str() == k)
            .map(|(_, v)| v.clone())
    };
    let photo = entries
        .iter()
        .find(|e| {
            paths(&fs, e)
                .unwrap()
                .iter()
                .any(|p| p.display() == "/DCIM/Camera/20120319_223541.jpg")
        })
        .unwrap();
    assert_eq!(attr(photo, "fat.earlier_state").as_deref(), Some("live"));
    let src = fs.open(&photo.id, &StreamName::Default).unwrap().unwrap();
    let mut data = vec![0u8; src.len() as usize];
    src.read_exact_at(0, &mut data).unwrap();
    // A whole JPEG: start and end marker, then the zeros the camera padded it with.
    let end = data.windows(2).rposition(|w| w == [0xFF, 0xD9]).unwrap();
    assert_eq!(&data[..2], [0xFF, 0xD8]);
    assert!(
        data[end + 2..].iter().all(|&b| b == 0),
        "{} bytes after the end",
        data.len() - end
    );
    let overwritten = entries
        .iter()
        .filter(|e| attr(e, "fat.overwritten_by_current").is_some())
        .count();
    assert_eq!(overwritten, 6);
}

/// U7: `<unallocated>` is every free cluster and the sectors after the last one, in order, and
/// hashes like TSK's `blkls`; `<slack>/<path>` is the tail of a live file's last cluster, as the
/// end of TSK's `icat -s` (checked for every slack file of these sticks with
/// `scratchpad/u7/slack_compare.py`). exFAT has slack but no `<unallocated>` yet.
#[test]
fn unallocated_and_slack_read_like_tsk() {
    let sha = |fs: &Fat, path: &str| {
        listing(fs)
            .into_iter()
            .find(|l| l.split('\t').next() == Some(path))
            .map(|l| l.rsplit('\t').next().unwrap().to_string())
    };
    if let Some(fs) = fixture("fat32.img") {
        assert_eq!(
            sha(&fs, "/<unallocated>").as_deref(),
            Some("a3d4338b970c8ff21aa9f2f79eb266d6677907fad322e008fa47bf837ee1d713")
        );
    }
    if let Some(fs) = windows("FAT32-Win.E01") {
        assert_eq!(
            sha(&fs, "/<unallocated>").as_deref(),
            Some("9ddbe6d974d336f490be03672894049f9c769bc8d6c292223e8658970c64f87b")
        );
        assert_eq!(
            sha(&fs, "/<slack>/images/IMG_1354.jpeg").as_deref(),
            Some("c1ca84fdbd06d4f2e7ff56bccdb9db88c9791ab7231ba441bcb2075c85f709c6")
        );
    }
    if let Some(fs) = windows("ExFAT-Win.E01") {
        assert_eq!(sha(&fs, "/<unallocated>"), None);
        assert!(listing(&fs).iter().any(|l| l.starts_with("/<slack>/")));
    }
}
