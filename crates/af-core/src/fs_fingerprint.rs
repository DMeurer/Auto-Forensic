//! Which system formatted and used a FAT or exFAT volume (piece U9), as facts with their
//! reasons. `fs.formatted_by` comes from the boot sector the FAT reader puts on the root entry:
//! its OEM name (`MSDOS5.0`, `mkfs.fat`, `android`, `BSD  4.4`) and its boot code's text
//! (Windows' `BOOTMGR` messages, mkfs.fat's "This is not a bootable disk", exfatprogs' empty
//! code). `fs.used_by` comes from what systems leave in the root folder, live or deleted:
//! `System Volume Information`, `.Trash-1000`, `.Spotlight-V100`, `.fseventsd`, Android's folders.

use crate::bytes::Locator;
use crate::ids::FactId;
use crate::names::Kind;
use crate::plugin::{Input, Manifest, Outcome, Phase};
use crate::runner::{NewFact, Plugin, RunContext, StoredRecord};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// Facts on who formatted and used each FAT and exFAT volume.
pub struct Fingerprint;

impl Plugin for Fingerprint {
    fn manifest(&self) -> &Manifest {
        static M: OnceLock<Manifest> = OnceLock::new();
        let kind = |k: &str| Kind::new(k).expect("valid kind");
        M.get_or_init(|| Manifest {
            id: kind("fs.fingerprint"),
            version: 1,
            applies_to: vec![],
            phases: vec![Phase::Correlate],
            inputs: ["fs.fat12", "fs.fat16", "fs.fat32", "fs.exfat"]
                .iter()
                .map(|k| Input {
                    kind: kind(k),
                    required: false,
                })
                .collect(),
            needs: vec![],
            produces: vec![kind("fs.formatted_by"), kind("fs.used_by")],
        })
    }

    fn correlate(&self, ctx: &mut RunContext<'_>) -> Outcome {
        let Some(stored) = ctx.stored else {
            return Outcome::Ok(0);
        };
        let Ok(records) = stored.records(ctx.system.id, &Kind::new("fs.entry").expect("valid"))
        else {
            return Outcome::Ok(0);
        };
        let id = self.manifest().id.clone();
        let mut n = 0;
        for v in volumes(&records) {
            let Some(a) = ctx
                .artifacts
                .iter()
                .find(|a| a.locator.to_string() == v.locator)
            else {
                continue;
            };
            let source = a.source.to_string();
            let facts = v
                .formatted
                .iter()
                .map(|(os, r)| ("fs.formatted_by", os, r))
                .chain(v.used.iter().map(|(os, r)| ("fs.used_by", os, r)));
            for (k, os, reasons) in facts {
                let kind = Kind::new(k).expect("valid kind");
                let locator = Locator::parse(&v.locator).unwrap_or_else(|| a.locator.clone());
                ctx.sink.fact(
                    &id,
                    ctx.system.id,
                    NewFact {
                        id: FactId::derive(&source, &locator, &kind, os),
                        source: a.source,
                        kind,
                        subject: os.clone(),
                        attrs: Some(
                            serde_json::json!({"volume": v.locator, "reasons": reasons})
                                .to_string(),
                        ),
                    },
                );
                n += 1;
            }
        }
        Outcome::Ok(n)
    }
}

/// One volume's findings: each system with its reasons.
#[derive(Debug, Default, PartialEq)]
struct Volume {
    locator: String,
    formatted: Option<(String, Vec<String>)>,
    used: BTreeMap<String, Vec<String>>,
}

/// Who formatted a volume, from its OEM name and boot code text.
fn formatter(oem: &str, code: &str) -> Option<(String, Vec<String>)> {
    let mut reasons = vec![];
    let mut os = None;
    let mut say = |who: &'static str, why: String| {
        os.get_or_insert(who);
        if os == Some(who) {
            reasons.push(why);
        }
    };
    match oem {
        "MSDOS5.0" => say("Windows", format!("OEM name {oem:?}, which Windows writes")),
        "mkfs.fat" => say(
            "Linux",
            format!("OEM name {oem:?}, from Linux's dosfstools"),
        ),
        "android" => say("Android", format!("OEM name {oem:?}, which Android writes")),
        "BSD  4.4" => say(
            "macOS",
            format!("OEM name {oem:?}, from macOS's newfs_msdos"),
        ),
        _ => {}
    }
    if code.contains("BOOTMGR") || code.contains("Remove disks or other media") {
        say("Windows", "boot code with Windows' BOOTMGR messages".into());
    } else if code.contains("This is not a bootable disk") {
        say(
            "Linux",
            "boot code with mkfs.fat's \"This is not a bootable disk\"".into(),
        );
    } else if code == "empty" && oem == "EXFAT" {
        say(
            "Linux",
            "empty boot code, as Linux's exfatprogs writes it".into(),
        );
    }
    Some((os?.to_string(), reasons))
}

/// The system a root folder entry is left by, with why.
fn user(name: &str) -> Option<(&'static str, &'static str)> {
    Some(match name {
        "System Volume Information" => ("Windows", "Windows' indexing and restore folder"),
        ".Spotlight-V100" => ("macOS", "macOS's Spotlight index"),
        ".fseventsd" => ("macOS", "macOS's file event log"),
        ".Trashes" => ("macOS", "macOS's trash"),
        "Android" | "LOST.DIR" | ".android_secure" => ("Android", "a folder Android makes"),
        n if n.starts_with(".Trash-") => ("Linux", "a Linux desktop's trash"),
        _ => return None,
    })
}

/// Each FAT or exFAT volume (its root carries `fat.oem_name`) with what it says.
fn volumes(records: &[StoredRecord]) -> Vec<Volume> {
    let mut by: BTreeMap<&str, Volume> = BTreeMap::new();
    let mut roots = vec![];
    for r in records {
        let Some((volume, _)) = r.locator.rsplit_once("/fs.entry:") else {
            continue;
        };
        let Some(a) = r
            .attrs
            .as_deref()
            .and_then(|a| serde_json::from_str::<Value>(a).ok())
        else {
            continue;
        };
        let own = &a["attrs"];
        if let Some(oem) = own["fat.oem_name"].as_str() {
            let code = own["fat.boot_code"].as_str().unwrap_or("");
            roots.push((volume, formatter(oem, code)));
            continue;
        }
        let Some(path) = a["paths"][0].as_str() else {
            continue;
        };
        let Some(name) = path.strip_prefix('/').filter(|n| !n.contains('/')) else {
            continue;
        };
        let Some((os, why)) = user(name) else {
            continue;
        };
        let state = if a["allocated"] == true {
            ""
        } else {
            ", deleted"
        };
        let v = by.entry(volume).or_default();
        v.used
            .entry(os.into())
            .or_default()
            .push(format!("/{name} ({why}{state})"));
    }
    roots
        .into_iter()
        .map(|(volume, formatted)| {
            let mut v = by.remove(volume).unwrap_or_default();
            v.locator = volume.to_string();
            v.formatted = formatted;
            v
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(path: &str, allocated: bool, attrs: Value) -> StoredRecord {
        StoredRecord {
            id: 0,
            locator: format!("source.image:sd/volume.partition:1/fs.entry:fat.entry:{path}"),
            attrs: Some(
                serde_json::json!({"paths": [path], "allocated": allocated, "attrs": attrs})
                    .to_string(),
            ),
        }
    }

    /// The SD card's current FAT32: Android formatted it, and Windows used it too.
    #[test]
    fn the_sd_card_says_android_and_windows() {
        let records = [
            rec(
                "",
                true,
                serde_json::json!({"fat.oem_name": "android", "fat.boot_code": "empty"}),
            ),
            rec("/LOST.DIR", true, Value::Null),
            rec("/System Volume Information", false, Value::Null),
            rec("/DCIM/Android", true, Value::Null),
        ];
        let v = volumes(&records);
        assert_eq!(v.len(), 1);
        assert_eq!(
            v[0].formatted,
            Some((
                "Android".into(),
                vec!["OEM name \"android\", which Android writes".into()]
            ))
        );
        let used: Vec<(&str, usize)> = v[0]
            .used
            .iter()
            .map(|(k, r)| (k.as_str(), r.len()))
            .collect();
        assert_eq!(used, [("Android", 1), ("Windows", 1)]);
        assert_eq!(
            v[0].used["Windows"],
            ["/System Volume Information (Windows' indexing and restore folder, deleted)"]
        );
    }

    /// A reason that disagrees with the first one found is left out, not given to it.
    #[test]
    fn formatters_from_oem_name_and_boot_code() {
        let linux = formatter(
            "mkfs.fat",
            "This is not a bootable disk.  Please insert a bootable floppy and",
        );
        assert_eq!(
            linux.map(|(os, r)| (os, r.len())),
            Some(("Linux".into(), 2))
        );
        let win = formatter("EXFAT", "Remove disks or other media.; Disk error");
        assert_eq!(win.map(|(os, _)| os), Some("Windows".into()));
        assert_eq!(formatter("EXFAT", ""), None);
    }
}
