//! Moved and overwritten deleted files on FAT and exFAT (pieces U4 and U6, your choice of event
//! links). The FAT reader says for each deleted file whose clusters another entry holds now:
//! `moved` when a live file has its first cluster and size (Windows moves a file within a volume
//! by writing a new entry and deleting the old one, L11's FAT part; in the same folder it is a
//! rename, which gets no link, as on NTFS), else `overwritten` or
//! `partly overwritten` by entries written later. Each becomes a strong link from the deleted
//! file's modification time to the other file's creation time, labelled "moved to" or
//! "overwritten by".

use crate::bytes::Locator;
use crate::ids::{Endpoint, EventId, FactId};
use crate::names::Kind;
use crate::plugin::{Input, Manifest, Outcome, Phase};
use crate::runner::{LinkTier, NewLink, Plugin, RunContext, StoredEvent, StoredRecord};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::OnceLock;

/// Links deleted FAT files to where they were moved or what was written over them.
pub struct FatReuse;

impl Plugin for FatReuse {
    fn manifest(&self) -> &Manifest {
        static M: OnceLock<Manifest> = OnceLock::new();
        let kind = |k: &str| Kind::new(k).expect("valid kind");
        M.get_or_init(|| Manifest {
            id: kind("fs.fat_reuse"),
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
            produces: vec![kind("fs.fat_reuse")],
        })
    }

    fn correlate(&self, ctx: &mut RunContext<'_>) -> Outcome {
        let Some(stored) = ctx.stored else {
            return Outcome::Ok(0);
        };
        let kind = self.manifest().id.clone();
        let Ok(records) = stored.records(ctx.system.id, &Kind::new("fs.entry").expect("valid"))
        else {
            return Outcome::Ok(0);
        };
        let pairs = pairs(&records);
        let ids: Vec<u128> = pairs.iter().flat_map(|p| [p.from, p.to]).collect();
        let Ok(events) = stored.events_of(&ids) else {
            return Outcome::Ok(0);
        };
        let mut of: HashMap<u128, Vec<&StoredEvent>> = HashMap::new();
        for e in &events {
            of.entry(e.record).or_default().push(e);
        }
        let mut n = 0;
        for p in &pairs {
            let (Some(from), Some(to)) = (
                pick(of.get(&p.from), ".modified"),
                pick(of.get(&p.to), ".created"),
            ) else {
                continue;
            };
            let locator =
                Locator::parse(&p.locator).unwrap_or_else(|| Locator::root("record", &p.locator));
            ctx.sink.link(
                &kind,
                NewLink {
                    id: FactId::derive("", &locator, &kind, &p.target_id).0,
                    kind: kind.clone(),
                    from: Endpoint::Event(from),
                    to: Endpoint::Event(to),
                    tier: LinkTier::Strong,
                    label: p.label.into(),
                    reason: p.reason.clone(),
                    key: p.key.clone(),
                    description: Some(p.target_path.clone()),
                },
            );
            n += 1;
        }
        Outcome::Ok(n)
    }
}

/// The event of `kind_end` (`.modified`, `.created`), else the record's first event.
fn pick(events: Option<&Vec<&StoredEvent>>, kind_end: &str) -> Option<EventId> {
    let events = events?;
    events
        .iter()
        .find(|e| e.kind.ends_with(kind_end))
        .or_else(|| events.first())
        .map(|e| e.id)
}

/// One link to make: from the deleted entry's record to the other entry's.
#[derive(Debug, PartialEq)]
struct Pair {
    from: u128,
    to: u128,
    locator: String,
    target_id: String,
    target_path: String,
    label: &'static str,
    reason: String,
    key: String,
}

/// Each deleted entry the reader marked as moved or overwritten, with each entry it names.
fn pairs(records: &[StoredRecord]) -> Vec<Pair> {
    let parsed: Vec<(&StoredRecord, Value)> = records
        .iter()
        .filter_map(|r| Some((r, serde_json::from_str(r.attrs.as_deref()?).ok()?)))
        .collect();
    let by_locator: HashMap<&str, (&StoredRecord, &Value)> = parsed
        .iter()
        .map(|(r, a)| (r.locator.as_str(), (*r, a)))
        .collect();
    let path = |a: &Value| a["paths"][0].as_str().unwrap_or("?").to_string();
    let mut out = vec![];
    for (r, a) in &parsed {
        let own = &a["attrs"];
        let (label, list) = match (
            own["fat.moved_to"].as_str(),
            own["fat.overwritten_by"].as_str(),
        ) {
            (Some(m), _) => ("moved to", m),
            (None, Some(o)) => ("overwritten by", o),
            _ => continue,
        };
        let Some((volume, _)) = r.locator.rsplit_once("/fs.entry:") else {
            continue;
        };
        let content = own["fat.content"].as_str().unwrap_or("?");
        let first = own["fat.first_cluster"].as_str().unwrap_or("?");
        for target in list.split(", ") {
            let Some((t, ta)) = by_locator.get(format!("{volume}/fs.entry:{target}").as_str())
            else {
                continue;
            };
            let reason = if label == "moved to" {
                format!(
                    "its first cluster {first} and size {} are the live file's",
                    a["size"]
                )
            } else {
                format!("{content}: its clusters belong to this file now, written later")
            };
            out.push(Pair {
                from: r.id,
                to: t.id,
                locator: r.locator.clone(),
                target_id: target.to_string(),
                target_path: path(ta),
                label,
                reason,
                key: format!("cluster {first}"),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(id: u128, slot: &str, path: &str, allocated: bool, attrs: Value) -> StoredRecord {
        StoredRecord {
            id,
            locator: format!("source.image:1/volume.partition:1/fs.entry:fat.entry:{slot}"),
            attrs: Some(
                serde_json::json!({"paths": [path], "allocated": allocated, "size": 809,
                    "attrs": attrs})
                .to_string(),
            ),
        }
    }

    /// FAT32-Win: `IMG_1354.jpeg` moved into `images/`, and `Bild.jpg` partly overwritten by
    /// `passwödder.txt`; a recoverable file and a name that matches nothing make no link.
    #[test]
    fn moved_and_overwritten_entries_pair_up() {
        let records = [
            rec(
                1,
                "02000000aa00",
                "/IMG_1354.jpeg",
                false,
                serde_json::json!({
                "fat.first_cluster": "200", "fat.content": "moved",
                "fat.moved_to": "fat.entry:1b0a00000f00"}),
            ),
            rec(
                2,
                "1b0a00000f00",
                "/images/IMG_1354.jpeg",
                true,
                serde_json::json!({}),
            ),
            rec(
                3,
                "020000001e00",
                "/Bild.jpg",
                false,
                serde_json::json!({
                "fat.first_cluster": "45", "fat.content": "partly overwritten",
                "fat.overwritten_by": "fat.entry:020000001f00, fat.entry:ffffffff0000"}),
            ),
            rec(
                4,
                "020000001f00",
                "/passwödder.txt",
                false,
                serde_json::json!({
                "fat.content": "recoverable"}),
            ),
        ];
        let p = pairs(&records);
        let short: Vec<(u128, u128, &str, &str)> = p
            .iter()
            .map(|p| (p.from, p.to, p.label, p.target_path.as_str()))
            .collect();
        assert_eq!(
            short,
            [
                (1, 2, "moved to", "/images/IMG_1354.jpeg"),
                (3, 4, "overwritten by", "/passwödder.txt")
            ]
        );
        assert_eq!(
            p[0].reason,
            "its first cluster 200 and size 809 are the live file's"
        );
        assert_eq!(p[1].key, "cluster 45");
    }
}
