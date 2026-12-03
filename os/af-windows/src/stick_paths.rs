//! Paths on a stick (piece U13, your choice): a shortcut, Jump List entry or shellbag whose path
//! is on a drive letter that `MountedDevices` gives a USB storage device links to that device's
//! fact, "on stick", possible: the letter is the one the device had when the SYSTEM hive was
//! saved, and another device may have had it before. Shortcuts and Jump List entries that say
//! their target's drive type count only when it is removable. A link becomes strong once a
//! stick's own volume serial is known (U10; the exam image's 1006 events carry no boot sector).
//! The copy-time pattern on the stick waits for a stick image (V3), your choice.

use crate::sessions::derive;
use af_core::ids::{Endpoint, EventId, FactId};
use af_core::names::Kind;
use af_core::plugin::{Input, Manifest, Outcome, Phase};
use af_core::runner::{
    LinkTier, NewLink, Plugin, RunContext, StoredEvent, StoredFact, StoredRecord,
};
use af_core::system::Family;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::OnceLock;

/// The record kinds that name paths, and the event of each to link from, best first.
const SOURCES: [&str; 3] = [
    "windows.lnk.file",
    "windows.jumplist.entry",
    "windows.shellbag",
];
const PREFERRED: [&str; 6] = [
    ".last_used",
    ".last_interacted",
    ".first_interacted",
    ".target_accessed",
    ".target_modified",
    ".target_created",
];

/// Links paths on a USB stick's drive letter to the stick.
pub struct StickPaths;

impl Plugin for StickPaths {
    fn manifest(&self) -> &Manifest {
        static M: OnceLock<Manifest> = OnceLock::new();
        let kind = |k: &str| Kind::new(k).expect("valid kind");
        M.get_or_init(|| Manifest {
            id: kind("windows.stick_paths"),
            version: 1,
            applies_to: vec![Family::Windows],
            phases: vec![Phase::Correlate],
            inputs: vec![Input {
                kind: kind("windows.hive.system"),
                required: true,
            }],
            needs: vec![],
            produces: vec![kind("windows.stick_paths")],
        })
    }

    fn correlate(&self, ctx: &mut RunContext<'_>) -> Outcome {
        let Some(stored) = ctx.stored else {
            return Outcome::Ok(0);
        };
        let kind = self.manifest().id.clone();
        let Ok(facts) = stored.facts(ctx.system.id, &["windows.usb_storage"]) else {
            return Outcome::Ok(0);
        };
        let sticks = letters(&facts);
        if sticks.is_empty() {
            return Outcome::Ok(0);
        }
        let mut found = vec![];
        for k in SOURCES {
            if let Ok(r) = stored.records(ctx.system.id, &Kind::new(k).expect("valid kind")) {
                found.extend(on_sticks(&sticks, &r));
            }
        }
        let ids: Vec<u128> = found.iter().map(|f| f.record).collect();
        let Ok(events) = stored.events_of(&ids) else {
            return Outcome::Ok(0);
        };
        let mut of: HashMap<u128, Vec<&StoredEvent>> = HashMap::new();
        for e in &events {
            of.entry(e.record).or_default().push(e);
        }
        let mut n = 0;
        for f in &found {
            let Some(from) = pick(of.get(&f.record)) else {
                continue;
            };
            let s = &sticks[&f.letter];
            ctx.sink.link(
                &kind,
                NewLink {
                    id: derive(&f.locator, &kind, &s.subject),
                    kind: kind.clone(),
                    from: Endpoint::Event(from),
                    to: Endpoint::Fact(FactId(s.fact)),
                    tier: LinkTier::Possible,
                    label: "on stick".into(),
                    reason: format!(
                        "its path is on {}:, the drive letter MountedDevices gives {} (as the SYSTEM \
                         hive was saved; another device may have had it before)",
                        f.letter, s.name
                    ),
                    key: format!("{}:", f.letter),
                    description: Some(f.path.clone()),
                },
            );
            n += 1;
        }
        Outcome::Ok(n)
    }
}

/// A stick and the name it is shown by.
struct Stick {
    fact: u128,
    subject: String,
    name: String,
}

/// Each drive letter a USB storage device was mounted as, with that device.
fn letters(facts: &[StoredFact]) -> HashMap<char, Stick> {
    let mut out = HashMap::new();
    for f in facts {
        let Some(a) = f
            .attrs
            .as_deref()
            .and_then(|a| serde_json::from_str::<Value>(a).ok())
        else {
            continue;
        };
        let name = a["friendly_name"]
            .as_str()
            .unwrap_or(&f.subject)
            .to_string();
        for m in a["mounted_as"].as_array().into_iter().flatten() {
            if let Some(l) = m
                .as_str()
                .and_then(|m| m.strip_prefix("\\DosDevices\\"))
                .and_then(letter)
            {
                out.insert(
                    l,
                    Stick {
                        fact: f.id,
                        subject: f.subject.clone(),
                        name: name.clone(),
                    },
                );
            }
        }
    }
    out
}

/// The drive letter of `X:` or `X:\…`.
fn letter(s: &str) -> Option<char> {
    let mut c = s.chars();
    let l = c.next()?.to_ascii_uppercase();
    (l.is_ascii_alphabetic() && c.next() == Some(':') && matches!(c.next(), None | Some('\\')))
        .then_some(l)
}

/// A record whose path is on a stick's letter.
#[derive(Debug, PartialEq)]
struct Found {
    record: u128,
    locator: String,
    letter: char,
    path: String,
}

fn on_sticks(sticks: &HashMap<char, Stick>, records: &[StoredRecord]) -> Vec<Found> {
    let mut out = vec![];
    for r in records {
        let Some(a) = r
            .attrs
            .as_deref()
            .and_then(|a| serde_json::from_str::<Value>(a).ok())
        else {
            continue;
        };
        let at = if let Some(t) = a["target"].as_str() {
            // A shortcut that says its target's drive is fixed or a network share isn't a stick.
            if a["drive_type"].as_str().is_some_and(|d| d != "removable") {
                continue;
            }
            letter(t).map(|l| (l, t.to_string()))
        } else if let Some(p) = a["path"].as_str() {
            // A shellbag: `Desktop\This PC\F:\Programs`; the first part that is a drive.
            let parts: Vec<&str> = p.split('\\').collect();
            parts.iter().position(|x| letter(x).is_some()).map(|i| {
                let rest = parts[i + 1..].iter().filter(|x| !x.is_empty()).copied();
                let l = letter(parts[i]).expect("a drive");
                (
                    l,
                    std::iter::once(format!("{l}:"))
                        .chain(rest.map(str::to_string))
                        .collect::<Vec<_>>()
                        .join("\\"),
                )
            })
        } else {
            None
        };
        if let Some((l, path)) = at.filter(|(l, _)| sticks.contains_key(l)) {
            out.push(Found {
                record: r.id,
                locator: r.locator.clone(),
                letter: l,
                path,
            });
        }
    }
    out
}

fn pick(events: Option<&Vec<&StoredEvent>>) -> Option<EventId> {
    let events = events?;
    PREFERRED
        .iter()
        .find_map(|end| events.iter().find(|e| e.kind.ends_with(end)))
        .or_else(|| events.first())
        .map(|e| e.id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(id: u128, attrs: Value) -> StoredRecord {
        StoredRecord {
            id,
            locator: format!("source.image:1/x:{id}"),
            attrs: Some(attrs.to_string()),
        }
    }

    /// The exam image: the BitLocker key file's shortcut and Jump List entry on F:, and the
    /// shellbags of F:, link to General UDisk; E: (an MBR disk) and C: don't.
    #[test]
    fn paths_on_the_sticks_letter_link_to_it() {
        let facts = [StoredFact {
            id: 7,
            kind: "windows.usb_storage".into(),
            subject: "Disk&Ven_General&Prod_UDisk&Rev_5.00\\6&1526ad36&0&_&0".into(),
            attrs: Some(
                serde_json::json!({"friendly_name": "General UDisk USB Device",
                    "mounted_as": ["\\??\\Volume{fff43352}", "\\DosDevices\\F:"]})
                .to_string(),
            ),
        }];
        let sticks = letters(&facts);
        assert_eq!(sticks.keys().collect::<Vec<_>>(), [&'F']);
        let key = "F:\\BitLocker-Wiederherstellungsschlüssel 23E05F7D.TXT";
        let records = [
            rec(
                1,
                serde_json::json!({"target": key, "drive_type": "removable"}),
            ),
            rec(
                2,
                serde_json::json!({"target": "C:\\Windows\\notepad.exe", "drive_type": "fixed"}),
            ),
            rec(
                3,
                serde_json::json!({"target": "F:\\x.txt", "drive_type": "fixed"}),
            ),
            rec(4, serde_json::json!({"path": "Desktop\\This PC\\F:"})),
            rec(5, serde_json::json!({"path": "Desktop\\F:\\\\Programs"})),
            rec(6, serde_json::json!({"path": "Desktop\\This PC\\E:"})),
        ];
        let got: Vec<(u128, String)> = on_sticks(&sticks, &records)
            .into_iter()
            .map(|f| (f.record, f.path))
            .collect();
        assert_eq!(
            got,
            [
                (1, key.to_string()),
                (4, "F:".into()),
                (5, "F:\\Programs".into())
            ]
        );
    }
}
