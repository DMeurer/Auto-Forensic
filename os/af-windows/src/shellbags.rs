//! Shellbags (piece U12): the folders a user opened in Explorer and file dialogs, from the
//! `BagMRU` trees of `UsrClass.dat` (`Local Settings\Software\Microsoft\Windows\Shell`) and
//! `NTUSER.DAT` (`Software\Microsoft\Windows\Shell`), as SBECmd reads them. Each numbered value
//! is one shell item; its key of the same number holds the items opened below it. Each bag is a
//! `windows.shellbag` record: its path from the desktop (`Desktop\This PC\F:\Programs`), the
//! item's class, name, size and MFT reference, its place in its folder's MRU list and its node
//! slot. Events: the folder's own times the item stores (`windows.shellbag.target_created`,
//! `target_modified`, `target_accessed`; DOS local time), when it was first interacted with (its
//! own key's last write, when no folder below it was opened) and last (its folder's key's last
//! write, when it is first in that folder's MRU list).

use crate::autoruns::plain;
use crate::registry::path;
use crate::registry_timeline::key_locator;
use af_core::bytes::Locator;
use af_core::capability::{HiveId, RegKey, Registry};
use af_core::ids::{EventId, SourceId, record_id};
use af_core::names::Kind;
use af_core::plugin::{Input, Manifest, Outcome, Phase};
use af_core::runner::{CAPABILITY_REGISTRY, NewEvent, NewRecord, Plugin, RunContext};
use af_core::system::Family;
use af_core::time::Time;
use af_core::timeline::{ClockDomainId, TimeMeaning};
use af_fmt_shellitem::Class;
use std::sync::OnceLock;

const EVENTS: [&str; 5] = [
    "windows.shellbag.target_created",
    "windows.shellbag.target_modified",
    "windows.shellbag.target_accessed",
    "windows.shellbag.first_interacted",
    "windows.shellbag.last_interacted",
];

/// Deeper trees are taken as loops.
const MAX_DEPTH: usize = 64;

/// Every shellbag of every user as a record, with its times as events.
pub struct Shellbags;

impl Plugin for Shellbags {
    fn manifest(&self) -> &Manifest {
        static M: OnceLock<Manifest> = OnceLock::new();
        let kind = |k: &str| Kind::new(k).expect("valid kind");
        M.get_or_init(|| Manifest {
            id: kind("windows.shellbags"),
            version: 1,
            applies_to: vec![Family::Windows],
            phases: vec![Phase::Extract],
            inputs: [
                "windows.hive.usrclass",
                "windows.hive.ntuser",
                "windows.hive.log",
            ]
            .iter()
            .map(|k| Input {
                kind: kind(k),
                required: false,
            })
            .collect(),
            needs: vec![kind(CAPABILITY_REGISTRY)],
            produces: std::iter::once("windows.shellbag")
                .chain(EVENTS)
                .map(kind)
                .collect(),
        })
    }

    fn extract(&self, ctx: &mut RunContext<'_>) -> Outcome {
        let Some(reg) = ctx.caps.registry else {
            return Outcome::NotAcquired;
        };
        let id = self.manifest().id.clone();
        let mut n = 0;
        for hive in reg.hives() {
            let base = match hive.kind.as_str() {
                "windows.usrclass" => "Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU",
                "windows.ntuser" => "Software\\Microsoft\\Windows\\Shell\\BagMRU",
                _ => continue,
            };
            let Some((source, origin)) = reg.origin(&hive) else {
                continue;
            };
            let mut found = vec![];
            walk(reg, &hive, base, "BagMRU", "Desktop", 0, &mut found);
            for bag in found {
                let locator = key_locator(&origin, &bag.key).child("reg.value", &bag.slot);
                n += emit(ctx, &id, source, &locator, &hive, &bag);
            }
        }
        Outcome::Ok(n)
    }
}

/// One bag as found.
struct Bag {
    key: RegKey,
    bag_path: String,
    slot: String,
    mru: Option<usize>,
    node_slot: Option<u32>,
    path: String,
    item: Result<af_fmt_shellitem::Item, String>,
    first_interacted: Option<Time>,
    last_interacted: Option<Time>,
}

/// The bags in `at` (named `bag_path` as SBECmd names it) and below, with `parent` their path.
fn walk(
    reg: &dyn Registry,
    hive: &HiveId,
    at: &str,
    bag_path: &str,
    parent: &str,
    depth: usize,
    out: &mut Vec<Bag>,
) {
    let Some(key) = reg.key(hive, &path(at)) else {
        return;
    };
    if depth > MAX_DEPTH {
        return;
    }
    let order = mru_list(&key);
    for v in &key.values {
        let slot = plain(&v.name);
        if slot.is_empty() || !slot.bytes().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let item = af_fmt_shellitem::item(&v.data);
        let name = item.as_ref().map_or("?", |i| i.name.as_str());
        let here = format!("{parent}\\{name}");
        let child_at = format!("{at}\\{slot}");
        let child = reg.key(hive, &path(&child_at));
        let leaf = child.as_ref().is_some_and(|c| mru_list(c).is_empty());
        let mru = slot
            .parse()
            .ok()
            .and_then(|s: u32| order.iter().position(|&o| o == s));
        out.push(Bag {
            key: key.clone(),
            bag_path: bag_path.to_string(),
            slot: slot.clone(),
            mru,
            node_slot: child.as_ref().and_then(|c| dword(c, "NodeSlot")),
            path: here.clone(),
            item,
            first_interacted: child
                .as_ref()
                .filter(|_| leaf)
                .and_then(|c| c.last_written.clone()),
            last_interacted: key.last_written.clone().filter(|_| mru == Some(0)),
        });
        if child.is_some() {
            walk(
                reg,
                hive,
                &child_at,
                &format!("{bag_path}\\{slot}"),
                &here,
                depth + 1,
                out,
            );
        }
    }
}

/// `MRUListEx`: slot numbers, most recent first, up to `0xFFFFFFFF`.
fn mru_list(key: &RegKey) -> Vec<u32> {
    key.value("MRUListEx")
        .map(|v| {
            v.data
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| u32::from_le_bytes(*c))
                .take_while(|&s| s != u32::MAX)
                .collect()
        })
        .unwrap_or_default()
}

fn dword(key: &RegKey, name: &str) -> Option<u32> {
    let d = key.value(name)?.data.get(..4)?;
    Some(u32::from_le_bytes(d.try_into().ok()?))
}

/// A DOS (date, time) pair as a time; (0, 0) is none.
fn dos(t: Option<(u16, u16)>) -> Option<Time> {
    t.filter(|&(d, _)| d != 0)
        .map(|(d, t)| Time::from_dos_local(d, t, None))
}

fn class_name(c: Class) -> String {
    match c {
        Class::RootFolder => "root folder".into(),
        Class::UsersPropertyDrive => "drive (users property view)".into(),
        Class::UsersPropertyView => "users property view".into(),
        Class::Volume => "drive letter".into(),
        Class::Directory => "directory".into(),
        Class::File => "file".into(),
        Class::Network => "network location".into(),
        Class::ControlPanelCategory => "control panel category".into(),
        Class::ControlPanelItem => "control panel item".into(),
        Class::Delegate => "delegate folder".into(),
        Class::Variable => "variable".into(),
        Class::Other(b) => format!("class 0x{b:02X}"),
    }
}

/// The bag's record and events; returns how many events.
fn emit(
    ctx: &mut RunContext<'_>,
    id: &Kind,
    source: SourceId,
    locator: &Locator,
    hive: &HiveId,
    bag: &Bag,
) -> u64 {
    let source_text = source.to_string();
    let record = record_id(&source_text, locator);
    let it = bag.item.as_ref().ok();
    let attrs = serde_json::json!({
        "hive": hive.kind.as_str(),
        "owner": hive.owner,
        "bag_path": bag.bag_path,
        "slot": bag.slot,
        "mru": bag.mru,
        "node_slot": bag.node_slot,
        "path": bag.path,
        "class": it.map(|i| class_name(i.class)),
        "name": it.map(|i| i.name.clone()),
        "guid": it.and_then(|i| i.guid.clone()),
        "size": it.and_then(|i| i.size),
        "mft_entry": it.and_then(|i| i.mft.map(|m| m.0)),
        "mft_sequence": it.and_then(|i| i.mft.map(|m| m.1)),
        "extension_blocks": it.map(|i| i.extension_blocks),
        "error": bag.item.as_ref().err(),
    });
    ctx.sink.record(
        id,
        ctx.system.id,
        NewRecord {
            id: record,
            source,
            kind: Kind::new("windows.shellbag").expect("valid kind"),
            locator: locator.clone(),
            attrs: Some(attrs.to_string()),
            span: None,
        },
    );
    let times = [
        dos(it.and_then(|i| i.created)),
        dos(it.and_then(|i| i.modified)),
        dos(it.and_then(|i| i.accessed)),
        bag.first_interacted.clone(),
        bag.last_interacted.clone(),
    ];
    let mut n = 0;
    for (k, t) in EVENTS.iter().zip(times) {
        let Some(time) = t else { continue };
        let kind = Kind::new(k).expect("valid kind");
        let meaning = TimeMeaning::new(k).expect("valid meaning");
        ctx.sink.event(
            id,
            ctx.system.id,
            NewEvent {
                id: EventId::derive(&source_text, locator, None, &kind, &meaning, 0),
                source,
                record,
                kind,
                meaning,
                time,
                clock: ClockDomainId("wall".into()),
                seq: None,
            },
        );
        n += 1;
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;
    use af_core::capability::{Capabilities, FakeRegistry};
    use af_core::ids::SystemId;
    use af_core::runner::{NewFact, Sink, Target, run};
    use af_core::system::System;

    #[derive(Default)]
    struct Out(Vec<String>);

    impl Sink for Out {
        fn emit(&mut self, _: &Kind, _: &Kind, _: String) {}
        fn fact(&mut self, _: &Kind, _: SystemId, _: NewFact) {}
        fn event(&mut self, _: &Kind, _: SystemId, e: NewEvent) {
            self.0.push(format!("{} {}", e.kind, e.time.display()));
        }
        fn record(&mut self, _: &Kind, _: SystemId, r: NewRecord) {
            let a: serde_json::Value = serde_json::from_str(&r.attrs.unwrap()).unwrap();
            self.0.push(format!(
                "{} mru {} node {}",
                a["path"], a["mru"], a["node_slot"]
            ));
        }
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The exam image's `This PC\F:` (SBECmd: MRU 1 below This PC, node slot 10, first
    /// interacted 09:44:41) and `This PC\E:` first in the list (last interacted at its folder's
    /// write).
    #[test]
    fn bags_walk_with_mru_node_slots_and_interaction_times() {
        let user = HiveId::user(Kind::new("windows.usrclass").unwrap(), "S-1-5-21-1");
        let base = "Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU";
        let at = |s: &str| Time::from_ticks_1601(s.parse().unwrap());
        let mut r = FakeRegistry::new();
        r.set_in(
            &user,
            base,
            "0",
            3,
            &hex("14001f50e04fd020ea3a6910a2d808002b30309d0000"),
        )
        .set_in(&user, base, "MRUListEx", 3, &hex("00000000ffffffff"))
        .set_in(
            &user,
            &format!("{base}\\0"),
            "MRUListEx",
            3,
            &hex("0100000000000000ffffffff"),
        )
        .set_in(
            &user,
            &format!("{base}\\0"),
            "0",
            3,
            &hex("19002f453a5c00000000000000000000000000000000000000000000"),
        )
        .set_in(
            &user,
            &format!("{base}\\0"),
            "1",
            3,
            &hex("19002f463a5c00000000000000000000000000000000000000000000"),
        )
        .set_in(
            &user,
            &format!("{base}\\0\\1"),
            "NodeSlot",
            4,
            &10u32.to_le_bytes(),
        )
        .set_in(
            &user,
            &format!("{base}\\0\\1"),
            "MRUListEx",
            3,
            &hex("ffffffff"),
        )
        .set_written_in(&user, &format!("{base}\\0"), at("134209778640000000"))
        .set_written_in(&user, &format!("{base}\\0\\1"), at("134209790810000000"))
        .set_origin_in(
            user,
            af_core::ids::SourceId(1),
            Locator::root("source.loose", "UsrClass.dat"),
        );
        let sys = System {
            id: SystemId(1),
            family: Family::Windows,
            label: None,
            parent: None,
            volumes: vec![],
            views: vec![],
        };
        let caps = Capabilities { registry: Some(&r) };
        let mut out = Out::default();
        run(
            &[&Shellbags],
            &[Target::new(&sys, caps, vec![], None)],
            &mut out,
            &mut af_core::plugin::OutcomeLog::new(),
            &mut af_core::runner::RunLog::new(),
        );
        assert_eq!(
            out.0,
            [
                "\"Desktop\\\\This PC\" mru 0 node null",
                "\"Desktop\\\\This PC\\\\E:\" mru 1 node null",
                "\"Desktop\\\\This PC\\\\F:\" mru 0 node 10",
                "windows.shellbag.first_interacted 2026-04-18 09:44:41.0000000 UTC",
                "windows.shellbag.last_interacted 2026-04-18 09:24:24.0000000 UTC",
            ]
        );
    }
}
