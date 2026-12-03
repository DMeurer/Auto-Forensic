//! Jump Lists as records and events (piece U11): every entry of a user's automatic and custom
//! destinations becomes a `windows.jumplist.entry` record, with its app ID (the file name), its
//! shortcut's fields as a `.lnk` gives them (X3) and, for automatic lists, the DestList's path,
//! place in the list, pin, use count, machine and droids. Events: when an automatic entry was
//! last used (`windows.jumplist.last_used`) and the target times its shortcut stores
//! (`windows.jumplist.target_created`, ...). A file that doesn't parse is a note.

use crate::lnk::{link_attrs, link_times};
use af_core::bytes::Locator;
use af_core::ids::{EventId, record_id};
use af_core::names::Kind;
use af_core::plugin::{Input, Manifest, Outcome, Phase};
use af_core::runner::{NewEvent, NewRecord, Plugin, RunContext};
use af_core::system::Family;
use af_core::time::Time;
use af_core::timeline::{ClockDomainId, TimeMeaning};
use af_fmt_lnk::Link;
use serde_json::Value;
use std::sync::OnceLock;

/// The shortcut's times in `link_times` order, then the DestList's.
const EVENTS: [&str; 5] = [
    "windows.jumplist.target_created",
    "windows.jumplist.target_modified",
    "windows.jumplist.target_accessed",
    "windows.jumplist.tracker_created",
    "windows.jumplist.last_used",
];

const ZERO_GUID: &str = "00000000-0000-0000-0000-000000000000";

/// Every Jump List entry as a record, with its times as events.
pub struct JumpLists;

impl Plugin for JumpLists {
    fn manifest(&self) -> &Manifest {
        static M: OnceLock<Manifest> = OnceLock::new();
        let kind = |k: &str| Kind::new(k).expect("valid kind");
        M.get_or_init(|| Manifest {
            id: kind("windows.jumplist"),
            version: 1,
            applies_to: vec![Family::Windows],
            phases: vec![Phase::Extract],
            inputs: ["windows.jumplist.automatic", "windows.jumplist.custom"]
                .iter()
                .map(|k| Input {
                    kind: kind(k),
                    required: false,
                })
                .collect(),
            needs: vec![],
            produces: std::iter::once("windows.jumplist.entry")
                .chain(EVENTS)
                .map(kind)
                .collect(),
        })
    }

    fn extract(&self, ctx: &mut RunContext<'_>) -> Outcome {
        let Some(opener) = ctx.opener else {
            return Outcome::NotAcquired;
        };
        let id = self.manifest().id.clone();
        let mut n = 0;
        for a in ctx
            .artifacts
            .iter()
            .filter(|a| a.kind.as_str().starts_with("windows.jumplist."))
        {
            let path = a.locator.steps().last().map_or("", |s| s.id.as_str());
            let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
            let app_id = name.split('.').next().unwrap_or(name);
            let data = opener.open(a).and_then(|src| {
                let mut buf = vec![0; usize::try_from(src.len()).map_err(std::io::Error::other)?];
                src.read_exact_at(0, &mut buf).map(|()| buf)
            });
            let entries = data.map_err(|e| e.to_string()).and_then(|d| {
                if a.kind.as_str() == "windows.jumplist.custom" {
                    Ok(custom(&d))
                } else {
                    automatic(&d)
                }
            });
            let entries = match entries {
                Ok(e) => e,
                Err(e) => {
                    ctx.sink.note(
                        &id,
                        ctx.system.id,
                        format!("jump list {path} wasn't read: {e}"),
                    );
                    continue;
                }
            };
            let source_text = a.source.to_string();
            for (step, link, mut attrs, last_used) in entries {
                let locator = a.locator.child("jumplist.entry", &step);
                let record = record_id(&source_text, &locator);
                let mut times = [0u64; 5];
                match &link {
                    Ok(l) => {
                        if let (Value::Object(m), Value::Object(l)) = (&mut attrs, link_attrs(l)) {
                            m.extend(l);
                        }
                        times[..4].copy_from_slice(&link_times(l));
                    }
                    Err(e) => attrs["link_error"] = e.clone().into(),
                }
                times[4] = last_used;
                attrs["app_id"] = app_id.into();
                ctx.sink.record(
                    &id,
                    ctx.system.id,
                    NewRecord {
                        id: record,
                        source: a.source,
                        kind: Kind::new("windows.jumplist.entry").expect("valid kind"),
                        locator: locator.clone(),
                        attrs: Some(attrs.to_string()),
                        span: None,
                    },
                );
                for (k, ticks) in EVENTS.iter().zip(times).filter(|(_, t)| *t != 0) {
                    event(ctx, &id, a.source, &source_text, &locator, record, k, ticks);
                    n += 1;
                }
            }
        }
        Outcome::Ok(n)
    }
}

type Found = (String, Result<Link, String>, Value, u64);

/// An automatic list's entries: (locator step, shortcut, DestList fields, last used).
fn automatic(data: &[u8]) -> Result<Vec<Found>, String> {
    let list = af_fmt_jumplist::automatic(data)?;
    Ok(list
        .entries
        .into_iter()
        .map(|e| {
            let t = &e.tracker;
            let droid = |g: &String| (g != ZERO_GUID).then(|| g.clone());
            let attrs = serde_json::json!({
                "list": "automatic",
                "entry_number": e.number,
                "mru": e.mru,
                "path": e.path,
                // `knownfolder:{GUID}` named, as JLECmd appends it (`==> Downloads`).
                "known_folder": e
                    .path
                    .strip_prefix("knownfolder:")
                    .and_then(af_fmt_shellitem::known),
                "pinned": e.pinned,
                "interactions": e.interactions,
                "hostname": t.machine_id,
                "dest_mac": t.mac,
                "dest_volume_droid": droid(&t.volume_droid),
                "dest_file_droid": droid(&t.file_droid),
                "dest_volume_droid_birth": droid(&t.volume_droid_birth),
                "dest_file_droid_birth": droid(&t.file_droid_birth),
            });
            (format!("{:x}", e.number), e.link, attrs, e.last_used)
        })
        .collect())
}

/// A custom list's shortcuts, numbered in file order.
fn custom(data: &[u8]) -> Vec<Found> {
    af_fmt_jumplist::custom(data)
        .into_iter()
        .enumerate()
        .map(|(i, l)| {
            let attrs = serde_json::json!({ "list": "custom", "position": i });
            (format!("custom-{i}"), l, attrs, 0)
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn event(
    ctx: &mut RunContext<'_>,
    id: &Kind,
    source: af_core::ids::SourceId,
    source_text: &str,
    locator: &Locator,
    record: u128,
    kind: &str,
    ticks: u64,
) {
    let kind = Kind::new(kind).expect("valid kind");
    let meaning = TimeMeaning::new(kind.as_str()).expect("valid meaning");
    ctx.sink.event(
        id,
        ctx.system.id,
        NewEvent {
            id: EventId::derive(source_text, locator, None, &kind, &meaning, 0),
            source,
            record,
            kind,
            meaning,
            time: Time::from_ticks_1601(ticks),
            clock: ClockDomainId("wall".into()),
            seq: None,
        },
    );
}
