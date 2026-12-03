//! U11: one JSON line per Jump List entry, for comparison with JLECmd (`u11_compare.py`).
//! Usage: `cargo run -p af-fmt-jumplist --example jumplist_dump FILE... > out.jsonl`

use af_fmt_lnk::Link;
use serde_json::{Value, json};
use std::io::Write;

fn link(l: &Result<Link, String>) -> Value {
    match l {
        Ok(l) => json!({
            "created": l.created, "accessed": l.accessed, "modified": l.modified, "size": l.size,
            "serial": l.volume.as_ref().map(|v| format!("{:08X}", v.serial)),
            "local_path": l.local_path, "arguments": l.arguments,
        }),
        Err(e) => json!({ "error": e }),
    }
}

fn main() {
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    for path in std::env::args().skip(1) {
        let data = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        let mut lines = vec![];
        if path.ends_with(".customDestinations-ms") {
            for l in af_fmt_jumplist::custom(&data) {
                lines.push(json!({ "file": path, "link": link(&l) }));
            }
        } else {
            match af_fmt_jumplist::automatic(&data) {
                Ok(a) => {
                    for e in &a.entries {
                        lines.push(json!({
                            "file": path, "version": a.version, "last_entry": a.last_entry,
                            "number": e.number, "mru": e.mru, "path": e.path,
                            "last_used": e.last_used, "pinned": e.pinned,
                            "interactions": e.interactions, "hostname": e.tracker.machine_id,
                            "mac": e.tracker.mac, "file_droid": e.tracker.file_droid,
                            "volume_droid": e.tracker.volume_droid, "link": link(&e.link),
                        }));
                    }
                    if !a.unlisted.is_empty() {
                        lines.push(json!({ "file": path, "unlisted": a.unlisted }));
                    }
                }
                Err(e) => lines.push(json!({ "file": path, "error": e })),
            }
        }
        for l in lines {
            writeln!(out, "{l}").expect("stdout");
        }
    }
}
