//! D5 on the exam image: `bitlocker.E01` with its `vmk.dat` in the project's keys file reads
//! like `unlocker.E01`, the copy stage 0 decrypted with dislocker. Both projects index the same
//! files with the same hashes, and the registry plugins give the same events. No key reaches
//! the database, `af status` or an export. The sources go in through the store, as in
//! `exam_moves`, because `af source add` would hash 20 GB first. Skips when the images are
//! missing.

use af_core::ids::SourceId;
use af_core::profile::{NoneProfile, OsProfile};
use af_core::runner::Plugin;
use af_host::bitlocker::Key;
use af_store::keys::Keys;
use af_store::project::Project;
use af_store::source::SourceInfo;
use std::path::{Path, PathBuf};

const EXAM: &str = "/mnt/hgfs/VM_sharedFolder/DF/prufung";

const PLUGINS: &[&dyn Plugin] = &[
    &af_windows::plugins::HiveRootKeys,
    &af_windows::host::Host,
    &af_windows::sam::Sam,
    &af_windows::usb::Usb,
    &af_windows::bam::Bam,
];

/// A project of `image`, with `vmk` for its whole-disk volume in the keys file; run.
fn project(case: &Path, image: &Path, vmk: Option<&[u8]>) {
    let mut p = Project::create(case, "exam").unwrap();
    let source = SourceInfo {
        id: SourceId::new_random(),
        kind: "image".into(),
        label: image.file_name().unwrap().to_string_lossy().into(),
        size: 0,
        sha256: String::new(),
        fingerprint: String::new(),
        files: vec![image.to_path_buf()],
    };
    if let Some(vmk) = vmk {
        let mut keys = Keys::default();
        keys.add(source.id, "whole", Key::Vmk(vmk.to_vec()));
        keys.save(case).unwrap();
    }
    let profiles: [&dyn OsProfile; 2] = [&af_windows::WindowsProfile, &NoneProfile];
    p.add_systems(&source, &profiles).unwrap();
    let db = p.store.connection();
    db.execute(
        "INSERT INTO sources VALUES (?, 'image', ?, 0, '', '', 0, NULL, 'unknown')",
        duckdb::params![source.id.0, source.label],
    )
    .unwrap();
    db.execute(
        "INSERT INTO source_files VALUES (?, 0, ?, 0)",
        duckdb::params![source.id.0, image.to_str().unwrap()],
    )
    .unwrap();
    drop(p);
    af_store::run::run_project(case, PLUGINS, &profiles).unwrap();
}

fn read_only(case: &Path) -> duckdb::Connection {
    duckdb::Connection::open_with_flags(
        case.join("project.duckdb"),
        duckdb::Config::default()
            .access_mode(duckdb::AccessMode::ReadOnly)
            .unwrap(),
    )
    .unwrap()
}

/// Rows of a query as text, sorted.
fn rows(db: &duckdb::Connection, sql: &str) -> Vec<String> {
    let mut v: Vec<String> = db
        .prepare(sql)
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    v.sort();
    v
}

fn af(args: &[&str]) -> String {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_af"))
        .args(args)
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "af {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

#[test]
fn exam_bitlocker_with_its_vmk_reads_like_unlocker() {
    let dir = PathBuf::from(EXAM);
    let (locked, plain) = (dir.join("bitlocker.E01"), dir.join("unlocker.E01"));
    if !locked.is_file() || !plain.is_file() {
        return;
    }
    let vmk = std::fs::read(dir.join("vmk.dat")).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let (a, b) = (temp.path().join("unlocker"), temp.path().join("bitlocker"));
    project(&a, &plain, None);
    project(&b, &locked, Some(&vmk));
    let (a, b) = (read_only(&a), read_only(&b));

    // The same files, hashed alike: hives, event logs, prefetch, ... (the file system's own
    // entry is hashed from its place, which differs, so it is left out).
    let files = "SELECT kind || ' ' || sha256 || ' ' || regexp_extract(locator, 'fs\\.path:(.*)$', 1) \
                 FROM artifacts WHERE kind NOT LIKE 'fs.%'";
    let indexed = rows(&a, files);
    assert!(indexed.len() >= 800, "{}", indexed.len());
    assert_eq!(rows(&b, files), indexed);

    // The same events, apart from the IDs each project gives.
    let events = "SELECT CAST(e AS VARCHAR) FROM \
                  (SELECT * EXCLUDE (id, source, record, system) FROM events) e";
    let timeline = rows(&a, events);
    assert!(timeline.len() >= 50, "{}", timeline.len());
    assert_eq!(rows(&b, events), timeline);

    // No key anywhere but keys.txt: not in any table, `af status` or an export.
    let hex: String = vmk.iter().map(|x| format!("{x:02x}")).collect();
    let tables = rows(&b, "SELECT table_name FROM duckdb_tables()");
    for t in &tables {
        let n: i64 = b
            .query_row(
                &format!("SELECT count(*) FROM {t} WHERE contains(lower(CAST({t} AS VARCHAR)), ?)"),
                [&hex],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 0, "the VMK is in table {t}");
    }
    drop(b);
    let case = temp.path().join("bitlocker");
    let csv = temp.path().join("events.csv");
    let said = af(&["status", case.to_str().unwrap()])
        + &af(&[
            "export",
            case.to_str().unwrap(),
            "--format",
            "csv",
            "--out",
            csv.to_str().unwrap(),
        ])
        + &std::fs::read_to_string(&csv).unwrap();
    assert!(!said.to_lowercase().contains(&hex));
    let keys = std::fs::read_to_string(case.join(af_store::keys::KEYS_FILE)).unwrap();
    assert!(keys.contains(&hex));
}
