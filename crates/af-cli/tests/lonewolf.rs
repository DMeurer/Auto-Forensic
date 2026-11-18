//! I23 and I24 on LoneWolf (the shared-folder copy, see `xtask/evidence.tsv`): the image gives
//! its Windows system, every hive, event log and Prefetch file is indexed, as many as the stage-1
//! `fls` listing (`~/af-stage1/lonewolf/fls.txt`) shows, and after a run `af users` lists the
//! ProfileList users with their hives. The source goes in through the store, because
//! `af source add` hashes and verifies all 13.5 GB first. Skips when the image is missing.

use af_core::ids::SourceId;
use af_core::profile::{NoneProfile, OsProfile};
use af_store::project::Project;
use af_store::source::SourceInfo;
use std::collections::BTreeMap;
use std::path::PathBuf;

#[test]
fn lonewolf_gives_its_windows_system_with_hives_event_logs_and_prefetch() {
    let dir = PathBuf::from("/mnt/hgfs/VM_sharedFolder/DF/various/LoneWolf");
    let files: Vec<PathBuf> = (1..=9)
        .map(|i| dir.join(format!("LoneWolf.E{i:02}")))
        .collect();
    if !files.iter().all(|f| f.is_file()) {
        return;
    }
    // AF_LONEWOLF_KEEP=<new folder> keeps the project there for review (L6), as `af source add`
    // would take hours in a debug build to hash the image.
    let temp = tempfile::tempdir().unwrap();
    let case =
        std::env::var_os("AF_LONEWOLF_KEEP").map_or(temp.path().to_path_buf(), PathBuf::from);
    let mut p = Project::create(&case, "lonewolf").unwrap();
    let source = SourceInfo {
        id: SourceId::new_random(),
        kind: "image".into(),
        label: "LoneWolf.E01".into(),
        size: 0,
        sha256: String::new(),
        fingerprint: String::new(),
        files,
    };
    let profiles: [&dyn OsProfile; 3] = [
        &af_windows::WindowsProfile,
        &af_linux::LinuxProfile,
        &NoneProfile,
    ];
    p.add_systems(&source, &profiles).unwrap();
    // The source row `af source add` would write, without its hash.
    let db = p.store.connection();
    db.execute(
        "INSERT INTO sources VALUES (?, 'image', 'LoneWolf.E01', 0, '', '', 0, NULL, 'unknown')",
        duckdb::params![source.id.0],
    )
    .unwrap();
    for (seq, f) in source.files.iter().enumerate() {
        db.execute(
            "INSERT INTO source_files VALUES (?, ?, ?, 0)",
            duckdb::params![source.id.0, seq as i32, f.to_str().unwrap()],
        )
        .unwrap();
    }

    let mut families: Vec<String> = p.systems().unwrap().into_iter().map(|s| s.family).collect();
    families.sort();
    // Partition 1, the recovery partition (`Recovery/WindowsRE`), and partition 2, the EFI system
    // partition (FAT32, `EFI/Microsoft/Boot`), belong to the Windows system.
    assert_eq!(families, ["windows"]);

    let index = p.store.artifacts().unwrap();
    let mut kinds: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut file_systems = vec![];
    for a in index.all() {
        let steps = a.locator.steps();
        // M3: the file systems of the system's partitions, for fs.timeline (since U1 the EFI
        // system partition's FAT32 too).
        if a.kind.as_str().starts_with("fs.") {
            file_systems.push((steps[1].id.clone(), a.kind.as_str().to_string()));
            continue;
        }
        assert_eq!(steps[1].id, "4", "on the Windows partition");
        assert_eq!(a.sha256.len(), 64);
        kinds
            .entry(a.kind.as_str().to_string())
            .or_default()
            .push(steps.last().unwrap().id.clone());
    }
    file_systems.sort();
    assert_eq!(
        file_systems,
        [
            ("1".to_string(), "fs.ntfs".to_string()),
            ("2".into(), "fs.fat32".into()),
            ("4".into(), "fs.ntfs".into())
        ]
    );
    let count = |k: &str| kinds.get(k).map_or(0, Vec::len);
    assert_eq!(count("windows.evtx"), 146);
    // X3: shortcuts below the user profiles and in the shared Start Menu.
    assert_eq!(count("windows.lnk"), 198);
    // X4: the Recycle Bin's $I files and the scheduled tasks.
    assert_eq!(
        (count("windows.recyclebin.info"), count("windows.task")),
        (5, 174)
    );
    assert_eq!(
        count("windows.hive.log"),
        22,
        "LOG1 and LOG2 of eleven hives"
    );
    assert_eq!(count("windows.prefetch"), 161);
    for (k, n) in [
        ("windows.hive.system", 1),
        ("windows.hive.software", 1),
        ("windows.hive.sam", 1),
        ("windows.hive.security", 1),
        ("windows.hive.default", 1),
        ("windows.hive.amcache", 1),
        ("windows.hive.ntuser", 4),
        ("windows.hive.usrclass", 1),
    ] {
        assert_eq!(count(k), n, "{k}: {:?}", kinds.get(k));
    }
    // The locator holds the folder as the disk stores it, as in TSK's `fls`.
    assert_eq!(
        kinds["windows.hive.amcache"],
        ["Windows/appcompat/Programs/Amcache.hve"]
    );
    let ntuser = &kinds["windows.hive.ntuser"];
    assert!(
        ntuser.contains(&"Users/jcloudy/NTUSER.DAT".to_string()),
        "{ntuser:?}"
    );

    // I24: a run, then `af users`.
    drop(p);
    af_store::run::run_project(
        case.as_path(),
        &[
            &af_windows::plugins::HiveRootKeys,
            &af_windows::plugins::UserProfiles,
            &af_windows::evtx::EventLogs,
            &af_windows::prefetch::Prefetch,
            &af_windows::lnk::Shortcuts,
            &af_windows::recyclebin::RecycleBin,
            &af_windows::tasks::Tasks,
            &af_windows::registry_timeline::KeyTimes,
            &af_windows::host::Host,
            &af_windows::network::Network,
            &af_windows::autoruns::RunKeys,
            &af_windows::autoruns::Services,
            &af_windows::bam::Bam,
            &af_windows::sam::Sam,
            &af_windows::usb::Usb,
            &af_core::fs_timeline::Timeline,
            &af_core::fat_reuse::FatReuse,
            &af_windows::usn::Journal,
            &af_windows::same_file::SameFile,
            &af_windows::file_groups::FileGroups,
            &af_windows::program_runs::ProgramRuns,
            &af_windows::sessions::Sessions,
            &af_windows::logons::Logons,
            &af_windows::moved::MovedTo,
            &af_windows::usb_connections::UsbConnections,
            &af_windows::autorun_starts::AutorunStarts,
        ],
        &profiles,
    )
    .unwrap();
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_af"))
        .arg("users")
        .arg(case.as_path())
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let users = String::from_utf8_lossy(&o.stdout);
    eprintln!("{users}");
    let has = |line: &str| users.lines().any(|l| l.trim_start().starts_with(line));
    assert!(
        users.lines().any(
            |l| l.trim_start().starts_with("S-1-5-21-") && l.contains("jcloudy  Users/jcloudy")
        ),
        "{users}"
    );
    assert!(
        has("windows.hive.ntuser  Users/jcloudy/NTUSER.DAT"),
        "{users}"
    );
    assert!(
        has("windows.hive.usrclass  Users/jcloudy/AppData/Local/Microsoft/Windows/UsrClass.dat"),
        "{users}"
    );
    for sid in ["S-1-5-18 ", "S-1-5-19 ", "S-1-5-20 "] {
        assert!(has(sid), "{sid} in {users}");
    }
    assert!(
        has("windows.hive.ntuser  Windows/ServiceProfiles/LocalService/NTUSER.DAT"),
        "{users}"
    );
    assert!(
        !users.contains("Users/Default"),
        "the template isn't a user: {users}"
    );

    // I26: the kinds no plugin reads yet are marked, the hives aren't.
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_af"))
        .arg("status")
        .arg(case.as_path())
        .output()
        .unwrap();
    let status = String::from_utf8_lossy(&o.stdout);
    // R3: SYSTEM, SOFTWARE, DEFAULT, Amcache and jcloudy's NTUSER.DAT are dirty, and all
    // replay from their logs, so no hive gets a note.
    assert!(!status.contains("note: hive"), "{status}");
    // E1: every log reads, so no event log gets a note either. R9's note: the Wi-Fi adapter's
    // lease times are no calendar times. X2's: CHROME.EXE's Prefetch file is only zeros.
    let notes: Vec<&str> = status.lines().filter(|l| l.contains("note:")).collect();
    assert_eq!(notes.len(), 2, "{status}");
    assert!(
        notes
            .iter()
            .any(|n| n.contains("interface Wi-Fi: DHCP lease times")),
        "{status}"
    );
    assert!(
        notes
            .iter()
            .any(|n| n.contains("CHROME.EXE-CCF9F3F5.pf was never written (only zeros)")),
        "{status}"
    );
    for line in [
        "  windows.evtx: 146",
        "    windows.evtx.events v2: read, 55638 items",
        "  windows.prefetch: 161",
        "    windows.prefetch v1: read, 695 items",
        "  windows.hive.log: 22",
        "  windows.hive.system: 1",
        "  windows.hive.ntuser: 4",
    ] {
        assert!(status.lines().any(|l| l == line), "{line} in {status}");
    }

    // O9: `af facts` lists the users, USB devices and network settings with their source.
    let facts = |args: &[&str]| {
        let o = std::process::Command::new(env!("CARGO_BIN_EXE_af"))
            .arg("facts")
            .arg(case.as_path())
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8_lossy(&o.stdout).into_owned()
    };
    // One line per fact kind: 11 here, as this run has no browser plugin (no search terms).
    assert_eq!(facts(&[]).lines().count(), 11);
    let users = facts(&["--kind", "windows.user_profile"]);
    assert_eq!(users.lines().count(), 4, "{users}");
    assert!(
        users
            .lines()
            .any(|l| l.contains("\"name\": \"jcloudy\"") && l.contains("\tLoneWolf.E01\t")),
        "{users}"
    );
    let usb = facts(&["--kind", "windows.usb", "--events"]);
    let sandisk: Vec<&str> = usb
        .lines()
        .filter(|l| l.starts_with("windows.usb_storage\tDisk&Ven_SanDisk"))
        .collect();
    assert_eq!(sandisk.len(), 2, "{usb}");
    assert!(
        sandisk.iter().all(|l| l.contains("\tLoneWolf.E01\t")),
        "{usb}"
    );
    assert!(usb.contains("\n    named in log  "), "{usb}");
    let network = facts(&["--kind", "windows.network"]);
    assert_eq!(
        network.lines().count(),
        6,
        "5 interfaces and a profile: {network}"
    );
    assert!(
        network
            .lines()
            .any(|l| l.starts_with("windows.network.interface\tWi-Fi\t")
                && l.contains("192.168.0.7")),
        "{network}"
    );

    // O3: one event of each kind with a place traces back to its image offset: the bytes there,
    // read straight from the image, are the record explain shows, and start as such records do.
    // (The event log one was checked by hand against TSK's runs: 5,681,145,256.)
    let run = |args: &[&str]| {
        let o = std::process::Command::new(env!("CARGO_BIN_EXE_af"))
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8_lossy(&o.stdout).into_owned()
    };
    let c = case.to_str().unwrap();
    let image = af_host::ewf::open_image(
        &source.files,
        af_core::bytes::Locator::root("source.image", "lonewolf"),
    )
    .unwrap();
    for (kind, starts) in [
        ("ntfs.usn.close", &b""[..]),
        ("ntfs.si.created", b"FILE"),
        ("windows.evtx.4624", b"**\0\0"),
        ("windows.registry.key_written", b""),
    ] {
        let line = run(&["events", c, "--kind", kind, "--limit", "1", "--expand"]);
        let id = line
            .lines()
            .last()
            .unwrap()
            .rsplit('\t')
            .next()
            .unwrap()
            .to_string();
        let explained = run(&["explain", c, &id, "--bytes", "16"]);
        let evidence: u64 = explained
            .lines()
            .find_map(|l| l.strip_prefix("  evidence offset "))
            .and_then(|l| l.split(' ').next())
            .and_then(|n| n.parse().ok())
            .unwrap_or_else(|| panic!("{kind}: {explained}"));
        let dump: Vec<u8> = explained
            .lines()
            .find_map(|l| l.strip_prefix("    00000000  "))
            .unwrap()
            .split_whitespace()
            .take(16)
            .map(|h| u8::from_str_radix(h, 16).unwrap())
            .collect();
        let mut at = [0u8; 16];
        image.read_exact_at(evidence, &mut at).unwrap();
        assert_eq!(dump, at, "{kind}: {explained}");
        assert!(at.starts_with(starts), "{kind}: {explained}");
        if kind == "windows.registry.key_written" {
            assert_eq!(&at[4..6], b"nk", "{explained}");
        }
    }

    // E2: Security's 4624 events, as EvtxECmd lists them (827, the earliest record 406).
    let p = Project::open(case.as_path()).unwrap();
    let db = p.store.connection();
    let count: i64 = db
        .query_row(
            "SELECT count(*) FROM events WHERE kind = 'windows.evtx.4624'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 827);
    let (seq_domain, raw, attrs): (String, i64, String) = db
        .query_row(
            "SELECT e.seq_domain, e.raw_i64, r.attrs FROM events e JOIN records r \
             ON r.id = e.record WHERE e.kind = 'windows.evtx.4624' AND e.seq_no = 406",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert!(
        seq_domain.ends_with("/fs.path:Windows%2FSystem32%2Fwinevt%2FLogs%2FSecurity.evtx"),
        "the record number counts within its log: {seq_domain}"
    );
    assert_eq!(
        raw, 131_666_157_609_012_671,
        "2018-03-27 09:16:00.9012671 UTC"
    );
    assert!(attrs.contains("\"EventData\""), "{attrs}");

    // R6: the run gives the system its identity from SYSTEM.
    drop(p);
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_af"))
        .args(["system", "list"])
        .arg(case.as_path())
        .output()
        .unwrap();
    let systems = String::from_utf8_lossy(&o.stdout);
    assert!(systems.contains(" windows  DESKTOP-PM6C56D "), "{systems}");
    for fact in [
        "    windows.computer_name: DESKTOP-PM6C56D",
        "    windows.control_set: ControlSet001",
        "    windows.time_zone: Eastern Standard Time",
        "    windows.time_zone_offset: UTC-05:00",
    ] {
        assert!(systems.lines().any(|l| l == fact), "{fact} in {systems}");
    }

    // R7: one last-written event per key, as many per hive as yarp counts keys in TSK's copies
    // of the same hives with their logs (~/af-stage3/r5, 2026-11-08).
    let p = Project::open(case.as_path()).unwrap();
    let db = p.store.connection();
    let mut stmt = db
        .prepare(
            "SELECT json_extract_string(r.attrs, '$.hive'), \
             coalesce(json_extract_string(r.attrs, '$.owner'), '-'), count(*) \
             FROM events e JOIN records r ON r.id = e.record \
             WHERE e.kind = 'windows.registry.key_written' GROUP BY ALL ORDER BY ALL",
        )
        .unwrap();
    let counts: Vec<(String, String, i64)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let jc = "S-1-5-21-2734969515-1644526556-1039763013-1001";
    let want: Vec<(String, String, i64)> = [
        ("windows.amcache", "-", 1058),
        ("windows.default", "-", 641),
        ("windows.ntuser", "S-1-5-19", 695),
        ("windows.ntuser", "S-1-5-20", 695),
        ("windows.ntuser", jc, 5292),
        ("windows.ntuser", "default profile", 630),
        ("windows.sam", "-", 78),
        ("windows.security", "-", 92),
        ("windows.software", "-", 311_797),
        ("windows.system", "-", 35_595),
        ("windows.usrclass", jc, 6238),
    ]
    .into_iter()
    .map(|(h, o, n)| (h.to_string(), o.to_string(), n))
    .collect();
    assert_eq!(counts, want);

    // R8: as RECmd's Kroll batch reads TSK's copies (~/af-stage3/r8): Windows 10 Education,
    // build 16299, installed 2018-03-27 12:13:27.5286063, shut down 21:45:28.0567018 (UTC).
    let os: String = db
        .query_row(
            "SELECT subject || ' ' || attrs FROM facts WHERE kind = 'windows.os'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        os.starts_with("Windows 10 Education ") && os.contains(r#""build":"16299""#),
        "{os}"
    );
    for (kind, ticks, key) in [
        (
            "windows.os.installed",
            131_666_264_075_286_063_i64,
            "Microsoft\\Windows NT\\CurrentVersion",
        ),
        (
            "windows.os.shutdown",
            131_666_607_280_567_018,
            "ControlSet001\\Control\\Windows",
        ),
    ] {
        let (raw, path): (i64, String) = db
            .query_row(
                "SELECT e.raw_i64, json_extract_string(r.attrs, '$.path') FROM events e \
                 JOIN records r ON r.id = e.record WHERE e.kind = ?",
                [kind],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(raw, ticks, "{kind}");
        assert_eq!(
            path,
            format!("\\{key}"),
            "{kind} points at its key's record"
        );
    }

    // R9: the Wi-Fi adapter's gateway MAC, and profile "Net 2.4" last connected at 08:26:14.496
    // local, in Eastern daylight time by the hive's rules. Lease times are no calendar times.
    let wifi: String = db
        .query_row(
            "SELECT attrs FROM facts WHERE kind = 'windows.network.interface' AND subject = 'Wi-Fi'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        wifi.contains(r#""gateway_mac":"5C-8F-E0-2A-1C-68""#)
            && wifi.contains(r#""lease_obtained_raw":830452"#),
        "{wifi}"
    );
    let (ts, offset): (i64, i16) = db
        .query_row(
            "SELECT ts, tz_offset_min FROM events WHERE kind = 'windows.network.last_connected'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        (ts, offset),
        (131_674_911_744_960_000, -240),
        "2018-04-06 12:26:14.496 UTC"
    );
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM events WHERE kind LIKE 'windows.network.lease%'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );

    // R10: RECmd's Kroll batch on the machine and user hives (~/af-stage3/r8, r10): 11 Run
    // entries, and the 656 services of ControlSet001.
    let mut runs: Vec<(String, String)> = db
        .prepare(
            "SELECT subject, coalesce(json_extract_string(attrs, '$.owner'), '-') \
             FROM facts WHERE kind = 'windows.autorun'",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    runs.sort();
    let user = |n: &str| (n.to_string(), jc.to_string());
    let machine = |n: &str| (n.to_string(), "-".to_string());
    let mut want = vec![
        machine("Apoint"),
        machine("BoxSync"),
        machine("SecurityHealth"),
        machine("application"),
        user("GoogleDriveSync"),
        user("OneDrive"),
        user("Uninstall 18.025.0204.0009"),
        user("Uninstall 18.025.0204.0009\\amd64"),
        ("OneDriveSetup".into(), "S-1-5-19".into()),
        ("OneDriveSetup".into(), "S-1-5-20".into()),
        ("OneDriveSetup".into(), "default profile".into()),
    ];
    want.sort();
    assert_eq!(runs, want);
    let services: i64 = db
        .query_row(
            "SELECT count(*) FROM facts WHERE kind = 'windows.service'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(services, 656);

    // R13: RECmd's Bam plugin on LoneWolf's SYSTEM (~/af-stage3/r13): 31 entries in the 1709
    // layout, csrss.exe last run by SYSTEM at 2018-04-06 12:40:38.8104203 UTC.
    let (bam, csrss): (i64, i64) = db
        .query_row(
            "SELECT count(*), max(e.ts) FILTER (WHERE r.attrs LIKE '%csrss.exe%' \
             AND r.attrs LIKE '%\"S-1-5-18\"%') FROM events e JOIN records r ON r.id = e.record \
             WHERE e.kind = 'windows.bam.last_run'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((bam, csrss), (31, 131_674_920_388_104_203));

    // R14: RECmd's UserAccounts plugin (~/af-stage3/r8): 5 accounts; jcloudy logged in 23 times,
    // last at 2018-04-06 12:26:27.5724698 UTC.
    let (accounts, logins, last): (i64, String, i64) = db
        .query_row(
            "SELECT count(*), max(json_extract_string(f.attrs, '$.login_count')) \
             FILTER (WHERE f.subject = 'jcloudy'), \
             (SELECT ts FROM events WHERE kind = 'windows.account.last_login') \
             FROM facts f WHERE f.kind = 'windows.account'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        (accounts, logins.as_str(), last),
        (5, "23", 131_674_911_875_724_698)
    );

    // R11: RECmd's USB, USBSTOR and MountedDevices plugins (~/af-stage3/r11): 11 USB devices, 2
    // SanDisk disks, 7 mounted devices and 41 device times. The disk mounted as D: has its own
    // DiskId (RECmd repeats the other disk's).
    let (devices, disks, mounted, times, d): (i64, i64, i64, i64, String) = db
        .query_row(
            "SELECT count(*) FILTER (WHERE kind = 'windows.usb_device'), \
             count(*) FILTER (WHERE kind = 'windows.usb_storage'), \
             count(*) FILTER (WHERE kind = 'windows.mounted_device'), \
             (SELECT count(*) FROM events WHERE kind LIKE 'windows.usb.%'), \
             max(json_extract_string(attrs, '$.disk_id') || ' ' || \
                 json_extract_string(attrs, '$.usb_device')) \
             FILTER (WHERE attrs LIKE '%DosDevices%D:%') FROM facts",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    assert_eq!(
        (devices, disks, mounted, times, d.as_str()),
        (
            11,
            2,
            7,
            41,
            "{3869c279-31b8-11e8-9b12-ecf4bb487fed} VID_0781&PID_5580\\AA010603160707470215"
        )
    );

    // M3: fs.timeline on both NTFS partitions (~/af-stage3/m3): the Windows partition's 142,956
    // entries (as MFTECmd) with the $SI times of the loose $MFT plugin, and the recovery
    // partition's 31; since U1 also the EFI system partition's 336 entries with times (as many as
    // TSK's `fls`, 154 of them deleted), three FAT times each.
    let parts: Vec<(String, i64, i64)> = db
        .prepare(
            "SELECT split_part(r.locator, '/', 2), count(DISTINCT r.id), count(*) FROM events e \
             JOIN records r ON r.id = e.record WHERE e.created_by = 'fs.timeline' \
             GROUP BY 1 ORDER BY 1",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        parts,
        [
            ("volume.partition:1".to_string(), 31, 248),
            ("volume.partition:2".to_string(), 336, 1008),
            ("volume.partition:4".to_string(), 142_956, 1_143_648)
        ]
    );

    // M6: the Windows partition's change journal (~/af-stage3/m6), equal to MFTECmd: 352,849
    // records, one event per change flag (681,177), none linked to its file (L6, the user's
    // choice: the record names it by MFT record and sequence). jcloudy deleted
    // "Cloudy thoughts (4apr).docx" from the desktop at 2018-04-05 02:39:29.7499774 UTC.
    let (records, events, links, deleted): (i64, i64, i64, String) = db
        .query_row(
            "SELECT (SELECT count(*) FROM records WHERE kind = 'ntfs.usn.record'), \
             (SELECT count(*) FROM events WHERE created_by = 'windows.usn'), \
             (SELECT count(*) FROM links WHERE created_by = 'windows.usn'), \
             (SELECT string_agg(e.ts || ' ' || json_extract_string(r.attrs, '$.parent_path') \
                 || ' ' || json_extract_string(r.attrs, '$.entry'), ';') \
              FROM events e JOIN records r ON r.id = e.record \
              WHERE e.kind = 'ntfs.usn.file_delete' \
              AND json_extract_string(r.attrs, '$.name') = 'Cloudy thoughts (4apr).docx')",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(
        (records, events, links, deleted.as_str()),
        (
            352_849,
            681_177,
            0,
            "131673695697499774 /Users/jcloudy/Desktop 131041"
        )
    );

    // X2: 695 run times in 160 Prefetch files, as PECmd's timeline (~/af-stage3/x2). Last run is
    // the latest stored time: OFFICECLICKTORUN.EXE's first slot holds 12:29:29, which PECmd calls
    // LastRun, but it also ran at 12:29:30.
    let (files, runs, office): (i64, i64, String) = db
        .query_row(
            "SELECT (SELECT count(*) FROM records WHERE kind = 'windows.prefetch.file'), \
             (SELECT count(*) FROM events WHERE kind = 'windows.prefetch.run'), \
             (SELECT json_extract_string(attrs, '$.last_run') FROM records \
              WHERE kind = 'windows.prefetch.file' \
              AND json_extract_string(attrs, '$.name') = 'OFFICECLICKTORUN.EXE')",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        (files, runs, office.as_str()),
        (160, 695, "2018-04-06 12:29:30.3456068 UTC")
    );

    // X3: the 198 shortcuts below the profiles and in the Start Menu, read as LECmd reads them
    // (~/af-stage3/x3): 298 stored times. jcloudy's Recent/key.lnk points to key.txt on a
    // removable volume "CloudLog" (its full path is checked in af-fmt-lnk's tests).
    let (links, times, key): (i64, i64, String) = db
        .query_row(
            "SELECT (SELECT count(*) FROM records WHERE kind = 'windows.lnk.file'), \
             (SELECT count(*) FROM events WHERE created_by = 'windows.lnk'), \
             (SELECT concat_ws(' ', json_extract_string(attrs, '$.target') LIKE '%key.txt', \
                 json_extract_string(attrs, '$.drive_type'), \
                 json_extract_string(attrs, '$.volume_serial'), \
                 json_extract_string(attrs, '$.volume_label')) \
              FROM records WHERE kind = 'windows.lnk.file' AND locator LIKE '%Recent%2Fkey.lnk')",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        (links, times, key.as_str()),
        (198, 298, "true removable 4C36F4AC CloudLog")
    );

    // L5: one group per file with its $MFT entry, shortcuts and Prefetch files. 36 files have
    // shortcuts (LECmd's 404 shortcuts reach 37 files on this volume), 84 programs Prefetch
    // files, 8 both. A shortcut follows its file by record into the Recycle Bin.
    let same: (i64, i64, i64, i64) = db
        .query_row(
            "SELECT count(*), count(*) FILTER (WHERE reason LIKE '%shortcut%'), \
             count(*) FILTER (WHERE reason LIKE '%Prefetch%'), \
             count(*) FILTER (WHERE reason LIKE '%shortcut%' AND reason LIKE '%Prefetch%') \
             FROM groups WHERE kind = 'windows.same_file'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(same, (112, 36, 84, 8));
    let reasons: Vec<String> = db
        .prepare("SELECT reason FROM groups WHERE kind = 'windows.same_file' ORDER BY 1")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    for want in [
        "48 events of /Program Files (x86)/Google/Chrome/Application/chrome.exe in $MFT, \
         3 shortcuts and 5 Prefetch files",
        "12 events of /Users/jcloudy/Desktop/The Cloudy Manifesto.docx in $MFT and a shortcut",
        "12 events of /$Recycle.Bin/S-1-5-21-2734969515-1644526556-1039763013-1001/$RYRY5PT.jpg \
         in $MFT and a shortcut",
    ] {
        assert!(reasons.iter().any(|r| r == want), "{want} in {reasons:#?}");
    }

    // L4: one session pairs, jcloudy's from 09:19:58 to the logoff at 09:55:16, before the
    // first boot marker but after the Security log starts. The 40 process starts are SYSTEM's.
    let (sessions, logons): (String, i64) = db
        .query_row(
            "SELECT (SELECT string_agg(label || ' ' || key, '; ') FROM links \
                 WHERE created_by = 'windows.sessions'), \
             (SELECT count(*) FROM groups WHERE kind = 'windows.logon.processes')",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        (sessions.as_str(), logons),
        ("session logged off session 2, DESKTOP-PM6C56D\\jcloudy", 0)
    );

    // L6: few links on the whole image (before: 681,177 journal links and 456 root-key links).
    // Every link and group, by the rule that made it.
    let made: Vec<(String, i64)> = db
        .prepare(
            "SELECT 'link ' || kind, count(*) FROM links GROUP BY kind \
             UNION ALL SELECT 'group ' || kind, count(*) FROM groups GROUP BY kind ORDER BY 1",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let want = [
        // G2: as MFTECmd's `$J` and `$MFT` give them (~/af-stage3/m5), 3,072 with their entry left.
        ("group windows.deleted_file", 46_023),
        // G3: every `$MFT` and journal event of LoneWolf is in one.
        ("group windows.file", 198_616),
        ("group windows.hive.root", 11),
        // L10: one boot's 36 logons of jcloudy under 10 s are one of these.
        ("group windows.logon.short", 3),
        ("group windows.logon.tokens", 25),
        // G1: one per Prefetch run time; 273 have no Prefetch write in the journal, which starts
        // on 2018-04-01.
        ("group windows.program_run", 695),
        ("group windows.same_file", 112),
        // L3: Run values to their 9707 at each logon: SecurityHealth and Apoint 3 times,
        // AKMonitor and jcloudy's OneDrive twice.
        ("link windows.autorun_starts", 10),
        // L10: two logons that lasted 59 s, jcloudy's 09:19:58 to 09:55:16 (L4's session too),
        // and SAM's last logon.
        ("link windows.logon", 4),
        // L11: journal renames into another folder, without the 6,226 within WinSxS.
        ("link windows.moved_to", 446),
        ("link windows.session.ended", 1),
        // L8: USB devices to their 41 registry times, 2 disks to their USB devices and 3 mounted
        // names, and to the 77 log entries naming them.
        ("link windows.usb", 46),
        ("link windows.usb_connections", 77),
    ];
    assert_eq!(made, want.map(|(k, n)| (k.to_string(), n)));

    // X4: the Recycle Bin, as RBCmd reads it (~/af-stage3/x4): five items jcloudy deleted, all
    // still recoverable (their $R files and folders are there).
    let bin: Vec<(String, i64, i64, bool)> = db
        .prepare(
            "SELECT json_extract_string(r.attrs, '$.original_path'), \
             json_extract(r.attrs, '$.size')::BIGINT, e.ts, \
             json_extract(r.attrs, '$.recoverable')::BOOLEAN FROM records r \
             JOIN events e ON e.record = r.id WHERE r.kind = 'windows.recyclebin.item' \
             ORDER BY 1",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let bin: Vec<(&str, i64, i64, bool)> = bin
        .iter()
        .map(|(p, size, t, r)| (p.rsplit('\\').next().unwrap(), *size, *t, *r))
        .collect();
    let cubs = "Cubs' Anthony Rizzo Praises Parkland Kids, Says 'It's too Easy to Get a Gun'";
    let king = "Larry King_ Time to Repeal the 'Poorly Written' Second Amendment";
    assert_eq!(
        bin,
        [
            (
                &*format!("{cubs}.html"),
                286_463,
                131_673_684_171_820_000,
                true
            ),
            (
                &*format!("{cubs}_files"),
                3_838_542,
                131_673_684_170_950_000,
                true
            ),
            (
                &*format!("{king}.html"),
                289_380,
                131_673_684_171_900_000,
                true
            ),
            (
                &*format!("{king}_files"),
                5_092_043,
                131_673_684_171_380_000,
                true
            ),
            ("DemGun.jpg", 124_847, 131_674_769_613_690_000, true),
        ]
    );
    let tasks: Vec<(String, Option<i64>)> = db
        .prepare(
            "SELECT json_extract_string(r.attrs, '$.uri'), e.ts FROM records r \
             LEFT JOIN events e ON e.record = r.id WHERE r.kind = 'windows.task' \
             AND json_extract_string(r.attrs, '$.uri') NOT LIKE '%Microsoft%' ORDER BY 1",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let (task_records, task_events): (i64, i64) = db
        .query_row(
            "SELECT (SELECT count(*) FROM records WHERE kind = 'windows.task'), \
             (SELECT count(*) FROM events WHERE kind = 'windows.task.registered')",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    // All 174 task files read; 22 carry a registration date. The tasks not from Microsoft
    // (by URI; two Microsoft ones are spelled in lower case) carry none.
    assert_eq!((task_records, task_events), (174, 22));
    let tasks: Vec<(&str, bool)> = tasks
        .iter()
        .map(|(u, t)| (u.as_str(), t.is_some()))
        .collect();
    assert_eq!(
        tasks,
        [
            ("\\DropboxUpdateTaskMachineCore", false),
            ("\\DropboxUpdateTaskMachineUA", false),
            ("\\GoogleUpdateTaskMachineCore", false),
            ("\\GoogleUpdateTaskMachineUA", false),
            (
                "\\OneDrive Standalone Update Task-S-1-5-21-2734969515-1644526556-1039763013-1001",
                false
            ),
            ("\\nWizard_{B2FE1952-0186-46C3-BAEC-A80AA35AC5B8}", false),
            (
                "microsoft\\windows\\applicationdata\\appuriverifierdaily",
                false
            ),
            (
                "microsoft\\windows\\applicationdata\\appuriverifierinstall",
                false
            ),
        ]
    );

    // X5: a Run key value is a fact (R10), and SOFTWARE's Run key's last write an event (R7).
    let (run_facts, run_written): (i64, i64) = db
        .query_row(
            "SELECT (SELECT count(*) FROM facts WHERE kind = 'windows.autorun' \
                 AND json_extract_string(attrs, '$.hive') = 'windows.software' \
                 AND json_extract_string(attrs, '$.key') = 'Run'), \
             (SELECT count(*) FROM events e JOIN records r ON r.id = e.record \
              WHERE e.kind = 'windows.registry.key_written' AND r.locator LIKE \
              '%config%2FSOFTWARE/reg.key:\\Microsoft\\Windows\\CurrentVersion\\Run')",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert!(run_facts > 0, "{run_facts}");
    assert_eq!(run_written, 1);
}
