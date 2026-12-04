//! `af run` (piece C0b): runs the compiled-in plugins on a project.
//!
//! 1. The project is opened read-only to read its sources, systems, artifacts, run log and
//!    outcomes; the plugins run and their events, facts and links go into a spool store in a
//!    run folder under `tmp/` (F3, F17).
//! 2. Only then is the project opened for writing, briefly (F32): the earlier output of every
//!    plugin that extracted again is cleared, derived links and groups are cleared (F25), the
//!    spool is loaded sorted by time, and the run log and outcomes are saved.

use crate::facts::FactRow;
use crate::keys::Keys;
use crate::project::{Project, ProjectError};
use crate::source::SourceInfo;
use crate::{EventRow, RecordRow, Store};
use af_core::artifact::Artifact;
use af_core::bytes::{ByteSource, ExtentSource, Locator};
use af_core::capability::Capabilities;
use af_core::fs::{FileSystem, FsVolume, StreamName};
use af_core::ids::SourceId;
use af_core::ids::SystemId;
use af_core::names::Kind;
use af_core::path::{NameKind, ViewPath};
use af_core::plugin::Phase;
use af_core::runner::{
    NewEvent, NewFact, NewGroup, NewLink, NewRecord, Opener, Plugin, Run, Sink, Target,
};
use af_core::system::{Family, System, VolumeId};
use af_fs_archive::Archive;
use af_fs_fat::Fat;
use af_fs_ntfs::Ntfs;
use af_host::folder::{FileSource, FolderVolume};
use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::Mutex;

/// Who the notes of a profile's registry are by (R3).
const REGISTRY_NOTES: &str = "af.registry";

/// What a run did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunSummary {
    pub systems: usize,
    /// (plugin, system) pairs that extracted this time; the others were current.
    pub extracted: usize,
    pub events_loaded: u64,
}

/// Events, records and facts a spool sink holds before writing them out (O5): so a run's memory
/// doesn't grow with the evidence.
const SPOOL_BATCH: usize = 100_000;
/// A spool store's memory limit: appending needs little.
const SPOOL_MEMORY_LIMIT_MB: u32 = 512;

/// Collects plugin output in a spool store. Events, records and facts are written every
/// [`SPOOL_BATCH`] rows; links, groups and notes, which are few, at [`SpoolSink::finish`].
struct SpoolSink {
    store: Store,
    /// The first write that failed; [`Sink`] methods can't return it.
    error: Option<crate::Error>,
    events: Vec<EventRow>,
    facts: Vec<FactRow>,
    links: Vec<(NewLink, String)>,
    groups: Vec<(NewGroup, String)>,
    records: Vec<RecordRow>,
    /// (system, note, plugin)
    notes: Vec<(SystemId, String, String)>,
}

impl SpoolSink {
    fn new(store: Store) -> Self {
        Self {
            store,
            error: None,
            events: vec![],
            facts: vec![],
            links: vec![],
            groups: vec![],
            records: vec![],
            notes: vec![],
        }
    }

    fn flush_if_full(&mut self) {
        if self.events.len() + self.records.len() + self.facts.len() >= SPOOL_BATCH {
            self.flush();
        }
    }

    fn flush(&mut self) {
        if self.error.is_some() {
            return;
        }
        let written = self
            .store
            .insert_events(&self.events)
            .and_then(|_| self.store.insert_facts(&self.facts))
            .and_then(|_| self.store.insert_records(&self.records));
        self.events.clear();
        self.facts.clear();
        self.records.clear();
        self.error = written.err();
    }

    /// Writes the rest and closes the spool, so it can be attached.
    fn finish(mut self) -> Result<(), ProjectError> {
        self.flush();
        if let Some(e) = self.error {
            return Err(e.into());
        }
        let store = &mut self.store;
        let mut by_plugin: HashMap<&str, Vec<(SystemId, String)>> = HashMap::new();
        for (system, note, plugin) in &self.notes {
            by_plugin
                .entry(plugin)
                .or_default()
                .push((*system, note.clone()));
        }
        for (plugin, notes) in by_plugin {
            store.save_system_notes(plugin, &notes)?;
        }
        store
            .add_groups(&self.groups)
            .map_err(|e| ProjectError::from(std::io::Error::other(e.to_string())))?;
        store.add_links(&self.links)?;
        Ok(())
    }
}

impl Sink for SpoolSink {
    fn emit(&mut self, _plugin: &Kind, _kind: &Kind, _payload: String) {
        // Untyped output has no place in the store; real plugins use the typed methods.
    }
    fn event(&mut self, plugin: &Kind, system: SystemId, e: NewEvent) {
        self.events.push(EventRow {
            id: e.id.0,
            source: e.source.0,
            record: e.record,
            system: system.0,
            kind: e.kind.as_str().into(),
            meaning: e.meaning.as_str().into(),
            time: e.time.to_columns(),
            clock_domain: e.clock.0,
            seq_domain: e.seq.as_ref().map(|s| s.domain.clone()),
            seq_no: e.seq.map(|s| s.no),
            created_by: plugin.as_str().into(),
        });
        self.flush_if_full();
    }
    fn fact(&mut self, plugin: &Kind, system: SystemId, f: NewFact) {
        self.facts.push(FactRow {
            id: f.id.0,
            source: f.source.0,
            system: system.0,
            kind: f.kind.as_str().into(),
            subject: f.subject,
            attrs: f.attrs,
            created_by: plugin.as_str().into(),
        });
        self.flush_if_full();
    }
    fn link(&mut self, plugin: &Kind, l: NewLink) {
        self.links.push((l, plugin.as_str().into()));
    }
    fn group(&mut self, plugin: &Kind, g: NewGroup) {
        self.groups.push((g, plugin.as_str().into()));
    }
    fn record(&mut self, plugin: &Kind, system: SystemId, r: NewRecord) {
        self.records.push(RecordRow {
            id: r.id,
            source: r.source.0,
            system: system.0,
            kind: r.kind.as_str().into(),
            locator: r.locator.to_string(),
            attrs: r.attrs,
            created_by: plugin.as_str().into(),
            span: r.span,
        });
        self.flush_if_full();
    }
    fn note(&mut self, plugin: &Kind, system: SystemId, text: String) {
        self.notes.push((system, text, plugin.as_str().into()));
    }
}

/// Opens artifacts of a project: loose files from their copy, everything else in place. A
/// source's file systems are opened once and kept for the run.
struct ProjectOpener {
    sources: Vec<SourceInfo>,
    keys: Keys,
    opened: Mutex<HashMap<SourceId, Arc<FileSystems>>>,
}

impl ProjectOpener {
    fn file_systems(&self, s: &SourceInfo) -> io::Result<Arc<FileSystems>> {
        let mut opened = self
            .opened
            .lock()
            .map_err(|_| io::Error::other("opener lock poisoned"))?;
        if let Some(f) = opened.get(&s.id) {
            return Ok(f.clone());
        }
        let f = Arc::new(file_systems(s, &self.keys)?);
        opened.insert(s.id, f.clone());
        Ok(f)
    }
}

impl Opener for ProjectOpener {
    fn file_system(&self, a: &Artifact, f: &mut dyn FnMut(&dyn FileSystem)) -> io::Result<()> {
        let s = self
            .sources
            .iter()
            .find(|s| s.id == a.source)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "artifact without a source"))?;
        let fss = self.file_systems(s)?;
        let (_, fs) = fss
            .iter()
            .find(|(at, _)| at == &a.locator)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no file system there"))?;
        f(fs.as_ref());
        Ok(())
    }

    fn exists(&self, a: &Artifact) -> io::Result<bool> {
        let s = self
            .sources
            .iter()
            .find(|s| s.id == a.source)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "artifact without a source"))?;
        let rel = a.locator.steps().last().map_or("", |st| st.id.as_str());
        let parse = |kind| {
            ViewPath::parse(
                rel,
                af_core::path::PathStyle {
                    separator: '/',
                    case: af_core::path::CasePolicy::Exact,
                },
                kind,
            )
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
        };
        match s.kind.as_str() {
            "folder" => {
                let path = parse(if cfg!(windows) {
                    NameKind::Utf16
                } else {
                    NameKind::Bytes
                })?;
                use af_core::system::VolumeProbe;
                Ok(FolderVolume::new(VolumeId(0), &s.files[0]).exists(&path))
            }
            "archive" | "image" | "device" => {
                let steps = a.locator.steps();
                let on = Locator(steps[..steps.len().saturating_sub(1)].to_vec());
                let fss = self.file_systems(s)?;
                let Some((_, fs)) = fss.iter().find(|(l, _)| *l == on) else {
                    return Ok(false);
                };
                let names = if s.kind == "archive" {
                    NameKind::Bytes
                } else {
                    NameKind::Utf16
                };
                let vol = FsVolume {
                    id: VolumeId(0),
                    fs: fs.as_ref(),
                };
                Ok(vol.lookup(&parse(names)?).is_some())
            }
            other => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("{other} sources have no paths"),
            )),
        }
    }

    fn open(&self, a: &Artifact) -> io::Result<Box<dyn ByteSource>> {
        let s = self
            .sources
            .iter()
            .find(|s| s.id == a.source)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "artifact without a source"))?;
        // The locator's last step holds the path below the folder or volume, `/` between names.
        let rel = a
            .locator
            .steps()
            .last()
            .map(|st| st.id.as_str())
            .unwrap_or("");
        let parse = |kind| {
            ViewPath::parse(
                rel,
                af_core::path::PathStyle {
                    separator: '/',
                    case: af_core::path::CasePolicy::Exact,
                },
                kind,
            )
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
        };
        let missing = || {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("{rel} isn't in the source"),
            )
        };
        match s.kind.as_str() {
            "loose" => Ok(Box::new(FileSource::open(&s.files[0], a.locator.clone())?)),
            "folder" => {
                let path = parse(if cfg!(windows) {
                    NameKind::Utf16
                } else {
                    NameKind::Bytes
                })?;
                let vol = FolderVolume::new(VolumeId(0), &s.files[0]);
                Ok(Box::new(vol.open(&path, a.locator.clone())?))
            }
            "archive" | "image" | "device" => {
                // The locator is that of the file system's volume, then the path.
                let steps = a.locator.steps();
                let on = Locator(steps[..steps.len().saturating_sub(1)].to_vec());
                let fss = self.file_systems(s)?;
                let fs = &fss.iter().find(|(l, _)| *l == on).ok_or_else(missing)?.1;
                let names = if s.kind == "archive" {
                    NameKind::Bytes
                } else {
                    NameKind::Utf16
                };
                let vol = FsVolume {
                    id: VolumeId(0),
                    fs: fs.as_ref(),
                };
                let id = vol.lookup(&parse(names)?).ok_or_else(missing)?;
                let data = fs.open(&id, &StreamName::Default)?.ok_or_else(missing)?;
                let len = data.len();
                Ok(Box::new(ExtentSource::slice(
                    data,
                    0,
                    len,
                    a.locator.clone(),
                )?))
            }
            other => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("{other} sources can't be read yet (stage 3)"),
            )),
        }
    }
}

fn family(name: &str) -> Family {
    match name {
        "none" => Family::None,
        "windows" => Family::Windows,
        "linux" => Family::Linux,
        "macos" => Family::MacOs,
        "android" => Family::Android,
        "ios" => Family::Ios,
        other => Family::Other(other.into()),
    }
}

/// Runs `plugins` on the project in `dir`. Each system's profile from `profiles` offers its
/// capabilities, such as a Windows system's registry.
pub fn run_project(
    dir: &Path,
    plugins: &[&dyn Plugin],
    profiles: &[&dyn af_core::profile::OsProfile],
) -> Result<RunSummary, ProjectError> {
    // 1. Read the project, run, spool.
    let reader = Project::open_read_only(dir, std::time::Duration::from_secs(30))?;
    let systems: Vec<System> = reader
        .systems()?
        .into_iter()
        .map(|s| System {
            id: s.id,
            family: family(&s.family),
            label: s.label,
            parent: None,
            volumes: vec![],
            views: vec![],
        })
        .collect();
    let index = reader.store.artifacts()?;
    let mut runs = reader.store.run_log()?;
    let mut outcomes = reader.store.outcomes()?;
    let opener = ProjectOpener {
        sources: reader.sources()?,
        keys: Keys::load(&reader.dir)?,
        opened: Mutex::new(HashMap::new()),
    };
    let run_dir = reader.temp.run_dir()?;
    drop(reader);

    let per_system: Vec<Vec<Artifact>> = systems
        .iter()
        .map(|s| {
            index
                .all()
                .filter(|a| a.system == Some(s.id))
                .cloned()
                .collect()
        })
        .collect();
    let (registries, notes): (Vec<_>, Vec<_>) = systems
        .iter()
        .zip(&per_system)
        .map(|(s, artifacts)| {
            af_core::profile::profile_for(&s.family, profiles)
                .map(|p| p.registry(artifacts, &opener))
                .unwrap_or_default()
        })
        .unzip();
    // R6: a system with a registry gets its identity from it, every run; others keep the one
    // from `source add` (a Linux hostname, or a Windows zone that is unknown without SYSTEM).
    let identities: Vec<Option<af_core::profile::Identity>> = systems
        .iter()
        .zip(&registries)
        .map(|(s, reg)| {
            let caps = Capabilities {
                registry: Some(reg.as_deref()?),
            };
            let p = af_core::profile::profile_for(&s.family, profiles)?;
            Some(p.identity(s, &[], &caps))
        })
        .collect();
    let targets: Vec<Target<'_>> = systems
        .iter()
        .zip(per_system)
        .zip(&registries)
        .map(|((s, artifacts), reg)| {
            let caps = Capabilities {
                registry: reg.as_deref(),
            };
            Target::new(s, caps, artifacts, Some(&opener))
        })
        .collect();
    let spool_path = run_dir.path().join("spool.duckdb");
    let mut sink = SpoolSink::new(Store::open(&spool_path, SPOOL_MEMORY_LIMIT_MB)?);
    let mut r = Run::new(plugins, &targets);
    r.phase(Phase::Index, &targets, None, &mut sink, &mut runs);
    r.phase(Phase::Extract, &targets, None, &mut sink, &mut runs);
    sink.finish()?;

    // 2. Write the project, briefly.
    let mut writer = Project::open(dir)?;
    // Links and groups made in Index or Correlate are rebuilt every run; those made in Extract
    // are output like events, replaced when their plugin extracts again for that system.
    for p in plugins {
        let phases = &p.manifest().phases;
        if phases.contains(&Phase::Index) || phases.contains(&Phase::Correlate) {
            writer
                .store
                .clear_links_and_groups_of(p.manifest().id.as_str(), None)?;
        }
    }
    for (plugin, system) in r.extracted() {
        writer
            .store
            .clear_links_and_groups_of(plugin.as_str(), Some(system.0))?;
        writer
            .store
            .clear_plugin_output(plugin.as_str(), system.0)?;
    }
    let mut events_loaded = writer.store.load_spools(&[&spool_path])?;
    // 3. Correlate reads the loaded project (L5), so it runs while the project is open for
    // writing. Its output goes through a spool of its own.
    let correlate_path = run_dir.path().join("correlate.duckdb");
    let mut correlated = SpoolSink::new(Store::open(&correlate_path, SPOOL_MEMORY_LIMIT_MB)?);
    r.phase(
        Phase::Correlate,
        &targets,
        Some(&writer.store),
        &mut correlated,
        &mut runs,
    );
    correlated.finish()?;
    events_loaded += writer.store.load_spools(&[&correlate_path])?;
    let extracted = r.finish(&targets, &mut outcomes);
    writer.store.refresh_group_ranges()?;
    writer.store.save_run_log(&runs)?;
    writer.store.save_outcomes(&outcomes)?;
    let notes: Vec<_> = systems
        .iter()
        .zip(notes)
        .flat_map(|(s, n)| n.into_iter().map(|n| (s.id, n)))
        .collect();
    writer.store.save_system_notes(REGISTRY_NOTES, &notes)?;
    for (s, identity) in systems.iter().zip(&identities) {
        if let Some(i) = identity {
            writer.set_identity(s.id, i.label.as_deref(), &i.facts)?;
        }
    }
    Ok(RunSummary {
        systems: systems.len(),
        extracted: extracted.len(),
        events_loaded,
    })
}

/// Writes what plugins produced into a fresh spool store.
/// A path below a folder source as the locator step `fs.path` holds it.
/// A source's file systems, each with the locator of what it sits on: the archive, or a volume
/// of an image or device. Only NTFS volumes have an adapter so far; others, and NTFS volumes
/// that don't open, are left out. Empty for folders and loose files. A BitLocker volume opens
/// when `keys` has its key (D5).
pub(crate) type FileSystems = Vec<(Locator, Box<dyn FileSystem>)>;

pub(crate) fn file_systems(s: &SourceInfo, keys: &Keys) -> io::Result<FileSystems> {
    let root = Locator::root(&format!("source.{}", s.kind), &s.id.to_string());
    match s.kind.as_str() {
        "archive" => {
            let file = FileSource::open(&s.files[0], root.clone())?;
            Ok(vec![(root, Box::new(Archive::open(Arc::new(file))?))])
        }
        "image" | "device" => {
            let all = volumes(&s.files, root, |v| keys.get(s.id, v).cloned())?.volumes;
            Ok(all
                .iter()
                .filter_map(|v| Some((v.view.locator().clone(), open_fs(v, &all)?.ok()?)))
                .collect())
        }
        _ => Ok(vec![]),
    }
}

/// The volumes of an image or device, each BitLocker volume `key_for` has a key for read
/// decrypted (D5). A key that doesn't unlock its volume fails.
pub(crate) fn volumes(
    files: &[std::path::PathBuf],
    root: Locator,
    key_for: impl Fn(&str) -> Option<af_host::bitlocker::Key>,
) -> io::Result<af_host::volumes::Listing> {
    let img: Arc<dyn ByteSource> = Arc::from(af_host::ewf::open_image(files, root)?);
    let mut listing = af_host::volumes::list(img)?;
    af_host::bitlocker::unlock_listed(&mut listing, key_for)?;
    Ok(listing)
}

/// The file system on a volume: `None` when this build has no reader for its content, else
/// whether the reader opened it. `af status` reports the same answer as coverage.
/// `all` is the source's whole listing: an earlier file system (U8) is checked against what the
/// volumes made on top of it have written over.
pub(crate) fn open_fs(
    v: &af_host::volumes::Volume,
    all: &[af_host::volumes::Volume],
) -> Option<io::Result<Box<dyn FileSystem>>> {
    match v.content.name() {
        "ntfs" => Some(Ntfs::open(v.view.clone()).map(|fs| Box::new(fs) as Box<dyn FileSystem>)),
        "fat12" | "fat16" | "fat32" | "exfat" => Some(
            if v.id.starts_with("earlier") {
                Fat::open_earlier(v.view.clone(), &written_over(v, all))
            } else {
                Fat::open(v.view.clone())
            }
            .map(|fs| Box::new(fs) as Box<dyn FileSystem>),
        ),
        _ => None,
    }
}

/// The byte ranges of `earlier` (from its start) that the current volumes over it use.
/// shortcut(AF-36): only FAT and exFAT volumes on top are counted; an NTFS one needs its bitmap read.
fn written_over(
    earlier: &af_host::volumes::Volume,
    all: &[af_host::volumes::Volume],
) -> Vec<(u64, u64)> {
    let (start, end) = (earlier.start, earlier.start + earlier.len);
    let mut out = vec![];
    for w in all {
        let current = !w.id.starts_with("earlier") && !w.id.starts_with("gap");
        if !current || w.start >= end || w.start + w.len <= start {
            continue;
        }
        if !matches!(w.content.name(), "fat12" | "fat16" | "fat32" | "exfat") {
            continue;
        }
        let Ok(used) = af_fs_fat::used_ranges(w.view.clone()) else {
            continue;
        };
        out.extend(used.into_iter().filter_map(|(off, len)| {
            let at = (w.start + off).checked_sub(start)?;
            Some((at, len))
        }));
    }
    out
}

pub fn folder_locator_path(path: &ViewPath) -> String {
    let style = af_core::path::PathStyle {
        separator: '/',
        case: af_core::path::CasePolicy::Exact,
    };
    path.display(style).trim_start_matches('/').to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use af_core::bytes::Locator;
    use af_core::ids::{EventId, SourceId};
    use af_core::plugin::{Input, Manifest, Outcome, Phase};
    use af_core::runner::RunContext;
    use af_core::time::Time;
    use af_core::timeline::{ClockDomainId, TimeMeaning};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Reads each `test.blob` artifact and makes one event per byte value it finds first.
    struct Counter {
        manifest: Manifest,
        extracts: AtomicUsize,
    }

    impl Plugin for Counter {
        fn manifest(&self) -> &Manifest {
            &self.manifest
        }
        fn extract(&self, ctx: &mut RunContext<'_>) -> Outcome {
            self.extracts.fetch_add(1, Ordering::SeqCst);
            let mut n = 0;
            for a in ctx
                .artifacts
                .iter()
                .filter(|a| a.kind.as_str() == "test.blob")
            {
                let src = match ctx.opener.map(|o| o.open(a)) {
                    Some(Ok(s)) => s,
                    _ => return Outcome::Failed("can't open".into()),
                };
                let mut buf = vec![0; src.len() as usize];
                if src.read_exact_at(0, &mut buf).is_err() {
                    return Outcome::Failed("can't read".into());
                }
                for (i, b) in buf.iter().enumerate().take(2) {
                    ctx.sink.event(
                        &self.manifest.id,
                        ctx.system.id,
                        NewEvent {
                            id: EventId(u128::from(*b) << 8 | i as u128),
                            source: a.source,
                            record: 1,
                            kind: Kind::new("test.byte").unwrap(),
                            meaning: TimeMeaning::new("test.read").unwrap(),
                            time: Time::from_unix_seconds(1_700_000_000 + i as i64),
                            clock: ClockDomainId("wall".into()),
                            seq: None,
                        },
                    );
                    n += 1;
                }
            }
            Outcome::Ok(n)
        }
    }

    /// Counts, in Correlate, the events of record 1 the project holds (L5).
    struct Seen(Manifest, AtomicUsize);

    impl Plugin for Seen {
        fn manifest(&self) -> &Manifest {
            &self.0
        }
        fn correlate(&self, ctx: &mut RunContext<'_>) -> Outcome {
            let n = ctx.stored.map_or(0, |s| s.events_of(&[1]).unwrap().len());
            self.1.store(n, Ordering::SeqCst);
            Outcome::Ok(0)
        }
    }

    #[test]
    fn a_spool_sink_writes_full_batches_and_keeps_every_event() {
        let dir = std::env::temp_dir().join(format!("af-spool-batch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("spool.duckdb");
        let mut sink = SpoolSink::new(Store::open(&path, SPOOL_MEMORY_LIMIT_MB).unwrap());
        let plugin = Kind::new("test.many").unwrap();
        for i in 0..=SPOOL_BATCH {
            sink.event(
                &plugin,
                SystemId(1),
                NewEvent {
                    id: EventId(i as u128),
                    source: SourceId(1),
                    record: 1,
                    kind: Kind::new("test.byte").unwrap(),
                    meaning: TimeMeaning::new("test.read").unwrap(),
                    time: Time::from_unix_seconds(1_700_000_000),
                    clock: ClockDomainId("wall".into()),
                    seq: None,
                },
            );
        }
        // One full batch is out already; the last event waits for `finish`.
        assert_eq!(sink.events.len(), 1);
        sink.finish().unwrap();
        let n: usize = Store::open_read_only(&path)
            .unwrap()
            .connection()
            .query_row("SELECT count(*) FROM events", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, SPOOL_BATCH + 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_test_plugins_events_land_in_the_project_and_a_second_run_extracts_nothing() {
        let parent = std::env::temp_dir().join(format!("af-run-{}", std::process::id()));
        let blob = parent.join("blob.bin");
        std::fs::create_dir_all(&parent).unwrap();
        std::fs::write(&blob, b"AB").unwrap();
        let dir = parent.join("case");
        let mut p = Project::create(&dir, "case").unwrap();
        let s = p.add_source(&blob).unwrap();
        let sys = p.add_system(s.id, &Family::None, None, &[]).unwrap();
        let mut index = p.store.artifacts().unwrap();
        index.add(Artifact {
            kind: Kind::new("test.blob").unwrap(),
            locator: Locator::root("source.loose", &s.id.to_string()),
            source: SourceId(s.id.0),
            system: Some(sys),
            sha256: s.sha256.clone(),
        });
        p.store.save_artifacts(&index).unwrap();
        drop(p);

        let plugin = Counter {
            manifest: Manifest {
                id: Kind::new("test.counter").unwrap(),
                version: 1,
                applies_to: vec![],
                phases: vec![Phase::Extract],
                inputs: vec![Input {
                    kind: Kind::new("test.blob").unwrap(),
                    required: true,
                }],
                needs: vec![],
                produces: vec![Kind::new("test.byte").unwrap()],
            },
            extracts: AtomicUsize::new(0),
        };
        let seen = Seen(
            Manifest {
                id: Kind::new("test.seen").unwrap(),
                phases: vec![Phase::Correlate],
                inputs: vec![],
                produces: vec![],
                ..plugin.manifest.clone()
            },
            AtomicUsize::new(0),
        );
        let first = run_project(&dir, &[&plugin, &seen], &[]).unwrap();
        assert_eq!((first.extracted, first.events_loaded), (1, 2));
        assert_eq!(
            seen.1.load(Ordering::SeqCst),
            2,
            "Correlate sees this run's events"
        );
        let p = Project::open_read_only(&dir, std::time::Duration::from_secs(1)).unwrap();
        let events = p.store.events().unwrap();
        assert_eq!(events.len(), 2);
        assert!(
            events
                .iter()
                .all(|e| e.created_by == "test.counter" && e.system == sys.0)
        );
        assert!(
            p.status(&[&plugin])
                .unwrap()
                .contains("test.counter v1: read, 2 items")
        );
        drop(p);

        seen.1.store(0, Ordering::SeqCst);
        let second = run_project(&dir, &[&plugin, &seen], &[]).unwrap();
        assert_eq!((second.extracted, second.events_loaded), (0, 0));
        assert_eq!(seen.1.load(Ordering::SeqCst), 2, "and the kept ones");
        assert_eq!(
            plugin.extracts.load(Ordering::SeqCst),
            1,
            "nothing extracted again"
        );
        let p = Project::open_read_only(&dir, std::time::Duration::from_secs(1)).unwrap();
        assert_eq!(
            p.store.events().unwrap().len(),
            2,
            "events kept, not duplicated"
        );
        assert!(
            p.status(&[&plugin])
                .unwrap()
                .contains("test.counter v1: read, 2 items")
        );
        drop(p);
        std::fs::remove_dir_all(&parent).unwrap();
    }
}

/// Where a record's bytes are, read back (O3).
#[derive(Debug)]
pub struct Trace {
    /// The source's label.
    pub source: String,
    /// What the offset is in: the artifact's locator, or the source itself.
    pub within: String,
    pub offset: u64,
    pub length: u64,
    /// The offset in the evidence (the image, or a loose file), or why it can't map.
    pub evidence: Result<(Locator, u64), String>,
    /// The record's bytes, at most as many as asked for.
    pub bytes: Vec<u8>,
}

/// Reads record `id`'s bytes back from the evidence, at most `max` of them; `None` when the
/// plugin stored no place for it (or the project was last run before O3).
pub fn trace(p: &Project, id: u128, max: u64) -> Result<Option<Trace>, ProjectError> {
    use af_core::bytes::map_to_root;
    let conn = p.store.connection();
    let has: bool = conn.query_row(
        "SELECT count(*) > 0 FROM duckdb_columns() WHERE table_name = 'records' \
         AND column_name = 'byte_within'",
        [],
        |r| r.get(0),
    )?;
    if !has {
        return Ok(None);
    }
    let row: Option<(String, u128, u64, u64, String)> = conn
        .query_row(
            "SELECT locator, source, byte_offset, byte_length, byte_within FROM records \
             WHERE id = ? AND byte_within IS NOT NULL",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .map(Some)
        .or_else(|e| match e {
            duckdb::Error::QueryReturnedNoRows => Ok(None),
            e => Err(e),
        })?;
    let Some((locator, source, offset, length, within)) = row else {
        return Ok(None);
    };
    let sources = p.sources()?;
    let s = sources
        .iter()
        .find(|s| s.id.0 == source)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "record without a source"))?;
    let want = length.min(max) as usize;
    let mut bytes = vec![0u8; want];
    let (within_text, evidence) = if within == "image" {
        let root = Locator::root(&format!("source.{}", s.kind), &s.id.to_string());
        let img = af_host::ewf::open_image(&s.files, root.clone())?;
        img.read_exact_at(offset, &mut bytes)?;
        (format!("{} itself", s.label), Ok((root, offset)))
    } else {
        let parsed = Locator::parse(&locator)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad locator"))?;
        let steps = parsed.steps();
        let parent = Locator(steps[..steps.len().saturating_sub(1)].to_vec());
        let index = p.store.artifacts()?;
        let a = index
            .all()
            .find(|a| a.locator == parent)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "its artifact isn't indexed"))?;
        let opener = ProjectOpener {
            sources: sources.clone(),
            keys: Keys::load(&p.dir)?,
            opened: Mutex::new(HashMap::new()),
        };
        let src = af_core::runner::Opener::open(&opener, a)?;
        src.read_exact_at(offset, &mut bytes)?;
        let at = map_to_root(src.as_ref(), offset);
        let evidence = match at.stopped {
            None => Ok((at.locator, at.offset)),
            Some(why) => Err(format!("{why:?} at {}", at.locator)),
        };
        (parent.to_string(), evidence)
    };
    Ok(Some(Trace {
        source: s.label.clone(),
        within: within_text,
        offset,
        length,
        evidence,
        bytes,
    }))
}
