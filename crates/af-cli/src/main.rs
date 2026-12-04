//! The `af` command.

use af_core::artifact::Artifact;
use af_core::bytes::Locator;
use af_core::ids::SourceId;
use af_core::names::Kind;
use af_core::profile::{NoneProfile, OsProfile};
use af_core::runner::Plugin;
use af_core::system::Family;
use af_core::time::Time;
use af_host::bitlocker::Key;
use af_store::project::Project;
use clap::{Parser, Subcommand};
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

/// Every compiled-in plugin, in the order the runner calls them within a phase. Adding a plugin
/// is one line here (the Linux canary, C2, checks that nothing else in core has to change).
const PLUGINS: &[&dyn Plugin] = &[
    &af_windows::plugins::HiveRootKeys,
    &af_windows::plugins::UserProfiles,
    &af_windows::evtx::EventLogs,
    &af_windows::prefetch::Prefetch,
    &af_windows::lnk::Shortcuts,
    &af_windows::jumplist::JumpLists,
    &af_windows::recyclebin::RecycleBin,
    &af_windows::tasks::Tasks,
    &af_windows::browser::BrowserHistory,
    &af_windows::registry_timeline::KeyTimes,
    &af_windows::host::Host,
    &af_windows::network::Network,
    &af_windows::autoruns::RunKeys,
    &af_windows::autoruns::Services,
    &af_windows::bam::Bam,
    &af_windows::shellbags::Shellbags,
    &af_windows::sam::Sam,
    &af_windows::usb::Usb,
    &af_windows::mft::Mft,
    &af_core::fs_timeline::Timeline,
    &af_core::fat_reuse::FatReuse,
    &af_core::fs_fingerprint::Fingerprint,
    &af_windows::usn::Journal,
    &af_windows::same_file::SameFile,
    &af_windows::file_groups::FileGroups,
    &af_windows::program_runs::ProgramRuns,
    &af_windows::sessions::Sessions,
    &af_windows::logons::Logons,
    &af_windows::download::DownloadToUse,
    &af_windows::moved::MovedTo,
    &af_windows::usb_connections::UsbConnections,
    &af_windows::stick_paths::StickPaths,
    &af_windows::autorun_starts::AutorunStarts,
    &af_linux::Wtmp,
    &af_linux::Passwd,
];

/// Every compiled-in OS profile; adding one is one line here (the canary counts it with the
/// plugin line). `none` goes last: it claims what nothing else does.
const PROFILES: &[&dyn OsProfile] = &[
    &af_windows::WindowsProfile,
    &af_linux::LinuxProfile,
    &NoneProfile,
];

#[derive(Parser)]
#[command(
    name = "af",
    version,
    about = "AutoForensic: a forensic timeline with labelled links"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create and inspect projects.
    #[command(subcommand)]
    Project(ProjectCommand),
    /// Add, list, remove and relink a project's sources.
    #[command(subcommand)]
    Source(SourceCommand),
    /// List a project's systems and merge suggestions.
    #[command(subcommand)]
    System(SystemCommand),
    /// What was read, what's missing, and why.
    Status { project: PathBuf },
    /// Run the compiled-in plugins on a project. Unchanged inputs aren't extracted again.
    Run { project: PathBuf },
    /// Each system's users with their hives, as the last run found them.
    Users { project: PathBuf },
    /// Events in timeline order as tab-separated lines. Event log records get EvtxECmd's fields
    /// from maps: the project's `maps/*.map` first, then af's, then EvtxECmd's (compiled in).
    /// A file's `$MFT` and journal events on one day show as one `windows.file` line with the
    /// file group's ID (G3); --expand shows every event.
    Events {
        project: PathBuf,
        /// Only events of this kind, such as `windows.evtx.4624`.
        #[arg(long)]
        kind: Option<String>,
        /// At most this many lines.
        #[arg(long)]
        limit: Option<u64>,
        /// One line per event, files not folded.
        #[arg(long)]
        expand: bool,
    },
    /// One event, group or fact and its links, each with its label first, strong before possible
    /// (L1), then the groups it is in with their links (L7). The event ID is the last column of
    /// `af events`; group and fact IDs show in explain. An event also shows its plugin and
    /// version, and where its record's bytes are, down to the image, with a hex dump (O3).
    Explain {
        project: PathBuf,
        id: String,
        /// Show at most this many of the record's bytes.
        #[arg(long, default_value_t = 512)]
        bytes: u64,
    },
    /// Tag events, groups and facts, and list them by tag (O1). Tags stay through re-runs.
    #[command(subcommand)]
    Tag(TagCommand),
    /// Dated comments on events, groups and facts (O1). Comments stay through re-runs.
    #[command(subcommand)]
    Comment(CommentCommand),
    /// Named lists of events and groups, such as "Report" (O8). Lists stay through re-runs.
    #[command(subcommand)]
    List(ListCommand),
    /// Groups: show why each member is there, list them, and make your own (O8).
    #[command(subcommand)]
    Group(GroupCommand),
    /// Export the timeline's events to a file (O2): CSV that Timeline Explorer filters and sorts
    /// (UTC times as `yyyy-MM-dd HH:mm:ss.fffffff`), or JSONL with each event's record, tags and
    /// links.
    Export {
        project: PathBuf,
        #[arg(long, value_enum)]
        format: ExportFormat,
        /// The file to write; an existing file is never overwritten.
        #[arg(long)]
        out: PathBuf,
        /// Only kinds starting with this, such as windows.evtx.
        #[arg(long)]
        kind: Option<String>,
        /// Only events in this list, directly or through a group in it.
        #[arg(long)]
        list: Option<String>,
        /// Only events with this tag.
        #[arg(long)]
        tag: Option<String>,
    },
    /// Facts (O9): without --kind, each kind with its count; with it, one tab-separated line per
    /// fact: kind, subject, values, as of, source, linked events, ID.
    Facts {
        project: PathBuf,
        /// Only kinds starting with this, such as windows.usb or windows.network.
        #[arg(long)]
        kind: Option<String>,
        /// Every fact, not the kinds.
        #[arg(long)]
        all: bool,
        /// Each fact's linked events on indented lines below it.
        #[arg(long)]
        events: bool,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum ExportFormat {
    Csv,
    Jsonl,
}

#[derive(Subcommand)]
enum ListCommand {
    /// Make a list (a list with this name already is kept).
    New { project: PathBuf, name: String },
    /// Add events or groups by ID, or copy in a group's members or another list's entries.
    Add {
        project: PathBuf,
        name: String,
        ids: Vec<String>,
        /// Copy this group's event and group members.
        #[arg(long, value_name = "GROUP")]
        from_group: Option<String>,
        /// Copy this list's entries.
        #[arg(long, value_name = "LIST")]
        from_list: Option<String>,
    },
    /// Take events or groups off a list; they stay in the project.
    Remove {
        project: PathBuf,
        name: String,
        ids: Vec<String>,
    },
    /// A list's entries in the order they were added.
    Show { project: PathBuf, name: String },
    /// Every list with its number of entries.
    All { project: PathBuf },
}

#[derive(Subcommand)]
enum GroupCommand {
    /// Make your own group with a reason; prints its ID.
    New { project: PathBuf, reason: String },
    /// Add events, facts or groups to your own group.
    Add {
        project: PathBuf,
        group: String,
        ids: Vec<String>,
        /// Why these members are there.
        #[arg(long)]
        why: Option<String>,
    },
    /// Take members out of your own group; they stay in the project.
    Remove {
        project: PathBuf,
        group: String,
        ids: Vec<String>,
    },
    /// A group's reason and every member with why it is there.
    Show { project: PathBuf, group: String },
    /// Every group, by kind and start; only one kind if given.
    List {
        project: PathBuf,
        #[arg(long)]
        kind: Option<String>,
    },
}

#[derive(Subcommand)]
enum TagCommand {
    /// Tag an event, group or fact by its ID (from `af events` or `af explain`).
    Add {
        project: PathBuf,
        id: String,
        tag: String,
    },
    /// Take a tag off an event, group or fact.
    Remove {
        project: PathBuf,
        id: String,
        tag: String,
    },
    /// Every tagged item, by tag; only one tag if given.
    List {
        project: PathBuf,
        tag: Option<String>,
    },
}

#[derive(Subcommand)]
enum CommentCommand {
    /// Comment on an event, group or fact by its ID; prints the comment's number.
    Add {
        project: PathBuf,
        id: String,
        text: String,
    },
    /// Every comment, oldest first; only those on one item if its ID is given.
    List {
        project: PathBuf,
        id: Option<String>,
    },
    /// Remove a comment by its number.
    Remove { project: PathBuf, no: i64 },
}

#[derive(Subcommand)]
enum SystemCommand {
    /// Every system, one per import, and pairs that may be the same machine.
    List { project: PathBuf },
}

#[derive(Subcommand)]
enum SourceCommand {
    /// Add an image (referenced, never written) or a loose file (copied into the project).
    /// A loose file's kind is detected from its content (a hive by its root keys).
    Add {
        project: PathBuf,
        path: PathBuf,
        /// Name a loose file's kind by hand, such as windows.hive.system.
        #[arg(long = "as", value_name = "KIND")]
        as_kind: Option<String>,
        /// When the evidence was captured, in UTC: "YYYY-MM-DD", "YYYY-MM-DD HH:MM" or
        /// "YYYY-MM-DD HH:MM:SS". Facts from this source are true as of then.
        #[arg(long, value_name = "UTC")]
        as_of: Option<String>,
        /// A key file for the image's BitLocker volumes: a 32-byte VMK (as dislocker's `--vmk`
        /// reads it) or a `.BEK` startup key. Once per key; each is tried on every BitLocker
        /// volume. Kept in the project's keys.txt, never in its database.
        #[arg(long = "bitlocker-key", value_name = "FILE")]
        bitlocker_key: Vec<PathBuf>,
        /// Ask for a BitLocker recovery password on the terminal (or read a line from piped
        /// stdin), once per time the flag is given. Never on the command line.
        #[arg(long, action = clap::ArgAction::Count)]
        recovery_password: u8,
    },
    /// List the sources with their hashes.
    List { project: PathBuf },
    /// Remove a source and everything read from it. An image itself is never touched.
    Remove { project: PathBuf, id: String },
    /// Point an image source at its new place, after checking it is the same image.
    Relink {
        project: PathBuf,
        id: String,
        path: PathBuf,
        /// Also compare the full SHA-256 (reads the whole image).
        #[arg(long)]
        verify: bool,
    },
}

/// "YYYY-MM-DD", "YYYY-MM-DD HH:MM" or "YYYY-MM-DD HH:MM:SS" in UTC, as seconds since 1970.
fn parse_utc(text: &str) -> Result<i64, String> {
    let bad = || format!("{text:?} is not a UTC time like 2026-04-26 10:00:00");
    let (date, time) = text
        .trim()
        .split_once(' ')
        .unwrap_or((text.trim(), "00:00:00"));
    let d: Vec<&str> = date.split('-').collect();
    let mut t: Vec<&str> = time.split(':').collect();
    if t.len() == 2 {
        t.push("0");
    }
    let (Ok([y, mo, da]), Ok([h, mi, se])) = (
        <[&str; 3]>::try_from(d.as_slice()),
        <[&str; 3]>::try_from(t.as_slice()),
    ) else {
        return Err(bad());
    };
    let num = |s: &str| s.parse::<u32>().map_err(|_| bad());
    let key = af_core::time::TimeKey::from_utc(
        y.parse::<i64>().map_err(|_| bad())?,
        num(mo)?,
        num(da)?,
        num(h)?,
        num(mi)?,
        num(se)?,
    )
    .ok_or_else(bad)?;
    Ok((key.0 - af_core::time::UNIX_EPOCH_KEY).div_euclid(af_core::time::TICKS_PER_SECOND))
}

/// Reads a secret from the terminal without showing it, or one line from stdin when that is
/// piped.
fn read_secret(prompt: &str) -> std::io::Result<String> {
    use crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, read};
    use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
    use std::io::IsTerminal;
    let mut secret = String::new();
    if !std::io::stdin().is_terminal() {
        std::io::stdin().read_line(&mut secret)?;
        return Ok(secret.trim().into());
    }
    let mut err = std::io::stderr();
    write!(err, "{prompt}")?;
    err.flush()?;
    enable_raw_mode()?;
    let got = loop {
        match read() {
            Ok(Event::Key(KeyEvent {
                code,
                modifiers,
                kind: KeyEventKind::Press,
                ..
            })) => match code {
                KeyCode::Enter => break Ok(()),
                // Raw mode turns Ctrl+C into a key, so it cancels here.
                KeyCode::Char('c') if modifiers.contains(KeyModifiers::CONTROL) => {
                    break Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "cancelled",
                    ));
                }
                KeyCode::Char(c) => secret.push(c),
                KeyCode::Backspace => {
                    secret.pop();
                }
                _ => {}
            },
            Ok(_) => {}
            Err(e) => break Err(e),
        }
    };
    disable_raw_mode()?;
    writeln!(err)?;
    got.map(|()| secret)
}

/// How long read-only commands wait while a run writes the project: AF_LOCK_WAIT_SECS, or 30 s.
fn wait() -> std::time::Duration {
    let secs = std::env::var("AF_LOCK_WAIT_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(30);
    std::time::Duration::from_secs(secs)
}

fn source_id(text: &str) -> Result<SourceId, String> {
    u128::from_str_radix(text, 16)
        .map(SourceId)
        .map_err(|_| format!("{text:?} is not a source ID (32 hex digits, see `af source list`)"))
}

#[derive(Subcommand)]
enum ProjectCommand {
    /// Create a project in DIR, which must not exist or be empty.
    New {
        dir: PathBuf,
        /// A name for people; defaults to the folder name.
        #[arg(long)]
        name: Option<String>,
    },
    /// Show a project's name, creation time and version.
    Info { dir: PathBuf },
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("af: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let mut out = std::io::stdout().lock();
    match cli.command {
        Command::Project(ProjectCommand::New { dir, name }) => {
            let name = name.unwrap_or_else(|| {
                dir.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "project".into())
            });
            Project::create(&dir, &name)?;
            writeln!(out, "created project {name:?} in {}", dir.display())?;
        }
        Command::Project(ProjectCommand::Info { dir }) => {
            let info = Project::open_read_only(&dir, wait())?.info()?;
            writeln!(out, "name:     {}", info.name)?;
            writeln!(
                out,
                "created:  {}",
                Time::from_unix_seconds(info.created_unix).display()
            )?;
            writeln!(out, "by af:    {}", info.created_by_version)?;
            writeln!(out, "plugins:  {} compiled in", PLUGINS.len())?;
        }
        Command::Run { project } => {
            let r = af_store::run::run_project(&project, PLUGINS, PROFILES)?;
            writeln!(
                out,
                "ran {} plugins on {} systems: {} extracted, {} events loaded",
                PLUGINS.len(),
                r.systems,
                r.extracted,
                r.events_loaded
            )?;
        }
        Command::Events {
            project,
            kind,
            limit,
            expand,
        } => events(&project, kind.as_deref(), limit, !expand, &mut out)?,
        Command::Explain { project, id, bytes } => explain(&project, &id, bytes, &mut out)?,
        Command::Tag(cmd) => match cmd {
            TagCommand::Add { project, id, tag } => {
                let mut p = Project::open(&project)?;
                let target = resolve(&p, &id)?;
                let new = p.store.add_tag(&target, tag.trim())?;
                let what = describe_endpoint(&p, &target)?;
                if new {
                    writeln!(out, "tagged {tag}: {what}")?;
                } else {
                    writeln!(out, "already tagged {tag}: {what}")?;
                }
            }
            TagCommand::Remove { project, id, tag } => {
                let mut p = Project::open(&project)?;
                let target = resolve(&p, &id)?;
                if !p.store.remove_tag(&target, tag.trim())? {
                    return Err(format!("{id} has no tag {tag:?}").into());
                }
                writeln!(out, "removed tag {tag}")?;
            }
            TagCommand::List { project, tag } => {
                let p = Project::open_read_only(&project, wait())?;
                for (tag, kind, id) in p.store.tags(tag.as_deref())? {
                    let what = match id {
                        Some(id) => describe(&p, &kind, id)?,
                        None => kind,
                    };
                    writeln!(out, "{tag}\t{what}")?;
                }
            }
        },
        Command::List(cmd) => list_command(cmd, &mut out)?,
        Command::Export {
            project,
            format,
            out: file,
            kind,
            list,
            tag,
        } => {
            let n = export(
                &project,
                format,
                &file,
                kind.as_deref(),
                list.as_deref(),
                tag.as_deref(),
            )?;
            writeln!(out, "{n} events written to {}", file.display())?;
        }
        Command::Facts {
            project,
            kind,
            all,
            events,
        } => facts(&project, kind.as_deref(), all, events, &mut out)?,
        Command::Group(cmd) => group_command(cmd, &mut out)?,
        Command::Comment(cmd) => match cmd {
            CommentCommand::Add { project, id, text } => {
                let mut p = Project::open(&project)?;
                let target = resolve(&p, &id)?;
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs() as i64);
                let no = p.store.add_comment(&target, &text, now)?;
                writeln!(out, "comment #{no} on {}", describe_endpoint(&p, &target)?)?;
            }
            CommentCommand::List { project, id } => {
                let p = Project::open_read_only(&project, wait())?;
                let target = id.map(|id| resolve(&p, &id)).transpose()?;
                for c in p.store.comments(target.as_ref())? {
                    let what = match c.target_id {
                        Some(id) => describe(&p, &c.target_kind, id)?,
                        None => c.target_kind.clone(),
                    };
                    writeln!(out, "#{}  {}  {what}", c.no, unix(c.created_unix))?;
                    writeln!(out, "    {}", c.text)?;
                }
            }
            CommentCommand::Remove { project, no } => {
                if !Project::open(&project)?.store.remove_comment(no)? {
                    return Err(format!("no comment #{no}").into());
                }
                writeln!(out, "removed comment #{no}")?;
            }
        },
        Command::Users { project } => {
            let p = Project::open_read_only(&project, wait())?;
            let mut facts = p.store.facts()?;
            facts.sort_by(|a, b| a.subject.cmp(&b.subject));
            for s in p.systems()? {
                let label = s
                    .label
                    .as_deref()
                    .map(|l| format!(" {l}"))
                    .unwrap_or_default();
                writeln!(out, "system {} ({}){label}", s.id, s.family)?;
                for f in facts.iter().filter(|f| {
                    f.system == s.id.0
                        && matches!(f.kind.as_str(), "windows.user_profile" | "unix.user")
                }) {
                    let a: serde_json::Value = f
                        .attrs
                        .as_deref()
                        .and_then(|t| serde_json::from_str(t).ok())
                        .unwrap_or_default();
                    let text =
                        |k: &str| a.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let mark = if a.get("in_profile_list") != Some(&serde_json::Value::Bool(false))
                    {
                        ""
                    } else if text("home").is_empty() {
                        "  (loose hive, no SID known)"
                    } else {
                        "  (folder only, not in ProfileList)"
                    };
                    writeln!(
                        out,
                        "  {}  {}  {}{mark}",
                        f.subject,
                        text("name"),
                        text("home")
                    )?;
                    for h in a
                        .get("hives")
                        .and_then(|v| v.as_array())
                        .into_iter()
                        .flatten()
                    {
                        let field = |k: &str| h.get(k).and_then(|v| v.as_str()).unwrap_or("");
                        writeln!(out, "    {}  {}", field("kind"), field("path"))?;
                    }
                }
            }
        }
        Command::Status { project } => {
            write!(
                out,
                "{}",
                Project::open_read_only(&project, wait())?.status(PLUGINS)?
            )?;
        }
        Command::System(SystemCommand::List { project }) => {
            let p = Project::open_read_only(&project, wait())?;
            for s in p.systems()? {
                let label = s.label.as_deref().unwrap_or("-");
                writeln!(out, "{} {:8} {label} (source {})", s.id, s.family, s.source)?;
                for (k, v) in &s.facts {
                    writeln!(out, "    {k}: {v}")?;
                }
            }
            for m in p.merge_suggestions()? {
                writeln!(
                    out,
                    "maybe the same machine: {} and {} ({})",
                    m.a, m.b, m.reason
                )?;
            }
        }
        Command::Source(cmd) => match cmd {
            SourceCommand::Add {
                project,
                path,
                as_kind,
                as_of,
                bitlocker_key,
                recovery_password,
            } => {
                let as_kind = as_kind.map(|k| Kind::new(&k)).transpose()?;
                let as_of = as_of.map(|t| parse_utc(&t)).transpose()?;
                let mut keys = Vec::new();
                for f in &bitlocker_key {
                    let b = std::fs::read(f).map_err(|e| format!("{}: {e}", f.display()))?;
                    keys.push(if b.len() == 32 {
                        Key::Vmk(b)
                    } else {
                        Key::StartupKey(b)
                    });
                }
                for n in 1..=recovery_password {
                    let prompt =
                        format!("BitLocker recovery password ({n} of {recovery_password}): ");
                    keys.push(Key::RecoveryPassword(read_secret(&prompt)?));
                }
                let mut p = Project::open(&project)?;
                let s = p.add_source_with_keys(&path, &keys)?;
                if let Some(t) = as_of {
                    p.set_as_of(s.id, Some(t), "entered")?;
                }
                writeln!(out, "{}", p.as_of(s.id)?.display())?;
                writeln!(out, "added {} {} {:?}", s.kind, s.id, s.label)?;
                writeln!(out, "sha256 {}", s.sha256)?;
                if let Some(c) = p.image_check(s.id)? {
                    writeln!(out, "{}", c.display())?;
                    if let Some(d) = &c.acquired {
                        writeln!(out, "acquired {d} (the imager's local time, zone unknown)")?;
                    }
                }
                let (volumes, notes) = p.volumes(s.id)?;
                for v in &volumes {
                    writeln!(out, "{}", v.display())?;
                    writeln!(out, "  {}", v.coverage())?;
                }
                for n in &notes {
                    writeln!(out, "note: {n}")?;
                }
                if s.kind == "device" {
                    for (dev, at) in af_host::device::mounted(&s.files[0]) {
                        writeln!(
                            out,
                            "warning: {dev} is mounted at {at}; the mount can write while af reads. Unmount it first"
                        )?;
                    }
                    writeln!(
                        out,
                        "note: a live device isn't hashed. To block writes, run `sudo blockdev --setro {}`, or image it and add the image",
                        s.files[0].display()
                    )?;
                }
                if s.kind == "loose" {
                    // shortcut(AF-32): reads the whole copy; fine for hives, revisit for large loose files.
                    let kind = match as_kind {
                        Some(k) => Some(k),
                        None => af_windows::loose::detect(&std::fs::read(&s.files[0])?),
                    };
                    // Each import is its own system (F23); merging is the analyst's call.
                    let family = match &kind {
                        Some(k) if k.namespace() == "windows" => Family::Windows,
                        _ => Family::None,
                    };
                    let sys = p.add_system(s.id, &family, None, &[])?;
                    match &kind {
                        Some(kind) => {
                            let mut index = p.store.artifacts()?;
                            index.add(Artifact {
                                kind: kind.clone(),
                                locator: Locator::root("source.loose", &s.id.to_string()),
                                source: s.id,
                                system: Some(sys),
                                sha256: s.sha256.clone(),
                            });
                            p.store.save_artifacts(&index)?;
                            writeln!(out, "kind   {kind}")?;
                        }
                        None => writeln!(out, "kind   unknown; name it with --as KIND")?,
                    }
                    writeln!(out, "system {sys} ({})", family.as_str())?;
                } else {
                    for sys in p.add_systems(&s, PROFILES)? {
                        writeln!(out, "system {sys}")?;
                    }
                }
            }
            SourceCommand::List { project } => {
                let p = Project::open_read_only(&project, wait())?;
                let index = p.store.artifacts()?;
                for s in p.sources()? {
                    writeln!(
                        out,
                        "{} {:5} {:>14} {} {}",
                        s.id, s.kind, s.size, s.sha256, s.label
                    )?;
                    for f in &s.files {
                        let mark = if f.exists() {
                            ""
                        } else {
                            "  (missing: relink it)"
                        };
                        writeln!(out, "    {}{mark}", f.display())?;
                    }
                    for a in index.all().filter(|a| a.source == s.id) {
                        writeln!(out, "    kind: {}", a.kind)?;
                    }
                    writeln!(out, "    {}", p.as_of(s.id)?.display())?;
                }
            }
            SourceCommand::Remove { project, id } => {
                Project::open(&project)?.remove_source(source_id(&id)?)?;
                writeln!(out, "removed {id}")?;
            }
            SourceCommand::Relink {
                project,
                id,
                path,
                verify,
            } => {
                let s = Project::open(&project)?.relink_source(source_id(&id)?, &path, verify)?;
                let how = if verify { "full hash" } else { "fingerprint" };
                writeln!(
                    out,
                    "relinked {} to {} ({how} matches)",
                    s.id,
                    s.files[0].display()
                )?;
            }
        },
    }
    Ok(())
}

/// `af events`: the project's maps, then the compiled-in ones (af's, then EvtxECmd's), applied
/// to each event log record.
/// `af explain`: an event, a group (L7) or a fact (L8), its links, label first, then the groups
/// it is directly in, each with the links to and from that group.
fn explain(
    project: &std::path::Path,
    id: &str,
    max_bytes: u64,
    out: &mut dyn Write,
) -> Result<(), Box<dyn std::error::Error>> {
    use af_core::ids::{Endpoint, EventId, FactId, GroupId};
    let id = u128::from_str_radix(id.trim(), 16).map_err(|e| format!("ID {id}: {e}"))?;
    let p = Project::open_read_only(project, wait())?;
    let endpoint = if let Some((e, record)) = p.store.event_by_id(id)? {
        writeln!(out, "{}  {}", describe(&p, "event", id)?, e.meaning)?;
        if let Some(r) = record {
            writeln!(out, "  record {r}")?;
        }
        // O3: the plugin that read it, and where its bytes are.
        let version = p.store.plugin_version(&e.created_by, e.system)?;
        match version {
            Some(v) => writeln!(out, "  plugin {} v{v}", e.created_by)?,
            None => writeln!(out, "  plugin {}", e.created_by)?,
        }
        match af_store::run::trace(&p, e.record, max_bytes)? {
            None => writeln!(out, "  bytes: the plugin keeps no place for this record")?,
            Some(t) => {
                writeln!(
                    out,
                    "  bytes: {} at offset {} (0x{:x}) of {}, source {}",
                    t.length, t.offset, t.offset, t.within, t.source
                )?;
                match &t.evidence {
                    Ok((at, o)) => writeln!(out, "  evidence offset {o} (0x{o:x}) in {at}")?,
                    Err(why) => writeln!(out, "  evidence offset: none, {why}")?,
                }
                hex_dump(&t.bytes, out)?;
                if (t.bytes.len() as u64) < t.length {
                    writeln!(
                        out,
                        "    … {} more bytes (--bytes)",
                        t.length - t.bytes.len() as u64
                    )?;
                }
            }
        }
        Endpoint::Event(EventId(id))
    } else if let Some(g) = p.store.group_by_id(id)? {
        write_group(&p, &g, Some(20), out)?;
        Endpoint::Group(GroupId(id))
    } else if let Some(f) = p.store.fact_by_id(id)? {
        writeln!(out, "fact {}  {id:032x}", f.kind)?;
        writeln!(out, "  {}", f.subject)?;
        if let Some(a) = f.attrs {
            writeln!(out, "  {a}")?;
        }
        writeln!(out, "  made by {}", f.created_by)?;
        Endpoint::Fact(FactId(id))
    } else {
        return Err(format!("no event, group or fact {id:x} in this project").into());
    };
    // O1: the analyst's tags and comments.
    let tags = p.store.tags_of(&endpoint)?;
    if !tags.is_empty() {
        writeln!(out, "  tags: {}", tags.join(", "))?;
    }
    for c in p.store.comments(Some(&endpoint))? {
        writeln!(
            out,
            "  comment #{} ({}): {}",
            c.no,
            unix(c.created_unix),
            c.text
        )?;
    }
    if write_links(&p, &endpoint, "", out)? == 0 {
        writeln!(out, "no links")?;
    }
    for g in p.store.groups_of(&endpoint)? {
        let Some(row) = p.store.group_by_id(g.0)? else {
            continue;
        };
        writeln!(
            out,
            "in group {}: {} ({} members)  {:032x}",
            row.kind, row.reason, row.members, g.0
        )?;
        write_links(&p, &Endpoint::Group(g), "  via group: ", out)?;
    }
    Ok(())
}

/// One line for an event (time and kind), a group (kind, reason, ID), a fact (kind, subject, ID)
/// or another endpoint.
fn describe(p: &Project, kind: &str, id: u128) -> Result<String, Box<dyn std::error::Error>> {
    Ok(match kind {
        "event" => match p.store.event_by_id(id)? {
            Some((e, _)) => {
                let time = Time::from_columns(&e.time)
                    .map(|t| t.display())
                    .unwrap_or_default();
                format!("{time}  {}", e.kind)
            }
            None => format!("event {id:032x}"),
        },
        "group" => match p.store.group_by_id(id)? {
            Some(g) => format!("group {}: {}  {id:032x}", g.kind, g.reason),
            None => format!("group {id:032x}"),
        },
        "fact" => match p.store.fact_by_id(id)? {
            Some(f) => format!("fact {}: {}  {id:032x}", f.kind, f.subject),
            None => format!("fact {id:032x}"),
        },
        kind => format!("{kind} {id:032x}"),
    })
}

/// 16 bytes a line: offset, hex, and the printable ones as text.
fn hex_dump(bytes: &[u8], out: &mut dyn Write) -> std::io::Result<()> {
    for (i, line) in bytes.chunks(16).enumerate() {
        let hex: Vec<String> = line.iter().map(|b| format!("{b:02x}")).collect();
        let text: String = line
            .iter()
            .map(|&b| {
                if (0x20..0x7f).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        writeln!(out, "    {:08x}  {:<47}  {text}", i * 16, hex.join(" "))?;
    }
    Ok(())
}

/// A group's header, then its members (at most `limit`), each with why it is there first (O8).
fn write_group(
    p: &Project,
    g: &af_store::groups::GroupRow,
    limit: Option<usize>,
    out: &mut dyn Write,
) -> Result<(), Box<dyn std::error::Error>> {
    writeln!(out, "group {}  {:032x}", g.kind, g.id.0)?;
    writeln!(out, "  {}", g.reason)?;
    if let (Some(a), Some(b)) = (g.ts_min, g.ts_max) {
        writeln!(out, "  {} to {}", ticks(a), ticks(b))?;
    }
    writeln!(out, "  made by {}, {} members", g.created_by, g.members)?;
    let members = p.store.members_of(g.id)?;
    let shown = limit.unwrap_or(members.len());
    for (kind, m, why) in members.iter().take(shown) {
        let why = why.as_deref().unwrap_or("member");
        writeln!(out, "  {why}:  {}", describe(p, kind, *m)?)?;
    }
    if members.len() > shown {
        writeln!(out, "  and {} more", members.len() - shown)?;
    }
    Ok(())
}

/// `af export` (O2): the filtered events to `file`; how many.
fn export(
    project: &std::path::Path,
    format: ExportFormat,
    file: &std::path::Path,
    kind: Option<&str>,
    list: Option<&str>,
    tag: Option<&str>,
) -> Result<usize, Box<dyn std::error::Error>> {
    use af_core::ids::{Endpoint, GroupId};
    use std::collections::{HashMap, HashSet};
    let p = Project::open_read_only(project, wait())?;
    // Which events a list or tag keeps.
    let mut keep: Option<HashSet<u128>> = None;
    if let Some(name) = list {
        let id = p
            .store
            .list_id(name)?
            .ok_or_else(|| format!("no list {name:?}"))?;
        let mut ids = HashSet::new();
        for e in p.store.list_entries(id)? {
            match e.member {
                Endpoint::Event(e) => {
                    ids.insert(e.0);
                }
                Endpoint::Group(g) => ids.extend(
                    p.store
                        .members_of(GroupId(g.0))?
                        .into_iter()
                        .filter(|(k, ..)| k == "event")
                        .map(|(_, id, _)| id),
                ),
                _ => {}
            }
        }
        keep = Some(ids);
    }
    if let Some(t) = tag {
        let ids: HashSet<u128> = p
            .store
            .tags(Some(t))?
            .into_iter()
            .filter(|(_, k, _)| k == "event")
            .filter_map(|(.., id)| id)
            .collect();
        keep = Some(match keep {
            Some(k) => k.intersection(&ids).copied().collect(),
            None => ids,
        });
    }
    // Every event's tags and links, read once.
    let mut tags: HashMap<u128, Vec<String>> = HashMap::new();
    for (t, k, id) in p.store.tags(None)? {
        if let (true, Some(id)) = (k == "event", id) {
            tags.entry(id).or_default().push(t);
        }
    }
    let mut links: HashMap<u128, Vec<serde_json::Value>> = HashMap::new();
    {
        let mut stmt = p.store.connection().prepare(
            "SELECT from_kind, from_id, to_kind, to_id, coalesce(label, kind), \
             coalesce(tier, 'strong'), coalesce(reason, '') FROM links",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<u128>>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<u128>>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
            ))
        })?;
        for row in rows {
            let (fk, fi, tk, ti, label, tier, reason) = row?;
            let hex = |id: Option<u128>| id.map(|i| format!("{i:032x}"));
            for (me, out, other_kind, other) in [(&fk, true, &tk, ti), (&tk, false, &fk, fi)] {
                let mine = if out { fi } else { ti };
                if let (true, Some(id)) = (me == "event", mine) {
                    links.entry(id).or_default().push(serde_json::json!({
                        "label": label, "tier": tier, "reason": reason,
                        "direction": if out { "to" } else { "from" },
                        "other_kind": other_kind, "other_id": hex(other),
                    }));
                }
            }
        }
    }
    let file_out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(file)
        .map_err(|e| format!("{}: {e}", file.display()))?;
    let mut w = std::io::BufWriter::new(file_out);
    let csv = |s: &str| {
        if s.contains([',', '"', '\n', '\r']) {
            format!("\"{}\"", s.replace('"', "\"\""))
        } else {
            s.to_string()
        }
    };
    if let ExportFormat::Csv = format {
        // A byte order mark, so Windows tools read names with umlauts right.
        write!(w, "\u{feff}")?;
        writeln!(
            w,
            "Time (UTC),Kind,Meaning,Description,User Name,Remote Host,Executable Info,\
             Payload Data1,Payload Data2,Payload Data3,Payload Data4,Payload Data5,Payload Data6,\
             Tags,Links,Record,Event ID"
        )?;
    }
    let mut n = 0;
    let written = event_rows(&p, project, kind, true, None, false, |r| {
        if keep.as_ref().is_some_and(|k| !k.contains(&r.id)) {
            return Ok(());
        }
        let no = vec![];
        let (t, l) = (
            tags.get(&r.id).unwrap_or(&no),
            links.get(&r.id).map_or(&[][..], |l| l.as_slice()),
        );
        match format {
            ExportFormat::Csv => {
                let mut cols = vec![
                    r.time.trim_end_matches(" UTC").to_string(),
                    r.kind.clone(),
                    r.meaning.clone(),
                ];
                cols.extend(r.mapped.iter().cloned());
                cols.push(t.join("; "));
                cols.push(l.len().to_string());
                cols.push(r.record.clone().unwrap_or_default());
                cols.push(format!("{:032x}", r.id));
                let line: Vec<String> = cols.iter().map(|c| csv(c)).collect();
                writeln!(w, "{}", line.join(","))?;
            }
            ExportFormat::Jsonl => {
                let m = &r.mapped;
                let o = serde_json::json!({
                    "id": format!("{:032x}", r.id), "time": r.time, "ts": r.ts,
                    "kind": r.kind, "meaning": r.meaning,
                    "description": m[0], "user_name": m[1], "remote_host": m[2],
                    "executable_info": m[3], "payload": &m[4..],
                    "tags": t, "links": l, "record": r.record, "data": r.data,
                });
                writeln!(w, "{o}")?;
            }
        }
        n += 1;
        Ok(())
    })
    .and_then(|_| Ok(w.flush()?));
    if let Err(e) = written {
        // The rows are written as they are read, so a failure leaves a partial file.
        let _ = std::fs::remove_file(file);
        return Err(e);
    }
    Ok(n)
}

/// `af facts` (O9).
fn facts(
    project: &std::path::Path,
    kind: Option<&str>,
    all: bool,
    events: bool,
    out: &mut dyn Write,
) -> Result<(), Box<dyn std::error::Error>> {
    use af_core::ids::{Endpoint, FactId};
    let p = Project::open_read_only(project, wait())?;
    let facts: Vec<_> = p
        .store
        .facts()?
        .into_iter()
        .filter(|f| kind.is_none_or(|k| f.kind.starts_with(k)))
        .collect();
    if kind.is_none() && !all {
        let mut kinds: Vec<(String, String, usize)> = vec![];
        for f in &facts {
            match kinds.last_mut() {
                Some((k, _, n)) if *k == f.kind => *n += 1,
                _ => kinds.push((f.kind.clone(), f.created_by.clone(), 1)),
            }
        }
        for (k, by, n) in kinds {
            writeln!(out, "{k}\t{n}\tby {by}")?;
        }
        return Ok(());
    }
    let mut sources: std::collections::HashMap<u128, (String, String)> = Default::default();
    for s in p.sources()? {
        sources.insert(s.id.0, (s.label.clone(), p.as_of(s.id)?.display()));
    }
    let clean = |s: &str| s.replace(['\t', '\r', '\n'], " ");
    for f in &facts {
        let links = p.store.links_of(&Endpoint::Fact(FactId(f.id)))?;
        let linked: Vec<_> = links.iter().filter(|l| l.other_kind == "event").collect();
        let (label, as_of) = sources
            .get(&f.source)
            .cloned()
            .unwrap_or_else(|| ("?".into(), "as of unknown".into()));
        writeln!(
            out,
            "{}\t{}\t{}\t{as_of}\t{label}\t{} events\t{:032x}",
            f.kind,
            clean(&f.subject),
            clean(f.attrs.as_deref().unwrap_or("")),
            linked.len(),
            f.id
        )?;
        if events {
            for l in linked {
                let e = describe(&p, "event", l.other_id.expect("an event has an ID"))?;
                writeln!(out, "    {}  {e}", l.label)?;
            }
        }
    }
    Ok(())
}

/// `af list` (O8).
fn list_command(cmd: ListCommand, out: &mut dyn Write) -> Result<(), Box<dyn std::error::Error>> {
    use af_core::ids::{Endpoint, EventId, GroupId};
    use af_store::rebuild::USER;
    let named = |p: &Project, name: &str| -> Result<u128, Box<dyn std::error::Error>> {
        p.store
            .list_id(name)?
            .ok_or_else(|| format!("no list {name:?}").into())
    };
    match cmd {
        ListCommand::New { project, name } => {
            Project::open(&project)?.store.create_list(&name, USER)?;
            writeln!(out, "list {name}")?;
        }
        ListCommand::Add {
            project,
            name,
            ids,
            from_group,
            from_list,
        } => {
            let mut p = Project::open(&project)?;
            let list = named(&p, &name)?;
            let mut items = ids
                .iter()
                .map(|id| resolve(&p, id))
                .collect::<Result<Vec<_>, _>>()?;
            if let Some(g) = from_group {
                let Endpoint::Group(g) = resolve(&p, &g)? else {
                    return Err(format!("{g} is not a group").into());
                };
                for (kind, id, _) in p.store.members_of(g)? {
                    match kind.as_str() {
                        "event" => items.push(Endpoint::Event(EventId(id))),
                        "group" => items.push(Endpoint::Group(GroupId(id))),
                        _ => {}
                    }
                }
            }
            if let Some(other) = from_list {
                let other = named(&p, &other)?;
                items.extend(p.store.list_entries(other)?.into_iter().map(|e| e.member));
            }
            let (mut added, mut skipped) = (0, 0);
            for item in &items {
                if p.store.add_to_list(list, item, USER)? {
                    added += 1;
                } else {
                    skipped += 1;
                }
            }
            writeln!(
                out,
                "{added} added to {name}, {skipped} already there or not an event or group"
            )?;
        }
        ListCommand::Remove { project, name, ids } => {
            let mut p = Project::open(&project)?;
            let list = named(&p, &name)?;
            let mut n = 0;
            for id in &ids {
                let item = resolve(&p, id)?;
                n += usize::from(p.store.remove_from_list(list, &item)?);
            }
            writeln!(out, "{n} removed from {name}")?;
        }
        ListCommand::Show { project, name } => {
            let p = Project::open_read_only(&project, wait())?;
            for e in p.store.list_entries(named(&p, &name)?)? {
                writeln!(
                    out,
                    "{}  added {} by {}",
                    describe_endpoint(&p, &e.member)?,
                    unix(e.added_unix),
                    e.created_by
                )?;
            }
        }
        ListCommand::All { project } => {
            let p = Project::open_read_only(&project, wait())?;
            for name in p.store.lists()? {
                let n = p.store.list_entries(named(&p, &name)?)?.len();
                writeln!(out, "{name}\t{n} entries")?;
            }
        }
    }
    Ok(())
}

/// `af group` (O8). Only the analyst's groups change: rules rebuild theirs every run.
fn group_command(cmd: GroupCommand, out: &mut dyn Write) -> Result<(), Box<dyn std::error::Error>> {
    use af_core::ids::{Endpoint, GroupId};
    use af_store::rebuild::USER;
    let own = |p: &Project, id: &str| -> Result<GroupId, Box<dyn std::error::Error>> {
        let Endpoint::Group(g) = resolve(p, id)? else {
            return Err(format!("{id} is not a group").into());
        };
        let row = p.store.group_by_id(g.0)?.expect("resolved");
        if row.created_by != USER {
            return Err(format!(
                "group {id} was made by {}, which remakes it every run; make your own with `af group new`",
                row.created_by
            )
            .into());
        }
        Ok(g)
    };
    match cmd {
        GroupCommand::New { project, reason } => {
            let mut p = Project::open(&project)?;
            let id = GroupId(SourceId::new_random().0);
            p.store.add_group(
                id,
                &Kind::new("user.group").expect("valid kind"),
                &reason,
                USER,
            )?;
            writeln!(out, "group {:032x}", id.0)?;
        }
        GroupCommand::Add {
            project,
            group,
            ids,
            why,
        } => {
            let mut p = Project::open(&project)?;
            let g = own(&p, &group)?;
            for id in &ids {
                let m = resolve(&p, id)?;
                p.store.add_member(g, &m, why.as_deref(), USER)?;
            }
            p.store.refresh_group_ranges()?;
            writeln!(out, "{} added to group {:032x}", ids.len(), g.0)?;
        }
        GroupCommand::Remove {
            project,
            group,
            ids,
        } => {
            let mut p = Project::open(&project)?;
            let g = own(&p, &group)?;
            let mut n = 0;
            for id in &ids {
                let m = resolve(&p, id)?;
                n += usize::from(p.store.remove_member(g, &m)?);
            }
            p.store.refresh_group_ranges()?;
            writeln!(out, "{n} removed from group {:032x}", g.0)?;
        }
        GroupCommand::Show { project, group } => {
            let p = Project::open_read_only(&project, wait())?;
            let Endpoint::Group(g) = resolve(&p, &group)? else {
                return Err(format!("{group} is not a group").into());
            };
            let row = p.store.group_by_id(g.0)?.expect("resolved");
            write_group(&p, &row, None, out)?;
        }
        GroupCommand::List { project, kind } => {
            let p = Project::open_read_only(&project, wait())?;
            for g in p.store.groups(kind.as_deref())? {
                let start = g.ts_min.map(ticks).unwrap_or_default();
                writeln!(
                    out,
                    "{:032x}\t{}\t{}\t{} members\t{}",
                    g.id.0, g.kind, start, g.members, g.reason
                )?;
            }
        }
    }
    Ok(())
}

/// An event, group or fact by its hex ID, whichever the project has.
fn resolve(p: &Project, id: &str) -> Result<af_core::ids::Endpoint, Box<dyn std::error::Error>> {
    use af_core::ids::{Endpoint, EventId, FactId, GroupId};
    let n = u128::from_str_radix(id.trim(), 16).map_err(|e| format!("ID {id}: {e}"))?;
    Ok(if p.store.event_by_id(n)?.is_some() {
        Endpoint::Event(EventId(n))
    } else if p.store.group_by_id(n)?.is_some() {
        Endpoint::Group(GroupId(n))
    } else if p.store.fact_by_id(n)?.is_some() {
        Endpoint::Fact(FactId(n))
    } else {
        return Err(format!("no event, group or fact {n:x} in this project").into());
    })
}

/// [`describe`] for an endpoint.
fn describe_endpoint(
    p: &Project,
    e: &af_core::ids::Endpoint,
) -> Result<String, Box<dyn std::error::Error>> {
    let c = e.to_columns();
    match c.id {
        Some(id) => describe(p, &c.kind, id),
        None => Ok(c.kind),
    }
}

/// Seconds since 1970 as a UTC time.
fn unix(secs: i64) -> String {
    ticks((secs + 11_644_473_600) * 10_000_000)
}

/// A time key as a date (100 ns ticks since 1601).
fn ticks(t: i64) -> String {
    u64::try_from(t).map_or(t.to_string(), |t| Time::from_ticks_1601(t).display())
}

/// The links from (`->`) and to (`<-`) one endpoint, each line after `prefix`; how many.
fn write_links(
    p: &Project,
    of: &af_core::ids::Endpoint,
    prefix: &str,
    out: &mut dyn Write,
) -> Result<usize, Box<dyn std::error::Error>> {
    let links = p.store.links_of(of)?;
    for l in &links {
        let other = match (l.other_kind.as_str(), l.other_id) {
            (kind, Some(o)) => describe(p, kind, o)?,
            (kind, None) => kind.to_string(),
        };
        let arrow = if l.outgoing { "->" } else { "<-" };
        writeln!(
            out,
            "{prefix}{}  {arrow} {other}  [{}]  {}: {}",
            l.label, l.tier, l.reason, l.key
        )?;
        if let Some(d) = &l.description {
            writeln!(out, "{prefix}    {d}")?;
        }
    }
    Ok(links.len())
}

fn events(
    project: &std::path::Path,
    kind: Option<&str>,
    limit: Option<u64>,
    fold: bool,
    out: &mut dyn Write,
) -> Result<(), Box<dyn std::error::Error>> {
    let p = Project::open_read_only(project, wait())?;
    let mut out = std::io::BufWriter::new(out);
    let clean = |s: &str| s.replace(['\t', '\r', '\n'], " ");
    writeln!(
        out,
        "time\tkind\tmeaning\tdescription\tuser_name\tremote_host\texecutable_info\t\
         payload_data1\tpayload_data2\tpayload_data3\tpayload_data4\tpayload_data5\tpayload_data6\t\
         record\tid"
    )?;
    // Rows go out as they are read (O5); the map notes, known only then, come after them.
    let notes = event_rows(&p, project, kind, false, limit, fold, |r| {
        let cols = match r.fold {
            // G3: the file group, with what `af explain` and `af group show` take.
            Some(f) => {
                let last = f
                    .last
                    // A time key counts 100 ns from 1601-01-01 UTC.
                    .and_then(|ts| u64::try_from(ts).ok())
                    .map(|ts| Time::from_ticks_1601(ts).display())
                    .unwrap_or_default();
                let mut cols = vec![
                    r.time,
                    "windows.file".to_string(),
                    format!("{} events until {last}", f.events),
                    f.reason,
                    String::new(),
                    String::new(),
                    String::new(),
                    f.kinds,
                ];
                cols.extend(std::iter::repeat_n(String::new(), 5));
                cols.push(String::new());
                cols.push(format!("{:032x}", f.group));
                cols
            }
            None => {
                let mut cols = vec![r.time, r.kind, r.meaning];
                cols.extend(r.mapped);
                cols.push(r.record.unwrap_or_default());
                // L1: the ID `af explain` takes.
                cols.push(format!("{:032x}", r.id));
                cols
            }
        };
        let line = cols.iter().map(|c| clean(c)).collect::<Vec<_>>().join("\t");
        writeln!(out, "{line}")?;
        Ok(())
    })?;
    for n in &notes {
        writeln!(out, "{n}")?;
    }
    out.flush()?;
    Ok(())
}

/// One timeline row: an event with its record and EvtxECmd's fields where a map fits.
struct EventLine {
    id: u128,
    time: String,
    ts: Option<i64>,
    kind: String,
    meaning: String,
    /// Description, user name, remote host, executable info and payload data 1 to 6.
    mapped: Vec<String>,
    record: Option<String>,
    /// The record's content.
    data: Option<serde_json::Value>,
    /// A file group's events of one day, folded into this line (G3).
    fold: Option<af_store::Fold>,
}

/// Events in timeline order, each to `each` as it is read, for `af events` and `af export`;
/// returns their map notes (`# note on event …`). Maps: the project's `maps/*.map` first, then
/// af's, then EvtxECmd's.
fn event_rows(
    p: &Project,
    project: &std::path::Path,
    kind: Option<&str>,
    prefix: bool,
    limit: Option<u64>,
    fold: bool,
    mut each: impl FnMut(EventLine) -> Result<(), Box<dyn std::error::Error>>,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    use af_windows::evtx_map::{EventMap, builtin_maps, map_event};
    let mut maps = vec![];
    if let Ok(dir) = std::fs::read_dir(project.join("maps")) {
        let mut files: Vec<_> = dir
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|f| f.extension().is_some_and(|x| x == "map"))
            .collect();
        files.sort();
        for f in files {
            match std::fs::read_to_string(&f)
                .map_err(|e| e.to_string())
                .and_then(|t| EventMap::parse(&t))
            {
                Ok(m) => maps.push(m),
                Err(e) => eprintln!("map {} skipped: {e}", f.display()),
            }
        }
    }
    maps.extend(builtin_maps());
    let mut used: Vec<usize> = vec![];
    p.store
        .event_list(kind, prefix, limit, fold, |e, record, attrs, folded| {
            let time = Time::from_columns(&e.time)
                .map(|t| t.display())
                .unwrap_or_default();
            let data: Option<serde_json::Value> =
                attrs.as_deref().and_then(|a| serde_json::from_str(a).ok());
            let mapped = match data.as_ref().and_then(|ev| map_event(&maps, ev)) {
                Some((m, f)) => {
                    let i = maps.iter().position(|x| std::ptr::eq(x, m)).unwrap_or(0);
                    if !used.contains(&i) {
                        used.push(i);
                    }
                    let mut cols =
                        vec![f.description, f.user_name, f.remote_host, f.executable_info];
                    cols.extend(f.payload);
                    cols
                }
                None => vec![String::new(); 10],
            };
            each(EventLine {
                id: e.id,
                time,
                ts: e.time.ts,
                kind: e.kind,
                meaning: e.meaning,
                mapped,
                record,
                data,
                fold: folded,
            })
        })?;
    // A note shows when its map was used or its event was asked for, even with no events: it
    // says why one may be missing (such as an audit policy that was off).
    let asked = kind.and_then(|k| k.strip_prefix("windows.evtx.")?.parse::<u32>().ok());
    Ok(maps
        .iter()
        .enumerate()
        .filter(|(i, m)| used.contains(i) || asked == Some(m.event_id))
        .filter_map(|(_, m)| {
            let n = m.note.as_ref()?.replace(['\t', '\r', '\n'], " ");
            Some(format!(
                "# note on event {} ({}): {n}",
                m.event_id, m.description
            ))
        })
        .collect())
}
