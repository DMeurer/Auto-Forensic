//! The project store (piece F16): one DuckDB file per project.
//!
//! Tables:
//! - `project`: one row, the project's name, creation time and creating af version (F19).
//! - `sources` and `source_files`: what was added, with hashes and where its files are (F20).
//!   Records, events and entities carry their `source`, so removing a source removes them.
//! - `image_checks`: an E01's stored hashes, the recomputed MD5, the verdict and the
//!   acquisition errors it records, from when it was added (I6).
//! - `volumes` and `volume_notes`: an image's or device's partitions, gaps or whole-disk volume
//!   with what each holds, and anything odd about its tables, from when it was added (I7–I11).
//!   A BitLocker volume decrypted with a key from the project's keys file is stored as what it
//!   holds, with `unlocked_with` naming the kind of key (D5); keys themselves never go in here
//!   ([`keys`]).
//! - `artifacts`: the artifact index (F21): kind, locator, source, system and hash.
//! - `systems` and `system_facts`: one system per import and its identifying facts (F23).
//! - `run_log`: which plugin version extracted which inputs on which system (F24).
//! - `tags`: the analyst's tags on events, groups, facts or files; they survive re-runs (F25).
//! - `outcomes`: each plugin's last outcome per system, for `af status` (F26).
//! - `system_notes`: what couldn't be read cleanly per system, such as a dirty hive without its
//!   logs (R3, from the profile's registry, remade every run) or a damaged event log (E2, from
//!   a plugin, remade with its output).
//! - `groups` and `group_members`: groups with a reason and a range from their members (F27).
//! - `lists` and `list_entries`: named timeline lists of event and group references (F28).
//! - `facts`: data without a time of its own, with stable IDs (F30).
//! - `records`: what a source row is, shared by all its events (one `$MFT` record gives several
//!   time events). Typed columns every source has, plus `attrs`, JSON text for the rest.
//! - `events`: one row per timestamp, pointing at its record. The time columns are exactly
//!   [`TimeColumns`], never DuckDB timestamp types, so nothing is clamped or converted.
//! - `entities`: users, devices, interfaces and other things events refer to.
//! - `links`: directed links between endpoints, in the stored form of [`Endpoint`].
//!
//! Every row records who made it (`created_by`: a plugin ID or `user`). No primary keys or
//! indexes: they slow bulk loads, and F17 loads events sorted by time instead.
//!
//! [`Endpoint`]: af_core::ids::Endpoint

use af_core::artifact::{Artifact, ArtifactIndex};
use af_core::bytes::Locator;
use af_core::ids::{SourceId, SystemId};
use af_core::names::Kind;
use af_core::runner::RunLog;
use af_core::time::TimeColumns;
use duckdb::{Connection, params};
use std::path::Path;

pub mod comments;
pub mod facts;
pub mod groups;
pub mod keys;
pub mod lists;
pub mod project;
pub mod rebuild;
pub mod run;
pub mod source;
pub mod status;
pub mod system;

pub use duckdb::Error;

/// The tables. `attrs` is VARCHAR holding JSON text.
// shortcut(AF-35): JSON as VARCHAR, not the JSON type, so the json extension isn't compiled in; switch when queries need json functions.
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS project (
    name VARCHAR NOT NULL,
    created_unix BIGINT NOT NULL,
    created_by_version VARCHAR NOT NULL
);
CREATE TABLE IF NOT EXISTS sources (
    id UHUGEINT NOT NULL,
    kind VARCHAR NOT NULL,
    label VARCHAR NOT NULL,
    size UBIGINT NOT NULL,
    sha256 VARCHAR NOT NULL,
    fingerprint VARCHAR NOT NULL,
    added_unix BIGINT NOT NULL,
    as_of_unix BIGINT,
    as_of_basis VARCHAR NOT NULL
);
CREATE TABLE IF NOT EXISTS image_checks (
    source UHUGEINT NOT NULL,
    stored_md5 VARCHAR,
    stored_sha1 VARCHAR,
    computed_md5 VARCHAR NOT NULL,
    result VARCHAR NOT NULL,
    acquisition_errors VARCHAR NOT NULL,
    acquired VARCHAR
);
CREATE TABLE IF NOT EXISTS volumes (
    source UHUGEINT NOT NULL,
    id VARCHAR NOT NULL,
    start UBIGINT NOT NULL,
    len UBIGINT NOT NULL,
    description VARCHAR NOT NULL,
    content VARCHAR NOT NULL
);
CREATE TABLE IF NOT EXISTS volume_reads (
    source UHUGEINT NOT NULL,
    id VARCHAR NOT NULL,
    error VARCHAR
);
CREATE TABLE IF NOT EXISTS volume_notes (
    source UHUGEINT NOT NULL,
    note VARCHAR NOT NULL
);
CREATE TABLE IF NOT EXISTS source_files (
    source UHUGEINT NOT NULL,
    seq INTEGER NOT NULL,
    path VARCHAR NOT NULL,
    size UBIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS systems (
    id UHUGEINT NOT NULL,
    source UHUGEINT NOT NULL,
    family VARCHAR NOT NULL,
    label VARCHAR
);
CREATE TABLE IF NOT EXISTS system_facts (
    system UHUGEINT NOT NULL,
    kind VARCHAR NOT NULL,
    value VARCHAR NOT NULL
);
CREATE TABLE IF NOT EXISTS system_notes (
    system UHUGEINT NOT NULL,
    note VARCHAR NOT NULL,
    created_by VARCHAR NOT NULL
);
CREATE TABLE IF NOT EXISTS run_log (
    plugin VARCHAR NOT NULL,
    system UHUGEINT NOT NULL,
    version UINTEGER NOT NULL,
    inputs VARCHAR NOT NULL
);
CREATE TABLE IF NOT EXISTS comments (
    no BIGINT NOT NULL,
    target_kind VARCHAR NOT NULL,
    target_id UHUGEINT,
    target_system UHUGEINT,
    target_file_scheme VARCHAR,
    target_file_value BLOB,
    text VARCHAR NOT NULL,
    created_unix BIGINT NOT NULL,
    created_by VARCHAR NOT NULL
);
CREATE TABLE IF NOT EXISTS tags (
    target_kind VARCHAR NOT NULL,
    target_id UHUGEINT,
    target_system UHUGEINT,
    target_file_scheme VARCHAR,
    target_file_value BLOB,
    tag VARCHAR NOT NULL,
    created_by VARCHAR NOT NULL
);
CREATE TABLE IF NOT EXISTS outcomes (
    plugin VARCHAR NOT NULL,
    version UINTEGER NOT NULL,
    system UHUGEINT NOT NULL,
    outcome VARCHAR NOT NULL,
    count UBIGINT,
    detail VARCHAR
);
CREATE TABLE IF NOT EXISTS groups (
    id UHUGEINT NOT NULL,
    kind VARCHAR NOT NULL,
    reason VARCHAR NOT NULL,
    ts_min BIGINT,
    ts_max BIGINT,
    created_by VARCHAR NOT NULL
);
CREATE TABLE IF NOT EXISTS group_members (
    grp UHUGEINT NOT NULL,
    member_kind VARCHAR NOT NULL,
    member_id UHUGEINT NOT NULL,
    created_by VARCHAR NOT NULL
);
CREATE TABLE IF NOT EXISTS lists (
    id UHUGEINT NOT NULL,
    name VARCHAR NOT NULL,
    created_by VARCHAR NOT NULL,
    created_unix BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS list_entries (
    list UHUGEINT NOT NULL,
    member_kind VARCHAR NOT NULL,
    member_id UHUGEINT NOT NULL,
    created_by VARCHAR NOT NULL,
    added_unix BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS facts (
    id UHUGEINT NOT NULL,
    source UHUGEINT NOT NULL,
    system UHUGEINT NOT NULL,
    kind VARCHAR NOT NULL,
    subject VARCHAR NOT NULL,
    attrs VARCHAR,
    created_by VARCHAR NOT NULL
);
CREATE TABLE IF NOT EXISTS artifacts (
    kind VARCHAR NOT NULL,
    locator VARCHAR NOT NULL,
    source UHUGEINT NOT NULL,
    system UHUGEINT,
    sha256 VARCHAR NOT NULL
);
CREATE TABLE IF NOT EXISTS records (
    id UHUGEINT NOT NULL,
    source UHUGEINT NOT NULL,
    system UHUGEINT NOT NULL,
    kind VARCHAR NOT NULL,
    locator VARCHAR NOT NULL,
    byte_offset UBIGINT,
    path_display VARCHAR,
    path_key VARCHAR,
    file_scheme VARCHAR,
    file_value BLOB,
    user_scheme VARCHAR,
    user_value VARCHAR,
    attrs VARCHAR,
    created_by VARCHAR NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    id UHUGEINT NOT NULL,
    source UHUGEINT NOT NULL,
    record UHUGEINT NOT NULL,
    system UHUGEINT NOT NULL,
    kind VARCHAR NOT NULL,
    meaning VARCHAR NOT NULL,
    ts BIGINT,
    ts_min BIGINT,
    ts_max BIGINT,
    raw_i64 BIGINT,
    raw_text VARCHAR,
    raw_encoding VARCHAR NOT NULL,
    time_status VARCHAR NOT NULL,
    precision_ticks BIGINT NOT NULL,
    tz_status VARCHAR NOT NULL,
    tz_offset_min SMALLINT,
    conversion_version USMALLINT NOT NULL,
    clock_domain VARCHAR NOT NULL,
    seq_domain VARCHAR,
    seq_no BIGINT,
    created_by VARCHAR NOT NULL
);
CREATE TABLE IF NOT EXISTS entities (
    id UHUGEINT NOT NULL,
    source UHUGEINT NOT NULL,
    system UHUGEINT NOT NULL,
    kind VARCHAR NOT NULL,
    key VARCHAR NOT NULL,
    attrs VARCHAR,
    created_by VARCHAR NOT NULL
);
CREATE TABLE IF NOT EXISTS links (
    id UHUGEINT NOT NULL,
    kind VARCHAR NOT NULL,
    from_kind VARCHAR NOT NULL,
    from_id UHUGEINT,
    from_system UHUGEINT,
    from_file_scheme VARCHAR,
    from_file_value BLOB,
    to_kind VARCHAR NOT NULL,
    to_id UHUGEINT,
    to_system UHUGEINT,
    to_file_scheme VARCHAR,
    to_file_value BLOB,
    created_by VARCHAR NOT NULL,
    tier VARCHAR,
    label VARCHAR,
    reason VARCHAR,
    key VARCHAR,
    description VARCHAR
);
";

/// Columns added after a table was first made, for projects made before them (L1's link
/// format). `ADD COLUMN IF NOT EXISTS` leaves newer projects as they are.
const MIGRATIONS: &str = "
ALTER TABLE links ADD COLUMN IF NOT EXISTS tier VARCHAR;
ALTER TABLE links ADD COLUMN IF NOT EXISTS label VARCHAR;
ALTER TABLE links ADD COLUMN IF NOT EXISTS reason VARCHAR;
ALTER TABLE links ADD COLUMN IF NOT EXISTS key VARCHAR;
ALTER TABLE links ADD COLUMN IF NOT EXISTS description VARCHAR;
ALTER TABLE group_members ADD COLUMN IF NOT EXISTS why VARCHAR;
ALTER TABLE records ADD COLUMN IF NOT EXISTS byte_length UBIGINT;
ALTER TABLE records ADD COLUMN IF NOT EXISTS byte_within VARCHAR;
ALTER TABLE volumes ADD COLUMN IF NOT EXISTS unlocked_with VARCHAR;
";

/// An open project store.
pub struct Store {
    conn: Connection,
}

/// One record row: a source row its events point at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordRow {
    pub id: u128,
    pub source: u128,
    pub system: u128,
    pub kind: String,
    pub locator: String,
    /// The row's content as JSON text.
    pub attrs: Option<String>,
    pub created_by: String,
    /// Where its bytes are (O3).
    pub span: Option<af_core::runner::Span>,
}

/// Time keys per day: they count 100 ns from midnight, 1601-01-01 UTC.
const TICKS_PER_DAY: i64 = 864_000_000_000;

/// A file group's events on one day, folded into one timeline item (G3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fold {
    pub group: u128,
    pub events: i64,
    /// The time key of its last event.
    pub last: Option<i64>,
    /// Its events' kinds, sorted, joined with `, `.
    pub kinds: String,
    pub reason: String,
}

/// One event row. The record and its attributes are stored separately.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventRow {
    pub id: u128,
    /// The source it came from, so removing the source removes it (F20).
    pub source: u128,
    pub record: u128,
    pub system: u128,
    pub kind: String,
    pub meaning: String,
    pub time: TimeColumns,
    pub clock_domain: String,
    pub seq_domain: Option<String>,
    pub seq_no: Option<i64>,
    pub created_by: String,
}

impl Store {
    /// Opens or creates the store at `path` with the safe settings from stage 1: at most
    /// `memory_limit_mb`, 4 threads, and no insertion-order guarantee (which bulk loads need).
    pub fn open(path: &Path, memory_limit_mb: u32) -> Result<Self, Error> {
        Self::setup(Connection::open(path)?, memory_limit_mb)
    }

    /// Opens an existing store read-only, without touching its schema. Fails if a process is
    /// writing to it (DuckDB allows one writer, and no readers beside it).
    pub fn open_read_only(path: &Path) -> Result<Self, Error> {
        let config = duckdb::Config::default().access_mode(duckdb::AccessMode::ReadOnly)?;
        let conn = Connection::open_with_flags(path, config)?;
        conn.execute_batch("SET threads = 4;")?;
        Ok(Self { conn })
    }

    /// An in-memory store, for tests.
    pub fn in_memory(memory_limit_mb: u32) -> Result<Self, Error> {
        Self::setup(Connection::open_in_memory()?, memory_limit_mb)
    }

    fn setup(conn: Connection, memory_limit_mb: u32) -> Result<Self, Error> {
        conn.execute_batch(&format!(
            "SET memory_limit = '{memory_limit_mb}MB'; SET threads = 4; \
             SET preserve_insertion_order = false;"
        ))?;
        conn.execute_batch(SCHEMA)?;
        conn.execute_batch(MIGRATIONS)?;
        Ok(Self { conn })
    }

    /// The underlying connection, for queries not wrapped here yet.
    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    pub fn insert_records(&mut self, rows: &[RecordRow]) -> Result<(), Error> {
        let tx = self.conn.transaction()?;
        {
            let mut app = tx.appender("records")?;
            for r in rows {
                app.append_row(params![
                    r.id,
                    r.source,
                    r.system,
                    r.kind,
                    r.locator,
                    r.span.map(|s| s.offset),
                    None::<String>,
                    None::<String>,
                    None::<String>,
                    None::<Vec<u8>>,
                    None::<String>,
                    None::<String>,
                    r.attrs,
                    r.created_by,
                    r.span.map(|s| s.length),
                    r.span.map(|s| s.within.as_str()),
                ])?;
            }
        }
        tx.commit()
    }

    pub fn insert_events(&mut self, rows: &[EventRow]) -> Result<(), Error> {
        let tx = self.conn.transaction()?;
        {
            let mut app = tx.appender("events")?;
            for r in rows {
                let t = &r.time;
                app.append_row(params![
                    r.id,
                    r.source,
                    r.record,
                    r.system,
                    r.kind,
                    r.meaning,
                    t.ts,
                    t.ts_min,
                    t.ts_max,
                    t.raw_i64,
                    t.raw_text,
                    t.raw_encoding,
                    t.time_status,
                    t.precision_ticks,
                    t.tz_status,
                    t.tz_offset_min,
                    t.conversion_version,
                    r.clock_domain,
                    r.seq_domain,
                    r.seq_no,
                    r.created_by,
                ])?;
            }
        }
        tx.commit()
    }

    /// Loads spool files (stores written by plugins during a run, each opened with
    /// [`Store::open`] on its own temporary path) into this store. Events go in sorted by time
    /// (no time last), then ID; records, entities and links as they are. Returns the number of
    /// events loaded. Chosen over a Parquet spool by benchmark (F17, 50M rows): faster in both
    /// phases, less RAM and disk, and 128-bit IDs survive.
    pub fn load_spools(&mut self, spools: &[&Path]) -> Result<u64, Error> {
        if spools.is_empty() {
            return Ok(0);
        }
        for (i, p) in spools.iter().enumerate() {
            let path = p.to_string_lossy().replace('\'', "''");
            self.conn
                .execute_batch(&format!("ATTACH '{path}' AS spool{i} (READ_ONLY);"))?;
        }
        let union = |table: &str| {
            (0..spools.len())
                .map(|i| format!("SELECT * FROM spool{i}.{table}"))
                .collect::<Vec<_>>()
                .join(" UNION ALL ")
        };
        let result = (|| {
            let tx = self.conn.transaction()?;
            for table in [
                "records",
                "entities",
                "facts",
                "links",
                "groups",
                "group_members",
                "system_notes",
            ] {
                tx.execute_batch(&format!("INSERT INTO {table} {};", union(table)))?;
            }
            let n = tx.execute(
                &format!(
                    "INSERT INTO events SELECT * FROM ({}) ORDER BY ts NULLS LAST, id",
                    union("events")
                ),
                [],
            )?;
            tx.commit()?;
            Ok(n as u64)
        })();
        for i in 0..spools.len() {
            self.conn.execute_batch(&format!("DETACH spool{i};"))?;
        }
        result
    }

    /// Replaces the stored artifact index with `index`.
    pub fn save_artifacts(&mut self, index: &ArtifactIndex) -> Result<(), Error> {
        let tx = self.conn.transaction()?;
        tx.execute_batch("DELETE FROM artifacts;")?;
        {
            let mut app = tx.appender("artifacts")?;
            for a in index.all() {
                app.append_row(params![
                    a.kind.as_str(),
                    a.locator.to_string(),
                    a.source.0,
                    a.system.map(|s| s.0),
                    a.sha256,
                ])?;
            }
        }
        tx.commit()
    }

    /// The stored artifact index. Rows that don't read back as a kind and a locator are skipped,
    /// because this code never writes them.
    pub fn artifacts(&self) -> Result<ArtifactIndex, Error> {
        let mut stmt = self
            .conn
            .prepare("SELECT kind, locator, source, system, sha256 FROM artifacts")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, u128>(2)?,
                r.get::<_, Option<u128>>(3)?,
                r.get::<_, String>(4)?,
            ))
        })?;
        let mut index = ArtifactIndex::new();
        for row in rows {
            let (kind, locator, source, system, sha256) = row?;
            if let (Ok(kind), Some(locator)) = (Kind::new(&kind), Locator::parse(&locator)) {
                index.add(Artifact {
                    kind,
                    locator,
                    source: SourceId(source),
                    system: system.map(SystemId),
                    sha256,
                });
            }
        }
        Ok(index)
    }

    /// Replaces the stored run log with `runs`.
    pub fn save_run_log(&mut self, runs: &RunLog) -> Result<(), Error> {
        let tx = self.conn.transaction()?;
        tx.execute_batch("DELETE FROM run_log;")?;
        for (plugin, system, version, inputs) in runs.entries() {
            tx.execute(
                "INSERT INTO run_log VALUES (?, ?, ?, ?)",
                params![plugin.as_str(), system.0, version, inputs],
            )?;
        }
        tx.commit()
    }

    /// The stored run log. Rows with a plugin ID that isn't a valid kind are skipped.
    pub fn run_log(&self) -> Result<RunLog, Error> {
        let mut stmt = self
            .conn
            .prepare("SELECT plugin, system, version, inputs FROM run_log")?;
        let mut runs = RunLog::new();
        for row in stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, u128>(1)?,
                r.get::<_, u32>(2)?,
                r.get::<_, String>(3)?,
            ))
        })? {
            let (plugin, system, version, inputs) = row?;
            if let Ok(plugin) = Kind::new(&plugin) {
                runs.record(plugin, version, SystemId(system), inputs);
            }
        }
        Ok(runs)
    }

    /// Events in timeline order (no time last, then by sequence) with their record's locator
    /// and attributes, of one kind if given, at most `limit`. Each goes to `each` as it is read,
    /// so a large project's events are never all in memory at once (O5). With `fold` (G3), the
    /// events of one `windows.file` group on one UTC day come as one item: its first event with
    /// a [`Fold`].
    pub fn event_list<E: From<Error>>(
        &self,
        kind: Option<&str>,
        prefix: bool,
        limit: Option<u64>,
        fold: bool,
        mut each: impl FnMut(EventRow, Option<String>, Option<String>, Option<Fold>) -> Result<(), E>,
    ) -> Result<(), E> {
        // `prefix` (O2): `kind` starts the kind, as `windows.evtx` does every event log event.
        let filter = "?1 IS NULL OR e.kind = ?1 OR (?3 AND starts_with(e.kind, ?1))";
        let order = "ORDER BY e.ts NULLS LAST, e.seq_domain, e.seq_no, e.id LIMIT ?2";
        let sql = if fold {
            // An event is in at most one file group (one file reference per record).
            format!(
                "WITH f AS (
                   SELECT e.id, e.ts, e.kind, m.grp FROM events e
                   LEFT JOIN (SELECT m.member_id, any_value(m.grp) AS grp FROM group_members m
                              JOIN groups g ON g.id = m.grp
                              WHERE g.kind = 'windows.file' AND m.member_kind = 'event'
                              GROUP BY m.member_id) m ON m.member_id = e.id
                   WHERE {filter}),
                 folds AS (
                   SELECT arg_min(id, (ts, id)) AS id, grp, count(*) AS n, max(ts) AS last,
                          string_agg(DISTINCT kind, ', ' ORDER BY kind) AS kinds
                   FROM f WHERE grp IS NOT NULL GROUP BY grp, ts // {TICKS_PER_DAY}),
                 items AS (
                   SELECT id, NULL::UHUGEINT AS grp, NULL::BIGINT AS n, NULL::BIGINT AS last,
                          NULL::VARCHAR AS kinds FROM f WHERE grp IS NULL
                   UNION ALL SELECT id, grp, n, last, kinds FROM folds)
                 SELECT {EVENT_COLUMNS}, r.locator, r.attrs, i.grp, i.n, i.last, i.kinds, g.reason
                 FROM items i JOIN events e ON e.id = i.id
                 LEFT JOIN records r ON r.id = e.record LEFT JOIN groups g ON g.id = i.grp
                 {order}"
            )
        } else {
            format!(
                "SELECT {EVENT_COLUMNS}, r.locator, r.attrs FROM events e \
                 LEFT JOIN records r ON r.id = e.record WHERE {filter} {order}"
            )
        };
        let mut stmt = self.conn.prepare(&sql)?;
        let limit = i64::try_from(limit.unwrap_or(u64::MAX)).unwrap_or(i64::MAX);
        let mut rows = stmt.query(params![kind, limit, prefix])?;
        while let Some(r) = rows.next()? {
            let folded = if fold {
                r.get::<_, Option<u128>>(23)?
                    .map(|group| -> Result<Fold, Error> {
                        Ok(Fold {
                            group,
                            events: r.get(24)?,
                            last: r.get(25)?,
                            kinds: r.get(26)?,
                            reason: r.get(27)?,
                        })
                    })
                    .transpose()?
            } else {
                None
            };
            each(event_row(r)?, r.get(21)?, r.get(22)?, folded)?;
        }
        Ok(())
    }

    /// The version of `plugin` that last ran on `system` (O3), from the run's outcomes.
    pub fn plugin_version(&self, plugin: &str, system: u128) -> Result<Option<u32>, Error> {
        self.conn.query_row(
            "SELECT max(version) FROM outcomes WHERE plugin = ? AND system = ?",
            params![plugin, system],
            |r| r.get(0),
        )
    }

    /// One event with its record's locator, or `None` if there is no such event.
    pub fn event_by_id(&self, id: u128) -> Result<Option<(EventRow, Option<String>)>, Error> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {EVENT_COLUMNS}, r.locator FROM events e \
             LEFT JOIN records r ON r.id = e.record WHERE e.id = ?"
        ))?;
        let mut rows = stmt.query_map(params![id], |r| Ok((event_row(r)?, r.get(21)?)))?;
        rows.next().transpose()
    }

    /// All events, ordered by ID.
    pub fn events(&self) -> Result<Vec<EventRow>, Error> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {EVENT_COLUMNS} FROM events e ORDER BY e.id"
        ))?;
        stmt.query_map([], event_row)?.collect()
    }
}

/// An event row's columns, for [`event_row`].
const EVENT_COLUMNS: &str = "e.id, e.source, e.record, e.system, e.kind, e.meaning, e.ts, e.ts_min, \
    e.ts_max, e.raw_i64, e.raw_text, e.raw_encoding, e.time_status, e.precision_ticks, \
    e.tz_status, e.tz_offset_min, e.conversion_version, e.clock_domain, e.seq_domain, e.seq_no, \
    e.created_by";

fn event_row(r: &duckdb::Row<'_>) -> duckdb::Result<EventRow> {
    Ok(EventRow {
        id: r.get(0)?,
        source: r.get(1)?,
        record: r.get(2)?,
        system: r.get(3)?,
        kind: r.get(4)?,
        meaning: r.get(5)?,
        time: TimeColumns {
            ts: r.get(6)?,
            ts_min: r.get(7)?,
            ts_max: r.get(8)?,
            raw_i64: r.get(9)?,
            raw_text: r.get(10)?,
            raw_encoding: r.get(11)?,
            time_status: r.get(12)?,
            precision_ticks: r.get(13)?,
            tz_status: r.get(14)?,
            tz_offset_min: r.get(15)?,
            conversion_version: r.get(16)?,
        },
        clock_domain: r.get(17)?,
        seq_domain: r.get(18)?,
        seq_no: r.get(19)?,
        created_by: r.get(20)?,
    })
}

/// An event row as Correlate reads it: ID, record, kind, time.
fn stored_event(r: &duckdb::Row<'_>) -> duckdb::Result<af_core::runner::StoredEvent> {
    Ok(af_core::runner::StoredEvent {
        id: af_core::ids::EventId(r.get(0)?),
        record: r.get(1)?,
        kind: r.get(2)?,
        ts: r.get(3)?,
    })
}

/// Correlate reads the project through this (L5).
impl af_core::runner::Stored for Store {
    fn records(
        &self,
        system: SystemId,
        kind: &Kind,
    ) -> std::io::Result<Vec<af_core::runner::StoredRecord>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, locator, attrs FROM records WHERE system = ? AND kind = ? ORDER BY id",
            )
            .map_err(std::io::Error::other)?;
        stmt.query_map(params![system.0, kind.as_str()], |r| {
            Ok(af_core::runner::StoredRecord {
                id: r.get(0)?,
                locator: r.get(1)?,
                attrs: r.get(2)?,
            })
        })
        .and_then(|rows| rows.collect())
        .map_err(std::io::Error::other)
    }

    fn events_of(&self, records: &[u128]) -> std::io::Result<Vec<af_core::runner::StoredEvent>> {
        // One text parameter: IDs above i128 don't fit a plain integer literal.
        let ids = records
            .iter()
            .map(u128::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, record, kind, ts FROM events WHERE record IN \
                 (SELECT unnest(string_split(?, ','))::UHUGEINT) ORDER BY record, ts, id",
            )
            .map_err(std::io::Error::other)?;
        stmt.query_map(params![ids], stored_event)
            .and_then(|rows| rows.collect())
            .map_err(std::io::Error::other)
    }

    fn events(
        &self,
        system: SystemId,
        kinds: &[&str],
    ) -> std::io::Result<Vec<af_core::runner::StoredEvent>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, record, kind, ts FROM events WHERE system = ? AND kind IN \
                 (SELECT unnest(string_split(?, ','))) ORDER BY ts, id",
            )
            .map_err(std::io::Error::other)?;
        stmt.query_map(params![system.0, kinds.join(",")], stored_event)
            .and_then(|rows| rows.collect())
            .map_err(std::io::Error::other)
    }

    fn records_mentioning(
        &self,
        system: SystemId,
        kind: &Kind,
        words: &[String],
    ) -> std::io::Result<Vec<af_core::runner::StoredRecord>> {
        if words.is_empty() {
            return Ok(vec![]);
        }
        // One list parameter; a word with a tab would split, and none of a fact's names has one.
        let words = words
            .iter()
            .map(|w| w.to_lowercase())
            .collect::<Vec<_>>()
            .join("\t");
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, locator, attrs FROM records WHERE system = ? AND kind = ? AND \
                 list_bool_or(list_transform(string_split(?, '\t'), \
                 lambda w: contains(lower(attrs), w))) ORDER BY id",
            )
            .map_err(std::io::Error::other)?;
        stmt.query_map(params![system.0, kind.as_str(), words], |r| {
            Ok(af_core::runner::StoredRecord {
                id: r.get(0)?,
                locator: r.get(1)?,
                attrs: r.get(2)?,
            })
        })
        .and_then(|rows| rows.collect())
        .map_err(std::io::Error::other)
    }

    fn facts(
        &self,
        system: SystemId,
        kinds: &[&str],
    ) -> std::io::Result<Vec<af_core::runner::StoredFact>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, kind, subject, attrs FROM facts WHERE system = ? AND kind IN \
                 (SELECT unnest(string_split(?, ','))) ORDER BY id",
            )
            .map_err(std::io::Error::other)?;
        stmt.query_map(params![system.0, kinds.join(",")], |r| {
            Ok(af_core::runner::StoredFact {
                id: r.get(0)?,
                kind: r.get(1)?,
                subject: r.get(2)?,
                attrs: r.get(3)?,
            })
        })
        .and_then(|rows| rows.collect())
        .map_err(std::io::Error::other)
    }

    fn records_of(&self, ids: &[u128]) -> std::io::Result<Vec<af_core::runner::StoredRecord>> {
        let ids = ids
            .iter()
            .map(u128::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, locator, attrs FROM records WHERE id IN \
                 (SELECT unnest(string_split(?, ','))::UHUGEINT) ORDER BY id",
            )
            .map_err(std::io::Error::other)?;
        stmt.query_map(params![ids], |r| {
            Ok(af_core::runner::StoredRecord {
                id: r.get(0)?,
                locator: r.get(1)?,
                attrs: r.get(2)?,
            })
        })
        .and_then(|rows| rows.collect())
        .map_err(std::io::Error::other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use af_core::time::{RawTime, RawValue, Time, TimeStatus};

    fn tricky_times() -> Vec<Time> {
        let dos_date = ((2026 - 1980) << 9) | (4 << 5) | 26;
        let mut text = Time::from_unix_seconds(0);
        text.key = None;
        text.min = None;
        text.max = None;
        text.raw = RawTime {
            encoding: "text".into(),
            value: RawValue::Text("Nov  5 14:30:20".into()),
        };
        text.status = TimeStatus::YearInferred;
        vec![
            Time::from_ticks_1601(0),
            Time::from_ticks_1601(i64::MAX as u64),
            Time::from_ticks_1601(u64::MAX),
            Time::from_unix_seconds(i64::MIN),
            Time::from_unix_nanos(-1),
            Time::from_dos_local(dos_date, 0x7400, Some(199)),
            Time::from_dos_local_date(dos_date).with_local_offset(-330, true),
            text,
        ]
    }

    #[test]
    fn time_columns_are_stored_unchanged() {
        let mut store = Store::in_memory(256).unwrap();
        let times = tricky_times();
        let rows: Vec<EventRow> = times
            .iter()
            .enumerate()
            .map(|(i, t)| EventRow {
                id: u128::MAX - i as u128,
                source: 3,
                record: 7,
                system: u128::MAX,
                kind: "test.event".into(),
                meaning: "test.written".into(),
                time: t.to_columns(),
                clock_domain: "wall".into(),
                seq_domain: (i % 2 == 0).then(|| "test.seq".into()),
                seq_no: (i % 2 == 0).then_some(i64::MIN + i as i64),
                created_by: "test.plugin".into(),
            })
            .collect();
        store.insert_events(&rows).unwrap();
        let mut back = store.events().unwrap();
        back.reverse(); // ordered by ID, which counts down
        assert_eq!(back, rows);
        for (row, t) in back.iter().zip(&times) {
            assert_eq!(&Time::from_columns(&row.time).unwrap(), t);
        }
    }

    fn event(id: u128, ts: Option<i64>) -> EventRow {
        let time = match ts {
            Some(t) => Time::from_ticks_1601(t as u64),
            None => Time::from_ticks_1601(0),
        };
        EventRow {
            id,
            source: 1,
            record: id,
            system: 1,
            kind: "test.event".into(),
            meaning: "test.written".into(),
            time: time.to_columns(),
            clock_domain: "wall".into(),
            seq_domain: None,
            seq_no: None,
            created_by: "test.plugin".into(),
        }
    }

    /// L5: Correlate reads records by kind and system, and their events in time order, IDs
    /// above i128 included.
    #[test]
    fn correlate_reads_records_and_their_events() {
        use af_core::runner::Stored;
        let mut store = Store::in_memory(256).unwrap();
        let big = u128::MAX - 1;
        let record = |id, system, kind: &str| RecordRow {
            id,
            source: 1,
            system,
            kind: kind.into(),
            locator: format!("loc{id}"),
            attrs: Some("{}".into()),
            created_by: "test.plugin".into(),
            span: None,
        };
        store
            .insert_records(&[
                record(big, 1, "fs.entry"),
                record(7, 1, "fs.entry"),
                record(8, 1, "windows.lnk.file"),
                record(9, 2, "fs.entry"),
            ])
            .unwrap();
        let ev = |id, record, ts| EventRow {
            record,
            ..event(id, Some(ts))
        };
        store
            .insert_events(&[ev(1, big, 30), ev(2, big, 10), ev(3, 7, 20), ev(4, 8, 5)])
            .unwrap();
        let got = store
            .records(SystemId(1), &Kind::new("fs.entry").unwrap())
            .unwrap();
        assert_eq!(
            got.iter()
                .map(|r| (r.id, r.locator.as_str()))
                .collect::<Vec<_>>(),
            [(7, "loc7"), (big, &*format!("loc{big}"))]
        );
        let events = store.events_of(&[big, 7]).unwrap();
        let ids: Vec<(u128, u128)> = events.iter().map(|e| (e.record, e.id.0)).collect();
        assert_eq!(ids, [(7, 3), (big, 2), (big, 1)]);
        // L4: events by kind and time, and records by ID.
        let by_kind: Vec<(u128, Option<i64>)> =
            Stored::events(&store, SystemId(1), &["test.event"])
                .unwrap()
                .iter()
                .map(|e| (e.id.0, e.ts))
                .collect();
        assert_eq!(
            by_kind.iter().map(|e| e.0).collect::<Vec<_>>(),
            [4, 2, 3, 1]
        );
        assert!(
            Stored::events(&store, SystemId(1), &["other"])
                .unwrap()
                .is_empty()
        );
        let got = store.records_of(&[8, big]).unwrap();
        assert_eq!(got.iter().map(|r| r.id).collect::<Vec<_>>(), [8, big]);
    }

    /// L8: records by words in their content, ignoring case, and facts by kind.
    #[test]
    fn correlate_finds_records_by_word_and_facts_by_kind() {
        use af_core::runner::Stored;
        let mut store = Store::in_memory(256).unwrap();
        let record = |id, system, attrs: &str| RecordRow {
            id,
            source: 1,
            system,
            kind: "windows.evtx.record".into(),
            locator: format!("loc{id}"),
            attrs: Some(attrs.into()),
            created_by: "test.plugin".into(),
            span: None,
        };
        store
            .insert_records(&[
                record(
                    1,
                    1,
                    r#"{"ParentId":"USB\\VID_ABCD&PID_1234\\5&12C8F4C0&0&2"}"#,
                ),
                record(2, 1, r#"{"Id":"USBSTOR\\Disk\\6&1526ad36&0&_&0"}"#),
                record(3, 1, r#"{"Other":"x"}"#),
                record(4, 2, r#"{"ParentId":"5&12c8f4c0&0&2"}"#),
            ])
            .unwrap();
        let kind = Kind::new("windows.evtx.record").unwrap();
        let words = ["5&12c8f4c0&0&2".to_string(), "6&1526AD36&0&_&0".to_string()];
        let got = store
            .records_mentioning(SystemId(1), &kind, &words)
            .unwrap();
        assert_eq!(got.iter().map(|r| r.id).collect::<Vec<_>>(), [1, 2]);
        assert!(
            store
                .records_mentioning(SystemId(1), &kind, &[])
                .unwrap()
                .is_empty()
        );
        let fact = |id, kind: &str| crate::facts::FactRow {
            id,
            source: 1,
            system: 1,
            kind: kind.into(),
            subject: format!("s{id}"),
            attrs: None,
            created_by: "test.plugin".into(),
        };
        store
            .insert_facts(&[fact(5, "a"), fact(6, "b"), fact(7, "c")])
            .unwrap();
        let got = Stored::facts(&store, SystemId(1), &["a", "c"]).unwrap();
        assert_eq!(
            got.iter()
                .map(|f| (f.id, f.subject.as_str()))
                .collect::<Vec<_>>(),
            [(5, "s5"), (7, "s7")]
        );
    }

    /// Whether the events table is stored in time order: `rowid` is the physical position.
    fn physically_sorted(store: &Store) -> bool {
        let back: i64 = store
            .connection()
            .query_row(
                "SELECT count(*) FROM (SELECT ts < lag(ts) OVER (ORDER BY rowid) AS back \
                 FROM events WHERE ts IS NOT NULL) WHERE back",
                [],
                |r| r.get(0),
            )
            .unwrap();
        back == 0
    }

    #[test]
    fn spools_load_sorted_by_time() {
        let dir = std::env::temp_dir().join(format!("af-spool-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (a, b) = (dir.join("spool-a.duckdb"), dir.join("spool-b.duckdb"));
        // Two writers, each out of order, one with an event without time. u128 IDs above 2^64.
        let big = 1u128 << 100;
        Store::open(&a, 256)
            .unwrap()
            .insert_events(&[
                event(big + 3, Some(300)),
                event(big + 1, Some(100)),
                event(big + 9, None),
            ])
            .unwrap();
        Store::open(&b, 256)
            .unwrap()
            .insert_events(&[event(big + 2, Some(200)), event(big + 4, Some(50))])
            .unwrap();
        let mut project = Store::in_memory(256).unwrap();
        assert_eq!(project.load_spools(&[&a, &b]).unwrap(), 5);
        let ids: Vec<u128> = project
            .connection()
            .prepare("SELECT id FROM events ORDER BY rowid")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(ids, [big + 4, big + 1, big + 2, big + 3, big + 9]);
        assert!(physically_sorted(&project));
        // Spools are detached again, so their files can be deleted.
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// F17's "done when": 100M synthetic rows load at the memory limit. About 15 GB of disk at
    /// peak and a few minutes; run by hand with `cargo test -p af-store --release -- --ignored`.
    #[test]
    #[ignore]
    fn load_100m_rows_at_the_memory_limit() {
        let dir = std::env::temp_dir().join(format!("af-spool-100m-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let spools: Vec<_> = (0..4)
            .map(|w| dir.join(format!("spool-{w}.duckdb")))
            .collect();
        for (w, p) in spools.iter().enumerate() {
            // Generated in SQL: the appender's speed isn't what this test measures.
            Store::open(p, 1024)
                .unwrap()
                .connection()
                .execute_batch(&format!(
                    "INSERT INTO events SELECT ({w}::UHUGEINT << 64) + i::UHUGEINT, {w}, i // 8, {w}, \
                     'bench.event', 'bench.written', \
                     (130000000000000000 + hash(i, {w}) % 40000000000000000)::BIGINT AS t, t, t, t, \
                     NULL, 'ticks_1601', 'ok', 1, 'utc', NULL, 1, 'wall', NULL, NULL, 'bench' \
                     FROM range(25000000) r(i);"
                ))
                .unwrap();
        }
        let start = std::time::Instant::now();
        let mut project =
            Store::open(&dir.join("project.duckdb"), crate::project::MEMORY_LIMIT_MB).unwrap();
        let refs: Vec<&Path> = spools.iter().map(|p| p.as_path()).collect();
        assert_eq!(project.load_spools(&refs).unwrap(), 100_000_000);
        eprintln!("loaded 100M in {:?}", start.elapsed());
        assert!(physically_sorted(&project));
        drop(project);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn artifact_index_round_trips() {
        let mut store = Store::in_memory(256).unwrap();
        let mut idx = ArtifactIndex::new();
        for (source, loc, sha) in [
            (
                1u128,
                Locator::root("source.image", "exam.E01")
                    .child("fs.path", "Windows/System32/config/SYSTEM"),
                "aa",
            ),
            (2, Locator::root("source.loose", "SYSTEM"), "aa"),
        ] {
            idx.add(Artifact {
                kind: Kind::new("windows.hive.system").unwrap(),
                locator: loc,
                source: SourceId(source),
                system: (source == 1).then_some(SystemId(u128::MAX)),
                sha256: sha.into(),
            });
        }
        store.save_artifacts(&idx).unwrap();
        let back = store.artifacts().unwrap();
        assert_eq!(
            back.all().collect::<Vec<_>>(),
            idx.all().collect::<Vec<_>>()
        );
        let kind = Kind::new("windows.hive.system").unwrap();
        assert_eq!(back.observations(&kind).len(), 1);
    }

    #[test]
    fn run_log_round_trips() {
        let mut store = Store::in_memory(256).unwrap();
        let mut runs = RunLog::new();
        let plugin = Kind::new("windows.registry.computer_name").unwrap();
        runs.record(plugin.clone(), 3, SystemId(u128::MAX), "abc".into());
        store.save_run_log(&runs).unwrap();
        let back = store.run_log().unwrap();
        assert_eq!(back, runs);
        assert!(back.is_current(&plugin, 3, SystemId(u128::MAX), "abc"));
    }

    #[test]
    fn safe_settings_are_applied() {
        let store = Store::in_memory(512).unwrap();
        let get = |name: &str| -> String {
            store
                .connection()
                .query_row(
                    &format!("SELECT current_setting('{name}')::VARCHAR"),
                    [],
                    |r| r.get(0),
                )
                .unwrap()
        };
        assert_eq!(get("threads"), "4");
        assert_eq!(get("preserve_insertion_order"), "false");
        assert!(
            get("memory_limit").contains("488") || get("memory_limit").contains("512"),
            "{}",
            get("memory_limit")
        );
    }

    #[test]
    fn schema_has_all_four_tables_and_reopens() {
        let dir = std::env::temp_dir().join(format!("af-store-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("project.duckdb");
        drop(Store::open(&path, 256).unwrap());
        let store = Store::open(&path, 256).unwrap(); // CREATE IF NOT EXISTS: reopening is fine
        let n: i64 = store
            .connection()
            .query_row(
                "SELECT count(*) FROM information_schema.tables \
                 WHERE table_name IN ('records', 'events', 'entities', 'links')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 4);
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
