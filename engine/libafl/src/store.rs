use crate::prism_mutator::PmMeta;
use crate::stats::{now_unix, WorkerStatsSnapshot};
use libafl::corpus::{Corpus, CorpusId, InMemoryCorpus, Testcase};
use libafl::inputs::{BytesInput, HasTargetBytes};
use libafl::{Error, HasMetadata};
use libafl_bolts::AsSlice;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CalibrationDedup {
    Keep,
    Duplicate,
}

#[derive(Debug)]
pub struct SqliteStore {
    conn: Connection,
}

impl SqliteStore {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        let conn = Connection::open(path)
            .map_err(|e| format!("sqlite open {}: {e}", path.display()))?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| format!("sqlite WAL: {e}"))?;
        conn.pragma_update(None, "synchronous", "NORMAL")
            .map_err(|e| format!("sqlite synchronous: {e}"))?;
        conn.pragma_update(None, "busy_timeout", 15_000i64)
            .map_err(|e| format!("sqlite busy_timeout: {e}"))?;
        conn.pragma_update(None, "temp_store", "MEMORY")
            .map_err(|e| format!("sqlite temp_store: {e}"))?;

        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<(), String> {
        self.conn
            .execute_batch(
                "
                CREATE TABLE IF NOT EXISTS blobs (
                    sha256 BLOB PRIMARY KEY,
                    len    INTEGER NOT NULL,
                    data   BLOB NOT NULL
                );
                CREATE TABLE IF NOT EXISTS builds (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    binary_sha256   TEXT UNIQUE NOT NULL,
                    fuzzer          TEXT NOT NULL,
                    fuzzkit_commit  TEXT,
                    target_versions TEXT NOT NULL,
                    created_at      INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS entries (
                    id                INTEGER PRIMARY KEY AUTOINCREMENT,
                    sha256            BLOB NOT NULL REFERENCES blobs(sha256),
                    worker            TEXT NOT NULL,
                    fuzzer            TEXT NOT NULL DEFAULT '',
                    build_id          INTEGER REFERENCES builds(id),
                    sync_group        TEXT NOT NULL DEFAULT 'afl',
                    parent_id         INTEGER,
                    created_at        INTEGER NOT NULL,
                    exec_us           INTEGER,
                    bitmap_cnt        INTEGER,
                    arm               INTEGER,
                    node_type         INTEGER,
                    node_idx          INTEGER,
                    trace_hash        INTEGER,
                    unstable_edges    INTEGER NOT NULL DEFAULT 0,
                    unstable_edge_ids TEXT,
                    quarantined       INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_entries_worker      ON entries(worker);
                CREATE INDEX IF NOT EXISTS idx_entries_group       ON entries(sync_group);
                CREATE INDEX IF NOT EXISTS idx_entries_sha         ON entries(sha256);
                CREATE INDEX IF NOT EXISTS idx_entries_build_trace ON entries(build_id, trace_hash);
                CREATE INDEX IF NOT EXISTS idx_entries_unstable    ON entries(unstable_edges) WHERE unstable_edges > 0;

                CREATE TABLE IF NOT EXISTS clusters (
                    id               INTEGER PRIMARY KEY AUTOINCREMENT,
                    signature        TEXT UNIQUE NOT NULL,
                    bucket           TEXT,
                    first_build_id   INTEGER REFERENCES builds(id),
                    last_build_id    INTEGER REFERENCES builds(id),
                    fixed_build_id   INTEGER REFERENCES builds(id),
                    first_seen_at    INTEGER NOT NULL,
                    last_seen_at     INTEGER NOT NULL,
                    count            INTEGER NOT NULL DEFAULT 0,
                    smallest_sha256  BLOB REFERENCES blobs(sha256),
                    smallest_len     INTEGER,
                    minimized_sha256 BLOB REFERENCES blobs(sha256),
                    status           TEXT NOT NULL DEFAULT 'open',
                    sample_output    TEXT
                );
                CREATE TABLE IF NOT EXISTS crashes (
                    id                INTEGER PRIMARY KEY AUTOINCREMENT,
                    sha256            BLOB NOT NULL REFERENCES blobs(sha256),
                    worker            TEXT NOT NULL,
                    fuzzer            TEXT NOT NULL,
                    sync_group        TEXT NOT NULL DEFAULT 'afl',
                    found_build_id    INTEGER REFERENCES builds(id),
                    verified_build_id INTEGER REFERENCES builds(id),
                    created_at        INTEGER NOT NULL,
                    cluster_id        INTEGER REFERENCES clusters(id),
                    triaged_at        INTEGER,
                    state             TEXT NOT NULL DEFAULT 'new',
                    exit_signal       INTEGER,
                    UNIQUE(sha256, fuzzer)
                );
                CREATE INDEX IF NOT EXISTS idx_crashes_state   ON crashes(state);
                CREATE INDEX IF NOT EXISTS idx_crashes_cluster ON crashes(cluster_id);

                CREATE TABLE IF NOT EXISTS worker_stats (
                    worker        TEXT PRIMARY KEY,
                    start_time    INTEGER NOT NULL DEFAULT 0,
                    map_size      INTEGER NOT NULL DEFAULT 0,
                    execs         INTEGER NOT NULL,
                    execs_per_sec REAL NOT NULL,
                    corpus_count  INTEGER NOT NULL,
                    edges         INTEGER NOT NULL,
                    crashes       INTEGER NOT NULL,
                    timeouts      INTEGER NOT NULL,
                    stability     REAL,
                    rss_kb        INTEGER NOT NULL DEFAULT 0,
                    updated_at    INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS stats_history (
                    ts            INTEGER NOT NULL,
                    worker        TEXT NOT NULL,
                    execs         INTEGER NOT NULL,
                    execs_per_sec REAL NOT NULL,
                    corpus_count  INTEGER NOT NULL,
                    edges         INTEGER NOT NULL,
                    crashes       INTEGER NOT NULL,
                    timeouts      INTEGER NOT NULL,
                    rss_kb        INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_stats_history_worker_ts ON stats_history(worker, ts);
                ",
            )
            .map_err(|e| format!("sqlite schema: {e}"))
    }

    pub fn register_build(
        &self,
        binary_sha256: &str,
        fuzzer: &str,
        fuzzkit_commit: Option<&str>,
        target_versions_json: &str,
    ) -> Result<i64, String> {
        self.conn
            .execute(
                "INSERT OR IGNORE INTO builds
                    (binary_sha256, fuzzer, fuzzkit_commit, target_versions, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    binary_sha256,
                    fuzzer,
                    fuzzkit_commit,
                    target_versions_json,
                    now_unix() as i64,
                ],
            )
            .map_err(|e| format!("sqlite insert build: {e}"))?;

        self.conn
            .query_row(
                "SELECT id FROM builds WHERE binary_sha256 = ?1",
                params![binary_sha256],
                |r| r.get::<_, i64>(0),
            )
            .map_err(|e| format!("sqlite select build id: {e}"))
    }

    pub fn register_build_from_target(
        &self,
        bin_dir: Option<&Path>,
        target_bin: &Path,
        fuzzer: &str,
    ) -> Result<i64, String> {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Some(bd) = bin_dir {
            candidates.push(bd.join("versions.json"));
        }
        if let Some(parent) = target_bin.parent() {
            let p = parent.join("versions.json");
            if !candidates.contains(&p) {
                candidates.push(p);
            }
        }

        let manifest: Option<serde_json::Value> = candidates.iter().find_map(|p| {
            let raw = fs::read_to_string(p).ok()?;
            serde_json::from_str::<serde_json::Value>(&raw).ok()
        });

        let hash_fallback = || -> String {
            let mut hasher = Sha256::new();
            if let Ok(bytes) = fs::read(target_bin) {
                hasher.update(&bytes);
            } else {
                hasher.update(fuzzer.as_bytes());
            }
            let digest: [u8; 32] = hasher.finalize().into();
            hex_prefix(&digest, 32)
        };

        if let Some(ref val) = manifest {
            let basename = target_bin.file_name().and_then(|n| n.to_str());
            let binary_sha256 = basename
                .and_then(|name| {
                    val.get("binaries")
                        .and_then(|b| b.get(name))
                        .and_then(|entry| entry.get("sha256"))
                        .and_then(|s| s.as_str())
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_string())
                })
                .unwrap_or_else(hash_fallback);

            let fuzzkit_commit = val
                .get("fuzzkit")
                .or_else(|| val.get("fuzz_repo"))
                .and_then(|f| f.get("git_commit"))
                .and_then(|c| c.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string());

            let mut target_obj = serde_json::Map::new();
            for key in ["prism", "prism_b", "ruby_parse_y", "container", "topology"] {
                if let Some(v) = val.get(key) {
                    if !v.is_null() {
                        target_obj.insert(key.to_string(), v.clone());
                    }
                }
            }
            let target_versions_json =
                serde_json::to_string(&serde_json::Value::Object(target_obj))
                    .unwrap_or_else(|_| "{}".to_string());

            self.register_build(
                &binary_sha256,
                fuzzer,
                fuzzkit_commit.as_deref(),
                &target_versions_json,
            )
        } else {
            let binary_sha256 = hash_fallback();
            self.register_build(&binary_sha256, fuzzer, None, "{}")
        }
    }

    pub fn insert_testcase(
        &self,
        worker: &str,
        fuzzer: &str,
        build_id: i64,
        sync_group: &str,
        data: &[u8],
        parent_id: Option<i64>,
        exec_us: Option<i64>,
        meta: Option<&PmMeta>,
    ) -> Result<[u8; 32], String> {
        let mut hasher = Sha256::new();
        hasher.update(data);
        let digest: [u8; 32] = hasher.finalize().into();

        let inserted = self
            .conn
            .execute(
                "INSERT OR IGNORE INTO blobs (sha256, len, data) VALUES (?1, ?2, ?3)",
                params![digest.as_slice(), data.len() as i64, data],
            )
            .map_err(|e| format!("sqlite insert blob: {e}"))?;

        // Skip redundant `entries` writes when another worker already persisted
        // this exact blob (eliminates 17x LLMP re-import write amplification).
        if inserted == 0 {
            return Ok(digest);
        }

        let (arm, node_type, node_idx) = match meta {
            Some(m) if m.valid != 0 => (
                Some(m.arm as i64),
                if m.has_node_type != 0 {
                    Some(m.node_type as i64)
                } else {
                    None
                },
                if m.has_node_type != 0 {
                    Some(m.node_idx as i64)
                } else {
                    None
                },
            ),
            _ => (None, None, None),
        };

        self.conn
            .execute(
                "INSERT INTO entries
                    (sha256, worker, fuzzer, build_id, sync_group, parent_id, created_at, exec_us, arm, node_type, node_idx)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    digest.as_slice(),
                    worker,
                    fuzzer,
                    build_id,
                    sync_group,
                    parent_id,
                    now_unix() as i64,
                    exec_us,
                    arm,
                    node_type,
                    node_idx,
                ],
            )
            .map_err(|e| format!("sqlite insert entry: {e}"))?;

        Ok(digest)
    }

    pub fn insert_crash(
        &self,
        worker: &str,
        fuzzer: &str,
        build_id: i64,
        sync_group: &str,
        data: &[u8],
        exit_signal: Option<i32>,
    ) -> Result<[u8; 32], String> {
        let mut hasher = Sha256::new();
        hasher.update(data);
        let digest: [u8; 32] = hasher.finalize().into();

        self.conn
            .execute(
                "INSERT OR IGNORE INTO blobs (sha256, len, data) VALUES (?1, ?2, ?3)",
                params![digest.as_slice(), data.len() as i64, data],
            )
            .map_err(|e| format!("sqlite insert crash blob: {e}"))?;

        self.conn
            .execute(
                "INSERT OR IGNORE INTO crashes
                    (sha256, worker, fuzzer, sync_group, found_build_id, created_at, state, exit_signal)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'new', ?7)",
                params![
                    digest.as_slice(),
                    worker,
                    fuzzer,
                    sync_group,
                    build_id,
                    now_unix() as i64,
                    exit_signal.map(|s| s as i64),
                ],
            )
            .map_err(|e| format!("sqlite insert crash: {e}"))?;

        Ok(digest)
    }

    pub fn record_calibration(
        &self,
        build_id: i64,
        sha256: &[u8; 32],
        data_len: usize,
        trace_hash: u64,
        unstable_edges: usize,
        unstable_edge_ids: &[usize],
        quarantined: bool,
    ) -> Result<CalibrationDedup, String> {
        let ids_json: Option<String> = if unstable_edge_ids.is_empty() {
            None
        } else {
            let capped = &unstable_edge_ids[..unstable_edge_ids.len().min(32)];
            serde_json::to_string(capped).ok()
        };

        self.conn
            .execute(
                "UPDATE entries
                 SET build_id = ?1,
                     trace_hash = ?2,
                     unstable_edges = ?3,
                     unstable_edge_ids = ?4,
                     quarantined = ?5
                 WHERE sha256 = ?6 AND (build_id IS NULL OR build_id = ?1)",
                params![
                    build_id,
                    trace_hash as i64,
                    unstable_edges as i64,
                    ids_json,
                    if quarantined { 1i64 } else { 0i64 },
                    sha256.as_slice(),
                ],
            )
            .map_err(|e| format!("sqlite record_calibration update: {e}"))?;

        if quarantined {
            return Ok(CalibrationDedup::Keep);
        }

        let mut stmt = self
            .conn
            .prepare(
                "SELECT b.len
                 FROM entries e
                 JOIN blobs b ON b.sha256 = e.sha256
                 WHERE e.build_id = ?1
                   AND e.trace_hash = ?2
                   AND e.sha256 != ?3
                   AND e.quarantined = 0",
            )
            .map_err(|e| format!("sqlite record_calibration prepare: {e}"))?;

        let existing_lens: Vec<i64> = stmt
            .query_map(
                params![build_id, trace_hash as i64, sha256.as_slice()],
                |r| r.get::<_, i64>(0),
            )
            .map_err(|e| format!("sqlite record_calibration query: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("sqlite record_calibration row: {e}"))?;

        if existing_lens.is_empty() {
            return Ok(CalibrationDedup::Keep);
        }

        if existing_lens.iter().any(|&len| len <= data_len as i64) {
            self.conn
                .execute(
                    "UPDATE entries
                     SET quarantined = 1
                     WHERE sha256 = ?1 AND build_id = ?2",
                    params![sha256.as_slice(), build_id],
                )
                .map_err(|e| format!("sqlite record_calibration quarantine dup: {e}"))?;
            Ok(CalibrationDedup::Duplicate)
        } else {
            self.conn
                .execute(
                    "UPDATE entries
                     SET quarantined = 1
                     WHERE build_id = ?1
                       AND trace_hash = ?2
                       AND sha256 != ?3
                       AND quarantined = 0",
                    params![build_id, trace_hash as i64, sha256.as_slice()],
                )
                .map_err(|e| format!("sqlite record_calibration quarantine longer: {e}"))?;
            Ok(CalibrationDedup::Keep)
        }
    }

    pub fn replace_trimmed_blob(
        &self,
        old_sha256: &[u8; 32],
        new_data: &[u8],
        build_id: i64,
        trace_hash: u64,
    ) -> Result<[u8; 32], String> {
        let mut hasher = Sha256::new();
        hasher.update(new_data);
        let new_sha256: [u8; 32] = hasher.finalize().into();

        self.conn
            .execute(
                "INSERT OR IGNORE INTO blobs (sha256, len, data) VALUES (?1, ?2, ?3)",
                params![new_sha256.as_slice(), new_data.len() as i64, new_data],
            )
            .map_err(|e| format!("sqlite insert trimmed blob: {e}"))?;

        self.conn
            .execute(
                "UPDATE entries
                 SET sha256 = ?1, trace_hash = ?2
                 WHERE sha256 = ?3 AND build_id = ?4",
                params![
                    new_sha256.as_slice(),
                    trace_hash as i64,
                    old_sha256.as_slice(),
                    build_id,
                ],
            )
            .map_err(|e| format!("sqlite update trimmed entry: {e}"))?;

        Ok(new_sha256)
    }

    pub fn upsert_worker_stats(&self, s: &WorkerStatsSnapshot, record_history: bool) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO worker_stats
                    (worker, start_time, map_size, execs, execs_per_sec, corpus_count, edges, crashes, timeouts, stability, rss_kb, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                 ON CONFLICT(worker) DO UPDATE SET
                    start_time = excluded.start_time,
                    map_size = excluded.map_size,
                    execs = excluded.execs,
                    execs_per_sec = excluded.execs_per_sec,
                    corpus_count = excluded.corpus_count,
                    edges = excluded.edges,
                    crashes = excluded.crashes,
                    timeouts = excluded.timeouts,
                    stability = excluded.stability,
                    rss_kb = excluded.rss_kb,
                    updated_at = excluded.updated_at",
                params![
                    s.worker_id,
                    s.start_time as i64,
                    s.map_size as i64,
                    s.execs_done as i64,
                    s.execs_per_sec,
                    s.corpus_count as i64,
                    s.edges_found as i64,
                    s.saved_crashes as i64,
                    s.saved_hangs as i64,
                    s.stability,
                    s.rss_kb as i64,
                    s.last_update as i64,
                ],
            )
            .map_err(|e| format!("sqlite upsert worker_stats: {e}"))?;
        if record_history {
            self.conn
                .execute(
                    "INSERT INTO stats_history
                        (ts, worker, execs, execs_per_sec, corpus_count, edges, crashes, timeouts, rss_kb)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    params![
                        s.last_update as i64,
                        s.worker_id,
                        s.execs_done as i64,
                        s.execs_per_sec,
                        s.corpus_count as i64,
                        s.edges_found as i64,
                        s.saved_crashes as i64,
                        s.saved_hangs as i64,
                        s.rss_kb as i64,
                    ],
                )
                .map_err(|e| format!("sqlite insert stats_history: {e}"))?;
        }
        Ok(())
    }

    pub fn load_unique_blobs_for_groups(
        &self,
        groups: &[String],
        max_len: Option<usize>,
    ) -> Result<Vec<Vec<u8>>, String> {
        if groups.is_empty() {
            return self.load_unique_blobs(max_len);
        }
        let ph = vec!["?"; groups.len()].join(",");
        let limit_clause = if max_len.is_some() { "AND b.len <= ?" } else { "" };
        let sql = format!(
            "SELECT DISTINCT b.rowid, b.data
             FROM blobs b
             JOIN entries e ON e.sha256 = b.sha256
             WHERE e.quarantined = 0 AND e.sync_group IN ({ph}) {limit_clause}
             ORDER BY b.rowid ASC"
        );
        let mut stmt = self.conn.prepare(&sql).map_err(|e| format!("sqlite prepare: {e}"))?;
        let mut dyn_params: Vec<rusqlite::types::Value> = groups
            .iter()
            .map(|g| rusqlite::types::Value::Text(g.clone()))
            .collect();
        if let Some(limit) = max_len {
            dyn_params.push(rusqlite::types::Value::Integer(limit as i64));
        }
        let rows = stmt
            .query_map(rusqlite::params_from_iter(dyn_params), |r| r.get::<_, Vec<u8>>(1))
            .map_err(|e| format!("sqlite query: {e}"))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| format!("sqlite row: {e}"))?);
        }
        Ok(out)
    }

    pub fn load_unique_blobs(&self, max_len: Option<usize>) -> Result<Vec<Vec<u8>>, String> {
        let sql = match max_len {
            Some(_) => "SELECT DISTINCT b.rowid, b.data FROM blobs b JOIN entries e ON e.sha256 = b.sha256 WHERE b.len <= ?1 AND e.quarantined = 0 ORDER BY b.rowid ASC",
            None => "SELECT DISTINCT b.rowid, b.data FROM blobs b JOIN entries e ON e.sha256 = b.sha256 WHERE e.quarantined = 0 ORDER BY b.rowid ASC",
        };
        let mut stmt = self.conn.prepare(sql).map_err(|e| format!("sqlite prepare: {e}"))?;
        let mut out = Vec::new();
        if let Some(limit) = max_len {
            let rows = stmt
                .query_map(params![limit as i64], |r| r.get::<_, Vec<u8>>(1))
                .map_err(|e| format!("sqlite query: {e}"))?;
            for r in rows {
                out.push(r.map_err(|e| format!("sqlite row: {e}"))?);
            }
        } else {
            let rows = stmt
                .query_map([], |r| r.get::<_, Vec<u8>>(1))
                .map_err(|e| format!("sqlite query: {e}"))?;
            for r in rows {
                out.push(r.map_err(|e| format!("sqlite row: {e}"))?);
            }
        }
        Ok(out)
    }

    pub fn export_blobs(&self, out_dir: &Path, strip_header: usize, include_crashes: bool) -> Result<usize, String> {
        fs::create_dir_all(out_dir)
            .map_err(|e| format!("mkdir {}: {e}", out_dir.display()))?;
        let sql = if include_crashes {
            "SELECT b.rowid, b.sha256, b.data FROM blobs b JOIN entries e ON e.sha256 = b.sha256 WHERE e.quarantined = 0
             UNION
             SELECT b.rowid, b.sha256, b.data FROM blobs b JOIN crashes c ON c.sha256 = b.sha256
             ORDER BY 1 ASC"
        } else {
            "SELECT DISTINCT b.rowid, b.sha256, b.data FROM blobs b JOIN entries e ON e.sha256 = b.sha256 WHERE e.quarantined = 0 ORDER BY b.rowid ASC"
        };
        let mut stmt = self.conn.prepare(sql).map_err(|e| format!("sqlite prepare: {e}"))?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?)))
            .map_err(|e| format!("sqlite query: {e}"))?;
        let mut count = 0usize;
        for row in rows {
            let (sha, data) = row.map_err(|e| format!("sqlite row: {e}"))?;
            let payload = if strip_header > 0 && data.len() > strip_header {
                &data[strip_header..]
            } else {
                &data[..]
            };
            let hex_name = hex_prefix(&sha, 16);
            let path = out_dir.join(format!("id:{count:06},{hex_name}"));
            fs::write(&path, payload)
                .map_err(|e| format!("write {}: {e}", path.display()))?;
            count += 1;
        }
        Ok(count)
    }
}

pub fn hex_prefix(bytes: &[u8], n_bytes: usize) -> String {
    let take = n_bytes.min(bytes.len());
    let mut s = String::with_capacity(take * 2);
    for b in &bytes[..take] {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// In-memory LibAFL Corpus that persists every newly added testcase into the shared
/// SQLite WAL database (content-addressed by SHA-256). Reads stay 100% in RAM.
#[derive(Debug, Serialize, Deserialize)]
pub struct SqliteInMemoryCorpus {
    inner: InMemoryCorpus<BytesInput>,
    db_path: PathBuf,
    worker_id: String,
    fuzzer_id: String,
    build_id: i64,
    sync_group: String,
    is_crashes: bool,
    #[serde(skip)]
    store: Option<SqliteStore>,
    #[serde(skip)]
    seen_hashes: HashSet<[u8; 32]>,
}

impl SqliteInMemoryCorpus {
    pub fn new(
        db_path: PathBuf,
        worker_id: String,
        fuzzer_id: String,
        build_id: i64,
        sync_group: String,
        is_crashes: bool,
    ) -> Result<Self, String> {
        let store = SqliteStore::open(&db_path)?;
        Ok(Self {
            inner: InMemoryCorpus::new(),
            db_path,
            worker_id,
            fuzzer_id,
            build_id,
            sync_group,
            is_crashes,
            store: Some(store),
            seen_hashes: HashSet::new(),
        })
    }

    fn ensure_store(&mut self) -> Result<&SqliteStore, Error> {
        if self.store.is_none() {
            let s = SqliteStore::open(&self.db_path).map_err(Error::unknown)?;
            self.store = Some(s);
        }
        Ok(self.store.as_ref().unwrap())
    }

    fn persist(&mut self, testcase: &Testcase<BytesInput>) -> Result<(), Error> {
        let bytes = match testcase.input() {
            Some(inp) => inp.target_bytes().as_slice().to_vec(),
            None => return Ok(()),
        };
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let digest: [u8; 32] = hasher.finalize().into();
        if !self.is_crashes && !self.seen_hashes.insert(digest) {
            return Ok(());
        }

        let parent_id = testcase.parent_id().map(|id| usize::from(id) as i64);
        let exec_us = testcase.exec_time().map(|d| d.as_micros() as i64);
        let meta = testcase.metadata::<PmMeta>().ok().cloned();

        let worker_id = self.worker_id.clone();
        let fuzzer_id = self.fuzzer_id.clone();
        let build_id = self.build_id;
        let sync_group = self.sync_group.clone();
        let is_crash = self.is_crashes;
        let store = self.ensure_store()?;
        if is_crash {
            let _ = store.insert_crash(&worker_id, &fuzzer_id, build_id, &sync_group, &bytes, None);
        } else {
            let _ = store.insert_testcase(
                &worker_id,
                &fuzzer_id,
                build_id,
                &sync_group,
                &bytes,
                parent_id,
                exec_us,
                meta.as_ref(),
            );
        }
        Ok(())
    }
}

impl Corpus<BytesInput> for SqliteInMemoryCorpus {
    fn count(&self) -> usize {
        self.inner.count()
    }

    fn count_disabled(&self) -> usize {
        self.inner.count_disabled()
    }

    fn count_all(&self) -> usize {
        self.inner.count_all()
    }

    fn add(&mut self, testcase: Testcase<BytesInput>) -> Result<CorpusId, Error> {
        let _ = self.persist(&testcase);
        self.inner.add(testcase)
    }

    fn add_disabled(&mut self, testcase: Testcase<BytesInput>) -> Result<CorpusId, Error> {
        self.inner.add_disabled(testcase)
    }

    fn replace(&mut self, id: CorpusId, testcase: Testcase<BytesInput>) -> Result<Testcase<BytesInput>, Error> {
        let _ = self.persist(&testcase);
        self.inner.replace(id, testcase)
    }

    fn remove(&mut self, id: CorpusId) -> Result<Testcase<BytesInput>, Error> {
        self.inner.remove(id)
    }

    fn get(&self, id: CorpusId) -> Result<&std::cell::RefCell<Testcase<BytesInput>>, Error> {
        self.inner.get(id)
    }

    fn get_from_all(&self, id: CorpusId) -> Result<&std::cell::RefCell<Testcase<BytesInput>>, Error> {
        self.inner.get_from_all(id)
    }

    fn current(&self) -> &Option<CorpusId> {
        self.inner.current()
    }

    fn current_mut(&mut self) -> &mut Option<CorpusId> {
        self.inner.current_mut()
    }

    fn next(&self, id: CorpusId) -> Option<CorpusId> {
        self.inner.next(id)
    }

    fn peek_free_id(&self) -> CorpusId {
        self.inner.peek_free_id()
    }

    fn prev(&self, id: CorpusId) -> Option<CorpusId> {
        self.inner.prev(id)
    }

    fn first(&self) -> Option<CorpusId> {
        self.inner.first()
    }

    fn last(&self) -> Option<CorpusId> {
        self.inner.last()
    }

    fn nth(&self, nth: usize) -> CorpusId {
        self.inner.nth(nth)
    }

    fn nth_from_all(&self, nth: usize) -> CorpusId {
        self.inner.nth_from_all(nth)
    }

    fn load_input_into(&self, testcase: &mut Testcase<BytesInput>) -> Result<(), Error> {
        self.inner.load_input_into(testcase)
    }

    fn store_input_from(&self, testcase: &Testcase<BytesInput>) -> Result<(), Error> {
        self.inner.store_input_from(testcase)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_test_dir(tag: &str) -> PathBuf {
        let ts = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        std::env::temp_dir().join(format!("fuzzkit_libafl_{tag}_{ts}"))
    }

    #[test]
    fn register_build_idempotent_and_from_target() {
        let tmp = temp_test_dir("reg_build");
        let db = tmp.join("corpus.db");
        let store = SqliteStore::open(&db).unwrap();

        let id1 = store
            .register_build("aaaa1111", "f_prism", Some("deadbeef"), r#"{"prism":"1.0"}"#)
            .unwrap();
        let id2 = store
            .register_build("aaaa1111", "f_prism", Some("deadbeef"), r#"{"prism":"1.0"}"#)
            .unwrap();
        let id3 = store
            .register_build("bbbb2222", "f_prism", Some("cafebabe"), r#"{"prism":"1.1"}"#)
            .unwrap();
        assert_eq!(id1, id2);
        assert_ne!(id1, id3);

        // From versions.json in bin_dir
        let bin_dir = tmp.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let target_bin = bin_dir.join("fuzz_prism");
        fs::write(&target_bin, b"ELF_FAKE_BIN").unwrap();
        fs::write(
            bin_dir.join("versions.json"),
            r#"{
                "fuzzkit": { "git_commit": "abc123456" },
                "prism": { "version": "1.2.3", "git_commit": "fedcba987" },
                "ruby_parse_y": { "version": "3.4.0" },
                "binaries": {
                    "fuzz_prism": { "sha256": "cccc3333" }
                }
            }"#,
        )
        .unwrap();

        let id_manifest = store
            .register_build_from_target(Some(&bin_dir), &target_bin, "f_prism")
            .unwrap();
        let (sha, commit, tv): (String, Option<String>, String) = store
            .conn
            .query_row(
                "SELECT binary_sha256, fuzzkit_commit, target_versions FROM builds WHERE id = ?1",
                params![id_manifest],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(sha, "cccc3333");
        assert_eq!(commit.as_deref(), Some("abc123456"));
        let tv_val: serde_json::Value = serde_json::from_str(&tv).unwrap();
        assert_eq!(tv_val["prism"]["version"], "1.2.3");
        assert_eq!(tv_val["ruby_parse_y"]["version"], "3.4.0");

        // Fallback when no versions.json exists (hashes target_bin)
        let other_dir = tmp.join("other_bin");
        fs::create_dir_all(&other_dir).unwrap();
        let other_bin = other_dir.join("fuzz_other");
        fs::write(&other_bin, b"OTHER_BIN_CONTENT").unwrap();
        let id_fallback = store
            .register_build_from_target(Some(&other_dir), &other_bin, "f_other")
            .unwrap();
        let (fb_sha, fb_commit, fb_tv): (String, Option<String>, String) = store
            .conn
            .query_row(
                "SELECT binary_sha256, fuzzkit_commit, target_versions FROM builds WHERE id = ?1",
                params![id_fallback],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(fb_sha.len(), 64);
        assert_eq!(fb_commit, None);
        assert_eq!(fb_tv, "{}");

        // Fallback when target_bin is unreadable (hashes fuzzer name)
        let missing_bin = other_dir.join("nonexistent");
        let id_missing = store
            .register_build_from_target(Some(&other_dir), &missing_bin, "f_missing")
            .unwrap();
        assert_ne!(id_missing, id_fallback);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn insert_crash_dedups_by_sha_and_fuzzer() {
        let tmp = temp_test_dir("crash_dedup");
        let db = tmp.join("corpus.db");
        let store = SqliteStore::open(&db).unwrap();
        let b1 = store.register_build("sha_b1", "f0", None, "{}").unwrap();
        let b2 = store.register_build("sha_b2", "f1", None, "{}").unwrap();

        let payload = b"\x00\x00\x00\x00crash_input\n";
        let sha1 = store.insert_crash("w0", "f0", b1, "afl", payload, Some(11)).unwrap();
        // Duplicate (sha256, f0) ignored
        let sha2 = store.insert_crash("w1", "f0", b1, "afl", payload, Some(6)).unwrap();
        // Same sha256 on different fuzzer f1 inserted
        let sha3 = store.insert_crash("w2", "f1", b2, "afl", payload, None).unwrap();
        assert_eq!(sha1, sha2);
        assert_eq!(sha1, sha3);

        let count: i64 = store
            .conn
            .query_row("SELECT COUNT(*) FROM crashes", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 2);

        let (state, found_build_id, sig): (String, i64, Option<i64>) = store
            .conn
            .query_row(
                "SELECT state, found_build_id, exit_signal FROM crashes WHERE fuzzer = 'f0'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(state, "new");
        assert_eq!(found_build_id, b1);
        assert_eq!(sig, Some(11));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn deduplicates_blobs_and_exports() {
        let tmp = temp_test_dir("dedup_export");
        let db = tmp.join("corpus.db");
        let store = SqliteStore::open(&db).unwrap();
        let b0 = store.register_build("sha_b0", "f0", None, "{}").unwrap();

        let meta = PmMeta {
            valid: 1,
            has_node_type: 1,
            arm: 3,
            _pad: 0,
            node_type: 42,
            _pad2: 0,
            node_idx: 7,
        };
        store.insert_testcase("w0", "f0", b0, "afl", b"\x00\x00\x00\x00x = 1\n", None, Some(120), Some(&meta)).unwrap();
        store.insert_testcase("w1", "f0", b0, "afl", b"\x00\x00\x00\x00x = 1\n", None, Some(95), None).unwrap();
        store.insert_testcase("w0", "f0", b0, "afl-large", b"\x00\x00\x00\x00y = 2\n", Some(1), Some(200), None).unwrap();
        store.insert_crash("w0", "f0", b0, "afl", b"\x00\x00\x00\x00crash\n", Some(6)).unwrap();

        let blobs = store.load_unique_blobs(None).unwrap();
        assert_eq!(blobs.len(), 2);
        let grp = store.load_unique_blobs_for_groups(&["afl".to_string()], None).unwrap();
        assert_eq!(grp.len(), 1);

        let exp_no_crashes = tmp.join("export_no_crashes");
        let n_no = store.export_blobs(&exp_no_crashes, 4, false).unwrap();
        assert_eq!(n_no, 2);

        let exp_with_crashes = tmp.join("export_with_crashes");
        let n_with = store.export_blobs(&exp_with_crashes, 4, true).unwrap();
        assert_eq!(n_with, 3);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn record_calibration_dedup_and_shorter_replaces_longer() {
        let tmp = temp_test_dir("cal_dedup");
        let db = tmp.join("corpus.db");
        let store = SqliteStore::open(&db).unwrap();
        let b_ruby = store.register_build("sha_ruby_v1", "f_ruby", None, "{}").unwrap();

        let a = b"medium_input_12345";
        let b_longer = b"much_longer_input_1234567890";
        let c_shorter = b"short";

        let sha_a = store.insert_testcase("w0", "f_ruby", b_ruby, "afl", a, None, None, None).unwrap();
        let sha_b = store.insert_testcase("w0", "f_ruby", b_ruby, "afl", b_longer, None, None, None).unwrap();
        let sha_c = store.insert_testcase("w0", "f_ruby", b_ruby, "afl", c_shorter, None, None, None).unwrap();

        let hash = 0x1234_5678_9abc_def0u64;
        assert_eq!(
            store.record_calibration(b_ruby, &sha_a, a.len(), hash, 0, &[], false).unwrap(),
            CalibrationDedup::Keep
        );
        // Longer duplicate -> Duplicate (quarantined)
        assert_eq!(
            store.record_calibration(b_ruby, &sha_b, b_longer.len(), hash, 0, &[], false).unwrap(),
            CalibrationDedup::Duplicate
        );
        // Shorter duplicate -> Keep, and quarantines older longer entry `a`
        assert_eq!(
            store.record_calibration(b_ruby, &sha_c, c_shorter.len(), hash, 0, &[], false).unwrap(),
            CalibrationDedup::Keep
        );

        let blobs = store.load_unique_blobs(None).unwrap();
        assert_eq!(blobs, vec![c_shorter.to_vec()]);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn record_calibration_different_builds_do_not_collide() {
        let tmp = temp_test_dir("cal_builds");
        let db = tmp.join("corpus.db");
        let store = SqliteStore::open(&db).unwrap();
        let build_a = store.register_build("sha_build_a", "f_parser", None, "{}").unwrap();
        let build_b = store.register_build("sha_build_b", "f_parser", None, "{}").unwrap();

        let a = b"input_for_build_a";
        let b = b"longer_input_for_build_b_12345";

        let sha_a = store.insert_testcase("w0", "f_parser", build_a, "afl", a, None, None, None).unwrap();
        let sha_b = store.insert_testcase("w1", "f_parser", build_b, "afl", b, None, None, None).unwrap();

        let same_hash = 0xdead_beef_cafe_babeu64;
        assert_eq!(
            store.record_calibration(build_a, &sha_a, a.len(), same_hash, 0, &[], false).unwrap(),
            CalibrationDedup::Keep
        );
        assert_eq!(
            store.record_calibration(build_b, &sha_b, b.len(), same_hash, 0, &[], false).unwrap(),
            CalibrationDedup::Keep
        );

        let blobs = store.load_unique_blobs(None).unwrap();
        assert_eq!(blobs.len(), 2);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn quarantined_entries_excluded_from_load_and_export() {
        let tmp = temp_test_dir("quarantine");
        let db = tmp.join("corpus.db");
        let store = SqliteStore::open(&db).unwrap();
        let b0 = store.register_build("sha_q", "f0", None, "{}").unwrap();

        let good = b"good_input";
        let noisy = b"noisy_input";

        let sha_good = store.insert_testcase("w0", "f0", b0, "afl", good, None, None, None).unwrap();
        let sha_noisy = store.insert_testcase("w0", "f0", b0, "afl", noisy, None, None, None).unwrap();

        store.record_calibration(b0, &sha_good, good.len(), 111, 0, &[], false).unwrap();
        store.record_calibration(b0, &sha_noisy, noisy.len(), 222, 10, &[1, 2, 3, 4], true).unwrap();

        let blobs = store.load_unique_blobs(None).unwrap();
        assert_eq!(blobs, vec![good.to_vec()]);
        let grp = store.load_unique_blobs_for_groups(&["afl".to_string()], None).unwrap();
        assert_eq!(grp, vec![good.to_vec()]);

        let exp = tmp.join("export");
        let n = store.export_blobs(&exp, 0, false).unwrap();
        assert_eq!(n, 1);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn replace_trimmed_blob_updates_entry_and_load() {
        let tmp = temp_test_dir("trim_replace");
        let db = tmp.join("corpus.db");
        let store = SqliteStore::open(&db).unwrap();
        let b0 = store.register_build("sha_trim", "f0", None, "{}").unwrap();

        let orig = b"0000hello_world_with_extra_padding";
        let trimmed = b"0000hello";

        let old_sha = store.insert_testcase("w0", "f0", b0, "afl", orig, None, None, None).unwrap();
        store.record_calibration(b0, &old_sha, orig.len(), 999, 0, &[], false).unwrap();

        let new_sha = store.replace_trimmed_blob(&old_sha, trimmed, b0, 999).unwrap();
        assert_ne!(old_sha, new_sha);

        let blobs = store.load_unique_blobs(None).unwrap();
        assert_eq!(blobs, vec![trimmed.to_vec()]);

        let _ = fs::remove_dir_all(&tmp);
    }
}
