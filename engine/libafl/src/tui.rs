use crate::stats::now_unix;
use crossterm::{
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::{Backend, CrosstermBackend},
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Cell, Paragraph, Row, Sparkline, Table, TableState, Tabs, Wrap},
    Frame, Terminal,
};
use rusqlite::{Connection, OpenFlags};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const MAX_SPARKLINE_POINTS: usize = 80;
const MAX_LOG_LINES: usize = 200;
const PREVIEW_MAX_BYTES: usize = 512;
const UNSTABLE_TABLE_PREVIEW_BYTES: usize = 64;
const UNSTABLE_DETAIL_PREVIEW_BYTES: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TabKind {
    Fleet,
    Clusters,
    Stability,
    Builds,
    Logs,
}

impl TabKind {
    fn index(self) -> usize {
        match self {
            TabKind::Fleet => 0,
            TabKind::Clusters => 1,
            TabKind::Stability => 2,
            TabKind::Builds => 3,
            TabKind::Logs => 4,
        }
    }

    fn next(self) -> Self {
        match self {
            TabKind::Fleet => TabKind::Clusters,
            TabKind::Clusters => TabKind::Stability,
            TabKind::Stability => TabKind::Builds,
            TabKind::Builds => TabKind::Logs,
            TabKind::Logs => TabKind::Fleet,
        }
    }

    fn prev(self) -> Self {
        match self {
            TabKind::Fleet => TabKind::Logs,
            TabKind::Clusters => TabKind::Fleet,
            TabKind::Stability => TabKind::Clusters,
            TabKind::Builds => TabKind::Stability,
            TabKind::Logs => TabKind::Builds,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerSort {
    Worker,
    ExecsPerSec,
    Edges,
    Corpus,
    Crashes,
    Rss,
    Stability,
}

impl WorkerSort {
    fn next(self) -> Self {
        match self {
            WorkerSort::Worker => WorkerSort::ExecsPerSec,
            WorkerSort::ExecsPerSec => WorkerSort::Edges,
            WorkerSort::Edges => WorkerSort::Corpus,
            WorkerSort::Corpus => WorkerSort::Crashes,
            WorkerSort::Crashes => WorkerSort::Rss,
            WorkerSort::Rss => WorkerSort::Stability,
            WorkerSort::Stability => WorkerSort::Worker,
        }
    }

    fn label(self) -> &'static str {
        match self {
            WorkerSort::Worker => "Worker",
            WorkerSort::ExecsPerSec => "Exec/s",
            WorkerSort::Edges => "Edges",
            WorkerSort::Corpus => "Corpus",
            WorkerSort::Crashes => "Crashes",
            WorkerSort::Rss => "RSS",
            WorkerSort::Stability => "Stability",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogSource {
    Libafl,
    LiveTriage,
}

impl LogSource {
    fn toggle(self) -> Self {
        match self {
            LogSource::Libafl => LogSource::LiveTriage,
            LogSource::LiveTriage => LogSource::Libafl,
        }
    }

    fn filename(self) -> &'static str {
        match self {
            LogSource::Libafl => "libafl.log",
            LogSource::LiveTriage => "live_triage.log",
        }
    }
}

#[derive(Debug, Clone)]
pub struct WorkerRow {
    pub worker: String,
    pub start_time: u64,
    pub map_size: usize,
    pub execs: u64,
    pub execs_per_sec: f64,
    pub corpus_count: u64,
    pub edges: u64,
    pub crashes: u64,
    pub timeouts: u64,
    pub stability: Option<f64>,
    pub rss_kb: u64,
    pub updated_at: u64,
    pub unstable_cnt: u64,
    pub quarantined_cnt: u64,
    pub fuzzer: String,
    pub build_id: Option<i64>,
}

impl WorkerRow {
    pub fn is_alive(&self, now: u64) -> bool {
        self.updated_at > 0 && now.saturating_sub(self.updated_at) <= 60
    }

    pub fn bitmap_pct(&self) -> Option<f64> {
        if self.map_size > 0 {
            Some((self.edges as f64 / self.map_size as f64) * 100.0)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClusterRow {
    pub id: i64,
    pub signature: String,
    pub bucket: Option<String>,
    pub status: String,
    pub count: i64,
    pub smallest_len: Option<i64>,
    pub first_build_id: Option<i64>,
    pub last_build_id: Option<i64>,
    pub fixed_build_id: Option<i64>,
    pub first_seen_at: i64,
    pub last_seen_at: i64,
    pub sample_output: Option<String>,
    pub smallest_preview: String,
}

#[derive(Debug, Clone)]
pub struct CrashRow {
    pub id: i64,
    pub worker: String,
    pub fuzzer: String,
    pub len: i64,
    pub state: String,
    pub exit_signal: Option<i64>,
    pub found_build_id: Option<i64>,
    pub verified_build_id: Option<i64>,
    pub preview: String,
}

#[derive(Debug, Clone)]
pub struct UnstableRow {
    pub id: i64,
    pub worker: String,
    pub fuzzer: String,
    pub build_id: Option<i64>,
    pub unstable_edges: i64,
    pub unstable_edge_ids: Option<String>,
    pub quarantined: bool,
    pub trace_hash: Option<i64>,
    pub len: i64,
    pub preview: String,
    pub detail_preview: String,
}

#[derive(Debug, Clone)]
pub struct BuildRow {
    pub id: i64,
    pub fuzzer: String,
    pub binary_sha256: String,
    pub fuzzkit_commit: Option<String>,
    pub target_versions: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Default)]
pub struct TuiSnapshot {
    pub db_ready: bool,
    pub last_error: Option<String>,
    pub loaded_at: u64,
    pub workers: Vec<WorkerRow>,
    pub history_eps: Vec<u64>,
    pub history_edges: Vec<u64>,
    pub history_rss: Vec<u64>,
    pub worker_history: HashMap<String, Vec<u64>>,
    pub unique_blobs: usize,
    pub total_entries: usize,
    pub total_crashes_db: usize,
    pub clusters: Vec<ClusterRow>,
    pub cluster_crashes: HashMap<i64, Vec<CrashRow>>,
    pub unstable_entries: Vec<UnstableRow>,
    pub builds: Vec<BuildRow>,
    pub logs: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotSummary {
    pub db_ready: bool,
    pub workers_alive: usize,
    pub workers_total: usize,
    pub uptime_sec: u64,
    pub total_execs: u64,
    pub fleet_eps: f64,
    pub max_edges: u64,
    pub unique_blobs: usize,
    pub open_clusters: usize,
    pub fixed_clusters: usize,
    pub total_crashes: usize,
    pub total_rss_kb: u64,
}

pub fn summarize_snapshot(snap: &TuiSnapshot) -> SnapshotSummary {
    let now = snap.loaded_at;
    let workers_total = snap.workers.len();
    let workers_alive = snap.workers.iter().filter(|w| w.is_alive(now)).count();

    let min_start = snap
        .workers
        .iter()
        .filter(|w| w.start_time > 0)
        .map(|w| w.start_time)
        .min()
        .unwrap_or(0);
    let uptime_sec = if min_start > 0 && now >= min_start {
        now - min_start
    } else {
        0
    };

    let total_execs: u64 = snap.workers.iter().map(|w| w.execs).sum();
    let fleet_eps: f64 = snap
        .workers
        .iter()
        .filter(|w| w.is_alive(now))
        .map(|w| w.execs_per_sec)
        .sum();
    let max_edges: u64 = snap.workers.iter().map(|w| w.edges).max().unwrap_or(0);
    let open_clusters = snap.clusters.iter().filter(|c| c.status == "open").count();
    let fixed_clusters = snap.clusters.iter().filter(|c| c.status == "fixed").count();
    let total_rss_kb: u64 = snap.workers.iter().map(|w| w.rss_kb).sum();

    SnapshotSummary {
        db_ready: snap.db_ready,
        workers_alive,
        workers_total,
        uptime_sec,
        total_execs,
        fleet_eps,
        max_edges,
        unique_blobs: snap.unique_blobs,
        open_clusters,
        fixed_clusters,
        total_crashes: snap.total_crashes_db,
        total_rss_kb,
    }
}

pub struct TuiApp {
    pub db_path: PathBuf,
    pub logs_dir: Option<PathBuf>,
    pub title: String,
    pub refresh_ms: u64,
    pub active_tab: TabKind,
    pub snapshot: TuiSnapshot,

    // Fleet tab state
    pub worker_sort: WorkerSort,
    pub worker_state: TableState,
    pub show_worker_detail: bool,

    // Clusters tab state
    pub cluster_state: TableState,
    pub crash_state: TableState,
    pub cluster_drilled: bool,

    // Stability tab state
    pub unstable_state: TableState,
    pub show_unstable_detail: bool,
    pub unstable_preview_scroll: u16,

    // Builds tab state
    pub build_state: TableState,

    // Logs tab state
    pub log_source: LogSource,
    pub log_scroll: usize,
    pub log_follow: bool,

    pub should_quit: bool,
}

impl TuiApp {
    pub fn new(
        db_path: PathBuf,
        logs_dir: Option<PathBuf>,
        title: Option<String>,
        refresh_ms: u64,
    ) -> Self {
        Self {
            db_path,
            logs_dir,
            title: title.unwrap_or_else(|| "fuzzkit-libafl".to_string()),
            refresh_ms,
            active_tab: TabKind::Fleet,
            snapshot: TuiSnapshot::default(),
            worker_sort: WorkerSort::ExecsPerSec,
            worker_state: TableState::default(),
            show_worker_detail: false,
            cluster_state: TableState::default(),
            crash_state: TableState::default(),
            cluster_drilled: false,
            unstable_state: TableState::default(),
            show_unstable_detail: false,
            unstable_preview_scroll: 0,
            build_state: TableState::default(),
            log_source: LogSource::Libafl,
            log_scroll: 0,
            log_follow: true,
            should_quit: false,
        }
    }

    pub fn refresh(&mut self) {
        let mut snap = load_snapshot(&self.db_path, self.logs_dir.as_deref(), self.log_source);
        sort_workers(&mut snap.workers, self.worker_sort);
        self.snapshot = snap;
        self.clamp_selections();
    }

    fn clamp_selections(&mut self) {
        clamp_table_state(&mut self.worker_state, self.snapshot.workers.len());
        clamp_table_state(&mut self.cluster_state, self.snapshot.clusters.len());
        clamp_table_state(&mut self.unstable_state, self.snapshot.unstable_entries.len());
        if self.snapshot.unstable_entries.is_empty() {
            self.show_unstable_detail = false;
            self.unstable_preview_scroll = 0;
        }
        clamp_table_state(&mut self.build_state, self.snapshot.builds.len());

        let crash_len = self.selected_cluster_crashes().len();
        if crash_len == 0 {
            self.cluster_drilled = false;
            self.crash_state.select(None);
        } else {
            clamp_table_state(&mut self.crash_state, crash_len);
        }

        if self.log_follow {
            self.log_scroll = self.snapshot.logs.len().saturating_sub(1);
        } else if !self.snapshot.logs.is_empty() {
            self.log_scroll = self.log_scroll.min(self.snapshot.logs.len() - 1);
        } else {
            self.log_scroll = 0;
        }
    }

    fn selected_worker(&self) -> Option<&WorkerRow> {
        let idx = self.worker_state.selected()?;
        self.snapshot.workers.get(idx)
    }

    fn selected_cluster(&self) -> Option<&ClusterRow> {
        let idx = self.cluster_state.selected()?;
        self.snapshot.clusters.get(idx)
    }

    fn selected_cluster_crashes(&self) -> &[CrashRow] {
        if let Some(c) = self.selected_cluster() {
            self.snapshot
                .cluster_crashes
                .get(&c.id)
                .map(|v| v.as_slice())
                .unwrap_or(&[])
        } else {
            &[]
        }
    }

    fn selected_unstable(&self) -> Option<&UnstableRow> {
        let idx = self.unstable_state.selected()?;
        self.snapshot.unstable_entries.get(idx)
    }

    fn selected_build(&self) -> Option<&BuildRow> {
        let idx = self.build_state.selected()?;
        self.snapshot.builds.get(idx)
    }

    pub fn handle_key(&mut self, key: KeyEvent) {
        if key.kind != KeyEventKind::Press {
            return;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return;
        }

        match key.code {
            KeyCode::Char('q') => {
                self.should_quit = true;
            }
            KeyCode::Char('1') => self.active_tab = TabKind::Fleet,
            KeyCode::Char('2') => self.active_tab = TabKind::Clusters,
            KeyCode::Char('3') => self.active_tab = TabKind::Stability,
            KeyCode::Char('4') => self.active_tab = TabKind::Builds,
            KeyCode::Char('5') => self.active_tab = TabKind::Logs,
            KeyCode::Tab => self.active_tab = self.active_tab.next(),
            KeyCode::BackTab => self.active_tab = self.active_tab.prev(),
            KeyCode::Char('r') => self.refresh(),
            _ => match self.active_tab {
                TabKind::Fleet => self.handle_fleet_key(key.code),
                TabKind::Clusters => self.handle_clusters_key(key.code),
                TabKind::Stability => self.handle_stability_key(key.code),
                TabKind::Builds => self.handle_builds_key(key.code),
                TabKind::Logs => self.handle_logs_key(key.code),
            },
        }
    }

    fn handle_fleet_key(&mut self, code: KeyCode) {
        let n = self.snapshot.workers.len();
        match code {
            KeyCode::Char('j') | KeyCode::Down => move_selection(&mut self.worker_state, n, 1),
            KeyCode::Char('k') | KeyCode::Up => move_selection(&mut self.worker_state, n, -1),
            KeyCode::PageDown => move_selection(&mut self.worker_state, n, 10),
            KeyCode::PageUp => move_selection(&mut self.worker_state, n, -10),
            KeyCode::Char('s') => {
                self.worker_sort = self.worker_sort.next();
                sort_workers(&mut self.snapshot.workers, self.worker_sort);
                self.clamp_selections();
            }
            KeyCode::Enter => {
                if !self.snapshot.workers.is_empty() {
                    self.show_worker_detail = !self.show_worker_detail;
                }
            }
            KeyCode::Esc => {
                self.show_worker_detail = false;
            }
            _ => {}
        }
    }

    fn handle_clusters_key(&mut self, code: KeyCode) {
        if self.cluster_drilled {
            let n = self.selected_cluster_crashes().len();
            match code {
                KeyCode::Esc => {
                    self.cluster_drilled = false;
                }
                KeyCode::Char('j') | KeyCode::Down => move_selection(&mut self.crash_state, n, 1),
                KeyCode::Char('k') | KeyCode::Up => move_selection(&mut self.crash_state, n, -1),
                KeyCode::PageDown => move_selection(&mut self.crash_state, n, 10),
                KeyCode::PageUp => move_selection(&mut self.crash_state, n, -10),
                _ => {}
            }
        } else {
            let n = self.snapshot.clusters.len();
            match code {
                KeyCode::Char('j') | KeyCode::Down => {
                    move_selection(&mut self.cluster_state, n, 1);
                    self.crash_state.select(if self.selected_cluster_crashes().is_empty() {
                        None
                    } else {
                        Some(0)
                    });
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    move_selection(&mut self.cluster_state, n, -1);
                    self.crash_state.select(if self.selected_cluster_crashes().is_empty() {
                        None
                    } else {
                        Some(0)
                    });
                }
                KeyCode::PageDown => {
                    move_selection(&mut self.cluster_state, n, 10);
                    self.crash_state.select(if self.selected_cluster_crashes().is_empty() {
                        None
                    } else {
                        Some(0)
                    });
                }
                KeyCode::PageUp => {
                    move_selection(&mut self.cluster_state, n, -10);
                    self.crash_state.select(if self.selected_cluster_crashes().is_empty() {
                        None
                    } else {
                        Some(0)
                    });
                }
                KeyCode::Enter => {
                    if !self.selected_cluster_crashes().is_empty() {
                        self.cluster_drilled = true;
                        if self.crash_state.selected().is_none() {
                            self.crash_state.select(Some(0));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn handle_stability_key(&mut self, code: KeyCode) {
        let n = self.snapshot.unstable_entries.len();
        match code {
            KeyCode::Char('j') | KeyCode::Down => {
                move_selection(&mut self.unstable_state, n, 1);
                self.unstable_preview_scroll = 0;
            }
            KeyCode::Char('k') | KeyCode::Up => {
                move_selection(&mut self.unstable_state, n, -1);
                self.unstable_preview_scroll = 0;
            }
            KeyCode::PageDown => {
                if self.show_unstable_detail {
                    self.unstable_preview_scroll = self.unstable_preview_scroll.saturating_add(5);
                } else {
                    move_selection(&mut self.unstable_state, n, 10);
                }
            }
            KeyCode::PageUp => {
                if self.show_unstable_detail {
                    self.unstable_preview_scroll = self.unstable_preview_scroll.saturating_sub(5);
                } else {
                    move_selection(&mut self.unstable_state, n, -10);
                }
            }
            KeyCode::Char('J') => {
                if self.show_unstable_detail {
                    self.unstable_preview_scroll = self.unstable_preview_scroll.saturating_add(1);
                }
            }
            KeyCode::Char('K') => {
                if self.show_unstable_detail {
                    self.unstable_preview_scroll = self.unstable_preview_scroll.saturating_sub(1);
                }
            }
            KeyCode::Enter => {
                if !self.snapshot.unstable_entries.is_empty() {
                    self.show_unstable_detail = !self.show_unstable_detail;
                    self.unstable_preview_scroll = 0;
                }
            }
            KeyCode::Esc => {
                if self.show_unstable_detail {
                    self.show_unstable_detail = false;
                    self.unstable_preview_scroll = 0;
                }
            }
            _ => {}
        }
    }

    fn handle_builds_key(&mut self, code: KeyCode) {
        let n = self.snapshot.builds.len();
        match code {
            KeyCode::Char('j') | KeyCode::Down => move_selection(&mut self.build_state, n, 1),
            KeyCode::Char('k') | KeyCode::Up => move_selection(&mut self.build_state, n, -1),
            KeyCode::PageDown => move_selection(&mut self.build_state, n, 10),
            KeyCode::PageUp => move_selection(&mut self.build_state, n, -10),
            _ => {}
        }
    }

    fn handle_logs_key(&mut self, code: KeyCode) {
        let len = self.snapshot.logs.len();
        match code {
            KeyCode::Char('l') => {
                self.log_source = self.log_source.toggle();
                self.log_follow = true;
                self.snapshot.logs = read_tail_lines(self.logs_dir.as_deref(), self.log_source);
                self.log_scroll = self.snapshot.logs.len().saturating_sub(1);
            }
            KeyCode::Char('j') | KeyCode::Down => {
                if len > 0 {
                    self.log_scroll = (self.log_scroll + 1).min(len - 1);
                    self.log_follow = self.log_scroll + 1 >= len;
                }
            }
            KeyCode::Char('k') | KeyCode::Up => {
                self.log_scroll = self.log_scroll.saturating_sub(1);
                self.log_follow = false;
            }
            KeyCode::PageDown => {
                if len > 0 {
                    self.log_scroll = (self.log_scroll + 15).min(len - 1);
                    self.log_follow = self.log_scroll + 1 >= len;
                }
            }
            KeyCode::PageUp => {
                self.log_scroll = self.log_scroll.saturating_sub(15);
                self.log_follow = false;
            }
            KeyCode::Char('G') => {
                self.log_follow = true;
                self.log_scroll = len.saturating_sub(1);
            }
            _ => {}
        }
    }
}

fn clamp_table_state(state: &mut TableState, len: usize) {
    if len == 0 {
        state.select(None);
    } else {
        let cur = state.selected().unwrap_or(0);
        state.select(Some(cur.min(len - 1)));
    }
}

fn move_selection(state: &mut TableState, len: usize, delta: isize) {
    if len == 0 {
        state.select(None);
        return;
    }
    let cur = state.selected().unwrap_or(0) as isize;
    let next = (cur + delta).clamp(0, (len - 1) as isize) as usize;
    state.select(Some(next));
}

fn sort_workers(workers: &mut [WorkerRow], sort: WorkerSort) {
    workers.sort_by(|a, b| match sort {
        WorkerSort::Worker => a.worker.cmp(&b.worker),
        WorkerSort::ExecsPerSec => b
            .execs_per_sec
            .partial_cmp(&a.execs_per_sec)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.worker.cmp(&b.worker)),
        WorkerSort::Edges => b.edges.cmp(&a.edges).then_with(|| a.worker.cmp(&b.worker)),
        WorkerSort::Corpus => b
            .corpus_count
            .cmp(&a.corpus_count)
            .then_with(|| a.worker.cmp(&b.worker)),
        WorkerSort::Crashes => b
            .crashes
            .cmp(&a.crashes)
            .then_with(|| a.worker.cmp(&b.worker)),
        WorkerSort::Rss => b.rss_kb.cmp(&a.rss_kb).then_with(|| a.worker.cmp(&b.worker)),
        WorkerSort::Stability => {
            let sa = a.stability.unwrap_or(-1.0);
            let sb = b.stability.unwrap_or(-1.0);
            sb.partial_cmp(&sa)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.worker.cmp(&b.worker))
        }
    });
}

/// Loads a fresh read-only snapshot of `corpus.db` (and optionally log tail).
/// If `db_path` does not exist yet, returns an empty waiting snapshot (`db_ready = false`).
pub fn load_snapshot(
    db_path: &Path,
    logs_dir: Option<&Path>,
    log_source: LogSource,
) -> TuiSnapshot {
    let mut snap = TuiSnapshot {
        loaded_at: now_unix(),
        logs: read_tail_lines(logs_dir, log_source),
        ..TuiSnapshot::default()
    };

    if !db_path.exists() {
        snap.db_ready = false;
        return snap;
    }

    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = match Connection::open_with_flags(db_path, flags) {
        Ok(c) => c,
        Err(e) => {
            snap.last_error = Some(format!("open {}: {e}", db_path.display()));
            return snap;
        }
    };
    let _ = conn.busy_timeout(Duration::from_millis(2000));

    match query_snapshot(&conn, &mut snap) {
        Ok(()) => {
            snap.db_ready = true;
        }
        Err(e) => {
            snap.last_error = Some(e);
        }
    }
    snap
}

fn query_snapshot(conn: &Connection, snap: &mut TuiSnapshot) -> Result<(), String> {
    // Check that core schema exists (handles DB file created just before init_schema commits).
    let has_worker_stats: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='worker_stats'",
            [],
            |r| r.get(0),
        )
        .map_err(|e| format!("sqlite_master check: {e}"))?;
    if has_worker_stats == 0 {
        return Err("schema not initialized yet".to_string());
    }

    // Aggregate counts
    snap.unique_blobs = conn
        .query_row("SELECT COUNT(*) FROM blobs", [], |r| r.get::<_, i64>(0))
        .unwrap_or(0)
        .max(0) as usize;
    snap.total_entries = conn
        .query_row("SELECT COUNT(*) FROM entries", [], |r| r.get::<_, i64>(0))
        .unwrap_or(0)
        .max(0) as usize;
    snap.total_crashes_db = conn
        .query_row("SELECT COUNT(*) FROM crashes", [], |r| r.get::<_, i64>(0))
        .unwrap_or(0)
        .max(0) as usize;

    // Per-worker entry aggregates (unstable_cnt, quarantined_cnt)
    let mut entry_agg: HashMap<String, (u64, u64)> = HashMap::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT worker,
                SUM(CASE WHEN unstable_edges > 0 THEN 1 ELSE 0 END),
                SUM(CASE WHEN quarantined != 0 THEN 1 ELSE 0 END)
         FROM entries
         GROUP BY worker",
    ) {
        if let Ok(rows) = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?.max(0) as u64,
                r.get::<_, i64>(2)?.max(0) as u64,
            ))
        }) {
            for row in rows.flatten() {
                entry_agg.insert(row.0, (row.1, row.2));
            }
        }
    }

    // Latest fuzzer + build_id per worker from entries
    let mut worker_meta: HashMap<String, (String, Option<i64>)> = HashMap::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT e.worker, e.fuzzer, e.build_id
         FROM entries e
         INNER JOIN (
             SELECT worker, MAX(id) AS max_id FROM entries GROUP BY worker
         ) latest ON e.id = latest.max_id",
    ) {
        if let Ok(rows) = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<i64>>(2)?,
            ))
        }) {
            for row in rows.flatten() {
                worker_meta.insert(row.0, (row.1, row.2));
            }
        }
    }

    // Workers
    {
        let mut stmt = conn
            .prepare(
                "SELECT worker, start_time, map_size, execs, execs_per_sec, corpus_count,
                        edges, crashes, timeouts, stability, rss_kb, updated_at
                 FROM worker_stats
                 ORDER BY worker ASC",
            )
            .map_err(|e| format!("worker_stats prepare: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                let worker: String = r.get(0)?;
                Ok(WorkerRow {
                    worker,
                    start_time: r.get::<_, i64>(1)?.max(0) as u64,
                    map_size: r.get::<_, i64>(2)?.max(0) as usize,
                    execs: r.get::<_, i64>(3)?.max(0) as u64,
                    execs_per_sec: r.get::<_, f64>(4)?.max(0.0),
                    corpus_count: r.get::<_, i64>(5)?.max(0) as u64,
                    edges: r.get::<_, i64>(6)?.max(0) as u64,
                    crashes: r.get::<_, i64>(7)?.max(0) as u64,
                    timeouts: r.get::<_, i64>(8)?.max(0) as u64,
                    stability: r.get::<_, Option<f64>>(9)?,
                    rss_kb: r.get::<_, i64>(10)?.max(0) as u64,
                    updated_at: r.get::<_, i64>(11)?.max(0) as u64,
                    unstable_cnt: 0,
                    quarantined_cnt: 0,
                    fuzzer: String::new(),
                    build_id: None,
                })
            })
            .map_err(|e| format!("worker_stats query: {e}"))?;

        for row in rows {
            let mut w = row.map_err(|e| format!("worker_stats row: {e}"))?;
            if let Some(&(u, q)) = entry_agg.get(&w.worker) {
                w.unstable_cnt = u;
                w.quarantined_cnt = q;
            }
            if let Some((fuzzer, build_id)) = worker_meta.get(&w.worker) {
                w.fuzzer = fuzzer.clone();
                w.build_id = *build_id;
            }
            snap.workers.push(w);
        }
    }

    // Stats history -> fleet sparklines + per-worker sparklines
    load_history(conn, snap)?;

    // Clusters
    {
        let mut stmt = conn
            .prepare(
                "SELECT c.id, c.signature, c.bucket, c.status, c.count, c.smallest_len,
                        c.first_build_id, c.last_build_id, c.fixed_build_id,
                        c.first_seen_at, c.last_seen_at, c.sample_output,
                        COALESCE(mb.data, sb.data)
                 FROM clusters c
                 LEFT JOIN blobs mb ON mb.sha256 = c.minimized_sha256
                 LEFT JOIN blobs sb ON sb.sha256 = c.smallest_sha256
                 ORDER BY CASE WHEN c.status = 'open' THEN 1 ELSE 0 END DESC,
                          c.count DESC,
                          c.id ASC",
            )
            .map_err(|e| format!("clusters prepare: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                let blob: Option<Vec<u8>> = r.get(12)?;
                let preview = blob
                    .as_deref()
                    .map(|b| format_preview(b, PREVIEW_MAX_BYTES))
                    .unwrap_or_else(|| "(no reproducer blob)".to_string());
                Ok(ClusterRow {
                    id: r.get(0)?,
                    signature: r.get(1)?,
                    bucket: r.get(2)?,
                    status: r.get(3)?,
                    count: r.get(4)?,
                    smallest_len: r.get(5)?,
                    first_build_id: r.get(6)?,
                    last_build_id: r.get(7)?,
                    fixed_build_id: r.get(8)?,
                    first_seen_at: r.get(9)?,
                    last_seen_at: r.get(10)?,
                    sample_output: r.get(11)?,
                    smallest_preview: preview,
                })
            })
            .map_err(|e| format!("clusters query: {e}"))?;

        for row in rows {
            snap.clusters
                .push(row.map_err(|e| format!("clusters row: {e}"))?);
        }
    }

    // Crashes grouped by cluster_id
    {
        let mut stmt = conn
            .prepare(
                "SELECT cr.id, cr.cluster_id, cr.worker, cr.fuzzer, b.len, cr.state,
                        cr.exit_signal, cr.found_build_id, cr.verified_build_id, b.data
                 FROM crashes cr
                 JOIN blobs b ON b.sha256 = cr.sha256
                 WHERE cr.cluster_id IS NOT NULL
                 ORDER BY cr.cluster_id ASC, b.len ASC, cr.id ASC",
            )
            .map_err(|e| format!("crashes prepare: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                let cluster_id: i64 = r.get(1)?;
                let data: Vec<u8> = r.get(9)?;
                Ok((
                    cluster_id,
                    CrashRow {
                        id: r.get(0)?,
                        worker: r.get(2)?,
                        fuzzer: r.get(3)?,
                        len: r.get(4)?,
                        state: r.get(5)?,
                        exit_signal: r.get(6)?,
                        found_build_id: r.get(7)?,
                        verified_build_id: r.get(8)?,
                        preview: format_preview(&data, PREVIEW_MAX_BYTES),
                    },
                ))
            })
            .map_err(|e| format!("crashes query: {e}"))?;

        for row in rows {
            let (cid, crash) = row.map_err(|e| format!("crashes row: {e}"))?;
            snap.cluster_crashes.entry(cid).or_default().push(crash);
        }
    }

    // Top 50 unstable entries
    {
        let mut stmt = conn
            .prepare(
                "SELECT e.id, e.worker, e.fuzzer, e.build_id, e.unstable_edges, e.unstable_edge_ids,
                        e.quarantined, e.trace_hash, b.len, b.data
                 FROM entries e
                 JOIN blobs b ON b.sha256 = e.sha256
                 WHERE e.unstable_edges > 0
                 ORDER BY e.unstable_edges DESC, e.created_at DESC
                 LIMIT 50",
            )
            .map_err(|e| format!("unstable_entries prepare: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                let data: Vec<u8> = r.get(9)?;
                Ok(UnstableRow {
                    id: r.get(0)?,
                    worker: r.get(1)?,
                    fuzzer: r.get(2)?,
                    build_id: r.get(3)?,
                    unstable_edges: r.get(4)?,
                    unstable_edge_ids: r.get(5)?,
                    quarantined: r.get::<_, i64>(6)? != 0,
                    trace_hash: r.get(7)?,
                    len: r.get(8)?,
                    preview: format_preview(&data, UNSTABLE_TABLE_PREVIEW_BYTES),
                    detail_preview: format_preview(&data, UNSTABLE_DETAIL_PREVIEW_BYTES),
                })
            })
            .map_err(|e| format!("unstable_entries query: {e}"))?;

        for row in rows {
            snap.unstable_entries
                .push(row.map_err(|e| format!("unstable_entries row: {e}"))?);
        }
    }

    // Registered builds
    {
        let mut stmt = conn
            .prepare(
                "SELECT id, fuzzer, binary_sha256, fuzzkit_commit, target_versions, created_at
                 FROM builds
                 ORDER BY id DESC",
            )
            .map_err(|e| format!("builds prepare: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(BuildRow {
                    id: r.get(0)?,
                    fuzzer: r.get(1)?,
                    binary_sha256: r.get(2)?,
                    fuzzkit_commit: r.get(3)?,
                    target_versions: r.get(4)?,
                    created_at: r.get(5)?,
                })
            })
            .map_err(|e| format!("builds query: {e}"))?;

        for row in rows {
            snap.builds
                .push(row.map_err(|e| format!("builds row: {e}"))?);
        }
    }

    Ok(())
}

fn load_history(conn: &Connection, snap: &mut TuiSnapshot) -> Result<(), String> {
    let mut stmt = conn
        .prepare(
            "SELECT ts, worker, execs_per_sec, edges, rss_kb
             FROM stats_history
             ORDER BY ts DESC
             LIMIT 4000",
        )
        .map_err(|e| format!("stats_history prepare: {e}"))?;

    let mut samples: Vec<(i64, String, f64, u64, u64)> = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, f64>(2)?.max(0.0),
                r.get::<_, i64>(3)?.max(0) as u64,
                r.get::<_, i64>(4)?.max(0) as u64,
            ))
        })
        .map_err(|e| format!("stats_history query: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("stats_history row: {e}"))?;

    if samples.is_empty() {
        return Ok(());
    }

    // Put in chronological order (oldest first).
    samples.reverse();

    // Per-worker exec/s sparkline series (capped to last MAX_SPARKLINE_POINTS).
    for (_, worker, eps, _, _) in &samples {
        let entry = snap.worker_history.entry(worker.clone()).or_default();
        entry.push(eps.round() as u64);
    }
    for series in snap.worker_history.values_mut() {
        if series.len() > MAX_SPARKLINE_POINTS {
            let excess = series.len() - MAX_SPARKLINE_POINTS;
            series.drain(..excess);
        }
    }

    // Time-bucketed fleet aggregates (sum execs/s, max edges, sum rss_kb per bucket).
    let min_ts = samples.first().map(|s| s.0).unwrap_or(0);
    let max_ts = samples.last().map(|s| s.0).unwrap_or(0);
    let span = (max_ts - min_ts).max(0);
    let bucket_sec = if span > MAX_SPARKLINE_POINTS as i64 {
        (span / MAX_SPARKLINE_POINTS as i64).max(1)
    } else {
        1
    };

    let mut buckets: BTreeMap<i64, HashMap<String, (f64, u64, u64)>> = BTreeMap::new();
    for (ts, worker, eps, edges, rss_kb) in samples {
        let b = ts / bucket_sec;
        buckets
            .entry(b)
            .or_default()
            .insert(worker, (eps, edges, rss_kb));
    }

    for (_, per_worker) in buckets {
        let sum_eps: f64 = per_worker.values().map(|v| v.0).sum();
        let max_edges: u64 = per_worker.values().map(|v| v.1).max().unwrap_or(0);
        let sum_rss: u64 = per_worker.values().map(|v| v.2).sum();
        snap.history_eps.push(sum_eps.round() as u64);
        snap.history_edges.push(max_edges);
        snap.history_rss.push(sum_rss);
    }

    if snap.history_eps.len() > MAX_SPARKLINE_POINTS {
        let excess = snap.history_eps.len() - MAX_SPARKLINE_POINTS;
        snap.history_eps.drain(..excess);
        snap.history_edges.drain(..excess);
        snap.history_rss.drain(..excess);
    }

    Ok(())
}

fn read_tail_lines(logs_dir: Option<&Path>, source: LogSource) -> Vec<String> {
    let Some(dir) = logs_dir else {
        return Vec::new();
    };
    let path = dir.join(source.filename());
    let Ok(file) = File::open(&path) else {
        return Vec::new();
    };
    let reader = BufReader::new(file);
    let mut ring: Vec<String> = Vec::with_capacity(MAX_LOG_LINES);
    for line in reader.lines().map_while(Result::ok) {
        if ring.len() == MAX_LOG_LINES {
            ring.remove(0);
        }
        ring.push(line);
    }
    ring
}

/// Formats a reproducer or corpus blob as printable UTF-8 or compact hex dump.
pub fn format_preview(data: &[u8], max_bytes: usize) -> String {
    if data.is_empty() {
        return "(empty)".to_string();
    }
    let truncated = data.len() > max_bytes;
    let slice = &data[..data.len().min(max_bytes)];

    if let Ok(text) = std::str::from_utf8(slice) {
        let total = text.chars().count().max(1);
        let printable = text
            .chars()
            .filter(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
            .count();
        let has_nul = slice.contains(&0);
        if !has_nul && (printable * 100 / total) >= 85 {
            let mut out = String::with_capacity(text.len() + 16);
            for ch in text.chars() {
                match ch {
                    '\r' => out.push_str("\\r"),
                    '\t' => out.push_str("  "),
                    c if c.is_control() && c != '\n' => {
                        out.push_str(&format!("\\x{:02x}", c as u32));
                    }
                    c => out.push(c),
                }
            }
            if truncated {
                out.push_str(&format!("\n... (+{} bytes)", data.len() - max_bytes));
            }
            return out;
        }
    }

    // Compact hex dump (16 bytes per row)
    let mut lines = Vec::new();
    for (i, chunk) in slice.chunks(16).enumerate() {
        let offset = i * 16;
        let mut hex = String::with_capacity(48);
        let mut ascii = String::with_capacity(16);
        for (j, &b) in chunk.iter().enumerate() {
            if j > 0 {
                hex.push(' ');
            }
            hex.push_str(&format!("{b:02x}"));
            if b.is_ascii_graphic() || b == b' ' {
                ascii.push(b as char);
            } else {
                ascii.push('.');
            }
        }
        lines.push(format!("{offset:04x}: {hex:<47} |{ascii}|"));
    }
    if truncated {
        lines.push(format!("... (+{} bytes)", data.len() - max_bytes));
    }
    lines.join("\n")
}

fn single_line_preview(s: &str, max_chars: usize) -> String {
    let flat: String = s
        .chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .take(max_chars)
        .collect();
    flat
}

fn format_count(n: u64) -> String {
    if n >= 1_000_000_000 {
        format!("{:.2}B", n as f64 / 1_000_000_000.0)
    } else if n >= 1_000_000 {
        format!("{:.2}M", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{:.1}K", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

fn format_rate(r: f64) -> String {
    if r >= 1_000_000.0 {
        format!("{:.2}M/s", r / 1_000_000.0)
    } else if r >= 1_000.0 {
        format!("{:.1}K/s", r / 1_000.0)
    } else {
        format!("{:.0}/s", r)
    }
}

fn format_duration(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    let s = secs % 60;
    if days > 0 {
        format!("{days}d {hours:02}h {mins:02}m")
    } else if hours > 0 {
        format!("{hours:02}h {mins:02}m {s:02}s")
    } else {
        format!("{mins:02}m {s:02}s")
    }
}

fn format_rss(kb: u64) -> String {
    if kb >= 1024 * 1024 {
        format!("{:.2} GiB", kb as f64 / (1024.0 * 1024.0))
    } else if kb >= 1024 {
        format!("{:.1} MiB", kb as f64 / 1024.0)
    } else {
        format!("{kb} KiB")
    }
}

fn format_opt_build(id: Option<i64>) -> String {
    match id {
        Some(v) => format!("#{v}"),
        None => "-".to_string(),
    }
}

/// RAII terminal guard that restores raw mode and leaves alternate screen on drop.
struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<io::Stdout>>,
}

impl TerminalGuard {
    fn enter() -> Result<Self, String> {
        enable_raw_mode().map_err(|e| format!("enable_raw_mode: {e}"))?;
        let mut stdout = io::stdout();
        if let Err(e) = execute!(stdout, EnterAlternateScreen) {
            let _ = disable_raw_mode();
            return Err(format!("EnterAlternateScreen: {e}"));
        }
        let backend = CrosstermBackend::new(stdout);
        match Terminal::new(backend) {
            Ok(mut terminal) => {
                let _ = terminal.clear();
                Ok(Self { terminal })
            }
            Err(e) => {
                let _ = disable_raw_mode();
                let _ = execute!(io::stdout(), LeaveAlternateScreen);
                Err(format!("Terminal::new: {e}"))
            }
        }
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(self.terminal.backend_mut(), LeaveAlternateScreen);
        let _ = self.terminal.show_cursor();
    }
}

fn clean_campaign_title(name: &str) -> String {
    let stripped = name.strip_prefix("fuzz-").unwrap_or(name);
    if stripped.is_empty() {
        name.to_string()
    } else {
        stripped.to_string()
    }
}

/// Resolves `(db, logs_dir, title)` from an optional positional `target` (workspace dir or `.db` file)
/// plus optional explicit CLI overrides.
pub fn resolve_tui_target(
    target: Option<PathBuf>,
    db: Option<PathBuf>,
    logs_dir: Option<PathBuf>,
    title: Option<String>,
) -> (PathBuf, Option<PathBuf>, Option<String>) {
    let (auto_db, auto_logs, auto_title) = match target {
        Some(t) => {
            let is_db_file = t.extension().and_then(|e| e.to_str()) == Some("db") || t.is_file();
            if is_db_file {
                let parent = t.parent().filter(|p| !p.as_os_str().is_empty());
                let logs = parent.map(|p| p.join("logs"));
                let ttl = parent
                    .and_then(|p| p.file_name())
                    .and_then(|n| n.to_str())
                    .map(clean_campaign_title);
                (t, logs, ttl)
            } else {
                let is_afl_dir = t.file_name().and_then(|n| n.to_str()) == Some("afl");
                let parent = t.parent().filter(|p| !p.as_os_str().is_empty());
                let direct_db = t.join("corpus.db");
                let (resolved_db, title_dir) = if is_afl_dir && !direct_db.exists() {
                    if let Some(p) = parent {
                        (p.join("corpus.db"), p)
                    } else {
                        (direct_db, t.as_path())
                    }
                } else {
                    (direct_db, t.as_path())
                };

                let direct_logs = t.join("logs");
                let resolved_logs = if direct_logs.exists() || !is_afl_dir {
                    Some(direct_logs)
                } else if let Some(p) = parent {
                    let parent_logs = p.join("logs");
                    if parent_logs.exists() {
                        Some(parent_logs)
                    } else {
                        Some(direct_logs)
                    }
                } else {
                    Some(direct_logs)
                };

                let resolved_title = title_dir
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(clean_campaign_title);
                (resolved_db, resolved_logs, resolved_title)
            }
        }
        None => {
            if let Some(ref explicit_db) = db {
                let parent = explicit_db.parent().filter(|p| !p.as_os_str().is_empty());
                let logs = parent.map(|p| p.join("logs"));
                let ttl = parent
                    .and_then(|p| p.file_name())
                    .and_then(|n| n.to_str())
                    .map(clean_campaign_title);
                (explicit_db.clone(), logs, ttl)
            } else {
                let local_db = PathBuf::from("corpus.db");
                let out_db = PathBuf::from(".fuzzkit/out/corpus.db");
                if local_db.exists() {
                    (local_db, Some(PathBuf::from("logs")), None)
                } else if out_db.exists() {
                    (out_db, Some(PathBuf::from(".fuzzkit/out/logs")), None)
                } else {
                    (local_db, Some(PathBuf::from("logs")), None)
                }
            }
        }
    };

    (
        db.unwrap_or(auto_db),
        logs_dir.or(auto_logs),
        title.or(auto_title),
    )
}

pub fn run_tui(
    db: PathBuf,
    logs_dir: Option<PathBuf>,
    title: Option<String>,
    refresh_ms: u64,
) -> Result<(), String> {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        default_hook(info);
    }));

    let mut guard = TerminalGuard::enter()?;
    let mut app = TuiApp::new(db, logs_dir, title, refresh_ms.max(100));
    app.refresh();

    let res = run_event_loop(&mut guard.terminal, &mut app);
    drop(guard);
    res
}

fn run_event_loop<B: Backend>(
    terminal: &mut Terminal<B>,
    app: &mut TuiApp,
) -> Result<(), String> {
    let tick_rate = Duration::from_millis(app.refresh_ms);
    let mut last_tick = Instant::now();

    loop {
        terminal
            .draw(|f| render(f, app))
            .map_err(|e| format!("terminal draw: {e}"))?;

        if app.should_quit {
            return Ok(());
        }

        let timeout = tick_rate
            .checked_sub(last_tick.elapsed())
            .unwrap_or_else(|| Duration::from_millis(0));

        if event::poll(timeout).map_err(|e| format!("event poll: {e}"))? {
            if let Event::Key(key) = event::read().map_err(|e| format!("event read: {e}"))? {
                app.handle_key(key);
            }
        }

        if last_tick.elapsed() >= tick_rate {
            app.refresh();
            last_tick = Instant::now();
        }
    }
}

pub fn render(f: &mut Frame, app: &mut TuiApp) {
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(5),
            Constraint::Length(1),
        ])
        .split(f.area());

    render_header(f, app, root[0]);

    if !app.snapshot.db_ready && app.active_tab != TabKind::Logs {
        render_waiting(f, app, root[1]);
    } else {
        match app.active_tab {
            TabKind::Fleet => render_fleet_tab(f, app, root[1]),
            TabKind::Clusters => render_clusters_tab(f, app, root[1]),
            TabKind::Stability => render_stability_tab(f, app, root[1]),
            TabKind::Builds => render_builds_tab(f, app, root[1]),
            TabKind::Logs => render_logs_tab(f, app, root[1]),
        }
    }

    render_footer(f, app, root[2]);
}

fn render_header(f: &mut Frame, app: &TuiApp, area: Rect) {
    let status_span = if app.snapshot.db_ready {
        Span::styled(
            " LIVE ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Green)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            " WAITING ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )
    };

    let titles = [
        "[1] Fleet",
        "[2] Clusters",
        "[3] Stability",
        "[4] Builds",
        "[5] Logs",
    ]
    .iter()
    .map(|t| Line::from(*t))
    .collect::<Vec<_>>();

    let block = Block::default()
        .borders(Borders::ALL)
        .title(Line::from(vec![
            Span::raw(" "),
            Span::styled(
                &app.title,
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" "),
            status_span,
            Span::styled(
                format!("  {}  ({}ms) ", app.db_path.display(), app.refresh_ms),
                Style::default().fg(Color::DarkGray),
            ),
        ]));

    let tabs = Tabs::new(titles)
        .block(block)
        .select(app.active_tab.index())
        .style(Style::default().fg(Color::Gray))
        .highlight_style(
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
        )
        .divider(" | ");

    f.render_widget(tabs, area);
}

fn render_waiting(f: &mut Frame, app: &TuiApp, area: Rect) {
    let mut lines = vec![
        Line::from(""),
        Line::from(Span::styled(
            "Waiting for corpus.db...",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(Span::styled(
            format!("Path: {}", app.db_path.display()),
            Style::default().fg(Color::Gray),
        )),
    ];
    if let Some(ref err) = app.snapshot.last_error {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!("Status: {err}"),
            Style::default().fg(Color::DarkGray),
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Tip: Press [5] to tail logs while the campaign initializes, or [q] to quit.",
        Style::default().fg(Color::DarkGray),
    )));

    let p = Paragraph::new(lines)
        .alignment(Alignment::Center)
        .block(Block::default().borders(Borders::ALL).title(" Campaign "));
    f.render_widget(p, area);
}

fn render_fleet_tab(f: &mut Frame, app: &mut TuiApp, area: Rect) {
    let constraints = if app.show_worker_detail && area.height >= 20 {
        vec![
            Constraint::Length(3),
            Constraint::Length(5),
            Constraint::Min(6),
            Constraint::Length(8),
        ]
    } else if area.height >= 14 {
        vec![
            Constraint::Length(3),
            Constraint::Length(5),
            Constraint::Min(5),
        ]
    } else {
        vec![Constraint::Length(3), Constraint::Min(4)]
    };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(area);

    render_kpi_bar(f, &app.snapshot, chunks[0]);

    if chunks.len() >= 3 {
        render_fleet_sparklines(f, &app.snapshot, chunks[1]);
        render_workers_table(f, app, chunks[2]);
        if chunks.len() >= 4 {
            render_worker_detail(f, app, chunks[3]);
        }
    } else {
        render_workers_table(f, app, chunks[1]);
    }
}

fn render_kpi_bar(f: &mut Frame, snap: &TuiSnapshot, area: Rect) {
    let now = snap.loaded_at;
    let total_workers = snap.workers.len();
    let alive_workers = snap.workers.iter().filter(|w| w.is_alive(now)).count();

    let min_start = snap
        .workers
        .iter()
        .filter(|w| w.start_time > 0)
        .map(|w| w.start_time)
        .min()
        .unwrap_or(0);
    let uptime = if min_start > 0 && now >= min_start {
        format_duration(now - min_start)
    } else {
        "-".to_string()
    };

    let total_execs: u64 = snap.workers.iter().map(|w| w.execs).sum();
    let fleet_eps: f64 = snap
        .workers
        .iter()
        .filter(|w| w.is_alive(now))
        .map(|w| w.execs_per_sec)
        .sum();
    let fleet_rss: u64 = snap.workers.iter().map(|w| w.rss_kb).sum();
    let open_clusters = snap.clusters.iter().filter(|c| c.status == "open").count();
    let fixed_clusters = snap.clusters.iter().filter(|c| c.status == "fixed").count();

    let line = Line::from(vec![
        Span::styled(" Workers ", Style::default().fg(Color::DarkGray)),
        Span::styled(
            format!("{alive_workers}/{total_workers}"),
            Style::default()
                .fg(if alive_workers > 0 {
                    Color::Green
                } else {
                    Color::Red
                })
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" | Up ", Style::default().fg(Color::DarkGray)),
        Span::styled(uptime, Style::default().fg(Color::White)),
        Span::styled(" | Execs ", Style::default().fg(Color::DarkGray)),
        Span::styled(
            format_count(total_execs),
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        ),
        Span::styled(" | Fleet ", Style::default().fg(Color::DarkGray)),
        Span::styled(
            format_rate(fleet_eps),
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" | Blobs ", Style::default().fg(Color::DarkGray)),
        Span::styled(
            format_count(snap.unique_blobs as u64),
            Style::default().fg(Color::White),
        ),
        Span::styled(" | Clusters ", Style::default().fg(Color::DarkGray)),
        Span::styled(
            format!("{open_clusters}o"),
            Style::default()
                .fg(if open_clusters > 0 {
                    Color::Red
                } else {
                    Color::Green
                })
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("/"),
        Span::styled(
            format!("{fixed_clusters}f"),
            Style::default().fg(Color::Green),
        ),
        Span::styled(" | Crashes ", Style::default().fg(Color::DarkGray)),
        Span::styled(
            format_count(snap.total_crashes_db as u64),
            Style::default().fg(if snap.total_crashes_db > 0 {
                Color::LightRed
            } else {
                Color::White
            }),
        ),
        Span::styled(" | RSS ", Style::default().fg(Color::DarkGray)),
        Span::styled(format_rss(fleet_rss), Style::default().fg(Color::Magenta)),
    ]);

    let p = Paragraph::new(line).block(Block::default().borders(Borders::ALL).title(" Fleet KPIs "));
    f.render_widget(p, area);
}

fn render_fleet_sparklines(f: &mut Frame, snap: &TuiSnapshot, area: Rect) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    let cur_eps = snap.history_eps.last().copied().unwrap_or(0);
    let max_eps = snap.history_eps.iter().copied().max().unwrap_or(0);
    let eps_spark = Sparkline::default()
        .block(
            Block::default().borders(Borders::ALL).title(format!(
                " Fleet Exec/s (now: {}, peak: {}) ",
                format_rate(cur_eps as f64),
                format_rate(max_eps as f64)
            )),
        )
        .data(&snap.history_eps)
        .style(Style::default().fg(Color::Green));
    f.render_widget(eps_spark, cols[0]);

    let cur_edges = snap.history_edges.last().copied().unwrap_or(0);
    let max_edges = snap.history_edges.iter().copied().max().unwrap_or(0);
    let edges_spark = Sparkline::default()
        .block(
            Block::default().borders(Borders::ALL).title(format!(
                " Max Edges (now: {}, peak: {}) ",
                format_count(cur_edges),
                format_count(max_edges)
            )),
        )
        .data(&snap.history_edges)
        .style(Style::default().fg(Color::Cyan));
    f.render_widget(edges_spark, cols[1]);
}

fn render_workers_table(f: &mut Frame, app: &mut TuiApp, area: Rect) {
    let now = app.snapshot.loaded_at;
    let header = Row::new([
        "WORKER", "STATE", "EXECS/S", "BITMAP %", "EDGES", "STAB %", "CORPUS", "CRASHES", "UNSTAB",
        "QUAR", "RSS",
    ])
    .style(
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
    );

    let rows: Vec<Row> = app
        .snapshot
        .workers
        .iter()
        .map(|w| {
            let alive = w.is_alive(now);
            let state_cell = if alive {
                Cell::from("ALIVE").style(Style::default().fg(Color::Green))
            } else {
                Cell::from("STALE").style(Style::default().fg(Color::Red))
            };
            let bitmap = w
                .bitmap_pct()
                .map(|p| format!("{p:.2}%"))
                .unwrap_or_else(|| "-".to_string());
            let stab = w
                .stability
                .map(|s| format!("{s:.1}%"))
                .unwrap_or_else(|| "-".to_string());
            let crash_style = if w.crashes > 0 {
                Style::default().fg(Color::LightRed)
            } else {
                Style::default()
            };
            Row::new([
                Cell::from(w.worker.clone()),
                state_cell,
                Cell::from(format_rate(w.execs_per_sec)),
                Cell::from(bitmap),
                Cell::from(format_count(w.edges)),
                Cell::from(stab),
                Cell::from(format_count(w.corpus_count)),
                Cell::from(w.crashes.to_string()).style(crash_style),
                Cell::from(w.unstable_cnt.to_string()),
                Cell::from(w.quarantined_cnt.to_string()),
                Cell::from(format_rss(w.rss_kb)),
            ])
        })
        .collect();

    let widths = [
        Constraint::Min(14),
        Constraint::Length(6),
        Constraint::Length(9),
        Constraint::Length(9),
        Constraint::Length(8),
        Constraint::Length(7),
        Constraint::Length(8),
        Constraint::Length(8),
        Constraint::Length(7),
        Constraint::Length(6),
        Constraint::Length(9),
    ];

    let title = format!(
        " Workers ({}) — sort: {} ",
        app.snapshot.workers.len(),
        app.worker_sort.label()
    );

    let table = Table::new(rows, widths)
        .header(header)
        .block(Block::default().borders(Borders::ALL).title(title))
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");

    f.render_stateful_widget(table, area, &mut app.worker_state);
}

fn render_worker_detail(f: &mut Frame, app: &TuiApp, area: Rect) {
    let Some(w) = app.selected_worker() else {
        let p = Paragraph::new("No worker selected.")
            .block(Block::default().borders(Borders::ALL).title(" Worker Detail "));
        f.render_widget(p, area);
        return;
    };

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
        .split(area);

    let series = app
        .snapshot
        .worker_history
        .get(&w.worker)
        .map(|v| v.as_slice())
        .unwrap_or(&[]);
    let spark = Sparkline::default()
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(" {} Exec/s History ", w.worker)),
        )
        .data(series)
        .style(Style::default().fg(Color::Yellow));
    f.render_widget(spark, cols[0]);

    let build_info = w
        .build_id
        .and_then(|bid| app.snapshot.builds.iter().find(|b| b.id == bid))
        .map(|b| {
            let sha_short: String = b.binary_sha256.chars().take(12).collect();
            let fk = b.fuzzkit_commit.as_deref().unwrap_or("-");
            format!("#{} sha:{sha_short} fk:{fk} {}", b.id, b.target_versions)
        })
        .unwrap_or_else(|| format_opt_build(w.build_id));

    let lines = vec![
        Line::from(vec![
            Span::styled("Fuzzer: ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                if w.fuzzer.is_empty() { "-" } else { &w.fuzzer },
                Style::default().fg(Color::Cyan),
            ),
            Span::styled("  Execs: ", Style::default().fg(Color::DarkGray)),
            Span::raw(format_count(w.execs)),
            Span::styled("  Timeouts: ", Style::default().fg(Color::DarkGray)),
            Span::raw(w.timeouts.to_string()),
        ]),
        Line::from(vec![
            Span::styled("Unstable entries: ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                w.unstable_cnt.to_string(),
                Style::default().fg(Color::Yellow),
            ),
            Span::styled("  Quarantined: ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                w.quarantined_cnt.to_string(),
                Style::default().fg(Color::LightRed),
            ),
            Span::styled("  RSS: ", Style::default().fg(Color::DarkGray)),
            Span::raw(format_rss(w.rss_kb)),
        ]),
        Line::from(vec![
            Span::styled("Build: ", Style::default().fg(Color::DarkGray)),
            Span::styled(build_info, Style::default().fg(Color::White)),
        ]),
    ];

    let detail = Paragraph::new(lines)
        .wrap(Wrap { trim: true })
        .block(Block::default().borders(Borders::ALL).title(" Worker Detail "));
    f.render_widget(detail, cols[1]);
}

fn render_clusters_tab(f: &mut Frame, app: &mut TuiApp, area: Rect) {
    let vchunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
        .split(area);

    // Top: Clusters table
    let header = Row::new(["ID", "STATUS", "COUNT", "MIN", "1ST/LAST/FIX", "SIGNATURE"]).style(
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
    );

    let rows: Vec<Row> = app
        .snapshot
        .clusters
        .iter()
        .map(|c| {
            let status_style = if c.status == "open" {
                Style::default().fg(Color::LightRed).add_modifier(Modifier::BOLD)
            } else if c.status == "fixed" {
                Style::default().fg(Color::Green)
            } else {
                Style::default().fg(Color::Yellow)
            };
            let min_str = c
                .smallest_len
                .map(|l| format!("{l}B"))
                .unwrap_or_else(|| "-".to_string());
            let builds_str = format!(
                "{}/{}/{}",
                format_opt_build(c.first_build_id),
                format_opt_build(c.last_build_id),
                format_opt_build(c.fixed_build_id),
            );
            Row::new([
                Cell::from(format!("#{}", c.id)),
                Cell::from(c.status.clone()).style(status_style),
                Cell::from(c.count.to_string()),
                Cell::from(min_str),
                Cell::from(builds_str),
                Cell::from(c.signature.clone()),
            ])
        })
        .collect();

    let widths = [
        Constraint::Length(6),
        Constraint::Length(8),
        Constraint::Length(7),
        Constraint::Length(7),
        Constraint::Length(14),
        Constraint::Min(20),
    ];

    let cluster_border = if !app.cluster_drilled {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default().fg(Color::DarkGray)
    };

    let clusters_table = Table::new(rows, widths)
        .header(header)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(cluster_border)
                .title(format!(" Crash Clusters ({}) ", app.snapshot.clusters.len())),
        )
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");
    f.render_stateful_widget(clusters_table, vchunks[0], &mut app.cluster_state);

    // Bottom split: Left = Crashes in selected cluster, Right = Reproducer + Sample Output
    let bchunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(vchunks[1]);

    render_cluster_crashes(f, app, bchunks[0]);
    render_cluster_preview(f, app, bchunks[1]);
}

fn render_cluster_crashes(f: &mut Frame, app: &mut TuiApp, area: Rect) {
    let crashes = app.selected_cluster_crashes().to_vec();
    let header = Row::new(["ID", "WORKER", "FUZZER", "LEN", "STATE", "SIG", "FOUND/VER"]).style(
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
    );

    let rows: Vec<Row> = crashes
        .iter()
        .map(|cr| {
            let sig = cr
                .exit_signal
                .map(|s| s.to_string())
                .unwrap_or_else(|| "-".to_string());
            let builds = format!(
                "{}/{}",
                format_opt_build(cr.found_build_id),
                format_opt_build(cr.verified_build_id)
            );
            Row::new([
                Cell::from(format!("#{}", cr.id)),
                Cell::from(cr.worker.clone()),
                Cell::from(cr.fuzzer.clone()),
                Cell::from(format!("{}B", cr.len)),
                Cell::from(cr.state.clone()),
                Cell::from(sig),
                Cell::from(builds),
            ])
        })
        .collect();

    let widths = [
        Constraint::Length(6),
        Constraint::Min(10),
        Constraint::Min(10),
        Constraint::Length(7),
        Constraint::Length(9),
        Constraint::Length(4),
        Constraint::Length(10),
    ];

    let border_style = if app.cluster_drilled {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default().fg(Color::DarkGray)
    };

    let title = if app.cluster_drilled {
        format!(" Crashes ({}) [FOCUSED — Esc to return] ", crashes.len())
    } else {
        format!(" Crashes ({}) [Enter to drill in] ", crashes.len())
    };

    let table = Table::new(rows, widths)
        .header(header)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(border_style)
                .title(title),
        )
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");

    f.render_stateful_widget(table, area, &mut app.crash_state);
}

fn render_cluster_preview(f: &mut Frame, app: &TuiApp, area: Rect) {
    let rchunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(area);

    let (repro_title, repro_text, sample_title, sample_text) = if let Some(cluster) = app.selected_cluster() {
        let crashes = app.selected_cluster_crashes();
        let bucket_tag = cluster
            .bucket
            .as_deref()
            .filter(|b| !b.is_empty())
            .map(|b| format!(" · {b}"))
            .unwrap_or_default();
        let (title, preview) = if app.cluster_drilled {
            if let Some(cr) = app.crash_state.selected().and_then(|i| crashes.get(i)) {
                (
                    format!(" Reproducer (Crash #{} — {}B{bucket_tag}) ", cr.id, cr.len),
                    cr.preview.clone(),
                )
            } else {
                (
                    format!(" Reproducer (Cluster #{}{bucket_tag}) ", cluster.id),
                    cluster.smallest_preview.clone(),
                )
            }
        } else {
            (
                format!(" Reproducer (Cluster #{}{bucket_tag}) ", cluster.id),
                cluster.smallest_preview.clone(),
            )
        };
        let now = app.snapshot.loaded_at;
        let first_age = format_duration(now.saturating_sub(cluster.first_seen_at.max(0) as u64));
        let last_age = format_duration(now.saturating_sub(cluster.last_seen_at.max(0) as u64));
        let sample_title = format!(" Sample Output (first: {first_age} ago, last: {last_age} ago) ");
        let sample = cluster
            .sample_output
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "(no sample output)".to_string());
        (title, preview, sample_title, sample)
    } else {
        (
            " Reproducer ".to_string(),
            "(no cluster selected)".to_string(),
            " Sample Output ".to_string(),
            "(no cluster selected)".to_string(),
        )
    };

    let repro_widget = Paragraph::new(repro_text)
        .wrap(Wrap { trim: false })
        .block(Block::default().borders(Borders::ALL).title(repro_title));
    f.render_widget(repro_widget, rchunks[0]);

    let sample_widget = Paragraph::new(sample_text)
        .wrap(Wrap { trim: false })
        .style(Style::default().fg(Color::Gray))
        .block(Block::default().borders(Borders::ALL).title(sample_title));
    f.render_widget(sample_widget, rchunks[1]);
}

fn render_stability_tab(f: &mut Frame, app: &mut TuiApp, area: Rect) {
    let (table_area, detail_area) = if app.show_unstable_detail {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(area);
        (chunks[0], Some(chunks[1]))
    } else {
        (area, None)
    };

    let header = Row::new([
        "ID",
        "WORKER",
        "FUZZER",
        "NOISY",
        "QUAR",
        "LEN",
        "TRACE HASH",
        "NOISY EDGES",
        "PREVIEW",
    ])
    .style(
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
    );

    let rows: Vec<Row> = app
        .snapshot
        .unstable_entries
        .iter()
        .map(|u| {
            let quar = if u.quarantined { "YES" } else { "no" };
            let quar_style = if u.quarantined {
                Style::default().fg(Color::LightRed)
            } else {
                Style::default().fg(Color::DarkGray)
            };
            let trace = u
                .trace_hash
                .map(|h| format!("{:016x}", h as u64))
                .unwrap_or_else(|| "-".to_string());
            let edges = u
                .unstable_edge_ids
                .as_deref()
                .unwrap_or("-")
                .to_string();
            Row::new([
                Cell::from(format!("#{}", u.id)),
                Cell::from(u.worker.clone()),
                Cell::from(u.fuzzer.clone()),
                Cell::from(u.unstable_edges.to_string()).style(Style::default().fg(Color::Yellow)),
                Cell::from(quar).style(quar_style),
                Cell::from(format!("{}B", u.len)),
                Cell::from(trace),
                Cell::from(edges),
                Cell::from(single_line_preview(&u.preview, 40)),
            ])
        })
        .collect();

    let widths = [
        Constraint::Length(6),
        Constraint::Length(12),
        Constraint::Length(12),
        Constraint::Length(6),
        Constraint::Length(5),
        Constraint::Length(7),
        Constraint::Length(16),
        Constraint::Length(16),
        Constraint::Min(14),
    ];

    let title = if app.show_unstable_detail {
        format!(
            " Unstable Entries (top {}) [Enter/Esc: close preview] ",
            app.snapshot.unstable_entries.len()
        )
    } else {
        format!(
            " Unstable Entries (top {}) [Enter: preview input] ",
            app.snapshot.unstable_entries.len()
        )
    };

    let unstable_table = Table::new(rows, widths)
        .header(header)
        .block(Block::default().borders(Borders::ALL).title(title))
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");
    f.render_stateful_widget(unstable_table, table_area, &mut app.unstable_state);

    if let Some(detail_rect) = detail_area {
        render_unstable_detail(f, app, detail_rect);
    }
}

fn render_unstable_detail(f: &mut Frame, app: &TuiApp, area: Rect) {
    let Some(u) = app.selected_unstable() else {
        let p = Paragraph::new("(no unstable entry selected)").block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Unstable Input Preview "),
        );
        f.render_widget(p, area);
        return;
    };

    let trace = u
        .trace_hash
        .map(|h| format!("0x{:016x}", h as u64))
        .unwrap_or_else(|| "-".to_string());
    let quar = if u.quarantined { "yes" } else { "no" };
    let build_str = format_opt_build(u.build_id);
    let edges = u.unstable_edge_ids.as_deref().unwrap_or("-");

    let mut lines: Vec<Line> = vec![
        Line::from(vec![
            Span::styled(
                format!("Entry #{}", u.id),
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(
                    " | worker={} | fuzzer={} | build={} | len={}B | noisy={} | quarantined={} | trace_hash={}",
                    u.worker, u.fuzzer, build_str, u.len, u.unstable_edges, quar, trace
                ),
                Style::default().fg(Color::White),
            ),
        ]),
        Line::from(vec![
            Span::styled("Noisy edge IDs: ", Style::default().fg(Color::DarkGray)),
            Span::styled(edges, Style::default().fg(Color::Yellow)),
        ]),
        Line::from(Span::styled(
            "── ASCII Preview ──",
            Style::default().fg(Color::DarkGray),
        )),
    ];

    for preview_line in u.detail_preview.lines() {
        lines.push(Line::from(preview_line.to_string()));
    }

    let scroll_hint = if app.unstable_preview_scroll > 0 {
        format!(" [scroll: +{}, J/K/PgUp/PgDn] ", app.unstable_preview_scroll)
    } else {
        " [J/K/PgUp/PgDn: scroll] ".to_string()
    };

    let detail = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .scroll((app.unstable_preview_scroll, 0))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan))
                .title(format!(" Unstable Input Preview{scroll_hint}")),
        );
    f.render_widget(detail, area);
}

fn render_builds_tab(f: &mut Frame, app: &mut TuiApp, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    // Top: Navigable Builds table
    let now = app.snapshot.loaded_at;
    let bheader = Row::new(["ID", "FUZZER", "BINARY SHA", "FUZZKIT", "AGE", "TARGET VERSIONS"]).style(
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
    );

    let brows: Vec<Row> = app
        .snapshot
        .builds
        .iter()
        .map(|b| {
            let sha: String = b.binary_sha256.chars().take(12).collect();
            let fk = b.fuzzkit_commit.as_deref().unwrap_or("-").to_string();
            let age = if b.created_at > 0 && now >= b.created_at as u64 {
                format_duration(now - b.created_at as u64)
            } else {
                "-".to_string()
            };
            Row::new([
                Cell::from(format!("#{}", b.id)),
                Cell::from(b.fuzzer.clone()),
                Cell::from(sha),
                Cell::from(fk),
                Cell::from(age),
                Cell::from(b.target_versions.clone()),
            ])
        })
        .collect();

    let bwidths = [
        Constraint::Length(5),
        Constraint::Length(14),
        Constraint::Length(13),
        Constraint::Length(10),
        Constraint::Length(11),
        Constraint::Min(18),
    ];

    let builds_table = Table::new(brows, bwidths)
        .header(bheader)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(" Registered Builds ({}) ", app.snapshot.builds.len())),
        )
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");
    f.render_stateful_widget(builds_table, chunks[0], &mut app.build_state);

    // Bottom: Selected Build Detail pane
    render_build_detail(f, app, chunks[1]);
}

fn render_build_detail(f: &mut Frame, app: &TuiApp, area: Rect) {
    let Some(b) = app.selected_build() else {
        let p = Paragraph::new("(no build selected)").block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Build Detail "),
        );
        f.render_widget(p, area);
        return;
    };

    let now = app.snapshot.loaded_at;
    let age = if b.created_at > 0 && now >= b.created_at as u64 {
        format!("{} ago", format_duration(now - b.created_at as u64))
    } else {
        "-".to_string()
    };
    let fk = b.fuzzkit_commit.as_deref().unwrap_or("-");
    let pretty_versions = serde_json::from_str::<serde_json::Value>(&b.target_versions)
        .and_then(|v| serde_json::to_string_pretty(&v))
        .unwrap_or_else(|_| b.target_versions.clone());

    let mut lines: Vec<Line> = vec![
        Line::from(vec![
            Span::styled("Build: ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                format!("#{} ({})", b.id, b.fuzzer),
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("binary_sha256: ", Style::default().fg(Color::DarkGray)),
            Span::styled(b.binary_sha256.clone(), Style::default().fg(Color::White)),
        ]),
        Line::from(vec![
            Span::styled("fuzzkit_commit: ", Style::default().fg(Color::DarkGray)),
            Span::styled(fk.to_string(), Style::default().fg(Color::Yellow)),
            Span::styled("   created_at: ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                format!("{} ({})", b.created_at, age),
                Style::default().fg(Color::White),
            ),
        ]),
        Line::from(Span::styled(
            "target_versions:",
            Style::default().fg(Color::DarkGray),
        )),
    ];

    for vline in pretty_versions.lines() {
        lines.push(Line::from(Span::styled(
            format!("  {vline}"),
            Style::default().fg(Color::Green),
        )));
    }

    let detail = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(" Build #{} Detail ", b.id)),
        );
    f.render_widget(detail, area);
}

fn render_logs_tab(f: &mut Frame, app: &TuiApp, area: Rect) {
    let title = match &app.logs_dir {
        Some(dir) => format!(
            " Logs: {} ({} lines{}) ",
            dir.join(app.log_source.filename()).display(),
            app.snapshot.logs.len(),
            if app.log_follow { " · FOLLOW" } else { "" }
        ),
        None => " Logs — pass --logs-dir to enable log tailing ".to_string(),
    };

    let visible_height = area.height.saturating_sub(2) as usize;
    let total = app.snapshot.logs.len();

    let content: Vec<Line> = if total == 0 {
        vec![Line::from(Span::styled(
            "(no log lines available)",
            Style::default().fg(Color::DarkGray),
        ))]
    } else {
        let start = if app.log_follow {
            total.saturating_sub(visible_height.max(1))
        } else {
            let max_start = total.saturating_sub(visible_height.max(1));
            app.log_scroll
                .saturating_sub(visible_height.saturating_sub(1))
                .min(max_start)
        };
        app.snapshot.logs[start..]
            .iter()
            .map(|l| Line::from(l.as_str()))
            .collect()
    };

    let p = Paragraph::new(content)
        .wrap(Wrap { trim: false })
        .block(Block::default().borders(Borders::ALL).title(title));
    f.render_widget(p, area);
}

fn render_footer(f: &mut Frame, app: &TuiApp, area: Rect) {
    let ctx = match app.active_tab {
        TabKind::Fleet => format!(
            "j/k:select  s:sort({})  Enter:detail  ",
            app.worker_sort.label()
        ),
        TabKind::Clusters => {
            if app.cluster_drilled {
                "j/k:select crash  Esc:back to clusters  ".to_string()
            } else {
                "j/k:select cluster  Enter:drill crashes  ".to_string()
            }
        }
        TabKind::Stability => "j/k:select  Enter:preview input  Esc:close  ".to_string(),
        TabKind::Builds => "j/k:select build  ".to_string(),
        TabKind::Logs => format!(
            "l:switch({})  j/k/PgUp/PgDn:scroll  G:bottom  ",
            app.log_source.toggle().filename()
        ),
    };

    let footer = Paragraph::new(Line::from(vec![
        Span::styled(
            " 1-5/Tab:tabs  ",
            Style::default().fg(Color::Cyan),
        ),
        Span::styled(ctx, Style::default().fg(Color::Gray)),
        Span::styled("r:refresh  q:quit", Style::default().fg(Color::DarkGray)),
    ]));
    f.render_widget(footer, area);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stats::WorkerStatsSnapshot;
    use crate::store::SqliteStore;
    use ratatui::backend::TestBackend;
    use rusqlite::params;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(prefix: &str) -> PathBuf {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fuzzkit-tui-test-{prefix}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn populate_test_db(db_path: &Path) {
        let store = SqliteStore::open(db_path).expect("open SqliteStore");

        let b1 = store
            .register_build(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "prism_parse",
                Some("deadbeef"),
                r#"{"prism":"1.2.3"}"#,
            )
            .expect("register build 1");
        let b2 = store
            .register_build(
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "prism_parse",
                Some("cafebabe"),
                r#"{"prism":"1.2.4"}"#,
            )
            .expect("register build 2");

        // Entries + unstable calibration
        let sha1 = store
            .insert_testcase("w0", "prism_parse", b1, "afl", b"def foo; 1 + 2; end\n", None, Some(120), None)
            .expect("insert testcase 1");
        let sha2 = store
            .insert_testcase("w1", "prism_parse", b2, "afl", &[0x00, 0x01, 0xff, 0xfe, 0x7f], None, Some(250), None)
            .expect("insert testcase 2");

        store
            .record_calibration(b1, &sha1, 20, 0x1234_5678, 3, &[11, 22, 33], true)
            .expect("record calibration 1");
        store
            .record_calibration(b2, &sha2, 5, 0x9999_0001, 0, &[], false)
            .expect("record calibration 2");

        // Crashes
        let crash_sha1 = store
            .insert_crash("w0", "prism_parse", b1, "afl", b"class A < B; end\n", Some(11))
            .expect("insert crash 1");
        let crash_sha2 = store
            .insert_crash("w1", "prism_parse", b2, "afl", &[0xde, 0xad, 0xbe, 0xef], Some(6))
            .expect("insert crash 2");

        // Populate clusters & link crashes directly via rusqlite
        let conn = Connection::open(db_path).expect("open conn for cluster setup");
        let now = now_unix() as i64;
        conn.execute(
            "INSERT INTO clusters
                (signature, bucket, first_build_id, last_build_id, fixed_build_id,
                 first_seen_at, last_seen_at, count, smallest_sha256, smallest_len,
                 status, sample_output)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                "SIGSEGV: pm_parse_expression",
                "segv",
                b1,
                b2,
                Option::<i64>::None,
                now - 120,
                now,
                2i64,
                crash_sha1.as_slice(),
                17i64,
                "open",
                "AddressSanitizer: SEGV on unknown address 0x0000",
            ],
        )
        .expect("insert open cluster");
        let c1_id = conn.last_insert_rowid();

        conn.execute(
            "INSERT INTO clusters
                (signature, bucket, first_build_id, last_build_id, fixed_build_id,
                 first_seen_at, last_seen_at, count, smallest_sha256, smallest_len,
                 status, sample_output)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                "SIGABRT: assert_valid_utf8",
                "abort",
                b1,
                b1,
                b2,
                now - 300,
                now - 200,
                1i64,
                crash_sha2.as_slice(),
                4i64,
                "fixed",
                "Assertion failed: valid utf8",
            ],
        )
        .expect("insert fixed cluster");
        let c2_id = conn.last_insert_rowid();

        conn.execute(
            "UPDATE crashes SET cluster_id = ?1, state = 'triaged', verified_build_id = ?2 WHERE sha256 = ?3",
            params![c1_id, b2, crash_sha1.as_slice()],
        )
        .expect("link crash 1");
        conn.execute(
            "UPDATE crashes SET cluster_id = ?1, state = 'fixed', verified_build_id = ?2 WHERE sha256 = ?3",
            params![c2_id, b2, crash_sha2.as_slice()],
        )
        .expect("link crash 2");

        // Worker stats + stats_history across 3 timestamps
        let base_ts = now.saturating_sub(20) as u64;
        for step in 0..3u64 {
            let ts = base_ts + step * 5;
            store
                .upsert_worker_stats(
                    &WorkerStatsSnapshot {
                        worker_id: "w0".to_string(),
                        start_time: base_ts.saturating_sub(60),
                        last_update: ts,
                        execs_done: 1000 * (step + 1),
                        execs_per_sec: 1500.0 + (step as f64) * 100.0,
                        corpus_count: 50 + step * 5,
                        edges_found: 1200 + step * 50,
                        map_size: 65536,
                        saved_crashes: 1,
                        saved_hangs: 0,
                        stability: Some(98.5),
                        rss_kb: 128_000,
                    },
                    true,
                )
                .expect("upsert w0");

            store
                .upsert_worker_stats(
                    &WorkerStatsSnapshot {
                        worker_id: "w1".to_string(),
                        start_time: base_ts.saturating_sub(60),
                        last_update: ts,
                        execs_done: 800 * (step + 1),
                        execs_per_sec: 1200.0 + (step as f64) * 50.0,
                        corpus_count: 40 + step * 4,
                        edges_found: 1400 + step * 40,
                        map_size: 65536,
                        saved_crashes: 1,
                        saved_hangs: 2,
                        stability: Some(95.0),
                        rss_kb: 256_000,
                    },
                    true,
                )
                .expect("upsert w1");
        }
    }

    #[test]
    fn load_snapshot_reads_populated_db_accurately() {
        let dir = temp_dir("populated");
        let db_path = dir.join("corpus.db");
        let logs_dir = dir.join("logs");
        fs::create_dir_all(&logs_dir).expect("mkdir logs");
        fs::write(logs_dir.join("libafl.log"), "line 1\nline 2\nline 3\n").expect("write log");

        populate_test_db(&db_path);

        let snap = load_snapshot(&db_path, Some(&logs_dir), LogSource::Libafl);
        assert!(snap.db_ready, "expected db_ready=true, err={:?}", snap.last_error);
        assert_eq!(snap.workers.len(), 2);
        assert_eq!(snap.unique_blobs, 4);
        assert_eq!(snap.total_entries, 2);
        assert_eq!(snap.total_crashes_db, 2);
        assert_eq!(snap.builds.len(), 2);
        assert_eq!(snap.logs.len(), 3);

        // Per-worker unstable/quarantined aggregates
        let w0 = snap.workers.iter().find(|w| w.worker == "w0").expect("w0");
        assert_eq!(w0.unstable_cnt, 1);
        assert_eq!(w0.quarantined_cnt, 1);
        assert_eq!(w0.fuzzer, "prism_parse");
        assert!(w0.build_id.is_some());

        // Sparkline aggregation: 3 time buckets, fleet eps summed, edges maxed, rss summed
        assert_eq!(snap.history_eps.len(), 3);
        assert_eq!(snap.history_eps[0], 2700); // 1500 + 1200
        assert_eq!(snap.history_eps[2], 3000); // 1700 + 1300
        assert_eq!(snap.history_edges[0], 1400); // max(1200, 1400)
        assert_eq!(snap.history_edges[2], 1480); // max(1300, 1480)
        assert_eq!(snap.history_rss[0], 384_000); // 128000 + 256000
        assert_eq!(snap.worker_history.get("w0").map(|v| v.len()), Some(3));

        // Clusters ordered open first
        assert_eq!(snap.clusters.len(), 2);
        assert_eq!(snap.clusters[0].status, "open");
        assert_eq!(snap.clusters[1].status, "fixed");
        assert!(snap.clusters[0].smallest_preview.contains("class A < B"));
        assert!(snap.clusters[1].smallest_preview.contains("de ad be ef"));

        // Cluster crash grouping
        let c0_crashes = snap
            .cluster_crashes
            .get(&snap.clusters[0].id)
            .expect("c0 crashes");
        assert_eq!(c0_crashes.len(), 1);
        assert_eq!(c0_crashes[0].worker, "w0");

        // Unstable entries
        assert_eq!(snap.unstable_entries.len(), 1);
        assert_eq!(snap.unstable_entries[0].unstable_edges, 3);
        assert!(snap.unstable_entries[0].quarantined);
        assert!(snap.unstable_entries[0].build_id.is_some());
        assert!(snap.unstable_entries[0].detail_preview.contains("def foo; 1 + 2; end"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_snapshot_nonexistent_db_returns_waiting_cleanly() {
        let dir = temp_dir("missing");
        let missing_db = dir.join("does_not_exist.db");
        let snap = load_snapshot(&missing_db, None, LogSource::Libafl);
        assert!(!snap.db_ready);
        assert!(snap.last_error.is_none());
        assert!(snap.workers.is_empty());
        assert!(snap.clusters.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn format_preview_handles_utf8_and_binary() {
        let utf8 = format_preview(b"def hello\n  puts 'world'\nend", 256);
        assert!(utf8.contains("def hello"));
        assert!(utf8.contains("puts 'world'"));

        let bin = format_preview(&[0x00, 0x01, 0xfe, 0xff, 0x41], 256);
        assert!(bin.contains("0000: 00 01 fe ff 41"));
        assert!(bin.contains("|....A|"));

        assert_eq!(format_preview(b"", 64), "(empty)");
    }

    #[test]
    fn headless_test_backend_renders_all_tabs_at_120x36_and_80x24() {
        let dir = temp_dir("render");
        let db_path = dir.join("corpus.db");
        let logs_dir = dir.join("logs");
        fs::create_dir_all(&logs_dir).expect("mkdir logs");
        fs::write(
            logs_dir.join("libafl.log"),
            "2026-12-27 starting fleet\n2026-12-27 worker w0 ready\n",
        )
        .expect("write log");
        populate_test_db(&db_path);

        for (w, h) in [(120u16, 36u16), (80u16, 24u16)] {
            let backend = TestBackend::new(w, h);
            let mut terminal = Terminal::new(backend).expect("create TestBackend terminal");
            let mut app = TuiApp::new(
                db_path.clone(),
                Some(logs_dir.clone()),
                Some("test-campaign".to_string()),
                500,
            );
            app.refresh();

            for tab in [
                TabKind::Fleet,
                TabKind::Clusters,
                TabKind::Stability,
                TabKind::Builds,
                TabKind::Logs,
            ] {
                app.active_tab = tab;
                terminal.draw(|f| render(f, &mut app)).expect("draw tab");
            }

            // Also verify Fleet with worker detail expanded and Clusters drilled in
            app.active_tab = TabKind::Fleet;
            app.show_worker_detail = true;
            terminal
                .draw(|f| render(f, &mut app))
                .expect("draw fleet with worker detail");

            app.active_tab = TabKind::Clusters;
            app.cluster_drilled = true;
            terminal
                .draw(|f| render(f, &mut app))
                .expect("draw clusters drilled");

            // Verify Stability tab: pressing Enter opens detail preview, Esc closes it
            app.active_tab = TabKind::Stability;
            assert!(!app.show_unstable_detail);
            app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
            assert!(app.show_unstable_detail);
            terminal
                .draw(|f| render(f, &mut app))
                .expect("draw stability with unstable detail");
            let buf_text: String = terminal
                .backend()
                .buffer()
                .content()
                .iter()
                .map(|c| c.symbol())
                .collect();
            assert!(
                buf_text.contains("Unstable Input Preview"),
                "expected Unstable Input Preview pane in {w}x{h} buffer"
            );
            assert!(
                buf_text.contains("def foo; 1 + 2; end"),
                "expected ASCII preview of unstable input in {w}x{h} buffer"
            );
            app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
            assert!(!app.show_unstable_detail);

            // Verify Builds tab navigation and detail pane rendering
            app.active_tab = TabKind::Builds;
            app.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE));
            terminal
                .draw(|f| render(f, &mut app))
                .expect("draw builds tab after nav");
            let builds_buf: String = terminal
                .backend()
                .buffer()
                .content()
                .iter()
                .map(|c| c.symbol())
                .collect();
            assert!(
                builds_buf.contains("binary_sha256:"),
                "expected build detail pane in {w}x{h} buffer"
            );

            // Verify 1-5 tab shortcuts and Tab/BackTab cycling
            for (ch, expected) in [
                ('1', TabKind::Fleet),
                ('2', TabKind::Clusters),
                ('3', TabKind::Stability),
                ('4', TabKind::Builds),
                ('5', TabKind::Logs),
            ] {
                app.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
                assert_eq!(app.active_tab, expected);
            }
            app.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
            assert_eq!(app.active_tab, TabKind::Fleet);
            app.handle_key(KeyEvent::new(KeyCode::BackTab, KeyModifiers::NONE));
            assert_eq!(app.active_tab, TabKind::Logs);
        }

        // Also verify waiting screen renders cleanly at 80x24
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).expect("TestBackend");
        let mut waiting_app = TuiApp::new(dir.join("missing.db"), None, None, 500);
        waiting_app.refresh();
        terminal
            .draw(|f| render(f, &mut waiting_app))
            .expect("draw waiting screen");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_tui_target_discovers_dir_afl_and_db_file() {
        let dir = temp_dir("discover");
        let ws = dir.join("fuzz-prism");
        let afl = ws.join("afl");
        let logs = ws.join("logs");
        fs::create_dir_all(&afl).expect("mkdir afl");
        fs::create_dir_all(&logs).expect("mkdir logs");
        let db_file = ws.join("corpus.db");
        fs::write(&db_file, b"").expect("touch corpus.db");

        // Workspace directory
        let (db, logs_dir, title) = resolve_tui_target(Some(ws.clone()), None, None, None);
        assert_eq!(db, db_file);
        assert_eq!(logs_dir, Some(logs.clone()));
        assert_eq!(title.as_deref(), Some("prism"));

        // afl/ subdirectory resolves ../corpus.db and ../logs
        let (db, logs_dir, title) = resolve_tui_target(Some(afl), None, None, None);
        assert_eq!(db, db_file);
        assert_eq!(logs_dir, Some(logs.clone()));
        assert_eq!(title.as_deref(), Some("prism"));

        // Direct .db file
        let (db, logs_dir, title) =
            resolve_tui_target(Some(db_file.clone()), None, None, Some("custom".to_string()));
        assert_eq!(db, db_file);
        assert_eq!(logs_dir, Some(logs));
        assert_eq!(title.as_deref(), Some("custom"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn summarize_snapshot_serializes_populated_snapshot() {
        let dir = temp_dir("summary");
        let db_path = dir.join("corpus.db");
        populate_test_db(&db_path);

        let snap = load_snapshot(&db_path, None, LogSource::Libafl);
        let summary = summarize_snapshot(&snap);

        assert!(summary.db_ready);
        assert_eq!(summary.workers_alive, 2);
        assert_eq!(summary.workers_total, 2);
        assert!(summary.uptime_sec >= 60);
        assert_eq!(summary.total_execs, 5400); // 3000 + 2400
        assert!((summary.fleet_eps - 3000.0).abs() < 1e-6); // 1700.0 + 1300.0
        assert_eq!(summary.max_edges, 1480); // max(1300, 1480)
        assert_eq!(summary.unique_blobs, 4);
        assert_eq!(summary.open_clusters, 1);
        assert_eq!(summary.fixed_clusters, 1);
        assert_eq!(summary.total_crashes, 2);
        assert_eq!(summary.total_rss_kb, 384_000); // 128_000 + 256_000

        let json = serde_json::to_string(&summary).expect("serialize SnapshotSummary");
        let parsed: serde_json::Value =
            serde_json::from_str(&json).expect("parse SnapshotSummary JSON");

        assert_eq!(parsed["db_ready"], true);
        assert_eq!(parsed["workers_alive"], 2);
        assert_eq!(parsed["workers_total"], 2);
        assert_eq!(parsed["uptime_sec"], summary.uptime_sec);
        assert_eq!(parsed["total_execs"], 5400);
        assert_eq!(parsed["fleet_eps"], 3000.0);
        assert_eq!(parsed["max_edges"], 1480);
        assert_eq!(parsed["unique_blobs"], 4);
        assert_eq!(parsed["open_clusters"], 1);
        assert_eq!(parsed["fixed_clusters"], 1);
        assert_eq!(parsed["total_crashes"], 2);
        assert_eq!(parsed["total_rss_kb"], 384_000);

        let _ = fs::remove_dir_all(&dir);
    }
}
