use crate::stats::{now_unix, WorkerStatsSnapshot};
use crate::store::SqliteStore;
use crate::topology::ResolvedWorker;
use libafl::monitors::stats::{ClientStats, ClientStatsManager, UserStatsValue};
use libafl::monitors::Monitor;
use libafl_bolts::ClientId;
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(Debug)]
pub struct SqliteBrokerMonitor {
    start_time: u64,
    last_flush: Instant,
    last_history: Instant,
    flush_interval: Duration,
    history_interval: Duration,
    db_path: PathBuf,
    workers: Vec<ResolvedWorker>,
    store: Option<SqliteStore>,
}

impl Clone for SqliteBrokerMonitor {
    fn clone(&self) -> Self {
        Self {
            start_time: self.start_time,
            last_flush: self.last_flush,
            last_history: self.last_history,
            flush_interval: self.flush_interval,
            history_interval: self.history_interval,
            db_path: self.db_path.clone(),
            workers: self.workers.clone(),
            store: None,
        }
    }
}

impl SqliteBrokerMonitor {
    pub fn new(db_path: PathBuf, workers: Vec<ResolvedWorker>) -> Self {
        let store = SqliteStore::open(&db_path).ok();
        Self {
            start_time: now_unix(),
            last_flush: Instant::now() - Duration::from_secs(10),
            last_history: Instant::now() - Duration::from_secs(60),
            flush_interval: Duration::from_secs(2),
            history_interval: Duration::from_secs(10),
            db_path,
            workers,
            store,
        }
    }

    fn flush(&mut self, client_stats_manager: &mut ClientStatsManager) {
        if self.last_flush.elapsed() < self.flush_interval {
            return;
        }
        self.last_flush = Instant::now();

        if self.store.is_none() {
            self.store = SqliteStore::open(&self.db_path).ok();
        }

        let record_history = self.last_history.elapsed() >= self.history_interval;
        if record_history {
            self.last_history = Instant::now();
        }

        let now = now_unix();
        let clients = client_stats_manager.client_stats();
        for (idx, worker) in self.workers.iter().enumerate() {
            // LibAFL Launcher assigns 1-based ClientIds (1..=N) to worker clients
            // (ClientId(0) is the broker). Never alias onto idx if a worker is absent.
            let Some(cs) = clients.get(&ClientId((idx + 1) as u32)) else {
                continue;
            };
            let snap = build_snapshot(worker, cs, self.start_time, now);
            if let Some(ref store) = self.store {
                let _ = store.upsert_worker_stats(&snap, record_history);
            }
        }
    }
}

fn build_snapshot(
    worker: &ResolvedWorker,
    cs: &ClientStats,
    start_time: u64,
    now: u64,
) -> WorkerStatsSnapshot {
    let (edges_found, actual_map_size) = cs
        .user_stats()
        .get("edges")
        .map(|u| match u.value() {
            UserStatsValue::Ratio(a, b) if *b > 0 => (*a, *b as usize),
            UserStatsValue::Ratio(a, _) => (*a, worker.map_size),
            UserStatsValue::Number(n) => (*n, worker.map_size),
            _ => (0, worker.map_size),
        })
        .unwrap_or((0, worker.map_size));

    let stability = cs.user_stats().get("stability").and_then(|u| match u.value() {
        UserStatsValue::Ratio(a, b) if *b > 0 => Some((*a as f64 / *b as f64) * 100.0),
        UserStatsValue::Float(f) => Some(*f),
        UserStatsValue::Percent(p) => Some(*p * 100.0),
        _ => None,
    });

    let timeouts = cs
        .user_stats()
        .get("timeouts")
        .map(|u| match u.value() {
            UserStatsValue::Number(n) => *n,
            _ => 0,
        })
        .unwrap_or(0);

    let rss_kb = cs
        .user_stats()
        .get("rss_kb")
        .map(|u| match u.value() {
            UserStatsValue::Number(n) => *n,
            _ => 0,
        })
        .unwrap_or(0);

    let elapsed = now.saturating_sub(start_time).max(1) as f64;
    let execs = cs.executions();
    let eps = execs as f64 / elapsed;

    WorkerStatsSnapshot {
        worker_id: worker.id.clone(),
        start_time,
        last_update: now,
        execs_done: execs,
        execs_per_sec: eps,
        corpus_count: cs.corpus_size(),
        edges_found,
        map_size: actual_map_size,
        saved_crashes: cs.objective_size(),
        saved_hangs: timeouts,
        stability,
        rss_kb,
    }
}

impl Monitor for SqliteBrokerMonitor {
    fn display(
        &mut self,
        client_stats_manager: &mut ClientStatsManager,
        _event_msg: &str,
        _sender_id: ClientId,
    ) -> Result<(), libafl::Error> {
        self.flush(client_stats_manager);
        Ok(())
    }
}
