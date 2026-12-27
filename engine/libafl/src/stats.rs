use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Default)]
pub struct WorkerStatsSnapshot {
    pub worker_id: String,
    pub start_time: u64,
    pub last_update: u64,
    pub execs_done: u64,
    pub execs_per_sec: f64,
    pub corpus_count: u64,
    pub edges_found: u64,
    pub map_size: usize,
    pub saved_crashes: u64,
    pub saved_hangs: u64,
    pub stability: Option<f64>,
    pub rss_kb: u64,
}

/// Returns current process resident set size (RSS) in KiB (Linux `/proc/self/statm`).
pub fn self_rss_kb() -> u64 {
    if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
        if let Some(pages_str) = statm.split_whitespace().nth(1) {
            if let Ok(pages) = pages_str.parse::<u64>() {
                let page_sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
                if page_sz > 0 {
                    return (pages * page_sz as u64) / 1024;
                }
            }
        }
    }
    0
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
