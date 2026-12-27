# `fuzzkit-libafl`

Shared Rust/LibAFL (`0.15.4`) forkserver fuzzing engine and **sole fuzzing runtime** for `fuzzkit` (prebuilt at `/usr/local/bin/fuzzkit-libafl` inside `ruby-fuzzer:latest` on Ruby 4.1.0). Executes AFL++-instrumented target binaries (`afl-clang-fast`, `afl-clang-lto`, `pcguard`, `cmplog`) over the AFL++ forkserver protocol, storing corpus, crashes, and telemetry in a single SQLite WAL database (`corpus.db`) with LLMP shared-memory sync.

For empirical benchmarks and the rationale for replacing `afl-fuzz` with `fuzzkit-libafl`, see [`docs/performance.md`](../../docs/performance.md).

## Architecture

- **Storage (`src/store.rs`)**: Single SQLite WAL database (`corpus.db`) with content-addressed `blobs` (SHA-256 deduplicated), `builds` (`binary_sha256`, `fuzzer`, `fuzzkit_commit`, `target_versions`), `entries` (corpus entries with `sync_group`, `build_id`, `trace_hash`, `unstable_edges`, `unstable_edge_ids`, `quarantined`, indexed on `(build_id, trace_hash)`), `crashes` (`state` = `'new'`/`'triaged'`/`'promoted'`, `found_build_id`, `verified_build_id`, `cluster_id`), `clusters` (`signature`, `status` = `'open'`/`'fixed'`, `fixed_build_id`, `smallest_sha256`, `minimized_sha256`), `worker_stats` (live snapshot every 2s), and `stats_history` (10s time-series). Eliminates ext4 inode exhaustion (~1k total files vs ~200k–600k for 16–18 AFL++ queues).
- **Interactive 5-Tab `ratatui` TUI & Workspace Snapshot (`src/tui.rs`)**:
  - `fuzzkit-libafl tui [dir]` takes a single optional positional workspace path (auto-discovering `corpus.db`, `logs/`, and campaign title; launched automatically by `./campaigns/<name>.rb attach` and `fuzzkit campaign <file> attach`) and renders five live tabs directly from `corpus.db`:
    1. **`[1] Fleet`**: live exec/s & coverage sparklines, sortable worker table, and `Enter` **Worker Detail** drill-down.
    2. **`[2] Clusters`**: deduplicated crash cluster list with hex/UTF-8 reproducer preview and `sample_output`.
    3. **`[3] Stability`**: unstable-edge diagnostics with `Enter` ASCII/hex unstable input preview.
    4. **`[4] Builds`**: build provenance (`binary_sha256`, `fuzzkit_commit`) and pretty-printed `target_versions`.
    5. **`[5] Logs`**: live tailing of `libafl.log` / `live_triage.log`.
  - `fuzzkit-libafl snapshot [dir]` takes the same optional positional workspace path and prints a compact JSON summary of `corpus.db`, powering live metrics discovery in the host Campaigns Hub TUI (`bin/tui.rb`, `./bin/campaign.rb tui`, `fuzzkit tui`).
- **Execution (`src/worker.rs`)**: `ForkserverExecutor::build_dynamic_map` negotiates the exact target `FS_OPT_MAPSIZE` and `__AFL_FUZZ_TESTCASE_BUF` shared-memory persistent mode (`__AFL_LOOP`), falling back to `/dev/shm`-backed stdin files for non-persistent targets (`cruby_exec`).
- **Broker-to-Broker (B2B) LLMP Sync (`--peer-broker`)**: Built with `libafl_bolts`'s `llmp_bind_public` feature so brokers can peer across containers or hosts via `--peer-broker HOST:PORT` (alias `--remote-broker-addr`), sharing interesting testcases and metadata over TCP in addition to local shared-memory LLMP.
- **Guided Stages**:
  - `FastCalibrationStage`: monotonic-clock (`Instant::now()`) 2-run calibration on local finds only, reporting stability to the broker, attaching `TraceHashMetadata` (64-bit FNV-1a hash of the classified coverage map), deduplicating entries per `(build_id, trace_hash)` in SQLite, recording per-entry `unstable_edges`/`unstable_edge_ids`, and quarantining noisy inputs (`quarantined = 1`, disabled from scheduling) when unstable edges exceed `FUZZ_MAX_UNSTABLE_FRAC` (default `0.15`, subject to `FUZZ_MIN_UNSTABLE_EDGES`, default `4`).
  - `TrimStage` (`src/trim.rs`): AFL++-style power-of-two chunk-removal trimming running once per locally calibrated, stable testcase right after `FastCalibrationStage`, preserving `TraceHashMetadata` equivalence and updating the trimmed blob in SQLite.
  - `CmpLogStage` (`src/cmplog.rs`): active on `-c <cmplog_bin>` workers; matches the container's 2026 AFL++ `struct cmp_map` ABI (`__AFL_CMPLOG_SHM_ID`, `151,519,232` bytes), performs bounded binary-search Redqueen colorization (max 32 probes), traces `CMP_TYPE_INS` / `CMP_TYPE_RTN` operands, harvests RTN tokens, and runs `I2SRandReplace`.
  - `GeneralizationStage` + Grimoire (`src/worker.rs`): active on worker `idx == 1` (when `N >= 2` and no custom mutator/grammar is configured), inferring structure without a grammar and broadcasting finds to peers over LLMP.
  - `AuxReplayStage` (`src/sand.rs`): SAND-style sanitizer replay on interesting finds when `-w` / `aux_fuzzer` is configured.
  - `libprismmutator` FFI (`src/prism_mutator.rs`) with typed `PmMeta` AST focus/bandit metadata transported natively over LLMP, JSON CFG grammars, and `dlopen`'d C `gen_render` bytecode plugins (`src/plugins.rs`, auto-built from `harnesses/*/*_plugin.c` → `lib*_gen.so` by `bin/topology.rb build`).

## Metadata & Memory Requirements

| Component / Metadata | Per-Testcase / Allocation Cost | Fleet Footprint (16–18 workers) | Notes |
|---|---:|---:|---|
| **`MapIndexesMetadata`** (`.track_indices()` + `IndexesLenTimeMinimizerScheduler`) | ~120–160 KB / favored testcase on CRuby (~15–20k hit edges) | **~15.6 GB** (~866 MB/worker) | **Do not enable** on large targets like CRuby. We use `StdWeightedScheduler` directly instead. |
| **`MapNoveltiesMetadata`** (`.track_novelties()`, required by `GeneralizationStage`) | ~8–80 B / testcase (newly discovered edges only) | **< 2 MB** across fleet | Safe on all targets; keeps worker RSS at **17–40 MB/worker**. |
| **`GeneralizedInputMetadata`** (Grimoire) | ~1–4× input length on worker `idx == 1` only | **< 5 MB** (single worker) | Bounded by `max_input_size` and isolated to one worker. |
| **`CmpValuesMetadata`** (CmpLog) | Replaced on each traced input (capped at 512 entries) | **< 64 KB** (`-c` workers only) | Not stored per-testcase in corpus. |
| **CmpLog SHM** (`__AFL_CMPLOG_SHM_ID`) | 144.5 MiB virtual (`struct cmp_map`), demand-paged | **~1–5 MB RSS** per `-c` worker | Only `headers` (128 KB) + `site_ids` (256 KB) are zeroed per trace. |
| **Coverage SHM** (`__AFL_SHM_ID`) | Pre-allocated 300 KB, truncated to `FS_OPT_MAPSIZE` | **~5 MB** total | Truncating observer to `12,352` B on `oj` keeps map + history in L1 cache (+42% exec/s). |
| **SQLite `corpus.db` (WAL)** | Deduplicated raw bytes + ~100 B metadata/row | **2.4 MB** (7.6k `oj`) / **11 MB** (21k CRuby) | 1 inode for all corpus blobs; in-RAM `seen_hashes` avoids redundant writes on LLMP sync. |

## Upstream LibAFL `0.15.4` Bugs & Workarounds

1. **`ForkserverExecutor::execute_input_uncounted` panics on 0-byte inputs**
   - **Location**: `libafl-0.15.4/src/executors/forkserver.rs:806`
   - **Cause**: `ForkserverExecutorBuilder` defaults `min_input_size` to `1`. When a stage such as `GeneralizationStage` probes an empty 0-byte input, `execute_input_uncounted` sets `input_size = self.min_input_size` (`1`) and calls `map_input_to_shmem(input, 1)`, which slices `&input[..1]` on a 0-length slice and panics (`range end index 1 out of range for slice of length 0`).
   - **Workaround**: Always pass `.min_input_size(0)` to `ForkserverExecutor::builder()` (applied in `src/worker.rs` and `src/cmplog.rs`).

2. **`CalibrationStage` panics on VM/container wall-clock jumps**
   - **Location**: `libafl-0.15.4/src/stages/calibrate.rs`
   - **Cause**: Measures execution time with `current_time()` (`SystemTime`), panicking with `The time seems to have jumped in ClibrationStage!` if the container clock steps backwards or jumps.
   - **Workaround**: Replaced with monotonic `FastCalibrationStage` (`std::time::Instant::now()`), which also skips re-calibrating LLMP-imported testcases.

3. **`Launcher` assigns 1-based `client_desc.id()` (`1..=N`)**
   - **Cause**: `ClientId(0)` is reserved for the broker; worker clients receive `1..=N`. Indexing `workers[client_desc.id()]` skips worker `0` (`main`), shifts every worker's stats by 1 relative to `broker.rs`, and causes worker `N` to exit immediately.
   - **Workaround**: Use `client_desc.id().saturating_sub(1)` in `src/worker.rs`, matching `ClientId((idx + 1) as u32)` in `src/broker.rs`.

4. **`ForkserverExecutor::build` does not truncate `StdMapObserver` to `FS_OPT_MAPSIZE`**
   - **Cause**: Only `build_dynamic_map` calls `map_observer.as_mut().truncate(dynamic_map_size)`. Using `.build(...)` with a 300 KB pre-allocated SHM scans/zeroes all 300 KB on every execution even when the target only has a 12 KB map.
   - **Workaround**: Build the executor with `build_dynamic_map` *before* constructing `MaxMapFeedback` and `StdWeightedScheduler`, passing `&executor.observers().0` so both the live map and history map are sized to `FS_OPT_MAPSIZE`.
