# Why LibAFL (`fuzzkit-libafl`) Replaced `afl-fuzz`

`fuzzkit` now uses **[`fuzzkit-libafl`](../engine/libafl/README.md)**—a custom Rust/LibAFL (`0.15.4`) forkserver fuzzing engine prebuilt at `/usr/local/bin/fuzzkit-libafl` inside `ruby-fuzzer:latest` (Ruby 4.1.0)—as its **sole** fuzzing runtime.

> [!IMPORTANT]
> **AFL++ compiler instrumentation and the forkserver protocol are still used.**
> Dropping `afl-fuzz` only replaces the *fuzzer runtime*. Every target binary in `fuzzkit` is still compiled with AFL++'s LLVM instrumentation (`afl-clang-fast`, `afl-clang-lto`, `pcguard`, `cmplog`, `AFL_LLVM_*` allowlists/denylists, and IJON) and executed over the AFL++ persistent-mode forkserver (`__AFL_INIT()` / `__AFL_LOOP()` / `__AFL_SHM_ID` / `__AFL_CMPLOG_SHM_ID`).

---

## Empirical Benchmarks

All measurements below were collected on the same hardware in hermetic `ext4` containers (`ruby-fuzzer:latest`, Ruby 4.1.0).

### 1. Like-for-Like Throughput & Coverage (`oj`, 16 workers, ~11 min)

Both engines ran the exact same `oj` binaries, seed corpus, worker topology, and UBSan ignorelist for ~11 minutes across 16 workers:

| Metric | `afl-fuzz` | `fuzzkit-libafl` | Delta |
| :--- | ---: | ---: | :--- |
| **Fleet Throughput** | `18,837 exec/s` | **`22,202–22,500 exec/s`** | **+18–20% faster** |
| **C Line Coverage** | `42.53%` | `41.98%` | Parity |
| **C Branch Coverage** | `39.33%` | `38.65%` | Parity |
| **Corpus Storage** | 16 per-worker `queue/` dirs | **`2.4 MB` `corpus.db`** (1 inode) | Eliminates queue bloat |
| **Max Worker RSS** | — | **`25.2 MB`** | Bounded & predictable |

### 2. High-Throughput Differential XML (`xml`, 15 min, Ruby 4.1.0)

Running star-topology XML differential fuzzing (`Ox` + `Nokogiri` + `REXML` vs. `libexpat`) on `fuzzkit-libafl`:

| Campaign | Duration | Total Execs | Throughput | Edges Found | Corpus DB Size |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **`xml`** (raw-byte) | 15 min | **107.1M** | **113,421 exec/s** | `4,916` | `4.3 MB` |
| **`xml_hybrid`** (`libxmlgen.so` + LLMP) | 21 min | **79.4M** | **62,981 exec/s** | **`5,063`** (**+147 edges**, **+2.92% Ruby line cov**) | Single `corpus.db` |

In `xml_hybrid`, 4 `BytecodePluginMutator` workers render balanced XML in-process via `dlopen`'d `libxmlgen.so` and broadcast structured documents over LLMP directly to 12 raw-byte workers—delivering **+147 edges** and **+2.92% Ruby line coverage** over raw `xml` with **zero bridge process** and **no separate `afl-gen` sync group**.

---

## Six Architectural Advantages

### 1. Dynamic Map Sizing (`build_dynamic_map`)
AFL++ harnesses vary dramatically in edge count: a C-extension gem like `oj` uses ~12 KB of edges, whereas CRuby's full VM uses ~240–400 KB. `fuzzkit-libafl` builds its `ForkserverExecutor` via `build_dynamic_map`, which negotiates the exact `FS_OPT_MAPSIZE` from the forkserver and truncates `StdMapObserver` *before* constructing `MaxMapFeedback` and `StdWeightedScheduler`. Instead of scanning and zeroing an oversized 300 KB map on every execution, small harnesses keep both their live bitmap and history map hot in L1 cache (accounting for a **+42% exec/s** jump on `oj`).

### 2. Zero-Copy LLMP Shared-Memory & Distributed B2B Sync
`afl-fuzz` synchronizes workers by polling sibling `queue/` directories on disk every `AFL_SYNC_TIME` seconds, reading files through the kernel VFS, and re-running external `-F` foreign-sync exports from separate bridge processes. `fuzzkit-libafl` replaces filesystem polling with **LLMP (Low-Level Message Passing)** over shared memory: interesting testcases—along with structured metadata—propagate between workers in microseconds with zero directory scans and zero bridge processes. Across hosts, brokers can link directly over TCP via `--peer-broker <host:port>` (`llmp_bind_public`; see [`docs/distributed_campaigns.md`](distributed_campaigns.md)).

### 3. Single SQLite WAL `corpus.db` with SHA-256 & Trace-Hash Deduplication
Per-worker `afl-fuzz` `queue/` directories duplicate synced inputs across all 16–20 workers, burning hundreds of thousands of ext4 inodes and forcing periodic compaction pauses (`bin/compact.rb`, now removed). `fuzzkit-libafl` writes all corpus items, build provenance, crashes, clusters, live worker snapshots, and time-series metrics to a single SQLite WAL database (`corpus.db`):

- **`blobs`**: content-addressed by SHA-256 (each unique input stored once across the entire fleet).
- **`builds`**: build provenance (`binary_sha256`, `fuzzer`, `fuzzkit_commit`, `target_versions`).
- **`entries`**: corpus-only records keyed with `build_id`, `trace_hash` (`(build_id, trace_hash)` deduplication), `unstable_edges`, `unstable_edge_ids`, and `quarantined` status.
- **`crashes`** & **`clusters`**: deduplicated crash records and live triage cluster state.
- **`worker_stats`** & **`stats_history`**: live 2s snapshots and 10s time-series replacing legacy per-worker `fuzzer_stats` and `plot_data` files.

All host/container observability tools—the LibAFL-native SQLite TUI (`runtime/status.rb`, Page 1 Overview + Page 2 Diagnostics & live `CLUSTERS` via direct `attach`, with no `tmux`), `bin/monitor.rb`, `./campaigns/<name>.rb monitor` (host-side HTTP monitor proxy), `bin/log_run.rb`, `bin/snapshot_corpus.rb`, `bin/stability_check.rb`, and `bin/queue_health.rb`—query `corpus.db` directly.

### 4. In-Process C `gen_render` Plugins (`BytecodePluginMutator`)
Previously, hybrid campaigns required a separate Ruby generator harness (`harnesses/*_gen/harness.rb`), a second AFL++ sync group (`afl-gen`), and a Ruby `bytecode_bridge.rb` daemon polling queues and writing materialized files for AFL++ `-F` foreign sync.

All 15 hybrid campaigns now use **14 in-process C `gen_render` shared-library plugins** (`harnesses/*/*_plugin.c` → `lib*_gen.so`, auto-built by `bin/topology.rb build`) loaded via `dlopen` inside `fuzzkit-libafl`:
- Supported structured formats: **XML, JSON, YAML, CBOR, MsgPack, HTTP/1.1, ZIP, TAR, SAML, JWT, GraphQL, Liquid, JMESPath, and Nokogiri DOM**.
- Generator workers mutate `BytecodeMeta` in Rust, render the target format in-process at native C speed (zero Ruby interpreter overhead), execute the *exact same* raw-byte target binary, and broadcast both the rendered payload and `BytecodeMeta` over LLMP to raw-byte workers in a single sync group.

### 5. Calibration, Trimming, Native CmpLog, Grimoire & Typed Metadata Over LLMP
Because LLMP transports typed Rust metadata alongside raw bytes, `fuzzkit-libafl` avoids `afl-fuzz`'s filename-encoding hacks and ships a full modern stage pipeline:
- **`FastCalibrationStage` & unstable-input quarantine**: measures per-input edge stability and quarantines noisy inputs above the configurable `FUZZ_MAX_UNSTABLE_FRAC` threshold (recording `unstable_edges`, `unstable_edge_ids`, and `quarantined` in `entries`).
- **`TrimStage`**: power-of-two chunk trimming that shrinks corpus entries without losing coverage.
- **Native `CmpLogStage` + bounded Redqueen colorization** (`src/cmplog.rs`): talks directly to the container's AFL++ `struct cmp_map` ABI (`__AFL_CMPLOG_SHM_ID`), caps binary-search colorization at 32 probes, harvests RTN tokens, and applies `I2SRandReplace`.
- **Grimoire generalization** (`GeneralizationStage`): infers grammar-like structure on worker `idx == 1` when no custom mutator/plugin is configured and broadcasts generalized finds over LLMP.
- **Typed `PmMeta` AST metadata**: carries `libprismmutator` AST focus and multi-armed bandit state natively across LLMP without stuffing metadata into queue filenames.

### 6. Controlled, Predictable Memory Footprint
Naive LibAFL configurations using `MapIndexesMetadata` (`.track_indices()` + `IndexesLenTimeMinimizerScheduler`) consume **~15.6 GB** across an 18-worker CRuby fleet (~866 MB/worker). `fuzzkit-libafl` uses `StdWeightedScheduler` with `MapNoveltiesMetadata` (`.track_novelties()`), keeping fleet-wide metadata overhead **under 2 MB** and worker RSS at **17–40 MB/worker** (`25.2 MB` max RSS on `oj`).

See [`engine/libafl/README.md`](../engine/libafl/README.md#metadata--memory-requirements) for the full per-component memory breakdown and upstream LibAFL `0.15.4` workaround notes.
