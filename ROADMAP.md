# Roadmap

This document tracks the longer-term architectural evolution of `fuzzkit`.
The guiding principle is **stability at the developer interface**: `campaigns/*.rb`, the container workflow, `FuzzKit`, and target harnesses remain unchanged, while the execution engine inside the container evolves to remove filesystem and synchronization bottlenecks.

---

## Core Initiative: Bespoke LibAFL Engine (Alongside AFL++)

Today, `fuzzkit` orchestrates multi-worker AFL++ fleets inside hermetic containers. That architecture has already produced 250+ public bugs across CRuby, Prism, mruby, ZRuby, and Ruby gems, and it maps cleanly onto OSS-Fuzz.

However, long multi-core runs (18+ workers over 24h+) expose structural limits of AFL++'s file-per-testcase design:
- **Inode & storage amplification**: 18 workers × 50k–100k tiny (~200-byte) inputs creates 1M–2M files on ext4 (~4 KiB block + 1 inode per file), hitting ext4 inode ceilings (~1.3M inodes on a 20 GiB volume in ~5 hours on `cruby`) while disk capacity is still half empty.
- **Redundant fleet copies**: cross-worker syncing duplicates the same ~50k–100k seeds up to 17× across sibling `queue/` directories.
- **Directory-polling sync overhead**: every sync cycle performs `O(workers × queue)` `opendir`/`readdir`/`stat` scans, introducing multi-second stalls at large corpus sizes and minutes of propagation latency for breakthrough seeds.
- **Filename-encoded metadata**: adaptive mutator state (such as `libprismmutator`'s dual-bandit operator arm and AST focus node `pm_a<arm>_n<type>_i<idx>`) has to be smuggled through POSIX filenames rather than attached as structured per-testcase metadata.

### Target Architecture

Build a bespoke Rust fuzzing engine on top of **LibAFL** inside the container, selectable via `--engine libafl` while keeping `--engine afl` as a first-class backend:

- **Developer interface stays identical**: `campaigns/*.rb` and `topology.resolved.json` remain the single source of truth for targets, mutators, worker policies, and oracles.
- **OSS-Fuzz compatibility preserved**: all C targets (`fuzz.cruby.*`, `fuzz.prism`, `fuzz.ox`, etc.) and `FuzzKit` Ruby harnesses continue speaking the standard `__AFL_LOOP` / `__AFL_SHM_ID` / SanitizerCoverage ABI, so every harness works unchanged under both LibAFL and AFL++ / OSS-Fuzz.

### Expected Benefits

| Area | Improvement | Expected Impact |
|---|---|---|
| **Database-backed `Corpus` (SQLite WAL / LMDB)** | Content-addressed `(sha256 -> payload)` table + lightweight per-worker queue index in a single DB file (crashes still materialized as plain files, plus an `export` CLI for standard tools). | Eliminates inode exhaustion and 17× synced seed duplication (~20× smaller on disk); removes `open`/`read`/`readdir` hot-loop and sync churn (**~10–25% sustained gain on CRuby**, **~15–40% on fast C targets**); enables multi-day 18+ core runs cleanly. |
| **LLMP shared-memory sync** | Lock-free shared-memory ring buffers + broker fan-out (and optional TCP bridge across machines). | Cuts cross-worker breakthrough seed propagation from minutes to **microseconds**, reducing duplicated fleet work and unlocking multi-host scaling. |
| **First-class `Testcase` metadata** | Store operator arm, tree-proximity focus (`node_idx`, `node_type`), IJON scores, exec time, and parent lineage natively on each `Testcase` / DB row instead of POSIX filenames. | Cleaner dual-bandit (`UCB1` / `Thompson` / `EXP3`) and hierarchical AST-focus scheduling, plus instant SQL queries for fleet telemetry and crash provenance. |
| **Provenance-guided minimization** | Use full DB ancestor chains (`P0 → … → Pk → Crash`) and exact parent-vs-crash diffs (across AST, havoc, splice, and CmpLog mutations) to drive AST reduction and edit-history bisection. | Pinpoints triggering edits even when havoc/splice/CmpLog landed the final mutation, identifies coupled multi-generation setup statements vs. inherited seed boilerplate, and cuts slow-target minimization probes dramatically. |
| **Composable `Feedback` & `Objective`** | Combine edge coverage, CmpLog, `MaxMapFeedback` (IJON GC/memory-bomb oracles), differential parser/VM oracles, and SAND-style sanitizer replay natively in one engine. | Simpler orchestration without wrapper glue, exact credit assignment per feedback channel, and lower per-worker memory overhead. |
| **In-process execution for C parsers** | Use LibAFL `InProcessExecutor` on pure C targets (`prism`, `ox`, `oj`, `psych`, `cbor`) where forkserver isolation isn't required. | **2–5× throughput** on fast C libraries by eliminating forkserver pipe round-trips (while retaining `ForkserverExecutor` for CRuby/mruby/hybrid targets). |

---

## Phased Plan

### Phase 1 — Historical CRuby Bug-Rediscovery Benchmark
- Pin a known-buggy CRuby commit (prior to a batch of previously fixed bugs) as a reproducible Magma-style benchmark.
- Measure **time-to-bug (TTB)** and **unique bugs found** across mutator/scheduler variants (`static` vs `ucb1` / `thompson` / `exp3` × `off` / `flat` / `tree` focus) and later AFL++ vs. LibAFL.
- Gives an objective, bug-centric metric beyond raw edge counts.

### Phase 2 — LibAFL Prototype (`--engine libafl`) on `prism`
- Implement a LibAFL runner with:
  - `CachedCorpus` backed by SQLite (WAL) with content-addressed payloads and crash export to plain files.
  - Multi-core `LLMP` launcher + live stats dashboard.
  - `libprismmutator` integration (FFI or native Rust mutator) with first-class `Testcase` metadata for dual-bandit + hierarchical AST tree-focus scheduling.
- Benchmark against AFL++ on throughput, edge coverage, RAM, disk/inode usage, and bug-finding rate.

### Phase 3 — Forkserver, `FuzzKit`, IJON, CmpLog, and SAND Parity
- Add `ForkserverExecutor` / persistent-mode support for `cruby`, `mruby`, and `*_hybrid` Ruby gem campaigns.
- Wire `MaxMapFeedback` to `FuzzKit`'s exact 64-bit shared-memory `ijon_max`/`ijon_min` and GC allocation-bomb oracles.
- Add CmpLog and SAND-style sanitizer replay objectives.

### Phase 4 — Topology IR Integration & Fleet Rollout
- Have the LibAFL runner consume `topology.resolved.json` directly so all existing `campaigns/*.rb` run seamlessly under `--engine libafl`.
- Keep `--engine afl` and OSS-Fuzz export fully supported and tested in CI.

---

## Pluggable DSL Builders & Cross-Runtime Ensemble Campaigns

- **Declarative `builder` / `shape :custom` in the Campaign DSL**: allow campaigns to specify a build command template + dependency list for any toolchain (`zig build` for [`tenderlove/zruby`](https://github.com/tenderlove/zruby), `cargo` for Rust runtimes, `gradle`/Jazzer for JRuby/TruffleRuby, `cmake` for Natalie) while inheriting `.stamps` caching, hermetic volumes, fleet scheduling, and triage automatically.
- **Cross-runtime corpus pollination**: place heterogeneous Ruby runtimes (`cruby`, `mruby`, `zruby`, `prism`, JRuby) in the same `sync_group` / LibAFL LLMP fleet so novel inputs discovered by one runtime's coverage map cross-feed all others and double as multi-runtime differential oracles.
- **CRuby-native VM/GC/slab sanitizer expansion**: build on `RUBY_FUZZ_SLAB_SAN` (`harnesses/cruby/patch_slab_san.rb` — VWA intra-slab redzones + `xmalloc` head/tail canaries) with `RVALUE` slot quarantine, Ractor ownership checks, and strict `RSTRING`/`RARRAY`/`TypedData` macro type assertions for `arm64`/Ractor coverage where ASan's FakeStack and coroutine tracking cannot run.
- **Zig coverage reporting for `zruby`**: add DWARF-based coverage (`kcov`, or LLVM source-based `profraw`/`llvm-cov` once Zig exposes `-fprofile-instr-generate` / `-fcoverage-mapping`) to `report/coverage.rb` so `zruby` campaigns get per-file line coverage and progressive coverage curves alongside C/Ruby targets.
