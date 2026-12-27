# CRuby Fuzzer Stability Engineering

Keeping AFL++ stability high (`>97–99%`) is critical for execution-level CRuby fuzzing. This document records the mechanisms we use to diagnose and eliminate coverage instability in `cruby_exec`, along with the experiments that did **not** work and why.

## Why Stability Matters in AFL++

AFL++ tracks unstable edges in a sticky per-worker `var_bytes[]` bitmask and reports:

```
stability = (edges_found - var_byte_count) / edges_found
```

Instability hurts a fuzzing fleet in four compounding ways:

1. **Monotonic latching:** once an edge varies during calibration, it is permanently masked out of future coverage discovery for the rest of the run.
2. **Fleet-wide propagation:** when `-M` (`main`) syncs a variable input to peers, every peer calibrates it and latches the same `var_bytes[]`, pulling the fleet toward the lowest common denominator.
3. **Calibration overhead:** any input with even 1 varying edge is marked `var_behavior` (triggering 8× calibration runs instead of 3×).
4. **Evolutionary reward hacking:** once major background noise is removed, any remaining source of non-determinism (such as `if rand < 0.5; return; end`) becomes the easiest way for AFL++ to "discover" new edges. AFL++ actively selects for it, marks it `+cov`/favored, mutates it heavily, and syncs it across the fleet.

## Diagnosing Instability with `afl-clang-lto` + `AFL_LLVM_DOCUMENT_IDS`

[`harnesses/cruby/build_cruby.sh`](../harnesses/cruby/build_cruby.sh) builds instrumented CRuby fuzzers with `afl-clang-lto` by default (`FUZZ_CRUBY_LTO=1`, disabled for `SAND`/`verify`/`coverage`) and writes a collision-free edge-to-function map alongside each binary (`<output>.edge_ids.txt` via `AFL_LLVM_DOCUMENT_IDS`).

To attribute a stability drop to exact C functions instead of guessing from Ruby snippets:

1. Use [`bin/stability_check.rb`](../bin/stability_check.rb) (which reads corpus entries directly from SQLite `corpus.db` and replays them inside a single `afl-showmap -i` forkserver), or export inputs via [`bin/snapshot_corpus.rb`](../bin/snapshot_corpus.rb).
2. Run `afl-showmap -q -i /tmp/in -o /tmp/m1` and `-o /tmp/m2` twice against the matching LTO binary (`fuzz.cruby.fast` or `fuzz.cruby.vmcheck`) with the worker's `FUZZ_CRUBY_ENGINE` / `FUZZ_CRUBY_MAX_OPS` / `FUZZ_CRUBY_TIMEOUT_MS`.
3. Diff the per-file edge maps and join differing edge IDs against `<binary>.edge_ids.txt` (any IDs absent from the C LTO map on `vmcheck` come from Rust `sancov-module` instrumentation in `libyjit.a` / `libzjit.a`).

LTO also eliminates bitmap hash collisions across CRuby's ~239k–399k edges and speeds up execution via direct-offset instrumentation and cross-TU inlining.

## What Works

### 1. Deterministic Op Budget + Heavy GC Charges (`0001-vm-op-budget.patch`)

Wall-clock or CPU-time interrupts cut execution at a different instruction every run. Instead, `FUZZ_CRUBY_MAX_OPS=15000` terminates loops deterministically inside `rb_vm_check_ints()`, backed by targeted C-level charges in [`patches/cruby/0001-vm-op-budget.patch`](../patches/cruby/0001-vm-op-budget.patch):

- **Explicit GC (`gc_start_internal`, `gc_compact`):** `GC.start` charges **2,000 ops** and `GC.compact` charges **4,000 ops** via `rb_fuzz_charge_ops()`. A normal input can still run 3 compactions or 7 full GCs, while a `while (GC.compact)` loop terminates deterministically instead of hitting a wall timer mid-GC.
- **`GC.stress = true` (`gc_start` in `gc/default/default.c`):** allocation-triggered stress GCs bypass `gc_start_internal` and can burn 250ms of 100% user CPU in ~20 VM ops. Charging **500 ops** per `ruby_gc_stressful` collection—and clearing `ruby_gc_stress_mode = Qfalse` (returning `TRUE` for `GPR_FLAG_STRESS`) when tripped—lets scripts exercise ~30 stress-GCs (~15ms) and unwind cleanly.
- **`ensure; redo` / `ensure; while` 4-trip cap:** when `rb_fuzz_budget_hit` raises `Interrupt`, `rb_fuzz_ops_remaining` is re-armed to **64 ops** (not `0`, which previously disabled the budget!) and `_exit(0)`s on the 4th consecutive trip. Normal `ensure` cleanup still runs, while `ensure; redo` loops cannot escape to a wall timer.

### 2. Let AFL++ Own Timeouts During Fuzzing (`AFL_IGNORE_TIMEOUTS=1`)

JIT-compiled infinite loops (e.g. `while true; // =~ "" end` or `tap { redo }` under YJIT/ZJIT) can bypass the interpreter's `rb_vm_check_ints()` op counter.

- In [`campaigns/cruby.rb`](../campaigns/cruby.rb), we set **`FUZZ_CRUBY_TIMEOUT_MS=1500`** (and **`2500`** on `ppc`), safely above AFL++'s **`-t 1000+`** (`-t 2000+` on `ppc`), together with **`AFL_IGNORE_TIMEOUTS=1`**.
- During fuzzing, any input that outruns the op budget hits AFL++'s `-t` timer first. AFL++ kills it as `FSRV_RUN_TMOUT`, **discards its coverage**, never queues it, never saves it to `hangs/`, and—crucially—aborts calibration without updating `var_bytes[]`.
- `cruby_exec.c`'s own `ITIMER_VIRTUAL` (`timeout_ms`) and `ITIMER_REAL` (`timeout_ms + 250`, uncapped—**never** cap `ITIMER_REAL` below AFL++'s `-t`, or slow inputs will `_exit(0)` early, bypass `AFL_IGNORE_TIMEOUTS=1`, ratchet `exec_timeout` up to the cap, and flood the queue with noisy 750ms inputs) remain active as a backstop for standalone runs outside AFL++ (`triage`, `verify`, `coverage.sh`, `mutator_health.rb`, `queue_health.rb`).

### 3. Bounded Loop Templates in `libprismmutator`

In [`libprismmutator/syntax.c`](../libprismmutator/syntax.c), `while`, `until`, modifier `while`, and modifier `until` wrapper templates use a `_w` counter capped at 3 iterations (e.g. `(_w = 0; (X) while (Y) && (_w += 1) < 4)`). This exercises all loop AST/bytecode/JIT shapes without synthesizing accidental infinite loops around truthy heavy calls like `GC.compact`, `prepend`, or `Regexp.union`.

### 4. Instrumentation Denylist (`harnesses/cruby/afl_denylist.txt`)

CRuby spawns a background POSIX timer thread (`timer_thread_func`) that wakes every ~10ms on a real-time clock. Any deterministic input taking >10ms races with it and gets flagged `var_behavior`.

[`harnesses/cruby/afl_denylist.txt`](../harnesses/cruby/afl_denylist.txt) is passed via `AFL_LLVM_DENYLIST` in `build_cruby.sh` to exclude `timer_thread_func`, `timeslice_scan`, `on_vtalrm`, and `on_alrm` from coverage instrumentation.

### 5. Deterministic RNG, Hash Seeds, and JIT Warmup

- **CRuby `random.c` ([`0005-deterministic-hash-seed.patch`](../patches/cruby/0005-deterministic-hash-seed.patch)):** hooks `ruby_fill_random_bytes()` under `FUZZ_CRUBY_HASH_SEED` (default `"1"` in `cruby_exec.c`) using a deterministic LCG seeded once in the parent. This covers `hash_salt`, `Random::DEFAULT` post-fork reseeding (`Kernel#rand`, `Array#sample`/`#shuffle`), `Random.new`, and `Random.bytes`.
- **OpenSSL seeds ([`runtime/corpus.rb`](../runtime/corpus.rb)):** use deterministic `OpenSSL::PKey.new_raw_private_key("ED25519", "0"*32)` / `"X25519"` and `Time.at(0)` instead of `OpenSSL::PKey.generate_key` / `EC.generate` / `Time.now`.
- **Pre-`__AFL_INIT()` JIT warmup ([`harnesses/cruby/cruby_exec.c`](../harnesses/cruby/cruby_exec.c)):** when `FUZZ_CRUBY_ENGINE` is `yjit` or `zjit`, evaluates a throwaway `Module.new { def self.w(x); x + 1; end; 4.times { |i| w(i) } }` before `rb_gc_start()` and `__AFL_INIT()` so Rust's thread-local `RandomState` SipHash keys in `yjit`/`zjit` are seeded once in the parent and inherited identically by forked children.
- **Fallback sandbox on non-seccomp arches (`arm32`, [`harnesses/cruby/cruby_exec.c`](../harnesses/cruby/cruby_exec.c)):** `qemu-arm` user-mode does not support guest seccomp-bpf filters, so without a fallback, backtick/xstring seeds like `` `echo foo` `` fork and exec `/bin/sh`, causing ~4.4% startup stability loss (`waitpid`/pipe timing) and shell-exec exposure. Installing a pre-fork Ruby fallback that raises `Errno::EPERM` on process spawning and destructive FS writes restores `100%` startup stability on `arm32`.

### 6. Crash Signal Hygiene & Sync Cadence

- **Disable CRuby crash dumps under AFL++ (`cruby_exec.c` + `0001-vm-op-budget.patch`):** when `__AFL_SHM_ID` is set (non-verbose), `cruby_exec.c` restores `SIG_DFL` on `SIGABRT`, `SIGBUS`, `SIGILL`, and `SIGFPE`, while `vm_dump.c:rb_vm_bugreport()` returns immediately under `__AFL_SHM_ID`. Real `SIGSEGV`s and fatal aborts terminate in <1ms instead of spending >500ms in CRuby's `addr2line.c` DWARF symbolizer and getting swallowed as `_exit(0)` by `ITIMER_REAL`, while `SIGSEGV` stack-overflow → `SystemStackError` handling and standalone triage backtraces remain intact.
- **Sync & SAND placement (`campaigns/cruby.rb`):** `AFL_SYNC_TIME=30` reduces peer-sync churn, and `aux_fuzzer: fuzz.cruby.sand` is placed on secondary workers rather than `-M` (`main`) so the hub never stalls on ASan runs.

## Failed Experiments (Do Not Repeat)

### 1. Wiping `__afl_area_ptr` on `ITIMER_VIRTUAL` / `ITIMER_REAL` Timeout

We experimented with zeroing AFL++'s shared coverage bitmap (`__afl_area_ptr[0..__afl_map_size-1]`) right before `_exit(0)` whenever `on_vtalrm` or `on_alrm` fired, hoping to emulate go-fuzz's "ignore this input" return value.

- **First failure:** zeroing all bytes including slot `0` caused AFL++'s `perform_dry_run()` to abort with `No instrumentation detected` on timed-out initial seeds (`tap { redo }` in `keywords.txt.rb`). Keeping `p[0] = 1` fixed dry-run.
- **Fatal flaw:** on any borderline input near 250ms (e.g. a `GC.stress = true` input finishing in 242ms on run 1 and hitting 252ms on calibration run 2), run 1 records ~8,000–12,000 edges and run 2 records `1` edge (`p[0] = 1`). Because the child still exits with `0` (`FSRV_RUN_OK`), AFL++ diffs run 1 against run 2 and latches **all 8,000–12,000 edges** into `var_bytes[]` in a single calibration—causing instant `-12%` to `-21%` stability cliffs (~50× worse than leaving the bitmap alone).
- **Takeaway:** never wipe `__afl_area_ptr` and exit `0` on timeout; let AFL++'s `-t` kill the child as `FSRV_RUN_TMOUT` instead.

### 2. Self-`SIGKILL` or Custom Forkserver Parent for Instant Timeouts

In AFL++'s forkserver protocol, `afl-fuzz` reads a 4-byte `waitpid` status from the forkserver pipe and only classifies a run as `FSRV_RUN_TMOUT` if its **own parent-side `-t` timer** set `fsrv->child_timed_out = 1`:

- A child sending `kill(getpid(), SIGKILL)` to itself before `-t` expires has `child_timed_out == 0`, so AFL++ treats it as `FSRV_RUN_CRASH` and floods `crashes/` with fake `SIGKILL` findings.
- A custom forkserver parent has no protocol status value to report "timeout / ignore coverage" without intentionally stalling until `afl-fuzz`'s `-t` expires—which is identical to letting `afl-fuzz`'s `-t` kill the child directly.

### 3. Calling `srand(0)` Before `__AFL_INIT()` Alone

`cruby_exec.c` originally called `srand(0)` during pre-fork initialization. Because CRuby's `random.c` detects `getpid()` changing after `fork()` and intentionally reseeds `Random::DEFAULT` from OS entropy on the first `rand` call, pre-fork `srand(0)` had no effect on forked children. Patching `ruby_fill_random_bytes()` in `0005-deterministic-hash-seed.patch` was required.

## Known Remaining Bounded Noise

With the above mitigations in place, interpreter workers typically hold `98.4%–99.88%` stability and JIT workers `97.6%–99.8%`. The remaining bounded variance comes from:

- **Detached `Thread.new { ... }` without `.join`** (~400–500 edges when the child OS thread races `_exit(0)`).
- **`Regexp.new(..., timeout: 0.0001)`** in seed `cruby_onigmo_to` (~15–30 edges in `match_at`).
- **Conservative C stack scanning in GC** (~2–20 edges in `gc_mark_maybe_internal` / `gc_sweep_page`).
- **Residual Rust `sancov` variance in `libzjit.a`** (~30–70 edges).
- **Environmental inputs** (`$$`, `Process.pid`, `Time.now`, `Process.clock_gettime`), which vary across forked children (e.g. `(42...$$).step(2).to_a` allocating different-sized arrays per PID).

## Diagnosing Stability Drops

Use [`bin/stability_check.rb`](../bin/stability_check.rb) to read corpus entries from SQLite `corpus.db`, replay them multiple times inside a **single** `afl-showmap -i` forkserver (matching real calibration with identical parent ASLR and worker `env`), and map noisy edge IDs back to C/Rust functions via LTO's `<fuzzer>.edge_ids.txt`:

```sh
# Inspect queue entries added during the steepest drops in live_metrics.jsonl
./bin/stability_check.rb tmp/fuzz-cruby --worker yjit-1 --auto-drops

# Check initial orig: seeds (e.g. startup stability on ppc)
./bin/stability_check.rb tmp/fuzz-cruby --worker ppc --orig-only

# Inspect a specific elapsed-time window or explicit files
./bin/stability_check.rb tmp/fuzz-cruby --worker main --window 4390..4415 --runs 3
```

**Example (environmental noise caught in <3s):** running `--worker main --auto-drops 3` on a `-0.04%` dip (`99.88% → 99.84%`) out of 6,373 queue items immediately isolated a single 59-byte input:

```ruby
((42)...($$)).step(2).to_a.tap { p it; it = it; p it }
```

Because `$$` is the forked child's PID (which increments on every forkserver execution), `(42...$$).step(2).to_a` allocates a different-length array each run (`129` differing edges across `rb_ary_push`, `ary_ensure_room_for_push`, `newobj_refill`, and `rb_inspect`). Inputs like `$$`, `Process.pid`, `Time.now`, or `Process.clock_gettime` are benign environmental variance rather than harness bugs—though in the worst case a fuzzer can reward-hack them into a multi-way branch (e.g. `case $$ % 4` dispatching into `JSON`, `Psych`, `Date`, and `OpenSSL`), lighting up a different subsystem on every calibration run and latching thousands of edges into `var_bytes[]`. If that pattern ever recurs in practice, `$$` / `Process.pid` can be pinned to a constant under `FUZZ_CRUBY_HASH_SEED` just like `rand`.

## Performance Traps & Container Telemetry

### Forkserver Parent `VmSwap` Cliff (Permanent CoW Swap-In Overhead)

In deferred-forkserver mode (`__AFL_INIT()`), each `fuzz.cruby.*` parent initializes CRuby, preloads stdlib extensions, and then sleeps in the forkserver loop forever—**never touching its initialized heap/code pages again**.

- **What goes wrong:** If a transient memory spike (e.g. concurrent OOM-seeking inputs, ASan shadow memory, or a parallel build/triage job) pushes the container into swap, Linux's LRU reclaimer sees the sleeping forkserver parents' pages as cold and evicts them to swap (`VmSwap > 0`).
- **Why throughput stays degraded even after memory pressure ends:** Because the parent never faults those pages back in, its page table entries remain pointing to swap indefinitely. Every subsequent `fork()` inherits those swapped-out PTEs, so **every single child execution** incurs major page faults reading the swapped-out CRuby heap/stdlib pages from disk/swap—causing a sharp, permanent drop in `execs/s` and elevated `wa%`/`sy%` CPU.
- **How we detect it:** [`runtime/sys_sampler.rb`](../runtime/sys_sampler.rb) continuously records container RAM/swap and **`max_parent_swap_kb`** (peak `VmSwap` across all `fuzz.*` forkserver parents) to `<workspace>/report/sys_metrics.jsonl`, rendered in both the live fleet monitor and static report ([`report/lib/sys_metrics_view.rb`](../report/lib/sys_metrics_view.rb)).
- **Mitigation:** Keep container RAM headroom sufficient (and per-child `FUZZ_CRUBY_MAX_ALLOC_MB` / `RLIMIT_AS` bounded) so `Max Parent VmSwap` stays at `0 KiB`. If a memory spike ever pushes `Max Parent VmSwap` above zero, restarting the affected workers (or campaign) re-establishes clean RAM-resident forkserver parents.

### Post-Fork PRNG Re-Seeding (`srand` Before `__AFL_INIT()` Is Silent)

Ruby VMs (CRuby, ZRuby, etc.) deliberately detect PID changes after `fork()` and re-seed `Random::DEFAULT` / `MT19937` from wall-clock time / PID / OS entropy so forked child processes do not share a random stream.

- **What goes wrong:** Seeding the VM's PRNG once during harness initialization *before* `__AFL_INIT()` (e.g. `srand(1)` in `*_fuzz_init()`) silently stops working in forked children — every `rand` call in the corpus re-seeds per child, tripping AFL++ calibration instability (`stability_check.rb` flags inputs containing `rand` as noisy even when `getrandom()` is stubbed).
- **Mitigation:** Always run deterministic PRNG seeding **after** `__AFL_INIT()` in the forked child (e.g. `zruby_fuzz_after_fork()` in [`harnesses/zruby/zruby_fuzz.zig`](../harnesses/zruby/zruby_fuzz.zig), or per-child init in CRuby's `cruby_exec.c`), not in the pre-fork parent.

### Stability Drops -> Corpus Bloat (and Why SQLite `corpus.db` Helps)

Stability is not just a signal-quality metric — on multi-worker, long-running campaigns, stability drops directly cause **corpus bloat** because flaky edges trick the fuzzer into saving noisy duplicates as "new" coverage. Under the legacy per-worker `afl-fuzz` `queue/` layout, syncing amplified that bloat across every worker (`20 workers × 118k queue files = 2.36M+ files`), exhausting ext4 inodes (`3.54M / 4.20M` inodes in 15h on a 64 GiB volume) long before disk space ran out.

- **Engine-level mitigation:** `fuzzkit-libafl` eliminates inode exhaustion via a single SHA-256 deduplicated SQLite WAL `corpus.db` (see [`docs/performance.md`](performance.md)) and monotonic `FastCalibrationStage` on local finds only.
- **How to diagnose:** Run [`bin/stability_check.rb`](../bin/stability_check.rb) (`./bin/stability_check.rb <workspace> --worker <id> --auto-drops 3`) to distinguish genuine per-input non-determinism from CPU-contention preemption.
- **Harness-level mitigation:** Keep stability near ~99.9% by bounding execution with deterministic CPU-time (`ITIMER_VIRTUAL` / op-budget) while giving wall-clock `ITIMER_REAL` generous headroom (`timeout_ms * 4 + 1000` in [`harnesses/cruby/cruby_exec.c`](../harnesses/cruby/cruby_exec.c)) so scheduler preemption never truncates a coverage bitmap and exits `0`.

### Caution with AFL++ Self-Calibrating Timeouts (`-t <ms>+`)

AFL++'s `+` suffix on `-t` (e.g. `-t 1000+`) treats the value as an upper bound and auto-scales each worker's `exec_timeout` downward based on initial seed calibration speed. This works well for fast, uniform sub-millisecond targets (like `prism_parse`), where auto-scaling down to ~20–40 ms quickly rejects pathological hangs, **but is dangerous on bimodal VM execution targets** (`cruby_exec`, `mruby_exec`, `ruby_afl`).

- **What goes wrong:** On VM harnesses where simple seeds finish in <2 ms but legitimate mutated inputs (loops, GC pauses, JIT compilation, multi-fork differential replays) take 50–200 ms, a worker whose startup calibration happens to run fast can have AFL++ shrink its `exec_timeout` down to **~80 ms** while sibling workers stay at **1000 ms**. Once that happens, any ~50–96 ms input experiencing minor host CPU contention intermittently clips the 80 ms timeout during calibration — aborting one run and finishing the next — permanently adding tens of thousands of edges to `var_byte_count` (observed: `yjit-2` dropped to **66.14% stability / 22,524 `var_byte_count`** while siblings stayed at **90–96%**, even though `stability_check.rb --timeout 1000` confirmed **99.9%+** intrinsic stability).
- **Rule of thumb:**
  - Keep `-t 250+` only for fast, bounded parser/compiler shapes (`prism_*`, `cruby_compile`, `cruby_pipeline_diff`).
  - Use a **fixed** timeout without `+` (`"1000"` for `cruby_exec` and `mruby_exec`, `"500"` for `ruby_afl` in [`runtime/lib/topology/constants.rb`](../runtime/lib/topology/constants.rb)) for VM execution harnesses whose latency is bimodal or sensitive to GC/JIT/host load.
  - When investigating a single-worker stability drop, compare `exec_timeout` across `worker_stats` in `corpus.db` (or the live monitor) — a worker with a much lower timeout than its peers is a telltale sign of over-tightening.

### Never Hide Timeouts Behind Exit `0` (Disable Internal `ITIMER` Under AFL++)

Arming a harness-internal `ITIMER_VIRTUAL` / `ITIMER_REAL` timer (e.g. `FUZZ_CRUBY_TIMEOUT_MS=500`) that aborts execution and exits **`0`** actively fights AFL++:

- **What goes wrong:** Pure-Ruby infinite loops already terminate deterministically at `FUZZ_CRUBY_MAX_OPS=15000`, producing the exact same coverage bitmap every run. `ITIMER_VIRTUAL` only fires on C-heavy loops (e.g. `while true; Regexp.new(... * 200); end`) that burn lots of C CPU per Ruby VM op. When `ITIMER_VIRTUAL` cuts off such an input mid-flight and exits `0`, the fuzzer thinks the run succeeded normally, saves it to the corpus, calibrates it, sees ~1,300+ differing edges between runs, and permanently pollutes stability.
- **Correct pattern:** Set `FUZZ_CRUBY_TIMEOUT_MS=0` in AFL++ campaigns (with `prctl(PR_SET_PDEATHSIG, SIGKILL)` in forked diff children so grandchildren can never outlive a killed parent) and do **not** set Ruby's wall-clock `Regexp.timeout` (even a 50 ms `Regexp.timeout` fires nondeterministically on backtracking inputs like `/\X{100000,}/`, causing 6,000+ differing edges in a single input and `Regexp::TimeoutError` differential false positives). Let AFL++'s fixed `-t 1000` + `AFL_IGNORE_TIMEOUTS=1` handle C-level hangs and backtracking — AFL++ classifies those runs as `FAULT_TMOUT` and discards them completely (equivalent to libFuzzer's `return -1`).
