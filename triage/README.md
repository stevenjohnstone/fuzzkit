# `triage/` — Crash Deduplication, Minimization, Clustering & Bisection

Post-run and live crash analysis pipeline turning thousands of raw `fuzzkit-libafl` crashes (recorded in SQLite `corpus.db`) into deduplicated, minimized, root-cause-clustered bug buckets.

| File / Dir | Purpose |
| :--- | :--- |
| [`lib/crash_store.rb`](lib/crash_store.rb) | WAL-safe SQLite access layer for `corpus.db` `builds`, `crashes`, and `clusters` tables (used by [`runtime/live_triage.rb`](../runtime/live_triage.rb) and [`retriage.rb`](retriage.rb)). |
| [`triage.rb`](triage.rb) | Replays raw crashes/hangs, hashes normalized signatures into buckets, and triggers minimization & clustering. |
| [`signature.sh`](signature.sh) | Normalizes sanitizer/Ruby/GDB/invariant output and hashes stack signatures (`xxh64sum`). |
| [`halfempty.sh`](halfempty.sh) / [`halfempty_compare.sh`](halfempty_compare.sh) | Parallel bisection-based input minimization via `halfempty`. |
| [`cluster.rb`](cluster.rb) | UPGMA hierarchical clustering over coverage edges and stack frames to group distinct symptoms sharing a root cause. |
| [`verify.rb`](verify.rb) / [`verify_runner.c`](verify_runner.c) | Fast C99 batch crash verification and `verify_bucket.sh`. |
| [`explain.rb`](explain.rb) | Generates human-readable explanations for differential/invariant failures. |
| [`bisect.rb`](bisect.rb) | Automated `git bisect` across target git worktrees ([`target_worktree.sh`](target_worktree.sh)) to pinpoint introducing commits. |
| [`retriage.rb`](retriage.rb) | DB-backed retriage: replays open `crashes`/`clusters` from `corpus.db` against rebuilt binaries, promotes fixed crash inputs back into `entries` (zero-copy corpus promotion), marks `clusters.status = 'fixed'` with `fixed_build_id`, and detects regressions (reopening fixed clusters). |
| [`inspect.rb`](inspect.rb), [`match.rb`](match.rb) | Bucket inspection and matching against prior runs. |
| [`known_issues.yml`](known_issues.yml) | Filters for already-known upstream issues. |

> **Live triage sidecar:** During campaigns, [`runtime/live_triage.rb`](../runtime/live_triage.rb) polls `corpus.db` for `crashes WHERE state = 'new'` (no `.seen` marker files and no `afl/*/crashes/id:*` globbing), replays new crashes, and updates `crashes`/`clusters` directly in SQLite.

See [`triage.md`](triage.md), [`clustering.md`](clustering.md), [`docs/triage_workflow.md`](../docs/triage_workflow.md), and [`docs/fuzz_triage_cheatsheet.md`](../docs/fuzz_triage_cheatsheet.md).
