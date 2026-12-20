# `triage/` — Crash Deduplication, Minimization, Clustering & Bisection

Post-run and live crash analysis pipeline turning thousands of raw AFL++ crashes into deduplicated, minimized, root-cause-clustered bug buckets.

| File / Dir | Purpose |
| :--- | :--- |
| [`triage.rb`](triage.rb) | Replays raw crashes/hangs, hashes normalized signatures into buckets, and triggers minimization & clustering. |
| [`signature.sh`](signature.sh) | Normalizes sanitizer/Ruby/GDB/invariant output and hashes stack signatures (`xxh64sum`). |
| [`halfempty.sh`](halfempty.sh) / [`halfempty_compare.sh`](halfempty_compare.sh) | Parallel bisection-based input minimization via `halfempty`. |
| [`cluster.rb`](cluster.rb) | UPGMA hierarchical clustering over coverage edges and stack frames to group distinct symptoms sharing a root cause. |
| [`verify.rb`](verify.rb) / [`verify_runner.c`](verify_runner.c) | Fast C99 batch crash verification and `verify_bucket.sh`. |
| [`explain.rb`](explain.rb) | Generates human-readable explanations for differential/invariant failures. |
| [`bisect.rb`](bisect.rb) | Automated `git bisect` across target git worktrees ([`target_worktree.sh`](target_worktree.sh)) to pinpoint introducing commits. |
| [`inspect.rb`](inspect.rb), [`match.rb`](match.rb), [`retriage.rb`](retriage.rb) | Bucket inspection, matching against prior runs, and re-triaging against updated targets. |
| [`known_issues.yml`](known_issues.yml) | Filters for already-known upstream issues. |

See [`triage.md`](triage.md), [`clustering.md`](clustering.md), and [`docs/fuzz_triage_cheatsheet.md`](../docs/fuzz_triage_cheatsheet.md).
