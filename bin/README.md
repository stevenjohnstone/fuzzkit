# `bin/` — CLI Entrypoints & Developer Utilities

Top-level executables for running campaigns, observing live fleets, linting, and logging results.

| Script | Purpose |
| :--- | :--- |
| [`campaign.rb`](campaign.rb) | Primary campaign orchestrator (`run`, `tui`, `attach`, `status`, `stats`, `logs`, `stop`, `report`, `monitor`, `runs`, `pull`, `rm-run`, `exec`, `validate`, `build`, `sync`, `inspect`). `run` defaults to an isolated hermetic `ext4` volume with `<campaign>-<adj>-<noun>` run IDs (pass `--no-hermetic` / `FUZZ_HERMETIC=0` for bind mounts); `attach` launches the interactive 5-tab Rust `ratatui` TUI (`fuzzkit-libafl tui`); `monitor` provides a host-side proxy to the live HTTP dashboard. |
| [`tui.rb`](tui.rb) | Host **Campaigns Hub TUI** (also invoked via `./bin/campaign.rb tui` and `fuzzkit tui`). Auto-discovers all running & stopped hermetic containers/volumes and local workspaces, pulls live metrics via `fuzzkit-libafl snapshot`, drills straight into the 5-tab `ratatui` TUI on `Enter`, and supports interactive actions: `x` (stop), `t` (triage now), `m` (monitor proxy), and `d` (delete stopped volume) with `[y/N]` confirmation. |
| [`topology.rb`](topology.rb) | Compiles and validates campaign topologies (`validate`, `compile`, `plan`, `paths`, `plan-launch`, `build`), including auto-building C `gen_render` plugins (`harnesses/*/*_plugin.c` → `lib*_gen.so`). |
| [`monitor.rb`](monitor.rb) | Live HTTP fleet dashboard reading SQLite `corpus.db` (`worker_stats`, `stats_history`, `entries`); auto-started when `--monitor-port` is passed to `run`, or launched via `./campaigns/<name>.rb monitor`. |
| [`lint.rb`](lint.rb) | Repository linter: ShellCheck, RuboCop, coding standards, require safety, and topology validation. |
| [`log_run.rb`](log_run.rb) | Reads completed campaign metrics from SQLite `corpus.db` (local workspace or `--run-id` hermetic volume), appends to `bugs/RUNS.jsonl`, and regenerates `bugs/RUNS.md`. |
| [`snapshot_corpus.rb`](snapshot_corpus.rb) | Exports a deduplicated seed snapshot from SQLite `corpus.db` as an OCI 1.1 Image Layout (`--oci`) and/or a flat directory (`--out`). |
| [`claim.rb`](claim.rb) | Commit-reveal SHA-256 priority claims (`create`, `verify`, `list`) for `bugs/CLAIMS.jsonl`. See [`SECURITY.md`](../SECURITY.md). |
| [`publish.rb`](publish.rb) | Publishes self-contained HTML reports (e.g. to a report output directory / GitHub Pages). |
| [`explore_crash.rb`](explore_crash.rb) | Runs crash exploration or strict-to-vanilla escalation against a triaged cluster/bucket (also wired as the `explore-crash` plugin). |
| [`queue_health.rb`](queue_health.rb) | Reads SQLite `corpus.db` entries and analyzes CRuby/mruby runtime corpus items for parse, compile, and execution health (`--target mruby\|cruby`). |
| [`mutator_health.rb`](mutator_health.rb) | Inspects custom mutator / generator yield and error rates. |
| [`stability_check.rb`](stability_check.rb) | Instant DB-backed stability diagnostics reading cached calibration columns (`unstable_edges`, `unstable_edge_ids`, `quarantined`) directly from SQLite `corpus.db` and attributing noisy edge IDs back to C/Rust/Ruby functions; pass `--recheck` to force live `afl-showmap` forkserver re-execution. |
| [`paren.rb`](paren.rb) | Parenthesization helper used when comparing Prism vs. CRuby `parse.y` ASTs. |

> **Notes:**
> - All Ruby tools (`bin/`, `report/`, `triage/`, `runtime/status.rb`, `gems/fuzzkit`) query `corpus.db` directly via the `sqlite3` Ruby gem.
> - `bin/compact.rb` has been removed—`fuzzkit-libafl` stores all corpus inputs in a single SHA-256 deduplicated SQLite WAL database (`corpus.db`), eliminating per-worker queue bloat and compaction pauses.
