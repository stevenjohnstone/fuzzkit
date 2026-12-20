# `bin/` — CLI Entrypoints & Developer Utilities

Top-level executables for running campaigns, observing live fleets, linting, and logging results.

| Script | Purpose |
| :--- | :--- |
| [`campaign.rb`](campaign.rb) | Primary campaign orchestrator (`run`, `attach`, `status`, `stats`, `logs`, `stop`, `report`, `monitor`, `runs`, `pull`, `rm-run`, `exec`, `validate`, `build`, `sync`, `inspect`). |
| [`topology.rb`](topology.rb) | Compiles and validates campaign topologies (`validate`, `compile`, `plan`, `paths`, `plan-launch`). |
| [`monitor.rb`](monitor.rb) | Live HTTP fleet dashboard (auto-started when `--monitor-port` is passed to `run`). |
| [`lint.rb`](lint.rb) | Repository linter: ShellCheck, RuboCop, coding standards, require safety, and topology validation. |
| [`log_run.rb`](log_run.rb) | Appends completed campaign run metrics (local workspace or `--run-id` hermetic volume) to `bugs/RUNS.jsonl` and regenerates `bugs/RUNS.md`. |
| [`claim.rb`](claim.rb) | Commit-reveal SHA-256 priority claims (`create`, `verify`, `list`) for `bugs/CLAIMS.jsonl`. See [`SECURITY.md`](../SECURITY.md). |
| [`publish.rb`](publish.rb) | Publishes self-contained HTML reports (e.g. to a report output directory / GitHub Pages). |
| [`explore_crash.rb`](explore_crash.rb) | Runs AFL++ crash exploration (`-C`) or strict-to-vanilla escalation against a triaged cluster/bucket (also wired as the `explore-crash` plugin). |
| [`queue_health.rb`](queue_health.rb) | Analyzes CRuby/mruby runtime queue entries for parse, compile, and execution health (`--target mruby\|cruby`). |
| [`mutator_health.rb`](mutator_health.rb) | Inspects custom mutator / generator yield and error rates. |
| [`stability_check.rb`](stability_check.rb) | Measures target determinism/stability to catch non-deterministic edges (GC, RNG, pointers). |
| [`paren.rb`](paren.rb) | Parenthesization helper used when comparing Prism vs. CRuby `parse.y` ASTs. |
