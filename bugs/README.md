# `bugs/` — Public Bug Index, Run Logs & Priority Claims

Only **publicly disclosed** findings, sanitized run logs, and opaque priority commitments are tracked here. Private/embargoed notes, unfiled findings, and local reproducers are gitignored (see [`.gitignore`](../.gitignore) and [`SECURITY.md`](../SECURITY.md)).

| File | Purpose |
| :--- | :--- |
| [`INDEX.md`](INDEX.md) | Index of publicly disclosed distinct bugs and security advisories found by `fuzzkit` (258 distinct bugs across batched upstream issues, 209 fixed). |
| [`RUNS.jsonl`](RUNS.jsonl) | Append-only JSON Lines log of campaign runs (targets, execs, throughput, coverage, crash counts). |
| [`RUNS.md`](RUNS.md) | Rendered Markdown summary generated from `RUNS.jsonl` via [`bin/log_run.rb`](../bin/log_run.rb). |
| [`CLAIMS.jsonl`](CLAIMS.jsonl) | Opaque commit-reveal SHA-256 commitments (`{id, committed_at, sha256}`) created with [`bin/claim.rb`](../bin/claim.rb) and anchored on release via ORAS + Cosign. |
| [`pocs/mruby-repro/`](pocs/mruby-repro/) | Minimal `mruby` reproduction container for resolved issues ([`#7901`](https://github.com/mruby/mruby/issues/7901), [`#7902`](https://github.com/mruby/mruby/issues/7902), [`#7905`](https://github.com/mruby/mruby/issues/7905), [`#7908`](https://github.com/mruby/mruby/issues/7908)). |
