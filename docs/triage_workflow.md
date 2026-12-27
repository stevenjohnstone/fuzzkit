# Triage Inbox & Upstream Finding Promotion Workflow

`fuzzkit` uses a **two-repository triage workflow** to separate raw/AI-drafted crash findings (which may turn out to be security-sensitive) from public upstream bug reports:

```
fuzzkit-libafl (corpus.db) ──► runtime/live_triage.rb / triage/retriage.rb
        │
        ▼
stevenjohnstone/fuzzkit-triage  (PRIVATE inbox)
  • Labels: finding, target:*, ai-generated, [security]
  • Human reviews reproducer, root cause, and disclosure scope
        │
        ├─ security-sensitive ──► stays private through coordinated disclosure
        │
        └─ non-security bug   ──► human applies `promote-public` label
                                        │
                                        ▼ (automated by promote.yml)
                                  stevenjohnstone/fuzzkit  (PUBLIC finding)
                                    • Labels: finding, target:*, upstream:unreported,
                                              ai-generated, human-reviewed
                                        │
                                        ▼
                                  Upstream project omnibus issue
                                    • One grouped issue linking to individual
                                      `stevenjohnstone/fuzzkit#<N>` permalinks
```

## SQLite `corpus.db` Crash Tracking, Live Triage & Retriage

All crashes discovered by `fuzzkit-libafl` are stored directly in the campaign's SQLite WAL database (`corpus.db`) alongside corpus blobs and build provenance, accessed through the WAL-safe [`triage/lib/crash_store.rb`](../triage/lib/crash_store.rb) layer:

- **`builds`**: Registers each compiled fuzzer binary (`binary_sha256`, `fuzzer`, `fuzzkit_commit`, `target_versions`, `created_at`).
- **`crashes`**: Records every unique `(sha256, fuzzer)` crash with `worker`, `sync_group`, `found_build_id`, `verified_build_id`, `cluster_id`, `exit_signal`, and `state` (`'new'`, `'triaged'`, or `'promoted'`).
- **`clusters`**: Tracks deduplicated crash signatures (`signature`, `bucket`, `first_build_id`, `last_build_id`, `fixed_build_id`, `smallest_sha256`, `minimized_sha256`, `count`, `status` = `'open'`/`'fixed'`, `sample_output`).

### DB-Backed Live Triage (`runtime/live_triage.rb`)
During a campaign, [`runtime/live_triage.rb`](../runtime/live_triage.rb) runs as a low-priority sidecar polling `corpus.db` for `crashes WHERE state = 'new'`—no `.seen` marker files and no `afl/*/crashes/id:*` filesystem globbing. For each new crash, it materializes the blob from `blobs`, replays it against the target fuzzer binary, computes its normalized signature via [`triage/signature.sh`](../triage/signature.sh), and updates `crashes` and `clusters` atomically in `corpus.db`.

### DB-Backed Retriage & Zero-Copy Corpus Promotion (`triage/retriage.rb`)
After rebuilding targets against a fix, run `./campaigns/<name>.rb retriage` (or `ruby triage/retriage.rb --workspace <ws>`):
- Replays open `crashes`/`clusters` from `corpus.db` against the newly built binaries and registers the new `builds` row.
- **Zero-copy corpus promotion**: When a crash no longer reproduces, `Triage::CrashStore.promote_fixed_crash!` promotes its existing `blobs.sha256` directly into `entries` (no file copies!) so future fuzzing mutates around the previously crashing region, and marks `clusters.status = 'fixed'` with `fixed_build_id` once all crashes in the cluster are resolved.
- **Regression detection**: If a previously `'fixed'` cluster reproduces again on a newer build, `record_triage_result` automatically reopens the cluster (`status = 'open'`) and reports it in `reopened_clusters`.

---

## Why a Private Triage Repo (`fuzzkit-triage`)?

GitHub does not support private draft issues inside a public repository—any issue opened directly in `stevenjohnstone/fuzzkit` is immediately public. Routing AI-drafted or unreviewed findings to private `stevenjohnstone/fuzzkit-triage` gives:

- **Zero accidental disclosure**: Even if an automated triage pass misclassifies a memory-safety or sanitizer-bypass bug as non-security, it never lands in a public tracker.
- **Full GitHub UI / mobile review**: Review reproducers, add internal scratch notes, and approve findings from anywhere.
- **Reproducible verification**: Every finding draft should include exact checkout, build, and run commands (e.g. in a collapsible `<details><summary>Verification steps</summary>` block) showing how the bug was verified against the cited SHA/version.
- **Clean public promotion**: Only the verified issue body is copied to public `stevenjohnstone/fuzzkit`—private scratch comments stay in `fuzzkit-triage`.

## Label Taxonomy

### Private Inbox (`stevenjohnstone/fuzzkit-triage`)
| Label | Purpose |
| :--- | :--- |
| `finding` | Upstream bug finding draft |
| `target:<project>` | Target classification (`target:cruby`, `target:prism`, `target:mruby`, `target:zruby`, `target:gem`) |
| `ai-generated` | Permanently marks issues drafted with AI assistance |
| `human-reviewed` | Applied strictly by a human reviewer (never by an AI agent) |
| `security` | Security-sensitive or embargoed finding—blocks automated public promotion |
| `promote-public` | Trigger label applied by a human to promote a verified non-security finding to `stevenjohnstone/fuzzkit` |

Review queue filter: `is:open -label:human-reviewed`

### Public Tracker (`stevenjohnstone/fuzzkit`)
| Label | Purpose |
| :--- | :--- |
| `finding` | Distinguishes upstream bug findings from `fuzzkit` roadmap/bug issues |
| `target:<project>` | Same target namespace as the private inbox |
| `upstream:unreported` | Promoted and ready to be linked from an upstream issue/omnibus |
| `upstream:reported` | Linked from an upstream issue or omnibus report |
| `upstream:fixed` | Fixed upstream |
| `ai-generated` | Preserved permanently from the private draft for transparency |
| `human-reviewed` | Applied on promotion once verified by a human |

## Automated Promotion (`promote.yml`)

`stevenjohnstone/fuzzkit-triage` includes `.github/workflows/promote.yml`, which triggers on `issues: [labeled]` when the `promote-public` label is added.

### Safety Guards
1. **Human-only actor check**: Only runs when `github.actor == 'stevenjohnstone'` (bots or agents can never trigger promotion).
2. **Security block**: Aborts with an error comment if the issue carries the `security` label. To promote a previously embargoed bug after coordinated disclosure, remove `security` first.
3. **Idempotency**: Checks existing comments for a `Promoted to https://github.com/stevenjohnstone/fuzzkit/issues/` marker so re-labeling cannot create duplicate public issues.
4. **No comment leakage**: Copies only the issue title and sanitized body (swapping the `"awaiting human review"` notice to `"human-reviewed"`), never copying private discussion comments.

### What `promote.yml` Does
1. Creates a new public issue in `stevenjohnstone/fuzzkit` with labels `finding`, `upstream:unreported`, `human-reviewed`, plus any `target:*` and `ai-generated` labels present on the private issue.
2. Comments on the private `fuzzkit-triage` issue with a link to the new public issue.
3. Adds `human-reviewed`, removes `promote-public`, and closes the private issue.

### One-Time Secret Setup (`FUZZKIT_PROMOTE_TOKEN`)
Because `GITHUB_TOKEN` in `fuzzkit-triage` is scoped only to that repository, `promote.yml` requires a repository secret named `FUZZKIT_PROMOTE_TOKEN` in `stevenjohnstone/fuzzkit-triage`:

- Create a **Fine-Grained Personal Access Token** (or GitHub App installation token) with:
  - **Repository access**: Only select repositories → `stevenjohnstone/fuzzkit`
  - **Permissions**: `Issues: Read and write` (no other permissions)
- Save it in `stevenjohnstone/fuzzkit-triage` → **Settings → Secrets and variables → Actions → New repository secret** as `FUZZKIT_PROMOTE_TOKEN`.

## Agent Identity & Scoped Credentials (Roadmap)

See [`stevenjohnstone/fuzzkit#17`](https://github.com/stevenjohnstone/fuzzkit/issues/17) for the planned `ai_triage` stage and dedicated `fuzzkit-triage-bot` GitHub App:
- Installed **only** on private `stevenjohnstone/fuzzkit-triage` with `Issues: Read and write`.
- Mints short-lived (1h) installation tokens via a host-side proxy so containers never hold long-lived credentials and agents cannot access public `stevenjohnstone/fuzzkit`.
