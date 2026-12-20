# `runtime/` — Campaign Orchestration, Container Runtimes & Fleet Engine

Core implementation behind `bin/campaign.rb`, `bin/topology.rb`, and `FuzzKit.campaign`.

| File / Dir | Purpose |
| :--- | :--- |
| [`campaign_dsl.rb`](campaign_dsl.rb) | Ruby Campaign DSL (`campaign`, `fuzzer`, `worker`, `sync_group`, `bridge`, `gem_source`, `corpus_generator`, `after_run`). |
| [`campaign.rb`](campaign.rb) & `lib/campaign/` | CLI dispatch, `ContainerRuntime` adapter (Apple `container`, Docker, Podman, custom registry), `WorkspaceBackend` (`BindMount` & `HermeticVolume`), image pull/build, and lifecycle management. |
| [`topology.rb`](topology.rb) & `lib/topology/` | Schema validation, IR compilation, source syncing, and parallel target building. |
| [`run.sh`](run.sh) & [`kill.sh`](kill.sh) | In-container supervisor: snapshots binaries, launches the `tmux` fleet, starts `sys_sampler.rb`, `live_triage.rb`, and optional `bin/monitor.rb`, and tears down cleanly on `SIGINT`/`SIGTERM`. |
| [`status.rb`](status.rb) | Live ANSI terminal dashboard rendered in `tmux` window 0. |
| [`bytecode_bridge.rb`](bytecode_bridge.rb) | Continuously materializes and deduplicates structured `BytecodeVM` outputs into raw-byte AFL++ sync queues. |
| [`live_triage.rb`](live_triage.rb) | Background crash/hang deduplicator updating live triage metadata during a run. |
| [`sys_sampler.rb`](sys_sampler.rb) | Samples CPU, memory, and disk telemetry into `report/sys_metrics.jsonl`. |
| [`provenance.rb`](provenance.rb) | Snapshots binaries/scripts and records target git versions (`fuzz.versions.json`). |
