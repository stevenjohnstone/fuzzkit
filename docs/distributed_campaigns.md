# Distributed Campaigns over Tailscale

> **Status:** Design document. Local LLMP broker configuration (`--broker-port`) and single-host `corpus.db` federation primitives exist in [`engine/libafl`](../engine/libafl/README.md) and [`runtime/`](../runtime/); multi-node DSL placement (`node`) and automated Tailscale orchestration are the target design described below.

Scaling a `fuzzkit` campaign beyond a single workstation lets fast Apple Silicon machines (`arm64`) and high-core-count Linux servers (`x86_64`) fuzz the same target as one logical fleet — sharing newly discovered inputs in milliseconds while preserving local zero-copy execution and unified triage/reporting.

---

## 1. Overview & Architecture

A distributed campaign connects a **Coordinator** node and one or more **Leaf** nodes over a private **Tailscale** WireGuard mesh (`100.x.y.z` / MagicDNS). Each host runs its own containerized `fuzzkit-libafl` fleet and local WAL SQLite database; no remote filesystem mounts or shared network database locks are required.

```mermaid
flowchart LR
    subgraph Coord["Coordinator: mac-studio (arm64, 100.64.0.10)"]
        direction TB
        CW["Workers: fast + gen_plugin\n(local LLMP shmem)"]
        CB["LLMP Broker\n:1337 (host TCP proxy)"]
        CDB[("Local WAL corpus.db\n(federated coordinator view)")]
        UI["bin/monitor.rb\nruntime/status.rb\ntriage/retriage.rb\nreport/report.rb"]
        CW <-->|"zero-copy shmem"| CB
        CW --> CDB
        CB --> CDB
        CDB --> UI
    end

    subgraph TS["Tailscale WireGuard Mesh (100.x.y.z / MagicDNS)"]
        direction TB
        B2B["Fast Path: LLMP B2B TCP\nNewTestcase (BytesInput + PmMeta\n+ BytecodeMeta + SyncGroupMeta)"]
        FED["Control / Telemetry Plane:\nTailscale SSH + Idempotent\nSQLite WAL Pull & Merge"]
    end

    subgraph Leaf["Leaf: epyc-01 (x86_64, 100.64.0.20)"]
        direction TB
        LW["Workers: asan / ubsan / cmplog / ijon\n(local LLMP shmem)"]
        LB["LLMP Broker\n:1337 (--peer-broker mac-studio:1337)"]
        LDB[("Local WAL corpus.db\n(autonomous leaf store)")]
        LW <-->|"zero-copy shmem"| LB
        LW --> LDB
        LB --> LDB
    end

    CB <-->|"TCP :1337"| B2B
    B2B <-->|"TCP :1337"| LB
    LDB -->|"periodic snapshot"| FED
    FED -->|"INSERT OR IGNORE"| CDB
```

The architecture splits cleanly into two planes with different latency and consistency requirements:

### Fast Path — LLMP Broker-to-Broker (B2B) TCP

- **Intra-host**: Workers on the same machine communicate through `fuzzkit-libafl`'s local zero-copy LLMP shared-memory ring (`LlmpBroker`), keeping per-host throughput identical to a single-node run.
- **Inter-host**: Each node's broker exposes a TCP port (`--broker-port 1337`) and peers with another broker over Tailscale (`--peer-broker <peer>:1337`).
- **Wire payload**: Brokers stream `NewTestcase` events containing `BytesInput` plus typed SerdeAny metadata already used across `fuzzkit-libafl`:
  - `PmMeta` (`engine/libafl/src/prism_mutator.rs`) — Prism AST mutator arm/focus metadata
  - `BytecodeMeta` (`engine/libafl/src/plugins.rs`) — `gen_plugin` bytecode program for `BytecodePluginMutator` workers
  - `SyncGroupMeta` (`engine/libafl/src/plugins.rs`) — sync-group routing tag so multi-island campaigns only cross-pollinate intended groups

### Control & Telemetry Plane — SQLite Federation

- **Zero remote DB lock contention**: Every node writes exclusively to its own local WAL-mode `corpus.db` (`journal_mode=WAL`, `synchronous=NORMAL`, `busy_timeout=15000`). No node ever opens a remote SQLite file over NFS/SSHFS.
- **Periodic idempotent merges**: The coordinator periodically pulls incremental snapshots (or `sqlite3 .backup` / WAL-safe slices) from each leaf over Tailscale SSH and merges them into the coordinator's `corpus.db` using the existing content-addressed unique constraints in [`engine/libafl/src/store.rs`](../engine/libafl/src/store.rs):
  - `blobs` — `INSERT OR IGNORE` on `PRIMARY KEY (sha256)`
  - `builds` — `INSERT OR IGNORE` on `UNIQUE (binary_sha256)` (remapping foreign `build_id` references on import)
  - `crashes` — `INSERT OR IGNORE` on `UNIQUE (sha256, fuzzer)`
  - `clusters` — `INSERT OR IGNORE` on `UNIQUE (signature)`
  - `worker_stats` & `stats_history` — namespaced by node prefix (e.g., `epyc:gql-asan-1`, `mac:gen-main`) so rows never collide across hosts
- **Unified tooling**: Because the federated `corpus.db` has the exact same schema as a single-node run, `bin/monitor.rb`, `runtime/status.rb`, `triage/retriage.rb`, `report/coverage.rb`, and `report/report.rb` work unchanged on the coordinator.

---

## 2. Cross-Architecture Heterogeneity (`arm64` + `x86_64`)

A common pitfall in distributed fuzzing is assuming identical coverage bitmaps across machines. `fuzzkit` avoids this by construction, allowing an `arm64` Mac Studio and an `x86_64` Linux EPYC server to cooperate in the same sync group:

1. **Raw inputs + typed metadata on the wire, never edge IDs**: LLMP B2B transmits `BytesInput` alongside portable `PmMeta`, `BytecodeMeta`, and `SyncGroupMeta`. It never ships raw PCGUARD edge indices or architecture-specific bitmap offsets. When a leaf receives a testcase over LLMP, it re-executes the bytes through its own locally compiled forkserver binary and evaluates novelty against its own coverage map.
2. **Per-build `trace_hash` scoping in SQLite**: Each host compiles its own native binaries (`arm64` on Mac Studio, `x86_64` on EPYC) and registers them in `builds` by `binary_sha256`. In `entries`, calibration and trace deduplication are indexed on `(build_id, trace_hash)` (`idx_entries_build_trace`), so an `arm64` trace hash never collides with or suppresses an `x86_64` trace hash.
3. **Asymmetric workload fit**:
   - Fast `arm64` hosts excel at high-exec/s `fast` workers and `gen_plugin` (`BytecodePluginMutator`) workers that continuously synthesize structurally valid inputs.
   - High-core `x86_64` Linux boxes excel at heavier sanitizer and analysis workers (`asan`, `ubsan`, `cmplog`, `ijon`) that ingest those inputs over LLMP and exercise memory safety and deep comparison constraints.

---

## 3. Proposed Campaign DSL

Distributed placement extends the existing [`RubyFuzzer.campaign`](architecture.md) DSL with top-level `node` declarations and optional `node:` placement on workers (or automatic sanitizer-weight sharding when `node:` is omitted):

```ruby
RubyFuzzer.campaign "graphql_distributed" do
  workspace "tmp/fuzz-graphql-dist"
  after_run { report }

  # Tailscale fleet topology (MagicDNS hostnames or 100.x.y.z IPs)
  node :mac,  host: "mac-studio", cores: 16, role: :coordinator, broker_port: 1337
  node :epyc, host: "epyc-01",    cores: 64, peer: :mac,         broker_port: 1337

  # Optional fleet-wide placement policy for workers without an explicit `node:`
  placement :sanitizer_weighted # fast + gen_plugin -> low-latency/fast nodes; asan/ubsan/cmplog/ijon -> high-core leaves

  fuzzer "fuzz.graphql.fast",   **GRAPHQL_RAW_OPTS, sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.graphql.cmplog", **GRAPHQL_RAW_OPTS, sanitizers: [],             afl: :cmplog, cmp: true
  fuzzer "fuzz.graphql.ijon",   **GRAPHQL_RAW_OPTS, sanitizers: [],             afl: :pcguard, ijon: true
  fuzzer "fuzz.graphql.ubsan",  **GRAPHQL_RAW_OPTS, sanitizers: [:ubsan],       afl: :pcguard
  fuzzer "fuzz.graphql.asan",   **GRAPHQL_RAW_OPTS, sanitizers: %i[asan ubsan], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true

  # Explicit placement on coordinator (arm64): bytecode generators + fast explorers
  worker :"gen-main", fuzzer: "fuzz.graphql.fast", sync_group: "afl", node: :mac do
    schedule "explore"
    gen_plugin "libgraphql_gen.so"
  end

  # Explicit placement on leaf (x86_64): heavy sanitizer + CmpLog + IJON workers
  worker :"gql-asan-1", fuzzer: "fuzz.graphql.asan", sync_group: "afl", node: :epyc do
    schedule "fast"
  end

  worker :"gql-cmplog-1", fuzzer: "fuzz.graphql.fast", sync_group: "afl", node: :epyc do
    cmplog "fuzz.graphql.cmplog"
    schedule "explore"
  end

  # Omitting `node:` delegates placement to the campaign's `placement` policy
  worker :"gql-ubsan-1", fuzzer: "fuzz.graphql.ubsan", sync_group: "afl" do
    schedule "coe"
  end
end
```

### Placement Modes

| Mode | Behavior |
| :--- | :--- |
| **Explicit (`node: :epyc`)** | Pins the worker to the named node's launch plan (`.launch.plan.<node>.json`). |
| **Automatic (`placement :sanitizer_weighted`)** | Scores each worker by build weight (`fast` / `gen_plugin` < `cmplog` / `ijon` < `ubsan` < `asan`) and assigns workers across nodes respecting `cores:` budgets so sanitizer-heavy workers land on high-core leaves while generator/fast workers saturate the coordinator. |

Each node receives only its slice of the resolved topology (`topology.resolved.<node>.json`), builds only the binaries required by its assigned workers, and namespaces its worker IDs (`<node>:<worker_id>`) during SQLite federation.

---

## 4. Tailscale Networking & Security

Running LLMP B2B over raw TCP is safe and frictionless on a Tailscale tailnet without writing custom TLS, certificate rotation, or NAT traversal code:

- **Transport encryption & identity**: WireGuard encrypts all broker-to-broker TCP traffic and SQLite sync streams end-to-end. MagicDNS resolves stable hostnames (`mac-studio`, `epyc-01`) directly to `100.x.y.z` addresses across home, office, and cloud NATs.
- **Tailnet ACL scoping**: Restrict TCP `1337` (LLMP B2B) and SSH strictly to tagged fuzzing nodes (e.g., `tag:fuzzkit`), preventing any non-fleet device on the tailnet from injecting testcases into a broker.
- **Strict Tailscale IP binding (`tailscale ip -4`)**: Brokers never bind to `0.0.0.0` on a public LAN interface.
  - **Linux (`docker` / `podman`)**: Publish the broker port exclusively on the host's Tailscale IPv4 address:
    ```bash
    TS_IP="$(tailscale ip -4)"
    docker run -p "${TS_IP}:1337:1337" ...
    ```
    Alternatively, `--network host` with `fuzzkit-libafl` binding to `${TS_IP}:1337` avoids Docker userland proxy overhead on high-rate sync.
  - **macOS (Apple `container`)**: Because Apple `container` micro-VMs run behind a private VMnet bridge and cannot attach directly to the macOS host's `utun` Tailscale interface, the host runs a lightweight TCP forwarder bound strictly to `$(tailscale ip -4):1337` → `<vm-ip>:1337`. This directly reuses the `TCPServer` + `IO.copy_stream` proxy pattern already implemented for `bin/monitor.rb` in [`runtime/lib/campaign/monitor_proxy.rb`](../runtime/lib/campaign/monitor_proxy.rb).
- **Zero-key orchestration via Tailscale SSH**: The coordinator launches hermetic containers (`--hermetic`), streams campaign payloads, runs `stop`, and pulls SQLite snapshots over Tailscale SSH — no static SSH keys, bastion hosts, or `authorized_keys` distribution required.

---

## 5. CLI & Engine Flags

`fuzzkit-libafl` exposes broker networking directly on the `run` subcommand (prototyped in [`engine/libafl`](../engine/libafl/README.md)):

```bash
# Coordinator node (listens for local shmem workers + remote B2B peers on :1337)
fuzzkit-libafl run \
  --plan tmp/fuzz-graphql-dist/build/launch.plan.mac.json \
  --db tmp/fuzz-graphql-dist/corpus.db \
  --broker-port 1337

# Leaf node (runs local shmem workers on :1337 and peers with coordinator over Tailscale)
fuzzkit-libafl run \
  --plan tmp/fuzz-graphql-dist/build/launch.plan.epyc.json \
  --db tmp/fuzz-graphql-dist/corpus.db \
  --broker-port 1337 \
  --peer-broker mac-studio:1337
```

| Flag | Default | Purpose |
| :--- | :--- | :--- |
| `--broker-port <u16>` | `1337` | Local LLMP broker TCP listen port (also used by local worker registration and incoming B2B peers). |
| `--peer-broker <host:port>` | *(none)* | Optional remote LLMP broker address (Tailscale MagicDNS name or `100.x.y.z:port`) for bidirectional `NewTestcase` B2B peering. |

All other `fuzzkit-libafl run` flags (`--plan`, `--db`, `--bin-dir`, `--stdout-log`) remain identical to single-host runs.

---

## 6. Resilience & Failure Modes

Distributed campaigns degrade gracefully when networks flap, laptops sleep, or a node restarts:

| Failure Mode | Runtime Behavior | Recovery |
| :--- | :--- | :--- |
| **Tailscale link drops or coordinator sleeps** | Leaf workers never block on the remote peer — local LLMP shared-memory sync and forkserver execution continue at full speed, writing all discoveries and crashes to the leaf's local WAL `corpus.db`. | When the Tailscale link returns, LLMP B2B reconnects for live streaming and the next periodic SQLite pull merges every blob, entry, crash, and stats history row accumulated during the outage with **zero data loss**. |
| **Duplicate or retried SQLite sync** | Network retries or overlapping pulls may re-deliver rows already imported. | All merges are idempotent (`INSERT OR IGNORE` on `blobs.sha256`, `builds.binary_sha256`, `crashes(sha256, fuzzer)`, `clusters.signature`; `ON CONFLICT(worker) DO UPDATE` on namespaced `worker_stats`). |
| **Leaf node crashes or is preempted** | The coordinator and remaining leaves keep fuzzing unaffected; previously merged blobs and crashes remain intact in the coordinator's `corpus.db`. | Re-launching the leaf container (or replacing it with a fresh node) re-seeds from the federated corpus and rejoins the broker mesh cleanly. |
| **Stale telemetry from an unreachable leaf** | `worker_stats.updated_at` stops advancing for that node's namespaced workers. | `bin/monitor.rb` and `runtime/status.rb` surface the stale `updated_at` timestamp so operators immediately see which node went offline without stalling the dashboard. |

---

## Related Documentation

- [`architecture.md`](architecture.md) — Campaign DSL, topology IR, and multi-island sync groups
- [`container_runtime.md`](container_runtime.md) — Apple `container`, Docker, Podman, and hermetic volumes
- [`performance.md`](performance.md) — `fuzzkit-libafl` LLMP shared-memory architecture and SQLite `corpus.db` design
