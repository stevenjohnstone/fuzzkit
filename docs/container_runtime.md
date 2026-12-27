# Container & VM Runtime Abstraction

`ruby-fuzzer` isolates builds, fuzzing fleets, triage, and LLVM coverage inside Linux containers or lightweight micro-VMs. All runtime-specific CLI flags and JSON/TSV parsing live in [`runtime/lib/campaign/container_runtime.rb`](../runtime/lib/campaign/container_runtime.rb) (`RubyFuzzer::Campaign::ContainerRuntime`).

## Built-in Runtimes & Auto-Detection

| Runtime | Value | Notes |
| :--- | :--- | :--- |
| **Apple `container`** (`>= 1.8.0`) | `container` | macOS Apple Silicon micro-VM (`Virtualization.framework`). Each container runs in its own Linux kernel (~0.5s boot). Requires `container system start`. |
| **Docker** | `docker` | Docker Engine / Docker Desktop / OrbStack / Colima. |
| **Podman** | `podman` | Docker-compatible CLI; uses `--security-opt seccomp=unconfined`. |

**Selection order:**
1. Explicit override via `FUZZ_CONTAINER_RUNTIME` (or `FUZZKIT_RUNTIME` / `fuzzkit fuzz --runtime <name>`), unless empty or `"auto"`.
2. **Auto-detect**: if `container` is executable on `PATH`, selects `container`; otherwise selects `docker`.

```bash
# Auto-detect (uses Apple `container` if installed, else `docker`)
./bin/campaign.rb run campaigns/psych_hybrid.rb --detach

# Force Docker explicitly
FUZZ_CONTAINER_RUNTIME=docker ./bin/campaign.rb run campaigns/psych_hybrid.rb --detach

# Standalone fuzzkit CLI (containerized by default; pass --native for host)
fuzzkit fuzz harness.rb                            # auto-detect
fuzzkit fuzz harness.rb --runtime docker           # explicit override
```

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `FUZZ_CONTAINER_RUNTIME` | `auto` | `auto`, `container`, `docker`, `podman`, or a registered custom adapter name. |
| `FUZZKIT_RUNTIME` | *(fallback)* | Runtime override for the standalone `fuzzkit` gem (`gems/fuzzkit`). |
| `FUZZ_CONTAINER_CPUS` | `min(nproc, 16)` on `container` (`4` in `fuzzkit` CLI); unset on `docker`/`podman` | vCPUs allocated per micro-VM / container (`-c` on `container`, `--cpus` on `docker`/`podman`). |
| `FUZZ_CONTAINER_MEMORY` | `16G` on `container` (`4G` in `fuzzkit` CLI); unset on `docker`/`podman` | RAM per micro-VM / container (`-m` on `container`, `--memory` on `docker`/`podman`). *(Important for `container`, whose default VM is ~1.1 GiB and default build VM is 2 GiB.)* |
| `FUZZ_IN_CONTAINER` | `1` (injected on `container`) | Lets `Campaign.in_docker?` detect execution inside runtimes that do not create `/.dockerenv` or `/run/.containerenv`. |
| `FUZZ_TMPFS_FLAGS` | `--tmpfs /tmp:rw,exec,mode=1777` | Tmpfs mount flags passed to `run_cmd`. |
| `FUZZ_CCACHE_VOLUME` | `ruby-fuzzer-ccache` | Named volume mounted at `/ccache` when `FUZZ_CCACHE != 0`. |
| `FUZZ_HERMETIC` | `1` | Enabled by default: uses a per-run named volume with a Docker-style `<campaign>-<adj>-<noun>` run ID (e.g. `cbor-hybrid-swift-otter`) instead of a host bind mount. Pass `--no-hermetic` or set `FUZZ_HERMETIC=0` to opt into host bind mounts. |
| `FUZZ_VOLUME_SIZE` | `64G` | Sparse volume size passed via `-s` on Apple `container` (headroom for build artifacts, LLVM coverage profiles, and SQLite `corpus.db`; `docker`/`podman` grow dynamically). |
| `FUZZ_SHARED_CACHE` | `1` | Mount shared `ruby-fuzzer-cache` volume at `/ruby-fuzzer/tmp/ruby-afl-cache` in hermetic mode. |

## Key Behavioral Differences (Docker vs. Apple `container`)

- **No `--security-opt seccomp=unconfined`**: Each `container` instance is its own micro-VM, so `ptrace` (ASan/LSan) and `setarch -R` work without a seccomp override.
- **`--progress none` on `run`**: Prevents `container`'s animated progress spinner from polluting captured `stderr`.
- **Per-VM resource sizing**: `container` passes `-c` / `-m` on both `run` and `build`.
- **Log flags**: `logs --tail N` is translated to `container logs -n N`.
- **JSON parsing**: `image inspect` and `ls --format json` are parsed in Ruby instead of Docker Go templates (`-f '{{...}}'`).
- **Distinct bind mounts**: Avoid mounting the exact same host directory twice as both `rw` and `ro` in the same `container run` call.

*(To migrate an existing image from Docker Desktop without rebuilding: `docker save ghcr.io/stevenjohnstone/fuzzkit:v0.1.0 | container image load`, or replace with your local `ruby-fuzzer` tag.)*

## Workspace Modes: Bind-Mount vs. Hermetic Volume

Workspace storage (`runtime/lib/campaign/workspace_backend.rb`) is orthogonal to `ContainerRuntime` — every runtime supports both modes:

- **Hermetic volume (default; `FUZZ_HERMETIC=1`)**: creates a dedicated named volume `ruby-fuzz-run-<run_id>` with a human-readable Docker-style `<campaign>-<adj>-<noun>` run ID (e.g. `cbor-hybrid-swift-otter`) mounted at `/ruby-fuzzer` (plus optional shared `ruby-fuzzer-ccache` and `ruby-fuzzer-cache` volumes) with **zero host bind mounts**. Only the allowlisted framework directories (~5 MB / ~1 MB gzipped) and any external local `dir:` sources are streamed via `tar` into the volume — `bugs/`, `.git/`, `tmp/`, and `build/` are never uploaded. This unlocks remote `DOCKER_HOST=ssh://...` hosts, concurrent runs of the same campaign, and native Linux ext4 I/O on macOS.
- **Bind-mount (`--no-hermetic` / `FUZZ_HERMETIC=0`)**: mounts the local repo at `/ruby-fuzzer`. Zero push/pull overhead and immediate edits.

```bash
# Start a detached run — hermetic ext4 volume by default (prints a <campaign>-<adj>-<noun> run ID;
# pass --no-hermetic or FUZZ_HERMETIC=0 to opt into a host bind mount)
./bin/campaign.rb run campaigns/psych_hybrid.rb --detach --monitor-port 8080

# Open the host Campaigns Hub TUI (discovers all running/stopped runs & local workspaces;
# Enter drills into the 5-tab ratatui TUI; x stop, t triage, m monitor, d delete)
./bin/campaign.rb tui

# List all hermetic runs (running and stopped)
./bin/campaign.rb runs

# Operate directly on a run volume (automatically `exec`s if running, mounts volume if stopped)
./bin/campaign.rb status   --run-id <id>
./bin/campaign.rb monitor  --run-id <id> --port 8080  # useful for stopped runs or runs started without --monitor-port
./bin/campaign.rb exec     --run-id <id> -- ruby ./bin/queue_health.rb tmp/fuzz-psych-hybrid
./bin/campaign.rb inspect  --run-id <id>
./bin/campaign.rb report   --run-id <id>
./bin/campaign.rb stop     --run-id <id> --no-post

# Pull compact artifacts (report/, triage clusters & input.min*, build/fuzz.versions.json, logs/, stats)
./bin/campaign.rb pull --run-id <id> [--out-dir ./tmp/out] [--full]

# Or log directly to bugs/RUNS.jsonl / bugs/RUNS.md (pulls into a temp dir)
./bin/log_run.rb --run-id <id> --note "Summary..."

# Stop (if running) and delete the volume
./bin/campaign.rb rm-run --run-id <id>
```

> **Concurrency note (Apple `container`)**: Because Apple `container` volumes are exclusive `ext4` block devices (`Virtualization.framework` rejects mounting the same volume in two micro-VMs at once), shared cache volumes (`ruby-fuzzer-ccache`, `ruby-fuzzer-cache`) are mounted **only** during `sync`/`build` and omitted during detached fuzz runs. Commands targeting an already-running hermetic run automatically dispatch via `exec` into that container instead of spawning a second VM.

## Performance: Bind-Mount vs. Hermetic Volume

Measured sequentially on **Apple M3 Ultra (28 cores, 96 GB RAM, macOS 27.2.1)** with **4 vCPUs / 4 GB RAM** per container (`ruby-fuzzer`, `linux/arm64`, Docker `29.0.1`, Apple `container` `1.8.0`):

1. **Small-file metadata churn** (2,000 × 1 KiB files under `/ruby-fuzzer/tmp/bench-ws` — approximates AFL++ queue sync, `live_triage`, and `llvm-cov` `.profraw` bursts).
2. **AFL++ persistent-mode fuzzing** (1 worker, 10s, fixed seed `-s 12345`, `fuzz.psych.libyaml.fast`, `-o /ruby-fuzzer/tmp/bench-ws/out`, `AFL_NO_UI=1`, `FUZZ_PSYCH_CHECK_DUMP_ERRORS=0`).

| Configuration | Guest FS | 2k Create | 2k Stat | 2k Read | 2k Unlink | 2k Total | Speedup | 10s AFL++ (1 worker) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Docker Desktop bind-mount | `fakeowner` | `0.499s` | `0.135s` | `0.157s` | `0.285s` | **`1.075s`** | `1.0×` | `53,988 exec/s` (`539,938` execs, `1,884` paths, `99.57%` stab) |
| Apple `container` bind-mount | `virtiofs` | `0.402s` | `0.027s` | `0.190s` | `0.182s` | **`0.802s`** | `1.3×` | `53,806 exec/s` (`538,163` execs, `1,897` paths, `98.52%` stab) |
| Apple `container` hermetic volume | `ext4` | `0.021s` | `0.002s` | `0.006s` | `0.003s` | **`0.032s`** | **`33.6×`** | **`59,137 exec/s`** (`591,549` execs, `1,868` paths, `98.56%` stab) |

**Takeaways:**
- **Metadata-heavy I/O is ~25–34× faster** on a hermetic `ext4` volume than on macOS host bind mounts (`stat` is `67.5×` faster and `unlink` is `95×` faster vs. Docker's `fakeowner`). That eliminates the biggest bottleneck in `extconf.rb` builds, `live_triage`, and `llvm-cov` profile merges.
- **Even a single persistent-mode worker is ~9.5% faster** (`59.1k` vs. `53.9k exec/s` in this baseline measurement) on guest `ext4` vs. host bind mounts. Moving the fuzzing engine to **`fuzzkit-libafl`** (SQLite WAL `corpus.db` + zero-copy LLMP shared memory) further eliminates per-worker queue file churn and bridge exports altogether—see [`docs/performance.md`](performance.md).
- **Build times**: a full `psych_hybrid` build (AFL++ passes + `psych@v5.5.5` for both `libyaml` and `libfyaml` across `fast`/`cmplog`/`ijon`/`ubsan`/`asan`, warm `ruby-fuzzer-cache`) completed in **`23.4s`** on a hermetic `ext4` volume.

## Writing a Custom Runtime Adapter

If you want to run fuzzing fleets on another VM or sandbox backend (e.g. Firecracker, Kata, Tart, Lima, or a remote SSH host), register an object responding to the 9 methods below via `RubyFuzzer::Campaign::ContainerRuntime.register(name, adapter)`:

```ruby
module MyVmAdapter
  module_function

  # CLI executable name used in user-facing attach/status/stop hints.
  def binary = "my-vm"

  # Return argv Array to build an image from a Containerfile/Dockerfile.
  def build_cmd(image:, containerfile:, context:, build_args: {}, progress: "plain")
    ["my-vm", "build", "-t", image, "-f", containerfile, context]
  end

  # Return argv Array to run a container/VM.
  # Must honor `interactive`, `detach`, `name`, `labels`, `tmpfs_flags`,
  # `mount_args`, `env`, `workdir`, and `use_setarch` (`setarch -R`).
  # Inject `FUZZ_IN_CONTAINER=1` if the guest lacks /.dockerenv and /run/.containerenv.
  def run_cmd(image:, cmd_args:, interactive: false, detach: false, name: nil,
              labels: {}, tmpfs_flags: [], mount_args: [], env: {},
              workdir: "/ruby-fuzzer", use_setarch: true)
    # ...
  end

  # Return argv Array to run a command inside a running container/VM.
  def exec_cmd(name, cmd_args, interactive: false, tty: false, workdir: nil, env: {})
    # ...
  end

  # Return argv Array to gracefully stop a container/VM (SIGTERM, wait `timeout`s).
  def stop_cmd(name, timeout: 30)
    # ...
  end

  # Return argv Array to stream/fetch logs (translate `--tail` if unsupported).
  def logs_cmd(name, args: [])
    # ...
  end

  # Return a stable image ID/digest String (e.g. "sha256:...") for cache invalidation, or nil.
  def image_id(image)
    # ...
  end

  # Return true if container/VM `name` is currently running, false otherwise.
  def container_running?(name)
    # ...
  end

  # Return an Array of Hashes for running ruby-fuzzer* containers/VMs:
  #   { "name" => String, "status" => String, "running_for" => String,
  #     "campaign" => String?, "campaign_file" => String?, "workspace" => String?,
  #     "run_id" => String? }
  def list_containers
    # ...
  end

  # Optional: override to false if your backend only supports one workspace mode.
  def supports_volumes? = true
  def supports_bind_mounts? = true

  # Required for --hermetic mode (named volumes + tar streaming):
  def volume_create(name, size: nil, labels: {}) = true
  def volume_rm(name) = true
  def volume_ls(prefix: nil) = [] # [{ "name" => String, "created_at" => String?, "labels" => Hash, ... }]
  def push_tar_cmd(volume:, image:, dest_path: ".") = [] # reads gzipped tar on stdin
  def pull_tar_cmd(volume:, image:, script:) = []        # writes gzipped tar on stdout
end

RubyFuzzer::Campaign::ContainerRuntime.register("my-vm", MyVmAdapter)
```

### Guest Requirements for Custom Backends

1. **ASLR disable**: `setarch -R` (`personality(ADDR_NO_RANDOMIZE)`) must succeed for deterministic AFL++ and ASan runs.
2. **Executable `/tmp`**: `/tmp` must allow `mmap(..., PROT_EXEC)` / executing scripts (AFL++ shared memory & coverage helpers).
3. **`ptrace` / SysV SHM**: Required for ASan/LSan symbolization and `fuzzkit-libafl`'s AFL++ forkserver + bitmap/CmpLog/LLMP shared memory.
4. **PID 1 reaper**: Forward `SIGTERM` cleanly to `runtime/run.sh` (which cleanly stops `fuzzkit-libafl` workers and flushes SQLite WAL state) and reap zombie workers.
5. **Clean stdio & exit codes**: Keep `stdout` and `stderr` separated (suppress CLI progress bars/spinners in non-TTY runs) and propagate the guest process's exit code.
