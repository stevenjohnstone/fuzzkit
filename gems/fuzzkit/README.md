# fuzzkit

Coverage-guided LibAFL persistent-mode fuzzing for **Ruby libraries, gems, and C extensions**. Write one `fuzz/campaign.rb` and get a full suite of containerized CLI commands for free—multi-worker `fuzzkit-libafl` fleets, an interactive 5-tab Rust `ratatui` TUI (`attach`), a host Campaigns Hub TUI (`fuzzkit tui`), live HTTP monitoring, automated crash triage and clustering, LLVM coverage, HTML reports, crash exploration, and custom project plugins—backed by `ghcr.io/stevenjohnstone/fuzzkit` (Ruby 4.1.0 + `/usr/local/bin/fuzzkit-libafl`) with zero local toolchain setup.

- **Campaign DSL & free CLI toolkit (`fuzzkit campaign`)**: Declare a target once in `fuzz/campaign.rb` and immediately run `run`, `attach`, `stats`, `logs`, `stop`, `report`, `coverage`, `retriage`, `verify`, `inspect`, `publish`, `validate`, `explore-crash`, `stability-check`, and your own `fuzz/cmds/*.rb` plugins—everything executes inside a Linux container automatically.
- **Load-time Prism AST instrumentation**: Rewrites targeted `.rb` files on `require` to emit sequential coverage edge IDs (`FuzzKit::Native.edge`) and auto-extracts string literals into an AFL++-format dictionary.
- **Unified Ruby + C-extension bitmap & CmpLog**: `fuzzkit.so` exports `__sanitizer_cov_trace_pc_guard` and AFL++ CmpLog hooks (`__cmplog_ins_hook*`, `__cmplog_rtn_hook*`) via `RTLD_GLOBAL`, so C extensions compiled with plain `clang -fsanitize-coverage=trace-pc-guard` feed directly into the same `__AFL_SHM_ID` coverage map (and `__AFL_CMPLOG_SHM_ID` when attached) read by `fuzzkit-libafl`.
- **IJON state guidance**: Expose virtual program state (`FuzzKit.ijon_set` / `FuzzKit.ijon_max` or `# fuzzkit:ijon_*` comments) to guide `fuzzkit-libafl` through loops, parsers, and state machines.
- **Structured input helpers**: `FuzzKit::DataProvider` (FuzzedDataProvider-style typed consumption) and `FuzzKit::BytecodeVM` (opcode DSL + seed `Encoder`).
- **Bare single-target mode (`fuzzkit fuzz`)**: Quick one-off loop (`init`, `fuzz`, `run`, `triage`, `tmin`, `status`, `tui`, `cov`) when you don't need a campaign file.

---

## Installation

```bash
# Install from RubyGems:
gem install fuzzkit

# Or build & install from this repository:
git clone https://github.com/stevenjohnstone/fuzzkit.git
cd fuzzkit/gems/fuzzkit
gem build fuzzkit.gemspec && gem install ./fuzzkit-*.gem
```

**Requirements:** Ruby 3.3+ on the host and a container runtime — on Apple Silicon, [**Apple `container`**](https://github.com/apple/container) or **Docker** (on Linux, **Docker** or **Podman**). Both `fuzzkit campaign` and `fuzzkit fuzz` pull and run inside `ghcr.io/stevenjohnstone/fuzzkit:v<version>` automatically (`/usr/local/bin/fuzzkit-libafl`, AFL++ LLVM compiler instrumentation, Clang, prebuilt Ruby 4.1.0 `nosan`/`asan`, and the campaign runtime are all inside). Pass `--native` to `fuzzkit fuzz` if you have `fuzzkit-libafl` installed locally (or set `FUZZKIT_LIBAFL_BIN`).

---

## Quick Start: Run a Campaign (Recommended)

You do not need to clone `ruby-fuzzer`. Add two files inside your own repository:

```ruby
# fuzz/harness.rb
require "my_gem"

module RubyAflHarness
  def self.run(data)
    MyGem.parse(data)
  rescue MyGem::Error
    # expected rejection
  end
end
```

```ruby
#!/usr/bin/env ruby
# frozen_string_literal: true
# fuzz/campaign.rb
require "fuzzkit"

FuzzKit.campaign "my_gem" do
  after_run { report }
  ruby :cruby, dir: "/opt/ruby"

  fuzzer "fuzz.my_gem.fast",
         shape: :ruby_afl, ruby: :cruby,
         harness: "fuzz/harness.rb",
         gem_dirs: ["."], instrument_ruby: ["lib"]

  sync_group "afl", dir: "afl", primary: true
  worker :main, fuzzer: "fuzz.my_gem.fast", sync_group: "afl", afl_role: :main do
    mem_limit :none
  end
end
```

Make it executable (`chmod +x fuzz/campaign.rb`) and run it directly—`fuzz/campaign.rb` mounts your repository at `/work`, boots the container, builds the target, starts `fuzzkit-libafl`, and serves the live HTTP monitor at `http://127.0.0.1:8080`:

```bash
chmod +x fuzz/campaign.rb
./fuzz/campaign.rb --duration 10m --detach --monitor-port 8080
./fuzz/campaign.rb attach     # interactive 5-tab ratatui TUI (Fleet/Clusters/Stability/Builds/Logs)
fuzzkit tui                   # host Campaigns Hub TUI across all running/stopped runs & workspaces
./fuzz/campaign.rb stats      # exec/s, coverage & crashes from corpus.db
./fuzz/campaign.rb stop       # stops and writes HTML report under .fuzzkit/campaign/report/
```

*(You can also invoke it via `fuzzkit campaign fuzz/campaign.rb ...` if you prefer not to mark it executable.)*

### What You Get for Free

Every `FuzzKit.campaign` file inherits the full campaign CLI automatically, dispatched inside the container with your workspace wired in:

| Category | Subcommands | What they do |
| :--- | :--- | :--- |
| **Lifecycle** | `run` (default), `attach`, `stop`, `logs`, `clean` | Start (foreground or `--detach` with `--duration` and `--monitor-port`; defaults to a hermetic per-run `ext4` volume with `<campaign>-<adj>-<noun>` run IDs, `--no-hermetic` / `FUZZ_HERMETIC=0` for bind mounts), attach to the interactive 5-tab Rust `ratatui` TUI (`fuzzkit-libafl tui`: `[1] Fleet`, `[2] Clusters`, `[3] Stability`, `[4] Builds`, `[5] Logs`), inspect logs, stop and run `after_run`, or wipe runtime state. |
| **Observe** | `status`, `stats`, `monitor` | Live container status, SQLite `corpus.db` fleet summary (`--json`), or standalone HTTP fleet dashboard. |
| **Triage & reports** | `report`, `coverage`, `retriage`, `verify`, `inspect`, `explain`, `match`, `publish` | Deduplicate/cluster crashes, collect LLVM source coverage, generate/publish self-contained HTML reports, re-triage after fixes, and inspect buckets. |
| **Build & inspect** | `validate`, `compile`, `plan`, `paths`, `build`, `sync`, `shell`, `exec` | Validate against the topology schema, dump compiled IR/plan, pre-build targets, or open a shell / run ad-hoc commands in the container. |
| **Built-in plugins** | `explore-crash`, `stability-check`, `queue-health`, `mutator-health`, `log-run` | Crash exploration/escalation, instant DB-backed worker edge-stability checks, CRuby/mruby corpus diagnostics, `libprismmutator` benchmarks, and run logging. |

Run `./fuzz/campaign.rb <subcmd> --help` for flags on any subcommand.

### Custom Campaign Commands (`fuzz/cmds/*.rb`)

Drop a Ruby file in `fuzz/cmds/` to add project-specific subcommands alongside your campaign file:

```ruby
# fuzz/cmds/check_seeds.rb
RubyFuzzer::Campaign.register_command(
  "check-seeds",
  desc: "Verify all seeds parse cleanly",
  in_container: true,
  offline: true
) do |ctx, argv|
  puts "Workspace: #{ctx[:ws][:fuzz_dir]}, args: #{argv.inspect}"
  0
end
```

Then run it like any built-in command—`fuzzkit` discovers it automatically and forwards all flags (including `--help`) straight to your block:

```bash
./fuzz/campaign.rb check-seeds --verbose
```

---

## Single-Target Quick Start (`fuzzkit fuzz`)

If you only want a quick bare loop without a campaign file:

### 1. Scaffold a harness

```bash
fuzzkit init fuzz_harness.rb           # creates a runnable harness
fuzzkit init fuzz_harness.rb --container  # also drops a Dockerfile.fuzz
```

### 2. Point it at your target

```ruby
# frozen_string_literal: true

require "fuzzkit"

FuzzKit.instrument("./lib")             # instrument local Ruby files at load time
FuzzKit.ignore_exceptions(ArgumentError) # expected validation errors are not crashes

require_relative "lib/my_parser"

FuzzKit.fuzz do |data|
  MyParser.parse(data)
end
```

### 3. Fuzz, replay, triage, and check coverage

```bash
# Run LibAFL persistent mode via /usr/local/bin/fuzzkit-libafl, writing .fuzzkit/out/corpus.db
# (auto-generates Prism autodict and seed dir if omitted)
fuzzkit fuzz fuzz_harness.rb -i seeds -o .fuzzkit/out -V 60

# Check live/final worker_stats from .fuzzkit/out/corpus.db
fuzzkit status .fuzzkit/out

# Deduplicate and cluster crashes (--markdown or --json)
fuzzkit triage fuzz_harness.rb .fuzzkit/out/default/crashes --markdown

# Replay a crash with a full Ruby backtrace
fuzzkit run fuzz_harness.rb .fuzzkit/out/default/crashes/id:000000...

# Minimize a crash input with afl-tmin
fuzzkit tmin fuzz_harness.rb .fuzzkit/out/default/crashes/id:000000...

# Measure Ruby line & branch coverage (exports .fuzzkit/out/corpus.db via `fuzzkit-libafl export`)
fuzzkit cov fuzz_harness.rb .fuzzkit/out/corpus.db
```

---

## Instrumenting Different Targets

Call `FuzzKit.instrument` or `FuzzKit.source` **before** requiring the target code so the load-time Prism rewriter intercepts every `require` / `require_relative`:

```ruby
# 1. Local directory or file
FuzzKit.instrument("./lib")
require_relative "lib/my_lib"

# 2. Installed or Bundler gem (resolves Gem::Specification automatically)
FuzzKit.instrument(gem: "rexml")
require "rexml/document"

# 3. Remote Git repository (clones into .fuzzkit/sources/, adds lib/ to $LOAD_PATH,
#    builds any C extension with SanitizerCoverage, and registers Ruby instrumentation)
FuzzKit.source("https://github.com/ruby/rexml", ref: "master")
# Also supports tag: "v3.4.0" or sha: "4b5a7f1..."
require "rexml/document"
```

---

## Unified C-Extension Coverage

Because `fuzzkit.so` exports `__sanitizer_cov_trace_pc_guard_init` and `__sanitizer_cov_trace_pc_guard` into the global symbol table, any C extension compiled with Clang's standard SanitizerCoverage flag automatically writes C branch edges into AFL++'s shared bitmap alongside your Prism-instrumented Ruby code:

```ruby
# extconf.rb
require "rbconfig"
RbConfig::MAKEFILE_CONFIG["CC"] = "clang"
RbConfig::MAKEFILE_CONFIG["CFLAGS"] =
  "#{RbConfig::MAKEFILE_CONFIG['CFLAGS']} -fsanitize-coverage=trace-pc-guard"

require "mkmf"
create_makefile("my_ext")
```

No `afl-clang-fast`, no custom CRuby build, and no forkserver conflicts on `require`.

---

## Structure-Aware Helpers

### `FuzzKit::DataProvider`

Consume typed values from raw fuzzer bytes (similar to LLVM's `FuzzedDataProvider`):

```ruby
FuzzKit.fuzz do |raw|
  dp = FuzzKit::DataProvider.new(raw)
  strict = dp.bool
  depth  = dp.int(1..16)
  mode   = dp.pick(%i[dom sax stream])
  input  = dp.remaining_string
  MyParser.parse(input, strict: strict, max_depth: depth, mode: mode)
end
```

### `FuzzKit::BytecodeVM`

When fuzzing complex formats (XML, HTML, tar, SQL), map fuzzer bytes to a small bytecode VM that always emits structurally valid—yet adversarial—inputs:

```ruby
class XmlVM < FuzzKit::BytecodeVM
  def initialize
    @out = +""
    @stack = []
  end

  op :open_tag do |dp|
    name = dp.pick(%w[a b ns:x])
    @out << "<#{name}>"
    @stack << name
  end

  op :text do |dp|
    @out << dp.bytes(8).gsub(/[<&]/, "")
  end

  op :close_tag do |_dp|
    @out << "</#{@stack.pop}>" unless @stack.empty?
  end

  def finish
    @out << "</#{@stack.pop}>" until @stack.empty?
    @out
  end
end

# Generate seed bytecode programs with the matching Encoder DSL:
seed = XmlVM.encode { open_tag; text; close_tag }

# Execute inside a harness (and register a human-readable formatter for triage):
FuzzKit.format_input { |raw| XmlVM.run(raw) }
FuzzKit.fuzz { |raw| MyXml.parse(XmlVM.run(raw)) }
```

---

## IJON State Guidance

When code loops over input bytes (interpreters, state machines, mazes, compression), every iteration executes the same Ruby edges. Give AFL++ visibility into virtual state with one call:

```ruby
FuzzKit.ijon_set(1000, y * width + x)   # track distinct visited states
FuzzKit.ijon_max(1001, nesting_depth)   # reward maximizing a numeric metric
FuzzKit.ijon_min(1002, remaining_bytes) # reward minimizing a numeric metric
FuzzKit.ijon_str(1003, header_magic)    # deterministic FNV-1a hash into ijon_set
```

For zero-overhead instrumentation (no runtime dependency when running without the fuzzer), annotate code with `# afl:ijon_*` (or `# fuzzkit:ijon_*`) comments — `Instrumenter` lowers them automatically at load time:

```ruby
# afl:ijon_max(entries.size)
# afl:ijon_set(state)
# fuzzkit:ijon_str(token)
```

---

## Example: The Obstacle Course

[`examples/obstacle_course/`](examples/obstacle_course/) exercises all four feedback mechanisms in one harness:

1. **Mode 0** — 8-byte nested Ruby `if` ladder (`solve_edge_ladder` → Prism AST edge coverage)
2. **Mode 1** — opaque `"R3DQU33N"` string check (`solve_magic_str` → Prism autodict)
3. **Mode 2** — 11×7 ASCII maze (`solve_ijon_maze` → `FuzzKit.ijon_set`)
4. **Mode 3** — 6-byte nested C `if` ladder (`ObstacleExt.check_ladder` → SanitizerCoverage C ext)

```bash
cd examples/obstacle_course
# Build the C extension with SanitizerCoverage and run natively (requires Clang + fuzzkit-libafl)
(cd ext/obstacle_ext && CC=clang ruby extconf.rb && make)
RUBYLIB=ext/obstacle_ext OBSTACLE_ONLY=3 fuzzkit fuzz harness.rb -i seeds -o .fuzzkit/out -V 10 --native
```

---

## CLI Reference

| Command | Description |
| :--- | :--- |
| `fuzzkit init [harness.rb] [--container]` | Scaffold a starter harness (and optional [`Dockerfile.fuzz`](templates/Dockerfile.fuzz)). |
| `fuzzkit campaign <file.rb> [subcmd] [opts]` | Run any built-in or plugin campaign subcommand (`run`, `attach` → interactive 5-tab Rust `ratatui` TUI via `fuzzkit-libafl tui`, `stats`, `report`, `explore-crash`, `stability-check`, `fuzz/cmds/*.rb`, …) inside the container. Wrapper options: `--monitor-port PORT`, `-d/--detach`, `--fuzz-dir DIR`, `--container-name NAME`, `--runtime NAME`, `--image IMG`. |
| `fuzzkit fuzz <harness.rb> [-i DIR] [-o DIR] [-V SECS] [--native] [--runtime NAME] [--image IMG]` | Launch `/usr/local/bin/fuzzkit-libafl` persistent-mode fuzzing writing `<out>/corpus.db` (inside a container by default; `--native` uses host `fuzzkit-libafl`). |
| `fuzzkit run <harness.rb> <crash_file>` | Replay a single input with full Ruby exception backtrace. |
| `fuzzkit triage <harness.rb> [crashes_dir] [--markdown\|--json]` | Deduplicate crashes by exception class + backtrace location. |
| `fuzzkit tmin <harness.rb> <crash_file>` | Minimize a crash input using `afl-tmin`. |
| `fuzzkit status [out_dir\|corpus.db]` | Print a concise summary of `worker_stats` from `.fuzzkit/out/corpus.db`. |
| `fuzzkit tui [out_dir]` | Open the host **Campaigns Hub TUI** (auto-discovers running & stopped hermetic containers/volumes and local workspaces via `fuzzkit-libafl snapshot`, `Enter` drills into the 5-tab `ratatui` TUI, interactive `x` stop / `t` triage / `m` monitor / `d` delete with `[y/N]` confirmation) or launch `fuzzkit-libafl tui [out_dir]` directly for a workspace. |
| `fuzzkit cov <harness.rb> [corpus_dir_or_db]` | Export `.fuzzkit/out/corpus.db` via `fuzzkit-libafl export` (or replay a flat corpus directory) under Ruby's built-in `Coverage` (lines + branches). |

### Container Mode (Default)

Both `fuzzkit campaign` and `fuzzkit fuzz` run inside a Linux container (`ghcr.io/stevenjohnstone/fuzzkit:v<version>` by default, matching your installed gem version) with `/usr/local/bin/fuzzkit-libafl`, Ruby 4.1.0 (`nosan`/`asan`), AFL++ LLVM compiler instrumentation, and Clang preinstalled, mounting your current directory at `/work` — no local toolchain required. It auto-detects **Apple `container`** → **`docker`**, or you can pick one explicitly with `--runtime container|docker|podman` (`FUZZKIT_RUNTIME`). Pass `--native` (or `--no-container`) to `fuzzkit fuzz` to run directly against a local `fuzzkit-libafl` install (`FUZZKIT_LIBAFL_BIN` or on `PATH`).
