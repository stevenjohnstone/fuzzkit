# fuzzkit

Coverage-guided, structure-aware, and differential fuzzing for **Ruby gems, C extensions, and the Ruby language toolchain**—powered by [LibAFL](https://github.com/AFLplusplus/LibAFL) (`fuzzkit-libafl`), [AFL++](https://aflplus.plus/) LLVM instrumentation, and [Prism](https://github.com/ruby/prism).

> **ELI5:** Unit tests only check inputs anticipated ahead of time. A *fuzzer* feeds a program hundreds of thousands of mutated inputs per second, watches which code paths each input reaches, and keeps the ones that unlock new behavior—until something crashes, hangs, or disagrees with another parser. `fuzzkit` makes that fast for both pure Ruby and C extensions, and turns raw crash piles into deduplicated, minimized bug reports.

### Track Record

Tested against Ruby's core toolchain and widely deployed gems—during development it uncovered **258 distinct publicly reported bugs (209 fixed)** across 13 projects (often batched into grouped upstream issues to avoid tracker spam), including memory-safety advisories, parser differentials, and UBSan findings. See the full list in **[`bugs/INDEX.md`](bugs/INDEX.md)**.

| Target | Distinct Bugs | Fixed / Closed |
| :--- | ---: | ---: |
| `ruby/prism` | 141 | 141 |
| CRuby (`parse.y`, compiler, runtime/JIT) | 35 | 30 |
| `mruby/mruby` | 26 | 26 |
| `ruby/psych` | 20 | 2 |
| `tenderlove/zruby` | 18 | 6 |
| `rubyzip/rubyzip`, `nokogiri`, `uri`, `json`, `rack`, `ox` | 18 | 4 |
| **Total Public** | **258** | **209** |

![Live hermetic fuzzkit run on Apple container: runs and 16-worker LibAFL SQLite TUI dashboard (overview, diagnostics, and live crash clusters)](docs/demo.gif)

---

## Why Coverage-Guided Fuzzing?

It's easy to assume fuzzing is just pumping random bytes at a program and hoping it crashes. Consider a simple 8-byte check:

```ruby
if data.getbyte(0) == 0x46         # 'F'
  if data.getbyte(1) == 0x55       # 'U'
    if data.getbyte(2) == 0x5a     # 'Z'
      ...                          # 5 more nested checks -> "FUZZ_EDG"
        raise "found bug!"
```

- **Blind random fuzzing (`2⁶⁴`)**: There are 2⁶⁴ (~1.8 × 10¹⁹) possible 8-byte inputs. Even at **600,000 executions/second**, hitting `"FUZZ_EDG"` at random takes **~487,000 years** on average—the fuzzer has no idea `"Fxxxxxxx"` was any warmer than `"xxxxxxxx"`.
- **Coverage-guided fuzzing (`N × 2⁸`)**: By instrumenting each branch, the fuzzer notices the instant `"Fxxxxxxx"` enters a new `if`. It *saves* that input and mutates *from* it until it finds `"FUxxxxxx"`, then `"FUZxxxxx"`, and so on. That collapses an exponential **2⁶⁴** search into **8 × 256 = 2,048** expected guesses—solved in **~1.5 seconds**.
- **Cheating past single-step checks (CmpLog / RedQueen & Autodict)**: What if the code checks all 8 bytes at once (`data.byteslice(0, 8) == "R3DQU33N"` or `header == 0xdeadbeef`) with no intermediate branches? We extract string/integer literals from Ruby's AST into an AFL++ dictionary *and* log both sides of failed comparisons so the fuzzer can splice the expected value straight into the input (**0.45s**).
- **Seeing inside loops (IJON)**: When a parser or maze runs inside a single loop, every step hits the same edges. A single zero-overhead comment directive (`# afl:ijon_set(state)`) lets AFL++ track distinct virtual states and walk through the maze (**1.72s**).

For the full walkthrough—including **real before/after Prism AST instrumentation** and how **Ruby code and C extensions share a single AFL++ coverage map**—see **[`docs/obstacle_course.md`](docs/obstacle_course.md)**.

---

## Highlights

- **Observability & Interactive Reports**: Attach directly to the interactive 5-tab Rust `ratatui` TUI (`fuzzkit-libafl tui`, launched by `attach`: `[1] Fleet` with live sparklines, sortable workers & `Enter` Worker Detail; `[2] Clusters` with crash list, hex/UTF-8 reproducer preview & `sample_output`; `[3] Stability` with `Enter` ASCII/hex unstable input preview; `[4] Builds` provenance & pretty-printed target versions; `[5] Logs` — no `tmux`), manage all running & stopped campaigns from the host **Campaigns Hub TUI** (`./bin/tui.rb`, `./bin/campaign.rb tui`, or `fuzzkit tui`, using `fuzzkit-libafl snapshot` with `Enter` drill-down and interactive `x` stop / `t` triage / `m` monitor / `d` delete actions), open the host-side HTTP monitor proxy (`--monitor-port 8080` or `./campaigns/<name>.rb monitor`), store all corpus, provenance, crash, cluster, and fleet metrics in a single SQLite WAL `corpus.db` (`blobs`, `builds`, `entries`, `crashes`, `clusters`, `worker_stats`, `stats_history`), scale across nodes with distributed B2B LLMP (`--peer-broker <host:port>`), record host/VM telemetry (`sys_metrics.jsonl`), and generate a self-contained HTML report with progressive LLVM coverage, worker detail, and Sankey sync-yield graphs.
- **Declarative DSLs & In-Process C `gen_render` Plugins**: Define multi-sanitizer topologies in a concise Ruby Campaign DSL. All 15 hybrid campaigns load 14 native C `gen_render` shared-library plugins (`lib*_gen.so`, auto-built by `bin/topology.rb build`) inside `fuzzkit-libafl`'s `BytecodePluginMutator` to render XML, JSON, YAML, CBOR, MsgPack, HTTP/1.1, ZIP, TAR, SAML, JWT, GraphQL, Liquid, JMESPath, and DOM inputs at native speed and broadcast them over zero-copy LLMP—alongside the standalone [`libprismmutator.so`](libprismmutator/README.md) AST mutator for Ruby source code.
- **Automatic Triage, Clustering & Bisection**: `live_triage.rb` continuously deduplicates crashes while a campaign runs; post-run triage replays across sanitizers, minimizes inputs with `afl-tmin` / `halfempty`, clusters root causes using UPGMA over coverage edges and stack frames, and automates `git bisect`.
- **Native Apple `container` + Hermetic `ext4` Volumes**: Auto-detects **Apple `container`** (`Virtualization.framework`), **Docker**, or **Podman** (with a pluggable adapter contract for custom VMs). Campaigns default to an isolated hermetic per-run `ext4` volume with Docker-style `<campaign>-<adj>-<noun>` run IDs (e.g. `cbor-hybrid-swift-otter`) and zero host bind mounts—**33.6× faster** file churn than Docker Desktop bind mounts on Apple Silicon (e.g. **~670k exec/s** on 16-worker `json_hybrid`). Pass `--no-hermetic` (or `FUZZ_HERMETIC=0`) to opt into host bind mounts. See [`docs/container_runtime.md`](docs/container_runtime.md).
- **Star-Topology Differential Fuzzing**: Compare multiple Ruby implementations against a neutral C oracle (`Ox` / `Nokogiri` / `REXML` vs. `libexpat`; `URI` / `Addressable` vs. `uriparser`; `Net::HTTP` vs. `llhttp`; `Prism` vs. CRuby `parse.y`) with automatic per-parser blame.

![Live HTTP fleet monitor auto-started via --monitor-port showing 16 workers at ~624k exec/s](docs/monitor_demo.gif)

![Interactive post-run fuzzing report tour: fleet overview, topology, triage clusters, Sankey, LLVM coverage, and system telemetry](docs/report_demo.gif)

---

## Quick Start

**Requirements:** **Ruby 3.3+** (with the native `sqlite3` gem, installed automatically with `fuzzkit` and preinstalled in `ruby-fuzzer:latest`) and a container runtime — on Apple Silicon, just [**Apple `container`**](https://github.com/apple/container) or **Docker** (on Linux, **Docker** or **Podman**). Everything else (`fuzzkit-libafl` prebuilt at `/usr/local/bin/fuzzkit-libafl`, AFL++ LLVM compiler instrumentation `afl-clang-fast`/`afl-clang-lto`, LLVM 20, prebuilt Ruby 4.1.0 `nosan`/`asan`, `halfempty`, and the campaign runtime) ships inside `ghcr.io/stevenjohnstone/fuzzkit` (and CRuby/VM campaigns layer `container/Containerfile.cruby` automatically).

### Fuzz Your Own Project with `fuzzkit`

Install the gem and run campaigns directly inside your own repository—no clone of `fuzzkit` needed, with the live LibAFL SQLite TUI dashboard, HTTP monitor, automated triage, and HTML/Sankey reports shown above.

```bash
# Install from RubyGems, or build from source:
gem install fuzzkit
# From source:
#   git clone https://github.com/stevenjohnstone/fuzzkit.git
#   cd fuzzkit/gems/fuzzkit && gem build fuzzkit.gemspec && gem install ./fuzzkit-*.gem
```

Create a simple single-target campaign in your repo (`fuzz/campaign.rb`) alongside a harness (`fuzz/harness.rb`):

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

Run it with the live HTTP monitor (`http://127.0.0.1:8080`):

```bash
fuzzkit campaign fuzz/campaign.rb --duration 10m --detach --monitor-port 8080
fuzzkit campaign fuzz/campaign.rb attach     # interactive 5-tab ratatui TUI dashboard
fuzzkit tui                                  # host Campaigns Hub TUI (all runs & workspaces)
fuzzkit campaign fuzz/campaign.rb stats      # exec/s, coverage & crashes
fuzzkit campaign fuzz/campaign.rb stop       # stops and writes HTML report under .fuzzkit/campaign/report/
```

### Or Run the 55 Built-In Ecosystem Campaigns

```bash
# 1. Clone the repository
git clone https://github.com/stevenjohnstone/fuzzkit.git
cd fuzzkit

# 2. Launch a campaign — defaults to an isolated hermetic ext4 volume with a
#    <campaign>-<adj>-<noun> run ID (pass --no-hermetic for host bind mounts;
#    pulls ghcr.io/stevenjohnstone/fuzzkit:v0.1.0 automatically, or FUZZ_IMAGE_PULL=0 to build locally):
./campaigns/json_hybrid.rb run --duration 1h --detach --monitor-port 8080
./campaigns/xml_hybrid.rb  run --duration 1h --detach   # Ox + Nokogiri + REXML vs libexpat
./campaigns/prism.rb       run --duration 2h --detach   # Prism memory safety & parse.y diff

# 3. Observe and inspect (auto-targets the sole running hermetic run, or pass --run-id ID)
./bin/campaign.rb tui                      # host Campaigns Hub TUI (Enter drills into 5-tab ratatui TUI)
./campaigns/json_hybrid.rb attach          # attach directly to 5-tab ratatui TUI dashboard
./campaigns/json_hybrid.rb monitor         # launch host-side HTTP monitor proxy
./campaigns/json_hybrid.rb status          # fleet exec/s, coverage & crash summary
./campaigns/json_hybrid.rb inspect -- --samples 1
./bin/campaign.rb runs                     # list all hermetic runs (running & stopped)
./bin/campaign.rb pull --run-id <id>       # pull compact HTML report, triage clusters & logs
```

Override any target git ref at launch with `JSON_REF=...`, `PSYCH_REF=...`, `RUBY_REF=...`, etc.

---

## Onboarding to OSS-Fuzz

Harnesses, seed corpora, and Prism-extracted dictionaries developed locally can graduate directly to continuous fuzzing on Google's [OSS-Fuzz](https://github.com/google/oss-fuzz). Follow the 3-stage guide in **[`docs/oss_fuzz.md`](docs/oss_fuzz.md)**, copy the reusable Ruby gem template from [`oss-fuzz/templates/ruby_gem/`](oss-fuzz/templates/ruby_gem/), or inspect the worked Prism setup in [`oss-fuzz/README.md`](oss-fuzz/README.md).

---

## Deep-Dive Documentation

| Topic | Document | What You'll Find |
| :--- | :--- | :--- |
| **Why LibAFL? (Engine & Performance)** | [`docs/performance.md`](docs/performance.md) · [`engine/libafl/README.md`](engine/libafl/README.md) | Empirical benchmarks vs. `afl-fuzz`, dynamic map sizing, `FastCalibrationStage`/`TrimStage`/`CmpLogStage`/`GeneralizationStage`, zero-copy LLMP sync, SQLite WAL `corpus.db`, C `gen_render` plugins, and memory footprint. |
| **How It Works (Obstacle Course)** | [`docs/obstacle_course.md`](docs/obstacle_course.md) | Real before/after Prism AST instrumentation, autodict + CmpLog, IJON comment directives, and how Ruby + C extensions share one AFL++ bitmap. |
| **Fuzzing Your Own Ruby Code** | [`gems/fuzzkit/README.md`](gems/fuzzkit/README.md) | Campaign quick start, `FuzzKit.instrument`, `FuzzKit.source` (local/gem/git), `DataProvider`, `BytecodeVM`, C-ext SanitizerCoverage, and CLI reference (`init`, `campaign`, `fuzz`, `run`, `triage`, `tmin`, `status`, `tui`, `cov`). |
| **Campaign Catalog** | [`docs/campaigns.md`](docs/campaigns.md) | 55 built-in campaigns across Prism, CRuby, mruby, ZRuby, Ruby stdlib (`URI`, `Net::HTTP`, `Date`, `JSON`, `Psych`, `OpenSSL`, `RubyGems`), and C-extension gems. |
| **Distributed Multi-Node Campaigns** | [`docs/distributed_campaigns.md`](docs/distributed_campaigns.md) | Broker-to-broker LLMP sync (`--peer-broker <host:port>` / `llmp_bind_public`), SQLite WAL federation, and cross-arch fleets. |
| **Container & VM Runtimes** | [`docs/container_runtime.md`](docs/container_runtime.md) | Auto-detection (Apple `container` → `docker`), `podman`, hermetic `ext4` volumes, bind-mount vs. `ext4` benchmarks, and the custom adapter contract. |
| **Framework Architecture** | [`docs/architecture.md`](docs/architecture.md) | Ruby Campaign DSL, `Shapes` registry, manifest-driven `report/coverage.rb`, sandboxed runtimes, and multi-island topologies ([`examples/`](examples/README.md)). |
| **Triage, Clustering & Bisection** | [`triage/triage.md`](triage/triage.md) · [`triage/clustering.md`](triage/clustering.md) · [`docs/fuzz_triage_cheatsheet.md`](docs/fuzz_triage_cheatsheet.md) | Signature deduplication, `afl-tmin`/`halfempty` minimization, UPGMA root-cause clustering, fast C99 batch `verify`, `explain`, and automated `git bisect`. |
| **Embedded `:ruby_afl` Architecture** | [`docs/ruby_afl.md`](docs/ruby_afl.md) | Full-stack CRuby + dynamically loaded gem `.so`s + `oracles/*` (`expat`, `llhttp`, `uriparser`) with ASan/UBSan, CmpLog, and IJON. |
| **XML Differential Fuzzing** | [`docs/xml_differential_fuzzing.md`](docs/xml_differential_fuzzing.md) | Star-topology differential fuzzing (`Ox`, `Nokogiri`, `REXML` vs. neutral `libexpat` oracle), round-trip DOM checking, and hybrid C `gen_render` plugins over LLMP. |
| **Prism vs. `parse.y` Diffing** | [`docs/differential_fuzzing.md`](docs/differential_fuzzing.md) | Parser differential subtleties, `ISeq#disasm` & ZJIT HIR equivalence, `bin/paren.rb`, and `known_issues.yml`. |
| **Prism AST Mutator** | [`libprismmutator/README.md`](libprismmutator/README.md) | Building and using `libprismmutator.so` standalone with AFL++ (raw Ruby and 4-byte header modes). |
| **OSS-Fuzz Onboarding** | [`docs/oss_fuzz.md`](docs/oss_fuzz.md) · [`oss-fuzz/templates/ruby_gem/`](oss-fuzz/templates/ruby_gem/) | 3-stage graduation path from local harness & corpus to `google/oss-fuzz`, plus reusable gem template. |
| **Public Bug Index & Runs** | [`bugs/INDEX.md`](bugs/INDEX.md) · [`bugs/RUNS.md`](bugs/RUNS.md) | All 258 publicly disclosed findings and logged campaign runs. |

---

## Upstream Finding & Omnibus Reporting Workflow

When fuzzing uncovers multiple non-security bugs in an upstream project, we track each finding individually in this repository's issue tracker (using the [`Upstream Fuzzing Finding`](.github/ISSUE_TEMPLATE/finding.yml) template and `finding` + `target:*` + `upstream:*` labels) so every crash has a uniform permalink with its minimal reproducer, affected commit/version, and backtrace.

We then open a single grouped **omnibus issue** in the upstream project with a concise summary table linking back to the individual `fuzzkit` finding issues—keeping upstream trackers clean while letting maintainers triage or fix items at their own pace. *(Potential security or embargoed bugs are never filed publicly here and follow coordinated disclosure per [`SECURITY.md`](SECURITY.md).)*

**AI Transparency & Review Gate:** Any issue drafted or created by an AI agent is permanently labeled `ai-generated`. A human reviews the reproducer, root cause, and disclosure scope before applying `human-reviewed` (agents never apply `human-reviewed`). Only `human-reviewed` findings are linked into upstream omnibus issues. See **[`docs/triage_workflow.md`](docs/triage_workflow.md)** for the private triage inbox (`fuzzkit-triage`) and automated promotion workflow.

---

## Development & Tests

```bash
make lint              # ShellCheck, Ruby/AST/RuboCop checks, coding standards & topology validation
make hooks             # Install pre-commit lint hook (.githooks/pre-commit)
make test              # Run full parallel Minitest suite in container
make test-hermetic-e2e # Opt-in end-to-end hermetic campaign test (ruby_afl_selftest)
make update            # Bump default Ruby, Prism, and mruby refs
```

See [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`SECURITY.md`](SECURITY.md).
