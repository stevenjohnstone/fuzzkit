---
name: fuzzkit
description: Integrate coverage-guided fuzzing into a Ruby library, gem, or C extension using `fuzzkit` and the `FuzzKit.campaign` DSL.
---

# Fuzzing a Ruby Repository with `fuzzkit`

Concise procedural playbook for adding and running a `fuzzkit` campaign in a Ruby repository (no clone of `ruby-fuzzer` required). For full API details, `DataProvider`, `BytecodeVM`, and bare single-target CLI commands, see [gems/fuzzkit/README.md](../../gems/fuzzkit/README.md).

## 1. Check Environment

- Verify `fuzzkit` is installed (`fuzzkit --help`, or `gem install fuzzkit`).
- Verify a container runtime is available: **Apple `container`** or **Docker** on Apple Silicon, or **Docker** / **Podman** on Linux. `fuzzkit` runs containerized by default (auto-detecting `container` → `docker`, or pass `--runtime container|docker|podman`) using `ghcr.io/stevenjohnstone/fuzzkit:v0.1.0` — no local AFL++ or Clang required.

## 2. Identify Entry Points & Expected Errors

- Pick pure, side-effect-free entry points accepting untrusted input (parsers, decoders, serializers, query engines, validators).
- List documented validation exceptions (e.g., `ArgumentError`, `MyGem::Error`, `EncodingError`) so expected rejections are not recorded as crashes.
- Do **not** swallow `NoMethodError`, `TypeError`, `RangeError`, or `RuntimeError` unless they are explicitly part of the library's contract.

## 3. Add a Harness & Campaign File

Create `fuzz/harness.rb` and `fuzz/campaign.rb` (and add `.fuzzkit/` to `.gitignore`):

```ruby
# fuzz/harness.rb
# frozen_string_literal: true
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
# frozen_string_literal: true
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

- Validate the topology before building: `fuzzkit campaign fuzz/campaign.rb validate`.
- For multi-argument or structured formats, use `FuzzKit::DataProvider` or `FuzzKit::BytecodeVM`.
- Add minimal valid/edge-case seeds in `fuzz/seeds/` (small fixtures from the test suite work well).
- To guide fuzzing past loops or state machines with zero production overhead, add comment directives (`# fuzzkit:ijon_set(expr)`, `# fuzzkit:ijon_max(expr)`, `# fuzzkit:ijon_min(expr)`, `# fuzzkit:ijon_str(expr)`; `# afl:ijon_*` is also accepted).

## 4. Run a 60s Smoke Campaign

```bash
fuzzkit campaign fuzz/campaign.rb --duration 60s --detach --monitor-port 8080
fuzzkit campaign fuzz/campaign.rb attach   # live LibAFL SQLite TUI dashboard
fuzzkit campaign fuzz/campaign.rb stats    # exec/s, coverage & crashes
```

Confirm:
1. No immediate startup crash (missing `require` or unrescued expected exception).
2. `execs_per_sec` is healthy and the live HTTP dashboard responds on `http://127.0.0.1:8080`.
3. `corpus_count` grows past the initial seed count.

## 5. Scale Up & Inspect Reports

- Add companion fuzzers/workers in `fuzz/campaign.rb` (`afl: :cmplog`, `ijon: true`, `sanitizers: [:ubsan]`, `sanitizers: %i[asan ubsan]`) and scale `worker` count to available cores (set `FUZZ_CONTAINER_CPUS` / `FUZZ_CONTAINER_MEMORY` on Apple `container`).
- When the run finishes (or on `fuzzkit campaign fuzz/campaign.rb stop`), `after_run { report }` runs triage, minimization, UPGMA clustering, LLVM/Ruby coverage, and writes `.fuzzkit/campaign/report/index.html`.
- Inspect triaged clusters with `fuzzkit campaign fuzz/campaign.rb inspect -- --samples 1` (or regenerate anytime with `fuzzkit campaign fuzz/campaign.rb report`).

*(For a bare single-process loop without a campaign file, use `fuzzkit init fuzz/harness.rb && fuzzkit fuzz fuzz/harness.rb` — pass `--native` to use a local AFL++ install — then `fuzzkit run` / `triage` / `tmin` / `cov`.)*

Never commit raw crash artifacts containing undisclosed upstream or sensitive vulnerabilities to a public repository.
