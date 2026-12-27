# Onboarding a Ruby Gem to OSS-Fuzz

`ruby-fuzzer` is designed as a fast local workbench that feeds cleanly into continuous fuzzing on Google's [OSS-Fuzz](https://github.com/google/oss-fuzz).

For a complete C-library worked example already in this repository, see [`oss-fuzz/`](../oss-fuzz/README.md) (`ruby/prism`). For Ruby gems (pure Ruby or C extensions), use the reusable template in [`oss-fuzz/templates/ruby_gem/`](../oss-fuzz/templates/ruby_gem/).

---

## The 3-Stage Graduation Path

### Stage 1 — Write a Local Harness

Start with a small harness using `fuzzkit` (`gems/fuzzkit/`). Keep it deterministic, in-memory, and catch only your gem's documented error hierarchy:

```ruby
# fuzz/fuzz_my_gem.rb
require "fuzzkit"
require "my_gem"

# When running under fuzzkit locally:
FuzzKit.fuzz do |data|
  MyGem.parse(data)
rescue MyGem::Error
  # expected rejection on malformed input
end
```

### Stage 2 — Harvest Seeds & Dictionaries Locally

Run a short local campaign (standalone `fuzzkit` or a hybrid `BytecodeVM` + raw-byte campaign in `campaigns/`) to accumulate a high-coverage seed corpus and Prism-extracted dictionary:

```bash
# Export the deduplicated corpus from SQLite corpus.db
./bin/snapshot_corpus.rb tmp/fuzz-my-gem --out /tmp/snapshot

# Minimize the discovered corpus before exporting
afl-cmin -i /tmp/snapshot/corpus -o /tmp/min-corpus -- <target>

# Package the seed corpus zip expected by OSS-Fuzz
zip -j /tmp/fuzz_my_gem_seed_corpus.zip /tmp/min-corpus/*
```

If your gem already has a dictionary under `dict/` (or auto-extracted by Prism), keep it alongside the harness as `fuzz_my_gem.dict`.

### Stage 3 — Package for `google/oss-fuzz`

Copy [`oss-fuzz/templates/ruby_gem/`](../oss-fuzz/templates/ruby_gem/) into `projects/<your-gem>/` in a fork of `google/oss-fuzz`:

```bash
cp -r oss-fuzz/templates/ruby_gem path/to/oss-fuzz/projects/my-gem
```

Fill in the placeholders in:
- **`project.yaml`** — `homepage`, `main_repo`, `primary_contact` (Google-account-linked email for ClusterFuzz alerts), and `sanitizers` (`address`, `undefined`).
- **`Dockerfile`** — built on `gcr.io/oss-fuzz-base/base-builder-ruby`, installing any native libraries your gem needs and cloning your repository.
- **`build.sh`** — builds your gem's C extension (if any) with OSS-Fuzz's `$CC`/`$CFLAGS`/`$LDFLAGS`, copies the harness entrypoint (adapting `FuzzKit.fuzz` to `Ruzzy.fuzz` / `base-builder-ruby`'s `LLVMFuzzerTestOneInput` wrapper or AFL++ engine), and places `*_seed_corpus.zip` + `*.dict` into `$OUT/`.

### Verify Locally Before Opening the OSS-Fuzz PR

```bash
cd path/to/oss-fuzz
python3 infra/helper.py build_image my-gem
python3 infra/helper.py build_fuzzers --sanitizer address my-gem
python3 infra/helper.py check_build --sanitizer address my-gem
python3 infra/helper.py run_fuzzer my-gem fuzz_my_gem -- -max_total_time=30
```

---

## Pure-Ruby vs. C-Extension Gems

| Gem Kind | Recommended OSS-Fuzz Approach | Notes |
| :--- | :--- | :--- |
| **C library + Ruby wrapper** (e.g. `prism`, `ox`, `oj`, `psych`) | `base-builder` for the C core + `base-builder-ruby` (or `ruby-fuzzer`) for the Ruby glue | Don't stop at the C library — many real bugs live in `TypedData` wrappers, GC marking, encoding conversion, and `rb_protect` glue. |
| **C-extension gem** | `base-builder-ruby` with `address` + `undefined` sanitizers | Pass `CC="$CC"` and `--with-cflags="$CFLAGS"` to `extconf.rb` / `make` so `mkmf` doesn't drop sanitizer/coverage flags. |
| **Pure-Ruby gem** | `base-builder-ruby` with `address` (catches unhandled exceptions & interpreter crashes) | Export your `BytecodeVM`-harvested seed corpus zip so OSS-Fuzz starts deep inside the state space immediately. |

