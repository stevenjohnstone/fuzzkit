---
name: oss-fuzz-ruby
description: Graduate a Ruby gem or C extension from local `fuzzkit` / `ruby-fuzzer` fuzzing onto Google OSS-Fuzz (`google/oss-fuzz`) with a minimized seed corpus, dictionary, and verified `check_build`.
---

# Onboarding a Ruby Gem to Google OSS-Fuzz

Procedural playbook for taking a Ruby gem (pure Ruby, C extension, or Ruby wrapper around a C library) from a local `fuzzkit` harness to a verified `google/oss-fuzz` PR. See also [docs/oss_fuzz.md](../../docs/oss_fuzz.md) and [skills/fuzzkit/SKILL.md](../fuzzkit/SKILL.md).

## 1. Classify the Gem & Pick Targets

Inspect the repository (`*.gemspec`, `ext/`, `lib/`) and determine which category applies:

- **Pure-Ruby gem**: target public parsing/decoding/serialization entry points; fuzz under `address` sanitizer in OSS-Fuzz (catches unhandled exceptions and interpreter crashes).
- **C-extension gem** (`ext/*/extconf.rb`): target the Ruby-facing entry points so both `TypedData` / GC / encoding glue and the C code are exercised under `address` + `undefined` sanitizers.
- **C library + Ruby wrapper** (e.g. `psych`, `nokogiri`, `ox`, `oj`): do not stop at the underlying C library—keep a Ruby-level harness covering `TypedData` wrappers, GC marking, and `rb_protect` glue alongside any C-level target.

## 2. Build & Smoke-Test Locally with `fuzzkit`

If the repo does not yet have a local harness, create one first using `skills/fuzzkit/SKILL.md`:

- Catch only the gem's documented error hierarchy (`MyGem::Error`, `ArgumentError`, `EncodingError`); do **not** swallow `NoMethodError`, `TypeError`, `RangeError`, or `RuntimeError` unless explicitly part of the contract.
- Keep the harness deterministic, in-memory, and free of network/filesystem side effects.
- Run a short local campaign (`fuzzkit campaign fuzz/campaign.rb --duration 10m` or a hybrid `BytecodeVM` + raw-byte campaign) so AFL++ explores deep parser states before exporting seeds.

## 3. Harvest & Minimize the Seed Corpus and Dictionary

Export a compact, high-coverage seed corpus so OSS-Fuzz starts deep inside the gem's state space on day 1:

```bash
# Minimize the AFL++ queue to unique-coverage seeds
afl-cmin -i <queue_dir> -o /tmp/min-corpus -- <target>

# Package the seed corpus zip expected by OSS-Fuzz
zip -j /tmp/fuzz_<gem>_seed_corpus.zip /tmp/min-corpus/*
```

- If `ruby-fuzzer` extracted a Prism dictionary (or the repo has a format `.dict`), copy it alongside the harness as `fuzz_<gem>.dict`.
- Never include crashing or undisclosed vulnerability inputs in the public seed corpus.

## 4. Scaffold `projects/<gem>/` in `google/oss-fuzz`

Copy the reusable template from `oss-fuzz/templates/ruby_gem/` into a fork of `google/oss-fuzz`:

```bash
cp -r oss-fuzz/templates/ruby_gem path/to/oss-fuzz/projects/<gem>
```

Fill in the three files:

1. **`project.yaml`**:
   - Set `homepage`, `main_repo`, `language: ruby` (or `c`/`c++` if pairing with a native C library target), `primary_contact` (Google-account-linked email for ClusterFuzz alerts), and `sanitizers: [address, undefined]`.
2. **`Dockerfile`**:
   - Base on `gcr.io/oss-fuzz-base/base-builder-ruby`.
   - Install any required native system dev headers (`apt-get install -y ...`) and `git clone --depth 1` the gem repository.
3. **`build.sh`**:
   - For C extensions, pass `CC="$CC"` and `--with-cflags="$CFLAGS"` / `--with-ldflags="$LDFLAGS"` into `extconf.rb` / `make` so `mkmf` does not strip sanitizer or coverage flags.
   - Install the harness entrypoint into `$OUT/` (matching `base-builder-ruby`'s `LLVMFuzzerTestOneInput` / `Ruzzy.fuzz` or AFL++ wrapper).
   - Copy `fuzz_<gem>_seed_corpus.zip` and `fuzz_<gem>.dict` into `$OUT/`.

## 5. Verify Locally with `infra/helper.py`

Before opening the OSS-Fuzz PR, all four checks must pass cleanly:

```bash
cd path/to/oss-fuzz
python3 infra/helper.py build_image <gem>
python3 infra/helper.py build_fuzzers --sanitizer address <gem>
python3 infra/helper.py check_build --sanitizer address <gem>
python3 infra/helper.py run_fuzzer <gem> fuzz_<gem> -- -max_total_time=30
```

Also run `build_fuzzers` + `check_build` with `--sanitizer undefined` if the gem has C/C++ code.

Confirm:
1. `check_build` passes with zero missing shared libraries or broken rpaths.
2. `run_fuzzer` executes cleanly for 30s, loads `fuzz_<gem>_seed_corpus.zip`, reports non-zero coverage edges, and does not immediately crash on startup.
3. No private/embargoed PoCs or crash artifacts are included in the PR.
