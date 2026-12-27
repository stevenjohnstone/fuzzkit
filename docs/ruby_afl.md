# Fuzzing Ruby Libraries & C Extensions with `:ruby_afl`

`ruby-fuzzer` provides two ways to fuzz Ruby libraries and C extensions with Prism AST instrumentation, AFL++ LLVM compiler instrumentation, and `fuzzkit-libafl`:

- **Standalone `fuzzkit` gem ([`gems/fuzzkit/README.md`](../gems/fuzzkit/README.md))**: Runs on **stock Ruby** with zero custom CRuby build, load-time Prism AST rewriting, `FuzzKit.source` (local/gem/GitHub), `DataProvider`/`BytecodeVM`, and unified C-extension coverage via `clang -fsanitize-coverage=trace-pc-guard`.
- **Embedded `:ruby_afl` campaign shape (this document)**: Builds an embedded-CRuby AFL++-instrumented persistent binary executed by `fuzzkit-libafl` inside the campaign container fleet with full **ASan/UBSan**, `VM_CHECK_MODE`, RedQueen/CmpLog, IJON, dynamically linked gem `.so` extensions, and modular C reference oracles (`oracles/{expat,llhttp,uriparser}`).

---

## Why Prism AST Instrumentation + AFL++?

Existing Ruby fuzzers (such as `afl-ruby` and `Ruzzy`) rely on Ruby's runtime `TracePoint` or `Coverage` hooks to observe Ruby execution. While useful, runtime hooks have two limitations:
- Polling `Coverage.result` after each input loses fine-grained control-flow feedback and walks Ruby Hashes on every iteration.
- Neither `TracePoint` nor `Coverage` gives AFL++ visibility into **Ruby-level string/integer comparisons** (RedQueen/CmpLog) or **application-level state** (IJON).

`:ruby_afl` solves this by combining three pieces in a single AFL++ persistent-mode (`__AFL_LOOP`) process:

1. **Build-time Prism AST Rewriter (`tools/ruby_afl_instrument.rb`)**:
   - Mirrors target Ruby source trees (stdlib, gems, and the harness itself) into a staged `instrumented_lib/` directory (`go-fuzz` style, preserving `require_relative`, `__dir__`, and line numbers) and prepends it to `$LOAD_PATH`.
   - Injects **LTO-style sequential collision-free edge probes** (`AflFuzz.e(id)`) at every control-flow entry (`def`, endless `def`, blocks, lambdas, `if`/`elsif`/`else`, ternary, modifier `if`/`unless`, `case`/`when`/`in`, `while`/`until`, `rescue`, `ensure`, `&&`/`||` RHS) and writes `edge_map.json`.
   - Lowers structured `# afl:ijon_*` comments into native AFL++ IJON calls.
   - Optionally (`--cmp`) rewrites `==`, `!=`, `===`, `start_with?`, `end_with?`, and `include?` into `AflFuzz.cmp_*` calls that feed AFL++'s **RedQueen / CmpLog** runtime.
   - Re-parses every rewritten file with `Prism.parse` at build time to guarantee syntax validity.

2. **Built-in `AflFuzz` C Extension (`harnesses/common/afl_fuzz_ext.h`)**:
   - `AflFuzz.e(id)` writes directly to `__afl_area_ptr[ruby_base + id]++` where `ruby_base = __afl_final_loc + 1` — zero hash collisions between Ruby edges and zero overlap with C edges `1 .. __afl_final_loc` (optional `FUZZ_RUBY_COV_MODE=xor` for classic `prev ^ cur` transitions).
   - `AflFuzz.ijon_max` / `ijon_min` / `ijon_set` / `ijon_str` call AFL++'s native `ijon_max` / `ijon_min` / `ijon_set` / `ijon_hashmem` primitives.
   - `AflFuzz.cmp_*` calls AFL++'s `__cmplog_rtn_hook_n` (for Ruby `String`s, binary-safe) and `__cmplog_ins_hook8` (for `Fixnum`s), spread across 16 `noinline` trampolines so distinct Ruby comparison sites do not collide in `__afl_cmp_map`.

3. **Generic Persistent-Mode Runner, Dynamic Gem `.so`s & C Oracles (`harnesses/ruby_afl/`, `oracles/`)**:
   - `ruby_afl_runner.c` embeds CRuby (`-Wl,--export-dynamic`), auto-preloads requested CRuby `ext/*` extensions, initializes `AflFuzz`, loads `harness.rb`, and runs `__AFL_LOOP(1000)`.
   - `build_ruby_afl.sh` compiles requested CRuby `ext/*` with `AFL_LLVM_ALLOWLIST`, and compiles external C-extension gems and standalone C reference oracles (`oracles/expat`, `oracles/llhttp`, `oracles/uriparser`) via `--gem-dir` into instrumented shared libraries (`.so`) linked as `DT_NEEDED` with `$ORIGIN` RPATH—avoiding AFL++'s `dlopen`-after-forkserver restriction while writing `<binary>.objects.json` and `<binary>.manifest.json` so `report/coverage.rb` automatically passes `-object *.so` to `llvm-cov`.

---

## Comment Directives

Place these comments directly in your `harness.rb` or instrumented Ruby library files:

| Comment | Rewritten Call | Purpose |
| --- | --- | --- |
| `# afl:ijon_max(expr)` | `AflFuzz.ijon_max(id, (expr))` | Maximize a numeric metric (nesting depth, tar entry count, progress) |
| `# afl:ijon_min(expr)` | `AflFuzz.ijon_min(id, (expr))` | Minimize a numeric metric |
| `# afl:ijon_set(expr)` | `AflFuzz.ijon_set(id, (expr))` | Track distinct discrete states (maze cell, typeflag, enum) |
| `# afl:ijon_str(expr)` | `AflFuzz.ijon_str(id, (expr))` | Deterministic FNV-1a hash of string bytes into `ijon_set` |
| `# afl:no_instrument` | *(none)* | Skip instrumentation for the file (top 5 lines) or the next node/loop |

---

## Writing a `:ruby_afl` Campaign

### 1. Write `harness.rb`

Define `RubyAflHarness.run(raw)` (and optional `RubyAflHarness.warmup`). Returning a non-nil `String` triggers a clean `INVARIANT[ruby_afl]: <message>` abort:

```ruby
# frozen_string_literal: true

require "stringio"
require "zlib"
require "rubygems"
require "rubygems/package"

module RubyAflHarness
  def self.warmup
    # One-time setup before __AFL_INIT()
  end

  def self.run(raw)
    entries = 0
    Gem::Package::TarReader.new(StringIO.new(raw)) do |tar|
      tar.each do |entry|
        entries += 1
        # afl:ijon_max(entries)
        tf = entry.header.typeflag.to_s.getbyte(0) || 0
        # afl:ijon_set(tf)
        entry.read(4096) if entry.file?
      end
    end
    nil
  rescue Gem::Package::Error, Zlib::Error, ArgumentError, EOFError
    nil
  end
end
```

### 2. Declare the Campaign

See [campaigns/rubygems_tar.rb](../campaigns/rubygems_tar.rb) for a full 16-worker example (`fast` + `cmplog` + `ijon` + `ubsan` + `asan`):

```ruby
fuzzer "fuzz.tar.ijon",
       shape: :ruby_afl,
       ruby: :cruby,
       harness: "harnesses/rubygems_tar/harness.rb",
       with_ext: %w[zlib stringio],
       instrument_ruby: ["lib/rubygems:rubygems:package.rb,package/**"],
       ijon: true,
       cmp: true,
       sanitizers: [],
       afl: :pcguard
```

The `--instrument-ruby` / `instrument_ruby:` entry format is `SRC[:SUBDIR[:GLOB1,GLOB2]]`:
- `SRC`: path relative to CRuby source (or absolute/repo-relative path).
- `SUBDIR`: destination subdirectory inside `instrumented_lib/`.
- `GLOB1,GLOB2`: optional comma-separated globs to instrument selectively while copying sibling files untouched so `require_relative` keeps working.

Campaigns can also declare remote gem checkouts with `gem_source :ox, repo: ..., ref: ..., check: "ext/ox"` and attach in-process C `gen_render` plugins (`gen_plugin "libxmlgen.so"`) so generator workers render structured inputs natively and broadcast them over LLMP to raw-byte workers (see [`docs/xml_differential_fuzzing.md`](xml_differential_fuzzing.md) and [`campaigns/xml_hybrid.rb`](../campaigns/xml_hybrid.rb)).

---

## Self-Test Obstacle Course (`campaigns/ruby_afl_selftest.rb`)

Inspired by [toughfuzzer](https://github.com/stevenjohnstone/toughfuzzer) and [afl-lua's maze](https://github.com/stevenjohnstone/afl-lua#511-solving-a-maze), [harnesses/ruby_afl_selftest/harness.rb](../harnesses/ruby_afl_selftest/harness.rb) provides 5 calibrated obstacles to empirically validate every layer of `:ruby_afl`:

| Mode | Obstacle | Guidance Required | Verified Solve Time |
| --- | --- | --- | --- |
| `0` | `edge_ladder` (8-byte nested `if` ladder `"FUZZ_EDG"`) | LTO `AflFuzz.e(id)` edge coverage | < 15s |
| `1` | `redqueen_str` (opaque `s == "R3DQU33N"`) | `--cmp` + `-c cmplog` (`__cmplog_rtn_hook_n`) | < 20s |
| `2` | `redqueen_int` (opaque 64-bit `n == 0x1337c0de4242f00d`) | `--cmp` + `-c cmplog` (`__cmplog_ins_hook8`) | < 20s |
| `3` | `ijon_maze` (27-step 11×7 2D ASCII maze) | `# afl:ijon_set(y * 11 + x)` + `# afl:ijon_max(x + y)` | < 15s |
| `4` | `zlib_bridge` (`Zlib::Inflate` → `out == "ZLIB_OK!"`) | C `ext/zlib` coverage + Ruby RedQueen across FFI | < 20s |

Run the full obstacle course campaign:

```bash
./campaigns/ruby_afl_selftest.rb validate
./campaigns/ruby_afl_selftest.rb build
./campaigns/ruby_afl_selftest.rb run
```

Or isolate a single obstacle with `FUZZ_SELFTEST_ONLY=<0..4>`.
