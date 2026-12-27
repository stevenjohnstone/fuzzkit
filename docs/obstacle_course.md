# Inside the Obstacle Course: How `ruby-fuzzer` Works

This walkthrough accompanies [`gems/fuzzkit/examples/obstacle_course/`](../gems/fuzzkit/examples/obstacle_course/). It shows—with real code and real instrumented output—how `ruby-fuzzer` overcomes the four classic barriers that stall naive fuzzers on Ruby code and C extensions.

```ruby
# gems/fuzzkit/examples/obstacle_course/harness.rb
require "fuzzkit"

FuzzKit.instrument(File.expand_path("lib", __dir__))
require_relative "lib/obstacles"
require "obstacle_ext" # C extension built with -fsanitize-coverage=trace-pc-guard

FuzzKit.fuzz do |data|
  case data.getbyte(0) % 4
  when 0 then ObstacleCourse.solve_edge_ladder(data.byteslice(1..))
  when 1 then ObstacleCourse.solve_magic_str(data.byteslice(1..))
  when 2 then ObstacleCourse.solve_ijon_maze(data.byteslice(1..))
  when 3 then ObstacleExt.check_ladder(data.byteslice(1..))
  end
end
```

All four obstacles run on **stock Ruby** (no custom CRuby build) and `fuzzkit-libafl` solves every single one in seconds at **~64,000 exec/s**:

| Obstacle | Challenge | Mechanism | Time to Solve |
| :--- | :--- | :--- | :--- |
| **0. Ruby Edge Ladder** | 8 nested `if` checks matching `"FUZZ_EDG"` | Prism AST edge coverage | **1.57s** |
| **1. Magic String** | Single `b.byteslice(0, 8) == "R3DQU33N"` check | Prism autodict + CmpLog / RedQueen | **0.45s** |
| **2. 11×7 ASCII Maze** | Navigate walls from `S` to `G` inside one `times` loop | IJON state guidance | **1.72s** |
| **3. C-Extension Ladder** | 6 nested C `if` checks matching `"C_EXT!"` | Unified Ruby + C SanitizerCoverage | **2.34s** (63,987 exec/s) |

---

## Before & After: Prism AST Instrumentation

Traditional Ruby fuzzers rely on `TracePoint` or `Coverage` polling, which adds heavy runtime overhead on every executed line. Instead, `FuzzKit::Instrumenter` parses each targeted `.rb` file **once at load time** with [Prism](https://github.com/ruby/prism), inserts lightweight edge-recording calls into the AST, and caches the rewritten source on disk by SHA-256.

Given this Ruby file:

```ruby
def check(b)
  return nil if b.bytesize < 3
  if b.getbyte(0) == 0x46
    if b.getbyte(1) == 0x55
      # afl:ijon_set(2)
      if b.getbyte(2) == 0x5a
        raise "boom" if b == "FUZZ"
      end
    end
  end
end
```

`FuzzKit::Instrumenter#instrument_source` produces (verbatim):

```ruby
def check(b)
  ::FuzzKit::Native.edge(1); return nil if b.bytesize < 3
  if b.getbyte(0) == 0x46
    ::FuzzKit::Native.edge(2); if b.getbyte(1) == 0x55
      ::FuzzKit.ijon_set(1, (2))
      ::FuzzKit::Native.edge(3); if b.getbyte(2) == 0x5a
        ::FuzzKit::Native.edge(4); raise "boom" if b == "FUZZ"
      end
    end
  end
end
```

At the same time, the Prism walk collects:
- **4 edge probes** (`::FuzzKit::Native.edge(1..4)`), one per branch body.
- **1 lowered IJON directive** (`# afl:ijon_set(2)` → `::FuzzKit.ijon_set(1, (2))`; also accepts `# fuzzkit:ijon_*`). In normal production runs without instrumentation, it stays a plain comment with zero overhead.
- **2 autodict tokens** (`["FUZZ", "boom"]`) extracted from string literals and written to an AFL++ dictionary file.

> **AOT vs. load-time instrumentation:** The standalone gem (`gems/fuzzkit/lib/fuzzkit/instrumenter.rb`) rewrites files at `require` time on stock Ruby. Full embedded campaigns (`campaigns/*.rb`) use the ahead-of-time [`tools/ruby_afl_instrument.rb`](../tools/ruby_afl_instrument.rb), which additionally rewrites `==` / `===` / `start_with?` / `include?` calls to log both operands into AFL++'s CmpLog map.

---

## The Four Obstacles in Detail

### Obstacle 0 — Nested Ruby `if` Ladder (Edge Coverage)

[`obstacles.rb`](../gems/fuzzkit/examples/obstacle_course/lib/obstacles.rb) checks 8 bytes one `if` at a time (`"FUZZ_EDG"`):

```ruby
if b.getbyte(0) == 0x46     # 'F'
  if b.getbyte(1) == 0x55   # 'U'
    if b.getbyte(2) == 0x5a # 'Z'
      ...
        raise SolvedError, "solved:ruby_edge_ladder"
```

- **Without coverage guidance**, `fuzzkit-libafl` has no way to know `"Fxxxxxxx"` is closer to the bug than `"xxxxxxxx"`. Guessing all 8 bytes at once takes **2⁶⁴** (~1.8 × 10¹⁹) combinations.
- **With coverage guidance**, `"Fxxxxxxx"` increments edge `2` in the shared-memory coverage bitmap (`__AFL_SHM_ID`). `fuzzkit-libafl` marks it *interesting*, adds it to `corpus.db`, and mutates *from* it until it finds `"FUxxxxxx"`, then `"FUZxxxxx"`, and so on. Each byte costs ~2⁸ (256) tries independently: **8 × 256 = 2,048** expected guesses instead of 2⁶⁴ (solved in **1.57s**).

### Obstacle 1 — Opaque Magic String (Autodict + CmpLog / RedQueen)

```ruby
if b.byteslice(0, 8) == "R3DQU33N"
  raise SolvedError, "solved:ruby_magic_str"
end
```

Here there are **no intermediate branches**—`"R3DQU33X"` hits the exact same edges as `"xxxxxxxx"`, so edge coverage alone hits the 2⁶⁴ wall again.

`ruby-fuzzer` breaks through with two mechanisms:
1. **Prism autodict**: extracts `"R3DQU33N"` straight from the AST into an AFL++-format dictionary (`tok_0="R3DQU33N"`), so `fuzzkit-libafl`'s dictionary mutator splices it in directly.
2. **CmpLog / RedQueen** ([Aschermann et al., NDSS 2019](https://www.ndss-symposium.org/ndss-paper/redqueen-fuzzing-with-input-to-state-correspondence/)): even when a constant isn't a literal in the AST (e.g., computed at runtime, inside a C extension, or an integer comparison like `magic == 0xdeadbeef`), CmpLog records `(lhs, rhs)` into `__AFL_CMPLOG_SHM_ID`. `fuzzkit-libafl`'s `CmpLogStage` notices that `lhs` came from input bytes `1..8`, swaps them for `rhs` (`I2SRandReplace`), and passes the check immediately (**0.45s**).

### Obstacle 2 — 11×7 ASCII Maze (IJON State Guidance)

`solve_ijon_maze` walks `(x, y)` through an 11×7 ASCII grid using a single `steps.times` loop and a 4-way `case` statement. Every single step executes the **exact same edges**, so walking 20 cells deeper looks identical to hitting a wall on step 1.

One line exposes the virtual state to `fuzzkit-libafl` ([Aschermann et al., IEEE S&P 2020](https://ieeexplore.ieee.org/document/9152719)):

```ruby
FuzzKit.ijon_set(1000, y * MAZE_W + x)
# (or zero-overhead comment form: # afl:ijon_set(y * MAZE_W + x))
```

Whenever a mutated input reaches a new `(x, y)` cell, `ijon_set` hashes `(1000, cell_id)` into the shared coverage map. `fuzzkit-libafl` saves that input and explores outward from every newly reached cell until it hits `'G'` (**1.72s**). You can also use `ijon_max` (reward growing metrics like nesting depth), `ijon_min` (reward shrinking metrics like remaining bytes), and `ijon_str` (FNV-1a hash of a string token).

### Obstacle 3 — C-Extension Ladder (Unified Ruby + C Coverage)

Real Ruby gems (`nokogiri`, `psych`, `oj`, `ox`, `json`, `openssl`) spend most of their critical parsing inside C extensions. Pure-Ruby fuzzers are blind once execution crosses into C.

[`obstacle_ext.c`](../gems/fuzzkit/examples/obstacle_course/ext/obstacle_ext/obstacle_ext.c) has a 6-byte nested C `if` ladder matching `"C_EXT!"`:

```c
if (p[0] == 'C') {
  if (p[1] == '_') {
    if (p[2] == 'E') {
      if (p[3] == 'X') {
        if (p[4] == 'T') {
          if (p[5] == '!') {
            rb_raise(rb_eRuntimeError, "solved:c_ext_edge_ladder");
          }
        }
      }
    }
  }
}
```

#### How Ruby and C Share One Coverage Bitmap

When `fuzzkit.so` loads (with `RTLD_GLOBAL`), it attaches to `fuzzkit-libafl`'s shared-memory coverage map (`g_area_ptr`, via `__AFL_SHM_ID`) and exports the standard LLVM SanitizerCoverage and CmpLog symbols directly—so C extensions don't even need to link `afl-compiler-rt.o`:

```text
  Ruby code (Prism AST)                      C extension (clang -fsanitize-coverage=trace-pc-guard)
  ─────────────────────                      ──────────────────────────────────────────────────────
  ::FuzzKit::Native.edge(id)                 __sanitizer_cov_trace_pc_guard(uint32_t *guard)
         │                                                   │
         ▼                                                   ▼
  idx = (g_edge_base + id) % g_map_size      idx = *guard % g_map_size
         │                                                   │
         └───────────────► g_area_ptr[idx]++ ◄───────────────┘
                        (single __AFL_SHM_ID bitmap)
```

- **No collisions**: `__sanitizer_cov_trace_pc_guard_init` assigns sequential guard IDs to the C extension starting at `1`, while `g_edge_base` offsets Ruby edge IDs into a separate region of `g_area_ptr`.
- **Single forkserver & corpus**: `fuzzkit-libafl` sees a unified coverage bitmap spanning *both* the Ruby wrapper and the C parser. A mutation that unlocks a new branch in Ruby *or* a new `if` in C is kept and evolved together (**2.34s** at **63,987 exec/s**).
- **Same for CmpLog**: `fuzzkit.so` exports `__cmplog_ins_hook{1,2,4,8}` and `__cmplog_rtn_hook{_n,_str,_strn}` into `__AFL_CMPLOG_SHM_ID`, so C extensions compiled with `-fsanitize-coverage=trace-cmp` feed RedQueen too.

---

## Running It Yourself

```bash
cd gems/fuzzkit/examples/obstacle_course

# Containerized by default (runs Ruby obstacles 0-2; build ext/obstacle_ext inside the container to include obstacle 3)
fuzzkit fuzz harness.rb -i seeds -o out

# Or native on the host with all 4 obstacles (requires Clang + fuzzkit-libafl on PATH)
(cd ext/obstacle_ext && CC=clang ruby extconf.rb && make)
RUBYLIB=ext/obstacle_ext fuzzkit fuzz harness.rb -i seeds -o out --native
```

For the full standalone gem guide, see [`gems/fuzzkit/README.md`](../gems/fuzzkit/README.md).
