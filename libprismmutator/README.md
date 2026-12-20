# `libprismmutator`

Standalone **Prism AST-aware custom mutator** (`libprismmutator.so`) for **AFL++** and **libFuzzer**.

Byte-level fuzzers break Ruby syntax on ~95% of mutations, trapping execution in the lexer and parser before the compiler, bytecode VM, JIT, or garbage collector ever run. `libprismmutator` embeds Ruby's production C parser (**[Prism](https://github.com/ruby/prism)**) directly inside the fuzzer: it parses each input into an indexed AST with parent/sibling links, selects valid node or token spans, applies syntax-preserving or domain-aware source-slice rewrites, and can even repair havoc-mangled inputs using Prism's error-recovery spans.

Works out of the box with any AFL++ or libFuzzer target that consumes Ruby source code (**CRuby**, **mruby**, **ZRuby**, **TruffleRuby**, **JRuby**, **Natalie**, **Prism**, **RuboCop**, **Sorbet**, etc.).

---

## Architecture & Source Layout

| File | Responsibility |
| :--- | :--- |
| `prism_mutator.c` | AFL++ custom mutator ABI (`afl_custom_init`, `afl_custom_fuzz`, `afl_custom_havoc_mutation`, `afl_custom_queue_get`, `afl_custom_queue_new_entry`, `afl_custom_describe`, `afl_custom_deinit`), optional `libFuzzer` hooks (`PRISM_MUTATOR_LIBFUZZER`), AST indexing, error-span repair, adaptive bandit scheduler, and tree-proximity focus. |
| `syntax.c` | Syntax-level rewrites: token flips (`if`/`unless`, `while`/`until`, `and`/`or`, `..`/`...`, `.`/`&.`, `=`/`||=`, `%w`/`%I`, `class`/`module`, var sigils, regexp flags/bodies, pattern-matching ops), matched delimiter toggles (`{}` ↔ `do..end`, `()` ↔ `[]`), heredoc/wrapper injection, literal boundary swaps, and AST shrinking. |
| `semantic.c` | Type-classified (`sem_kind_t`) value-expression mutations: type-matched stdlib method chains (`Array`, `String`, `Integer`, `Float`, `Hash`, `Range`, and universal `.tap { GC.start }` / `.freeze` / `.send`), type-preserving donor subtree crossover, class/method body injections, and optional inline RBS comment synthesis/mutation (`PRISM_MUTATOR_RBS=1`). |
| `torture.c` | Runtime/VM stress transforms: `GC.start`/`GC.compact` injection, `begin..rescue..ensure` wrappers, loop/IC/JIT warmup wrappers, `Fiber`/`Ractor`/refinement/metaprogramming stress templates. |
| `internal.h` | Shared AST span index (`mut_span_t`, `sem_kind_t`), token/delimiter/shrink/RBS site structs, and internal emitter declarations. |
| `test_mutator.c` | Standalone C smoke test exercising raw Ruby, header-preserved mode, bandit modes, and `PRISM_MUTATOR_RBS=1` without requiring AFL++ or Ruby. |

---

## Build & Test

```sh
# Build against an existing ruby/prism checkout:
make PRISM_DIR=/path/to/prism

# Or let Make shallow-clone ruby/prism into build/prism-src:
make

# Run standalone C smoke tests (no AFL++ or Ruby required):
make test PRISM_DIR=/path/to/prism
```

---

## Usage

### With AFL++ (Raw Ruby Source)

Set `PRISM_MUTATOR_HEADER_BYTES=0` when your target takes plain Ruby source with no binary prefix:

```sh
PRISM_MUTATOR_HEADER_BYTES=0 \
PRISM_MUTATOR_PROFILE=hybrid \
PRISM_MUTATOR_REPAIR_ERRORS=1 \
AFL_CUSTOM_MUTATOR_LIBRARY=/path/to/libprismmutator.so \
  afl-fuzz -i seeds -o out -- ./your_ruby_target @@
```

- **Pure AST mode**: add `AFL_CUSTOM_MUTATOR_ONLY=1` so AFL++ only emits Prism-mutated inputs (highest syntactic validity for deep VM/JIT/GC fuzzing).
- **Hybrid havoc + error-repair mode** *(default without `AFL_CUSTOM_MUTATOR_ONLY`)*: lets AFL++ run raw byte havoc alongside `libprismmutator`. With `PRISM_MUTATOR_REPAIR_ERRORS=1`, `libprismmutator` parses havoc-broken inputs in error-tolerant Prism, locates the error spans, heals them, and continues mutating valid subtrees.

### With Binary-Header Harnesses

Harnesses that pack flags/options in leading bytes before the Ruby source (such as `fuzzkit`'s parser-option or differential harnesses) keep the default `PRISM_MUTATOR_HEADER_BYTES=4` (or any `N`). `libprismmutator` preserves or mask-mutates bytes `0..N-1` and runs Prism AST mutation on bytes `N..end`.

### With libFuzzer

Compile `prism_mutator.c` (plus `syntax.c`, `semantic.c`, `torture.c`, and `libprism`) with `-DPRISM_MUTATOR_LIBFUZZER` to export `LLVMFuzzerCustomMutator` and `LLVMFuzzerCustomCrossOver`.

---

## Mutation Profiles (`PRISM_MUTATOR_PROFILE`)

| Profile | Best For | Behavior |
| :--- | :--- | :--- |
| `syntax` *(default)* | Parsers, lexers, linters, formatters (`Prism`, `parse.y`, `RuboCop`) | Heavy token flips, delimiter toggles, heredocs, encodings, pattern matching, and syntax corner cases. |
| `hybrid` | Compilers and general Ruby VMs (`CRuby`, `mruby`, `ZRuby`) | Balanced mix of syntax rewrites, semantic stdlib chains, subtree crossover, and runtime/GC stress. |
| `semantic` | Runtime stdlib, type checkers, and optimizer passes | Emphasizes typed literal method chains (`Array`/`String`/`Integer`/`Float`/`Hash`/`Range`), value-preserving crossover, and optional inline RBS annotations. |
| `torture` | GC, moving-GC write barriers, JITs, Fibers, Ractors | Heavy `GC.start`, `rescue`/`ensure`, loop warmup, and metaprogramming wrappers to provoke state/memory bugs. |

---

## Adaptive Bandit Scheduling & Tree-Proximity Focus

When `PRISM_MUTATOR_BANDIT` is enabled (`ucb1`, `thompson`, or `exp3`), `libprismmutator` uses AFL++'s queue feedback hooks to adapt online:

1. **Operator & AST-node rewards (`afl_custom_queue_new_entry`)**: Every time a mutated input discovers new coverage and enters AFL++'s queue, the mutator credits both the operator arm and the target AST node type that produced it.
2. **Stateless tree-proximity focus (`afl_custom_describe` → `afl_custom_queue_get`)**: The winning mutation encodes its AST focus location in the queue entry's filename tag. When AFL++ later picks that queue entry to fuzz again, `libprismmutator` decodes the tag and biases subsequent mutations toward the winning node's parent, children, and siblings—concentrating effort around productive regions of the AST without storing cross-process state.
3. **Telemetry (`PRISM_MUTATOR_BANDIT_STATS`)**: Set to a file path (or `stderr`) to write a `pulls,wins,win_rate` CSV summary of operator arms and top AST node types on exit.

---

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PRISM_MUTATOR_HEADER_BYTES` | `4` | Leading non-Ruby header bytes to preserve before Ruby source (`0` for plain `.rb` inputs). |
| `PRISM_MUTATOR_HEADER_MASK` | unset | Optional hex bitmask specifying which bits in the leading header bytes may be mutated. |
| `PRISM_MUTATOR_PROFILE` | `syntax` | Mutation profile: `syntax`, `hybrid`, `semantic`, or `torture`. |
| `PRISM_MUTATOR_RUNTIME` | `0` | Legacy alias: any non-zero value selects `hybrid` when `PRISM_MUTATOR_PROFILE` is unset. |
| `PRISM_MUTATOR_VALIDATE_PARSE` | `0` | Re-parse mutated output with Prism and retry on syntax errors (`0` = off, `1` = 4 retries, `2..16` = `N` retries). |
| `PRISM_MUTATOR_REPAIR_ERRORS` | `0` | Attempt AST error-span repair on invalid seeds (`1` / `0`). |
| `PRISM_MUTATOR_RBS` | `0` | Synthesize and mutate inline RBS type-annotation comments (`#: ...`) on `def`/`class`/ivar sites (`1` / `0`). |
| `PRISM_MUTATOR_BANDIT` | `off` | Multi-armed bandit scheduler over operator arms + AST node types: `off`, `ucb1`, `thompson`, or `exp3`. |
| `PRISM_MUTATOR_FOCUS` | auto | Override stateless tree-proximity AST focus (`1` = force on, `0` = force off; auto-enabled with bandit). |
| `PRISM_MUTATOR_BANDIT_STATS` | unset | File path (or `stderr`) to dump per-operator and top AST node-type `pulls,wins,win_rate` CSV on `afl_custom_deinit`. |
