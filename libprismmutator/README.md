# `libprismmutator`

Standalone **Prism AST-aware custom mutator** (`libprismmutator.so`) for AFL++.

Parses Ruby inputs with `libprism`, performs syntax-, semantic-, and torture-level
AST source-slice mutations (subtree splicing, operator/literal/encoding swaps,
control-flow/block/pattern-matching/refinement/fiber/GC/JIT stress transforms),
and emits mutated Ruby directly into AFL++'s custom mutator ABI.

Works out of the box with any AFL++ target that consumes Ruby source code
(CRuby, mruby, TruffleRuby, JRuby, Natalie, Prism, RuboCop, Sorbet, etc.).

## Build & Test

```sh
# Build against an existing ruby/prism checkout:
make PRISM_DIR=/path/to/prism

# Or let Make shallow-clone ruby/prism into build/prism-src:
make

# Run standalone C smoke tests (no AFL++ or Ruby required):
make test PRISM_DIR=/path/to/prism
```

## Usage with AFL++

```sh
AFL_CUSTOM_MUTATOR_LIBRARY=/path/to/libprismmutator.so \
  afl-fuzz -i seeds -o out -- ./your_ruby_target @@
```

## Environment Variables

| Variable | Description |
| --- | --- |
| `PRISM_MUTATOR_HEADER_BYTES` | Preserve `N` leading binary header bytes (mutates Ruby source after offset `N`; default `4`, set `0` for raw Ruby without a header). |
| `PRISM_MUTATOR_HEADER_MASK` | Optional hex bitmask applied when mutating leading header bytes. |
| `PRISM_MUTATOR_PROFILE` | Mutation profile: `syntax` (default), `hybrid`, `semantic`, or `torture`. |
| `PRISM_MUTATOR_RUNTIME` | Legacy alias: any non-zero value selects `hybrid` when `PRISM_MUTATOR_PROFILE` is unset. |
| `PRISM_MUTATOR_VALIDATE_PARSE` | Re-parse mutated output with Prism and retry on syntax errors (`0` = off, `1` = 4 retries, `2..16` = `N` retries). |
| `PRISM_MUTATOR_REPAIR_ERRORS` | Attempt AST error-span repair on invalid seeds (`1` / `0`). |
| `PRISM_MUTATOR_BANDIT` | Adaptive multi-armed bandit scheduling over operator arms + AST node types via `afl_custom_queue_new_entry`: `off` (default), `ucb1`, `thompson`, or `exp3`. Also enables stateless filename-carried AST focus (`afl_custom_describe` → `afl_custom_queue_get`). |
| `PRISM_MUTATOR_BANDIT_STATS` | Optional path (or `stderr`) to dump per-operator and top AST node-type `pulls,wins,win_rate` CSV on `afl_custom_deinit`. |
