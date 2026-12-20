# `fuzzkit` Obstacle Course Example (Ruby + C Extension)

Demonstrates unified Ruby + C-extension coverage-guided fuzzing on **stock Ruby**
with `fuzzkit`:

| Mode | Obstacle | Guidance layer tested |
| ---: | --- | --- |
| `0` | 8-byte nested Ruby `if` ladder (`FUZZ_EDG`) | Load-time Prism AST edge instrumentation |
| `1` | Opaque string comparison (`R3DQU33N`) | Prism AST autodict + edge coverage |
| `2` | 11×7 2D ASCII maze | `FuzzKit.ijon_set` state feedback |
| `3` | 6-byte nested C `if` ladder (`C_EXT!`) in `obstacle_ext.so` | C SanitizerCoverage (`-fsanitize-coverage=trace-pc-guard`) feeding the same AFL++ bitmap via `fuzzkit.so` |

## Run (Native, requires Clang + AFL++)

```sh
# 1. Build the C extension with Clang SanitizerCoverage
(cd ext/obstacle_ext && CC=clang ruby extconf.rb && make)

# 2. Fuzz all 4 obstacles together (or isolate one with OBSTACLE_ONLY=3)
RUBYLIB=ext/obstacle_ext fuzzkit fuzz harness.rb -V 10 --native

# 3. Deduplicate & inspect solved obstacles
RUBYLIB=ext/obstacle_ext fuzzkit triage harness.rb
```

*(Note: to run obstacle 3 inside the default Linux container on macOS, compile `ext/obstacle_ext` inside the container first; otherwise `harness.rb` skips `ObstacleExt` and runs obstacles 0–2.)*
