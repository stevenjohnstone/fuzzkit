# `lib/` — Top-Level Ruby Library Entrypoints & Shape Plugins

| File / Dir | Purpose |
| :--- | :--- |
| [`ruby_fuzzer.rb`](ruby_fuzzer.rb) | Primary `require "ruby_fuzzer"` entrypoint exposing the `RubyFuzzer.campaign` DSL and runtime helpers. |
| [`ruby_fuzz.rb`](ruby_fuzz.rb) | Compatibility shim for `require "ruby_fuzz"`. |
| [`shapes/`](shapes/) | `RubyFuzz::Shapes` descriptor registry (`registry.rb` for `ruby_afl`; `runtimes.rb` for `cruby_compile`, `cruby_pipeline`, `cruby_exec`, and `mruby_exec`) mapping shapes to triage profiles and verification metadata. Build rules live in `runtime/lib/topology/builder.rb`. |

See [`docs/architecture.md`](../docs/architecture.md) for how shapes plug into the Campaign DSL.
