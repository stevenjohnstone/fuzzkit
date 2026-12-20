# `tools/` — Instrumentation & Standalone Analysis Scripts

| Script | Purpose |
| :--- | :--- |
| [`ruby_afl_instrument.rb`](ruby_afl_instrument.rb) | Ahead-of-time Prism AST instrumenter used by embedded `:ruby_afl` campaigns: injects edge coverage, lowers `# afl:ijon_*` / `# fuzzkit:ijon_*` comment directives, wraps comparisons for CmpLog, and extracts autodict tokens. |
| [`uri_diff.rb`](uri_diff.rb) | Standalone helper for comparing URI parsing behavior across implementations. |
