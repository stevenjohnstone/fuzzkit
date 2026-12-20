# Fixed-Bug Regression Seeds (`seeds/regressions/`)

Curated minimal inputs harvested from **fixed** upstream bugs (`bugs/INDEX.md`),
automatically loaded by `runtime/corpus.rb` when generating campaign seed corpora:

- `prism/*.{txt,bin}` — fixed `ruby/prism` bugs (included in all campaigns using `runtime/corpus.rb`)
- `cruby/*.{txt,bin}` — fixed CRuby `compile.c` / `parse.y` / runtime bugs (included when a `ruby` source is configured)
- `mruby/*.{txt,bin}` — fixed `mruby/mruby` bugs (included when an `mruby` source is configured)

Only add inputs for **fixed** bugs here (use `.txt` for raw Ruby payloads so `bin/lint.rb` does not syntax-check intentionally malformed parser inputs, or `.bin` when a specific 4-byte harness header is required).
