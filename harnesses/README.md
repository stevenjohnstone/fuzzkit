# `harnesses/` — Fuzz Harnesses, Generators & Seed Scripts

Per-target fuzz harnesses, C runners, and structure-aware `BytecodeVM` generators used by [`campaigns/`](../campaigns/README.md).

- **Shared runners & headers**: [`common/`](common/) (shared C headers and AFL++ extension helpers; seccomp sandboxes live in `cruby/` and `mruby/`) and [`ruby_afl/`](ruby_afl/) (embedded-CRuby persistent-mode runner `ruby_afl_runner.c` and `build_ruby_afl.sh`).
- **Core Ruby runtimes & parsers**: `prism/`, `cruby/`, `mruby/`, `ruby_afl_selftest/`.
- **Raw-byte target harnesses**: `addressable/`, `cbor/`, `date/`, `graphql/`, `jmespath/`, `jmespath_data/`, `json/`, `jwt/`, `liquid/`, `loofah/`, `mail/`, `msgpack/`, `net_http/`, `nokogiri/`, `nokogiri_dom/`, `oj/`, `openssl/`, `ox/`, `psych/`, `puma/`, `rack_*/`, `rubygems_tar/`, `rubyzip/`, `saml/`, `sanitize/`, `uri/`, `uri_addr_diff/`.
- **Structure-aware generators (`*_gen/`)**: `BytecodeVM`-based input synthesizers and `gen_seeds.rb` scripts that feed raw-byte AFL++ islands via the Campaign DSL `bridge` primitive.
