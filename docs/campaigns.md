# Campaign Catalog

All 55 built-in campaigns in [`campaigns/`](../campaigns/) are executable Ruby scripts built on the [Campaign DSL](architecture.md). Every campaign supports the same lifecycle commands:

```bash
./campaigns/<name>.rb validate          # schema-validate compiled Topology IR
./campaigns/<name>.rb build             # sync targets, compile fuzzers & C gen_render plugins in a container
./campaigns/<name>.rb run -d            # launch fuzzkit-libafl fleet in a hermetic ext4 volume (<campaign>-<adj>-<noun> run ID; --no-hermetic for bind mount)
./campaigns/<name>.rb attach | stats    # attach to 5-tab ratatui TUI (Fleet/Clusters/Stability/Builds/Logs) or print summary
./bin/campaign.rb tui                   # open host Campaigns Hub TUI across all running/stopped runs & local workspaces
./campaigns/<name>.rb monitor           # launch host-side HTTP monitor proxy (reads corpus.db)
./campaigns/<name>.rb report            # triage + HTML report + LLVM coverage
./campaigns/<name>.rb inspect           # inspect deduplicated crash clusters
```

---

## Prism Parser & Differential Campaigns

| Campaign | Target & Shape | What It Hunts |
| :--- | :--- | :--- |
| [`default.rb`](../campaigns/default.rb) | Prism + CRuby (`:prism_parse`, `:prism_diff_ruby`) | Default balanced fleet for quick Prism & `parse.y` differential runs. |
| [`prism.rb`](../campaigns/prism.rb) | Prism multi-oracle fleet | ASan/UBSan/MSan/LSan memory safety, `PM_XALLOCATOR` leaks, AST/span invariants, stream-vs-buffer parity, 32-bit `arm32`/`ppc` QEMU parity, and `parse.y` diffing. |
| [`prism-fast.rb`](../campaigns/prism-fast.rb) | Prism 24-worker funnel (128 B → 4 KiB) | High-velocity short-input exploration feeding a larger-input verification island. |
| [`prism-funnel.rb`](../campaigns/prism-funnel.rb) | Prism 2-island funnel (256 B → 8 KiB) | Asymmetric `peer_import` funnel separating fast unsanitized exploration from sanitized deep inputs. |
| [`prism-small.rb`](../campaigns/prism-small.rb) | Prism 256-byte fleet (`-G 260`) | Dense syntax-corner exploration capped at 256 bytes. |
| [`diff.rb`](../campaigns/diff.rb) | Prism vs. CRuby `parse.y` (20 workers) | Syntax acceptance, lexical scope locals, AST structure, `ISeq#disasm`, and ZJIT HIR divergences ([deep dive](differential_fuzzing.md)). |

---

## CRuby Compiler, Pipeline & Runtime Campaigns

| Campaign | Target & Shape | What It Hunts |
| :--- | :--- | :--- |
| [`compile.rb`](../campaigns/compile.rb) | CRuby dual compiler (`:cruby_compile`) | `rb_bug` / `RUBY_ASSERT` crashes in `prism_compile.c`, `compile.c`, and `iseq.c`; bytecode-verifier errors; Prism vs. `parse.y` compilation mismatches. |
| [`compile-small.rb`](../campaigns/compile-small.rb) | CRuby dual compiler (256-byte cap) | High-throughput short-program compiler & bytecode-verifier fuzzing. |
| [`pipeline.rb`](../campaigns/pipeline.rb) | 4-stage Prism + `parse.y` parse & compile | End-to-end cross-pipeline syntax and compilation divergences across all four parse/compile stages. |
| [`cruby.rb`](../campaigns/cruby.rb) | Sandboxed CRuby runtime (`:cruby_exec`) | Interpreter, YJIT, ZJIT, GC, and Ractor crashes/assertions using `libprismmutator.so` inside a Linux `seccomp-bpf` sandbox. |
| [`cruby_diff.rb`](../campaigns/cruby_diff.rb) | Sandboxed CRuby behavioral diff (`FUZZ_DIFF_MODE`) | `fork()`-snapshot observational equivalence (`FUZZ_CRUBY_JIT_DIFF`) across CRuby execution/compiler modes (`jit`, `zjit`, `yjit`, `peephole`, `compile_opts`, `tailcall`) with bytecode-diff IJON feedback. |
| [`cruby_jit_diff.rb`](../campaigns/cruby_jit_diff.rb) | CRuby JIT differential (`FUZZ_DIFF_MODE=jit`) | 10 ZJIT + 8 YJIT workers comparing JIT execution against the CRuby interpreter. |
| [`cruby_peephole_diff.rb`](../campaigns/cruby_peephole_diff.rb) | CRuby peephole differential (`FUZZ_DIFF_MODE=peephole`) | 18 workers comparing CRuby execution with vs. without peephole optimization. |
| [`cruby_compile_opts_diff.rb`](../campaigns/cruby_compile_opts_diff.rb) | CRuby compile-opts differential (`FUZZ_DIFF_MODE=compile_opts`) | 18 workers comparing CRuby execution across compiler optimization flags. |
| [`cruby_tailcall_diff.rb`](../campaigns/cruby_tailcall_diff.rb) | CRuby tailcall differential (`FUZZ_DIFF_MODE=tailcall`) | 18 workers comparing CRuby execution with vs. without tailcall optimization. |
| [`mruby.rb`](../campaigns/mruby.rb) | Sandboxed mruby (`:mruby_exec`) | mruby compiler, VM, and POSIX mrbgems (`mruby-io`, `mruby-socket`, `mruby-process`) on native x86_64/arm64 + 32-bit `arm32`/`ppc` QEMU. |
| [`zruby.rb`](../campaigns/zruby.rb) | Sandboxed ZRuby (`:zruby_exec`) | ZRuby SSA compiler, VM, MMTk moving GC, and inline RBS differential checks (`FUZZ_ZRUBY_RBS_DIFF=1`) with `libprismmutator.so` and crash-ring replay. |

---

## Ruby Stdlib & Core Gem Campaigns (`:ruby_afl`)

| Campaign | Target | Oracle / Focus |
| :--- | :--- | :--- |
| [`uri.rb`](../campaigns/uri.rb) | `ruby/uri` | RFC 3986 parsing, normalization, `URI.join`/`merge`, and differential checks against `uriparser` ([`oracles/uriparser/`](../oracles/uriparser/)). |
| [`uri_addr_diff.rb`](../campaigns/uri_addr_diff.rb) | `ruby/uri` + `addressable` vs. `uriparser` | Star-topology differential fuzzing across Ruby stdlib `URI`, `Addressable::URI`, and C `uriparser` (host/scheme/userinfo smuggling). |
| [`net_http.rb`](../campaigns/net_http.rb) | `ruby/net-http` vs. `llhttp` | HTTP/1.1 response/header/chunked-encoding parsing differential fuzzing against Node's `llhttp` C oracle ([`oracles/llhttp/`](../oracles/llhttp/)). |
| [`date.rb`](../campaigns/date.rb) | `ruby/date` (C ext) | Memory safety (ASan/UBSan), integer overflows, and parser crashes in `Date.parse`, `strptime`, `iso8601`, `rfc2822`, `httpdate`. |
| [`json.rb`](../campaigns/json.rb) | `ruby/json` (C ext) | Memory safety, nesting/buffer bugs, and generator/parser round-trip invariants in `JSON.parse` / `JSON.generate`. |
| [`json_hybrid.rb`](../campaigns/json_hybrid.rb) | `ruby/json` (`simd` + `nosimd`, hybrid) | In-process C `libjson_gen.so` (`BytecodePluginMutator`) + raw-byte `simd`/`nosimd` workers synced over LLMP. |
| [`psych.rb`](../campaigns/psych.rb) | `ruby/psych` (`libyaml` / C ext) | YAML parser & emitter memory safety, alias/anchor handling, and round-trip checks. |
| [`psych_hybrid.rb`](../campaigns/psych_hybrid.rb) | `ruby/psych` (`libyaml` + `libfyaml`, hybrid) | In-process C `libyaml_gen.so` (`BytecodePluginMutator`) + raw-byte `libyaml`/`libfyaml` workers synced over LLMP. |
| [`openssl.rb`](../campaigns/openssl.rb) | `ruby/openssl` (C ext) | X.509, ASN.1, PEM/DER, and crypto wrapper memory safety and exception invariants. |
| [`rubygems_tar.rb`](../campaigns/rubygems_tar.rb) | `Gem::Package::TarReader` | Path traversal, header overflow, and archive-parsing bugs in RubyGems' tar reader. |
| [`rubygems_tar_hybrid.rb`](../campaigns/rubygems_tar_hybrid.rb) | `Gem::Package::TarReader` (hybrid) | In-process C `libtar_gen.so` (`BytecodePluginMutator`) + raw-byte workers synced over LLMP. |

---

## Third-Party Gem & Differential Campaigns (`:ruby_afl`)

| Campaign | Target | Oracle / Focus |
| :--- | :--- | :--- |
| [`xml.rb`](../campaigns/xml.rb) | `ox` + `nokogiri` + `rexml` vs. `libexpat` | Star-topology XML DOM/SAX differential fuzzing & C memory safety ([deep dive](xml_differential_fuzzing.md)). |
| [`xml_hybrid.rb`](../campaigns/xml_hybrid.rb) | `ox` + `nokogiri` + `rexml` vs. `libexpat` (hybrid) | In-process C `libxmlgen.so` (`BytecodePluginMutator`) + raw-byte ASan/UBSan/IJON/CmpLog workers synced over LLMP ([deep dive](xml_differential_fuzzing.md)). |
| [`nokogiri.rb`](../campaigns/nokogiri.rb) | `nokogiri` (`libxml2` / `libgumbo`) | XML, HTML4, HTML5, CSS/XPath selector parsing under ASan/UBSan. |
| [`nokogiri_dom.rb`](../campaigns/nokogiri_dom.rb) | `nokogiri` DOM mutations | Bytecode-driven DOM tree construction, manipulation, XPath, and serialization. |
| [`nokogiri_gen.rb`](../campaigns/nokogiri_gen.rb) | `nokogiri` HTML/XML generator | Pure C `gen_render` plugin generator fuzzing of Nokogiri HTML5/XML parsers. |
| [`nokogiri_hybrid.rb`](../campaigns/nokogiri_hybrid.rb) | `nokogiri` (hybrid) | In-process C `libnokogiri_gen.so` (`BytecodePluginMutator`) + raw-byte Nokogiri workers synced over LLMP. |
| [`oj.rb`](../campaigns/oj.rb) | `ohler55/oj` (C ext) vs. `ruby/json` | Memory safety and differential checks across `Oj` modes (`:strict`, `:compat`, `:object`, `:rails`, `:custom`) and `JSON`. |
| [`addressable.rb`](../campaigns/addressable.rb) | `sporkmonger/addressable` | URI & RFC 6570 URI Template parsing, normalization, and IDNA handling. |
| [`cbor_hybrid.rb`](../campaigns/cbor_hybrid.rb) | `cabo/cbor-ruby` (C ext, hybrid) | In-process C `libcbor_gen.so` (`BytecodePluginMutator`) + raw-byte workers synced over LLMP under ASan/UBSan/CmpLog/IJON. |
| [`graphql_hybrid.rb`](../campaigns/graphql_hybrid.rb) | `rmosolgo/graphql-ruby` + `graphql-c_parser` (hybrid) | Ragel C lexer & Bison C parser + Ruby GraphQL execution under ASan/UBSan via C `libgraphql_gen.so` + raw-byte LLMP sync. |
| [`jmespath.rb`](../campaigns/jmespath.rb) | `jmespath/jmespath.rb` | Lexer, Pratt parser, AST optimizer, `CachingParser`, built-in functions, and evaluator. |
| [`jmespath_hybrid.rb`](../campaigns/jmespath_hybrid.rb) | `jmespath/jmespath.rb` (untrusted JSON, hybrid) | Untrusted JSON inputs via C `libjmespath_gen.so` + raw-byte LLMP sync evaluated against trusted JMESPath expressions. |
| [`jwt_hybrid.rb`](../campaigns/jwt_hybrid.rb) | `jwt/ruby-jwt` (hybrid) | In-process C `libjwt_gen.so` (synthesizing validly-signed tokens) + raw-byte JWT decoding/verification synced over LLMP. |
| [`liquid_hybrid.rb`](../campaigns/liquid_hybrid.rb) | `Shopify/liquid` (hybrid) | `:strict2` + `:lax` template parsing, `ResourceLimits`, and `StandardFilters` via C `libliquid_gen.so` + raw-byte LLMP sync. |
| [`loofah.rb`](../campaigns/loofah.rb) | `loofah` + `rails-html-sanitizer` + `crass` | HTML/CSS sanitization and mXSS invariants backed by Nokogiri HTML4 (`libxml2`) & HTML5 (`libgumbo`). |
| [`mail.rb`](../campaigns/mail.rb) | `mikel/mail` | RFC 5322 / MIME / RFC 2045–2047 / RFC 2231 parsers with ReDoS time budget and unhandled-exception checks. |
| [`msgpack_hybrid.rb`](../campaigns/msgpack_hybrid.rb) | `msgpack/msgpack-ruby` (C ext, hybrid) | In-process C `libmsgpack_gen.so` (`BytecodePluginMutator`) + raw-byte workers synced over LLMP under ASan/UBSan/CmpLog/IJON. |
| [`psych_pure_hybrid.rb`](../campaigns/psych_pure_hybrid.rb) | `kddnewton/psych-pure` (pure Ruby YAML 1.2, hybrid) | In-process C `libyaml_gen.so` (`BytecodePluginMutator`) + raw-byte workers synced over LLMP fuzzing YAML 1.2 parsing, comment preservation, and `Emitter`/`SafeEmitter` round-trips. |
| [`puma.rb`](../campaigns/puma.rb) | `puma/puma` (C Ragel HTTP parser) vs. `llhttp` | Memory safety and HTTP request-smuggling differentials between Puma's C parser and `llhttp`. |
| [`rack_files_static.rb`](../campaigns/rack_files_static.rb) | `rack/rack` (file serving & routing) | `Rack::Static`, `Rack::Files`, `Rack::Directory`, `Rack::URLMap`, `Rack::Sendfile`, and byte-range parsing. |
| [`rack_multipart.rb`](../campaigns/rack_multipart.rb) | `rack/rack` (`Rack::Multipart::Parser`) | Multipart form parsing, query parsing, media types, and utility invariants. |
| [`rack_query.rb`](../campaigns/rack_query.rb) | `rack/rack` (`Rack::QueryParser`) | Query-string parsing and `Rack::Utils` invariants under unhandled-exception checks. |
| [`rack_request_headers.rb`](../campaigns/rack_request_headers.rb) | `rack/rack` (`Rack::Request` & headers) | `Forwarded`, `X-Forwarded-*`, `Host`, IP, cookies, `Accept*`, `MediaType`, and `q_values`. |
| [`rubyzip_hybrid.rb`](../campaigns/rubyzip_hybrid.rb) | `rubyzip/rubyzip` (hybrid) | In-process C `libzip_gen.so` (`BytecodePluginMutator`) + raw-byte ZIP Central Directory, `InputStream`, `extract_all`, Inflater bounds, and Zip64. |
| [`saml_hybrid.rb`](../campaigns/saml_hybrid.rb) | `SAML-Toolkits/ruby-saml` (hybrid) | In-process C `libsaml_gen.so` (starting from legitimately signed assertions) + raw-byte SAML response validation synced over LLMP. |
| [`sanitize.rb`](../campaigns/sanitize.rb) | `rgrove/sanitize` + `crass` | HTML5 (`libgumbo`) & HTML4 (`libxml2`) sanitization and CSS mXSS invariants. |
| [`ruby_afl_selftest.rb`](../campaigns/ruby_afl_selftest.rb) | `:ruby_afl` self-test | End-to-end smoke campaign verifying Ruby edge coverage, autodict, CmpLog, and IJON in `:ruby_afl`. |
