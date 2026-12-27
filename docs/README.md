# `docs/` — Documentation & Media

Deep-dive guides and README media assets:

| Document | Topic |
| :--- | :--- |
| [`performance.md`](performance.md) | Why `fuzzkit-libafl` replaced `afl-fuzz`: empirical throughput/coverage benchmarks, LLMP sync, SQLite `corpus.db`, and C `gen_render` plugins. |
| [`obstacle_course.md`](obstacle_course.md) | Verbatim before/after Prism AST instrumentation, autodict + CmpLog, IJON comment directives, and unified Ruby + C coverage. |
| [`campaigns.md`](campaigns.md) | Catalog of all 55 built-in campaigns across Prism, CRuby, mruby, ZRuby, stdlib, and gems. |
| [`container_runtime.md`](container_runtime.md) | Apple `container`, Docker, and Podman support, hermetic `ext4` volumes, benchmarks, and custom runtime adapters. |
| [`distributed_campaigns.md`](distributed_campaigns.md) | Distributed multi-node campaigns over Tailscale: LLMP B2B TCP sync (`--peer-broker <host:port>` / `llmp_bind_public`), SQLite WAL federation, cross-arch `arm64`+`x86_64` fleets, and proposed DSL. |
| [`architecture.md`](architecture.md) | Campaign DSL, `Shapes` plugin registry, manifest-driven coverage, and multi-island topologies. |
| [`ruby_afl.md`](ruby_afl.md) | Embedded `:ruby_afl` architecture (CRuby + dynamic gem `.so`s + C oracles + ASan/UBSan/CmpLog/IJON). |
| [`oss_fuzz.md`](oss_fuzz.md) | 3-stage onboarding guide from local harness & corpus to `google/oss-fuzz`. |
| [`xml_differential_fuzzing.md`](xml_differential_fuzzing.md) | Star-topology XML differential fuzzing (`Ox`, `Nokogiri`, `REXML` vs. `libexpat`). |
| [`differential_fuzzing.md`](differential_fuzzing.md) | Prism vs. `parse.y` diffing, `ISeq#disasm` & ZJIT HIR equivalence, and `known_issues.yml`. |
| [`cruby_stability.md`](cruby_stability.md) | Diagnosing and fixing non-determinism in CRuby fuzzing targets. |
| [`slab_san.md`](slab_san.md) | CRuby-native `RUBY_FUZZ_SLAB_SAN` sanitizer: VWA intra-slab redzones, `xmalloc` canaries, and strict macro type assertions. |
| [`fuzz_triage_cheatsheet.md`](fuzz_triage_cheatsheet.md) | Quick reference for triage, minimization, clustering, and bisection. |
| [`triage_workflow.md`](triage_workflow.md) | Private triage inbox (`fuzzkit-triage`), AI transparency labels, and automated promotion to public findings. |

Media: [`demo.gif`](demo.gif), [`monitor_demo.gif`](monitor_demo.gif), and [`report_demo.gif`](report_demo.gif).
