# `container/` — Fuzzing Container Image & Helpers

Defines the all-in-one multi-arch (`linux/amd64`, `linux/arm64`) fuzzing image published to `ghcr.io/stevenjohnstone/fuzzkit:sha-<12>` (and tagged `:v<version>` on release) by [`.github/workflows/container.yml`](../.github/workflows/container.yml) and [`.github/workflows/release.yml`](../.github/workflows/release.yml).

| File / Dir | Purpose |
| :--- | :--- |
| [`Containerfile`](Containerfile) | Slim gem-user base image on `aflplusplus/aflplusplus:v5.03c` with LLVM 20, `halfempty`, `tmux`, `xxhash`, `ccache`, stable Ruby (`RUBY_VERSION=4.0.1`), shrunk L1d-friendly IJON map, prebuilt `/opt/ruby-afl/{nosan,asan}`, the framework under `/opt/ruby-fuzzer`, and the `fuzzkit` gem. |
| [`Containerfile.cruby`](Containerfile.cruby) | Derived CRuby/VM layer (`FROM ${BASE_IMAGE}`) referenced by CRuby/Prism/mruby/ZRuby campaigns via `container containerfile: "container/Containerfile.cruby", image: "fuzzkit-cruby:latest"`. Adds 32-bit ARM/PPC cross-toolchains + QEMU, Rust (`RUST_VERSION`), bleeding-edge `/opt/ruby` + synced Prism, `/opt/ruby-vmcheck` (YJIT/ZJIT + `VM_CHECK_MODE=1`), and refreshes `/opt/ruby-afl/{nosan,ubsan,asan}`. |
| [`build_prebuilt_rubies.sh`](build_prebuilt_rubies.sh) | Builds static prebuilt Ruby trees (`PREBUILT_VARIANTS`, default `nosan ubsan asan`) for fast `:ruby_afl` gem campaign builds. |
| [`sync_prism_into_ruby.rb`](sync_prism_into_ruby.rb) | Syncs a pinned `ruby/prism` revision into the CRuby source tree inside `Containerfile.cruby`. |

See [`docs/container_runtime.md`](../docs/container_runtime.md) for runtime auto-detection (Apple `container`, Docker, Podman), hermetic `ext4` volumes, and build/pull options (`FUZZ_IMAGE_PULL=0`, `FUZZ_REGISTRY_IMAGE`, `FUZZ_PLATFORM`).
