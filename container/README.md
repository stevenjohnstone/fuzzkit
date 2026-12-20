# `container/` — Fuzzing Container Image & Helpers

Defines the all-in-one multi-arch (`linux/amd64`, `linux/arm64`) fuzzing image published to `ghcr.io/stevenjohnstone/fuzzkit:sha-<12>` (and tagged `:v<version>` on release) by [`.github/workflows/container.yml`](../.github/workflows/container.yml) and [`.github/workflows/release.yml`](../.github/workflows/release.yml).

| File / Dir | Purpose |
| :--- | :--- |
| [`Containerfile`](Containerfile) | Builds on `aflplusplus/aflplusplus:v5.03c` with LLVM 20, `halfempty`, `tmux`, `xxhash`, `ccache`, pinned CRuby (standard + `VM_CHECK_MODE=1`), shrunk L1d-friendly IJON map, prebuilt `/opt/ruby-afl/{nosan,ubsan,asan}`, the framework under `/opt/ruby-fuzzer`, and the `fuzzkit` gem. |
| [`build_prebuilt_rubies.sh`](build_prebuilt_rubies.sh) | Builds the static prebuilt CRuby trees used for fast C-extension-only gem campaign builds. |
| [`sync_prism_into_ruby.rb`](sync_prism_into_ruby.rb) | Syncs a pinned `ruby/prism` revision into the container's CRuby source tree. |

See [`docs/container_runtime.md`](../docs/container_runtime.md) for runtime auto-detection (Apple `container`, Docker, Podman), hermetic `ext4` volumes, and build/pull options (`FUZZ_IMAGE_PULL=0`, `FUZZ_REGISTRY_IMAGE`, `FUZZ_PLATFORM`).
