# Contributing to `ruby-fuzzer`

Thanks for your interest in contributing!

## Quick Setup

```bash
git clone https://github.com/stevenjohnstone/fuzzkit.git
cd fuzzkit
make hooks   # install pre-commit lint hook (.githooks/pre-commit)
```

Host requirements:
- **Ruby 3.3+** (tested on 3.3 and 4.0)
- **Apple `container`**, **Docker**, or **Podman** (for running campaigns)
- Optional for local lint: `shellcheck` and `rubocop`

## Running Checks

```bash
make lint             # ShellCheck, RuboCop, coding standards & topology validation
ruby test/run.rb      # Host-native Minitest suite
make test-hermetic-e2e # Opt-in end-to-end hermetic campaign test (requires container/Docker)
```

## Ways to Contribute

- **New fuzzing campaigns or harnesses**: see [`docs/campaigns.md`](docs/campaigns.md) and [`docs/architecture.md`](docs/architecture.md).
- **Differential oracles**: see [`docs/xml_differential_fuzzing.md`](docs/xml_differential_fuzzing.md) and [`docs/differential_fuzzing.md`](docs/differential_fuzzing.md).
- **Container / VM runtime adapters**: see [`docs/container_runtime.md`](docs/container_runtime.md).
- **Triage, clustering & reporting improvements**: see [`triage/triage.md`](triage/triage.md) and [`triage/clustering.md`](triage/clustering.md).
- **Documentation & OSS-Fuzz templates**: improvements to onboarding docs and `oss-fuzz/` are always welcome.

## Pull Requests

- Keep changes focused and run `./bin/lint.rb` and the relevant tests before opening a PR.
- **Do not commit undisclosed security findings** or crash inputs for unpatched upstream vulnerabilities. Use `bugs/INDEX.md` only for publicly disclosed issues.
- Signed commits are appreciated.
