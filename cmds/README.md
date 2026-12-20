# `cmds/` — Campaign Command Plugins

Ruby plugin files discovered automatically by the campaign CLI and listed under `Plugin commands` in `--help`.

## Discovery Order

1. `<FUZZ_ROOT>/cmds/*.rb` — framework built-ins (baked into `/opt/ruby-fuzzer/cmds/` in the container image).
2. `<FUZZ_PROJECT_ROOT>/fuzz/cmds/*.rb` — project-local commands committed alongside `fuzz/campaign.rb` (for standalone `fuzzkit campaign` projects).
3. `<FUZZ_PROJECT_ROOT>/cmds/*.rb` — when `FUZZ_PROJECT_ROOT` differs from `FUZZ_ROOT`.

Later registrations override earlier ones; built-in campaign subcommands cannot be shadowed.

## Built-In Plugins

| Command | Wraps | Description |
| :--- | :--- | :--- |
| `explore-crash` | [`bin/explore_crash.rb`](../bin/explore_crash.rb) | Run AFL++ crash exploration (`-C`) or strict-to-vanilla escalation against a triaged cluster/bucket. |
| `stability-check` | [`bin/stability_check.rb`](../bin/stability_check.rb) | Measure edge determinism/stability for a worker (`--worker ID`). |
| `queue-health` | [`bin/queue_health.rb`](../bin/queue_health.rb) | Analyze CRuby/mruby runtime queue parse, compile, and execution health. |
| `mutator-health` | [`bin/mutator_health.rb`](../bin/mutator_health.rb) | Benchmark `libprismmutator` yield against the campaign's corpus seeds. |
| `log-run` | [`bin/log_run.rb`](../bin/log_run.rb) | Record campaign run metrics into `bugs/RUNS.jsonl` and regenerate `bugs/RUNS.md`. |

## Writing a Custom Command

Drop a `.rb` file into `fuzz/cmds/` (or `cmds/`):

```ruby
# frozen_string_literal: true

RubyFuzzer::Campaign.register_command(
  "my-check",
  desc: "Run a custom check on this campaign workspace",
  in_container: true,
  offline: true,
  targets_run: false
) do |ctx, argv|
  ws = ctx[:ws][:fuzz_dir]
  puts "Checking #{ws} with args: #{argv.inspect}"
  0
end
```

Campaign-routing flags (`--campaign`, `--fuzz-dir`, `--run-id`, `--hermetic`, etc.) are extracted automatically; all other flags (including `-h`/`--help`, `-c`, `-d`, `-w`) are forwarded verbatim in `argv`.
