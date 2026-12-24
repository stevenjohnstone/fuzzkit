#!/usr/bin/env ruby
# frozen_string_literal: true

# CRuby Behavioral Differential Campaign (`cruby-diff`):
#   Hunts silent semantic divergences across CRuby execution & compiler modes
#   using fork()-snapshot observational equivalence (FUZZ_CRUBY_JIT_DIFF):
#     - FUZZ_DIFF_MODE=jit (default): 11 ZJIT + 9 YJIT workers (20 total)
#     - FUZZ_DIFF_MODE=zjit | yjit | peephole | compile_opts | tailcall:
#         all 20 workers focused on one seam (with zero-patch bytecode-diff
#         IJON feedback for peephole / compile_opts / tailcall)
#
# Usage:
#   FUZZ_DIFF_MODE=peephole ./campaigns/cruby_diff.rb run --hermetic --duration 3h
#   ./campaigns/cruby_jit_diff.rb run --hermetic --duration 3h
#   ./campaigns/cruby_peephole_diff.rb run --hermetic --duration 3h

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_PRISM_REF = "c8bed4a27b52443d62ff79371280104f35a97ee5" unless defined?(DEFAULT_PRISM_REF)
DEFAULT_RUBY_REF = "37ffba9a664888cc75125eafa0cdbafb3d40e5ab" unless defined?(DEFAULT_RUBY_REF)

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

prism_dir = non_empty_env.call("PRISM_DIR")
ruby_dir = non_empty_env.call("RUBY_DIR")
max_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "512")
max_input_large = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE_LARGE") || "2048")
max_ops = non_empty_env.call("FUZZ_CRUBY_MAX_OPS") || "15000"
timeout_ms = non_empty_env.call("FUZZ_CRUBY_TIMEOUT_MS") || "500"

diff_mode = non_empty_env.call("FUZZ_DIFF_MODE") || "jit"
z_mode = diff_mode == "jit" ? "zjit" : diff_mode
y_mode = diff_mode == "jit" ? "yjit" : diff_mode
need_jit = %w[jit yjit zjit].include?(diff_mode)
campaign_slug = diff_mode.tr("_", "-")
ws_dir = "tmp/fuzz-cruby-diff-#{campaign_slug}"

base_env = {
  FUZZ_CRUBY_ENGINE: "interp",
  FUZZ_CRUBY_MAX_OPS: max_ops,
  FUZZ_CRUBY_TIMEOUT_MS: timeout_ms,
  RUBY_BOX: "0",
  PRISM_MUTATOR_REPAIR_ERRORS: non_empty_env.call("PRISM_MUTATOR_REPAIR_ERRORS") || "1",
  PRISM_MUTATOR_RUNTIME: non_empty_env.call("PRISM_MUTATOR_RUNTIME") || "1",
  PRISM_MUTATOR_HEADER_MASK: non_empty_env.call("PRISM_MUTATOR_HEADER_MASK") || "0000fc00",
  PRISM_MUTATOR_VALIDATE_PARSE: non_empty_env.call("PRISM_MUTATOR_VALIDATE_PARSE") || "4",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_IGNORE_TIMEOUTS: non_empty_env.call("AFL_IGNORE_TIMEOUTS") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30"
}

entry_script = File.expand_path($PROGRAM_NAME)
campaign_source = File.dirname(entry_script) == __dir__ ? entry_script : __FILE__

RubyFuzzer.campaign "cruby-diff-#{campaign_slug}", source_path: campaign_source do
  container containerfile: "container/Containerfile.cruby", image: "fuzzkit-cruby:latest"
  workspace ws_dir, build_dir: "#{ws_dir}/build"
  defaults max_input_size: max_input
  after_run { report }

  prism :prism_a,
        repo: non_empty_env.call("PRISM_REPO") || RubyFuzzer::CampaignDSL::PRISM_DEFAULT_REPO,
        ref: non_empty_env.call("PRISM_REF") || (prism_dir ? nil : DEFAULT_PRISM_REF),
        dir: prism_dir,
        patches: non_empty_env.call("PRISM_PATCHES") || (prism_dir ? "none" : "auto"),
        templates: non_empty_env.call("PRISM_TEMPLATES") || "auto"

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  corpus_generator :corpus_cruby,
                   source: :prism_a,
                   extra_sources: [:cruby],
                   fuzzer: "fuzz.cruby.fast",
                   dir: "corpus-cruby-512",
                   max_input_size: max_input

  corpus_generator :corpus_cruby_large,
                   source: :prism_a,
                   extra_sources: [:cruby],
                   fuzzer: "fuzz.cruby.fast",
                   dir: "corpus-cruby-2048",
                   max_input_size: max_input_large

  # Lean 2-binary build (~1m interp-only, ~2m with YJIT+ZJIT):
  fuzzer "fuzz.cruby.diff", shape: :cruby_exec, ruby: :cruby, prism: :prism_a, jit: (need_jit ? "both" : "none"), vm_check: true,  sanitizers: [], afl: :pcguard, ijon: true
  fuzzer "fuzz.cruby.fast", shape: :cruby_exec, ruby: :cruby, prism: :prism_a, jit: "none",                      vm_check: false, sanitizers: [], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true
  sync_group "afl-large", dir: "afl-large"

  # Primary differential scout (AST-only, EXP3 bandit)
  worker :main, fuzzer: "fuzz.cruby.diff", mutator: "libprismmutator.so", sync_group: "afl", afl_role: :main, max_input_size: max_input do
    schedule "explore"
    dict "runtime.dict"
    seeds from: :corpus_cruby, filter: :self_pass, cache_key: "fuzz.cruby.diff_#{z_mode}_512_pass"
    no_trim true
    mem_limit :none
    env(**base_env.merge(
      FUZZ_CRUBY_JIT_DIFF: z_mode,
      AFL_CUSTOM_MUTATOR_ONLY: "1",
      PRISM_MUTATOR_BANDIT: "exp3",
      PRISM_MUTATOR_BANDIT_STATS: "#{ws_dir}/logs/bandit-main.csv"
    ))
    keep_open_on_exit true
    color "#a855f7"
  end

  # Isolated 2 KB large-input island
  large_a_id = diff_mode == "jit" ? :"zjit-large" : :"large-1"
  large_b_id = diff_mode == "jit" ? :"yjit-large" : :"large-2"

  worker large_a_id, fuzzer: "fuzz.cruby.diff", mutator: "libprismmutator.so", sync_group: "afl-large", afl_role: :main, max_input_size: max_input_large do
    schedule "explore"
    dict "runtime.dict"
    seeds from: :corpus_cruby_large, filter: :self_pass, cache_key: "fuzz.cruby.diff_#{z_mode}_2048_pass"
    peer_import group: "afl", worker: "main", alias: "peer_main"
    no_trim true
    mem_limit :none
    env(**base_env.merge(FUZZ_CRUBY_JIT_DIFF: z_mode, AFL_CUSTOM_MUTATOR_ONLY: "1"))
    color "#c084fc"
  end

  worker large_b_id, fuzzer: "fuzz.cruby.diff", mutator: "libprismmutator.so", sync_group: "afl-large", afl_role: :secondary, max_input_size: max_input_large do
    schedule "fast"
    dict "runtime.dict"
    seeds from: :corpus_cruby_large, filter: :self_pass, cache_key: "fuzz.cruby.diff_#{y_mode}_2048_pass"
    no_trim true
    mem_limit :none
    env(**base_env.merge(FUZZ_CRUBY_JIT_DIFF: y_mode, AFL_CUSTOM_MUTATOR_ONLY: "1"))
    color "#6366f1"
  end

  prefix_a = diff_mode == "jit" ? "zjit" : "diff"
  prefix_b = diff_mode == "jit" ? "yjit" : "diff"
  b_offset = diff_mode == "jit" ? 0 : 9

  [
    # Group A workers (z_mode — 9 secondary + main + large = 11 total)
    { id: "#{prefix_a}-1", schedule: "fast",    mode: z_mode, env: { AFL_CUSTOM_MUTATOR_ONLY: "1", PRISM_MUTATOR_PROFILE: "semantic", PRISM_MUTATOR_BANDIT: "ucb1" },     color: "#9333ea" },
    { id: "#{prefix_a}-2", schedule: "explore", mode: z_mode, env: { AFL_CUSTOM_MUTATOR_ONLY: "1", PRISM_MUTATOR_PROFILE: "torture",  PRISM_MUTATOR_BANDIT: "thompson" }, color: "#d946ef" },
    { id: "#{prefix_a}-3", schedule: "coe",     mode: z_mode, env: { AFL_CUSTOM_MUTATOR_ONLY: "1", PRISM_MUTATOR_BANDIT: "exp3" },                                        color: "#e879f9" },
    { id: "#{prefix_a}-4", schedule: "rare",    mode: z_mode, env: { AFL_CUSTOM_MUTATOR_ONLY: "1", PRISM_MUTATOR_PROFILE: "semantic" },                                   color: "#f0abfc" },
    { id: "#{prefix_a}-5", schedule: "fast",    mode: z_mode, env: {},                                                                                                     color: "#7e22ce" },
    { id: "#{prefix_a}-6", schedule: "quad",    mode: z_mode, env: { AFL_CUSTOM_MUTATOR_ONLY: "1", PRISM_MUTATOR_PROFILE: "semantic", PRISM_MUTATOR_BANDIT: "exp3" },     color: "#a21caf" },
    { id: "#{prefix_a}-7", schedule: "explore", mode: z_mode, env: { AFL_CUSTOM_MUTATOR_ONLY: "1", PRISM_MUTATOR_PROFILE: "torture",  PRISM_MUTATOR_BANDIT: "ucb1" },     color: "#c026d3" },
    { id: "#{prefix_a}-8", schedule: "coe",     mode: z_mode, env: { AFL_CUSTOM_MUTATOR_ONLY: "1", PRISM_MUTATOR_BANDIT: "thompson" },                                    color: "#86198f" },
    { id: "#{prefix_a}-9", schedule: "rare",    mode: z_mode, env: {},                                                                                                     color: "#6b21a8" },
    # Group B workers (y_mode — 8 secondary + large = 9 total)
    { id: "#{prefix_b}-#{b_offset + 1}", schedule: "explore", mode: y_mode, env: { AFL_CUSTOM_MUTATOR_ONLY: "1", PRISM_MUTATOR_BANDIT: "exp3" },                                        color: "#4f46e5" },
    { id: "#{prefix_b}-#{b_offset + 2}", schedule: "fast",    mode: y_mode, env: { AFL_CUSTOM_MUTATOR_ONLY: "1", PRISM_MUTATOR_PROFILE: "semantic", PRISM_MUTATOR_BANDIT: "ucb1" },     color: "#3b82f6" },
    { id: "#{prefix_b}-#{b_offset + 3}", schedule: "coe",     mode: y_mode, env: { AFL_CUSTOM_MUTATOR_ONLY: "1", PRISM_MUTATOR_PROFILE: "torture",  PRISM_MUTATOR_BANDIT: "thompson" }, color: "#0ea5e9" },
    { id: "#{prefix_b}-#{b_offset + 4}", schedule: "rare",    mode: y_mode, env: {},                                                                                                     color: "#38bdf8" },
    { id: "#{prefix_b}-#{b_offset + 5}", schedule: "quad",    mode: y_mode, env: { AFL_CUSTOM_MUTATOR_ONLY: "1", PRISM_MUTATOR_PROFILE: "semantic", PRISM_MUTATOR_BANDIT: "exp3" },     color: "#2563eb" },
    { id: "#{prefix_b}-#{b_offset + 6}", schedule: "fast",    mode: y_mode, env: { AFL_CUSTOM_MUTATOR_ONLY: "1", PRISM_MUTATOR_PROFILE: "torture",  PRISM_MUTATOR_BANDIT: "ucb1" },     color: "#1d4ed8" },
    { id: "#{prefix_b}-#{b_offset + 7}", schedule: "explore", mode: y_mode, env: { AFL_CUSTOM_MUTATOR_ONLY: "1", PRISM_MUTATOR_BANDIT: "thompson" },                                    color: "#0284c7" },
    { id: "#{prefix_b}-#{b_offset + 8}", schedule: "coe",     mode: y_mode, env: {},                                                                                                     color: "#0369a1" }
  ].each do |w|
    w_env = w[:env].merge(FUZZ_CRUBY_JIT_DIFF: w[:mode])
    if w_env[:PRISM_MUTATOR_BANDIT]
      w_env[:PRISM_MUTATOR_BANDIT_STATS] = "#{ws_dir}/logs/bandit-#{w[:id]}.csv"
    end
    worker w[:id].to_sym, fuzzer: "fuzz.cruby.diff", mutator: "libprismmutator.so", sync_group: "afl", afl_role: :secondary, max_input_size: max_input do
      schedule w[:schedule]
      dict "runtime.dict"
      seeds from: :corpus_cruby, filter: :self_pass, cache_key: "fuzz.cruby.diff_#{w[:mode]}_512_pass"
      no_trim true
      mem_limit :none
      env(**base_env.merge(w_env))
      color w[:color]
    end
  end
end
