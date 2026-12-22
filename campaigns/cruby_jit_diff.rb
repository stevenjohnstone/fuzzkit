#!/usr/bin/env ruby
# frozen_string_literal: true

# CRuby JIT Differential Campaign (`cruby-jit-diff`):
#   Hunts silent YJIT and ZJIT miscompilations using fork()-snapshot
#   observational equivalence (FUZZ_CRUBY_JIT_DIFF=zjit|yjit):
#     - Boots CRuby once with --zjit-disable / --yjit-disable
#     - Forks Child A (interpreter) first; skips Child B on op-budget, timeout,
#       syntax error, threads, OOM, or nondeterministic source tokens
#     - Forks Child B (RubyVM::{ZJIT,YJIT}.enable) from the identical COW snapshot
#     - Aborts with [BUG] [jit-diff] on any return/exception/stdout divergence
#
# Usage:
#   ./campaigns/cruby_jit_diff.rb validate
#   ./campaigns/cruby_jit_diff.rb build
#   ./campaigns/cruby_jit_diff.rb run --hermetic --duration 3h
#   ./campaigns/cruby_jit_diff.rb report

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_PRISM_REF = "c8bed4a27b52443d62ff79371280104f35a97ee5"
DEFAULT_RUBY_REF = "397e482ef6edfa911d40ef2ac9ddd9f35326df90"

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
# FUZZ_DIFF_MODE:
#   - "jit" (default): 7 ZJIT + 5 YJIT workers
#   - "zjit" | "yjit" | "peephole" | "compile_opts" | "tailcall": all 12 workers on one seam
diff_mode = non_empty_env.call("FUZZ_DIFF_MODE") || "jit"
z_mode = diff_mode == "jit" ? "zjit" : diff_mode
y_mode = diff_mode == "jit" ? "yjit" : diff_mode
need_jit = %w[jit yjit zjit].include?(diff_mode)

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

RubyFuzzer.campaign "cruby-jit-diff" do
  container containerfile: "container/Containerfile.cruby", image: "fuzzkit-cruby:latest"
  workspace "tmp/fuzz-cruby-jit-diff", build_dir: "tmp/fuzz-cruby-jit-diff/build"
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

  # Lean 2-binary build (~1-2m):
  #   - fuzz.cruby.jitdiff: YJIT+ZJIT (for jit/yjit/zjit) or interp-only (for peephole/compile_opts/tailcall)
  #   - fuzz.cruby.fast:    lightweight unsanitized binary for fast corpus generation
  fuzzer "fuzz.cruby.jitdiff", shape: :cruby_exec, ruby: :cruby, prism: :prism_a, jit: (need_jit ? "both" : "none"), vm_check: true, sanitizers: [], afl: :pcguard, ijon: true
  fuzzer "fuzz.cruby.fast",    shape: :cruby_exec, ruby: :cruby, prism: :prism_a, jit: "none", vm_check: false, sanitizers: [], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true
  sync_group "afl-large", dir: "afl-large"

  # Primary differential scout (AST-only, EXP3 bandit)
  worker :main, fuzzer: "fuzz.cruby.jitdiff", mutator: "libprismmutator.so", sync_group: "afl", afl_role: :main, max_input_size: max_input do
    schedule "explore"
    dict "runtime.dict"
    seeds from: :corpus_cruby, filter: :self_pass, cache_key: "fuzz.cruby.jitdiff_#{z_mode}_512_pass"
    no_trim true
    mem_limit :none
    env(**base_env.merge(
      FUZZ_CRUBY_JIT_DIFF: z_mode,
      AFL_CUSTOM_MUTATOR_ONLY: "1",
      PRISM_MUTATOR_BANDIT: "exp3",
      PRISM_MUTATOR_BANDIT_STATS: "tmp/fuzz-cruby-jit-diff/logs/bandit-main.csv"
    ))
    keep_open_on_exit true
    color "#a855f7"
  end

  # Isolated 2 KB large-input island
  worker :"zjit-large", fuzzer: "fuzz.cruby.jitdiff", mutator: "libprismmutator.so", sync_group: "afl-large", afl_role: :main, max_input_size: max_input_large do
    schedule "explore"
    dict "runtime.dict"
    seeds from: :corpus_cruby_large, filter: :self_pass, cache_key: "fuzz.cruby.jitdiff_#{z_mode}_2048_pass"
    peer_import group: "afl", worker: "main", alias: "peer_main"
    no_trim true
    mem_limit :none
    env(**base_env.merge(FUZZ_CRUBY_JIT_DIFF: z_mode, AFL_CUSTOM_MUTATOR_ONLY: "1"))
    color "#c084fc"
  end

  worker :"yjit-large", fuzzer: "fuzz.cruby.jitdiff", mutator: "libprismmutator.so", sync_group: "afl-large", afl_role: :secondary, max_input_size: max_input_large do
    schedule "fast"
    dict "runtime.dict"
    seeds from: :corpus_cruby_large, filter: :self_pass, cache_key: "fuzz.cruby.jitdiff_#{y_mode}_2048_pass"
    no_trim true
    mem_limit :none
    env(**base_env.merge(FUZZ_CRUBY_JIT_DIFF: y_mode, AFL_CUSTOM_MUTATOR_ONLY: "1"))
    color "#6366f1"
  end

  [
    # Group A workers (z_mode)
    { id: "zjit-1", schedule: "fast",    env: { FUZZ_CRUBY_JIT_DIFF: z_mode, AFL_CUSTOM_MUTATOR_ONLY: "1", PRISM_MUTATOR_PROFILE: "semantic", PRISM_MUTATOR_BANDIT: "ucb1",     PRISM_MUTATOR_BANDIT_STATS: "tmp/fuzz-cruby-jit-diff/logs/bandit-zjit-1.csv" }, color: "#9333ea" },
    { id: "zjit-2", schedule: "explore", env: { FUZZ_CRUBY_JIT_DIFF: z_mode, AFL_CUSTOM_MUTATOR_ONLY: "1", PRISM_MUTATOR_PROFILE: "torture",  PRISM_MUTATOR_BANDIT: "thompson", PRISM_MUTATOR_BANDIT_STATS: "tmp/fuzz-cruby-jit-diff/logs/bandit-zjit-2.csv" }, color: "#d946ef" },
    { id: "zjit-3", schedule: "coe",     env: { FUZZ_CRUBY_JIT_DIFF: z_mode, AFL_CUSTOM_MUTATOR_ONLY: "1", PRISM_MUTATOR_BANDIT: "exp3",      PRISM_MUTATOR_BANDIT_STATS: "tmp/fuzz-cruby-jit-diff/logs/bandit-zjit-3.csv" }, color: "#e879f9" },
    { id: "zjit-4", schedule: "rare",    env: { FUZZ_CRUBY_JIT_DIFF: z_mode, AFL_CUSTOM_MUTATOR_ONLY: "1", PRISM_MUTATOR_PROFILE: "semantic" }, color: "#f0abfc" },
    { id: "zjit-5", schedule: "fast",    env: { FUZZ_CRUBY_JIT_DIFF: z_mode }, color: "#7e22ce" },
    # Group B workers (y_mode)
    { id: "yjit-1", schedule: "explore", env: { FUZZ_CRUBY_JIT_DIFF: y_mode, AFL_CUSTOM_MUTATOR_ONLY: "1", PRISM_MUTATOR_BANDIT: "exp3",      PRISM_MUTATOR_BANDIT_STATS: "tmp/fuzz-cruby-jit-diff/logs/bandit-yjit-1.csv" }, color: "#4f46e5" },
    { id: "yjit-2", schedule: "fast",    env: { FUZZ_CRUBY_JIT_DIFF: y_mode, AFL_CUSTOM_MUTATOR_ONLY: "1", PRISM_MUTATOR_PROFILE: "semantic", PRISM_MUTATOR_BANDIT: "ucb1",     PRISM_MUTATOR_BANDIT_STATS: "tmp/fuzz-cruby-jit-diff/logs/bandit-yjit-2.csv" }, color: "#3b82f6" },
    { id: "yjit-3", schedule: "coe",     env: { FUZZ_CRUBY_JIT_DIFF: y_mode, AFL_CUSTOM_MUTATOR_ONLY: "1", PRISM_MUTATOR_PROFILE: "torture",  PRISM_MUTATOR_BANDIT: "thompson", PRISM_MUTATOR_BANDIT_STATS: "tmp/fuzz-cruby-jit-diff/logs/bandit-yjit-3.csv" }, color: "#0ea5e9" },
    { id: "yjit-4", schedule: "rare",    env: { FUZZ_CRUBY_JIT_DIFF: y_mode }, color: "#38bdf8" }
  ].each do |w|
    worker w[:id].to_sym, fuzzer: "fuzz.cruby.jitdiff", mutator: "libprismmutator.so", sync_group: "afl", afl_role: :secondary, max_input_size: max_input do
      schedule w[:schedule]
      dict "runtime.dict"
      seeds from: :corpus_cruby, filter: :self_pass, cache_key: "fuzz.cruby.jitdiff_#{w[:env][:FUZZ_CRUBY_JIT_DIFF]}_512_pass"
      no_trim true
      mem_limit :none
      env(**base_env.merge(w[:env]))
      color w[:color]
    end
  end
end
