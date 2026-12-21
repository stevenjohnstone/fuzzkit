#!/usr/bin/env ruby
# frozen_string_literal: true

# ZRuby Execution & Compiler Campaign (`zruby-exec`, 10 workers):
#   Fuzzes tenderlove/zruby (Zig Ruby 4.1 implementation: Prism -> SSA HIR ->
#   type lattice -> linear-scan regalloc -> LIR -> register VM + Zig/MMTk GC):
#     - fuzz.zruby.safe:    ReleaseSafe compile+exec (bounds/overflow/union traps)
#     - fuzz.zruby.compile: ReleaseSafe + -Dlift-round-trip=true (compiler/lifter oracle)
#     - fuzz.zruby.gc:      ReleaseSafe + -Dgc-verify-barriers=true (write-barrier oracle)
#   All workers share one sync_group and use libprismmutator.so (dual-bandit +
#   hierarchical AST tree-proximity focus).
#
# Usage:
#   ./campaigns/zruby.rb validate
#   ./campaigns/zruby.rb build
#   ./campaigns/zruby.rb run
#   ./campaigns/zruby.rb status

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

RubyFuzzer.campaign("zruby-exec") do
  container containerfile: "container/Containerfile.cruby", image: "fuzzkit-cruby:latest"
  workspace "tmp/fuzz-zruby"

  zruby_repo = ENV.fetch("ZRUBY_REPO", "https://github.com/tenderlove/zruby.git")
  zruby_ref  = ENV.fetch("ZRUBY_GIT_REF", "main")
  prism_ref  = ENV.fetch("PRISM_GIT_REF", "c8bed4a27b52443d62ff79371280104f35a97ee5")
  max_input  = Integer(ENV.fetch("FUZZ_MAX_INPUT_SIZE", "2048"))

  defaults max_input_size: max_input

  source(:zruby, kind: :git, repo: zruby_repo, ref: zruby_ref)
  prism :prism_a,
        repo: RubyFuzzer::CampaignDSL::PRISM_DEFAULT_REPO,
        ref: prism_ref,
        patches: "auto",
        templates: "auto"

  corpus_generator :corpus_zruby,
                   source: :prism_a,
                   fuzzer: "fuzz.zruby.safe",
                   dir: "corpus-zruby",
                   max_input_size: max_input

  base_env = {
    ZRUBY_LIB_DIR: "/ruby-fuzzer/tmp/fuzz-zruby/build/targets/zruby/lib",
    ZRUBY_STDLIB_DIR: "/ruby-fuzzer/tmp/fuzz-zruby/build/targets/zruby/test/cruby/lib",
    ZRUBY_CRASH_RING_LOG: "/ruby-fuzzer/tmp/fuzz-zruby/logs/crash-ring.rb",
    PRISM_MUTATOR_HEADER_BYTES: "0",
    PRISM_MUTATOR_RUNTIME: "1",
    PRISM_MUTATOR_RBS: "1",
    PRISM_MUTATOR_REPAIR_ERRORS: "1",
    PRISM_MUTATOR_VALIDATE_PARSE: "4",
    AFL_FAST_CAL: "1",
    AFL_IGNORE_TIMEOUTS: "1"
  }

  fuzzer "fuzz.zruby.safe", shape: :custom, source: :zruby, prism: :prism_a, afl: :pcguard do
    build_cmd "harnesses/zruby/build_zruby.sh",
              "--src", "%{source_dir}",
              "--output", "%{output}",
              "--optimize", "ReleaseSafe",
              "--gc", "zig"
    build_deps "harnesses/zruby/build_zruby.sh", "harnesses/zruby/zruby_fuzz.zig", "harnesses/zruby/zruby_afl_shim.c"
    build_env ZIG_GLOBAL_CACHE_DIR: "/cache/zig-global"
    header_bytes 0
  end

  fuzzer "fuzz.zruby.compile", shape: :custom, source: :zruby, prism: :prism_a, afl: :pcguard do
    build_cmd "harnesses/zruby/build_zruby.sh",
              "--src", "%{source_dir}",
              "--output", "%{output}",
              "--optimize", "ReleaseSafe",
              "--gc", "zig",
              "--lift-round-trip"
    build_deps "harnesses/zruby/build_zruby.sh", "harnesses/zruby/zruby_fuzz.zig", "harnesses/zruby/zruby_afl_shim.c"
    build_env ZIG_GLOBAL_CACHE_DIR: "/cache/zig-global"
    header_bytes 0
  end

  fuzzer "fuzz.zruby.gc", shape: :custom, source: :zruby, prism: :prism_a, afl: :pcguard do
    build_cmd "harnesses/zruby/build_zruby.sh",
              "--src", "%{source_dir}",
              "--output", "%{output}",
              "--optimize", "ReleaseSafe",
              "--gc", "zig",
              "--gc-verify-barriers"
    build_deps "harnesses/zruby/build_zruby.sh", "harnesses/zruby/zruby_fuzz.zig", "harnesses/zruby/zruby_afl_shim.c"
    build_env ZIG_GLOBAL_CACHE_DIR: "/cache/zig-global"
    header_bytes 0
  end

  fuzzer "fuzz.zruby.mmtk", shape: :custom, source: :zruby, prism: :prism_a, afl: :pcguard do
    build_cmd "harnesses/zruby/build_zruby.sh",
              "--src", "%{source_dir}",
              "--output", "%{output}",
              "--optimize", "ReleaseSafe",
              "--gc", "mmtk"
    build_deps "harnesses/zruby/build_zruby.sh", "harnesses/zruby/zruby_fuzz.zig", "harnesses/zruby/zruby_afl_shim.c"
    build_env ZIG_GLOBAL_CACHE_DIR: "/cache/zig-global", CARGO_HOME: "/tmp/cargo-home"
    header_bytes 0
  end

  sync_group "afl", dir: "afl", primary: true

  worker :main, fuzzer: "fuzz.zruby.safe", mutator: "libprismmutator.so", sync_group: "afl", afl_role: :main, max_input_size: max_input do
    schedule "fast"
    dict "runtime.dict"
    seeds from: :corpus_zruby, filter: :self_pass, cache_key: "fuzz.zruby.safe_pass"
    no_trim true
    mem_limit "none"
    env base_env.merge(PRISM_MUTATOR_BANDIT: "ucb1", PRISM_MUTATOR_BANDIT_STATS: "tmp/fuzz-zruby/logs/bandit-main.csv")
    color "#22c55e"
  end

  [
    { id: "exec-1",    fuzzer: "fuzz.zruby.safe",    mutator: "libprismmutator.so", schedule: "explore", env: { PRISM_MUTATOR_BANDIT: "exp3", PRISM_MUTATOR_BANDIT_STATS: "tmp/fuzz-zruby/logs/bandit-exec-1.csv" }, color: "#3b82f6" },
    { id: "exec-2",    fuzzer: "fuzz.zruby.safe",    mutator: "libprismmutator.so", schedule: "rare",    env: { PRISM_MUTATOR_RBS: "0", PRISM_MUTATOR_BANDIT: "thompson", PRISM_MUTATOR_PROFILE: "torture", PRISM_MUTATOR_BANDIT_STATS: "tmp/fuzz-zruby/logs/bandit-exec-2.csv" }, color: "#6366f1" },
    { id: "rbs-diff",  fuzzer: "fuzz.zruby.safe",    mutator: "libprismmutator.so", schedule: "explore", env: { FUZZ_ZRUBY_RBS_DIFF: "1", PRISM_MUTATOR_RBS: "1", PRISM_MUTATOR_PROFILE: "semantic", PRISM_MUTATOR_BANDIT: "ucb1", PRISM_MUTATOR_BANDIT_STATS: "tmp/fuzz-zruby/logs/bandit-rbs-diff.csv" }, color: "#14b8a6" },
    { id: "compile-1", fuzzer: "fuzz.zruby.compile", mutator: "libprismmutator.so", schedule: "fast",    env: { FUZZ_ZRUBY_COMPILE_ONLY: "1", PRISM_MUTATOR_BANDIT: "ucb1", PRISM_MUTATOR_BANDIT_STATS: "tmp/fuzz-zruby/logs/bandit-compile-1.csv" }, color: "#a855f7" },
    { id: "compile-2", fuzzer: "fuzz.zruby.compile", mutator: "libprismmutator.so", schedule: "explore", env: { FUZZ_ZRUBY_COMPILE_ONLY: "1", AFL_CUSTOM_MUTATOR_ONLY: "1", PRISM_MUTATOR_BANDIT: "exp3", PRISM_MUTATOR_BANDIT_STATS: "tmp/fuzz-zruby/logs/bandit-compile-2.csv" }, color: "#ec4899" },
    { id: "gc-1",      fuzzer: "fuzz.zruby.gc",      mutator: "libprismmutator.so", schedule: "explore", env: { PRISM_MUTATOR_BANDIT: "thompson", PRISM_MUTATOR_PROFILE: "torture", PRISM_MUTATOR_BANDIT_STATS: "tmp/fuzz-zruby/logs/bandit-gc-1.csv" }, color: "#f97316" },
    { id: "mmtk-1",    fuzzer: "fuzz.zruby.mmtk",    mutator: "libprismmutator.so", schedule: "explore", env: { PRISM_MUTATOR_BANDIT: "exp3", PRISM_MUTATOR_PROFILE: "torture", PRISM_MUTATOR_BANDIT_STATS: "tmp/fuzz-zruby/logs/bandit-mmtk-1.csv" }, color: "#eab308" },
    { id: "ast-only",  fuzzer: "fuzz.zruby.safe",    mutator: "libprismmutator.so", schedule: "fast",    env: { AFL_CUSTOM_MUTATOR_ONLY: "1", PRISM_MUTATOR_PROFILE: "semantic", PRISM_MUTATOR_BANDIT: "ucb1", PRISM_MUTATOR_BANDIT_STATS: "tmp/fuzz-zruby/logs/bandit-ast-only.csv" }, color: "#06b6d4" },
    { id: "havoc",     fuzzer: "fuzz.zruby.safe",    mutator: nil,                  schedule: "fast",    env: {}, color: "#f43f5e" }
  ].each do |w|
    worker w[:id].to_sym, fuzzer: w[:fuzzer], mutator: w[:mutator], sync_group: "afl", afl_role: :secondary, max_input_size: max_input do
      schedule w[:schedule]
      dict "runtime.dict"
      seeds from: :corpus_zruby, filter: :self_pass, cache_key: "fuzz.zruby.safe_pass"
      no_trim !w[:mutator].nil?
      mem_limit "none"
      env base_env.merge(w[:env])
      color w[:color]
    end
  end
end
