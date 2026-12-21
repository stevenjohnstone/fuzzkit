#!/usr/bin/env ruby
# frozen_string_literal: true

# High-Velocity 24-Worker Prism Funnel Campaign (`prism-fast-fleet`, 24 workers):
#   Pairs a 20-worker 128-byte exploration & differential factory (`afl-128`,
#   `-G 132`) with a 4-worker 4 KiB deep-state & cross-arch funnel (`afl-4k`,
#   `-G 4100`) connected via one-way `afl-128 -> afl-4k` `peer_import` bridges:
#
#   1. `afl-128` (128 B payload / `-G 132`, 20 AFL++ workers):
#      Saturates 20 cores at maximum execs/s and per-byte mutation density across
#      native IJON+SAND, CmpLog+ASan/UBSan, Prism AST mutator, slow stream/AST
#      invariants, MSan, LSan, pure-CFG anchor, and an 8-worker CRuby `parse.y`
#      differential squadron (hybrid AST, pure AST, `both`/`cruby` IJON, pure CFG).
#
#   2. `afl-4k` (4,096 B payload / `-G 4100`, 4 AFL++ workers):
#      Imports compact breakthroughs from `fast-scout`, `fast-asan`, and
#      `fast-diff` while splicing them into 4 KiB inputs across ASan+CmpLog,
#      slow stream/serialization invariants, and 32-bit `arm32` (LE) + `ppc` (BE)
#      cross-arch AST oracles.
#
# Usage:
#   ./campaigns/prism-fast.rb validate
#   ./campaigns/prism-fast.rb run
#   CAMPAIGN=campaigns/prism-fast.rb make run

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_PRISM_REF = "c8bed4a27b52443d62ff79371280104f35a97ee5"
DEFAULT_RUBY_REF = "b43c5d7f6e19f52c918d2f6c554b38061cb005e8"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

prism_dir = non_empty_env.call("PRISM_DIR")
prism_patches = non_empty_env.call("PRISM_PATCHES")
prism_templates = non_empty_env.call("PRISM_TEMPLATES")

prism_b_ref = non_empty_env.call("PRISM_B_REF")
prism_b_dir = non_empty_env.call("PRISM_B_DIR")
prism_b_active = !prism_b_ref.nil? || !prism_b_dir.nil?

ruby_dir = non_empty_env.call("RUBY_DIR") || non_empty_env.call("RUBY_ORACLE_DIR_CUSTOM")

fast_max_input = Integer(non_empty_env.call("FUZZ_FAST_MAX_INPUT_SIZE") || "128")
large_max_input = Integer(non_empty_env.call("FUZZ_LARGE_MAX_INPUT_SIZE") || non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "4096")
max_allocated_mb = Integer(non_empty_env.call("FUZZ_MAX_ALLOCATED") || "128")

RubyFuzzer.campaign "prism-fast-fleet" do
  container containerfile: "container/Containerfile.cruby", image: "fuzzkit-cruby:latest"
  workspace "tmp/fuzz-prism-fast", build_dir: "tmp/fuzz-prism-fast/build"
  defaults max_input_size: fast_max_input, max_allocated_mb: max_allocated_mb
  after_run { report }

  prism :prism_a,
        repo: non_empty_env.call("PRISM_REPO") || RubyFuzzer::CampaignDSL::PRISM_DEFAULT_REPO,
        ref: non_empty_env.call("PRISM_REF") || (prism_dir ? nil : DEFAULT_PRISM_REF),
        dir: prism_dir,
        patches: prism_patches || (prism_dir ? "none" : "auto"),
        templates: prism_templates || "auto"

  if prism_b_active
    b_patches = non_empty_env.call("PRISM_B_PATCHES")
    b_templates = non_empty_env.call("PRISM_B_TEMPLATES")
    prism :prism_b,
          repo: non_empty_env.call("PRISM_B_REPO") || RubyFuzzer::CampaignDSL::PRISM_DEFAULT_REPO,
          ref: prism_b_ref,
          dir: prism_b_dir,
          patches: b_patches || (prism_b_dir ? "none" : "auto"),
          templates: b_templates || "auto"
  end

  ruby :ruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  # Keep deterministic non-IJON CFG binaries for triage edge-clustering maps.
  coverage source: :prism_a, fuzzer: "fuzz", diff_fuzzer: "fuzz.diff"

  corpus_generator :corpus_128,
                   source: :prism_a,
                   fuzzer: "fuzz",
                   dir: "corpus-128",
                   max_input_size: fast_max_input
  corpus_generator :corpus_4k,
                   source: :prism_a,
                   fuzzer: "fuzz",
                   dir: "corpus-4k",
                   max_input_size: large_max_input

  ijon_stream_defs = { PRISM_FUZZ_ALLOW_STREAM_WITH_IJON: 1 }
  fuzzer "fuzz.ijon",      shape: :prism_parse,        source: :prism_a, sanitizers: [],             mode: :fast, afl: :lto,     ijon: true, xallocator: true
  fuzzer "fuzz.ijon.asan", shape: :prism_parse,        source: :prism_a, sanitizers: %i[asan ubsan], mode: :fast, afl: :lto,     ijon: true
  fuzzer "fuzz.ijon.slow", shape: :prism_parse,        source: :prism_a, sanitizers: %i[asan ubsan], mode: :slow, afl: :lto,     ijon: true, defines: ijon_stream_defs
  fuzzer "fuzz.ijon.msan", shape: :prism_parse,        source: :prism_a, sanitizers: [:msan],        mode: :slow, afl: :lto,     ijon: true, defines: ijon_stream_defs
  fuzzer "fuzz.ijon.lsan", shape: :prism_parse,        source: :prism_a, sanitizers: [:lsan],        mode: :slow, afl: :lto,     ijon: true, defines: ijon_stream_defs
  fuzzer "fuzz.ijon.diff", shape: :prism_diff_ruby,    prism: :prism_a,  ruby: :ruby, sanitizers: [],             afl: :pcguard, ijon: true, document_ids: true

  fuzzer "fuzz.sand",      shape: :prism_parse,        source: :prism_a, sanitizers: %i[asan ubsan], mode: :fast, afl: :sand
  fuzzer "fuzz.cmplog",    shape: :prism_parse,        source: :prism_a, sanitizers: [],             mode: :fast, afl: :cmplog
  fuzzer "fuzz",           shape: :prism_parse,        source: :prism_a, sanitizers: %i[asan ubsan], mode: :fast, afl: :lto,     document_ids: true
  fuzzer "fuzz.lsan",      shape: :prism_parse,        source: :prism_a, sanitizers: [:lsan],        mode: :slow, afl: :lto
  fuzzer "fuzz.diff",      shape: :prism_diff_ruby,    prism: :prism_a,  ruby: :ruby, sanitizers: [],             afl: :pcguard, document_ids: true

  fuzzer "fuzz.arm32",     shape: :prism_cross_oracle, source: :prism_a, arch: :arm32, sanitizers: %i[asan ubsan], afl: :pcguard, ijon: true, mutator: "mutator_oracle64.so", repro: "fuzz.arm32.repro"
  fuzzer "fuzz.ppc",       shape: :prism_cross_oracle, source: :prism_a, arch: :ppc,   sanitizers: %i[asan ubsan], afl: :pcguard, ijon: true, mutator: "mutator_oracle64.so", repro: "fuzz.ppc.repro"

  if prism_b_active
    fuzzer "fuzz.ijon.prism_diff",
           shape: :prism_diff_prism,
           prism_a: :prism_a,
           prism_b: :prism_b,
           sanitizers: %i[asan ubsan],
           afl: :pcguard,
           ijon: true,
           document_ids: true
  end

  sync_group "afl-128", dir: "afl-128", primary: true
  sync_group "afl-4k",  dir: "afl-4k"

  # ===========================================================================
  # Island 1: 128 B High-Velocity Factory (`afl-128`, 20 AFL++ workers)
  # ===========================================================================
  worker :"fast-scout", fuzzer: "fuzz.ijon", sync_group: "afl-128", afl_role: :main, max_input_size: fast_max_input do
    aux_fuzzer "fuzz.sand"
    schedule "explore"
    seeds from: :corpus_128, shard_group: :fast_prism
    mem_limit :none
    env AFL_SAN_ABSTRACTION: "coverage_increase", AFL_CRASH_EXITCODE: "23"
    color "#4ade80"
  end

  fast_prism_workers = [
    { id: "fast-ijon-1",    fuzzer: "fuzz.ijon",      schedule: "fast",    afl_flags: %w[-L 0],       mem_limit: :none, env: { AFL_CRASH_EXITCODE: "23" }, color: "#22c55e" },
    { id: "fast-ijon-2",    fuzzer: "fuzz.ijon",      schedule: "coe",     mem_limit: :none,          env: { AFL_CRASH_EXITCODE: "23" }, color: "#16a34a" },
    { id: "fast-ast",       fuzzer: "fuzz.ijon",      mutator: "libprismmutator.so", schedule: "explore", no_trim: true, mem_limit: :none, env: { AFL_CRASH_EXITCODE: "23" }, color: "#10b981" },
    { id: "fast-asan",      fuzzer: "fuzz.ijon.asan", cmplog: "fuzz.cmplog", schedule: "exploit",     loopcount: 2000, keep_open_on_exit: true, color: "#60a5fa" },
    { id: "fast-asan-ast",  fuzzer: "fuzz.ijon.asan", mutator: "libprismmutator.so", schedule: "explore", no_trim: true, loopcount: 2000, color: "#38bdf8" },
    { id: "fast-asan-text", fuzzer: "fuzz.ijon.asan", schedule: "lin",     afl_flags: %w[-Z -a text], loopcount: 2000, color: "#818cf8" },
    { id: "fast-slow",      fuzzer: "fuzz.ijon.slow", schedule: "fast",    no_trim: true,             loopcount: 2000, color: "#f472b6" },
    { id: "fast-slow-2",    fuzzer: "fuzz.ijon.slow", schedule: "quad",    afl_flags: %w[-P exploit], no_trim: true, loopcount: 2000, color: "#ec4899" },
    { id: "fast-msan",      fuzzer: "fuzz.ijon.msan", schedule: "fast",    no_trim: true,             loopcount: 2000, color: "#a78bfa" },
    { id: "fast-lsan",      fuzzer: "fuzz.ijon.lsan", schedule: "rare",    no_trim: true,             loopcount: 2000, color: "#c084fc" },
    { id: "fast-cfg-main",  fuzzer: "fuzz",           schedule: "exploit", loopcount: 2000,           color: "#0ea5e9" }
  ]
  if prism_b_active
    fast_prism_workers << {
      id: "fast-prism-diff",
      fuzzer: "fuzz.ijon.prism_diff",
      schedule: "explore",
      mem_limit: :none,
      color: "#facc15"
    }
  end

  workers fast_prism_workers, kind: :afl, sync_group: "afl-128", afl_role: :secondary, max_input_size: fast_max_input do
    seeds from: :corpus_128, shard_group: :fast_prism
  end

  fast_diff_workers = [
    { id: "fast-diff",          fuzzer: "fuzz.ijon.diff", schedule: "explore", afl_flags: [],             no_trim: false, env: { FUZZ_IJON_MODE: "both" }, color: "#f97316" },
    { id: "fast-diff-ast",      fuzzer: "fuzz.ijon.diff", mutator: "libprismmutator.so", schedule: "explore", afl_flags: [], no_trim: true, env: { FUZZ_IJON_MODE: "both" }, color: "#fb923c" },
    { id: "fast-diff-ast-only", fuzzer: "fuzz.ijon.diff", mutator: "libprismmutator.so", schedule: "rare",    afl_flags: [], no_trim: true, env: { FUZZ_IJON_MODE: "both", AFL_CUSTOM_MUTATOR_ONLY: "1" }, color: "#eab308" },
    { id: "fast-diff-cruby",    fuzzer: "fuzz.ijon.diff", mutator: "libprismmutator.so", schedule: "fast",    afl_flags: [], no_trim: true, env: { FUZZ_IJON_MODE: "cruby" }, color: "#facc15" },
    { id: "fast-diff-text",     fuzzer: "fuzz.ijon.diff", schedule: "coe",     afl_flags: %w[-Z -a text], no_trim: false, env: { FUZZ_IJON_MODE: "both" }, color: "#fdba74" },
    { id: "fast-cfg-diff-1",    fuzzer: "fuzz.diff",      schedule: "explore", afl_flags: [],             no_trim: true,  env: {}, color: "#f59e0b" },
    { id: "fast-cfg-diff-2",    fuzzer: "fuzz.diff",      schedule: "fast",    afl_flags: %w[-L 0],       no_trim: true,  env: {}, color: "#fbbf24" },
    { id: "fast-cfg-diff-ast",  fuzzer: "fuzz.diff",      mutator: "libprismmutator.so", schedule: "mmopt", afl_flags: [], no_trim: true, env: {}, color: "#d97706" }
  ]

  workers fast_diff_workers, kind: :afl, sync_group: "afl-128", afl_role: :secondary, max_input_size: fast_max_input, mem_limit: :none do |w, cfg|
    cache_id = cfg["fuzzer"] == "fuzz.diff" ? "fast_cfg_diff" : "fast_ijon_diff"
    w.seeds from: :corpus_128, filter: :self_pass, cache_key: cache_id
  end

  # ===========================================================================
  # Island 2: 4 KiB Deep-State & Cross-Arch Funnel (`afl-4k`, 4 AFL++ workers)
  #   One-way `afl-128 -> afl-4k` imports so compact breakthroughs get spliced
  #   into multi-KB nesting, heredoc, stream-chunk, and 32-bit LE/BE checks.
  # ===========================================================================
  worker :"4k-main", fuzzer: "fuzz.ijon.asan", sync_group: "afl-4k", afl_role: :main, max_input_size: large_max_input do
    cmplog "fuzz.cmplog"
    schedule "explore"
    loopcount 2000
    keep_open_on_exit true
    peer_import group: "afl-128", worker: :"fast-scout", alias: "fast_scout_feed"
    peer_import group: "afl-128", worker: :"fast-asan",  alias: "fast_asan_feed"
    peer_import group: "afl-128", worker: :"fast-diff",  alias: "fast_diff_feed"
    seeds from: :corpus_4k, shard_group: :large_prism
    color "#2563eb"
  end

  worker :"4k-slow", fuzzer: "fuzz.ijon.slow", sync_group: "afl-4k", afl_role: :secondary, max_input_size: large_max_input do
    schedule "exploit"
    no_trim true
    loopcount 2000
    seeds from: :corpus_4k, shard_group: :large_prism
    color "#db2777"
  end

  large_cross_workers = [
    { id: "4k-arm32", fuzzer: "fuzz.arm32", schedule: "explore", mem_limit: :none, color: "#14b8a6" },
    { id: "4k-ppc",   fuzzer: "fuzz.ppc",   schedule: "explore", no_trim: true, mem_limit: :none, color: "#d946ef" }
  ]

  workers large_cross_workers, kind: :afl, sync_group: "afl-4k", afl_role: :secondary, max_input_size: large_max_input do
    seeds from: :corpus_4k, shard_group: :large_cross
  end
end
