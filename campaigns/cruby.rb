#!/usr/bin/env ruby
# frozen_string_literal: true

# CRuby Execution Campaign (`cruby-exec`):
#   Fuzzes CRuby's full parse -> compile -> execute -> GC pipeline under a
#   child-side Linux seccomp-bpf sandbox (zero Ruby-level stdlib stubbing) across:
#     - Interpreter + ASan + UBSan + VM_CHECK_MODE=1
#     - YJIT + ASan + UBSan (--yjit-call-threshold=1)
#     - ZJIT + ASan + UBSan (--zjit-call-threshold=1)
#     - GC compaction & internal consistency verification (FUZZ_CRUBY_GC_VERIFY=1)
#     - Fast unsanitized interpreter + AFL++ cmplog/Redqueen solving
#     - libprismmutator.so with PRISM_MUTATOR_RUNTIME=1 + 4 KB large-input island
#
# Usage:
#   ./campaigns/cruby.rb validate
#   ./campaigns/cruby.rb build
#   ./campaigns/cruby.rb run
#   ./campaigns/cruby.rb report

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_PRISM_REF = "c8bed4a27b52443d62ff79371280104f35a97ee5"
DEFAULT_RUBY_REF = "37ffba9a664888cc75125eafa0cdbafb3d40e5ab"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

prism_dir = non_empty_env.call("PRISM_DIR")
ruby_dir = non_empty_env.call("RUBY_DIR")
max_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "512")
max_input_large = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE_LARGE") || "2048")
max_ops = non_empty_env.call("FUZZ_CRUBY_MAX_OPS") || "15000"
timeout_ms = non_empty_env.call("FUZZ_CRUBY_TIMEOUT_MS") || "1500"
base_env = {
  FUZZ_CRUBY_MAX_OPS: max_ops,
  FUZZ_CRUBY_TIMEOUT_MS: timeout_ms,
  RUBY_BOX: non_empty_env.call("RUBY_BOX") || "1",
  PRISM_MUTATOR_REPAIR_ERRORS: non_empty_env.call("PRISM_MUTATOR_REPAIR_ERRORS") || "1",
  PRISM_MUTATOR_RUNTIME: non_empty_env.call("PRISM_MUTATOR_RUNTIME") || "1",
  PRISM_MUTATOR_HEADER_MASK: non_empty_env.call("PRISM_MUTATOR_HEADER_MASK") || "0000fc00",
  PRISM_MUTATOR_VALIDATE_PARSE: non_empty_env.call("PRISM_MUTATOR_VALIDATE_PARSE") || "4",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_IGNORE_TIMEOUTS: non_empty_env.call("AFL_IGNORE_TIMEOUTS") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30"
}

RubyFuzzer.campaign "cruby-exec" do
  container containerfile: "container/Containerfile.cruby", image: "fuzzkit-cruby:latest"
  workspace "tmp/fuzz-cruby", build_dir: "tmp/fuzz-cruby/build"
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

  # CRuby execution sinks:
  #   - fuzz.cruby.vmcheck: Interp+YJIT+ZJIT+UBSan+VM_CHECK_MODE=1+IJON (primary execution workers, no ASan overhead)
  #   - fuzz.cruby.sand:    Interp+YJIT+ZJIT+ASan+UBSan+VM_CHECK_MODE=1+RUBY_FUZZ_SLAB_SAN (AFL++ SAND sanitizer target with poisoned slab/xmalloc redzones)
  #   - fuzz.ijon.cruby.fast / fuzz.cruby.fast / fuzz.cruby.cmplog: unsanitized fast/Redqueen exploration
  fuzzer "fuzz.cruby.sand",      shape: :cruby_exec, ruby: :cruby, prism: :prism_a, jit: "both", vm_check: true,  sanitizers: %i[asan ubsan], afl: :sand, cflags: %w[-DRUBY_FUZZ_SLAB_SAN]
  fuzzer "fuzz.cruby.vmcheck",   shape: :cruby_exec, ruby: :cruby, prism: :prism_a, jit: "both", vm_check: true,  sanitizers: [:ubsan],       afl: :pcguard, ijon: true
  fuzzer "fuzz.cruby.slabsan",   shape: :cruby_exec, ruby: :cruby, prism: :prism_a, jit: "none", vm_check: true,  sanitizers: [:ubsan],       afl: :pcguard, cflags: %w[-DRUBY_FUZZ_SLAB_SAN]
  fuzzer "fuzz.ijon.cruby.fast", shape: :cruby_exec, ruby: :cruby, prism: :prism_a, jit: "none", vm_check: false, sanitizers: [],             afl: :pcguard, ijon: true
  fuzzer "fuzz.cruby.fast",      shape: :cruby_exec, ruby: :cruby, prism: :prism_a, jit: "none", vm_check: false, sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.cruby.bug",       shape: :cruby_exec, ruby: :cruby, prism: :prism_a, jit: "none", vm_check: false, sanitizers: [],             afl: :pcguard, bug_pass: %i[scalar slack]
  fuzzer "fuzz.cruby.cmplog",    shape: :cruby_exec, ruby: :cruby, prism: :prism_a, jit: "none", vm_check: false, sanitizers: [],             afl: :cmplog
  fuzzer "fuzz.cruby.ppc",       shape: :cruby_exec, ruby: :cruby, prism: :prism_a, arch: "ppc", jit: "none", vm_check: true, sanitizers: [:ubsan], afl: :pcguard, cflags: %w[-fsanitize-ignorelist=/ruby-fuzzer/harnesses/cruby/ubsan_ignorelist_ppc.txt]

  sync_group "afl", dir: "afl", primary: true
  sync_group "afl-large", dir: "afl-large"
  sync_group "afl-ppc", dir: "afl-ppc"

  # Isolated 32-bit big-endian PowerPC (under qemu-ppc) island (one-way peer_import from afl/main)
  worker :ppc, fuzzer: "fuzz.cruby.ppc", mutator: "libprismmutator.so", sync_group: "afl-ppc", afl_role: :main, max_input_size: max_input do
    schedule "explore"
    dict "runtime.dict"
    seeds from: :corpus_cruby, filter: :self_pass, cache_key: "fuzz.cruby.ppc_512_pass"
    peer_import group: "afl", worker: "main", alias: "peer_main_ppc"
    no_trim true
    mem_limit :none
    env(**base_env.merge(FUZZ_CRUBY_ENGINE: "interp", FUZZ_CRUBY_TIMEOUT_MS: "2500", FUZZ_CRUBY_NO_SECCOMP: "1"))
    color "#fbbf24"
  end

  # Isolated 2 KB large-input island (one-way peer_import from afl/main, ASan via SAND)
  worker :large, fuzzer: "fuzz.cruby.vmcheck", mutator: "libprismmutator.so", sync_group: "afl-large", afl_role: :main, max_input_size: max_input_large do
    aux_fuzzer "fuzz.cruby.sand"
    schedule "explore"
    dict "runtime.dict"
    seeds from: :corpus_cruby_large, filter: :self_pass, cache_key: "fuzz.cruby.vmcheck_2048_pass"
    peer_import group: "afl", worker: "main", alias: "peer_main"
    no_trim true
    mem_limit :none
    env(**base_env.merge(FUZZ_CRUBY_ENGINE: "interp", AFL_SAN_ABSTRACTION: "coverage_increase"))
    color "#eab308"
  end

  # Primary CRuby scout (fast unsanitized IJON hub; SAND ASan decoupled onto secondary workers)
  worker :main, fuzzer: "fuzz.ijon.cruby.fast", mutator: "libprismmutator.so", sync_group: "afl", afl_role: :main, max_input_size: max_input do
    schedule "explore"
    dict "runtime.dict"
    seeds from: :corpus_cruby, filter: :self_pass, cache_key: "fuzz.ijon.cruby.fast_512_pass"
    no_trim true
    mem_limit :none
    env(**base_env.merge(FUZZ_CRUBY_ENGINE: "interp"))
    keep_open_on_exit true
    color "#14b8a6"
  end

  [
    # Interpreter + UBSan + VM_CHECK_MODE=1 + IJON workers (ASan via SAND on interp-1)
    { id: "interp-1", fuzzer: "fuzz.cruby.vmcheck", mutator: "libprismmutator.so", aux: "fuzz.cruby.sand", no_trim: true,  schedule: "fast",    afl_flags: [],       env: { FUZZ_CRUBY_ENGINE: "interp", AFL_SAN_ABSTRACTION: "coverage_increase", PRISM_MUTATOR_BANDIT: "exp3", PRISM_MUTATOR_BANDIT_STATS: "tmp/fuzz-cruby/logs/bandit-interp-1.csv" }, color: "#0d9488" },
    { id: "interp-2", fuzzer: "fuzz.cruby.vmcheck", mutator: "libprismmutator.so", no_trim: true,  schedule: "coe",     afl_flags: [],       env: { FUZZ_CRUBY_ENGINE: "interp", PRISM_MUTATOR_PROFILE: "semantic", PRISM_MUTATOR_BANDIT: "thompson", PRISM_MUTATOR_BANDIT_STATS: "tmp/fuzz-cruby/logs/bandit-interp-2.csv" }, color: "#2dd4bf" },
    # YJIT + UBSan + VM_CHECK_MODE=1 + IJON workers (ASan via SAND on yjit-1)
    { id: "yjit-1",   fuzzer: "fuzz.cruby.vmcheck", mutator: "libprismmutator.so", aux: "fuzz.cruby.sand", no_trim: true,  schedule: "explore", afl_flags: [], env: { FUZZ_CRUBY_ENGINE: "yjit", AFL_SAN_ABSTRACTION: "coverage_increase", PRISM_MUTATOR_BANDIT: "ucb1", PRISM_MUTATOR_BANDIT_STATS: "tmp/fuzz-cruby/logs/bandit-yjit-1.csv" }, color: "#6366f1" },
    { id: "yjit-2",   fuzzer: "fuzz.cruby.vmcheck", mutator: "libprismmutator.so", no_trim: true,  schedule: "fast",    afl_flags: [],       env: { FUZZ_CRUBY_ENGINE: "yjit", PRISM_MUTATOR_PROFILE: "torture" }, color: "#3b82f6" },
    # ZJIT + UBSan + VM_CHECK_MODE=1 + IJON workers (ASan via SAND on zjit-1)
    { id: "zjit-1",   fuzzer: "fuzz.cruby.vmcheck", mutator: "libprismmutator.so", aux: "fuzz.cruby.sand", no_trim: true,  schedule: "explore", afl_flags: [], env: { FUZZ_CRUBY_ENGINE: "zjit", AFL_SAN_ABSTRACTION: "coverage_increase", PRISM_MUTATOR_BANDIT: "exp3", PRISM_MUTATOR_BANDIT_STATS: "tmp/fuzz-cruby/logs/bandit-zjit-1.csv" }, color: "#a855f7" },
    { id: "zjit-2",   fuzzer: "fuzz.cruby.vmcheck", mutator: "libprismmutator.so", no_trim: true,  schedule: "fast",    afl_flags: [],       env: { FUZZ_CRUBY_ENGINE: "zjit", PRISM_MUTATOR_PROFILE: "torture" }, color: "#e879f9" },
    # Fork-snapshot differential JIT oracle (interp vs ZJIT/YJIT observational equivalence)
    { id: "jit-diff", fuzzer: "fuzz.cruby.vmcheck", mutator: "libprismmutator.so", no_trim: true,  schedule: "explore", afl_flags: [],       env: { FUZZ_CRUBY_ENGINE: "interp", FUZZ_CRUBY_JIT_DIFF: non_empty_env.call("FUZZ_CRUBY_JIT_DIFF") || "zjit", FUZZ_CRUBY_TIMEOUT_MS: "500" }, color: "#f59e0b" },
    # GC compaction & internal consistency verification worker (VM_CHECK_MODE=1 + UBSan + VWA Slab/xmalloc Sanitizer)
    { id: "gc",       fuzzer: "fuzz.cruby.slabsan", mutator: "libprismmutator.so", no_trim: true,  schedule: "explore", afl_flags: [],       env: { FUZZ_CRUBY_ENGINE: "interp", FUZZ_CRUBY_GC_VERIFY: "2", PRISM_MUTATOR_PROFILE: "torture" }, color: "#f97316" },
    # Dedicated Ractor worker (VM_CHECK_MODE=1 + UBSan + VWA Slab/xmalloc Sanitizer — arm64-safe replacement for ASan!)
    { id: "ractor",   fuzzer: "fuzz.cruby.slabsan", mutator: "libprismmutator.so", no_trim: true,  schedule: "explore", afl_flags: [],       env: { FUZZ_CRUBY_ENGINE: "interp", FUZZ_CRUBY_ALLOW_RACTOR: "1", FUZZ_CRUBY_MAX_RACTORS: "4" }, color: "#ec4899" },
    # Fast unsanitized interpreter + AFL++ bug-pass (SCALAR/SLACK + SAND ASan) workers
    { id: "fast-1",    fuzzer: "fuzz.cruby.fast",    mutator: "libprismmutator.so", no_trim: true,  schedule: "explore", afl_flags: [],       env: { FUZZ_CRUBY_ENGINE: "interp" }, color: "#38bdf8" },
    { id: "bug-alloc", fuzzer: "fuzz.cruby.bug",     mutator: "libprismmutator.so", aux: "fuzz.cruby.sand", no_trim: true, schedule: "fast", afl_flags: [], env: { FUZZ_CRUBY_ENGINE: "interp", AFL_SAN_ABSTRACTION: "coverage_increase", PRISM_MUTATOR_PROFILE: "torture", PRISM_MUTATOR_BANDIT: "thompson", PRISM_MUTATOR_BANDIT_STATS: "tmp/fuzz-cruby/logs/bandit-bug-alloc.csv" }, color: "#0ea5e9" },
    # AST-only workers (one per bandit algorithm: exp3, ucb1, thompson)
    { id: "ast-1",    fuzzer: "fuzz.cruby.vmcheck", mutator: "libprismmutator.so", no_trim: true,  schedule: "explore", afl_flags: [],       env: { FUZZ_CRUBY_ENGINE: "interp", AFL_CUSTOM_MUTATOR_ONLY: "1", PRISM_MUTATOR_PROFILE: "semantic", PRISM_MUTATOR_BANDIT: "exp3", PRISM_MUTATOR_BANDIT_STATS: "tmp/fuzz-cruby/logs/bandit-ast-1.csv" }, color: "#06b6d4" },
    { id: "ast-2",    fuzzer: "fuzz.cruby.fast",    mutator: "libprismmutator.so", no_trim: true,  schedule: "fast",    afl_flags: [],       env: { FUZZ_CRUBY_ENGINE: "interp", AFL_CUSTOM_MUTATOR_ONLY: "1", PRISM_MUTATOR_BANDIT: "ucb1", PRISM_MUTATOR_BANDIT_STATS: "tmp/fuzz-cruby/logs/bandit-ast-2.csv" }, color: "#22c55e" },
    { id: "ast-3",    fuzzer: "fuzz.cruby.slabsan", mutator: "libprismmutator.so", no_trim: true,  schedule: "rare",    afl_flags: [],       env: { FUZZ_CRUBY_ENGINE: "interp", AFL_CUSTOM_MUTATOR_ONLY: "1", PRISM_MUTATOR_PROFILE: "torture", PRISM_MUTATOR_BANDIT: "thompson", PRISM_MUTATOR_BANDIT_STATS: "tmp/fuzz-cruby/logs/bandit-ast-3.csv" }, color: "#84cc16" },
    # Standard AFL++ byte/havoc & cmplog workers
    { id: "havoc",    fuzzer: "fuzz.cruby.vmcheck",                                no_trim: false, schedule: "fast",    afl_flags: %w[-L 0], env: { FUZZ_CRUBY_ENGINE: "interp" }, color: "#f43f5e" },
    { id: "cmplog",   fuzzer: "fuzz.cruby.fast",    cmplog: "fuzz.cruby.cmplog",   no_trim: false, schedule: "mmopt",   afl_flags: [],       env: { FUZZ_CRUBY_ENGINE: "interp" }, color: "#c084fc" }
  ].each do |w|
    worker w[:id].to_sym, fuzzer: w[:fuzzer], mutator: w[:mutator], sync_group: "afl", afl_role: :secondary, max_input_size: max_input do
      aux_fuzzer w[:aux] if w[:aux]
      schedule w[:schedule]
      dict "runtime.dict"
      cmplog w[:cmplog] if w[:cmplog]
      seeds from: :corpus_cruby, filter: :self_pass, cache_key: "#{w[:fuzzer]}_512_pass"
      no_trim w[:no_trim] if w[:no_trim]
      mem_limit :none
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      env(**base_env.merge(w[:env] || {}))
      color w[:color]
    end
  end
end
