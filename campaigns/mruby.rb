#!/usr/bin/env ruby
# frozen_string_literal: true

# mruby Execution Campaign (`mruby-exec`, 20 workers):
#   Fuzzes mruby's full parse -> codegen -> VM execute -> GC pipeline across:
#     - 64-bit word-boxing (MRB_INT64) with ASan+UBSan, native IJON, and fast unsanitized workers
#     - 64-bit NaN-boxing (MRB_NAN_BOXING / MRB_INT32) with ASan+UBSan+IJON
#     - 32-bit little-endian (arm32 / qemu-arm / UBSan)
#     - 32-bit big-endian (ppc / qemu-ppc / UBSan)
#     - AFL++ cmplog/Redqueen solving + runtime dictionary + mruby test-suite corpus
#     - libprismmutator.so with PRISM_MUTATOR_RUNTIME=1
#
# Usage:
#   ./campaigns/mruby.rb validate
#   ./campaigns/mruby.rb build
#   ./campaigns/mruby.rb run
#   ./campaigns/mruby.rb report

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_PRISM_REF = "c8bed4a27b52443d62ff79371280104f35a97ee5"
DEFAULT_MRUBY_REF = "7aa431f9d277e2645ab051b08f7aad37b000f995"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

prism_dir = non_empty_env.call("PRISM_DIR")
mruby_dir = non_empty_env.call("MRUBY_DIR")
max_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "512")
max_input_large = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE_LARGE") || "4096")
max_ops = non_empty_env.call("FUZZ_MRUBY_MAX_OPS") || "5000"
max_alloc_mb = non_empty_env.call("FUZZ_MRUBY_MAX_ALLOC_MB") || "1"
base_env = {
  FUZZ_MRUBY_MAX_OPS: max_ops,
  FUZZ_MRUBY_MAX_ALLOC_MB: max_alloc_mb,
  FUZZ_MRUBY_PRELUDE: non_empty_env.call("FUZZ_MRUBY_PRELUDE") || "1",
  PRISM_MUTATOR_REPAIR_ERRORS: non_empty_env.call("PRISM_MUTATOR_REPAIR_ERRORS") || "1",
  PRISM_MUTATOR_RUNTIME: non_empty_env.call("PRISM_MUTATOR_RUNTIME") || "1",
  PRISM_MUTATOR_HEADER_MASK: non_empty_env.call("PRISM_MUTATOR_HEADER_MASK") || "00000000",
  PRISM_MUTATOR_VALIDATE_PARSE: non_empty_env.call("PRISM_MUTATOR_VALIDATE_PARSE") || "4"
}

RubyFuzzer.campaign "mruby-exec" do
  container containerfile: "container/Containerfile.cruby", image: "fuzzkit-cruby:latest"
  workspace "tmp/fuzz-mruby", build_dir: "tmp/fuzz-mruby/build"
  defaults max_input_size: max_input
  after_run { report }

  prism :prism_a,
        repo: non_empty_env.call("PRISM_REPO") || RubyFuzzer::CampaignDSL::PRISM_DEFAULT_REPO,
        ref: non_empty_env.call("PRISM_REF") || (prism_dir ? nil : DEFAULT_PRISM_REF),
        dir: prism_dir,
        patches: non_empty_env.call("PRISM_PATCHES") || (prism_dir ? "none" : "auto"),
        templates: non_empty_env.call("PRISM_TEMPLATES") || "auto"

  mruby :mruby,
        repo: non_empty_env.call("MRUBY_REPO") || RubyFuzzer::CampaignDSL::MRUBY_DEFAULT_REPO,
        ref: non_empty_env.call("MRUBY_REF") || (mruby_dir ? nil : DEFAULT_MRUBY_REF),
        dir: mruby_dir

  corpus_generator :corpus_mruby,
                   source: :prism_a,
                   extra_sources: [:mruby],
                   fuzzer: "fuzz.mruby.fast",
                   dir: "corpus-mruby-512",
                   max_input_size: max_input

  corpus_generator :corpus_mruby_large,
                   source: :prism_a,
                   extra_sources: [:mruby],
                   fuzzer: "fuzz.mruby.fast",
                   dir: "corpus-mruby-4096",
                   max_input_size: max_input_large

  # mruby execution sinks: 64-bit word-boxing, 64-bit NaN-boxing, 32-bit LE (arm32), 32-bit BE (ppc), cmplog
  fuzzer "fuzz.mruby",           shape: :mruby_exec, mruby: :mruby, prism: :prism_a, sanitizers: %i[asan ubsan], afl: :pcguard
  fuzzer "fuzz.mruby.fast",      shape: :mruby_exec, mruby: :mruby, prism: :prism_a, sanitizers: [], afl: :pcguard
  fuzzer "fuzz.mruby.cmplog",    shape: :mruby_exec, mruby: :mruby, prism: :prism_a, sanitizers: [], afl: :cmplog
  fuzzer "fuzz.ijon.mruby",      shape: :mruby_exec, mruby: :mruby, prism: :prism_a, sanitizers: [], afl: :pcguard, ijon: true
  fuzzer "fuzz.ijon.mruby.asan", shape: :mruby_exec, mruby: :mruby, prism: :prism_a, sanitizers: %i[asan ubsan], afl: :pcguard, ijon: true
  fuzzer "fuzz.mruby.nanbox",    shape: :mruby_exec, mruby: :mruby, prism: :prism_a, sanitizers: %i[asan ubsan], afl: :pcguard, ijon: true, cflags: %w[-DMRB_NAN_BOXING]
  fuzzer "fuzz.mruby.arm32",     shape: :mruby_exec, mruby: :mruby, prism: :prism_a, arch: "arm32", sanitizers: %i[ubsan], afl: :pcguard
  fuzzer "fuzz.mruby.ppc",       shape: :mruby_exec, mruby: :mruby, prism: :prism_a, arch: "ppc",   sanitizers: %i[ubsan], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true
  sync_group "afl-large", dir: "afl-large"

  # Isolated 4 KB large-input island (one-way peer_import from afl/mruby-ast-main;
  # exercises OP_EXT1/2/3 wide operands, >255 locals/syms/constants, and large evals
  # without polluting the fast 512 B fleet).
  worker :"mruby-large", fuzzer: "fuzz.ijon.mruby.asan", mutator: "libprismmutator.so", sync_group: "afl-large", afl_role: :main, max_input_size: max_input_large do
    schedule "explore"
    dict "runtime.dict"
    seeds from: :corpus_mruby_large, filter: :self_pass, cache_key: "mruby_4096_pass"
    peer_import group: "afl", worker: "mruby-ast-main", alias: "peer_mruby_main"
    no_trim true
    loopcount 1000
    mem_limit :none
    env(**base_env)
    color "#eab308"
  end

  # Primary mruby worker
  worker :"mruby-ast-main", fuzzer: "fuzz.ijon.mruby.asan", mutator: "libprismmutator.so", sync_group: "afl", afl_role: :main, max_input_size: max_input do
    schedule "explore"
    dict "runtime.dict"
    seeds from: :corpus_mruby, filter: :self_pass, cache_key: "mruby_512_pass"
    no_trim true
    loopcount 1000
    mem_limit :none
    env(**base_env)
    keep_open_on_exit true
    color "#14b8a6"
  end

  [
    # Native 64-bit mruby IJON + ASan/UBSan + AST workers
    { id: "mruby-ijon-1",      fuzzer: "fuzz.ijon.mruby.asan", mutator: "libprismmutator.so", no_trim: true,  schedule: "fast",    afl_flags: [],             color: "#0d9488" },
    { id: "mruby-ijon-2",      fuzzer: "fuzz.ijon.mruby.asan", mutator: "libprismmutator.so", no_trim: true,  schedule: "coe",     afl_flags: [],             env: { PRISM_MUTATOR_PROFILE: "semantic" }, color: "#0f766e" },
    { id: "mruby-ijon-3",      fuzzer: "fuzz.ijon.mruby.asan", mutator: "libprismmutator.so", no_trim: true,  schedule: "rare",    afl_flags: [],             color: "#2dd4bf" },
    # 64-bit NaN-boxing (MRB_INT32) + ASan/UBSan + IJON worker
    { id: "mruby-nanbox",      fuzzer: "fuzz.mruby.nanbox",    mutator: "libprismmutator.so", no_trim: true,  schedule: "quad",    afl_flags: %w[-P exploit], color: "#5eead4" },
    # 32-bit embedded cross-arch workers: little-endian (arm32) & big-endian (ppc) under QEMU + UBSan
    { id: "mruby-arm32",       fuzzer: "fuzz.mruby.arm32",     mutator: "libprismmutator.so", no_trim: true,  schedule: "explore", afl_flags: [],             color: "#6366f1" },
    { id: "mruby-ppc",         fuzzer: "fuzz.mruby.ppc",       mutator: "libprismmutator.so", no_trim: true,  schedule: "fast",    afl_flags: [],             color: "#818cf8" },
    # Fast unsanitized mruby IJON exploration workers
    { id: "mruby-fast-ijon-1", fuzzer: "fuzz.ijon.mruby",      mutator: "libprismmutator.so", no_trim: true,  schedule: "explore", afl_flags: [],             color: "#38bdf8" },
    { id: "mruby-fast-ijon-2", fuzzer: "fuzz.ijon.mruby",      mutator: "libprismmutator.so", no_trim: true,  schedule: "fast",    afl_flags: [],             env: { PRISM_MUTATOR_PROFILE: "semantic" }, color: "#0ea5e9" },
    { id: "mruby-fast-ijon-3", fuzzer: "fuzz.ijon.mruby",      mutator: "libprismmutator.so", no_trim: true,  schedule: "coe",     afl_flags: [],             color: "#0284c7" },
    # AST-only workers (100% Prism AST + runtime/semantic mutations)
    { id: "mruby-ast-only-1",  fuzzer: "fuzz.ijon.mruby.asan", mutator: "libprismmutator.so", no_trim: true,  schedule: "explore", afl_flags: [],             env: { AFL_CUSTOM_MUTATOR_ONLY: "1", PRISM_MUTATOR_PROFILE: "semantic" }, color: "#06b6d4" },
    { id: "mruby-ast-only-2",  fuzzer: "fuzz.ijon.mruby",      mutator: "libprismmutator.so", no_trim: true,  schedule: "fast",    afl_flags: [],             env: { AFL_CUSTOM_MUTATOR_ONLY: "1", PRISM_MUTATOR_PROFILE: "semantic" }, color: "#0891b2" },
    { id: "mruby-ast-only-3",  fuzzer: "fuzz.mruby.fast",      mutator: "libprismmutator.so", no_trim: true,  schedule: "rare",    afl_flags: [],             env: { AFL_CUSTOM_MUTATOR_ONLY: "1" }, color: "#22d3ee" },
    # GC-stress ASan + UBSan IJON workers (mrb_full_gc on every input)
    { id: "mruby-gc-ast-1",    fuzzer: "fuzz.ijon.mruby.asan", mutator: "libprismmutator.so", no_trim: true,  schedule: "explore", afl_flags: [],             env: { FUZZ_MRUBY_GC_STRESS: "1" }, color: "#f97316" },
    { id: "mruby-gc-ast-2",    fuzzer: "fuzz.ijon.mruby.asan", mutator: "libprismmutator.so", no_trim: true,  schedule: "fast",    afl_flags: [],             env: { FUZZ_MRUBY_GC_STRESS: "1", PRISM_MUTATOR_PROFILE: "semantic" }, color: "#ea580c" },
    { id: "mruby-gc-havoc-1",  fuzzer: "fuzz.mruby",                                          no_trim: false, schedule: "rare",    afl_flags: [],             env: { FUZZ_MRUBY_GC_STRESS: "1" }, color: "#fb923c" },
    # Standard AFL++ byte/havoc/cmplog/text workers (Redqueen solving on fast unsanitized worker, MOpt on ASan)
    { id: "mruby-havoc-1",     fuzzer: "fuzz.mruby",                                          no_trim: false, schedule: "fast",    afl_flags: %w[-L 0],       color: "#a855f7" },
    { id: "mruby-mmopt",       fuzzer: "fuzz.mruby.fast",      cmplog: "fuzz.mruby.cmplog",   no_trim: false, schedule: "mmopt",   afl_flags: [],             color: "#c084fc" },
    { id: "mruby-text",        fuzzer: "fuzz.mruby",                                          no_trim: false, schedule: "lin",     afl_flags: %w[-Z -a text], color: "#d8b4fe" }
  ].each do |w|
    worker w[:id].to_sym, fuzzer: w[:fuzzer], mutator: w[:mutator], sync_group: "afl", afl_role: :secondary, max_input_size: max_input do
      schedule w[:schedule]
      dict "runtime.dict"
      cmplog w[:cmplog] if w[:cmplog]
      seeds from: :corpus_mruby, filter: :self_pass, cache_key: "mruby_512_pass"
      no_trim w[:no_trim] if w[:no_trim]
      loopcount 1000
      mem_limit :none
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      env(**base_env.merge(w[:env] || {}))
      color w[:color]
    end
  end
end
