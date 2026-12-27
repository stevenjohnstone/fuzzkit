#!/usr/bin/env ruby
# frozen_string_literal: true

# Hybrid Structure-Aware + Raw-Byte Psych::Pure YAML 1.2 Campaign (`psych_pure_hybrid`):
#   Fuzzes `kddnewton/psych-pure` (pure-Ruby YAML 1.2 parser, comment-preserving
#   delegators, and Emitter/SafeEmitter) in a single LibAFL LLMP sync group,
#   reusing the `libyaml_gen.so` YAML plugin and `psych` YAML seeds/dict:
#     1. `gen-*` (4 workers): LibAFL `BytecodePluginMutator` workers mutating
#        `BytecodeMeta` in Rust, rendering structurally rich YAML 1.2 documents
#        via dlopen'd `libyaml_gen.so` (`gen_render`), executing
#        `fuzz.psych_pure.*` directly, and broadcasting rendered YAML +
#        `BytecodeMeta` over LLMP.
#     2. Raw-byte workers (8 workers): `fast` + `cmplog` + `ijon` workers
#        ingesting LLMP-broadcast YAML documents and fuzzing parser,
#        comment-preservation parity, and round-trip dump/reparse edge cases.
#
# Usage:
#   ./campaigns/psych_pure_hybrid.rb validate
#   ./campaigns/psych_pure_hybrid.rb build
#   ./campaigns/psych_pure_hybrid.rb run
#   ./campaigns/psych_pure_hybrid.rb report

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

PSYCH_DEFAULT_REPO = "https://github.com/ruby/psych.git"
PSYCH_DEFAULT_REF = "dd4727e315c48fd4b1cadc432e6779a5737ba6a8"
PSYCH_PURE_DEFAULT_REPO = "https://github.com/kddnewton/psych-pure.git"
PSYCH_PURE_DEFAULT_REF = "734b4e4cd92ab655744654ffa7ac3ab7274b0773"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ruby_dir = non_empty_env.call("RUBY_DIR")
psych_dir = non_empty_env.call("PSYCH_DIR") || "tmp/gems/psych"
psych_pure_dir = non_empty_env.call("PSYCH_PURE_DIR") || "tmp/gems/psych-pure"
max_yaml_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "4096")

raw_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_PSYCH_PURE_LOOP") || non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_yaml_input.to_s,
  FUZZ_PSYCH_PURE_CHECK_DUMP_ERRORS: non_empty_env.call("FUZZ_PSYCH_PURE_CHECK_DUMP_ERRORS") || "1",
  FUZZ_PSYCH_PURE_CHECK_REPARSE: non_empty_env.call("FUZZ_PSYCH_PURE_CHECK_REPARSE") || "1",
  FUZZ_PSYCH_PURE_CHECK_COMMENTS_PARITY: non_empty_env.call("FUZZ_PSYCH_PURE_CHECK_COMMENTS_PARITY") || "1",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30",
  AFL_FRAMESHIFT_DISABLE: non_empty_env.call("AFL_FRAMESHIFT_DISABLE") || "1"
}

PSYCH_PURE_BASE_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  with_ext: %w[stringio strscan date],
  gem_dirs: [psych_dir, psych_pure_dir]
}.freeze

PSYCH_PURE_INSTRUMENT = [
  "#{psych_pure_dir}/lib/psych/pure.rb:psych_pure",
  "#{psych_pure_dir}/lib/psych/pure:psych_pure_sub"
].freeze

PSYCH_PURE_RAW_OPTS = PSYCH_PURE_BASE_OPTS.merge(
  harness: "harnesses/psych_pure/harness.rb",
  instrument_ruby: PSYCH_PURE_INSTRUMENT
).freeze

RubyFuzzer.campaign "psych_pure_hybrid" do
  workspace "tmp/fuzz-psych-pure-hybrid", build_dir: "tmp/fuzz-psych-pure-hybrid/build"
  defaults max_input_size: max_yaml_input
  after_run { report }

  ruby_ref = non_empty_env.call("RUBY_REF")
  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO"),
       ref: ruby_ref,
       dir: ruby_dir || (ruby_ref ? nil : "/opt/ruby")

  gem_source :psych,
             repo: non_empty_env.call("PSYCH_REPO") || PSYCH_DEFAULT_REPO,
             ref: non_empty_env.call("PSYCH_REF") || PSYCH_DEFAULT_REF,
             check: "ext/psych",
             dir: psych_dir

  gem_source :psych_pure,
             repo: non_empty_env.call("PSYCH_PURE_REPO") || PSYCH_PURE_DEFAULT_REPO,
             ref: non_empty_env.call("PSYCH_PURE_REF") || PSYCH_PURE_DEFAULT_REF,
             check: "lib/psych/pure.rb",
             dir: psych_pure_dir

  corpus_generator :corpus_psych_raw,
                   source: :cruby,
                   script: "harnesses/psych/gen_seeds.rb",
                   dir: "corpus-psych-raw",
                   max_input_size: max_yaml_input

  # Raw-byte Psych::Pure fuzzers
  fuzzer "fuzz.psych_pure.fast",   **PSYCH_PURE_RAW_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [], afl: :pcguard
  fuzzer "fuzz.psych_pure.cmplog", **PSYCH_PURE_RAW_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [], afl: :cmplog
  fuzzer "fuzz.psych_pure.ijon",   **PSYCH_PURE_RAW_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true

  # 4 LibAFL BytecodePluginMutator workers rendering YAML via libyaml_gen.so
  [
    { id: :"gen-main", fuzzer: "fuzz.psych_pure.fast", role: nil, schedule: "explore", only: "1", color: "#38bdf8" },
    { id: :"gen-ijon", fuzzer: "fuzz.psych_pure.ijon", role: nil, schedule: "fast",    only: "1", color: "#0ea5e9" },
    { id: :"gen-coe",  fuzzer: "fuzz.psych_pure.fast", role: nil, schedule: "coe",     only: "1", color: "#0284c7" },
    { id: :"gen-rare", fuzzer: "fuzz.psych_pure.fast", role: nil, schedule: "rare",    only: "0", color: "#0369a1" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      schedule w[:schedule]
      dict "psych.dict"
      seeds from: :corpus_psych_raw, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      gen_plugin "libyaml_gen.so"
      max_input_size max_yaml_input
      mem_limit :none
      env(**raw_env, AFL_CUSTOM_MUTATOR_ONLY: w[:only])
      color w[:color]
    end
  end

  # 8 raw-byte Psych::Pure workers sharing `afl` sync group
  worker :main, fuzzer: "fuzz.psych_pure.fast", sync_group: "afl", afl_role: :main, max_input_size: max_yaml_input do
    schedule "explore"
    dict "psych.dict"
    seeds from: :corpus_psych_raw, filter: :self_pass, cache_key: "fuzz.psych_pure.fast_pass"
    mem_limit :none
    env(**raw_env)
    keep_open_on_exit true
    color "#14b8a6"
  end

  [
    { id: "cmplog", fuzzer: "fuzz.psych_pure.fast", cmplog: "fuzz.psych_pure.cmplog", schedule: "mmopt",   afl_flags: [],       env: {}, color: "#c084fc" },
    { id: "ijon-1", fuzzer: "fuzz.psych_pure.ijon",                                   schedule: "fast",    afl_flags: [],       env: {}, color: "#0d9488" },
    { id: "ijon-2", fuzzer: "fuzz.psych_pure.ijon",                                   schedule: "coe",     afl_flags: [],       env: {}, color: "#2dd4bf" },
    { id: "fast-1", fuzzer: "fuzz.psych_pure.fast",                                   schedule: "fast",    afl_flags: [],       env: {}, color: "#22c55e" },
    { id: "fast-2", fuzzer: "fuzz.psych_pure.fast",                                   schedule: "rare",    afl_flags: [],       env: {}, color: "#84cc16" },
    { id: "havoc",  fuzzer: "fuzz.psych_pure.fast",                                   schedule: "explore", afl_flags: %w[-L 0], env: {}, color: "#f43f5e" },
    { id: "idemp",  fuzzer: "fuzz.psych_pure.fast",                                   schedule: "quad",    afl_flags: [],       env: { FUZZ_PSYCH_PURE_CHECK_IDEMPOTENT: "1" }, color: "#fb923c" }
  ].each do |w|
    worker w[:id].to_sym, fuzzer: w[:fuzzer], sync_group: "afl", afl_role: :secondary, max_input_size: max_yaml_input do
      schedule w[:schedule]
      dict "psych.dict"
      cmplog w[:cmplog] if w[:cmplog]
      seeds from: :corpus_psych_raw, filter: :self_pass, cache_key: "#{w[:fuzzer]}#{w[:env].empty? ? '' : '_idemp'}_pass"
      mem_limit :none
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      env(**raw_env.merge(w[:env]))
      color w[:color]
    end
  end
end
