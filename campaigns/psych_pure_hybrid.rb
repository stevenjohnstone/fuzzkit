#!/usr/bin/env ruby
# frozen_string_literal: true

# Hybrid Structure-Aware + Raw-Byte Psych::Pure YAML 1.2 Campaign (`psych_pure_hybrid`):
#   Fuzzes `kddnewton/psych-pure` (pure-Ruby YAML 1.2 parser, comment-preserving
#   delegators, and Emitter/SafeEmitter) across two cooperating AFL++ sync groups,
#   reusing the existing `psych_gen` YAML bytecode-VM and `psych` YAML seeds/dict:
#     1. `gen` (4 workers): `psych_gen` bytecode-VM workers synthesizing
#        structurally rich YAML 1.2 documents (multi-doc streams, `%TAG`,
#        anchors/aliases, complex keys, block scalars, comments) with FrameShift.
#     2. `gen-bridge` (1 bridge worker): continuously materializes & deduplicates
#        newly discovered YAML documents into `gen-exported/`.
#     3. `afl` (8 workers): raw-byte `fast` + `cmplog` + `ijon` workers ingesting
#        exported YAML documents via `-F` foreign sync and fuzzing parser,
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
max_gen_input = Integer(non_empty_env.call("FUZZ_GEN_MAX_INPUT_SIZE") || "512")
max_yaml_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "4096")

base_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_PSYCH_PURE_LOOP") || non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_PSYCH_PURE_CHECK_DUMP_ERRORS: non_empty_env.call("FUZZ_PSYCH_PURE_CHECK_DUMP_ERRORS") || "1",
  FUZZ_PSYCH_PURE_CHECK_REPARSE: non_empty_env.call("FUZZ_PSYCH_PURE_CHECK_REPARSE") || "1",
  FUZZ_PSYCH_PURE_CHECK_COMMENTS_PARITY: non_empty_env.call("FUZZ_PSYCH_PURE_CHECK_COMMENTS_PARITY") || "1",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30"
}

gen_env = base_env.merge(
  FUZZ_RUBY_NO_AUTODICT: non_empty_env.call("FUZZ_RUBY_NO_AUTODICT") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_gen_input.to_s
)

raw_env = base_env.merge(
  FUZZ_RUBY_MAX_INPUT_SIZE: max_yaml_input.to_s,
  AFL_FRAMESHIFT_DISABLE: non_empty_env.call("AFL_FRAMESHIFT_DISABLE") || "1"
)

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

PSYCH_PURE_GEN_OPTS = PSYCH_PURE_BASE_OPTS.merge(
  harness: "harnesses/psych_pure/gen_harness.rb",
  input_formatter: "harnesses/psych_gen/input_formatter.rb",
  instrument_ruby: [
    "harnesses/psych_gen/yaml_gen.rb",
    "harnesses/psych_pure/harness.rb:psych_pure_raw"
  ] + PSYCH_PURE_INSTRUMENT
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

  corpus_generator :corpus_psych_gen,
                   source: :cruby,
                   script: "harnesses/psych_gen/gen_seeds.rb",
                   dir: "corpus-psych-gen",
                   max_input_size: max_gen_input

  corpus_generator :corpus_psych_raw,
                   source: :cruby,
                   script: "harnesses/psych/gen_seeds.rb",
                   dir: "corpus-psych-raw",
                   max_input_size: max_yaml_input

  # Raw-byte Psych::Pure fuzzers
  fuzzer "fuzz.psych_pure.fast",   **PSYCH_PURE_RAW_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [], afl: :pcguard
  fuzzer "fuzz.psych_pure.cmplog", **PSYCH_PURE_RAW_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [], afl: :cmplog
  fuzzer "fuzz.psych_pure.ijon",   **PSYCH_PURE_RAW_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [], afl: :pcguard

  # Structure-aware bytecode-VM Psych::Pure fuzzers
  fuzzer "fuzz.psych_pure_gen.fast", **PSYCH_PURE_GEN_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [], afl: :pcguard
  fuzzer "fuzz.psych_pure_gen.ijon", **PSYCH_PURE_GEN_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [], afl: :pcguard

  sync_group "gen", dir: "afl-gen"
  sync_group "afl", dir: "afl", primary: true

  # Continuous bytecode -> raw YAML bridge exporting into AFL++ -F dir
  bridge :psych_pure_gen_bridge,
         from: "gen",
         generator: "harnesses/psych_gen/yaml_gen.rb",
         source: :cruby,
         fuzzer: "fuzz.psych_pure_gen.fast",
         seeds_dir: "tmp/fuzz-psych-pure-hybrid/gen-exported",
         worker_id: :"gen-bridge",
         max_input_size: max_yaml_input,
         prefix: "yaml",
         color: "#f59e0b"

  # 1. Structure-aware YAML bytecode-VM sync group (4 workers)
  worker :"gen-main", fuzzer: "fuzz.psych_pure_gen.fast", sync_group: "gen", afl_role: :main, max_input_size: max_gen_input do
    schedule "explore"
    dict :none
    seeds from: :corpus_psych_gen, filter: :self_pass, cache_key: "fuzz.psych_pure_gen.fast_pass"
    mem_limit :none
    env(**gen_env)
    color "#38bdf8"
  end

  [
    { id: "gen-ijon", fuzzer: "fuzz.psych_pure_gen.ijon", schedule: "fast",    afl_flags: [],       color: "#0ea5e9" },
    { id: "gen-coe",  fuzzer: "fuzz.psych_pure_gen.fast", schedule: "coe",     afl_flags: [],       color: "#0284c7" },
    { id: "gen-rare", fuzzer: "fuzz.psych_pure_gen.fast", schedule: "rare",    afl_flags: %w[-L 0], color: "#0369a1" }
  ].each do |w|
    worker w[:id].to_sym, fuzzer: w[:fuzzer], sync_group: "gen", afl_role: :secondary, max_input_size: max_gen_input do
      schedule w[:schedule]
      dict :none
      seeds from: :corpus_psych_gen, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      mem_limit :none
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      env(**gen_env)
      color w[:color]
    end
  end

  # 2. Raw-byte Psych::Pure sync group (8 workers; main ingests gen-exported via -F)
  worker :main, fuzzer: "fuzz.psych_pure.fast", sync_group: "afl", afl_role: :main, max_input_size: max_yaml_input do
    schedule "explore"
    dict "psych.dict"
    seeds from: :corpus_psych_raw, filter: :self_pass, cache_key: "fuzz.psych_pure.fast_pass"
    foreign_sync :psych_pure_gen_bridge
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
