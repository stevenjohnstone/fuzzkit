#!/usr/bin/env ruby
# frozen_string_literal: true

# Hybrid Structure-Aware + Raw-Byte Psych YAML Campaign (`psych_hybrid`):
#   Runs a single LibAFL LLMP sync group against `ruby/psych` (`libyaml` +
#   `libfyaml` C backends):
#     1. `gen-*` (4 workers): LibAFL `BytecodePluginMutator` workers mutating
#        `BytecodeMeta` in Rust, rendering structurally rich YAML 1.1/1.2
#        documents via dlopen'd `libyaml_gen.so` (`gen_render`), executing
#        `fuzz.psych.*` directly, and broadcasting rendered YAML +
#        `BytecodeMeta` over LLMP.
#     2. `libyaml-*` (6) + `libfyaml-*` (6): raw-byte workers ingesting
#        LLMP-broadcast YAML documents and mutating them at the raw byte level
#        under ASan/UBSan/IJON/CmpLog.
#
# Usage:
#   ./campaigns/psych_hybrid.rb validate
#   ./campaigns/psych_hybrid.rb build
#   ./campaigns/psych_hybrid.rb run
#   ./campaigns/psych_hybrid.rb report

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

PSYCH_DEFAULT_REPO = "https://github.com/ruby/psych.git"
PSYCH_DEFAULT_REF = "dd4727e315c48fd4b1cadc432e6779a5737ba6a8"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ruby_dir = non_empty_env.call("RUBY_DIR")
psych_dir = non_empty_env.call("PSYCH_DIR") || "tmp/gems/psych"
max_yaml_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "4096")

raw_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_PSYCH_LOOP") || non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_yaml_input.to_s,
  FUZZ_PSYCH_CHECK_DUMP_ERRORS: non_empty_env.call("FUZZ_PSYCH_CHECK_DUMP_ERRORS") || "1",
  FUZZ_PSYCH_CHECK_REPARSE: non_empty_env.call("FUZZ_PSYCH_CHECK_REPARSE") || "1",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30",
  AFL_FRAMESHIFT_DISABLE: non_empty_env.call("AFL_FRAMESHIFT_DISABLE") || "1"
}

PSYCH_BASE_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  with_ext: %w[stringio strscan date],
  gem_dirs: [psych_dir]
}.freeze

PSYCH_RAW_OPTS = PSYCH_BASE_OPTS.merge(
  harness: "harnesses/psych/harness.rb",
  instrument_ruby: ["#{psych_dir}/lib"]
).freeze

RubyFuzzer.campaign "psych_hybrid" do
  workspace "tmp/fuzz-psych-hybrid", build_dir: "tmp/fuzz-psych-hybrid/build"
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

  corpus_generator :corpus_psych_raw,
                   source: :cruby,
                   script: "harnesses/psych/gen_seeds.rb",
                   dir: "corpus-psych-raw",
                   max_input_size: max_yaml_input

  # Raw-byte Psych fuzzers (listed first so report/coverage.rb selects the primary raw-YAML harness)
  fuzzer "fuzz.psych.libyaml.fast",   **PSYCH_RAW_OPTS, mode: "libyaml",  vm_check: false, ijon: false, cmp: false, sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.psych.libyaml.cmplog", **PSYCH_RAW_OPTS, mode: "libyaml",  vm_check: false, ijon: false, cmp: true,  sanitizers: [],             afl: :cmplog
  fuzzer "fuzz.psych.libyaml.ijon",   **PSYCH_RAW_OPTS, mode: "libyaml",  vm_check: false, ijon: true,  cmp: true,  sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.psych.libyaml.ubsan",  **PSYCH_RAW_OPTS, mode: "libyaml",  vm_check: true,  ijon: false, cmp: false, sanitizers: [:ubsan],       afl: :pcguard
  fuzzer "fuzz.psych.libyaml.asan",   **PSYCH_RAW_OPTS, mode: "libyaml",  vm_check: true,  ijon: false, cmp: false, sanitizers: %i[asan ubsan], afl: :pcguard

  fuzzer "fuzz.psych.libfyaml.fast",   **PSYCH_RAW_OPTS, mode: "libfyaml", vm_check: false, ijon: false, cmp: false, sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.psych.libfyaml.cmplog", **PSYCH_RAW_OPTS, mode: "libfyaml", vm_check: false, ijon: false, cmp: true,  sanitizers: [],             afl: :cmplog
  fuzzer "fuzz.psych.libfyaml.ubsan",  **PSYCH_RAW_OPTS, mode: "libfyaml", vm_check: true,  ijon: false, cmp: false, sanitizers: [:ubsan],       afl: :pcguard
  fuzzer "fuzz.psych.libfyaml.asan",   **PSYCH_RAW_OPTS, mode: "libfyaml", vm_check: true,  ijon: false, cmp: false, sanitizers: %i[asan ubsan], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true

  # 4 LibAFL BytecodePluginMutator workers rendering YAML via libyaml_gen.so
  [
    { id: :"gen-main",     fuzzer: "fuzz.psych.libyaml.fast",  role: nil, schedule: "explore", only: "1", env: {}, color: "#60a5fa" },
    { id: :"gen-havoc",    fuzzer: "fuzz.psych.libyaml.fast",  role: nil, schedule: "coe",     only: "0", env: {}, color: "#93c5fd" },
    { id: :"gen-ijon",     fuzzer: "fuzz.psych.libyaml.ijon",  role: nil, schedule: "fast",    only: "1", env: {}, color: "#f59e0b" },
    { id: :"gen-libfyaml", fuzzer: "fuzz.psych.libfyaml.fast", role: nil, schedule: "explore", only: "1", env: { FUZZ_PSYCH_CHECK_REPARSE: "0" }, color: "#34d399" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      schedule w[:schedule]
      seeds from: :corpus_psych_raw, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict "psych.dict"
      gen_plugin "libyaml_gen.so"
      max_input_size max_yaml_input
      mem_limit :none
      env(**raw_env.merge(w[:env]), AFL_CUSTOM_MUTATOR_ONLY: w[:only])
      color w[:color]
    end
  end

  # 6 raw-byte libyaml workers sharing `afl` sync group
  [
    { id: :"libyaml-main",  fuzzer: "fuzz.psych.libyaml.fast",  role: :main, cmplog: "fuzz.psych.libyaml.cmplog", schedule: "explore", afl_flags: [],          env: {}, color: "#38bdf8" },
    { id: :"libyaml-fast",  fuzzer: "fuzz.psych.libyaml.fast",  role: nil,   cmplog: nil,                         schedule: "fast",    afl_flags: [],          env: {}, color: "#7dd3fc" },
    { id: :"libyaml-ijon",  fuzzer: "fuzz.psych.libyaml.ijon",  role: nil,   cmplog: nil,                         schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#fbbf24" },
    { id: :"libyaml-ubsan", fuzzer: "fuzz.psych.libyaml.ubsan", role: nil,   cmplog: nil,                         schedule: "fast",    afl_flags: [],          env: {}, color: "#0ea5e9" },
    { id: :"libyaml-asan1", fuzzer: "fuzz.psych.libyaml.asan",  role: nil,   cmplog: nil,                         schedule: "explore", afl_flags: [],          env: {}, color: "#f43f5e" },
    { id: :"libyaml-asan2", fuzzer: "fuzz.psych.libyaml.asan",  role: nil,   cmplog: nil,                         schedule: "rare",    afl_flags: [],          env: { FUZZ_PSYCH_CHECK_ROUNDTRIP_EQ: non_empty_env.call("FUZZ_PSYCH_CHECK_ROUNDTRIP_EQ") || "1" }, color: "#e11d48" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_psych_raw, filter: :self_pass, cache_key: "#{w[:fuzzer]}#{w[:env].empty? ? '' : '_eq'}_pass"
      dict "psych.dict"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**raw_env.merge(w[:env]))
      color w[:color]
    end
  end

  # 6 raw-byte libfyaml workers sharing `afl` sync group
  libfyaml_raw_env = raw_env.merge(FUZZ_PSYCH_CHECK_REPARSE: "0")
  [
    { id: :"libfyaml-main",  fuzzer: "fuzz.psych.libfyaml.fast",  cmplog: "fuzz.psych.libfyaml.cmplog", schedule: "explore", afl_flags: [],          env: {}, color: "#34d399" },
    { id: :"libfyaml-fast",  fuzzer: "fuzz.psych.libfyaml.fast",  cmplog: nil,                          schedule: "fast",    afl_flags: [],          env: {}, color: "#6ee7b7" },
    { id: :"libfyaml-havoc", fuzzer: "fuzz.psych.libfyaml.fast",  cmplog: nil,                          schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#a7f3d0" },
    { id: :"libfyaml-ubsan", fuzzer: "fuzz.psych.libfyaml.ubsan", cmplog: nil,                          schedule: "fast",    afl_flags: [],          env: {}, color: "#10b981" },
    { id: :"libfyaml-asan1", fuzzer: "fuzz.psych.libfyaml.asan",  cmplog: nil,                          schedule: "explore", afl_flags: [],          env: {}, color: "#059669" },
    { id: :"libfyaml-asan2", fuzzer: "fuzz.psych.libfyaml.asan",  cmplog: nil,                          schedule: "rare",    afl_flags: [],          env: { FUZZ_PSYCH_CHECK_ROUNDTRIP_EQ: non_empty_env.call("FUZZ_PSYCH_CHECK_ROUNDTRIP_EQ") || "1" }, color: "#047857" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl" do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_psych_raw, filter: :self_pass, cache_key: "#{w[:fuzzer]}#{w[:env].empty? ? '' : '_eq'}_pass"
      dict "psych.dict"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**libfyaml_raw_env.merge(w[:env]))
      color w[:color]
    end
  end
end
