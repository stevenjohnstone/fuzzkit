#!/usr/bin/env ruby
# frozen_string_literal: true

# Hybrid Structure-Aware + Raw-Byte JSON Round-Trip Campaign (`json_hybrid`):
#   Runs two cooperating AFL++ sync groups in the same container across BOTH
#   CRuby `ext/json` C paths (`simd` NEON/SSE2 + `nosimd` scalar fallback):
#     1. `gen` (4 workers): `json_gen` bytecode-VM workers synthesizing
#        structurally rich JSON documents (SIMD-boundary strings, Unicode
#        escapes/surrogates, edge-case numbers, deep nesting, trailing commas,
#        date strings, `script_safe`/`rfc8785`/`JSON::Coder`) with FrameShift ON.
#     2. `gen-bridge` (1 bridge worker): continuously runs
#        `runtime/bytecode_bridge.rb` to materialize & deduplicate newly
#        discovered JSON documents into `gen-exported/`.
#     3. `afl` (12 workers): raw-byte `simd` (6) + `nosimd` (6) workers whose
#        main worker continuously ingests exported JSON documents via AFL++ `-F`
#        foreign sync and mutates them at the raw byte level under ASan/UBSan/
#        IJON/CmpLog with `AFL_FRAMESHIFT_DISABLE=1`.
#
# Usage:
#   ./campaigns/json_hybrid.rb validate
#   ./campaigns/json_hybrid.rb build
#   ./campaigns/json_hybrid.rb run
#   ./campaigns/json_hybrid.rb report

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_RUBY_REF = "b43c5d7f6e19f52c918d2f6c554b38061cb005e8"
JSON_DEFAULT_REPO = "https://github.com/ruby/json.git"
JSON_DEFAULT_REF = "6afe11a455dd4da08625b64d9c3a0e30185546a5"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ruby_dir = non_empty_env.call("RUBY_DIR")
max_gen_input = Integer(non_empty_env.call("FUZZ_GEN_MAX_INPUT_SIZE") || "512")
max_json_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "4096")

gen_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_JSON_LOOP") || non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_NO_AUTODICT: non_empty_env.call("FUZZ_RUBY_NO_AUTODICT") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_gen_input.to_s,
  FUZZ_JSON_CHECK_GEN_ERRORS: non_empty_env.call("FUZZ_JSON_CHECK_GEN_ERRORS") || "1",
  FUZZ_JSON_CHECK_REPARSE: non_empty_env.call("FUZZ_JSON_CHECK_REPARSE") || "1",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30"
}

raw_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_JSON_LOOP") || non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_json_input.to_s,
  FUZZ_JSON_CHECK_GEN_ERRORS: non_empty_env.call("FUZZ_JSON_CHECK_GEN_ERRORS") || "1",
  FUZZ_JSON_CHECK_REPARSE: non_empty_env.call("FUZZ_JSON_CHECK_REPARSE") || "1",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30",
  AFL_FRAMESHIFT_DISABLE: non_empty_env.call("AFL_FRAMESHIFT_DISABLE") || "1"
}

JSON_BASE_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  with_ext: %w[date strscan],
  gem_dirs: ["tmp/gems/json"]
}.freeze

JSON_RAW_OPTS = JSON_BASE_OPTS.merge(
  harness: "harnesses/json/harness.rb",
  instrument_ruby: ["tmp/gems/json/lib"]
).freeze

JSON_GEN_OPTS = JSON_BASE_OPTS.merge(
  harness: "harnesses/json_gen/harness.rb",
  input_formatter: "harnesses/json_gen/input_formatter.rb",
  instrument_ruby: [
    "harnesses/json_gen/json_gen.rb",
    "tmp/gems/json/lib"
  ]
).freeze

RubyFuzzer.campaign "json_hybrid" do
  workspace "tmp/fuzz-json-hybrid", build_dir: "tmp/fuzz-json-hybrid/build"
  defaults max_input_size: max_json_input
  after_run { report }

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  gem_source :json,
             repo: non_empty_env.call("JSON_REPO") || JSON_DEFAULT_REPO,
             ref: non_empty_env.call("JSON_REF") || JSON_DEFAULT_REF,
             check: "ext/json/ext/parser"

  corpus_generator :corpus_json_gen,
                   source: :cruby,
                   script: "harnesses/json_gen/gen_seeds.rb",
                   dir: "corpus-json-gen",
                   max_input_size: max_gen_input

  corpus_generator :corpus_json_raw,
                   source: :cruby,
                   script: "harnesses/json/gen_seeds.rb",
                   dir: "corpus-json-raw",
                   max_input_size: max_json_input

  # Raw-byte JSON fuzzers (listed first so report/coverage.rb selects the primary raw-JSON harness)
  fuzzer "fuzz.json.simd.fast",   **JSON_RAW_OPTS, mode: "simd",   vm_check: false, ijon: false, cmp: false, sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.json.simd.cmplog", **JSON_RAW_OPTS, mode: "simd",   vm_check: false, ijon: false, cmp: true,  sanitizers: [],             afl: :cmplog
  fuzzer "fuzz.json.simd.ijon",   **JSON_RAW_OPTS, mode: "simd",   vm_check: false, ijon: true,  cmp: true,  sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.json.simd.ubsan",  **JSON_RAW_OPTS, mode: "simd",   vm_check: true,  ijon: false, cmp: false, sanitizers: [:ubsan],       afl: :pcguard
  fuzzer "fuzz.json.simd.asan",   **JSON_RAW_OPTS, mode: "simd",   vm_check: true,  ijon: false, cmp: false, sanitizers: %i[asan ubsan], afl: :pcguard

  fuzzer "fuzz.json.nosimd.fast",   **JSON_RAW_OPTS, mode: "nosimd", vm_check: false, ijon: false, cmp: false, sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.json.nosimd.cmplog", **JSON_RAW_OPTS, mode: "nosimd", vm_check: false, ijon: false, cmp: true,  sanitizers: [],             afl: :cmplog
  fuzzer "fuzz.json.nosimd.ubsan",  **JSON_RAW_OPTS, mode: "nosimd", vm_check: true,  ijon: false, cmp: false, sanitizers: [:ubsan],       afl: :pcguard
  fuzzer "fuzz.json.nosimd.asan",   **JSON_RAW_OPTS, mode: "nosimd", vm_check: true,  ijon: false, cmp: false, sanitizers: %i[asan ubsan], afl: :pcguard

  # Bytecode JSON generator fuzzers
  fuzzer "fuzz.json_gen.simd.fast",   **JSON_GEN_OPTS, mode: "simd",   vm_check: false, ijon: false, cmp: false, sanitizers: [], afl: :pcguard
  fuzzer "fuzz.json_gen.simd.cmplog", **JSON_GEN_OPTS, mode: "simd",   vm_check: false, ijon: false, cmp: true,  sanitizers: [], afl: :cmplog
  fuzzer "fuzz.json_gen.simd.ijon",   **JSON_GEN_OPTS, mode: "simd",   vm_check: false, ijon: true,  cmp: true,  sanitizers: [], afl: :pcguard
  fuzzer "fuzz.json_gen.nosimd.fast", **JSON_GEN_OPTS, mode: "nosimd", vm_check: false, ijon: false, cmp: false, sanitizers: [], afl: :pcguard

  sync_group "gen", dir: "afl-gen"
  sync_group "afl", dir: "afl", primary: true

  # Continuous bytecode -> raw JSON bridge exporting into AFL++ -F dir
  bridge :json_gen_bridge,
         from: "gen",
         generator: "harnesses/json_gen/json_gen.rb",
         source: :cruby,
         fuzzer: "fuzz.json_gen.simd.fast",
         seeds_dir: "tmp/fuzz-json-hybrid/gen-exported",
         worker_id: :"gen-bridge",
         max_input_size: max_json_input,
         prefix: "json",
         color: "#c084fc"

  # 4 bytecode JSON generator workers (FrameShift ON)
  [
    { id: :"gen-main",   fuzzer: "fuzz.json_gen.simd.fast",   role: :main, cmplog: "fuzz.json_gen.simd.cmplog", schedule: "explore", afl_flags: [],          color: "#60a5fa" },
    { id: :"gen-havoc",  fuzzer: "fuzz.json_gen.simd.fast",   role: nil,   cmplog: nil,                         schedule: "coe",     afl_flags: ["-L", "0"], color: "#93c5fd" },
    { id: :"gen-ijon",   fuzzer: "fuzz.json_gen.simd.ijon",   role: nil,   cmplog: nil,                         schedule: "fast",    afl_flags: [],          color: "#f59e0b" },
    { id: :"gen-nosimd", fuzzer: "fuzz.json_gen.nosimd.fast", role: nil,   cmplog: nil,                         schedule: "explore", afl_flags: [],          color: "#34d399" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "gen", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_json_gen, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict :none
      max_input_size max_gen_input
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**gen_env)
      color w[:color]
    end
  end

  # 6 raw-byte SIMD workers (main ingests exported JSONs via -F foreign sync)
  [
    { id: :"simd-main",  fuzzer: "fuzz.json.simd.fast",  role: :main, cmplog: "fuzz.json.simd.cmplog", foreign: true,  schedule: "explore", afl_flags: [],          env: {}, color: "#38bdf8" },
    { id: :"simd-fast",  fuzzer: "fuzz.json.simd.fast",  role: nil,   cmplog: nil,                     foreign: false, schedule: "fast",    afl_flags: [],          env: {}, color: "#7dd3fc" },
    { id: :"simd-ijon",  fuzzer: "fuzz.json.simd.ijon",  role: nil,   cmplog: nil,                     foreign: false, schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#fbbf24" },
    { id: :"simd-ubsan", fuzzer: "fuzz.json.simd.ubsan", role: nil,   cmplog: nil,                     foreign: false, schedule: "fast",    afl_flags: [],          env: {}, color: "#0ea5e9" },
    { id: :"simd-asan1", fuzzer: "fuzz.json.simd.asan",  role: nil,   cmplog: nil,                     foreign: false, schedule: "explore", afl_flags: [],          env: {}, color: "#f43f5e" },
    { id: :"simd-asan2", fuzzer: "fuzz.json.simd.asan",  role: nil,   cmplog: nil,                     foreign: false, schedule: "rare",    afl_flags: [],          env: { FUZZ_JSON_CHECK_ROUNDTRIP_EQ: non_empty_env.call("FUZZ_JSON_CHECK_ROUNDTRIP_EQ") || "1" }, color: "#e11d48" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_json_raw, filter: :self_pass, cache_key: "#{w[:fuzzer]}#{w[:env].empty? ? '' : '_eq'}_pass"
      dict "json.dict"
      foreign_sync :json_gen_bridge if w[:foreign]
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**raw_env.merge(w[:env]))
      color w[:color]
    end
  end

  # 6 raw-byte scalar (nosimd) workers sharing `afl` sync group
  [
    { id: :"nosimd-main",  fuzzer: "fuzz.json.nosimd.fast",  cmplog: "fuzz.json.nosimd.cmplog", schedule: "explore", afl_flags: [],          env: {}, color: "#34d399" },
    { id: :"nosimd-fast",  fuzzer: "fuzz.json.nosimd.fast",  cmplog: nil,                       schedule: "fast",    afl_flags: [],          env: {}, color: "#6ee7b7" },
    { id: :"nosimd-havoc", fuzzer: "fuzz.json.nosimd.fast",  cmplog: nil,                       schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#a7f3d0" },
    { id: :"nosimd-ubsan", fuzzer: "fuzz.json.nosimd.ubsan", cmplog: nil,                       schedule: "fast",    afl_flags: [],          env: {}, color: "#10b981" },
    { id: :"nosimd-asan1", fuzzer: "fuzz.json.nosimd.asan",  cmplog: nil,                       schedule: "explore", afl_flags: [],          env: {}, color: "#059669" },
    { id: :"nosimd-asan2", fuzzer: "fuzz.json.nosimd.asan",  cmplog: nil,                       schedule: "rare",    afl_flags: [],          env: { FUZZ_JSON_CHECK_ROUNDTRIP_EQ: non_empty_env.call("FUZZ_JSON_CHECK_ROUNDTRIP_EQ") || "1" }, color: "#047857" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl" do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_json_raw, filter: :self_pass, cache_key: "#{w[:fuzzer]}#{w[:env].empty? ? '' : '_eq'}_pass"
      dict "json.dict"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**raw_env.merge(w[:env]))
      color w[:color]
    end
  end
end
