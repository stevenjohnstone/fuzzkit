#!/usr/bin/env ruby
# frozen_string_literal: true

# JSON Round-Trip Campaign (`json-roundtrip`):
#   Fuzzes CRuby's `ext/json` C parser (`JSON.parse`, `JSON::Coder#load`,
#   `JSON::Ext::Parser#parse`, `match_string`) -> generator (`JSON.generate`,
#   `JSON.pretty_generate`, `JSON::Coder#dump`, `script_safe`, `ascii_only`,
#   `allow_nan`, `strict`) -> re-parse round-trip pipeline across BOTH C paths:
#     - `simd`   (default NEON / SSE2 SIMD string scanner & escaper)
#     - `nosimd` (`JSON_DISABLE_SIMD=1` scalar fallback path)
#
#   Runs in AFL++ persistent mode (`__AFL_LOOP(1000)`) with a shared JSON corpus
#   so interesting structures discovered against either path sync to both.
#
# Usage:
#   ./campaigns/json.rb validate
#   ./campaigns/json.rb build
#   ./campaigns/json.rb run
#   ./campaigns/json.rb report

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_RUBY_REF = "b43c5d7f6e19f52c918d2f6c554b38061cb005e8"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ruby_dir = non_empty_env.call("RUBY_DIR")
max_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "4096")
base_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_JSON_LOOP") || non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_input.to_s,
  FUZZ_JSON_CHECK_GEN_ERRORS: non_empty_env.call("FUZZ_JSON_CHECK_GEN_ERRORS") || "1",
  FUZZ_JSON_CHECK_REPARSE: non_empty_env.call("FUZZ_JSON_CHECK_REPARSE") || "1",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30",
  AFL_FRAMESHIFT_DISABLE: non_empty_env.call("AFL_FRAMESHIFT_DISABLE") || "1"
}

JSON_COMMON_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  harness: "harnesses/json/harness.rb",
  with_ext: %w[json json/parser json/generator date strscan],
  instrument_ruby: ["ext/json/lib"]
}.freeze

RubyFuzzer.campaign "json-roundtrip" do
  workspace "tmp/fuzz-json", build_dir: "tmp/fuzz-json/build"
  defaults max_input_size: max_input
  after_run { report }

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  corpus_generator :corpus_json,
                   source: :cruby,
                   script: "harnesses/json/gen_seeds.rb",
                   dir: "corpus-json",
                   max_input_size: max_input

  # SIMD backend binaries (fast + cmplog + ijon + ubsan + asan)
  fuzzer "fuzz.json.simd.fast",   **JSON_COMMON_OPTS, mode: "simd",   vm_check: false, ijon: false, cmp: false, sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.json.simd.cmplog", **JSON_COMMON_OPTS, mode: "simd",   vm_check: false, ijon: false, cmp: true,  sanitizers: [],             afl: :cmplog
  fuzzer "fuzz.json.simd.ijon",   **JSON_COMMON_OPTS, mode: "simd",   vm_check: false, ijon: true,  cmp: true,  sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.json.simd.ubsan",  **JSON_COMMON_OPTS, mode: "simd",   vm_check: true,  ijon: false, cmp: false, sanitizers: [:ubsan],       afl: :pcguard
  fuzzer "fuzz.json.simd.asan",   **JSON_COMMON_OPTS, mode: "simd",   vm_check: true,  ijon: false, cmp: false, sanitizers: %i[asan ubsan], afl: :pcguard

  # Scalar (JSON_DISABLE_SIMD=1) backend binaries (fast + cmplog + ijon + ubsan + asan)
  fuzzer "fuzz.json.nosimd.fast",   **JSON_COMMON_OPTS, mode: "nosimd", vm_check: false, ijon: false, cmp: false, sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.json.nosimd.cmplog", **JSON_COMMON_OPTS, mode: "nosimd", vm_check: false, ijon: false, cmp: true,  sanitizers: [],             afl: :cmplog
  fuzzer "fuzz.json.nosimd.ijon",   **JSON_COMMON_OPTS, mode: "nosimd", vm_check: false, ijon: true,  cmp: true,  sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.json.nosimd.ubsan",  **JSON_COMMON_OPTS, mode: "nosimd", vm_check: true,  ijon: false, cmp: false, sanitizers: [:ubsan],       afl: :pcguard
  fuzzer "fuzz.json.nosimd.asan",   **JSON_COMMON_OPTS, mode: "nosimd", vm_check: true,  ijon: false, cmp: false, sanitizers: %i[asan ubsan], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true

  # 8 SIMD workers (fast/cmplog + ijon + ubsan + asan)
  [
    { id: :"simd-main",    fuzzer: "fuzz.json.simd.fast",  role: :main, cmplog: "fuzz.json.simd.cmplog", schedule: "explore", afl_flags: [],          env: {}, color: "#60a5fa" },
    { id: :"simd-fast-1",  fuzzer: "fuzz.json.simd.fast",  role: nil,   cmplog: nil,                     schedule: "fast",    afl_flags: [],          env: {}, color: "#93c5fd" },
    { id: :"simd-ijon",    fuzzer: "fuzz.json.simd.ijon",  role: nil,   cmplog: nil,                     schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#f59e0b" },
    { id: :"simd-ubsan-1", fuzzer: "fuzz.json.simd.ubsan", role: nil,   cmplog: nil,                     schedule: "fast",    afl_flags: [],          env: {}, color: "#38bdf8" },
    { id: :"simd-ubsan-2", fuzzer: "fuzz.json.simd.ubsan", role: nil,   cmplog: nil,                     schedule: "lin",     afl_flags: [],          env: {}, color: "#0ea5e9" },
    { id: :"simd-asan-1",  fuzzer: "fuzz.json.simd.asan",  role: nil,   cmplog: nil,                     schedule: "fast",    afl_flags: [],          env: {}, color: "#3b82f6" },
    { id: :"simd-asan-2",  fuzzer: "fuzz.json.simd.asan",  role: nil,   cmplog: nil,                     schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#2563eb" },
    { id: :"simd-rare",    fuzzer: "fuzz.json.simd.asan",  role: nil,   cmplog: nil,                     schedule: "rare",    afl_flags: [],          env: { FUZZ_JSON_CHECK_ROUNDTRIP_EQ: non_empty_env.call("FUZZ_JSON_CHECK_ROUNDTRIP_EQ") || "1" }, color: "#1d4ed8" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      dict "json.dict"
      seeds from: :corpus_json, filter: :self_pass, cache_key: "#{w[:fuzzer]}#{w[:env].empty? ? '' : '_eq'}_pass"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**base_env.merge(w[:env]))
      color w[:color]
    end
  end

  # 8 scalar (nosimd) workers sharing the same AFL sync group so JSON discoveries cross-pollinate
  [
    { id: :"nosimd-main",    fuzzer: "fuzz.json.nosimd.fast",  cmplog: "fuzz.json.nosimd.cmplog", schedule: "explore", afl_flags: [],          env: {}, color: "#34d399" },
    { id: :"nosimd-fast-1",  fuzzer: "fuzz.json.nosimd.fast",  cmplog: nil,                       schedule: "fast",    afl_flags: [],          env: {}, color: "#6ee7b7" },
    { id: :"nosimd-ijon",    fuzzer: "fuzz.json.nosimd.ijon",  cmplog: nil,                       schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#fbbf24" },
    { id: :"nosimd-ubsan-1", fuzzer: "fuzz.json.nosimd.ubsan", cmplog: nil,                       schedule: "fast",    afl_flags: [],          env: {}, color: "#2dd4bf" },
    { id: :"nosimd-ubsan-2", fuzzer: "fuzz.json.nosimd.ubsan", cmplog: nil,                       schedule: "lin",     afl_flags: [],          env: {}, color: "#14b8a6" },
    { id: :"nosimd-asan-1",  fuzzer: "fuzz.json.nosimd.asan",  cmplog: nil,                       schedule: "fast",    afl_flags: [],          env: {}, color: "#10b981" },
    { id: :"nosimd-asan-2",  fuzzer: "fuzz.json.nosimd.asan",  cmplog: nil,                       schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#059669" },
    { id: :"nosimd-rare",    fuzzer: "fuzz.json.nosimd.asan",  cmplog: nil,                       schedule: "rare",    afl_flags: [],          env: { FUZZ_JSON_CHECK_ROUNDTRIP_EQ: non_empty_env.call("FUZZ_JSON_CHECK_ROUNDTRIP_EQ") || "1" }, color: "#047857" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl" do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      dict "json.dict"
      seeds from: :corpus_json, filter: :self_pass, cache_key: "#{w[:fuzzer]}#{w[:env].empty? ? '' : '_eq'}_pass"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**base_env.merge(w[:env]))
      color w[:color]
    end
  end
end
