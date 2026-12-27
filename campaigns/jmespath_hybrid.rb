#!/usr/bin/env ruby
# frozen_string_literal: true

# Hybrid Structure-Aware + Raw-Byte Untrusted-JSON JMESPath Campaign (`jmespath_hybrid`):
#   Fuzzes `jmespath/jmespath.rb` under its real threat model (trusted JMESPath
#   expressions — scraped from `aws/aws-sdk-ruby` waiters + all 26 JMESPath
#   built-in functions — evaluated against fuzzer-mutated untrusted JSON) in a
#   single LibAFL LLMP sync group:
#     1. `gen-*` (4 workers): LibAFL `BytecodePluginMutator` workers mutating
#        `BytecodeMeta` in Rust, rendering `(expr_idx, flags, json)` inputs via
#        dlopen'd `libjmespath_gen.so` (`gen_render`), executing
#        `fuzz.jmespath_data.*` directly, and broadcasting rendered inputs +
#        `BytecodeMeta` over LLMP.
#     2. `raw-*` (12 workers): raw-JSON workers ingesting LLMP-broadcast inputs
#        and mutating them at the raw byte level.
#
# Usage:
#   ./campaigns/jmespath_hybrid.rb validate
#   ./campaigns/jmespath_hybrid.rb build
#   ./campaigns/jmespath_hybrid.rb run
#   ./campaigns/jmespath_hybrid.rb report

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

JMESPATH_DEFAULT_REPO = "https://github.com/jmespath/jmespath.rb.git"
JMESPATH_DEFAULT_REF = "8f8c040dff3b61514337210b666d72c3d3a50102"
JSON_DEFAULT_REPO = "https://github.com/ruby/json.git"
JSON_DEFAULT_REF = "2bed457809f2ccb17303080ec3ad0e927d65474c"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ruby_dir = non_empty_env.call("RUBY_DIR")
jmespath_dir = non_empty_env.call("JMESPATH_DIR") || "tmp/gems/jmespath"
max_json_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "4096")

raw_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_json_input.to_s,
  FUZZ_JMESPATH_CHECK_OPT_DIFF: non_empty_env.call("FUZZ_JMESPATH_CHECK_OPT_DIFF") || "1",
  FUZZ_JMESPATH_CHECK_CACHE_DIFF: non_empty_env.call("FUZZ_JMESPATH_CHECK_CACHE_DIFF") || "1",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30",
  AFL_FRAMESHIFT_DISABLE: non_empty_env.call("AFL_FRAMESHIFT_DISABLE") || "1"
}

JMESPATH_BASE_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  with_ext: %w[stringio],
  gem_dirs: [jmespath_dir, "tmp/gems/json"]
}.freeze

JMESPATH_RAW_OPTS = JMESPATH_BASE_OPTS.merge(
  harness: "harnesses/jmespath_data/harness.rb",
  instrument_ruby: [
    "harnesses/jmespath_data/trusted_expressions.rb",
    "#{jmespath_dir}/lib"
  ]
).freeze

RubyFuzzer.campaign "jmespath_hybrid" do
  workspace "tmp/fuzz-jmespath-hybrid", build_dir: "tmp/fuzz-jmespath-hybrid/build"
  defaults max_input_size: max_json_input
  after_run { report }

ruby_ref = non_empty_env.call("RUBY_REF")
ruby :cruby,
     repo: non_empty_env.call("RUBY_REPO"),
     ref: ruby_ref,
     dir: ruby_dir || (ruby_ref ? nil : "/opt/ruby")

  gem_source :jmespath,
             repo: non_empty_env.call("JMESPATH_REPO") || JMESPATH_DEFAULT_REPO,
             ref: non_empty_env.call("JMESPATH_REF") || JMESPATH_DEFAULT_REF,
             check: "lib/jmespath.rb",
             dir: jmespath_dir

  gem_source :json,
             repo: non_empty_env.call("JSON_REPO") || JSON_DEFAULT_REPO,
             ref: non_empty_env.call("JSON_REF") || JSON_DEFAULT_REF,
             check: "ext/json/ext/parser"

  corpus_generator :corpus_jmespath_raw,
                   source: :cruby,
                   script: "harnesses/jmespath_data/gen_seeds.rb",
                   dir: "corpus-jmespath-raw",
                   max_input_size: max_json_input

  fuzzer "fuzz.jmespath_data.fast",   **JMESPATH_RAW_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [], afl: :pcguard
  fuzzer "fuzz.jmespath_data.cmplog", **JMESPATH_RAW_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [], afl: :cmplog
  fuzzer "fuzz.jmespath_data.ijon",   **JMESPATH_RAW_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true

  # 4 LibAFL BytecodePluginMutator workers rendering JMESPath JSON via libjmespath_gen.so
  [
    { id: :"gen-main",  fuzzer: "fuzz.jmespath_data.fast", role: nil, schedule: "explore", only: "1", color: "#60a5fa" },
    { id: :"gen-fast",  fuzzer: "fuzz.jmespath_data.fast", role: nil, schedule: "fast",    only: "1", color: "#93c5fd" },
    { id: :"gen-havoc", fuzzer: "fuzz.jmespath_data.fast", role: nil, schedule: "coe",     only: "0", color: "#bfdbfe" },
    { id: :"gen-ijon",  fuzzer: "fuzz.jmespath_data.ijon", role: nil, schedule: "explore", only: "1", color: "#f59e0b" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      schedule w[:schedule]
      seeds from: :corpus_jmespath_raw, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict "dict/json.dict"
      gen_plugin "libjmespath_gen.so"
      max_input_size max_json_input
      mem_limit :none
      env(**raw_env, AFL_CUSTOM_MUTATOR_ONLY: w[:only])
      color w[:color]
    end
  end

  # 12 raw-JSON workers (mutating LLMP-synced JSONs + curated raw seeds)
  [
    { id: :"raw-main",   fuzzer: "fuzz.jmespath_data.fast", role: :main, cmplog: "fuzz.jmespath_data.cmplog", schedule: "explore", afl_flags: [],          color: "#38bdf8" },
    { id: :"raw-fast-1", fuzzer: "fuzz.jmespath_data.fast", role: nil,   cmplog: nil,                         schedule: "fast",    afl_flags: [],          color: "#7dd3fc" },
    { id: :"raw-fast-2", fuzzer: "fuzz.jmespath_data.fast", role: nil,   cmplog: nil,                         schedule: "coe",     afl_flags: [],          color: "#bae6fd" },
    { id: :"raw-fast-3", fuzzer: "fuzz.jmespath_data.fast", role: nil,   cmplog: nil,                         schedule: "lin",     afl_flags: [],          color: "#0ea5e9" },
    { id: :"raw-fast-4", fuzzer: "fuzz.jmespath_data.fast", role: nil,   cmplog: nil,                         schedule: "quad",    afl_flags: [],          color: "#0284c7" },
    { id: :"raw-havoc1", fuzzer: "fuzz.jmespath_data.fast", role: nil,   cmplog: nil,                         schedule: "rare",    afl_flags: ["-L", "0"], color: "#0369a1" },
    { id: :"raw-havoc2", fuzzer: "fuzz.jmespath_data.fast", role: nil,   cmplog: nil,                         schedule: "explore", afl_flags: ["-L", "0"], color: "#075985" },
    { id: :"raw-ijon-1", fuzzer: "fuzz.jmespath_data.ijon", role: nil,   cmplog: nil,                         schedule: "explore", afl_flags: [],          color: "#fbbf24" },
    { id: :"raw-ijon-2", fuzzer: "fuzz.jmespath_data.ijon", role: nil,   cmplog: nil,                         schedule: "fast",    afl_flags: [],          color: "#f59e0b" },
    { id: :"raw-ijon-3", fuzzer: "fuzz.jmespath_data.ijon", role: nil,   cmplog: nil,                         schedule: "coe",     afl_flags: [],          color: "#d97706" },
    { id: :"raw-ijon-4", fuzzer: "fuzz.jmespath_data.ijon", role: nil,   cmplog: nil,                         schedule: "lin",     afl_flags: ["-L", "0"], color: "#b45309" },
    { id: :"raw-ijon-5", fuzzer: "fuzz.jmespath_data.ijon", role: nil,   cmplog: nil,                         schedule: "quad",    afl_flags: ["-L", "0"], color: "#f97316" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_jmespath_raw, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict "dict/json.dict"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**raw_env)
      color w[:color]
    end
  end
end
