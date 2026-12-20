#!/usr/bin/env ruby
# frozen_string_literal: true

# Hybrid Structure-Aware + Raw-Byte Untrusted-JSON JMESPath Campaign (`jmespath_hybrid`):
#   Fuzzes `jmespath/jmespath.rb` under its real threat model (trusted JMESPath
#   expressions — scraped from `aws/aws-sdk-ruby` waiters + all 26 JMESPath
#   built-in functions — evaluated against fuzzer-mutated untrusted JSON):
#     1. `gen` (4 workers): `jmespath_gen` bytecode-VM workers synthesizing rich
#        JSON documents via `JsonGen` with FrameShift ON.
#     2. `gen-bridge` (1 bridge worker): continuously materializes & deduplicates
#        newly discovered `(expr_idx, flags, json)` inputs into `gen-exported/`.
#     3. `afl` (12 workers): raw-JSON workers ingesting exported JSONs via `-F`
#        foreign sync and mutating them at the raw byte level with
#        `AFL_FRAMESHIFT_DISABLE=1`.
#
# Usage:
#   ./campaigns/jmespath_hybrid.rb validate
#   ./campaigns/jmespath_hybrid.rb build
#   ./campaigns/jmespath_hybrid.rb run
#   ./campaigns/jmespath_hybrid.rb report

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_RUBY_REF = "b43c5d7f6e19f52c918d2f6c554b38061cb005e8"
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
max_gen_input = Integer(non_empty_env.call("FUZZ_GEN_MAX_INPUT_SIZE") || "512")
max_json_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "4096")

gen_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_NO_AUTODICT: non_empty_env.call("FUZZ_RUBY_NO_AUTODICT") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_gen_input.to_s,
  FUZZ_JMESPATH_CHECK_OPT_DIFF: non_empty_env.call("FUZZ_JMESPATH_CHECK_OPT_DIFF") || "1",
  FUZZ_JMESPATH_CHECK_CACHE_DIFF: non_empty_env.call("FUZZ_JMESPATH_CHECK_CACHE_DIFF") || "1",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30"
}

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

JMESPATH_GEN_OPTS = JMESPATH_BASE_OPTS.merge(
  harness: "harnesses/jmespath_gen/harness.rb",
  input_formatter: "harnesses/jmespath_gen/input_formatter.rb",
  instrument_ruby: [
    "harnesses/json_gen/json_gen.rb",
    "harnesses/jmespath_data/trusted_expressions.rb",
    "harnesses/jmespath_data/harness.rb:jmespath_data",
    "#{jmespath_dir}/lib"
  ]
).freeze

RubyFuzzer.campaign "jmespath_hybrid" do
  workspace "tmp/fuzz-jmespath-hybrid", build_dir: "tmp/fuzz-jmespath-hybrid/build"
  defaults max_input_size: max_json_input
  after_run { report }

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  gem_source :jmespath,
             repo: non_empty_env.call("JMESPATH_REPO") || JMESPATH_DEFAULT_REPO,
             ref: non_empty_env.call("JMESPATH_REF") || JMESPATH_DEFAULT_REF,
             check: "lib/jmespath.rb",
             dir: jmespath_dir

  gem_source :json,
             repo: non_empty_env.call("JSON_REPO") || JSON_DEFAULT_REPO,
             ref: non_empty_env.call("JSON_REF") || JSON_DEFAULT_REF,
             check: "ext/json/ext/parser"

  corpus_generator :corpus_jmespath_gen,
                   source: :cruby,
                   script: "harnesses/jmespath_gen/gen_seeds.rb",
                   dir: "corpus-jmespath-gen",
                   max_input_size: max_gen_input

  corpus_generator :corpus_jmespath_raw,
                   source: :cruby,
                   script: "harnesses/jmespath_data/gen_seeds.rb",
                   dir: "corpus-jmespath-raw",
                   max_input_size: max_json_input

  fuzzer "fuzz.jmespath_data.fast",   **JMESPATH_RAW_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [], afl: :pcguard
  fuzzer "fuzz.jmespath_data.cmplog", **JMESPATH_RAW_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [], afl: :cmplog
  fuzzer "fuzz.jmespath_data.ijon",   **JMESPATH_RAW_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [], afl: :pcguard

  fuzzer "fuzz.jmespath_gen.fast",    **JMESPATH_GEN_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [], afl: :pcguard
  fuzzer "fuzz.jmespath_gen.cmplog",  **JMESPATH_GEN_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [], afl: :cmplog
  fuzzer "fuzz.jmespath_gen.ijon",    **JMESPATH_GEN_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [], afl: :pcguard

  sync_group "gen", dir: "afl-gen"
  sync_group "afl", dir: "afl", primary: true

  bridge :jmespath_gen_bridge,
         from: "gen",
         generator: "harnesses/json_gen/json_gen.rb",
         source: :cruby,
         fuzzer: "fuzz.jmespath_gen.fast",
         seeds_dir: "tmp/fuzz-jmespath-hybrid/gen-exported",
         worker_id: :"gen-bridge",
         max_input_size: max_json_input,
         prefix: "jmes",
         color: "#c084fc"

  # 4 bytecode JSON generator workers (FrameShift ON)
  [
    { id: :"gen-main",  fuzzer: "fuzz.jmespath_gen.fast", role: :main, cmplog: "fuzz.jmespath_gen.cmplog", schedule: "explore", afl_flags: [],          color: "#60a5fa" },
    { id: :"gen-fast",  fuzzer: "fuzz.jmespath_gen.fast", role: nil,   cmplog: nil,                        schedule: "fast",    afl_flags: [],          color: "#93c5fd" },
    { id: :"gen-havoc", fuzzer: "fuzz.jmespath_gen.fast", role: nil,   cmplog: nil,                        schedule: "coe",     afl_flags: ["-L", "0"], color: "#bfdbfe" },
    { id: :"gen-ijon",  fuzzer: "fuzz.jmespath_gen.ijon", role: nil,   cmplog: nil,                        schedule: "explore", afl_flags: [],          color: "#f59e0b" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "gen", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_jmespath_gen, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict :none
      max_input_size max_gen_input
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**gen_env)
      color w[:color]
    end
  end

  # 12 raw-JSON workers (FrameShift OFF, main ingests exported JSONs via -F)
  [
    { id: :"raw-main",   fuzzer: "fuzz.jmespath_data.fast", role: :main, cmplog: "fuzz.jmespath_data.cmplog", foreign: true,  schedule: "explore", afl_flags: [],          color: "#38bdf8" },
    { id: :"raw-fast-1", fuzzer: "fuzz.jmespath_data.fast", role: nil,   cmplog: nil,                         foreign: false, schedule: "fast",    afl_flags: [],          color: "#7dd3fc" },
    { id: :"raw-fast-2", fuzzer: "fuzz.jmespath_data.fast", role: nil,   cmplog: nil,                         foreign: false, schedule: "coe",     afl_flags: [],          color: "#bae6fd" },
    { id: :"raw-fast-3", fuzzer: "fuzz.jmespath_data.fast", role: nil,   cmplog: nil,                         foreign: false, schedule: "lin",     afl_flags: [],          color: "#0ea5e9" },
    { id: :"raw-fast-4", fuzzer: "fuzz.jmespath_data.fast", role: nil,   cmplog: nil,                         foreign: false, schedule: "quad",    afl_flags: [],          color: "#0284c7" },
    { id: :"raw-havoc1", fuzzer: "fuzz.jmespath_data.fast", role: nil,   cmplog: nil,                         foreign: false, schedule: "rare",    afl_flags: ["-L", "0"], color: "#0369a1" },
    { id: :"raw-havoc2", fuzzer: "fuzz.jmespath_data.fast", role: nil,   cmplog: nil,                         foreign: false, schedule: "explore", afl_flags: ["-L", "0"], color: "#075985" },
    { id: :"raw-ijon-1", fuzzer: "fuzz.jmespath_data.ijon", role: nil,   cmplog: nil,                         foreign: false, schedule: "explore", afl_flags: [],          color: "#fbbf24" },
    { id: :"raw-ijon-2", fuzzer: "fuzz.jmespath_data.ijon", role: nil,   cmplog: nil,                         foreign: false, schedule: "fast",    afl_flags: [],          color: "#f59e0b" },
    { id: :"raw-ijon-3", fuzzer: "fuzz.jmespath_data.ijon", role: nil,   cmplog: nil,                         foreign: false, schedule: "coe",     afl_flags: [],          color: "#d97706" },
    { id: :"raw-ijon-4", fuzzer: "fuzz.jmespath_data.ijon", role: nil,   cmplog: nil,                         foreign: false, schedule: "lin",     afl_flags: ["-L", "0"], color: "#b45309" },
    { id: :"raw-ijon-5", fuzzer: "fuzz.jmespath_data.ijon", role: nil,   cmplog: nil,                         foreign: false, schedule: "quad",    afl_flags: ["-L", "0"], color: "#f97316" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_jmespath_raw, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict "dict/json.dict"
      foreign_sync :jmespath_gen_bridge if w[:foreign]
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**raw_env)
      color w[:color]
    end
  end
end
