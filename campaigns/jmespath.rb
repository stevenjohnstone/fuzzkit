#!/usr/bin/env ruby
# frozen_string_literal: true

# JMESPath (`jmespath/jmespath.rb`) Fuzzing Campaign (`jmespath`):
#   Fuzzes `jmespath/jmespath.rb` (lexer, Pratt parser, AST optimizer,
#   CachingParser, built-in functions, and evaluator) with Prism AST edge
#   instrumentation, CmpLog, IJON, unhandled-exception oracle,
#   `disable_visit_errors: true` invariant, and optimized/cached differentials.
#
# Usage:
#   ./campaigns/jmespath.rb validate
#   ./campaigns/jmespath.rb build
#   ./campaigns/jmespath.rb run
#   ./campaigns/jmespath.rb report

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
max_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "2048")
base_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_input.to_s,
  FUZZ_JMESPATH_CHECK_OPT_DIFF: non_empty_env.call("FUZZ_JMESPATH_CHECK_OPT_DIFF") || "1",
  FUZZ_JMESPATH_CHECK_CACHE_DIFF: non_empty_env.call("FUZZ_JMESPATH_CHECK_CACHE_DIFF") || "1",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30",
  AFL_FRAMESHIFT_DISABLE: non_empty_env.call("AFL_FRAMESHIFT_DISABLE") || "1"
}

JMESPATH_COMMON_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  harness: "harnesses/jmespath/harness.rb",
  with_ext: %w[stringio],
  instrument_ruby: [
    "#{jmespath_dir}/lib"
  ],
  gem_dirs: [jmespath_dir, "tmp/gems/json"]
}.freeze

RubyFuzzer.campaign "jmespath" do
  workspace "tmp/fuzz-jmespath", build_dir: "tmp/fuzz-jmespath/build"
  defaults max_input_size: max_input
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

  corpus_generator :corpus_jmespath,
                   source: :cruby,
                   script: "harnesses/jmespath/gen_seeds.rb",
                   dir: "corpus-jmespath",
                   max_input_size: max_input

  fuzzer "fuzz.jmespath.fast",   **JMESPATH_COMMON_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [], afl: :pcguard
  fuzzer "fuzz.jmespath.cmplog", **JMESPATH_COMMON_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [], afl: :cmplog
  fuzzer "fuzz.jmespath.ijon",   **JMESPATH_COMMON_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true

  # 16-worker high-throughput fleet (fast + cmplog + ijon)
  [
    { id: :"jmes-main",   fuzzer: "fuzz.jmespath.fast", role: :main, cmplog: "fuzz.jmespath.cmplog", schedule: "explore", afl_flags: [],          color: "#60a5fa" },
    { id: :"jmes-fast-1", fuzzer: "fuzz.jmespath.fast", role: nil,   cmplog: nil,                    schedule: "fast",    afl_flags: [],          color: "#93c5fd" },
    { id: :"jmes-fast-2", fuzzer: "fuzz.jmespath.fast", role: nil,   cmplog: nil,                    schedule: "coe",     afl_flags: [],          color: "#bfdbfe" },
    { id: :"jmes-fast-3", fuzzer: "fuzz.jmespath.fast", role: nil,   cmplog: nil,                    schedule: "lin",     afl_flags: [],          color: "#3b82f6" },
    { id: :"jmes-fast-4", fuzzer: "fuzz.jmespath.fast", role: nil,   cmplog: nil,                    schedule: "quad",    afl_flags: [],          color: "#2563eb" },
    { id: :"jmes-fast-5", fuzzer: "fuzz.jmespath.fast", role: nil,   cmplog: nil,                    schedule: "rare",    afl_flags: [],          color: "#1d4ed8" },
    { id: :"jmes-havoc1", fuzzer: "fuzz.jmespath.fast", role: nil,   cmplog: nil,                    schedule: "explore", afl_flags: ["-L", "0"], color: "#38bdf8" },
    { id: :"jmes-havoc2", fuzzer: "fuzz.jmespath.fast", role: nil,   cmplog: nil,                    schedule: "fast",    afl_flags: ["-L", "0"], color: "#0ea5e9" },
    { id: :"jmes-ijon-1", fuzzer: "fuzz.jmespath.ijon", role: nil,   cmplog: nil,                    schedule: "explore", afl_flags: [],          color: "#f59e0b" },
    { id: :"jmes-ijon-2", fuzzer: "fuzz.jmespath.ijon", role: nil,   cmplog: nil,                    schedule: "fast",    afl_flags: [],          color: "#fbbf24" },
    { id: :"jmes-ijon-3", fuzzer: "fuzz.jmespath.ijon", role: nil,   cmplog: nil,                    schedule: "coe",     afl_flags: [],          color: "#fcd34d" },
    { id: :"jmes-ijon-4", fuzzer: "fuzz.jmespath.ijon", role: nil,   cmplog: nil,                    schedule: "lin",     afl_flags: [],          color: "#d97706" },
    { id: :"jmes-ijon-5", fuzzer: "fuzz.jmespath.ijon", role: nil,   cmplog: nil,                    schedule: "quad",    afl_flags: [],          color: "#b45309" },
    { id: :"jmes-ijon-6", fuzzer: "fuzz.jmespath.ijon", role: nil,   cmplog: nil,                    schedule: "rare",    afl_flags: [],          color: "#fb923c" },
    { id: :"jmes-ijon-7", fuzzer: "fuzz.jmespath.ijon", role: nil,   cmplog: nil,                    schedule: "explore", afl_flags: ["-L", "0"], color: "#f97316" },
    { id: :"jmes-ijon-8", fuzzer: "fuzz.jmespath.ijon", role: nil,   cmplog: nil,                    schedule: "fast",    afl_flags: ["-L", "0"], color: "#ea580c" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_jmespath, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict "dict/jmespath.dict"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**base_env)
      color w[:color]
    end
  end
end
