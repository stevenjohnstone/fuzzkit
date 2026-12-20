#!/usr/bin/env ruby
# frozen_string_literal: true

# Rack::QueryParser Fuzzing Campaign (`rack_query`):
#   Fuzzes `rack/rack` (`lib/rack/query_parser.rb`, `lib/rack/utils.rb`) with
#   Prism AST edge instrumentation, CmpLog, IJON, unhandled-exception oracle
#   (only `Rack::BadRequest` allowed), depth-limit enforcement, and
#   `build_nested_query` round-trip checks.
#
# Usage:
#   ./campaigns/rack_query.rb validate
#   ./campaigns/rack_query.rb build
#   ./campaigns/rack_query.rb run
#   ./campaigns/rack_query.rb report

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_RUBY_REF = "b43c5d7f6e19f52c918d2f6c554b38061cb005e8"
RACK_DEFAULT_REPO = "https://github.com/rack/rack.git"
RACK_DEFAULT_REF = "9ea4721aa55ca62e02f2083ffa1e3a1a2cea730e"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ruby_dir = non_empty_env.call("RUBY_DIR")
rack_dir = non_empty_env.call("RACK_DIR") || "tmp/gems/rack"
max_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "2048")
base_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_input.to_s,
  FUZZ_RACK_QUERY_CHECK_ROUNDTRIP: non_empty_env.call("FUZZ_RACK_QUERY_CHECK_ROUNDTRIP") || "1",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30",
  AFL_FRAMESHIFT_DISABLE: non_empty_env.call("AFL_FRAMESHIFT_DISABLE") || "1"
}

RACK_QUERY_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  harness: "harnesses/rack_query/harness.rb",
  with_ext: %w[stringio strscan],
  instrument_ruby: [
    "#{rack_dir}/lib"
  ],
  gem_dirs: [rack_dir]
}.freeze

RubyFuzzer.campaign "rack_query" do
  workspace "tmp/fuzz-rack-query", build_dir: "tmp/fuzz-rack-query/build"
  defaults max_input_size: max_input
  after_run { report }

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  gem_source :rack,
             repo: non_empty_env.call("RACK_REPO") || RACK_DEFAULT_REPO,
             ref: non_empty_env.call("RACK_REF") || RACK_DEFAULT_REF,
             check: "lib/rack/query_parser.rb",
             dir: rack_dir

  corpus_generator :corpus_rack_query,
                   source: :cruby,
                   script: "harnesses/rack_query/gen_seeds.rb",
                   dir: "corpus-rack-query",
                   max_input_size: max_input

  fuzzer "fuzz.rack_query.fast",   **RACK_QUERY_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [], afl: :pcguard
  fuzzer "fuzz.rack_query.cmplog", **RACK_QUERY_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [], afl: :cmplog
  fuzzer "fuzz.rack_query.ijon",   **RACK_QUERY_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true

  # 16-worker high-throughput fleet (fast + cmplog + ijon)
  [
    { id: :"qp-main",   fuzzer: "fuzz.rack_query.fast", role: :main, cmplog: "fuzz.rack_query.cmplog", schedule: "explore", afl_flags: [],          color: "#60a5fa" },
    { id: :"qp-fast-1", fuzzer: "fuzz.rack_query.fast", role: nil,   cmplog: nil,                      schedule: "fast",    afl_flags: [],          color: "#93c5fd" },
    { id: :"qp-fast-2", fuzzer: "fuzz.rack_query.fast", role: nil,   cmplog: nil,                      schedule: "coe",     afl_flags: [],          color: "#bfdbfe" },
    { id: :"qp-fast-3", fuzzer: "fuzz.rack_query.fast", role: nil,   cmplog: nil,                      schedule: "lin",     afl_flags: [],          color: "#3b82f6" },
    { id: :"qp-fast-4", fuzzer: "fuzz.rack_query.fast", role: nil,   cmplog: nil,                      schedule: "quad",    afl_flags: [],          color: "#2563eb" },
    { id: :"qp-fast-5", fuzzer: "fuzz.rack_query.fast", role: nil,   cmplog: nil,                      schedule: "rare",    afl_flags: [],          color: "#1d4ed8" },
    { id: :"qp-havoc1", fuzzer: "fuzz.rack_query.fast", role: nil,   cmplog: nil,                      schedule: "explore", afl_flags: ["-L", "0"], color: "#38bdf8" },
    { id: :"qp-havoc2", fuzzer: "fuzz.rack_query.fast", role: nil,   cmplog: nil,                      schedule: "fast",    afl_flags: ["-L", "0"], color: "#0ea5e9" },
    { id: :"qp-ijon-1", fuzzer: "fuzz.rack_query.ijon", role: nil,   cmplog: nil,                      schedule: "explore", afl_flags: [],          color: "#f59e0b" },
    { id: :"qp-ijon-2", fuzzer: "fuzz.rack_query.ijon", role: nil,   cmplog: nil,                      schedule: "fast",    afl_flags: [],          color: "#fbbf24" },
    { id: :"qp-ijon-3", fuzzer: "fuzz.rack_query.ijon", role: nil,   cmplog: nil,                      schedule: "coe",     afl_flags: [],          color: "#fcd34d" },
    { id: :"qp-ijon-4", fuzzer: "fuzz.rack_query.ijon", role: nil,   cmplog: nil,                      schedule: "lin",     afl_flags: [],          color: "#d97706" },
    { id: :"qp-ijon-5", fuzzer: "fuzz.rack_query.ijon", role: nil,   cmplog: nil,                      schedule: "quad",    afl_flags: [],          color: "#b45309" },
    { id: :"qp-ijon-6", fuzzer: "fuzz.rack_query.ijon", role: nil,   cmplog: nil,                      schedule: "rare",    afl_flags: [],          color: "#fb923c" },
    { id: :"qp-ijon-7", fuzzer: "fuzz.rack_query.ijon", role: nil,   cmplog: nil,                      schedule: "explore", afl_flags: ["-L", "0"], color: "#f97316" },
    { id: :"qp-ijon-8", fuzzer: "fuzz.rack_query.ijon", role: nil,   cmplog: nil,                      schedule: "fast",    afl_flags: ["-L", "0"], color: "#ea580c" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_rack_query, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict "dict/rack_query.dict"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**base_env)
      color w[:color]
    end
  end
end
