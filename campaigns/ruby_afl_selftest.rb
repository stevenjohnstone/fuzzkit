#!/usr/bin/env ruby
# frozen_string_literal: true

# Self-Test Obstacle Course Campaign (`ruby-afl-selftest`):
#   Validates `:ruby_afl` edge coverage, RedQueen/CmpLog, IJON maze solving,
#   and C+Ruby (`ext/zlib`) combined guidance against 5 calibrated obstacles.
#
# Usage:
#   ./campaigns/ruby_afl_selftest.rb validate
#   ./campaigns/ruby_afl_selftest.rb build
#   ./campaigns/ruby_afl_selftest.rb run

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_RUBY_REF = "b43c5d7f6e19f52c918d2f6c554b38061cb005e8"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ruby_dir = non_empty_env.call("RUBY_DIR")
max_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "256")
base_env = {
  FUZZ_RUBY_LOOP: "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_input.to_s,
  AFL_FAST_CAL: "1",
  AFL_SYNC_TIME: "5"
}

SELFTEST_COMMON = {
  shape: :ruby_afl,
  ruby: :cruby,
  harness: "harnesses/ruby_afl_selftest/harness.rb",
  with_ext: %w[zlib],
  instrument_ruby: []
}.freeze

RubyFuzzer.campaign "ruby-afl-selftest" do
  workspace "tmp/fuzz-ruby-afl-selftest", build_dir: "tmp/fuzz-ruby-afl-selftest/build"
  defaults max_input_size: max_input

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  corpus_generator :corpus_selftest,
                   source: :cruby,
                   script: "harnesses/ruby_afl_selftest/gen_seeds.rb",
                   dir: "corpus-selftest",
                   max_input_size: max_input

  fuzzer "fuzz.selftest.fast",   **SELFTEST_COMMON, ijon: false, cmp: false, sanitizers: [], afl: :pcguard
  fuzzer "fuzz.selftest.cmplog", **SELFTEST_COMMON, ijon: false, cmp: true,  sanitizers: [], afl: :cmplog
  fuzzer "fuzz.selftest.ijon",   **SELFTEST_COMMON, ijon: true,  cmp: true,  sanitizers: [], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true

  [
    { id: :"selftest-main",   fuzzer: "fuzz.selftest.fast", role: :main, cmplog: "fuzz.selftest.cmplog", schedule: "explore", color: "#60a5fa" },
    { id: :"selftest-ijon-1", fuzzer: "fuzz.selftest.ijon", role: nil,   cmplog: nil,                    schedule: "explore", color: "#f59e0b" },
    { id: :"selftest-ijon-2", fuzzer: "fuzz.selftest.ijon", role: nil,   cmplog: nil,                    schedule: "fast",    color: "#fbbf24" },
    { id: :"selftest-fast-1", fuzzer: "fuzz.selftest.fast", role: nil,   cmplog: nil,                    schedule: "fast",    color: "#93c5fd" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_selftest, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      mem_limit :none
      env(**base_env)
      color w[:color]
    end
  end
end
