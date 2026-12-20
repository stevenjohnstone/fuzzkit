#!/usr/bin/env ruby
# frozen_string_literal: true

# Sanitize + Crass HTML/CSS mXSS Fuzzing Campaign (`sanitize`):
#   Fuzzes `rgrove/sanitize` (`7.0.4`) and `rgrove/crass` (backed by
#   `sparklemotion/nokogiri` HTML5/libgumbo & HTML4/libxml2) with:
#     - Browser-realistic HTML5 double round-trip allowlist-inversion mXSS oracle
#     - Context-sensitive re-parse (`<table>`, `<noscript>`, `<template>`, HTML4)
#     - `Sanitize::CSS.properties` / `.stylesheet` recursive Crass token-fusing oracle
#     - `<style>` & `<noscript>` breakout checks + `srcset` URI protocol checks
#     - Unhandled-exception oracle & 50ms ReDoS time budget
#
# Usage:
#   ./campaigns/sanitize.rb validate
#   ./campaigns/sanitize.rb build
#   ./campaigns/sanitize.rb run --detach
#   ./campaigns/sanitize.rb report

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_RUBY_REF = "b43c5d7f6e19f52c918d2f6c554b38061cb005e8"
SANITIZE_DEFAULT_REPO = "https://github.com/rgrove/sanitize.git"
SANITIZE_DEFAULT_REF = "7ad92b24bef767f68be5b1b064a78064b8533318"
CRASS_DEFAULT_REPO = "https://github.com/rgrove/crass.git"
CRASS_DEFAULT_REF = "18d9473c8e0180da71380c9556c1c9d049521993"
NOKOGIRI_DEFAULT_REPO = "https://github.com/sparklemotion/nokogiri.git"
NOKOGIRI_DEFAULT_REF = "c40984af6355a1fbb95b4a6825d2d347c99d06d1"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ruby_dir = non_empty_env.call("RUBY_DIR")
sanitize_dir = non_empty_env.call("SANITIZE_DIR") || "tmp/gems/sanitize"
crass_dir = non_empty_env.call("CRASS_DIR") || "tmp/gems/crass"
nokogiri_dir = non_empty_env.call("NOKOGIRI_DIR") || "tmp/gems/nokogiri"
max_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "4096")

base_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_input.to_s,
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30",
  AFL_FRAMESHIFT_DISABLE: non_empty_env.call("AFL_FRAMESHIFT_DISABLE") || "1"
}

SANITIZE_COMMON_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  harness: "harnesses/sanitize/harness.rb",
  with_ext: %w[stringio strscan],
  instrument_ruby: [
    "#{sanitize_dir}/lib",
    "#{crass_dir}/lib"
  ],
  gem_dirs: [sanitize_dir, crass_dir, nokogiri_dir]
}.freeze

RubyFuzzer.campaign "sanitize" do
  workspace "tmp/fuzz-sanitize", build_dir: "tmp/fuzz-sanitize/build"
  defaults max_input_size: max_input
  after_run { report }

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  gem_source :sanitize,
             repo: non_empty_env.call("SANITIZE_REPO") || SANITIZE_DEFAULT_REPO,
             ref: non_empty_env.call("SANITIZE_REF") || SANITIZE_DEFAULT_REF,
             check: "lib/sanitize.rb",
             dir: sanitize_dir

  gem_source :crass,
             repo: non_empty_env.call("CRASS_REPO") || CRASS_DEFAULT_REPO,
             ref: non_empty_env.call("CRASS_REF") || CRASS_DEFAULT_REF,
             check: "lib/crass.rb",
             dir: crass_dir

  gem_source :nokogiri,
             repo: non_empty_env.call("NOKOGIRI_REPO") || NOKOGIRI_DEFAULT_REPO,
             ref: non_empty_env.call("NOKOGIRI_REF") || NOKOGIRI_DEFAULT_REF,
             check: "lib/nokogiri.rb",
             dir: nokogiri_dir

  corpus_generator :corpus_sanitize,
                   source: :cruby,
                   script: "harnesses/sanitize/gen_seeds.rb",
                   dir: "corpus-sanitize",
                   max_input_size: max_input

  fuzzer "fuzz.sanitize.fast",   **SANITIZE_COMMON_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [], afl: :pcguard
  fuzzer "fuzz.sanitize.cmplog", **SANITIZE_COMMON_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [], afl: :cmplog
  fuzzer "fuzz.sanitize.ijon",   **SANITIZE_COMMON_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true

  [
    { id: :"san-main",   fuzzer: "fuzz.sanitize.fast", role: :main, cmplog: "fuzz.sanitize.cmplog", schedule: "explore", afl_flags: [],          color: "#60a5fa" },
    { id: :"san-fast-1", fuzzer: "fuzz.sanitize.fast", role: nil,   cmplog: nil,                    schedule: "fast",    afl_flags: [],          color: "#93c5fd" },
    { id: :"san-fast-2", fuzzer: "fuzz.sanitize.fast", role: nil,   cmplog: nil,                    schedule: "coe",     afl_flags: [],          color: "#bfdbfe" },
    { id: :"san-fast-3", fuzzer: "fuzz.sanitize.fast", role: nil,   cmplog: nil,                    schedule: "lin",     afl_flags: [],          color: "#3b82f6" },
    { id: :"san-fast-4", fuzzer: "fuzz.sanitize.fast", role: nil,   cmplog: nil,                    schedule: "quad",    afl_flags: [],          color: "#2563eb" },
    { id: :"san-havoc1", fuzzer: "fuzz.sanitize.fast", role: nil,   cmplog: nil,                    schedule: "explore", afl_flags: ["-L", "0"], color: "#38bdf8" },
    { id: :"san-havoc2", fuzzer: "fuzz.sanitize.fast", role: nil,   cmplog: nil,                    schedule: "rare",    afl_flags: ["-L", "0"], color: "#0ea5e9" },
    { id: :"san-ijon-1", fuzzer: "fuzz.sanitize.ijon", role: nil,   cmplog: nil,                    schedule: "explore", afl_flags: [],          color: "#f59e0b" },
    { id: :"san-ijon-2", fuzzer: "fuzz.sanitize.ijon", role: nil,   cmplog: nil,                    schedule: "fast",    afl_flags: [],          color: "#fbbf24" },
    { id: :"san-ijon-3", fuzzer: "fuzz.sanitize.ijon", role: nil,   cmplog: nil,                    schedule: "coe",     afl_flags: [],          color: "#d97706" },
    { id: :"san-ijon-4", fuzzer: "fuzz.sanitize.ijon", role: nil,   cmplog: nil,                    schedule: "rare",    afl_flags: ["-L", "0"], color: "#f97316" },
    { id: :"san-ijon-5", fuzzer: "fuzz.sanitize.ijon", role: nil,   cmplog: nil,                    schedule: "lin",     afl_flags: [],          color: "#ea580c" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_sanitize, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict "dict/loofah.dict"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**base_env)
      color w[:color]
    end
  end
end
