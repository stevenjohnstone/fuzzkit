#!/usr/bin/env ruby
# frozen_string_literal: true

# Loofah + rails-html-sanitizer + Crass HTML/CSS mXSS Fuzzing Campaign (`loofah`):
#   Fuzzes `flavorjones/loofah`, `rails/rails-html-sanitizer`, and `rgrove/crass`
#   (backed by `sparklemotion/nokogiri` HTML4/libxml2 & HTML5/libgumbo) with:
#     - Browser-realistic HTML5 double round-trip allowlist-inversion mXSS oracle
#     - HTML4-sanitize -> HTML5-reparse mXSS differential checks
#     - <noscript> scripting-enabled breakout check & CSS injection oracle
#     - Unhandled-exception oracle & 50ms ReDoS time budget
#
# Usage:
#   ./campaigns/loofah.rb validate
#   ./campaigns/loofah.rb build
#   ./campaigns/loofah.rb run
#   ./campaigns/loofah.rb report

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_RUBY_REF = "b43c5d7f6e19f52c918d2f6c554b38061cb005e8"
LOOFAH_DEFAULT_REPO = "https://github.com/flavorjones/loofah.git"
LOOFAH_DEFAULT_REF = "68e4c491b8fbc3cb51763dc43815f1e032535620"
RAILS_SANITIZER_DEFAULT_REPO = "https://github.com/rails/rails-html-sanitizer.git"
RAILS_SANITIZER_DEFAULT_REF = "051f680fa7c4591bf6864b5ebb887b0280601900"
CRASS_DEFAULT_REPO = "https://github.com/rgrove/crass.git"
CRASS_DEFAULT_REF = "18d9473c8e0180da71380c9556c1c9d049521993"
NOKOGIRI_DEFAULT_REPO = "https://github.com/sparklemotion/nokogiri.git"
NOKOGIRI_DEFAULT_REF = "c40984af6355a1fbb95b4a6825d2d347c99d06d1"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ruby_dir = non_empty_env.call("RUBY_DIR")
loofah_dir = non_empty_env.call("LOOFAH_DIR") || "tmp/gems/loofah"
rails_san_dir = non_empty_env.call("RAILS_SANITIZER_DIR") || "tmp/gems/rails-html-sanitizer"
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

LOOFAH_COMMON_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  harness: "harnesses/loofah/harness.rb",
  with_ext: %w[stringio strscan],
  instrument_ruby: [
    "#{loofah_dir}/lib",
    "#{rails_san_dir}/lib",
    "#{crass_dir}/lib"
  ],
  gem_dirs: [loofah_dir, rails_san_dir, crass_dir, nokogiri_dir]
}.freeze

RubyFuzzer.campaign "loofah" do
  workspace "tmp/fuzz-loofah", build_dir: "tmp/fuzz-loofah/build"
  defaults max_input_size: max_input
  after_run { report }

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  gem_source :loofah,
             repo: non_empty_env.call("LOOFAH_REPO") || LOOFAH_DEFAULT_REPO,
             ref: non_empty_env.call("LOOFAH_REF") || LOOFAH_DEFAULT_REF,
             check: "lib/loofah.rb",
             dir: loofah_dir

  gem_source :rails_html_sanitizer,
             repo: non_empty_env.call("RAILS_SANITIZER_REPO") || RAILS_SANITIZER_DEFAULT_REPO,
             ref: non_empty_env.call("RAILS_SANITIZER_REF") || RAILS_SANITIZER_DEFAULT_REF,
             check: "lib/rails-html-sanitizer.rb",
             dir: rails_san_dir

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

  corpus_generator :corpus_loofah,
                   source: :cruby,
                   script: "harnesses/loofah/gen_seeds.rb",
                   dir: "corpus-loofah",
                   max_input_size: max_input

  fuzzer "fuzz.loofah.fast",   **LOOFAH_COMMON_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [], afl: :pcguard
  fuzzer "fuzz.loofah.cmplog", **LOOFAH_COMMON_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [], afl: :cmplog
  fuzzer "fuzz.loofah.ijon",   **LOOFAH_COMMON_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true

  [
    { id: :"loofah-main",   fuzzer: "fuzz.loofah.fast", role: :main, cmplog: "fuzz.loofah.cmplog", schedule: "explore", afl_flags: [],          color: "#60a5fa" },
    { id: :"loofah-fast-1", fuzzer: "fuzz.loofah.fast", role: nil,   cmplog: nil,                  schedule: "fast",    afl_flags: [],          color: "#93c5fd" },
    { id: :"loofah-fast-2", fuzzer: "fuzz.loofah.fast", role: nil,   cmplog: nil,                  schedule: "coe",     afl_flags: [],          color: "#bfdbfe" },
    { id: :"loofah-fast-3", fuzzer: "fuzz.loofah.fast", role: nil,   cmplog: nil,                  schedule: "lin",     afl_flags: [],          color: "#3b82f6" },
    { id: :"loofah-fast-4", fuzzer: "fuzz.loofah.fast", role: nil,   cmplog: nil,                  schedule: "quad",    afl_flags: [],          color: "#2563eb" },
    { id: :"loofah-havoc1", fuzzer: "fuzz.loofah.fast", role: nil,   cmplog: nil,                  schedule: "explore", afl_flags: ["-L", "0"], color: "#38bdf8" },
    { id: :"loofah-ijon-1", fuzzer: "fuzz.loofah.ijon", role: nil,   cmplog: nil,                  schedule: "explore", afl_flags: [],          color: "#f59e0b" },
    { id: :"loofah-ijon-2", fuzzer: "fuzz.loofah.ijon", role: nil,   cmplog: nil,                  schedule: "fast",    afl_flags: [],          color: "#fbbf24" },
    { id: :"loofah-ijon-3", fuzzer: "fuzz.loofah.ijon", role: nil,   cmplog: nil,                  schedule: "rare",    afl_flags: ["-L", "0"], color: "#f97316" },
    { id: :"loofah-ijon-4", fuzzer: "fuzz.loofah.ijon", role: nil,   cmplog: nil,                  schedule: "coe",     afl_flags: [],          color: "#ea580c" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_loofah, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict "dict/loofah.dict"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**base_env)
      color w[:color]
    end
  end
end
