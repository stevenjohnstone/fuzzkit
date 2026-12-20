#!/usr/bin/env ruby
# frozen_string_literal: true

# Ruby XML Parser Star-Topology Differential & Memory-Safety Campaign (`xml`):
#   Fuzzes `ohler55/ox` (C ext), `sparklemotion/nokogiri` (`libxml2`), and
#   `ruby/rexml` (pure Ruby) against the neutral `libexpat` C oracle
#   (`oracles/expat`) with AFL++ C+Ruby coverage, ASan/UBSan, `VM_CHECK_MODE`,
#   CmpLog, IJON, and round-trip XML DOM differential checking.
#
# Usage:
#   ./campaigns/xml.rb validate
#   ./campaigns/xml.rb build
#   ./campaigns/xml.rb run
#   ./campaigns/xml.rb report

require "fileutils"

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_RUBY_REF = "b43c5d7f6e19f52c918d2f6c554b38061cb005e8"
OX_REPO = "https://github.com/ohler55/ox.git"
OX_REF = "bfebbd1cc711ff9a8367a57e6d66908a07e9e52f"
NOKOGIRI_REPO = "https://github.com/sparklemotion/nokogiri.git"
NOKOGIRI_REF = "c40984af6355a1fbb95b4a6825d2d347c99d06d1"
REXML_REPO = "https://github.com/ruby/rexml.git"
REXML_REF = "4b5a7f15534cf19596f787b33606f116052a4203"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ruby_dir = non_empty_env.call("RUBY_DIR")
max_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "4096")
base_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_input.to_s,
  FUZZ_OX_CHECK_DIFF: non_empty_env.call("FUZZ_OX_CHECK_DIFF") || "1",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30",
  AFL_FRAMESHIFT_DISABLE: non_empty_env.call("AFL_FRAMESHIFT_DISABLE") || "1"
}

OX_COMMON_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  harness: "harnesses/ox/harness.rb",
  with_ext: %w[stringio strscan],
  instrument_ruby: [
    "tmp/gems/ox/lib/ox.rb",
    "tmp/gems/ox/lib/ox:ox",
    "tmp/gems/rexml/lib/rexml:rexml:parsers/baseparser.rb,parsers/treeparser.rb,document.rb,element.rb,entity.rb,doctype.rb,text.rb,attlistdecl.rb"
  ],
  gem_dirs: [
    "tmp/gems/ox",
    "tmp/gems/nokogiri",
    "tmp/gems/rexml",
    "oracles/expat"
  ]
}.freeze

RubyFuzzer.campaign "xml" do
  workspace "tmp/fuzz-xml", build_dir: "tmp/fuzz-xml/build"
  defaults max_input_size: max_input
  after_run { report }

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  gem_source :ox,       repo: OX_REPO,       ref: OX_REF,       check: "ext/ox"
  gem_source :nokogiri, repo: NOKOGIRI_REPO, ref: NOKOGIRI_REF, check: "ext/nokogiri"
  gem_source :rexml,    repo: REXML_REPO,    ref: REXML_REF,    check: "lib/rexml"

  corpus_generator :corpus_ox,
                   source: :cruby,
                   script: "harnesses/ox/gen_seeds.rb",
                   dir: "corpus-ox",
                   max_input_size: max_input

  fuzzer "fuzz.ox.fast",   **OX_COMMON_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.ox.cmplog", **OX_COMMON_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [],             afl: :cmplog
  fuzzer "fuzz.ox.ijon",   **OX_COMMON_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.ox.ubsan",  **OX_COMMON_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: [:ubsan],       afl: :pcguard
  fuzzer "fuzz.ox.asan",   **OX_COMMON_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: %i[asan ubsan], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true

  # 16-worker mixed fleet (heavy ASan/UBSan weighting for C memory-safety + XML diff hunting)
  [
    { id: :"ox-main",    fuzzer: "fuzz.ox.fast",  role: :main, cmplog: "fuzz.ox.cmplog", schedule: "explore", afl_flags: [],          color: "#60a5fa" },
    { id: :"ox-fast-1",  fuzzer: "fuzz.ox.fast",  role: nil,   cmplog: nil,              schedule: "fast",    afl_flags: [],          color: "#93c5fd" },
    { id: :"ox-havoc",   fuzzer: "fuzz.ox.fast",  role: nil,   cmplog: nil,              schedule: "coe",     afl_flags: ["-L", "0"], color: "#bfdbfe" },
    { id: :"ox-ijon-1",  fuzzer: "fuzz.ox.ijon",  role: nil,   cmplog: nil,              schedule: "explore", afl_flags: [],          color: "#a78bfa" },
    { id: :"ox-ijon-2",  fuzzer: "fuzz.ox.ijon",  role: nil,   cmplog: nil,              schedule: "fast",    afl_flags: [],          color: "#c4b5fd" },
    { id: :"ox-ijon-3",  fuzzer: "fuzz.ox.ijon",  role: nil,   cmplog: nil,              schedule: "coe",     afl_flags: [],          color: "#8b5cf6" },
    { id: :"ox-ubsan-1", fuzzer: "fuzz.ox.ubsan", role: nil,   cmplog: nil,              schedule: "explore", afl_flags: [],          color: "#f59e0b" },
    { id: :"ox-ubsan-2", fuzzer: "fuzz.ox.ubsan", role: nil,   cmplog: nil,              schedule: "fast",    afl_flags: [],          color: "#fbbf24" },
    { id: :"ox-ubsan-3", fuzzer: "fuzz.ox.ubsan", role: nil,   cmplog: nil,              schedule: "coe",     afl_flags: [],          color: "#fcd34d" },
    { id: :"ox-ubsan-4", fuzzer: "fuzz.ox.ubsan", role: nil,   cmplog: nil,              schedule: "rare",    afl_flags: [],          color: "#d97706" },
    { id: :"ox-asan-1",  fuzzer: "fuzz.ox.asan",  role: nil,   cmplog: nil,              schedule: "explore", afl_flags: [],          color: "#f87171" },
    { id: :"ox-asan-2",  fuzzer: "fuzz.ox.asan",  role: nil,   cmplog: nil,              schedule: "fast",    afl_flags: [],          color: "#fca5a5" },
    { id: :"ox-asan-3",  fuzzer: "fuzz.ox.asan",  role: nil,   cmplog: nil,              schedule: "coe",     afl_flags: [],          color: "#ef4444" },
    { id: :"ox-asan-4",  fuzzer: "fuzz.ox.asan",  role: nil,   cmplog: nil,              schedule: "rare",    afl_flags: [],          color: "#dc2626" },
    { id: :"ox-asan-5",  fuzzer: "fuzz.ox.asan",  role: nil,   cmplog: nil,              schedule: "quad",    afl_flags: [],          color: "#b91c1c" },
    { id: :"ox-asan-6",  fuzzer: "fuzz.ox.asan",  role: nil,   cmplog: nil,              schedule: "lin",     afl_flags: [],          color: "#991b1b" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_ox, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict "dict/ox.dict"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**base_env)
      color w[:color]
    end
  end
end
