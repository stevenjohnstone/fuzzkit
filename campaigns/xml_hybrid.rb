#!/usr/bin/env ruby
# frozen_string_literal: true

# Hybrid Structure-Aware + Raw-Byte Ruby XML Differential Campaign (`xml_hybrid`):
#   Runs two cooperating AFL++ sync groups in the same container, differential-
#   fuzzing `ohler55/ox`, `sparklemotion/nokogiri` (`libxml2`), and `ruby/rexml`
#   in a star topology against the neutral `libexpat` C oracle (`oracles/expat`):
#     1. `gen` (4 workers): bytecode-driven XML generator synthesizing balanced
#        XML documents (tags, namespaces, CDATA, entities, comments, PIs,
#        DOCTYPEs, and Ox `:limited` object tags) and exercising all parsers.
#     2. `gen-bridge` (1 bridge worker): continuously runs the generic
#        `bridge` exporter to materialize & deduplicate newly discovered XML
#        documents into `gen-exported/`.
#     3. `afl` (12 workers): raw-byte XML workers whose main worker continuously
#        ingests the exported XML documents via AFL++ `-F` foreign sync and
#        mutates them at the raw byte level under ASan/UBSan/IJON/CmpLog.
#
# Usage:
#   ./campaigns/xml_hybrid.rb validate
#   ./campaigns/xml_hybrid.rb build
#   ./campaigns/xml_hybrid.rb run
#   ./campaigns/xml_hybrid.rb report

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
max_gen_input = Integer(non_empty_env.call("FUZZ_GEN_MAX_INPUT_SIZE") || "512")
max_xml_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "4096")

gen_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_NO_AUTODICT: non_empty_env.call("FUZZ_RUBY_NO_AUTODICT") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_gen_input.to_s,
  FUZZ_OX_CHECK_DIFF: non_empty_env.call("FUZZ_OX_CHECK_DIFF") || "1",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30"
}

raw_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_xml_input.to_s,
  FUZZ_OX_CHECK_DIFF: non_empty_env.call("FUZZ_OX_CHECK_DIFF") || "1",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30",
  AFL_FRAMESHIFT_DISABLE: non_empty_env.call("AFL_FRAMESHIFT_DISABLE") || "1"
}

OX_BASE_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  with_ext: %w[stringio strscan],
  gem_dirs: [
    "tmp/gems/ox",
    "tmp/gems/nokogiri",
    "tmp/gems/rexml",
    "oracles/expat"
  ]
}.freeze

OX_GEN_OPTS = OX_BASE_OPTS.merge(
  harness: "harnesses/ox_gen/harness.rb",
  input_formatter: "harnesses/ox_gen/input_formatter.rb",
  instrument_ruby: [
    "harnesses/ox_gen/xml_gen.rb",
    "tmp/gems/ox/lib/ox.rb",
    "tmp/gems/ox/lib/ox:ox",
    "tmp/gems/rexml/lib/rexml:rexml:parsers/baseparser.rb,parsers/treeparser.rb,document.rb,element.rb,entity.rb,doctype.rb,text.rb,attlistdecl.rb"
  ]
).freeze

OX_RAW_OPTS = OX_BASE_OPTS.merge(
  harness: "harnesses/ox/harness.rb",
  instrument_ruby: [
    "tmp/gems/ox/lib/ox.rb",
    "tmp/gems/ox/lib/ox:ox",
    "tmp/gems/rexml/lib/rexml:rexml:parsers/baseparser.rb,parsers/treeparser.rb,document.rb,element.rb,entity.rb,doctype.rb,text.rb,attlistdecl.rb"
  ]
).freeze

RubyFuzzer.campaign "xml_hybrid" do
  workspace "tmp/fuzz-xml-hybrid", build_dir: "tmp/fuzz-xml-hybrid/build"
  defaults max_input_size: max_xml_input
  after_run { report }

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  gem_source :ox,       repo: OX_REPO,       ref: OX_REF,       check: "ext/ox"
  gem_source :nokogiri, repo: NOKOGIRI_REPO, ref: NOKOGIRI_REF, check: "ext/nokogiri"
  gem_source :rexml,    repo: REXML_REPO,    ref: REXML_REF,    check: "lib/rexml"

  corpus_generator :corpus_ox_gen,
                   source: :cruby,
                   script: "harnesses/ox_gen/gen_seeds.rb",
                   dir: "corpus-ox-gen",
                   max_input_size: max_gen_input

  corpus_generator :corpus_ox_raw,
                   source: :cruby,
                   script: "harnesses/ox/gen_seeds.rb",
                   dir: "corpus-ox-raw",
                   max_input_size: max_xml_input

  # Raw-byte XML fuzzers (listed first so report/coverage.rb selects the primary raw-XML harness)
  fuzzer "fuzz.ox.fast",   **OX_RAW_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.ox.cmplog", **OX_RAW_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [],             afl: :cmplog
  fuzzer "fuzz.ox.ijon",   **OX_RAW_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.ox.ubsan",  **OX_RAW_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: [:ubsan],       afl: :pcguard
  fuzzer "fuzz.ox.asan",   **OX_RAW_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: %i[asan ubsan], afl: :pcguard

  # Bytecode XML generator fuzzers
  fuzzer "fuzz.ox_gen.fast",   **OX_GEN_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.ox_gen.cmplog", **OX_GEN_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [],             afl: :cmplog
  fuzzer "fuzz.ox_gen.ijon",   **OX_GEN_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.ox_gen.asan",   **OX_GEN_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: %i[asan ubsan], afl: :pcguard

  sync_group "gen", dir: "afl-gen"
  sync_group "afl", dir: "afl", primary: true

  # Continuous bytecode -> raw XML bridge exporting into AFL++ -F dir
  bridge :ox_gen_bridge,
         from: "gen",
         generator: "harnesses/ox_gen/xml_gen.rb",
         source: :cruby,
         fuzzer: "fuzz.ox_gen.fast",
         seeds_dir: "tmp/fuzz-xml-hybrid/gen-exported",
         worker_id: :"gen-bridge",
         max_input_size: max_xml_input,
         prefix: "xml",
         color: "#c084fc"

  # 4 bytecode XML generator workers
  [
    { id: :"gen-main",  fuzzer: "fuzz.ox_gen.fast", role: :main, cmplog: "fuzz.ox_gen.cmplog", schedule: "explore", afl_flags: [],          color: "#60a5fa" },
    { id: :"gen-havoc", fuzzer: "fuzz.ox_gen.fast", role: nil,   cmplog: nil,                  schedule: "coe",     afl_flags: ["-L", "0"], color: "#93c5fd" },
    { id: :"gen-ijon",  fuzzer: "fuzz.ox_gen.ijon", role: nil,   cmplog: nil,                  schedule: "fast",    afl_flags: [],          color: "#f59e0b" },
    { id: :"gen-asan",  fuzzer: "fuzz.ox_gen.asan", role: nil,   cmplog: nil,                  schedule: "explore", afl_flags: [],          color: "#fb7185" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "gen", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_ox_gen, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict :none
      max_input_size max_gen_input
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**gen_env)
      color w[:color]
    end
  end

  # 12 raw-byte XML workers (mutating exported XMLs + curated raw seeds)
  [
    { id: :"ox-main",    fuzzer: "fuzz.ox.fast",  role: :main, cmplog: "fuzz.ox.cmplog", foreign: true,  schedule: "explore", afl_flags: [],          color: "#38bdf8" },
    { id: :"ox-fast",    fuzzer: "fuzz.ox.fast",  role: nil,   cmplog: nil,              foreign: false, schedule: "fast",    afl_flags: [],          color: "#7dd3fc" },
    { id: :"ox-havoc",   fuzzer: "fuzz.ox.fast",  role: nil,   cmplog: nil,              foreign: false, schedule: "coe",     afl_flags: ["-L", "0"], color: "#bae6fd" },
    { id: :"ox-ijon-1",  fuzzer: "fuzz.ox.ijon",  role: nil,   cmplog: nil,              foreign: false, schedule: "explore", afl_flags: [],          color: "#fbbf24" },
    { id: :"ox-ijon-2",  fuzzer: "fuzz.ox.ijon",  role: nil,   cmplog: nil,              foreign: false, schedule: "coe",     afl_flags: ["-L", "0"], color: "#fcd34d" },
    { id: :"ox-ubsan-1", fuzzer: "fuzz.ox.ubsan", role: nil,   cmplog: nil,              foreign: false, schedule: "fast",    afl_flags: [],          color: "#34d399" },
    { id: :"ox-ubsan-2", fuzzer: "fuzz.ox.ubsan", role: nil,   cmplog: nil,              foreign: false, schedule: "explore", afl_flags: [],          color: "#10b981" },
    { id: :"ox-ubsan-3", fuzzer: "fuzz.ox.ubsan", role: nil,   cmplog: nil,              foreign: false, schedule: "rare",    afl_flags: [],          color: "#059669" },
    { id: :"ox-asan-1",  fuzzer: "fuzz.ox.asan",  role: nil,   cmplog: nil,              foreign: false, schedule: "fast",    afl_flags: [],          color: "#f43f5e" },
    { id: :"ox-asan-2",  fuzzer: "fuzz.ox.asan",  role: nil,   cmplog: nil,              foreign: false, schedule: "explore", afl_flags: [],          color: "#e11d48" },
    { id: :"ox-asan-3",  fuzzer: "fuzz.ox.asan",  role: nil,   cmplog: nil,              foreign: false, schedule: "coe",     afl_flags: ["-L", "0"], color: "#be123c" },
    { id: :"ox-asan-4",  fuzzer: "fuzz.ox.asan",  role: nil,   cmplog: nil,              foreign: false, schedule: "rare",    afl_flags: [],          color: "#9f1239" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_ox_raw, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict "dict/ox.dict"
      foreign_sync :ox_gen_bridge if w[:foreign]
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**raw_env)
      color w[:color]
    end
  end
end
