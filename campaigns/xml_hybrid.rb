#!/usr/bin/env ruby
# frozen_string_literal: true

# Hybrid Structure-Aware + Raw-Byte Ruby XML Differential Campaign (`xml_hybrid`):
#   Runs a single LibAFL LLMP sync group differential-fuzzing `ohler55/ox`,
#   `sparklemotion/nokogiri` (`libxml2`), and `ruby/rexml` in a star topology
#   against the neutral `libexpat` C oracle (`oracles/expat`):
#     1. `gen-*` (4 workers): LibAFL `BytecodePluginMutator` workers mutating
#        `BytecodeMeta` in Rust, rendering balanced XML documents via dlopen'd
#        `libxmlgen.so` (`gen_render`), executing `fuzz.ox.*` directly, and
#        broadcasting rendered XML + `BytecodeMeta` over LLMP.
#     2. `ox-*` (12 workers): raw-byte XML workers ingesting LLMP-broadcast
#        corpus items and mutating them at the raw byte level under
#        ASan/UBSan/IJON/CmpLog.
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

OX_REPO = "https://github.com/ohler55/ox.git"
OX_REF = ENV["OX_REF"] || "5f212b2278cb8b8e5b2ae42f31a3d254631f3ef8"
NOKOGIRI_REPO = "https://github.com/sparklemotion/nokogiri.git"
NOKOGIRI_REF = ENV["NOKOGIRI_REF"] || "1a2c000e563a5b48abdbf9d87317d2384dac921b"
REXML_REPO = "https://github.com/ruby/rexml.git"
REXML_REF = ENV["REXML_REF"] || "4abbf05484f695901a898bab6a91d4ee00ff49b1"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ruby_dir = non_empty_env.call("RUBY_DIR")
max_xml_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "4096")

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

ruby_ref = non_empty_env.call("RUBY_REF")
ruby :cruby,
     repo: non_empty_env.call("RUBY_REPO"),
     ref: ruby_ref,
     dir: ruby_dir || (ruby_ref ? nil : "/opt/ruby")

  gem_source :ox,       repo: OX_REPO,       ref: OX_REF,       check: "ext/ox"
  gem_source :nokogiri, repo: NOKOGIRI_REPO, ref: NOKOGIRI_REF, check: "ext/nokogiri"
  gem_source :rexml,    repo: REXML_REPO,    ref: REXML_REF,    check: "lib/rexml"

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

  sync_group "afl", dir: "afl", primary: true

  # 4 LibAFL BytecodePluginMutator workers: mutate BytecodeMeta in Rust, render
  # XML via dlopen'd libxmlgen.so (gen_render), execute fuzz.ox.* directly, and
  # broadcast rendered XML + BytecodeMeta over LLMP to all 12 raw workers.
  [
    { id: :"gen-main",  fuzzer: "fuzz.ox.fast",  role: nil, schedule: "explore", only: "1", color: "#60a5fa" },
    { id: :"gen-havoc", fuzzer: "fuzz.ox.fast",  role: nil, schedule: "coe",     only: "0", color: "#93c5fd" },
    { id: :"gen-ijon",  fuzzer: "fuzz.ox.ijon",  role: nil, schedule: "fast",    only: "1", color: "#f59e0b" },
    { id: :"gen-asan",  fuzzer: "fuzz.ox.asan",  role: nil, schedule: "explore", only: "1", color: "#fb7185" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      schedule w[:schedule]
      seeds from: :corpus_ox_raw, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict "dict/ox.dict"
      gen_plugin "libxmlgen.so"
      max_input_size max_xml_input
      mem_limit :none
      env(**raw_env, AFL_CUSTOM_MUTATOR_ONLY: w[:only])
      color w[:color]
    end
  end

  # 12 raw-byte XML workers (mutating LLMP-synced XMLs + curated raw seeds)
  [
    { id: :"ox-main",    fuzzer: "fuzz.ox.fast",  role: :main, cmplog: "fuzz.ox.cmplog", schedule: "explore", afl_flags: [],          color: "#38bdf8" },
    { id: :"ox-fast",    fuzzer: "fuzz.ox.fast",  role: nil,   cmplog: nil,              schedule: "fast",    afl_flags: [],          color: "#7dd3fc" },
    { id: :"ox-havoc",   fuzzer: "fuzz.ox.fast",  role: nil,   cmplog: nil,              schedule: "coe",     afl_flags: ["-L", "0"], color: "#bae6fd" },
    { id: :"ox-ijon-1",  fuzzer: "fuzz.ox.ijon",  role: nil,   cmplog: nil,              schedule: "explore", afl_flags: [],          color: "#fbbf24" },
    { id: :"ox-ijon-2",  fuzzer: "fuzz.ox.ijon",  role: nil,   cmplog: nil,              schedule: "coe",     afl_flags: ["-L", "0"], color: "#fcd34d" },
    { id: :"ox-ubsan-1", fuzzer: "fuzz.ox.ubsan", role: nil,   cmplog: nil,              schedule: "fast",    afl_flags: [],          color: "#34d399" },
    { id: :"ox-ubsan-2", fuzzer: "fuzz.ox.ubsan", role: nil,   cmplog: nil,              schedule: "explore", afl_flags: [],          color: "#10b981" },
    { id: :"ox-ubsan-3", fuzzer: "fuzz.ox.ubsan", role: nil,   cmplog: nil,              schedule: "rare",    afl_flags: [],          color: "#059669" },
    { id: :"ox-asan-1",  fuzzer: "fuzz.ox.asan",  role: nil,   cmplog: nil,              schedule: "fast",    afl_flags: [],          color: "#f43f5e" },
    { id: :"ox-asan-2",  fuzzer: "fuzz.ox.asan",  role: nil,   cmplog: nil,              schedule: "explore", afl_flags: [],          color: "#e11d48" },
    { id: :"ox-asan-3",  fuzzer: "fuzz.ox.asan",  role: nil,   cmplog: nil,              schedule: "coe",     afl_flags: ["-L", "0"], color: "#be123c" },
    { id: :"ox-asan-4",  fuzzer: "fuzz.ox.asan",  role: nil,   cmplog: nil,              schedule: "rare",    afl_flags: [],          color: "#9f1239" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_ox_raw, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict "dict/ox.dict"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**raw_env)
      color w[:color]
    end
  end
end
