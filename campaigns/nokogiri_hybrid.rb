#!/usr/bin/env ruby
# frozen_string_literal: true

# Hybrid Structure-Aware + Raw-Text Nokogiri Campaign (`nokogiri_hybrid`):
#   Runs two cooperating AFL++ sync groups in the same container:
#     1. `gen` (4 workers): `nokogiri_gen` bytecode workers synthesizing
#        structurally rich XML/HTML4/HTML5/SVG/MathML/DTD documents.
#     2. `gen-bridge` (1 generator worker): continuously runs
#        `harnesses/nokogiri_gen/bridge_exporter.rb` inside the statically
#        linked `fuzz.nokogiri_gen.fast` binary to serialize newly discovered
#        bytecode queue items into raw XML/HTML files.
#     3. `afl` (12 workers): `nokogiri` raw-text workers whose `txt-main`
#        continuously ingests the exported markup via AFL++ `-F` foreign sync
#        and mutates it at the byte level under ASan/UBSan/IJON/CmpLog.
#
# Usage:
#   ./campaigns/nokogiri_hybrid.rb validate
#   ./campaigns/nokogiri_hybrid.rb build
#   ./campaigns/nokogiri_hybrid.rb run
#   ./campaigns/nokogiri_hybrid.rb report

require "fileutils"

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_RUBY_REF = "b43c5d7f6e19f52c918d2f6c554b38061cb005e8"
NOKOGIRI_REPO = "https://github.com/sparklemotion/nokogiri.git"
NOKOGIRI_REF = "c40984af6355a1fbb95b4a6825d2d347c99d06d1"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ensure_checkout = ->(dir, repo, ref) do
  return if File.directory?(File.join(dir, "ext/nokogiri"))

  FileUtils.mkdir_p(File.dirname(dir))
  system("git", "clone", "--depth", "1", repo, dir) || abort("Failed to clone #{repo}")
  system("git", "-C", dir, "fetch", "--depth", "1", "origin", ref)
  system("git", "-C", dir, "checkout", "--quiet", ref)
end

if !ARGV.empty? && !%w[validate clean help -h --help].include?(ARGV.first)
  repo_root = File.expand_path("..", __dir__)
  ensure_checkout.call(File.join(repo_root, "tmp/gems/nokogiri"), NOKOGIRI_REPO, NOKOGIRI_REF)
end

ruby_dir = non_empty_env.call("RUBY_DIR")
max_gen_input = Integer(non_empty_env.call("FUZZ_GEN_MAX_INPUT_SIZE") || "512")
max_txt_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "4096")

gen_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_NO_AUTODICT: non_empty_env.call("FUZZ_RUBY_NO_AUTODICT") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_gen_input.to_s,
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30"
}

txt_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_txt_input.to_s,
  FUZZ_NOKO_CHECK_MXSS: non_empty_env.call("FUZZ_NOKO_CHECK_MXSS") || "1",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30",
  AFL_FRAMESHIFT_DISABLE: non_empty_env.call("AFL_FRAMESHIFT_DISABLE") || "1"
}

NOKO_GEM_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  with_ext: %w[stringio strscan],
  instrument_ruby: [
    "tmp/gems/nokogiri/lib/nokogiri.rb",
    "tmp/gems/nokogiri/lib/nokogiri:nokogiri"
  ],
  gem_dirs: [
    "tmp/gems/nokogiri"
  ]
}.freeze

NOKO_GEN_OPTS = NOKO_GEM_OPTS.merge(harness: "harnesses/nokogiri_gen/harness.rb").freeze
NOKO_TXT_OPTS = NOKO_GEM_OPTS.merge(harness: "harnesses/nokogiri/harness.rb").freeze

RubyFuzzer.campaign "nokogiri_hybrid" do
  workspace "tmp/fuzz-nokogiri-hybrid", build_dir: "tmp/fuzz-nokogiri-hybrid/build"
  defaults max_input_size: max_txt_input
  after_run { report }

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  corpus_generator :corpus_nokogiri_gen,
                   source: :cruby,
                   script: "harnesses/nokogiri_gen/gen_seeds.rb",
                   dir: "corpus-nokogiri-gen",
                   max_input_size: max_gen_input

  corpus_generator :corpus_nokogiri_txt,
                   source: :cruby,
                   script: "harnesses/nokogiri/gen_seeds.rb",
                   dir: "corpus-nokogiri-txt",
                   max_input_size: max_txt_input

  # Bytecode generator fuzzers
  fuzzer "fuzz.nokogiri_gen.fast",   **NOKO_GEN_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.nokogiri_gen.cmplog", **NOKO_GEN_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [],             afl: :cmplog
  fuzzer "fuzz.nokogiri_gen.ijon",   **NOKO_GEN_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.nokogiri_gen.asan",   **NOKO_GEN_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: %i[asan ubsan], afl: :pcguard

  # Raw-text parser fuzzers
  fuzzer "fuzz.nokogiri.fast",   **NOKO_TXT_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.nokogiri.cmplog", **NOKO_TXT_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [],             afl: :cmplog
  fuzzer "fuzz.nokogiri.ijon",   **NOKO_TXT_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.nokogiri.ubsan",  **NOKO_TXT_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: [:ubsan],       afl: :pcguard
  fuzzer "fuzz.nokogiri.asan",   **NOKO_TXT_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: %i[asan ubsan], afl: :pcguard

  sync_group "gen", dir: "afl-gen"
  sync_group "afl", dir: "afl", primary: true

  # Continuous bytecode -> raw XML/HTML bridge exporting into AFL++ -F dir
  grammar_generator :nokogiri_gen_bridge,
                    source: :cruby,
                    script: "harnesses/nokogiri_gen/bridge_exporter.rb",
                    seeds_dir: "tmp/fuzz-nokogiri-hybrid/gen-exported",
                    sync_group: "gen",
                    fuzzer: "fuzz.nokogiri_gen.fast",
                    schedule: "bridge",
                    max_input_size: max_txt_input

  worker :"gen-bridge", kind: :generator, generator: :nokogiri_gen_bridge, color: "#c084fc"

  # 4 bytecode generator workers (synthesizing structured XML/HTML/SVG/MathML)
  [
    { id: :"gen-main",   fuzzer: "fuzz.nokogiri_gen.fast", role: :main, cmplog: "fuzz.nokogiri_gen.cmplog", schedule: "explore", afl_flags: [],          color: "#60a5fa" },
    { id: :"gen-havoc",  fuzzer: "fuzz.nokogiri_gen.fast", role: nil,   cmplog: nil,                        schedule: "coe",     afl_flags: ["-L", "0"], color: "#93c5fd" },
    { id: :"gen-ijon",   fuzzer: "fuzz.nokogiri_gen.ijon", role: nil,   cmplog: nil,                        schedule: "fast",    afl_flags: [],          color: "#f59e0b" },
    { id: :"gen-asan",   fuzzer: "fuzz.nokogiri_gen.asan", role: nil,   cmplog: nil,                        schedule: "explore", afl_flags: [],          color: "#fb7185" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "gen", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_nokogiri_gen, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict :none
      max_input_size max_gen_input
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**gen_env)
      color w[:color]
    end
  end

  # 12 raw-text parser workers (mutating exported markup + text seeds at byte level)
  [
    { id: :"txt-main",    fuzzer: "fuzz.nokogiri.fast",  role: :main, cmplog: "fuzz.nokogiri.cmplog", foreign: true,  schedule: "explore", afl_flags: [],          color: "#38bdf8" },
    { id: :"txt-fast",    fuzzer: "fuzz.nokogiri.fast",  role: nil,   cmplog: nil,                    foreign: false, schedule: "fast",    afl_flags: [],          color: "#7dd3fc" },
    { id: :"txt-havoc",   fuzzer: "fuzz.nokogiri.fast",  role: nil,   cmplog: nil,                    foreign: false, schedule: "coe",     afl_flags: ["-L", "0"], color: "#bae6fd" },
    { id: :"txt-ijon-1",  fuzzer: "fuzz.nokogiri.ijon",  role: nil,   cmplog: nil,                    foreign: false, schedule: "explore", afl_flags: [],          color: "#fbbf24" },
    { id: :"txt-ijon-2",  fuzzer: "fuzz.nokogiri.ijon",  role: nil,   cmplog: nil,                    foreign: false, schedule: "fast",    afl_flags: [],          color: "#fcd34d" },
    { id: :"txt-ubsan-1", fuzzer: "fuzz.nokogiri.ubsan", role: nil,   cmplog: nil,                    foreign: false, schedule: "fast",    afl_flags: [],          color: "#34d399" },
    { id: :"txt-ubsan-2", fuzzer: "fuzz.nokogiri.ubsan", role: nil,   cmplog: nil,                    foreign: false, schedule: "explore", afl_flags: [],          color: "#10b981" },
    { id: :"txt-ubsan-3", fuzzer: "fuzz.nokogiri.ubsan", role: nil,   cmplog: nil,                    foreign: false, schedule: "coe",     afl_flags: [],          color: "#6ee7b7" },
    { id: :"txt-asan-1",  fuzzer: "fuzz.nokogiri.asan",  role: nil,   cmplog: nil,                    foreign: false, schedule: "fast",    afl_flags: [],          color: "#f43f5e" },
    { id: :"txt-asan-2",  fuzzer: "fuzz.nokogiri.asan",  role: nil,   cmplog: nil,                    foreign: false, schedule: "explore", afl_flags: [],          color: "#e11d48" },
    { id: :"txt-asan-3",  fuzzer: "fuzz.nokogiri.asan",  role: nil,   cmplog: nil,                    foreign: false, schedule: "coe",     afl_flags: ["-L", "0"], color: "#be123c" },
    { id: :"txt-asan-4",  fuzzer: "fuzz.nokogiri.asan",  role: nil,   cmplog: nil,                    foreign: false, schedule: "quad",    afl_flags: [],          color: "#9f1239" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      foreign_sync :nokogiri_gen_bridge if w[:foreign]
      schedule w[:schedule]
      seeds from: :corpus_nokogiri_txt, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict "dict/nokogiri.dict"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**txt_env)
      color w[:color]
    end
  end
end
