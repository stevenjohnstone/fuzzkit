#!/usr/bin/env ruby
# frozen_string_literal: true

# Nokogiri Security & Memory-Safety Campaign (`nokogiri`):
#   Fuzzes `sparklemotion/nokogiri` (`ext/nokogiri/*.c`, vendored HTML5
#   `gumbo-parser`, and `lib/nokogiri/**/*.rb`) using `:ruby_afl` with
#   ASan/UBSan, `VM_CHECK_MODE`, Prism AST edges, CmpLog, IJON, and autodict.
#
# Usage:
#   ./campaigns/nokogiri.rb validate
#   ./campaigns/nokogiri.rb build
#   ./campaigns/nokogiri.rb run
#   ./campaigns/nokogiri.rb report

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
max_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "4096")
base_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_input.to_s,
  FUZZ_NOKO_CHECK_MXSS: non_empty_env.call("FUZZ_NOKO_CHECK_MXSS") || "1",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30",
  AFL_FRAMESHIFT_DISABLE: non_empty_env.call("AFL_FRAMESHIFT_DISABLE") || "1"
}

NOKO_COMMON_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  harness: "harnesses/nokogiri/harness.rb",
  with_ext: %w[stringio strscan],
  instrument_ruby: [
    "tmp/gems/nokogiri/lib/nokogiri.rb",
    "tmp/gems/nokogiri/lib/nokogiri:nokogiri"
  ],
  gem_dirs: [
    "tmp/gems/nokogiri"
  ]
}.freeze

RubyFuzzer.campaign "nokogiri" do
  workspace "tmp/fuzz-nokogiri", build_dir: "tmp/fuzz-nokogiri/build"
  defaults max_input_size: max_input
  after_run { report }

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  corpus_generator :corpus_nokogiri,
                   source: :cruby,
                   script: "harnesses/nokogiri/gen_seeds.rb",
                   dir: "corpus-nokogiri",
                   max_input_size: max_input

  fuzzer "fuzz.nokogiri.fast",   **NOKO_COMMON_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.nokogiri.cmplog", **NOKO_COMMON_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [],             afl: :cmplog
  fuzzer "fuzz.nokogiri.ijon",   **NOKO_COMMON_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.nokogiri.ubsan",  **NOKO_COMMON_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: [:ubsan],       afl: :pcguard
  fuzzer "fuzz.nokogiri.asan",   **NOKO_COMMON_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: %i[asan ubsan], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true

  # 16-worker mixed fleet (4 fast/cmplog + 4 ijon + 4 ubsan + 4 asan)
  [
    { id: :"noko-main",    fuzzer: "fuzz.nokogiri.fast",  role: :main, cmplog: "fuzz.nokogiri.cmplog", schedule: "explore", afl_flags: [],          env: {}, color: "#60a5fa" },
    { id: :"noko-fast-1",  fuzzer: "fuzz.nokogiri.fast",  role: nil,   cmplog: nil,                    schedule: "fast",    afl_flags: [],          env: {}, color: "#93c5fd" },
    { id: :"noko-havoc",   fuzzer: "fuzz.nokogiri.fast",  role: nil,   cmplog: nil,                    schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#bfdbfe" },
    { id: :"noko-lin",     fuzzer: "fuzz.nokogiri.fast",  role: nil,   cmplog: nil,                    schedule: "lin",     afl_flags: [],          env: {}, color: "#dbeafe" },
    { id: :"noko-ijon-1",  fuzzer: "fuzz.nokogiri.ijon",  role: nil,   cmplog: nil,                    schedule: "explore", afl_flags: [],          env: {}, color: "#f59e0b" },
    { id: :"noko-ijon-2",  fuzzer: "fuzz.nokogiri.ijon",  role: nil,   cmplog: nil,                    schedule: "fast",    afl_flags: [],          env: {}, color: "#fbbf24" },
    { id: :"noko-ijon-3",  fuzzer: "fuzz.nokogiri.ijon",  role: nil,   cmplog: nil,                    schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#fcd34d" },
    { id: :"noko-ijon-4",  fuzzer: "fuzz.nokogiri.ijon",  role: nil,   cmplog: nil,                    schedule: "rare",    afl_flags: [],          env: {}, color: "#d97706" },
    { id: :"noko-ubsan-1", fuzzer: "fuzz.nokogiri.ubsan", role: nil,   cmplog: nil,                    schedule: "fast",    afl_flags: [],          env: {}, color: "#34d399" },
    { id: :"noko-ubsan-2", fuzzer: "fuzz.nokogiri.ubsan", role: nil,   cmplog: nil,                    schedule: "explore", afl_flags: [],          env: {}, color: "#10b981" },
    { id: :"noko-ubsan-3", fuzzer: "fuzz.nokogiri.ubsan", role: nil,   cmplog: nil,                    schedule: "coe",     afl_flags: [],          env: {}, color: "#6ee7b7" },
    { id: :"noko-ubsan-4", fuzzer: "fuzz.nokogiri.ubsan", role: nil,   cmplog: nil,                    schedule: "quad",    afl_flags: [],          env: {}, color: "#059669" },
    { id: :"noko-asan-1",  fuzzer: "fuzz.nokogiri.asan",  role: nil,   cmplog: nil,                    schedule: "fast",    afl_flags: [],          env: {}, color: "#fb7185" },
    { id: :"noko-asan-2",  fuzzer: "fuzz.nokogiri.asan",  role: nil,   cmplog: nil,                    schedule: "explore", afl_flags: [],          env: {}, color: "#f43f5e" },
    { id: :"noko-asan-3",  fuzzer: "fuzz.nokogiri.asan",  role: nil,   cmplog: nil,                    schedule: "coe",     afl_flags: [],          env: {}, color: "#fda4af" },
    { id: :"noko-asan-4",  fuzzer: "fuzz.nokogiri.asan",  role: nil,   cmplog: nil,                    schedule: "lin",     afl_flags: [],          env: {}, color: "#e11d48" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      dict "nokogiri.dict"
      seeds from: :corpus_nokogiri, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**base_env.merge(w[:env]))
      color w[:color]
    end
  end
end
