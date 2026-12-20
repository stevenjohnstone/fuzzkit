#!/usr/bin/env ruby
# frozen_string_literal: true

# Oj C-Extension Security, Memory-Safety & `ruby/json` Differential Campaign (`oj`):
#   Fuzzes `ohler55/oj` (`ext/oj/*.c` and `lib/oj/**/*.rb`) with static C-ext
#   linking, AFL++ C+Ruby coverage, ASan/UBSan, `VM_CHECK_MODE`, CmpLog, IJON,
#   and differential checking against `ruby/json` (via `gem_source :json`).
#
# Usage:
#   ./campaigns/oj.rb validate
#   ./campaigns/oj.rb build
#   ./campaigns/oj.rb run
#   ./campaigns/oj.rb report

require "fileutils"

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_RUBY_REF = "b43c5d7f6e19f52c918d2f6c554b38061cb005e8"
OJ_DEFAULT_REPO = "https://github.com/ohler55/oj.git"
OJ_DEFAULT_REF = "3198ece77096215d87c84b869f09f399b0eb00d8"
JSON_DEFAULT_REPO = "https://github.com/ruby/json.git"
JSON_DEFAULT_REF = "2bed457809f2ccb17303080ec3ad0e927d65474c"
JSON_TEST_SUITE_REPO = "https://github.com/nst/JSONTestSuite.git"
JSON_TEST_SUITE_REF = "1ef36fa01286573e846ac449e8683f8833c5b26a"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ensure_checkout = ->(dir, repo, ref, sentinel) do
  return if File.directory?(File.join(dir, sentinel))

  FileUtils.mkdir_p(File.dirname(dir))
  system("git", "clone", "--depth", "1", repo, dir) || abort("Failed to clone #{repo}")
  system("git", "-C", dir, "fetch", "--depth", "1", "origin", ref)
  system("git", "-C", dir, "checkout", "--quiet", ref)
end

if !ARGV.empty? && !%w[validate clean help -h --help].include?(ARGV.first)
  repo_root = File.expand_path("..", __dir__)
  ensure_checkout.call(File.join(repo_root, "tmp/corpora/JSONTestSuite"), JSON_TEST_SUITE_REPO, JSON_TEST_SUITE_REF, "test_parsing")
end

ruby_dir = non_empty_env.call("RUBY_DIR")
max_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "4096")
base_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_input.to_s,
  FUZZ_OJ_CHECK_DIFF: non_empty_env.call("FUZZ_OJ_CHECK_DIFF") || "1",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30",
  AFL_FRAMESHIFT_DISABLE: non_empty_env.call("AFL_FRAMESHIFT_DISABLE") || "1"
}

OJ_COMMON_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  harness: "harnesses/oj/harness.rb",
  with_ext: %w[stringio date],
  instrument_ruby: [
    "tmp/gems/oj/lib/oj.rb",
    "tmp/gems/oj/lib/oj:oj"
  ],
  gem_dirs: [
    "tmp/gems/oj",
    "tmp/gems/json"
  ]
}.freeze

RubyFuzzer.campaign "oj" do
  workspace "tmp/fuzz-oj", build_dir: "tmp/fuzz-oj/build"
  defaults max_input_size: max_input
  after_run { report }

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  gem_source :oj,
             repo: non_empty_env.call("OJ_REPO") || OJ_DEFAULT_REPO,
             ref: non_empty_env.call("OJ_REF") || OJ_DEFAULT_REF,
             check: "ext/oj"

  gem_source :json,
             repo: non_empty_env.call("JSON_REPO") || JSON_DEFAULT_REPO,
             ref: non_empty_env.call("JSON_REF") || JSON_DEFAULT_REF,
             check: "ext/json/ext/parser"

  corpus_generator :corpus_oj,
                   source: :cruby,
                   script: "harnesses/oj/gen_seeds.rb",
                   dir: "corpus-oj",
                   max_input_size: max_input

  fuzzer "fuzz.oj.fast",   **OJ_COMMON_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.oj.cmplog", **OJ_COMMON_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [],             afl: :cmplog
  fuzzer "fuzz.oj.ijon",   **OJ_COMMON_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.oj.ubsan",  **OJ_COMMON_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: [:ubsan],       afl: :pcguard
  fuzzer "fuzz.oj.asan",   **OJ_COMMON_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: %i[asan ubsan], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true

  # 16-worker mixed fleet (heavy ASan/UBSan weighting for C memory-safety + diff hunting)
  [
    { id: :"oj-main",    fuzzer: "fuzz.oj.fast",  role: :main, cmplog: "fuzz.oj.cmplog", schedule: "explore", afl_flags: [],          color: "#60a5fa" },
    { id: :"oj-fast-1",  fuzzer: "fuzz.oj.fast",  role: nil,   cmplog: nil,              schedule: "fast",    afl_flags: [],          color: "#93c5fd" },
    { id: :"oj-havoc",   fuzzer: "fuzz.oj.fast",  role: nil,   cmplog: nil,              schedule: "coe",     afl_flags: ["-L", "0"], color: "#bfdbfe" },
    { id: :"oj-ijon-1",  fuzzer: "fuzz.oj.ijon",  role: nil,   cmplog: nil,              schedule: "explore", afl_flags: [],          color: "#f59e0b" },
    { id: :"oj-ijon-2",  fuzzer: "fuzz.oj.ijon",  role: nil,   cmplog: nil,              schedule: "fast",    afl_flags: [],          color: "#fbbf24" },
    { id: :"oj-ijon-3",  fuzzer: "fuzz.oj.ijon",  role: nil,   cmplog: nil,              schedule: "coe",     afl_flags: ["-L", "0"], color: "#fcd34d" },
    { id: :"oj-ubsan-1", fuzzer: "fuzz.oj.ubsan", role: nil,   cmplog: nil,              schedule: "fast",    afl_flags: [],          color: "#34d399" },
    { id: :"oj-ubsan-2", fuzzer: "fuzz.oj.ubsan", role: nil,   cmplog: nil,              schedule: "explore", afl_flags: [],          color: "#10b981" },
    { id: :"oj-ubsan-3", fuzzer: "fuzz.oj.ubsan", role: nil,   cmplog: nil,              schedule: "coe",     afl_flags: [],          color: "#6ee7b7" },
    { id: :"oj-ubsan-4", fuzzer: "fuzz.oj.ubsan", role: nil,   cmplog: nil,              schedule: "quad",    afl_flags: [],          color: "#059669" },
    { id: :"oj-asan-1",  fuzzer: "fuzz.oj.asan",  role: nil,   cmplog: nil,              schedule: "fast",    afl_flags: [],          color: "#fb7185" },
    { id: :"oj-asan-2",  fuzzer: "fuzz.oj.asan",  role: nil,   cmplog: nil,              schedule: "explore", afl_flags: [],          color: "#f43f5e" },
    { id: :"oj-asan-3",  fuzzer: "fuzz.oj.asan",  role: nil,   cmplog: nil,              schedule: "coe",     afl_flags: ["-L", "0"], color: "#fda4af" },
    { id: :"oj-asan-4",  fuzzer: "fuzz.oj.asan",  role: nil,   cmplog: nil,              schedule: "lin",     afl_flags: [],          color: "#e11d48" },
    { id: :"oj-asan-5",  fuzzer: "fuzz.oj.asan",  role: nil,   cmplog: nil,              schedule: "rare",    afl_flags: [],          color: "#be123c" },
    { id: :"oj-asan-6",  fuzzer: "fuzz.oj.asan",  role: nil,   cmplog: nil,              schedule: "quad",    afl_flags: [],          color: "#9f1239" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_oj, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict "dict/json.dict"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**base_env)
      color w[:color]
    end
  end
end
