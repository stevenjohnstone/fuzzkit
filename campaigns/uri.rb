#!/usr/bin/env ruby
# frozen_string_literal: true

# URI Security & Differential Campaign (`uri`):
#   Fuzzes Ruby's `lib/uri/**/*.rb` (RFC 3986 + RFC 2396) using `:ruby_afl`
#   with Prism AST edge instrumentation, `# afl:ijon_*`, RedQueen/CmpLog, and
#   Prism autodict (including regex example synthesis).
#
# Usage:
#   ./campaigns/uri.rb validate
#   ./campaigns/uri.rb build
#   ./campaigns/uri.rb run
#   ./campaigns/uri.rb report
#   ./tools/uri_diff.rb tmp/fuzz-uri/afl/*/queue/

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_RUBY_REF = "b43c5d7f6e19f52c918d2f6c554b38061cb005e8"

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
  FUZZ_URI_CHECK_ROUNDTRIP: non_empty_env.call("FUZZ_URI_CHECK_ROUNDTRIP") || "1",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30",
  AFL_FRAMESHIFT_DISABLE: non_empty_env.call("AFL_FRAMESHIFT_DISABLE") || "1"
}

URI_COMMON_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  harness: "harnesses/uri/harness.rb",
  with_ext: %w[stringio],
  instrument_ruby: ["lib/uri.rb", "lib/uri:uri"]
}.freeze

RubyFuzzer.campaign "uri" do
  workspace "tmp/fuzz-uri", build_dir: "tmp/fuzz-uri/build"
  defaults max_input_size: max_input
  after_run { report }

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  corpus_generator :corpus_uri,
                   source: :cruby,
                   script: "harnesses/uri/gen_seeds.rb",
                   dir: "corpus-uri",
                   max_input_size: max_input

  fuzzer "fuzz.uri.fast",   **URI_COMMON_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.uri.cmplog", **URI_COMMON_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [],             afl: :cmplog
  fuzzer "fuzz.uri.ijon",   **URI_COMMON_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.uri.ubsan",  **URI_COMMON_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: [:ubsan],       afl: :pcguard
  fuzzer "fuzz.uri.asan",   **URI_COMMON_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: %i[asan ubsan], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true

  # 16-worker mixed fleet (4 fast/cmplog + 4 ijon + 4 ubsan + 4 asan)
  [
    { id: :"uri-main",    fuzzer: "fuzz.uri.fast",  role: :main, cmplog: "fuzz.uri.cmplog", schedule: "explore", afl_flags: [],          env: {}, color: "#60a5fa" },
    { id: :"uri-fast-1",  fuzzer: "fuzz.uri.fast",  role: nil,   cmplog: nil,               schedule: "fast",    afl_flags: [],          env: {}, color: "#93c5fd" },
    { id: :"uri-havoc",   fuzzer: "fuzz.uri.fast",  role: nil,   cmplog: nil,               schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#bfdbfe" },
    { id: :"uri-lin",     fuzzer: "fuzz.uri.fast",  role: nil,   cmplog: nil,               schedule: "lin",     afl_flags: [],          env: {}, color: "#dbeafe" },
    { id: :"uri-ijon-1",  fuzzer: "fuzz.uri.ijon",  role: nil,   cmplog: nil,               schedule: "explore", afl_flags: [],          env: {}, color: "#f59e0b" },
    { id: :"uri-ijon-2",  fuzzer: "fuzz.uri.ijon",  role: nil,   cmplog: nil,               schedule: "fast",    afl_flags: [],          env: {}, color: "#fbbf24" },
    { id: :"uri-ijon-3",  fuzzer: "fuzz.uri.ijon",  role: nil,   cmplog: nil,               schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#fcd34d" },
    { id: :"uri-ijon-4",  fuzzer: "fuzz.uri.ijon",  role: nil,   cmplog: nil,               schedule: "rare",    afl_flags: [],          env: {}, color: "#d97706" },
    { id: :"uri-ubsan-1", fuzzer: "fuzz.uri.ubsan", role: nil,   cmplog: nil,               schedule: "fast",    afl_flags: [],          env: {}, color: "#34d399" },
    { id: :"uri-ubsan-2", fuzzer: "fuzz.uri.ubsan", role: nil,   cmplog: nil,               schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#10b981" },
    { id: :"uri-ubsan-3", fuzzer: "fuzz.uri.ubsan", role: nil,   cmplog: nil,               schedule: "lin",     afl_flags: [],          env: {}, color: "#059669" },
    { id: :"uri-ubsan-4", fuzzer: "fuzz.uri.ubsan", role: nil,   cmplog: nil,               schedule: "exploit", afl_flags: [],          env: {}, color: "#047857" },
    { id: :"uri-asan-1",  fuzzer: "fuzz.uri.asan",  role: nil,   cmplog: nil,               schedule: "fast",    afl_flags: [],          env: {}, color: "#f472b6" },
    { id: :"uri-asan-2",  fuzzer: "fuzz.uri.asan",  role: nil,   cmplog: nil,               schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#ec4899" },
    { id: :"uri-asan-3",  fuzzer: "fuzz.uri.asan",  role: nil,   cmplog: nil,               schedule: "lin",     afl_flags: [],          env: {}, color: "#db2777" },
    { id: :"uri-diff",    fuzzer: "fuzz.uri.asan",  role: nil,   cmplog: nil,               schedule: "rare",    afl_flags: [],          env: { FUZZ_URI_DIFF_PARSERS: "1", FUZZ_URI_CHECK_EXCEPTIONS: "1" }, color: "#be185d" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      dict "uri.dict"
      seeds from: :corpus_uri, filter: :self_pass, cache_key: "#{w[:fuzzer]}#{w[:env].empty? ? '' : '_diff'}_pass"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**base_env.merge(w[:env]))
      color w[:color]
    end
  end
end
