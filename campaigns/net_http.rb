#!/usr/bin/env ruby
# frozen_string_literal: true

# Net::HTTP Wire-Protocol & Header Campaign (`net-http`):
#   Fuzzes Ruby's `lib/net/http/**/*.rb`, `lib/net/protocol.rb`, and `ext/zlib`
#   using `:ruby_afl` with Prism AST edge instrumentation, `# afl:ijon_*`,
#   RedQueen/CmpLog, and Prism autodict.
#
# Usage:
#   ./campaigns/net_http.rb validate
#   ./campaigns/net_http.rb build
#   ./campaigns/net_http.rb run
#   ./campaigns/net_http.rb report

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
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30"
}

NET_HTTP_COMMON_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  harness: "harnesses/net_http/harness.rb",
  with_ext: %w[zlib stringio strscan socket],
  instrument_ruby: ["lib/net:net:http.rb,http/**/*.rb,protocol.rb"]
}.freeze

RubyFuzzer.campaign "net-http" do
  workspace "tmp/fuzz-net-http", build_dir: "tmp/fuzz-net-http/build"
  defaults max_input_size: max_input
  after_run { report }

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  corpus_generator :corpus_net_http,
                   source: :cruby,
                   script: "harnesses/net_http/gen_seeds.rb",
                   dir: "corpus-net-http",
                   max_input_size: max_input

  fuzzer "fuzz.http.fast",   **NET_HTTP_COMMON_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.http.cmplog", **NET_HTTP_COMMON_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [],             afl: :cmplog
  fuzzer "fuzz.http.ijon",   **NET_HTTP_COMMON_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.http.ubsan",  **NET_HTTP_COMMON_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: [:ubsan],       afl: :pcguard
  fuzzer "fuzz.http.asan",   **NET_HTTP_COMMON_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: %i[asan ubsan], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true

  # 16-worker mixed fleet (4 fast/cmplog + 4 ijon + 4 ubsan + 4 asan)
  [
    { id: :"http-main",    fuzzer: "fuzz.http.fast",  role: :main, cmplog: "fuzz.http.cmplog", schedule: "explore", afl_flags: [],          env: {}, color: "#60a5fa" },
    { id: :"http-fast-1",  fuzzer: "fuzz.http.fast",  role: nil,   cmplog: nil,                schedule: "fast",    afl_flags: [],          env: {}, color: "#93c5fd" },
    { id: :"http-havoc",   fuzzer: "fuzz.http.fast",  role: nil,   cmplog: nil,                schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#bfdbfe" },
    { id: :"http-lin",     fuzzer: "fuzz.http.fast",  role: nil,   cmplog: nil,                schedule: "lin",     afl_flags: [],          env: {}, color: "#dbeafe" },
    { id: :"http-ijon-1",  fuzzer: "fuzz.http.ijon",  role: nil,   cmplog: nil,                schedule: "explore", afl_flags: [],          env: {}, color: "#f59e0b" },
    { id: :"http-ijon-2",  fuzzer: "fuzz.http.ijon",  role: nil,   cmplog: nil,                schedule: "fast",    afl_flags: [],          env: {}, color: "#fbbf24" },
    { id: :"http-ijon-3",  fuzzer: "fuzz.http.ijon",  role: nil,   cmplog: nil,                schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#fcd34d" },
    { id: :"http-ijon-4",  fuzzer: "fuzz.http.ijon",  role: nil,   cmplog: nil,                schedule: "rare",    afl_flags: [],          env: {}, color: "#d97706" },
    { id: :"http-ubsan-1", fuzzer: "fuzz.http.ubsan", role: nil,   cmplog: nil,                schedule: "fast",    afl_flags: [],          env: {}, color: "#34d399" },
    { id: :"http-ubsan-2", fuzzer: "fuzz.http.ubsan", role: nil,   cmplog: nil,                schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#10b981" },
    { id: :"http-ubsan-3", fuzzer: "fuzz.http.ubsan", role: nil,   cmplog: nil,                schedule: "lin",     afl_flags: [],          env: {}, color: "#059669" },
    { id: :"http-ubsan-4", fuzzer: "fuzz.http.ubsan", role: nil,   cmplog: nil,                schedule: "exploit", afl_flags: [],          env: {}, color: "#047857" },
    { id: :"http-asan-1",  fuzzer: "fuzz.http.asan",  role: nil,   cmplog: nil,                schedule: "fast",    afl_flags: [],          env: {}, color: "#f472b6" },
    { id: :"http-asan-2",  fuzzer: "fuzz.http.asan",  role: nil,   cmplog: nil,                schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#ec4899" },
    { id: :"http-asan-3",  fuzzer: "fuzz.http.asan",  role: nil,   cmplog: nil,                schedule: "lin",     afl_flags: [],          env: {}, color: "#db2777" },
    { id: :"http-strict",  fuzzer: "fuzz.http.asan",  role: nil,   cmplog: nil,                schedule: "rare",    afl_flags: [],          env: { FUZZ_HTTP_CHECK_EXCEPTIONS: "1" }, color: "#be185d" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      dict "net_http.dict"
      seeds from: :corpus_net_http, filter: :self_pass, cache_key: "#{w[:fuzzer]}#{w[:env].empty? ? '' : '_strict'}_pass"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**base_env.merge(w[:env]))
      color w[:color]
    end
  end
end
