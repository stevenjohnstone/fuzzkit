#!/usr/bin/env ruby
# frozen_string_literal: true

# Rack::Multipart::Parser Fuzzing Campaign (`rack_multipart`):
#   Fuzzes `rack/rack` (`lib/rack/multipart/parser.rb`, `multipart.rb`,
#   `query_parser.rb`, `utils.rb`, `media_type.rb`) with Prism AST edge
#   instrumentation, CmpLog, IJON, unhandled-exception oracle (only
#   `Rack::BadRequest` allowed on untrusted HTTP input), and streaming
#   chunk-size invariance (`BUFSIZE` vs 13B / 7B chunks).
#
# Usage:
#   ./campaigns/rack_multipart.rb validate
#   ./campaigns/rack_multipart.rb build
#   ./campaigns/rack_multipart.rb run
#   ./campaigns/rack_multipart.rb report

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_RUBY_REF = "b43c5d7f6e19f52c918d2f6c554b38061cb005e8"
RACK_DEFAULT_REPO = "https://github.com/rack/rack.git"
RACK_DEFAULT_REF = "9ea4721aa55ca62e02f2083ffa1e3a1a2cea730e"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ruby_dir = non_empty_env.call("RUBY_DIR")
rack_dir = non_empty_env.call("RACK_DIR") || "tmp/gems/rack"
max_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "4096")
base_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_input.to_s,
  FUZZ_RACK_CHECK_CHUNK_DIFF: non_empty_env.call("FUZZ_RACK_CHECK_CHUNK_DIFF") || "1",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30",
  AFL_FRAMESHIFT_DISABLE: non_empty_env.call("AFL_FRAMESHIFT_DISABLE") || "1"
}

RACK_COMMON_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  harness: "harnesses/rack_multipart/harness.rb",
  with_ext: %w[stringio strscan],
  instrument_ruby: [
    "#{rack_dir}/lib"
  ],
  gem_dirs: [rack_dir]
}.freeze

RubyFuzzer.campaign "rack_multipart" do
  workspace "tmp/fuzz-rack-multipart", build_dir: "tmp/fuzz-rack-multipart/build"
  defaults max_input_size: max_input
  after_run { report }

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  gem_source :rack,
             repo: non_empty_env.call("RACK_REPO") || RACK_DEFAULT_REPO,
             ref: non_empty_env.call("RACK_REF") || RACK_DEFAULT_REF,
             check: "lib/rack/multipart/parser.rb",
             dir: rack_dir

  corpus_generator :corpus_rack_multipart,
                   source: :cruby,
                   script: "harnesses/rack_multipart/gen_seeds.rb",
                   dir: "corpus-rack-multipart",
                   max_input_size: max_input

  fuzzer "fuzz.rack_multipart.fast",   **RACK_COMMON_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [], afl: :pcguard
  fuzzer "fuzz.rack_multipart.cmplog", **RACK_COMMON_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [], afl: :cmplog
  fuzzer "fuzz.rack_multipart.ijon",   **RACK_COMMON_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true

  # 16-worker high-throughput fleet (fast + cmplog + ijon + 4 dedicated Python email.parser diff workers)
  [
    { id: :"mp-main",     fuzzer: "fuzz.rack_multipart.fast", role: :main, cmplog: "fuzz.rack_multipart.cmplog", schedule: "explore", afl_flags: [],          env: {}, color: "#60a5fa" },
    { id: :"mp-fast-1",   fuzzer: "fuzz.rack_multipart.fast", role: nil,   cmplog: nil,                          schedule: "fast",    afl_flags: [],          env: {}, color: "#93c5fd" },
    { id: :"mp-fast-2",   fuzzer: "fuzz.rack_multipart.fast", role: nil,   cmplog: nil,                          schedule: "coe",     afl_flags: [],          env: {}, color: "#bfdbfe" },
    { id: :"mp-fast-3",   fuzzer: "fuzz.rack_multipart.fast", role: nil,   cmplog: nil,                          schedule: "lin",     afl_flags: [],          env: {}, color: "#3b82f6" },
    { id: :"mp-fast-4",   fuzzer: "fuzz.rack_multipart.fast", role: nil,   cmplog: nil,                          schedule: "quad",    afl_flags: [],          env: {}, color: "#2563eb" },
    { id: :"mp-havoc1",   fuzzer: "fuzz.rack_multipart.fast", role: nil,   cmplog: nil,                          schedule: "explore", afl_flags: ["-L", "0"], env: {}, color: "#38bdf8" },
    { id: :"mp-pydiff-1", fuzzer: "fuzz.rack_multipart.fast", role: nil,   cmplog: nil,                          schedule: "explore", afl_flags: [],          env: { FUZZ_RACK_CHECK_PY_DIFF: "1", FUZZ_RACK_CHECK_CHUNK_DIFF: "0" }, cache_suffix: "_pydiff", color: "#a855f7" },
    { id: :"mp-pydiff-2", fuzzer: "fuzz.rack_multipart.fast", role: nil,   cmplog: nil,                          schedule: "fast",    afl_flags: [],          env: { FUZZ_RACK_CHECK_PY_DIFF: "1", FUZZ_RACK_CHECK_CHUNK_DIFF: "0" }, cache_suffix: "_pydiff", color: "#c084fc" },
    { id: :"mp-pydiff-3", fuzzer: "fuzz.rack_multipart.ijon", role: nil,   cmplog: nil,                          schedule: "explore", afl_flags: [],          env: { FUZZ_RACK_CHECK_PY_DIFF: "1", FUZZ_RACK_CHECK_CHUNK_DIFF: "0" }, cache_suffix: "_pydiff", color: "#e879f9" },
    { id: :"mp-pydiff-4", fuzzer: "fuzz.rack_multipart.fast", role: nil,   cmplog: nil,                          schedule: "rare",    afl_flags: ["-L", "0"], env: { FUZZ_RACK_CHECK_PY_DIFF: "1", FUZZ_RACK_CHECK_CHUNK_DIFF: "0" }, cache_suffix: "_pydiff", color: "#d946ef" },
    { id: :"mp-ijon-1",   fuzzer: "fuzz.rack_multipart.ijon", role: nil,   cmplog: nil,                          schedule: "explore", afl_flags: [],          env: {}, color: "#f59e0b" },
    { id: :"mp-ijon-2",   fuzzer: "fuzz.rack_multipart.ijon", role: nil,   cmplog: nil,                          schedule: "fast",    afl_flags: [],          env: {}, color: "#fbbf24" },
    { id: :"mp-ijon-3",   fuzzer: "fuzz.rack_multipart.ijon", role: nil,   cmplog: nil,                          schedule: "coe",     afl_flags: [],          env: {}, color: "#fcd34d" },
    { id: :"mp-ijon-4",   fuzzer: "fuzz.rack_multipart.ijon", role: nil,   cmplog: nil,                          schedule: "lin",     afl_flags: [],          env: {}, color: "#d97706" },
    { id: :"mp-ijon-5",   fuzzer: "fuzz.rack_multipart.ijon", role: nil,   cmplog: nil,                          schedule: "quad",    afl_flags: [],          env: {}, color: "#b45309" },
    { id: :"mp-ijon-6",   fuzzer: "fuzz.rack_multipart.ijon", role: nil,   cmplog: nil,                          schedule: "explore", afl_flags: ["-L", "0"], env: {}, color: "#f97316" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_rack_multipart, filter: :self_pass, cache_key: "#{w[:fuzzer]}#{w[:cache_suffix]}_pass"
      dict "dict/rack_multipart.dict"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**base_env.merge(w[:env]))
      color w[:color]
    end
  end
end
