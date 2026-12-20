#!/usr/bin/env ruby
# frozen_string_literal: true

# RubyGems Tar / `.gem` Unpacker Campaign (`rubygems-tar`):
#   First `:ruby_afl` campaign combining:
#     - Prism AST instrumentation (`tools/ruby_afl_instrument.rb`) on
#       `lib/rubygems/package.rb`, `lib/rubygems/package/**/*.rb`, and `harness.rb`
#       with LTO-style collision-free Ruby edge IDs + `# afl:ijon_*` annotations
#     - Statically linked AFL++-instrumented `ext/zlib` + `ext/stringio`
#
#   Runs in AFL++ persistent mode (`__AFL_LOOP(1000)`) across a 16-worker mixed
#   fleet (`fast` + `cmplog` + `ijon` + `ubsan` + `asan`).
#
# Usage:
#   ./campaigns/rubygems_tar.rb validate
#   ./campaigns/rubygems_tar.rb build
#   ./campaigns/rubygems_tar.rb run
#   ./campaigns/rubygems_tar.rb report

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

TAR_COMMON_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  harness: "harnesses/rubygems_tar/harness.rb",
  with_ext: %w[zlib stringio],
  instrument_ruby: ["lib/rubygems:rubygems:package.rb,package/**/*.rb"]
}.freeze

RubyFuzzer.campaign "rubygems-tar" do
  workspace "tmp/fuzz-rubygems-tar", build_dir: "tmp/fuzz-rubygems-tar/build"
  defaults max_input_size: max_input
  after_run { report }

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  corpus_generator :corpus_tar,
                   source: :cruby,
                   script: "harnesses/rubygems_tar/gen_seeds.rb",
                   dir: "corpus-tar",
                   max_input_size: max_input

  fuzzer "fuzz.tar.fast",   **TAR_COMMON_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.tar.cmplog", **TAR_COMMON_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [],             afl: :cmplog
  fuzzer "fuzz.tar.ijon",   **TAR_COMMON_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.tar.ubsan",  **TAR_COMMON_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: [:ubsan],       afl: :pcguard
  fuzzer "fuzz.tar.asan",   **TAR_COMMON_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: %i[asan ubsan], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true

  # 16-worker mixed fleet (4 fast/cmplog + 4 ijon + 4 ubsan + 4 asan)
  [
    { id: :"tar-main",    fuzzer: "fuzz.tar.fast",  role: :main, cmplog: "fuzz.tar.cmplog", schedule: "explore", afl_flags: [],          env: {}, color: "#60a5fa" },
    { id: :"tar-fast-1",  fuzzer: "fuzz.tar.fast",  role: nil,   cmplog: nil,               schedule: "fast",    afl_flags: [],          env: {}, color: "#93c5fd" },
    { id: :"tar-havoc",   fuzzer: "fuzz.tar.fast",  role: nil,   cmplog: nil,               schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#bfdbfe" },
    { id: :"tar-lin",     fuzzer: "fuzz.tar.fast",  role: nil,   cmplog: nil,               schedule: "lin",     afl_flags: [],          env: {}, color: "#dbeafe" },
    { id: :"tar-ijon-1",  fuzzer: "fuzz.tar.ijon",  role: nil,   cmplog: nil,               schedule: "explore", afl_flags: [],          env: {}, color: "#f59e0b" },
    { id: :"tar-ijon-2",  fuzzer: "fuzz.tar.ijon",  role: nil,   cmplog: nil,               schedule: "fast",    afl_flags: [],          env: {}, color: "#fbbf24" },
    { id: :"tar-ijon-3",  fuzzer: "fuzz.tar.ijon",  role: nil,   cmplog: nil,               schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#fcd34d" },
    { id: :"tar-ijon-4",  fuzzer: "fuzz.tar.ijon",  role: nil,   cmplog: nil,               schedule: "rare",    afl_flags: [],          env: {}, color: "#d97706" },
    { id: :"tar-ubsan-1", fuzzer: "fuzz.tar.ubsan", role: nil,   cmplog: nil,               schedule: "fast",    afl_flags: [],          env: {}, color: "#34d399" },
    { id: :"tar-ubsan-2", fuzzer: "fuzz.tar.ubsan", role: nil,   cmplog: nil,               schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#10b981" },
    { id: :"tar-ubsan-3", fuzzer: "fuzz.tar.ubsan", role: nil,   cmplog: nil,               schedule: "lin",     afl_flags: [],          env: {}, color: "#059669" },
    { id: :"tar-ubsan-4", fuzzer: "fuzz.tar.ubsan", role: nil,   cmplog: nil,               schedule: "exploit", afl_flags: [],          env: {}, color: "#047857" },
    { id: :"tar-asan-1",  fuzzer: "fuzz.tar.asan",  role: nil,   cmplog: nil,               schedule: "fast",    afl_flags: [],          env: {}, color: "#f472b6" },
    { id: :"tar-asan-2",  fuzzer: "fuzz.tar.asan",  role: nil,   cmplog: nil,               schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#ec4899" },
    { id: :"tar-asan-3",  fuzzer: "fuzz.tar.asan",  role: nil,   cmplog: nil,               schedule: "lin",     afl_flags: [],          env: {}, color: "#db2777" },
    { id: :"tar-asan-4",  fuzzer: "fuzz.tar.asan",  role: nil,   cmplog: nil,               schedule: "rare",    afl_flags: [],          env: { FUZZ_TAR_CHECK_EXCEPTIONS: "1" }, color: "#be185d" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      dict "tar.dict"
      seeds from: :corpus_tar, filter: :self_pass, cache_key: "#{w[:fuzzer]}#{w[:env].empty? ? '' : '_strict'}_pass"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**base_env.merge(w[:env]))
      color w[:color]
    end
  end
end
