#!/usr/bin/env ruby
# frozen_string_literal: true

# Hybrid Structure-Aware + Raw-Byte RubyGems Tar Campaign (`rubygems_tar_hybrid`):
#   Runs a single LibAFL LLMP sync group:
#     1. `gen-*` (4 workers): LibAFL `BytecodePluginMutator` workers mutating
#        `BytecodeMeta` in Rust, rendering valid multi-entry tar archives (real
#        octal checksums, symlinks, hardlinks, PAX `x`/`g`, GNU `LongLink`
#        `L`/`K`, USTAR `prefix`, duplicate entries, multi-hop symlink chains)
#        via dlopen'd `libtar_gen.so` (`gen_render`), executing `fuzz.tar.*`
#        directly, and broadcasting rendered archives + `BytecodeMeta` over LLMP.
#     2. `tar-*` (12 workers): `rubygems_tar` raw-byte workers ingesting
#        LLMP-broadcast tar archives and mutating them at the raw byte level
#        under ASan/UBSan/IJON/CmpLog.
#
# Usage:
#   ./campaigns/rubygems_tar_hybrid.rb validate
#   ./campaigns/rubygems_tar_hybrid.rb build
#   ./campaigns/rubygems_tar_hybrid.rb run
#   ./campaigns/rubygems_tar_hybrid.rb report

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"


non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ruby_dir = non_empty_env.call("RUBY_DIR")
max_tar_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "8192")

tar_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_tar_input.to_s,
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30"
}

TAR_BASE_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  with_ext: %w[zlib stringio],
  instrument_ruby: ["lib/rubygems:rubygems:package.rb,package/**/*.rb"]
}.freeze

TAR_RAW_OPTS = TAR_BASE_OPTS.merge(harness: "harnesses/rubygems_tar/harness.rb").freeze

RubyFuzzer.campaign "rubygems_tar_hybrid" do
  workspace "tmp/fuzz-rubygems-tar-hybrid", build_dir: "tmp/fuzz-rubygems-tar-hybrid/build"
  defaults max_input_size: max_tar_input
  after_run { report }

ruby_ref = non_empty_env.call("RUBY_REF")
ruby :cruby,
     repo: non_empty_env.call("RUBY_REPO"),
     ref: ruby_ref,
     dir: ruby_dir || (ruby_ref ? nil : "/opt/ruby")

  corpus_generator :corpus_tar_raw,
                   source: :cruby,
                   script: "harnesses/rubygems_tar/gen_seeds.rb",
                   dir: "corpus-tar-raw",
                   max_input_size: max_tar_input

  # Raw-byte tar/gzip fuzzers
  fuzzer "fuzz.tar.fast",   **TAR_RAW_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.tar.cmplog", **TAR_RAW_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [],             afl: :cmplog
  fuzzer "fuzz.tar.ijon",   **TAR_RAW_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.tar.ubsan",  **TAR_RAW_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: [:ubsan],       afl: :pcguard
  fuzzer "fuzz.tar.asan",   **TAR_RAW_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: %i[asan ubsan], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true

  # 4 LibAFL BytecodePluginMutator workers rendering tar archives via libtar_gen.so
  [
    { id: :"gen-main",  fuzzer: "fuzz.tar.fast", role: nil, schedule: "explore", only: "1", color: "#60a5fa" },
    { id: :"gen-havoc", fuzzer: "fuzz.tar.fast", role: nil, schedule: "coe",     only: "0", color: "#93c5fd" },
    { id: :"gen-ijon",  fuzzer: "fuzz.tar.ijon", role: nil, schedule: "fast",    only: "1", color: "#f59e0b" },
    { id: :"gen-asan",  fuzzer: "fuzz.tar.asan", role: nil, schedule: "explore", only: "1", color: "#fb7185" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      schedule w[:schedule]
      seeds from: :corpus_tar_raw, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict "tar.dict"
      gen_plugin "libtar_gen.so"
      max_input_size max_tar_input
      mem_limit :none
      env(**tar_env, AFL_CUSTOM_MUTATOR_ONLY: w[:only])
      color w[:color]
    end
  end

  # 12 raw-byte tar/gzip workers (mutating LLMP-synced tar archives + raw seeds)
  [
    { id: :"tar-main",    fuzzer: "fuzz.tar.fast",  role: :main, cmplog: "fuzz.tar.cmplog", schedule: "explore", afl_flags: [],          env: {}, color: "#38bdf8" },
    { id: :"tar-fast",    fuzzer: "fuzz.tar.fast",  role: nil,   cmplog: nil,               schedule: "fast",    afl_flags: [],          env: {}, color: "#7dd3fc" },
    { id: :"tar-havoc",   fuzzer: "fuzz.tar.fast",  role: nil,   cmplog: nil,               schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#bae6fd" },
    { id: :"tar-ijon-1",  fuzzer: "fuzz.tar.ijon",  role: nil,   cmplog: nil,               schedule: "explore", afl_flags: [],          env: {}, color: "#fbbf24" },
    { id: :"tar-ijon-2",  fuzzer: "fuzz.tar.ijon",  role: nil,   cmplog: nil,               schedule: "fast",    afl_flags: [],          env: {}, color: "#fcd34d" },
    { id: :"tar-ubsan-1", fuzzer: "fuzz.tar.ubsan", role: nil,   cmplog: nil,               schedule: "fast",    afl_flags: [],          env: {}, color: "#34d399" },
    { id: :"tar-ubsan-2", fuzzer: "fuzz.tar.ubsan", role: nil,   cmplog: nil,               schedule: "explore", afl_flags: [],          env: {}, color: "#10b981" },
    { id: :"tar-ubsan-3", fuzzer: "fuzz.tar.ubsan", role: nil,   cmplog: nil,               schedule: "coe",     afl_flags: [],          env: {}, color: "#6ee7b7" },
    { id: :"tar-asan-1",  fuzzer: "fuzz.tar.asan",  role: nil,   cmplog: nil,               schedule: "fast",    afl_flags: [],          env: {}, color: "#f43f5e" },
    { id: :"tar-asan-2",  fuzzer: "fuzz.tar.asan",  role: nil,   cmplog: nil,               schedule: "explore", afl_flags: [],          env: {}, color: "#e11d48" },
    { id: :"tar-asan-3",  fuzzer: "fuzz.tar.asan",  role: nil,   cmplog: nil,               schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#be123c" },
    { id: :"tar-asan-4",  fuzzer: "fuzz.tar.asan",  role: nil,   cmplog: nil,               schedule: "quad",    afl_flags: [],          env: { FUZZ_TAR_CHECK_EXCEPTIONS: "1" }, color: "#9f1239" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_tar_raw, filter: :self_pass, cache_key: "#{w[:fuzzer]}#{w[:env].empty? ? '' : '_strict'}_pass"
      dict "tar.dict"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**tar_env.merge(w[:env]))
      color w[:color]
    end
  end
end
