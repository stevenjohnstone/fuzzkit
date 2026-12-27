#!/usr/bin/env ruby
# frozen_string_literal: true

# Hybrid Structure-Aware + Raw-Byte MessagePack C-Ext Campaign (`msgpack_hybrid`):
#   Fuzzes `msgpack/msgpack-ruby` (`ext/msgpack/*.c` and `lib/msgpack/**/*.rb`)
#   under ASan, UBSan, `VM_CHECK_MODE`, CmpLog, and IJON in a single LibAFL
#   LLMP sync group:
#     1. `gen-*` (4 workers): LibAFL `BytecodePluginMutator` workers mutating
#        `BytecodeMeta` in Rust, rendering length-accurate binary MessagePack
#        frames via dlopen'd `libmsgpack_gen.so` (`gen_render`), executing
#        `fuzz.msgpack.*` directly, and broadcasting rendered frames +
#        `BytecodeMeta` over LLMP.
#     2. `mp-*` (12 workers): raw-byte `fast` + `cmplog` + `ijon` + `ubsan` +
#        `asan` workers ingesting LLMP-broadcast frames and hammering
#        truncations, length overflows, streaming chunk splits, and GC marking.
#
# Usage:
#   ./campaigns/msgpack_hybrid.rb validate
#   ./campaigns/msgpack_hybrid.rb build
#   ./campaigns/msgpack_hybrid.rb run
#   ./campaigns/msgpack_hybrid.rb report

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

MSGPACK_DEFAULT_REPO = "https://github.com/msgpack/msgpack-ruby.git"
MSGPACK_DEFAULT_REF = "bbac2e4254769c2cdfc75b1eaad273917a09e878"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ruby_dir = non_empty_env.call("RUBY_DIR")
msgpack_dir = non_empty_env.call("MSGPACK_DIR") || "tmp/gems/msgpack"
max_raw_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "4096")

raw_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_raw_input.to_s,
  FUZZ_MSGPACK_CHECK_CHUNK_DIFF: non_empty_env.call("FUZZ_MSGPACK_CHECK_CHUNK_DIFF") || "1",
  FUZZ_MSGPACK_CHECK_ROUNDTRIP: non_empty_env.call("FUZZ_MSGPACK_CHECK_ROUNDTRIP") || "1",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30"
}

MSGPACK_BASE_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  with_ext: %w[stringio],
  gem_dirs: [msgpack_dir]
}.freeze

MSGPACK_RAW_OPTS = MSGPACK_BASE_OPTS.merge(
  harness: "harnesses/msgpack/harness.rb",
  instrument_ruby: [
    "#{msgpack_dir}/lib"
  ]
).freeze

RubyFuzzer.campaign "msgpack_hybrid" do
  workspace "tmp/fuzz-msgpack-hybrid", build_dir: "tmp/fuzz-msgpack-hybrid/build"
  defaults max_input_size: max_raw_input
  after_run { report }

ruby_ref = non_empty_env.call("RUBY_REF")
ruby :cruby,
     repo: non_empty_env.call("RUBY_REPO"),
     ref: ruby_ref,
     dir: ruby_dir || (ruby_ref ? nil : "/opt/ruby")

  gem_source :msgpack,
             repo: non_empty_env.call("MSGPACK_REPO") || MSGPACK_DEFAULT_REPO,
             ref: non_empty_env.call("MSGPACK_REF") || MSGPACK_DEFAULT_REF,
             check: "ext/msgpack",
             dir: msgpack_dir

  corpus_generator :corpus_msgpack_raw,
                   source: :cruby,
                   script: "harnesses/msgpack/gen_seeds.rb",
                   dir: "corpus-msgpack-raw",
                   max_input_size: max_raw_input

  # Raw-byte C-ext fuzzers (fast + cmplog + ijon + ubsan + asan)
  fuzzer "fuzz.msgpack.fast",   **MSGPACK_RAW_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.msgpack.cmplog", **MSGPACK_RAW_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [],             afl: :cmplog
  fuzzer "fuzz.msgpack.ijon",   **MSGPACK_RAW_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.msgpack.ubsan",  **MSGPACK_RAW_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: [:ubsan],       afl: :pcguard
  fuzzer "fuzz.msgpack.asan",   **MSGPACK_RAW_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: %i[asan ubsan], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true

  # 4 LibAFL BytecodePluginMutator workers rendering MessagePack via libmsgpack_gen.so
  [
    { id: :"gen-main",  fuzzer: "fuzz.msgpack.fast", role: nil, schedule: "explore", only: "1", color: "#60a5fa" },
    { id: :"gen-fast",  fuzzer: "fuzz.msgpack.fast", role: nil, schedule: "fast",    only: "1", color: "#93c5fd" },
    { id: :"gen-havoc", fuzzer: "fuzz.msgpack.fast", role: nil, schedule: "coe",     only: "0", color: "#bfdbfe" },
    { id: :"gen-ijon",  fuzzer: "fuzz.msgpack.ijon", role: nil, schedule: "explore", only: "1", color: "#f59e0b" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      schedule w[:schedule]
      seeds from: :corpus_msgpack_raw, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict :none
      gen_plugin "libmsgpack_gen.so"
      max_input_size max_raw_input
      mem_limit :none
      env(**raw_env, AFL_CUSTOM_MUTATOR_ONLY: w[:only])
      color w[:color]
    end
  end

  # 12 raw-byte C-ext workers (heavy ASan/UBSan weighting)
  [
    { id: :"mp-main",    fuzzer: "fuzz.msgpack.fast",  role: :main, cmplog: "fuzz.msgpack.cmplog", schedule: "explore", afl_flags: [],          color: "#38bdf8" },
    { id: :"mp-fast",    fuzzer: "fuzz.msgpack.fast",  role: nil,   cmplog: nil,                   schedule: "fast",    afl_flags: [],          color: "#7dd3fc" },
    { id: :"mp-ijon-1",  fuzzer: "fuzz.msgpack.ijon",  role: nil,   cmplog: nil,                   schedule: "explore", afl_flags: [],          color: "#f59e0b" },
    { id: :"mp-ijon-2",  fuzzer: "fuzz.msgpack.ijon",  role: nil,   cmplog: nil,                   schedule: "coe",     afl_flags: ["-L", "0"], color: "#fbbf24" },
    { id: :"mp-ubsan-1", fuzzer: "fuzz.msgpack.ubsan", role: nil,   cmplog: nil,                   schedule: "fast",    afl_flags: [],          color: "#34d399" },
    { id: :"mp-ubsan-2", fuzzer: "fuzz.msgpack.ubsan", role: nil,   cmplog: nil,                   schedule: "explore", afl_flags: [],          color: "#10b981" },
    { id: :"mp-ubsan-3", fuzzer: "fuzz.msgpack.ubsan", role: nil,   cmplog: nil,                   schedule: "coe",     afl_flags: ["-L", "0"], color: "#059669" },
    { id: :"mp-asan-1",  fuzzer: "fuzz.msgpack.asan",  role: nil,   cmplog: nil,                   schedule: "fast",    afl_flags: [],          color: "#fb7185" },
    { id: :"mp-asan-2",  fuzzer: "fuzz.msgpack.asan",  role: nil,   cmplog: nil,                   schedule: "explore", afl_flags: [],          color: "#f43f5e" },
    { id: :"mp-asan-3",  fuzzer: "fuzz.msgpack.asan",  role: nil,   cmplog: nil,                   schedule: "coe",     afl_flags: ["-L", "0"], color: "#fda4af" },
    { id: :"mp-asan-4",  fuzzer: "fuzz.msgpack.asan",  role: nil,   cmplog: nil,                   schedule: "lin",     afl_flags: [],          color: "#e11d48" },
    { id: :"mp-asan-5",  fuzzer: "fuzz.msgpack.asan",  role: nil,   cmplog: nil,                   schedule: "rare",    afl_flags: [],          color: "#be123c" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_msgpack_raw, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict :none
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**raw_env)
      color w[:color]
    end
  end
end
