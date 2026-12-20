#!/usr/bin/env ruby
# frozen_string_literal: true

# Hybrid Structure-Aware + Raw-Byte MessagePack C-Ext Campaign (`msgpack_hybrid`):
#   Fuzzes `msgpack/msgpack-ruby` (`ext/msgpack/*.c` and `lib/msgpack/**/*.rb`)
#   under ASan, UBSan, `VM_CHECK_MODE`, CmpLog, and IJON across two cooperating
#   AFL++ sync groups (both with FrameShift ON for length-prefixed binary framing):
#     1. `gen` (4 workers): `msgpack_gen` bytecode-VM workers synthesizing
#        length-accurate binary MessagePack frames (all int/float/str/bin/array/
#        map/Timestamp/Bigint/Symbol/RecursiveBox/ext types).
#     2. `gen-bridge` (1 bridge worker): continuously materializes & deduplicates
#        newly discovered binary MessagePack frames into `gen-exported/`.
#     3. `afl` (12 workers): raw-byte `fast` + `cmplog` + `ijon` + `ubsan` + `asan`
#        workers ingesting exported frames via `-F` foreign sync and hammering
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

DEFAULT_RUBY_REF = "b43c5d7f6e19f52c918d2f6c554b38061cb005e8"
MSGPACK_DEFAULT_REPO = "https://github.com/msgpack/msgpack-ruby.git"
MSGPACK_DEFAULT_REF = "bbac2e4254769c2cdfc75b1eaad273917a09e878"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ruby_dir = non_empty_env.call("RUBY_DIR")
msgpack_dir = non_empty_env.call("MSGPACK_DIR") || "tmp/gems/msgpack"
max_gen_input = Integer(non_empty_env.call("FUZZ_GEN_MAX_INPUT_SIZE") || "512")
max_raw_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "4096")

gen_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_NO_AUTODICT: non_empty_env.call("FUZZ_RUBY_NO_AUTODICT") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_gen_input.to_s,
  FUZZ_MSGPACK_CHECK_CHUNK_DIFF: non_empty_env.call("FUZZ_MSGPACK_CHECK_CHUNK_DIFF") || "1",
  FUZZ_MSGPACK_CHECK_ROUNDTRIP: non_empty_env.call("FUZZ_MSGPACK_CHECK_ROUNDTRIP") || "1",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30"
}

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

MSGPACK_GEN_OPTS = MSGPACK_BASE_OPTS.merge(
  harness: "harnesses/msgpack_gen/harness.rb",
  input_formatter: "harnesses/msgpack_gen/input_formatter.rb",
  instrument_ruby: [
    "harnesses/msgpack_gen/msgpack_gen.rb",
    "harnesses/msgpack/harness.rb:msgpack_raw",
    "#{msgpack_dir}/lib"
  ]
).freeze

RubyFuzzer.campaign "msgpack_hybrid" do
  workspace "tmp/fuzz-msgpack-hybrid", build_dir: "tmp/fuzz-msgpack-hybrid/build"
  defaults max_input_size: max_raw_input
  after_run { report }

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  gem_source :msgpack,
             repo: non_empty_env.call("MSGPACK_REPO") || MSGPACK_DEFAULT_REPO,
             ref: non_empty_env.call("MSGPACK_REF") || MSGPACK_DEFAULT_REF,
             check: "ext/msgpack",
             dir: msgpack_dir

  corpus_generator :corpus_msgpack_gen,
                   source: :cruby,
                   script: "harnesses/msgpack_gen/gen_seeds.rb",
                   dir: "corpus-msgpack-gen",
                   max_input_size: max_gen_input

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

  # Bytecode-VM generator fuzzers
  fuzzer "fuzz.msgpack_gen.fast",   **MSGPACK_GEN_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [], afl: :pcguard
  fuzzer "fuzz.msgpack_gen.cmplog", **MSGPACK_GEN_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [], afl: :cmplog
  fuzzer "fuzz.msgpack_gen.ijon",   **MSGPACK_GEN_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [], afl: :pcguard

  sync_group "gen", dir: "afl-gen"
  sync_group "afl", dir: "afl", primary: true

  bridge :msgpack_gen_bridge,
         from: "gen",
         generator: "harnesses/msgpack_gen/msgpack_gen.rb",
         source: :cruby,
         fuzzer: "fuzz.msgpack_gen.fast",
         seeds_dir: "tmp/fuzz-msgpack-hybrid/gen-exported",
         worker_id: :"gen-bridge",
         max_input_size: max_raw_input,
         prefix: "mp",
         color: "#c084fc"

  # 4 bytecode MessagePack generator workers (FrameShift ON)
  [
    { id: :"gen-main",  fuzzer: "fuzz.msgpack_gen.fast", role: :main, cmplog: "fuzz.msgpack_gen.cmplog", schedule: "explore", afl_flags: [],          color: "#60a5fa" },
    { id: :"gen-fast",  fuzzer: "fuzz.msgpack_gen.fast", role: nil,   cmplog: nil,                       schedule: "fast",    afl_flags: [],          color: "#93c5fd" },
    { id: :"gen-havoc", fuzzer: "fuzz.msgpack_gen.fast", role: nil,   cmplog: nil,                       schedule: "coe",     afl_flags: ["-L", "0"], color: "#bfdbfe" },
    { id: :"gen-ijon",  fuzzer: "fuzz.msgpack_gen.ijon", role: nil,   cmplog: nil,                       schedule: "explore", afl_flags: [],          color: "#f59e0b" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "gen", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_msgpack_gen, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict :none
      max_input_size max_gen_input
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**gen_env)
      color w[:color]
    end
  end

  # 12 raw-byte C-ext workers (heavy ASan/UBSan weighting, FrameShift ON)
  [
    { id: :"mp-main",    fuzzer: "fuzz.msgpack.fast",  role: :main, cmplog: "fuzz.msgpack.cmplog", foreign: true,  schedule: "explore", afl_flags: [],          color: "#38bdf8" },
    { id: :"mp-fast",    fuzzer: "fuzz.msgpack.fast",  role: nil,   cmplog: nil,                   foreign: false, schedule: "fast",    afl_flags: [],          color: "#7dd3fc" },
    { id: :"mp-ijon-1",  fuzzer: "fuzz.msgpack.ijon",  role: nil,   cmplog: nil,                   foreign: false, schedule: "explore", afl_flags: [],          color: "#f59e0b" },
    { id: :"mp-ijon-2",  fuzzer: "fuzz.msgpack.ijon",  role: nil,   cmplog: nil,                   foreign: false, schedule: "coe",     afl_flags: ["-L", "0"], color: "#fbbf24" },
    { id: :"mp-ubsan-1", fuzzer: "fuzz.msgpack.ubsan", role: nil,   cmplog: nil,                   foreign: false, schedule: "fast",    afl_flags: [],          color: "#34d399" },
    { id: :"mp-ubsan-2", fuzzer: "fuzz.msgpack.ubsan", role: nil,   cmplog: nil,                   foreign: false, schedule: "explore", afl_flags: [],          color: "#10b981" },
    { id: :"mp-ubsan-3", fuzzer: "fuzz.msgpack.ubsan", role: nil,   cmplog: nil,                   foreign: false, schedule: "coe",     afl_flags: ["-L", "0"], color: "#059669" },
    { id: :"mp-asan-1",  fuzzer: "fuzz.msgpack.asan",  role: nil,   cmplog: nil,                   foreign: false, schedule: "fast",    afl_flags: [],          color: "#fb7185" },
    { id: :"mp-asan-2",  fuzzer: "fuzz.msgpack.asan",  role: nil,   cmplog: nil,                   foreign: false, schedule: "explore", afl_flags: [],          color: "#f43f5e" },
    { id: :"mp-asan-3",  fuzzer: "fuzz.msgpack.asan",  role: nil,   cmplog: nil,                   foreign: false, schedule: "coe",     afl_flags: ["-L", "0"], color: "#fda4af" },
    { id: :"mp-asan-4",  fuzzer: "fuzz.msgpack.asan",  role: nil,   cmplog: nil,                   foreign: false, schedule: "lin",     afl_flags: [],          color: "#e11d48" },
    { id: :"mp-asan-5",  fuzzer: "fuzz.msgpack.asan",  role: nil,   cmplog: nil,                   foreign: false, schedule: "rare",    afl_flags: [],          color: "#be123c" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_msgpack_raw, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict :none
      foreign_sync :msgpack_gen_bridge if w[:foreign]
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**raw_env)
      color w[:color]
    end
  end
end
