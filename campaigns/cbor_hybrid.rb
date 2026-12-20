#!/usr/bin/env ruby
# frozen_string_literal: true

# Hybrid Structure-Aware + Raw-Byte CBOR C-Ext Campaign (`cbor_hybrid`):
#   Fuzzes `cabo/cbor-ruby` (`0.6.2.2`, `ext/cbor/*.c` and `lib/cbor/**/*.rb`)
#   under ASan, UBSan, `VM_CHECK_MODE`, CmpLog, and IJON across two cooperating
#   AFL++ sync groups (both with FrameShift ON for length-prefixed binary framing):
#     1. `gen` (4 workers): `CborGen` bytecode-VM workers synthesizing
#        length-accurate binary CBOR frames across all 8 major types (ints,
#        definite/indefinite byte & UTF-8 strings, definite/indefinite arrays &
#        maps, semantic tags 1/2/3/24/32/35/55799, simple values, float16/32/64).
#     2. `gen-bridge` (1 bridge worker): exports materialized CBOR frames into
#        `gen-exported/`.
#     3. `afl` (12 workers): raw-byte `fast` + `cmplog` + `ijon` + `ubsan` + `asan`
#        workers ingesting exported frames via `-F` foreign sync and hammering
#        truncations, length overflows, indefinite-length chunking, streaming
#        chunk splits, tag reconstruction, and GC marking.
#
# Usage:
#   ./campaigns/cbor_hybrid.rb validate
#   ./campaigns/cbor_hybrid.rb build
#   ./campaigns/cbor_hybrid.rb run --detach
#   ./campaigns/cbor_hybrid.rb report

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_RUBY_REF = "b43c5d7f6e19f52c918d2f6c554b38061cb005e8"
CBOR_DEFAULT_REPO = "https://github.com/cabo/cbor-ruby.git"
CBOR_DEFAULT_REF = "a62ff824bc59335a2e6b659d83a6f0f07d91e84f"
# TODO: remove temporary ruby/uri pin once DEFAULT_RUBY_REF bundles ruby/uri#287 (374d3b0).
URI_DEFAULT_REPO = "https://github.com/ruby/uri.git"
URI_DEFAULT_REF = "5bdbff46c6532bf6117e45e8ba0aa3be09f310a7"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ruby_dir = non_empty_env.call("RUBY_DIR")
cbor_dir = non_empty_env.call("CBOR_DIR") || "tmp/gems/cbor-ruby"
uri_dir = non_empty_env.call("URI_DIR") || "tmp/gems/uri"
max_gen_input = Integer(non_empty_env.call("FUZZ_GEN_MAX_INPUT_SIZE") || "512")
max_raw_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "4096")

base_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_CBOR_CHECK_CHUNK_DIFF: non_empty_env.call("FUZZ_CBOR_CHECK_CHUNK_DIFF") || "1",
  FUZZ_CBOR_CHECK_ROUNDTRIP: non_empty_env.call("FUZZ_CBOR_CHECK_ROUNDTRIP") || "1",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30"
}

gen_env = base_env.merge(
  FUZZ_RUBY_NO_AUTODICT: non_empty_env.call("FUZZ_RUBY_NO_AUTODICT") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_gen_input.to_s
)
raw_env = base_env.merge(FUZZ_RUBY_MAX_INPUT_SIZE: max_raw_input.to_s)

CBOR_BASE_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  with_ext: %w[stringio strscan],
  gem_dirs: [cbor_dir, uri_dir]
}.freeze

CBOR_RAW_OPTS = CBOR_BASE_OPTS.merge(
  harness: "harnesses/cbor/harness.rb",
  instrument_ruby: [
    "#{cbor_dir}/lib"
  ]
).freeze

CBOR_GEN_OPTS = CBOR_BASE_OPTS.merge(
  harness: "harnesses/cbor_gen/harness.rb",
  input_formatter: "harnesses/cbor_gen/input_formatter.rb",
  instrument_ruby: [
    "harnesses/cbor_gen/cbor_gen.rb",
    "harnesses/cbor/harness.rb:cbor_raw",
    "#{cbor_dir}/lib"
  ]
).freeze

RubyFuzzer.campaign "cbor_hybrid" do
  workspace "tmp/fuzz-cbor-hybrid", build_dir: "tmp/fuzz-cbor-hybrid/build"
  defaults max_input_size: max_raw_input
  after_run { report }

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  gem_source :cbor,
             repo: non_empty_env.call("CBOR_REPO") || CBOR_DEFAULT_REPO,
             ref: non_empty_env.call("CBOR_REF") || CBOR_DEFAULT_REF,
             check: "ext/cbor",
             dir: cbor_dir

  gem_source :uri,
             repo: non_empty_env.call("URI_REPO") || URI_DEFAULT_REPO,
             ref: non_empty_env.call("URI_REF") || URI_DEFAULT_REF,
             check: "lib/uri.rb",
             dir: uri_dir

  corpus_generator :corpus_cbor_gen,
                   source: :cruby,
                   script: "harnesses/cbor_gen/gen_seeds.rb",
                   dir: "corpus-cbor-gen",
                   max_input_size: max_gen_input

  corpus_generator :corpus_cbor_raw,
                   source: :cruby,
                   script: "harnesses/cbor/gen_seeds.rb",
                   dir: "corpus-cbor-raw",
                   max_input_size: max_raw_input

  # Raw-byte C-ext fuzzers (fast + cmplog + ijon + ubsan + asan)
  fuzzer "fuzz.cbor.fast",   **CBOR_RAW_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.cbor.cmplog", **CBOR_RAW_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [],             afl: :cmplog
  fuzzer "fuzz.cbor.ijon",   **CBOR_RAW_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.cbor.ubsan",  **CBOR_RAW_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: [:ubsan],       afl: :pcguard, cflags: ["-fsanitize-ignorelist=/ruby-fuzzer/harnesses/cbor/ubsan_ignorelist.txt"]
  fuzzer "fuzz.cbor.asan",   **CBOR_RAW_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: %i[asan ubsan], afl: :pcguard, cflags: ["-fsanitize-ignorelist=/ruby-fuzzer/harnesses/cbor/ubsan_ignorelist.txt"]

  # Bytecode-VM generator fuzzers
  fuzzer "fuzz.cbor_gen.fast",   **CBOR_GEN_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [], afl: :pcguard
  fuzzer "fuzz.cbor_gen.cmplog", **CBOR_GEN_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [], afl: :cmplog
  fuzzer "fuzz.cbor_gen.ijon",   **CBOR_GEN_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [], afl: :pcguard

  sync_group "gen", dir: "afl-gen"
  sync_group "afl", dir: "afl", primary: true

  bridge :cbor_gen_bridge,
         from: "gen",
         generator: "harnesses/cbor_gen/cbor_gen.rb",
         source: :cruby,
         fuzzer: "fuzz.cbor_gen.fast",
         seeds_dir: "tmp/fuzz-cbor-hybrid/gen-exported",
         worker_id: :"gen-bridge",
         max_input_size: max_raw_input,
         prefix: "cb",
         color: "#c084fc"

  # 4 bytecode CBOR generator workers (FrameShift ON)
  [
    { id: :"gen-main",  fuzzer: "fuzz.cbor_gen.fast", role: :main, cmplog: "fuzz.cbor_gen.cmplog", schedule: "explore", afl_flags: [],          color: "#60a5fa" },
    { id: :"gen-fast",  fuzzer: "fuzz.cbor_gen.fast", role: nil,   cmplog: nil,                    schedule: "fast",    afl_flags: [],          color: "#93c5fd" },
    { id: :"gen-havoc", fuzzer: "fuzz.cbor_gen.fast", role: nil,   cmplog: nil,                    schedule: "coe",     afl_flags: ["-L", "0"], color: "#bfdbfe" },
    { id: :"gen-ijon",  fuzzer: "fuzz.cbor_gen.ijon", role: nil,   cmplog: nil,                    schedule: "explore", afl_flags: [],          color: "#f59e0b" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "gen", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_cbor_gen, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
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
    { id: :"cb-main",    fuzzer: "fuzz.cbor.fast",  role: :main, cmplog: "fuzz.cbor.cmplog", foreign: true,  schedule: "explore", afl_flags: [],          color: "#38bdf8" },
    { id: :"cb-fast",    fuzzer: "fuzz.cbor.fast",  role: nil,   cmplog: nil,                foreign: false, schedule: "fast",    afl_flags: [],          color: "#7dd3fc" },
    { id: :"cb-ijon-1",  fuzzer: "fuzz.cbor.ijon",  role: nil,   cmplog: nil,                foreign: false, schedule: "explore", afl_flags: [],          color: "#f59e0b" },
    { id: :"cb-ijon-2",  fuzzer: "fuzz.cbor.ijon",  role: nil,   cmplog: nil,                foreign: false, schedule: "coe",     afl_flags: ["-L", "0"], color: "#fbbf24" },
    { id: :"cb-ubsan-1", fuzzer: "fuzz.cbor.ubsan", role: nil,   cmplog: nil,                foreign: false, schedule: "fast",    afl_flags: [],          color: "#34d399" },
    { id: :"cb-ubsan-2", fuzzer: "fuzz.cbor.ubsan", role: nil,   cmplog: nil,                foreign: false, schedule: "explore", afl_flags: [],          color: "#10b981" },
    { id: :"cb-ubsan-3", fuzzer: "fuzz.cbor.ubsan", role: nil,   cmplog: nil,                foreign: false, schedule: "coe",     afl_flags: ["-L", "0"], color: "#059669" },
    { id: :"cb-asan-1",  fuzzer: "fuzz.cbor.asan",  role: nil,   cmplog: nil,                foreign: false, schedule: "fast",    afl_flags: [],          color: "#fb7185" },
    { id: :"cb-asan-2",  fuzzer: "fuzz.cbor.asan",  role: nil,   cmplog: nil,                foreign: false, schedule: "explore", afl_flags: [],          color: "#f43f5e" },
    { id: :"cb-asan-3",  fuzzer: "fuzz.cbor.asan",  role: nil,   cmplog: nil,                foreign: false, schedule: "coe",     afl_flags: ["-L", "0"], color: "#fda4af" },
    { id: :"cb-asan-4",  fuzzer: "fuzz.cbor.asan",  role: nil,   cmplog: nil,                foreign: false, schedule: "lin",     afl_flags: [],          color: "#e11d48" },
    { id: :"cb-asan-5",  fuzzer: "fuzz.cbor.asan",  role: nil,   cmplog: nil,                foreign: false, schedule: "rare",    afl_flags: [],          color: "#be123c" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_cbor_raw, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict :none
      foreign_sync :cbor_gen_bridge if w[:foreign]
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**raw_env)
      color w[:color]
    end
  end
end
