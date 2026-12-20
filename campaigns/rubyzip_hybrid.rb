#!/usr/bin/env ruby
# frozen_string_literal: true

# Hybrid Bytecode-VM + Raw-Byte `rubyzip` Fuzzing Campaign (`rubyzip_hybrid`):
#   Fuzzes `rubyzip/rubyzip` (`3.8.0` — Central Directory, InputStream, bulk
#   `extract_all`, `Entry#extract`, Inflater bounds, Zip64/extra fields, and
#   AES/ZipCrypto decryption) with a sandboxed in-memory Python `zipfile`
#   differential oracle and per-worker memory cap (`mem_limit 1024`).
#
#   Two cooperating AFL++ sync groups (FrameShift ON for binary ZIP offsets):
#     1. `gen` (4 workers): `ZipGen` BytecodeVM synthesizing length- & CRC32-
#        accurate ZIPs (0..5 entries) with traversal/symlink names, AES/ZipCrypto,
#        extra fields, spoofed sizes, and LFH-vs-CD mismatches.
#     2. `gen-bridge` (1 bridge worker): exports generated ZIPs into `gen-exported/`.
#     3. `afl` (8 workers): raw-byte `fast` + `cmplog` + `ijon` workers ingesting
#        exported ZIPs via `-F` foreign sync and hammering binary framing & sizes.
#
# Usage:
#   ./campaigns/rubyzip_hybrid.rb validate
#   ./campaigns/rubyzip_hybrid.rb build
#   ./campaigns/rubyzip_hybrid.rb run --detach
#   ./campaigns/rubyzip_hybrid.rb report

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_RUBY_REF = "b43c5d7f6e19f52c918d2f6c554b38061cb005e8"
RUBYZIP_DEFAULT_REPO = "https://github.com/rubyzip/rubyzip.git"
RUBYZIP_DEFAULT_REF = "154193b6b4b6a17db64d1407f6d6b105b2f3d049"
BASE64_DEFAULT_REPO = "https://github.com/ruby/base64.git"
BASE64_DEFAULT_REF = "1d79eefff911092d1d3420721fc527bd3d4f374f"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ruby_dir = non_empty_env.call("RUBY_DIR")
rubyzip_dir = non_empty_env.call("RUBYZIP_DIR") || "tmp/gems/rubyzip"
base64_dir = non_empty_env.call("BASE64_DIR") || "tmp/gems/base64"
max_gen_input = Integer(non_empty_env.call("FUZZ_GEN_MAX_INPUT_SIZE") || "256")
max_raw_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "4096")

base_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBYZIP_CHECK_PY: non_empty_env.call("FUZZ_RUBYZIP_CHECK_PY") || "0",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30"
}

gen_env = base_env.merge(
  FUZZ_RUBY_NO_AUTODICT: non_empty_env.call("FUZZ_RUBY_NO_AUTODICT") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_gen_input.to_s
)
raw_env = base_env.merge(FUZZ_RUBY_MAX_INPUT_SIZE: max_raw_input.to_s)

RUBYZIP_BASE_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  with_ext: %w[stringio zlib openssl json etc pathname],
  gem_dirs: [rubyzip_dir, base64_dir]
}.freeze

RUBYZIP_INSTRUMENT = [
  "#{rubyzip_dir}/lib/zip:zip"
].freeze

RUBYZIP_RAW_OPTS = RUBYZIP_BASE_OPTS.merge(
  harness: "harnesses/rubyzip/harness.rb",
  instrument_ruby: RUBYZIP_INSTRUMENT
).freeze

RUBYZIP_GEN_OPTS = RUBYZIP_BASE_OPTS.merge(
  harness: "harnesses/rubyzip_gen/harness.rb",
  input_formatter: "harnesses/rubyzip_gen/input_formatter.rb",
  instrument_ruby: [
    "harnesses/rubyzip_gen/zip_gen.rb",
    "harnesses/rubyzip/harness.rb:rubyzip_raw"
  ] + RUBYZIP_INSTRUMENT
).freeze

RubyFuzzer.campaign "rubyzip_hybrid" do
  workspace "tmp/fuzz-rubyzip-hybrid", build_dir: "tmp/fuzz-rubyzip-hybrid/build"
  defaults max_input_size: max_raw_input
  after_run { report }

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  gem_source :rubyzip,
             repo: non_empty_env.call("RUBYZIP_REPO") || RUBYZIP_DEFAULT_REPO,
             ref: non_empty_env.call("RUBYZIP_REF") || RUBYZIP_DEFAULT_REF,
             check: "lib/zip.rb",
             dir: rubyzip_dir

  gem_source :base64,
             repo: non_empty_env.call("BASE64_REPO") || BASE64_DEFAULT_REPO,
             ref: non_empty_env.call("BASE64_REF") || BASE64_DEFAULT_REF,
             check: "lib/base64.rb",
             dir: base64_dir

  corpus_generator :corpus_rubyzip_gen,
                   source: :cruby,
                   script: "harnesses/rubyzip_gen/gen_seeds.rb",
                   dir: "corpus-rubyzip-gen",
                   max_input_size: max_gen_input

  corpus_generator :corpus_rubyzip_raw,
                   source: :cruby,
                   script: "harnesses/rubyzip/gen_seeds.rb",
                   dir: "corpus-rubyzip-raw",
                   max_input_size: max_raw_input

  # Raw-byte fuzzers
  fuzzer "fuzz.rubyzip.fast",   **RUBYZIP_RAW_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [], afl: :pcguard
  fuzzer "fuzz.rubyzip.cmplog", **RUBYZIP_RAW_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [], afl: :cmplog
  fuzzer "fuzz.rubyzip.ijon",   **RUBYZIP_RAW_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [], afl: :pcguard

  # Bytecode-VM generator fuzzers
  fuzzer "fuzz.rubyzip_gen.fast",   **RUBYZIP_GEN_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [], afl: :pcguard
  fuzzer "fuzz.rubyzip_gen.cmplog", **RUBYZIP_GEN_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [], afl: :cmplog
  fuzzer "fuzz.rubyzip_gen.ijon",   **RUBYZIP_GEN_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [], afl: :pcguard

  sync_group "gen", dir: "afl-gen"
  sync_group "afl", dir: "afl", primary: true

  bridge :rubyzip_gen_bridge,
         from: "gen",
         generator: "harnesses/rubyzip_gen/zip_gen.rb",
         source: :cruby,
         fuzzer: "fuzz.rubyzip_gen.fast",
         seeds_dir: "tmp/fuzz-rubyzip-hybrid/gen-exported",
         worker_id: :"gen-bridge",
         max_input_size: max_raw_input,
         prefix: "zip",
         color: "#c084fc"

  # 4 BytecodeVM ZIP generator workers (FrameShift ON, 1 GiB worker cap)
  [
    { id: :"gen-main",  fuzzer: "fuzz.rubyzip_gen.fast", role: :main, cmplog: "fuzz.rubyzip_gen.cmplog", schedule: "explore", afl_flags: [],          color: "#60a5fa" },
    { id: :"gen-fast",  fuzzer: "fuzz.rubyzip_gen.fast", role: nil,   cmplog: nil,                       schedule: "fast",    afl_flags: [],          color: "#93c5fd" },
    { id: :"gen-havoc", fuzzer: "fuzz.rubyzip_gen.fast", role: nil,   cmplog: nil,                       schedule: "coe",     afl_flags: ["-L", "0"], color: "#bfdbfe" },
    { id: :"gen-ijon",  fuzzer: "fuzz.rubyzip_gen.ijon", role: nil,   cmplog: nil,                       schedule: "explore", afl_flags: [],          color: "#f59e0b" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "gen", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_rubyzip_gen, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict :none
      max_input_size max_gen_input
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit 1024
      env(**gen_env)
      color w[:color]
    end
  end

  # 8 raw-byte ZIP workers (FrameShift ON, 1 GiB worker cap)
  [
    { id: :"zip-main",   fuzzer: "fuzz.rubyzip.fast", role: :main, cmplog: "fuzz.rubyzip.cmplog", foreign: true,  schedule: "explore", afl_flags: [],          color: "#38bdf8" },
    { id: :"zip-fast-1", fuzzer: "fuzz.rubyzip.fast", role: nil,   cmplog: nil,                   foreign: false, schedule: "fast",    afl_flags: [],          color: "#7dd3fc" },
    { id: :"zip-fast-2", fuzzer: "fuzz.rubyzip.fast", role: nil,   cmplog: nil,                   foreign: false, schedule: "coe",     afl_flags: ["-L", "0"], color: "#0ea5e9" },
    { id: :"zip-fast-3", fuzzer: "fuzz.rubyzip.fast", role: nil,   cmplog: nil,                   foreign: false, schedule: "lin",     afl_flags: [],          color: "#0284c7" },
    { id: :"zip-fast-4", fuzzer: "fuzz.rubyzip.fast", role: nil,   cmplog: nil,                   foreign: false, schedule: "rare",    afl_flags: [],          color: "#0369a1" },
    { id: :"zip-ijon-1", fuzzer: "fuzz.rubyzip.ijon", role: nil,   cmplog: nil,                   foreign: false, schedule: "explore", afl_flags: [],          color: "#f59e0b" },
    { id: :"zip-ijon-2", fuzzer: "fuzz.rubyzip.ijon", role: nil,   cmplog: nil,                   foreign: false, schedule: "coe",     afl_flags: ["-L", "0"], color: "#fbbf24" },
    { id: :"zip-ijon-3", fuzzer: "fuzz.rubyzip.ijon", role: nil,   cmplog: nil,                   foreign: false, schedule: "fast",    afl_flags: [],          color: "#d97706" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_rubyzip_raw, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict "harnesses/rubyzip/zip.dict"
      foreign_sync :rubyzip_gen_bridge if w[:foreign]
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit 1024
      env(**raw_env)
      color w[:color]
    end
  end
end
