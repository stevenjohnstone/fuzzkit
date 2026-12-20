#!/usr/bin/env ruby
# frozen_string_literal: true

# Hybrid Bytecode-VM + Raw-Byte Liquid Fuzzing Campaign (`liquid_hybrid`):
#   Fuzzes `Shopify/liquid` `main` (`v5.14.1+`, `:strict2` + `:lax` + `SelfDrop`
#   + `ResourceLimits` + `StandardFilters`) across two cooperating AFL++ sync groups:
#     1. `gen` (4 workers): `liquid_gen` BytecodeVM synthesizing syntactically
#        rich (and boundary) Liquid templates covering all tags, filters,
#        expressions, Drops, `self`, partials, and whitespace trimming.
#     2. `gen-bridge` (1 bridge worker): continuously materializes & deduplicates
#        newly discovered Liquid templates into `gen-exported/`.
#     3. `afl` (8 workers): raw-byte `fast` + `cmplog` + `ijon` workers ingesting
#        exported templates via `-F` foreign sync and hammering parser/lexer edge
#        cases, `:strict2` vs `:lax` differentials, `ResourceLimits`, and encoding.
#
# Usage:
#   ./campaigns/liquid_hybrid.rb validate
#   ./campaigns/liquid_hybrid.rb build
#   ./campaigns/liquid_hybrid.rb run
#   ./campaigns/liquid_hybrid.rb report

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_RUBY_REF = "b43c5d7f6e19f52c918d2f6c554b38061cb005e8"
LIQUID_DEFAULT_REPO = "https://github.com/Shopify/liquid.git"
LIQUID_DEFAULT_REF = "7e1eba28cd217cb92b4024b8b2e715775a88997a"
BASE64_DEFAULT_REPO = "https://github.com/ruby/base64.git"
BASE64_DEFAULT_REF = "1d79eefff911092d1d3420721fc527bd3d4f374f"
BIGDECIMAL_DEFAULT_REPO = "https://github.com/ruby/bigdecimal.git"
BIGDECIMAL_DEFAULT_REF = "7d0099bf22056e0f2bfa108db413a4a9d8908190"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ruby_dir = non_empty_env.call("RUBY_DIR")
liquid_dir = non_empty_env.call("LIQUID_DIR") || "tmp/gems/liquid"
base64_dir = non_empty_env.call("BASE64_DIR") || "tmp/gems/base64"
bigdecimal_dir = non_empty_env.call("BIGDECIMAL_DIR") || "tmp/gems/bigdecimal"
max_gen_input = Integer(non_empty_env.call("FUZZ_GEN_MAX_INPUT_SIZE") || "256")
max_raw_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "4096")

base_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_LIQUID_CHECK_DIFF: non_empty_env.call("FUZZ_LIQUID_CHECK_DIFF") || "1",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30",
  AFL_FRAMESHIFT_DISABLE: non_empty_env.call("AFL_FRAMESHIFT_DISABLE") || "1"
}

gen_env = base_env.merge(
  FUZZ_RUBY_NO_AUTODICT: non_empty_env.call("FUZZ_RUBY_NO_AUTODICT") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_gen_input.to_s
)
raw_env = base_env.merge(FUZZ_RUBY_MAX_INPUT_SIZE: max_raw_input.to_s)

LIQUID_BASE_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  with_ext: %w[stringio strscan date cgi/escape],
  gem_dirs: [liquid_dir, base64_dir, bigdecimal_dir]
}.freeze

LIQUID_INSTRUMENT = [
  "#{liquid_dir}/lib/liquid:liquid"
].freeze

LIQUID_RAW_OPTS = LIQUID_BASE_OPTS.merge(
  harness: "harnesses/liquid/harness.rb",
  instrument_ruby: LIQUID_INSTRUMENT
).freeze

LIQUID_GEN_OPTS = LIQUID_BASE_OPTS.merge(
  harness: "harnesses/liquid_gen/harness.rb",
  input_formatter: "harnesses/liquid_gen/input_formatter.rb",
  instrument_ruby: [
    "harnesses/liquid_gen/liquid_gen.rb",
    "harnesses/liquid/harness.rb:liquid_raw"
  ] + LIQUID_INSTRUMENT
).freeze

RubyFuzzer.campaign "liquid_hybrid" do
  workspace "tmp/fuzz-liquid-hybrid", build_dir: "tmp/fuzz-liquid-hybrid/build"
  defaults max_input_size: max_raw_input
  after_run { report }

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  gem_source :liquid,
             repo: non_empty_env.call("LIQUID_REPO") || LIQUID_DEFAULT_REPO,
             ref: non_empty_env.call("LIQUID_REF") || LIQUID_DEFAULT_REF,
             check: "lib/liquid.rb",
             dir: liquid_dir

  gem_source :base64,
             repo: non_empty_env.call("BASE64_REPO") || BASE64_DEFAULT_REPO,
             ref: non_empty_env.call("BASE64_REF") || BASE64_DEFAULT_REF,
             check: "lib/base64.rb",
             dir: base64_dir

  gem_source :bigdecimal,
             repo: non_empty_env.call("BIGDECIMAL_REPO") || BIGDECIMAL_DEFAULT_REPO,
             ref: non_empty_env.call("BIGDECIMAL_REF") || BIGDECIMAL_DEFAULT_REF,
             check: "ext/bigdecimal",
             dir: bigdecimal_dir

  corpus_generator :corpus_liquid_gen,
                   source: :cruby,
                   script: "harnesses/liquid_gen/gen_seeds.rb",
                   dir: "corpus-liquid-gen",
                   max_input_size: max_gen_input

  corpus_generator :corpus_liquid_raw,
                   source: :cruby,
                   script: "harnesses/liquid/gen_seeds.rb",
                   dir: "corpus-liquid-raw",
                   max_input_size: max_raw_input

  # Raw-byte fuzzers (fast + cmplog + ijon)
  fuzzer "fuzz.liquid.fast",   **LIQUID_RAW_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [], afl: :pcguard
  fuzzer "fuzz.liquid.cmplog", **LIQUID_RAW_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [], afl: :cmplog
  fuzzer "fuzz.liquid.ijon",   **LIQUID_RAW_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [], afl: :pcguard

  # Bytecode-VM generator fuzzers
  fuzzer "fuzz.liquid_gen.fast",   **LIQUID_GEN_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [], afl: :pcguard
  fuzzer "fuzz.liquid_gen.cmplog", **LIQUID_GEN_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [], afl: :cmplog
  fuzzer "fuzz.liquid_gen.ijon",   **LIQUID_GEN_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [], afl: :pcguard

  sync_group "gen", dir: "afl-gen"
  sync_group "afl", dir: "afl", primary: true

  bridge :liquid_gen_bridge,
         from: "gen",
         generator: "harnesses/liquid_gen/liquid_gen.rb",
         source: :cruby,
         fuzzer: "fuzz.liquid_gen.fast",
         seeds_dir: "tmp/fuzz-liquid-hybrid/gen-exported",
         worker_id: :"gen-bridge",
         max_input_size: max_raw_input,
         prefix: "liq",
         color: "#c084fc"

  # 4 BytecodeVM Liquid generator workers
  [
    { id: :"gen-main",  fuzzer: "fuzz.liquid_gen.fast", role: :main, cmplog: "fuzz.liquid_gen.cmplog", schedule: "explore", afl_flags: [],          color: "#60a5fa" },
    { id: :"gen-fast",  fuzzer: "fuzz.liquid_gen.fast", role: nil,   cmplog: nil,                      schedule: "fast",    afl_flags: [],          color: "#93c5fd" },
    { id: :"gen-havoc", fuzzer: "fuzz.liquid_gen.fast", role: nil,   cmplog: nil,                      schedule: "coe",     afl_flags: ["-L", "0"], color: "#bfdbfe" },
    { id: :"gen-ijon",  fuzzer: "fuzz.liquid_gen.ijon", role: nil,   cmplog: nil,                      schedule: "explore", afl_flags: [],          color: "#f59e0b" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "gen", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_liquid_gen, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict :none
      max_input_size max_gen_input
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**gen_env)
      color w[:color]
    end
  end

  # 8 raw-byte Liquid workers
  [
    { id: :"liq-main",   fuzzer: "fuzz.liquid.fast", role: :main, cmplog: "fuzz.liquid.cmplog", foreign: true,  schedule: "explore", afl_flags: [],          color: "#38bdf8" },
    { id: :"liq-fast-1", fuzzer: "fuzz.liquid.fast", role: nil,   cmplog: nil,                  foreign: false, schedule: "fast",    afl_flags: [],          color: "#7dd3fc" },
    { id: :"liq-fast-2", fuzzer: "fuzz.liquid.fast", role: nil,   cmplog: nil,                  foreign: false, schedule: "coe",     afl_flags: ["-L", "0"], color: "#0ea5e9" },
    { id: :"liq-fast-3", fuzzer: "fuzz.liquid.fast", role: nil,   cmplog: nil,                  foreign: false, schedule: "lin",     afl_flags: [],          color: "#0284c7" },
    { id: :"liq-fast-4", fuzzer: "fuzz.liquid.fast", role: nil,   cmplog: nil,                  foreign: false, schedule: "rare",    afl_flags: [],          color: "#0369a1" },
    { id: :"liq-ijon-1", fuzzer: "fuzz.liquid.ijon", role: nil,   cmplog: nil,                  foreign: false, schedule: "explore", afl_flags: [],          color: "#f59e0b" },
    { id: :"liq-ijon-2", fuzzer: "fuzz.liquid.ijon", role: nil,   cmplog: nil,                  foreign: false, schedule: "coe",     afl_flags: ["-L", "0"], color: "#fbbf24" },
    { id: :"liq-ijon-3", fuzzer: "fuzz.liquid.ijon", role: nil,   cmplog: nil,                  foreign: false, schedule: "fast",    afl_flags: [],          color: "#d97706" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_liquid_raw, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict "harnesses/liquid/liquid.dict"
      foreign_sync :liquid_gen_bridge if w[:foreign]
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**raw_env)
      color w[:color]
    end
  end
end
