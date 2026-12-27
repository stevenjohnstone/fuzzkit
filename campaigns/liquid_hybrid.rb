#!/usr/bin/env ruby
# frozen_string_literal: true

# Hybrid Bytecode-VM + Raw-Byte Liquid Fuzzing Campaign (`liquid_hybrid`):
#   Fuzzes `Shopify/liquid` `main` (`v5.14.1+`, `:strict2` + `:lax` + `SelfDrop`
#   + `ResourceLimits` + `StandardFilters`) in a single LibAFL LLMP sync group:
#     1. `gen-*` (4 workers): LibAFL `BytecodePluginMutator` workers mutating
#        `BytecodeMeta` in Rust, rendering syntactically rich (and boundary)
#        Liquid templates via dlopen'd `libliquid_gen.so` (`gen_render`),
#        executing `fuzz.liquid.*` directly, and broadcasting rendered templates
#        + `BytecodeMeta` over LLMP.
#     2. `liq-*` (8 workers): raw-byte `fast` + `cmplog` + `ijon` workers
#        ingesting LLMP-broadcast templates and hammering parser/lexer edge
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
max_raw_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "4096")

raw_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_raw_input.to_s,
  FUZZ_LIQUID_CHECK_DIFF: non_empty_env.call("FUZZ_LIQUID_CHECK_DIFF") || "1",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30",
  AFL_FRAMESHIFT_DISABLE: non_empty_env.call("AFL_FRAMESHIFT_DISABLE") || "1"
}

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

RubyFuzzer.campaign "liquid_hybrid" do
  workspace "tmp/fuzz-liquid-hybrid", build_dir: "tmp/fuzz-liquid-hybrid/build"
  defaults max_input_size: max_raw_input
  after_run { report }

ruby_ref = non_empty_env.call("RUBY_REF")
ruby :cruby,
     repo: non_empty_env.call("RUBY_REPO"),
     ref: ruby_ref,
     dir: ruby_dir || (ruby_ref ? nil : "/opt/ruby")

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

  corpus_generator :corpus_liquid_raw,
                   source: :cruby,
                   script: "harnesses/liquid/gen_seeds.rb",
                   dir: "corpus-liquid-raw",
                   max_input_size: max_raw_input

  # Raw-byte fuzzers (fast + cmplog + ijon)
  fuzzer "fuzz.liquid.fast",   **LIQUID_RAW_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [], afl: :pcguard
  fuzzer "fuzz.liquid.cmplog", **LIQUID_RAW_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [], afl: :cmplog
  fuzzer "fuzz.liquid.ijon",   **LIQUID_RAW_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true

  # 4 LibAFL BytecodePluginMutator workers rendering Liquid via libliquid_gen.so
  [
    { id: :"gen-main",  fuzzer: "fuzz.liquid.fast", role: nil, schedule: "explore", only: "1", color: "#60a5fa" },
    { id: :"gen-fast",  fuzzer: "fuzz.liquid.fast", role: nil, schedule: "fast",    only: "1", color: "#93c5fd" },
    { id: :"gen-havoc", fuzzer: "fuzz.liquid.fast", role: nil, schedule: "coe",     only: "0", color: "#bfdbfe" },
    { id: :"gen-ijon",  fuzzer: "fuzz.liquid.ijon", role: nil, schedule: "explore", only: "1", color: "#f59e0b" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      schedule w[:schedule]
      seeds from: :corpus_liquid_raw, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict "harnesses/liquid/liquid.dict"
      gen_plugin "libliquid_gen.so"
      max_input_size max_raw_input
      mem_limit :none
      env(**raw_env, AFL_CUSTOM_MUTATOR_ONLY: w[:only])
      color w[:color]
    end
  end

  # 8 raw-byte Liquid workers
  [
    { id: :"liq-main",   fuzzer: "fuzz.liquid.fast", role: :main, cmplog: "fuzz.liquid.cmplog", schedule: "explore", afl_flags: [],          color: "#38bdf8" },
    { id: :"liq-fast-1", fuzzer: "fuzz.liquid.fast", role: nil,   cmplog: nil,                  schedule: "fast",    afl_flags: [],          color: "#7dd3fc" },
    { id: :"liq-fast-2", fuzzer: "fuzz.liquid.fast", role: nil,   cmplog: nil,                  schedule: "coe",     afl_flags: ["-L", "0"], color: "#0ea5e9" },
    { id: :"liq-fast-3", fuzzer: "fuzz.liquid.fast", role: nil,   cmplog: nil,                  schedule: "lin",     afl_flags: [],          color: "#0284c7" },
    { id: :"liq-fast-4", fuzzer: "fuzz.liquid.fast", role: nil,   cmplog: nil,                  schedule: "rare",    afl_flags: [],          color: "#0369a1" },
    { id: :"liq-ijon-1", fuzzer: "fuzz.liquid.ijon", role: nil,   cmplog: nil,                  schedule: "explore", afl_flags: [],          color: "#f59e0b" },
    { id: :"liq-ijon-2", fuzzer: "fuzz.liquid.ijon", role: nil,   cmplog: nil,                  schedule: "coe",     afl_flags: ["-L", "0"], color: "#fbbf24" },
    { id: :"liq-ijon-3", fuzzer: "fuzz.liquid.ijon", role: nil,   cmplog: nil,                  schedule: "fast",    afl_flags: [],          color: "#d97706" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_liquid_raw, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict "harnesses/liquid/liquid.dict"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**raw_env)
      color w[:color]
    end
  end
end
