#!/usr/bin/env ruby
# frozen_string_literal: true

# Hybrid Bytecode-VM + Raw-Byte JWT Fuzzing Campaign (`jwt_hybrid`):
#   Fuzzes `jwt/ruby-jwt` across two cooperating AFL++ sync groups:
#     1. `gen` (4 workers): `jwt_gen` BytecodeVM synthesizing validly-signed
#        (and semi-valid) HS256/RS256/ES256 JWTs + JWK/JWKS payloads using
#        deterministic shared test keys.
#     2. `gen-bridge` (1 bridge worker): exports generated JWT/JWK payloads into
#        `gen-exported/` for foreign sync into the raw-byte island.
#     3. `afl` (8 workers): raw-byte `fast` + `cmplog` + `ijon` workers mutating
#        tokens and JWKs with strict RFC 7515 base64url + OpenSSL reference
#        signature checks, strict claim-enforcement checks, and 50ms ReDoS budget.
#
# Usage:
#   ./campaigns/jwt_hybrid.rb validate
#   ./campaigns/jwt_hybrid.rb build
#   ./campaigns/jwt_hybrid.rb run
#   ./campaigns/jwt_hybrid.rb report

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_RUBY_REF = "b43c5d7f6e19f52c918d2f6c554b38061cb005e8"
JWT_DEFAULT_REPO = "https://github.com/jwt/ruby-jwt.git"
JWT_DEFAULT_REF = "683b3eeb37d8f31bc523bf1a1ee905d28dc0f7c3"
BASE64_DEFAULT_REPO = "https://github.com/ruby/base64.git"
BASE64_DEFAULT_REF = "1d79eefff911092d1d3420721fc527bd3d4f374f"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ruby_dir = non_empty_env.call("RUBY_DIR")
jwt_dir = non_empty_env.call("JWT_DIR") || "tmp/gems/ruby-jwt"
base64_dir = non_empty_env.call("BASE64_DIR") || "tmp/gems/base64"
max_raw_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "4096")
max_gen_input = Integer(non_empty_env.call("FUZZ_MAX_GEN_INPUT_SIZE") || "256")

base_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30",
  AFL_FRAMESHIFT_DISABLE: non_empty_env.call("AFL_FRAMESHIFT_DISABLE") || "1"
}
raw_env = base_env.merge(FUZZ_RUBY_MAX_INPUT_SIZE: max_raw_input.to_s)
gen_env = base_env.merge(FUZZ_RUBY_MAX_INPUT_SIZE: max_gen_input.to_s)

JWT_BASE_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  with_ext: %w[stringio strscan json openssl digest],
  gem_dirs: [jwt_dir, base64_dir]
}.freeze

JWT_RAW_OPTS = JWT_BASE_OPTS.merge(
  harness: "harnesses/jwt/harness.rb",
  instrument_ruby: [
    "harnesses/jwt/test_keys.rb",
    "#{jwt_dir}/lib"
  ]
).freeze

JWT_GEN_OPTS = JWT_BASE_OPTS.merge(
  harness: "harnesses/jwt_gen/harness.rb",
  instrument_ruby: [
    "harnesses/jwt/test_keys.rb",
    "harnesses/jwt_gen/jwt_gen.rb",
    "harnesses/jwt/harness.rb:jwt_raw",
    "#{jwt_dir}/lib"
  ]
).freeze

RubyFuzzer.campaign "jwt_hybrid" do
  workspace "tmp/fuzz-jwt-hybrid", build_dir: "tmp/fuzz-jwt-hybrid/build"
  defaults max_input_size: max_raw_input
  after_run { report }

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  gem_source :jwt,
             repo: non_empty_env.call("JWT_REPO") || JWT_DEFAULT_REPO,
             ref: non_empty_env.call("JWT_REF") || JWT_DEFAULT_REF,
             check: "lib/jwt.rb",
             dir: jwt_dir

  gem_source :base64,
             repo: non_empty_env.call("BASE64_REPO") || BASE64_DEFAULT_REPO,
             ref: non_empty_env.call("BASE64_REF") || BASE64_DEFAULT_REF,
             check: "lib/base64.rb",
             dir: base64_dir

  corpus_generator :corpus_jwt_gen,
                   source: :cruby,
                   script: "harnesses/jwt_gen/gen_seeds.rb",
                   dir: "corpus-jwt-gen",
                   max_input_size: max_gen_input

  corpus_generator :corpus_jwt_raw,
                   source: :cruby,
                   script: "harnesses/jwt/gen_seeds.rb",
                   dir: "corpus-jwt-raw",
                   max_input_size: max_raw_input

  fuzzer "fuzz.jwt.fast",     **JWT_RAW_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [], afl: :pcguard
  fuzzer "fuzz.jwt.cmplog",   **JWT_RAW_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [], afl: :cmplog
  fuzzer "fuzz.jwt.ijon",     **JWT_RAW_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [], afl: :pcguard

  fuzzer "fuzz.jwt_gen.fast", **JWT_GEN_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [], afl: :pcguard
  fuzzer "fuzz.jwt_gen.ijon", **JWT_GEN_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [], afl: :pcguard

  sync_group "gen", dir: "afl-gen"
  sync_group "afl", dir: "afl", primary: true

  bridge :jwt_gen_bridge,
         from: "gen",
         generator: "harnesses/jwt_gen/jwt_gen.rb",
         source: :cruby,
         fuzzer: "fuzz.jwt_gen.fast",
         seeds_dir: "tmp/fuzz-jwt-hybrid/gen-exported",
         worker_id: :"gen-bridge",
         max_input_size: max_raw_input,
         prefix: "jwt"

  # Bytecode-VM island (4 workers)
  [
    { id: :"gen-main",   fuzzer: "fuzz.jwt_gen.fast", role: :main, schedule: "explore", afl_flags: [],          color: "#a855f7" },
    { id: :"gen-fast-1", fuzzer: "fuzz.jwt_gen.fast", role: nil,   schedule: "fast",    afl_flags: [],          color: "#c084fc" },
    { id: :"gen-ijon-1", fuzzer: "fuzz.jwt_gen.ijon", role: nil,   schedule: "explore", afl_flags: [],          color: "#e879f9" },
    { id: :"gen-havoc1", fuzzer: "fuzz.jwt_gen.fast", role: nil,   schedule: "rare",    afl_flags: ["-L", "0"], color: "#d946ef" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "gen", afl_role: w[:role], max_input_size: max_gen_input do
      schedule w[:schedule]
      seeds from: :corpus_jwt_gen, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict :none
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**gen_env)
      color w[:color]
    end
  end

  # Raw-byte island (8 workers, foreign-syncing bridged JWTs from gen)
  [
    { id: :"jwt-main",   fuzzer: "fuzz.jwt.fast", role: :main, cmplog: "fuzz.jwt.cmplog", foreign: true,  schedule: "explore", afl_flags: [],          color: "#60a5fa" },
    { id: :"jwt-fast-1", fuzzer: "fuzz.jwt.fast", role: nil,   cmplog: nil,               foreign: false, schedule: "fast",    afl_flags: [],          color: "#93c5fd" },
    { id: :"jwt-fast-2", fuzzer: "fuzz.jwt.fast", role: nil,   cmplog: nil,               foreign: false, schedule: "coe",     afl_flags: [],          color: "#bfdbfe" },
    { id: :"jwt-fast-3", fuzzer: "fuzz.jwt.fast", role: nil,   cmplog: nil,               foreign: false, schedule: "lin",     afl_flags: [],          color: "#3b82f6" },
    { id: :"jwt-havoc1", fuzzer: "fuzz.jwt.fast", role: nil,   cmplog: nil,               foreign: false, schedule: "explore", afl_flags: ["-L", "0"], color: "#38bdf8" },
    { id: :"jwt-ijon-1", fuzzer: "fuzz.jwt.ijon", role: nil,   cmplog: nil,               foreign: false, schedule: "explore", afl_flags: [],          color: "#f59e0b" },
    { id: :"jwt-ijon-2", fuzzer: "fuzz.jwt.ijon", role: nil,   cmplog: nil,               foreign: false, schedule: "fast",    afl_flags: [],          color: "#fbbf24" },
    { id: :"jwt-ijon-3", fuzzer: "fuzz.jwt.ijon", role: nil,   cmplog: nil,               foreign: false, schedule: "rare",    afl_flags: ["-L", "0"], color: "#f97316" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_jwt_raw, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict "dict/jwt.dict"
      foreign_sync :jwt_gen_bridge if w[:foreign]
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**raw_env)
      color w[:color]
    end
  end
end
