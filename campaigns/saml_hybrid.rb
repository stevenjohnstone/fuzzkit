#!/usr/bin/env ruby
# frozen_string_literal: true

# Hybrid Bytecode-VM + Raw-Byte SAML Fuzzing Campaign (`saml_hybrid`):
#   Fuzzes `SAML-Toolkits/ruby-saml` across two cooperating AFL++ sync groups:
#     1. `gen` (4 workers): `saml_gen` BytecodeVM starting from legitimately
#        IdP-signed benign SAML Responses (`alice@example.com`, `role=user`) and
#        applying XSW1-XSW8, comment/CDATA/PI splitting, duplicate ID/Signature,
#        rogue-cert swap, C14N/namespace, Logout, and Metadata mutations.
#     2. `gen-bridge` (1 bridge worker): exports generated signed+mutated SAML XML
#        payloads into `gen-exported/` for foreign sync into the raw-byte island.
#     3. `afl` (8 workers): raw-byte `fast` + `cmplog` + `ijon` workers mutating
#        the signed SAML XML at the byte level to uncover REXML-vs-Nokogiri parser
#        differentials, XSW auth bypasses, unhandled exceptions, and DoS bugs.
#
# Usage:
#   ./campaigns/saml_hybrid.rb validate
#   ./campaigns/saml_hybrid.rb build
#   ./campaigns/saml_hybrid.rb run
#   ./campaigns/saml_hybrid.rb report

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_RUBY_REF = "b43c5d7f6e19f52c918d2f6c554b38061cb005e8"
SAML_DEFAULT_REPO = "https://github.com/SAML-Toolkits/ruby-saml.git"
SAML_DEFAULT_REF = "7c7dccd3c18768e54b6fc56522d6d5d8dfb79bd8"
NOKOGIRI_DEFAULT_REPO = "https://github.com/sparklemotion/nokogiri.git"
NOKOGIRI_DEFAULT_REF = "c40984af6355a1fbb95b4a6825d2d347c99d06d1"
REXML_DEFAULT_REPO = "https://github.com/ruby/rexml.git"
REXML_DEFAULT_REF = "4b5a7f15534cf19596f787b33606f116052a4203"
BASE64_DEFAULT_REPO = "https://github.com/ruby/base64.git"
BASE64_DEFAULT_REF = "1d79eefff911092d1d3420721fc527bd3d4f374f"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ruby_dir = non_empty_env.call("RUBY_DIR")
saml_dir = non_empty_env.call("SAML_DIR") || "tmp/gems/ruby-saml"
nokogiri_dir = non_empty_env.call("NOKOGIRI_DIR") || "tmp/gems/nokogiri"
rexml_dir = non_empty_env.call("REXML_DIR") || "tmp/gems/rexml"
base64_dir = non_empty_env.call("BASE64_DIR") || "tmp/gems/base64"
max_raw_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "8192")
max_gen_input = Integer(non_empty_env.call("FUZZ_MAX_GEN_INPUT_SIZE") || "256")

base_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30",
  AFL_FRAMESHIFT_DISABLE: non_empty_env.call("AFL_FRAMESHIFT_DISABLE") || "1"
}

gen_env = base_env.merge(
  FUZZ_RUBY_NO_AUTODICT: non_empty_env.call("FUZZ_RUBY_NO_AUTODICT") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_gen_input.to_s
)
raw_env = base_env.merge(FUZZ_RUBY_MAX_INPUT_SIZE: max_raw_input.to_s)

SAML_BASE_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  with_ext: %w[stringio strscan openssl digest digest/sha1 digest/sha2 zlib cgi/escape date socket],
  gem_dirs: [saml_dir, nokogiri_dir, rexml_dir, base64_dir]
}.freeze

SAML_INSTRUMENT = [
  "harnesses/saml/test_keys.rb",
  "#{saml_dir}/lib/xml_security.rb",
  "#{saml_dir}/lib/onelogin:onelogin",
  "#{rexml_dir}/lib/rexml:rexml:parsers/baseparser.rb,parsers/treeparser.rb,document.rb,element.rb,xpath.rb,xpath_parser.rb"
].freeze

SAML_GEN_OPTS = SAML_BASE_OPTS.merge(
  harness: "harnesses/saml_gen/harness.rb",
  instrument_ruby: [
    "harnesses/saml_gen/saml_gen.rb",
    "harnesses/saml/harness.rb:saml_raw"
  ] + SAML_INSTRUMENT
).freeze

SAML_RAW_OPTS = SAML_BASE_OPTS.merge(
  harness: "harnesses/saml/harness.rb",
  instrument_ruby: SAML_INSTRUMENT
).freeze

RubyFuzzer.campaign "saml_hybrid" do
  workspace "tmp/fuzz-saml-hybrid", build_dir: "tmp/fuzz-saml-hybrid/build"
  defaults max_input_size: max_raw_input
  after_run { report }

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  gem_source :ruby_saml,
             repo: non_empty_env.call("SAML_REPO") || SAML_DEFAULT_REPO,
             ref: non_empty_env.call("SAML_REF") || SAML_DEFAULT_REF,
             check: "lib/xml_security.rb",
             dir: saml_dir

  gem_source :nokogiri,
             repo: non_empty_env.call("NOKOGIRI_REPO") || NOKOGIRI_DEFAULT_REPO,
             ref: non_empty_env.call("NOKOGIRI_REF") || NOKOGIRI_DEFAULT_REF,
             check: "lib/nokogiri.rb",
             dir: nokogiri_dir

  gem_source :rexml,
             repo: non_empty_env.call("REXML_REPO") || REXML_DEFAULT_REPO,
             ref: non_empty_env.call("REXML_REF") || REXML_DEFAULT_REF,
             check: "lib/rexml/document.rb",
             dir: rexml_dir

  gem_source :base64,
             repo: non_empty_env.call("BASE64_REPO") || BASE64_DEFAULT_REPO,
             ref: non_empty_env.call("BASE64_REF") || BASE64_DEFAULT_REF,
             check: "lib/base64.rb",
             dir: base64_dir

  corpus_generator :corpus_saml_gen,
                   source: :cruby,
                   script: "harnesses/saml_gen/gen_seeds.rb",
                   dir: "corpus-saml-gen",
                   max_input_size: max_gen_input

  corpus_generator :corpus_saml_raw,
                   source: :cruby,
                   script: "harnesses/saml/gen_seeds.rb",
                   dir: "corpus-saml-raw",
                   max_input_size: max_raw_input

  fuzzer "fuzz.saml.fast",     **SAML_RAW_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [], afl: :pcguard
  fuzzer "fuzz.saml.cmplog",   **SAML_RAW_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [], afl: :cmplog
  fuzzer "fuzz.saml.ijon",     **SAML_RAW_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [], afl: :pcguard

  fuzzer "fuzz.saml_gen.fast", **SAML_GEN_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [], afl: :pcguard
  fuzzer "fuzz.saml_gen.ijon", **SAML_GEN_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [], afl: :pcguard

  sync_group "gen", dir: "afl-gen"
  sync_group "afl", dir: "afl", primary: true

  bridge :saml_gen_bridge,
         from: "gen",
         generator: "harnesses/saml_gen/saml_gen.rb",
         source: :cruby,
         fuzzer: "fuzz.saml_gen.fast",
         seeds_dir: "tmp/fuzz-saml-hybrid/gen-exported",
         worker_id: :"gen-bridge",
         max_input_size: max_raw_input,
         prefix: "saml"

  # Bytecode-VM island (4 workers)
  [
    { id: :"gen-main",   fuzzer: "fuzz.saml_gen.fast", role: :main, schedule: "explore", afl_flags: [],          color: "#a855f7" },
    { id: :"gen-fast-1", fuzzer: "fuzz.saml_gen.fast", role: nil,   schedule: "fast",    afl_flags: [],          color: "#c084fc" },
    { id: :"gen-ijon-1", fuzzer: "fuzz.saml_gen.ijon", role: nil,   schedule: "explore", afl_flags: [],          color: "#e879f9" },
    { id: :"gen-havoc1", fuzzer: "fuzz.saml_gen.fast", role: nil,   schedule: "rare",    afl_flags: ["-L", "0"], color: "#d946ef" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "gen", afl_role: w[:role], max_input_size: max_gen_input do
      schedule w[:schedule]
      seeds from: :corpus_saml_gen, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict :none
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**gen_env)
      color w[:color]
    end
  end

  # Raw-byte island (8 workers, foreign-syncing bridged SAML XMLs from gen)
  [
    { id: :"saml-main",   fuzzer: "fuzz.saml.fast", role: :main, cmplog: "fuzz.saml.cmplog", foreign: true,  schedule: "explore", afl_flags: [],          color: "#60a5fa" },
    { id: :"saml-fast-1", fuzzer: "fuzz.saml.fast", role: nil,   cmplog: nil,                foreign: false, schedule: "fast",    afl_flags: [],          color: "#93c5fd" },
    { id: :"saml-fast-2", fuzzer: "fuzz.saml.fast", role: nil,   cmplog: nil,                foreign: false, schedule: "coe",     afl_flags: [],          color: "#bfdbfe" },
    { id: :"saml-fast-3", fuzzer: "fuzz.saml.fast", role: nil,   cmplog: nil,                foreign: false, schedule: "lin",     afl_flags: [],          color: "#3b82f6" },
    { id: :"saml-havoc1", fuzzer: "fuzz.saml.fast", role: nil,   cmplog: nil,                foreign: false, schedule: "explore", afl_flags: ["-L", "0"], color: "#38bdf8" },
    { id: :"saml-ijon-1", fuzzer: "fuzz.saml.ijon", role: nil,   cmplog: nil,                foreign: false, schedule: "explore", afl_flags: [],          color: "#f59e0b" },
    { id: :"saml-ijon-2", fuzzer: "fuzz.saml.ijon", role: nil,   cmplog: nil,                foreign: false, schedule: "fast",    afl_flags: [],          color: "#fbbf24" },
    { id: :"saml-ijon-3", fuzzer: "fuzz.saml.ijon", role: nil,   cmplog: nil,                foreign: false, schedule: "rare",    afl_flags: ["-L", "0"], color: "#f97316" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_saml_raw, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict "dict/saml.dict"
      foreign_sync :saml_gen_bridge if w[:foreign]
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**raw_env)
      color w[:color]
    end
  end
end
