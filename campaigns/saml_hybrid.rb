#!/usr/bin/env ruby
# frozen_string_literal: true

# Hybrid Bytecode-VM + Raw-Byte SAML Fuzzing Campaign (`saml_hybrid`):
#   Fuzzes `SAML-Toolkits/ruby-saml` in a single LibAFL LLMP sync group:
#     1. `gen-*` (4 workers): LibAFL `BytecodePluginMutator` workers mutating
#        `BytecodeMeta` in Rust, rendering legitimately IdP-signed + mutated
#        SAML Responses (XSW1-XSW8, comment/CDATA/PI splitting, duplicate
#        ID/Signature, rogue-cert swap, C14N/namespace, Logout, Metadata) via
#        dlopen'd `libsaml_gen.so` (`gen_render`), executing `fuzz.saml.*`
#        directly, and broadcasting rendered SAML XML + `BytecodeMeta` over LLMP.
#     2. `saml-*` (8 workers): raw-byte `fast` + `cmplog` + `ijon` workers
#        ingesting LLMP-broadcast SAML XML at the byte level to uncover
#        REXML-vs-Nokogiri parser differentials, XSW auth bypasses, unhandled
#        exceptions, and DoS bugs.
#
# Usage:
#   ./campaigns/saml_hybrid.rb validate
#   ./campaigns/saml_hybrid.rb build
#   ./campaigns/saml_hybrid.rb run
#   ./campaigns/saml_hybrid.rb report

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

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

raw_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_raw_input.to_s,
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30",
  AFL_FRAMESHIFT_DISABLE: non_empty_env.call("AFL_FRAMESHIFT_DISABLE") || "1"
}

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

SAML_RAW_OPTS = SAML_BASE_OPTS.merge(
  harness: "harnesses/saml/harness.rb",
  instrument_ruby: SAML_INSTRUMENT
).freeze

RubyFuzzer.campaign "saml_hybrid" do
  workspace "tmp/fuzz-saml-hybrid", build_dir: "tmp/fuzz-saml-hybrid/build"
  defaults max_input_size: max_raw_input
  after_run { report }

ruby_ref = non_empty_env.call("RUBY_REF")
ruby :cruby,
     repo: non_empty_env.call("RUBY_REPO"),
     ref: ruby_ref,
     dir: ruby_dir || (ruby_ref ? nil : "/opt/ruby")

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

  corpus_generator :corpus_saml_raw,
                   source: :cruby,
                   script: "harnesses/saml/gen_seeds.rb",
                   dir: "corpus-saml-raw",
                   max_input_size: max_raw_input

  fuzzer "fuzz.saml.fast",     **SAML_RAW_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [], afl: :pcguard
  fuzzer "fuzz.saml.cmplog",   **SAML_RAW_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [], afl: :cmplog
  fuzzer "fuzz.saml.ijon",     **SAML_RAW_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true

  # 4 LibAFL BytecodePluginMutator workers rendering SAML XML via libsaml_gen.so
  [
    { id: :"gen-main",   fuzzer: "fuzz.saml.fast", role: nil, schedule: "explore", only: "1", color: "#a855f7" },
    { id: :"gen-fast-1", fuzzer: "fuzz.saml.fast", role: nil, schedule: "fast",    only: "1", color: "#c084fc" },
    { id: :"gen-ijon-1", fuzzer: "fuzz.saml.ijon", role: nil, schedule: "explore", only: "1", color: "#e879f9" },
    { id: :"gen-havoc1", fuzzer: "fuzz.saml.fast", role: nil, schedule: "rare",    only: "0", color: "#d946ef" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      schedule w[:schedule]
      seeds from: :corpus_saml_raw, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict "dict/saml.dict"
      gen_plugin "libsaml_gen.so"
      max_input_size max_raw_input
      mem_limit :none
      env(**raw_env, AFL_CUSTOM_MUTATOR_ONLY: w[:only])
      color w[:color]
    end
  end

  # 8 raw-byte SAML workers (mutating LLMP-synced SAML XMLs + curated raw seeds)
  [
    { id: :"saml-main",   fuzzer: "fuzz.saml.fast", role: :main, cmplog: "fuzz.saml.cmplog", schedule: "explore", afl_flags: [],          color: "#60a5fa" },
    { id: :"saml-fast-1", fuzzer: "fuzz.saml.fast", role: nil,   cmplog: nil,                schedule: "fast",    afl_flags: [],          color: "#93c5fd" },
    { id: :"saml-fast-2", fuzzer: "fuzz.saml.fast", role: nil,   cmplog: nil,                schedule: "coe",     afl_flags: [],          color: "#bfdbfe" },
    { id: :"saml-fast-3", fuzzer: "fuzz.saml.fast", role: nil,   cmplog: nil,                schedule: "lin",     afl_flags: [],          color: "#3b82f6" },
    { id: :"saml-havoc1", fuzzer: "fuzz.saml.fast", role: nil,   cmplog: nil,                schedule: "explore", afl_flags: ["-L", "0"], color: "#38bdf8" },
    { id: :"saml-ijon-1", fuzzer: "fuzz.saml.ijon", role: nil,   cmplog: nil,                schedule: "explore", afl_flags: [],          color: "#f59e0b" },
    { id: :"saml-ijon-2", fuzzer: "fuzz.saml.ijon", role: nil,   cmplog: nil,                schedule: "fast",    afl_flags: [],          color: "#fbbf24" },
    { id: :"saml-ijon-3", fuzzer: "fuzz.saml.ijon", role: nil,   cmplog: nil,                schedule: "rare",    afl_flags: ["-L", "0"], color: "#f97316" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_saml_raw, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict "dict/saml.dict"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**raw_env)
      color w[:color]
    end
  end
end
