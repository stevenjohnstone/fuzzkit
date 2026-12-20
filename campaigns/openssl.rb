#!/usr/bin/env ruby
# frozen_string_literal: true

# Deterministic OpenSSL C-Extension Campaign (`openssl`):
#   Fuzzes CRuby's `ext/openssl` C bindings (`ossl_asn1.c`, `ossl_x509*.c`,
#   `ossl_pkey*.c`, `ossl_pkcs7.c`, `ossl_pkcs12.c`, `ossl_ocsp.c`, `ossl_ts.c`,
#   `ossl_bn.c`) and `ext/openssl/lib/openssl/**/*.rb` using pure deterministic
#   DER/PEM/ASN.1 parsers & serializers (zero RNG, pinned verification clock,
#   OpenSSL error-queue draining + leak oracle).
#
# Usage:
#   ./campaigns/openssl.rb validate
#   ./campaigns/openssl.rb build
#   ./campaigns/openssl.rb run
#   ./campaigns/openssl.rb report

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_RUBY_REF = "b43c5d7f6e19f52c918d2f6c554b38061cb005e8"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ruby_dir = non_empty_env.call("RUBY_DIR")
max_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "8192")
base_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_input.to_s,
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30"
}

OSSL_COMMON_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  harness: "harnesses/openssl/harness.rb",
  with_ext: %w[openssl stringio],
  instrument_ruby: [
    "ext/openssl/lib/openssl.rb",
    "ext/openssl/lib/openssl:openssl"
  ]
}.freeze

RubyFuzzer.campaign "openssl" do
  workspace "tmp/fuzz-openssl", build_dir: "tmp/fuzz-openssl/build"
  defaults max_input_size: max_input
  after_run { report }

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  corpus_generator :corpus_openssl,
                   source: :cruby,
                   script: "harnesses/openssl/gen_seeds.rb",
                   dir: "corpus-openssl",
                   max_input_size: max_input

  fuzzer "fuzz.openssl.fast",   **OSSL_COMMON_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.openssl.cmplog", **OSSL_COMMON_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [],             afl: :cmplog
  fuzzer "fuzz.openssl.ijon",   **OSSL_COMMON_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.openssl.ubsan",  **OSSL_COMMON_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: [:ubsan],       afl: :pcguard
  fuzzer "fuzz.openssl.asan",   **OSSL_COMMON_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: %i[asan ubsan], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true

  # 16-worker mixed fleet (heavy ASan/UBSan weighting for C binding memory-safety)
  [
    { id: :"ossl-main",    fuzzer: "fuzz.openssl.fast",  role: :main, cmplog: "fuzz.openssl.cmplog", schedule: "explore", afl_flags: [],          env: {}, color: "#60a5fa" },
    { id: :"ossl-fast-1",  fuzzer: "fuzz.openssl.fast",  role: nil,   cmplog: nil,                   schedule: "fast",    afl_flags: [],          env: {}, color: "#93c5fd" },
    { id: :"ossl-havoc",   fuzzer: "fuzz.openssl.fast",  role: nil,   cmplog: nil,                   schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#bfdbfe" },
    { id: :"ossl-ijon-1",  fuzzer: "fuzz.openssl.ijon",  role: nil,   cmplog: nil,                   schedule: "explore", afl_flags: [],          env: {}, color: "#f59e0b" },
    { id: :"ossl-ijon-2",  fuzzer: "fuzz.openssl.ijon",  role: nil,   cmplog: nil,                   schedule: "fast",    afl_flags: [],          env: {}, color: "#fbbf24" },
    { id: :"ossl-ijon-3",  fuzzer: "fuzz.openssl.ijon",  role: nil,   cmplog: nil,                   schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#fcd34d" },
    { id: :"ossl-ubsan-1", fuzzer: "fuzz.openssl.ubsan", role: nil,   cmplog: nil,                   schedule: "fast",    afl_flags: [],          env: {}, color: "#34d399" },
    { id: :"ossl-ubsan-2", fuzzer: "fuzz.openssl.ubsan", role: nil,   cmplog: nil,                   schedule: "explore", afl_flags: [],          env: {}, color: "#10b981" },
    { id: :"ossl-ubsan-3", fuzzer: "fuzz.openssl.ubsan", role: nil,   cmplog: nil,                   schedule: "coe",     afl_flags: [],          env: {}, color: "#6ee7b7" },
    { id: :"ossl-ubsan-4", fuzzer: "fuzz.openssl.ubsan", role: nil,   cmplog: nil,                   schedule: "quad",    afl_flags: [],          env: {}, color: "#059669" },
    { id: :"ossl-asan-1",  fuzzer: "fuzz.openssl.asan",  role: nil,   cmplog: nil,                   schedule: "fast",    afl_flags: [],          env: {}, color: "#fb7185" },
    { id: :"ossl-asan-2",  fuzzer: "fuzz.openssl.asan",  role: nil,   cmplog: nil,                   schedule: "explore", afl_flags: [],          env: {}, color: "#f43f5e" },
    { id: :"ossl-asan-3",  fuzzer: "fuzz.openssl.asan",  role: nil,   cmplog: nil,                   schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#fda4af" },
    { id: :"ossl-asan-4",  fuzzer: "fuzz.openssl.asan",  role: nil,   cmplog: nil,                   schedule: "lin",     afl_flags: [],          env: {}, color: "#e11d48" },
    { id: :"ossl-asan-5",  fuzzer: "fuzz.openssl.asan",  role: nil,   cmplog: nil,                   schedule: "rare",    afl_flags: [],          env: { FUZZ_OSSL_CHECK_ERRQ: "1" }, color: "#be123c" },
    { id: :"ossl-asan-6",  fuzzer: "fuzz.openssl.asan",  role: nil,   cmplog: nil,                   schedule: "quad",    afl_flags: [],          env: { FUZZ_OSSL_CHECK_EXCEPTIONS: "1" }, color: "#9f1239" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_openssl, filter: :self_pass, cache_key: "#{w[:fuzzer]}#{w[:env].empty? ? '' : '_strict'}_pass"
      dict "dict/openssl.dict"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**base_env.merge(w[:env]))
      color w[:color]
    end
  end
end
