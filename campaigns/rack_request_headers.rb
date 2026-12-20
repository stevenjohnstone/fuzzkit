#!/usr/bin/env ruby
# frozen_string_literal: true

# Rack Request & Header Parsing Fuzzing Campaign (`rack_request_headers`):
#   Fuzzes `Rack::Request` (Forwarded, X-Forwarded-*, Host, IP, Scheme, Cookies,
#   Accept*, MediaType), `Rack::Utils` (`q_values`, `best_q_match`,
#   `get_byte_ranges`, `parse_cookies_header`, `clean_path_info`),
#   `Rack::MediaType`, `Rack::Auth::Basic::Request`, `Rack::MethodOverride`,
#   `Rack::ConditionalGet`, and `Rack::Deflater`.
#
# Usage:
#   ./campaigns/rack_request_headers.rb validate
#   ./campaigns/rack_request_headers.rb build
#   ./campaigns/rack_request_headers.rb run
#   ./campaigns/rack_request_headers.rb report

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_RUBY_REF = "b43c5d7f6e19f52c918d2f6c554b38061cb005e8"
RACK_DEFAULT_REPO = "https://github.com/rack/rack.git"
RACK_DEFAULT_REF = "9ea4721aa55ca62e02f2083ffa1e3a1a2cea730e"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ruby_dir = non_empty_env.call("RUBY_DIR")
rack_dir = non_empty_env.call("RACK_DIR") || "tmp/gems/rack"
max_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "2048")
base_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_input.to_s,
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30",
  AFL_FRAMESHIFT_DISABLE: non_empty_env.call("AFL_FRAMESHIFT_DISABLE") || "1"
}

RACK_HDR_COMMON_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  harness: "harnesses/rack_request_headers/harness.rb",
  with_ext: %w[stringio strscan zlib],
  instrument_ruby: [
    "#{rack_dir}/lib"
  ],
  gem_dirs: [rack_dir]
}.freeze

RubyFuzzer.campaign "rack_request_headers" do
  workspace "tmp/fuzz-rack-request-headers", build_dir: "tmp/fuzz-rack-request-headers/build"
  defaults max_input_size: max_input
  after_run { report }

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  gem_source :rack,
             repo: non_empty_env.call("RACK_REPO") || RACK_DEFAULT_REPO,
             ref: non_empty_env.call("RACK_REF") || RACK_DEFAULT_REF,
             check: "lib/rack/request.rb",
             dir: rack_dir

  corpus_generator :corpus_rack_request_headers,
                   source: :cruby,
                   script: "harnesses/rack_request_headers/gen_seeds.rb",
                   dir: "corpus-rack-request-headers",
                   max_input_size: max_input

  fuzzer "fuzz.rack_hdr.fast",   **RACK_HDR_COMMON_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [], afl: :pcguard
  fuzzer "fuzz.rack_hdr.cmplog", **RACK_HDR_COMMON_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [], afl: :cmplog
  fuzzer "fuzz.rack_hdr.ijon",   **RACK_HDR_COMMON_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true

  [
    { id: :"hdr-main",   fuzzer: "fuzz.rack_hdr.fast", role: :main, cmplog: "fuzz.rack_hdr.cmplog", schedule: "explore", afl_flags: [],          color: "#60a5fa" },
    { id: :"hdr-fast-1", fuzzer: "fuzz.rack_hdr.fast", role: nil,   cmplog: nil,                    schedule: "fast",    afl_flags: [],          color: "#93c5fd" },
    { id: :"hdr-fast-2", fuzzer: "fuzz.rack_hdr.fast", role: nil,   cmplog: nil,                    schedule: "coe",     afl_flags: [],          color: "#bfdbfe" },
    { id: :"hdr-fast-3", fuzzer: "fuzz.rack_hdr.fast", role: nil,   cmplog: nil,                    schedule: "lin",     afl_flags: [],          color: "#3b82f6" },
    { id: :"hdr-havoc1", fuzzer: "fuzz.rack_hdr.fast", role: nil,   cmplog: nil,                    schedule: "explore", afl_flags: ["-L", "0"], color: "#38bdf8" },
    { id: :"hdr-ijon-1", fuzzer: "fuzz.rack_hdr.ijon", role: nil,   cmplog: nil,                    schedule: "explore", afl_flags: [],          color: "#f59e0b" },
    { id: :"hdr-ijon-2", fuzzer: "fuzz.rack_hdr.ijon", role: nil,   cmplog: nil,                    schedule: "fast",    afl_flags: [],          color: "#fbbf24" },
    { id: :"hdr-ijon-3", fuzzer: "fuzz.rack_hdr.ijon", role: nil,   cmplog: nil,                    schedule: "rare",    afl_flags: ["-L", "0"], color: "#f97316" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_rack_request_headers, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict "dict/rack_request_headers.dict"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**base_env)
      color w[:color]
    end
  end
end
