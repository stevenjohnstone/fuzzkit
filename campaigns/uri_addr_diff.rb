#!/usr/bin/env ruby
# frozen_string_literal: true

# Differential URI Fuzzing Campaign (`uri_addr_diff`):
#   Fuzzes Ruby stdlib `lib/uri/**/*.rb` against `sporkmonger/addressable`
#   using `:ruby_afl` (both libraries Prism-instrumented, pure-Ruby fleet,
#   shared CRuby cache in `tmp/ruby-afl-cache/`).
#
# Usage:
#   ./campaigns/uri_addr_diff.rb validate
#   ./campaigns/uri_addr_diff.rb build
#   ./campaigns/uri_addr_diff.rb run
#   ./campaigns/uri_addr_diff.rb report

require "fileutils"

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_RUBY_REF = "b43c5d7f6e19f52c918d2f6c554b38061cb005e8"
ADDRESSABLE_REPO = "https://github.com/sporkmonger/addressable.git"
ADDRESSABLE_REF = "2c44d9c1865707c5458a4daa0e599272a1e3cbe4"
PUBLIC_SUFFIX_REPO = "https://github.com/weppos/publicsuffix-ruby.git"
PUBLIC_SUFFIX_REF = "bf936f75631b96c11f429809870496f8cfe86197"
URIPARSER_VERSION = "1.0.3"
URIPARSER_URL = "https://github.com/uriparser/uriparser/releases/download/uriparser-#{URIPARSER_VERSION}/uriparser-#{URIPARSER_VERSION}.tar.gz"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ensure_uriparser = ->(dir) do
  return if File.file?(File.join(dir, "include/uriparser/Uri.h"))

  FileUtils.mkdir_p(dir)
  cmd = "curl -fsSL #{URIPARSER_URL} | tar -xz --strip-components=1 -C #{dir}"
  system("sh", "-c", cmd) || abort("Failed to download #{URIPARSER_URL}")
end

ensure_checkout = ->(dir, repo, ref) do
  return if File.directory?(File.join(dir, "lib"))

  FileUtils.mkdir_p(File.dirname(dir))
  system("git", "clone", "--depth", "1", repo, dir) || abort("Failed to clone #{repo}")
  system("git", "-C", dir, "fetch", "--depth", "1", "origin", ref)
  system("git", "-C", dir, "checkout", "--quiet", ref)
end

if !ARGV.empty? && !%w[validate clean help -h --help].include?(ARGV.first)
  repo_root = File.expand_path("..", __dir__)
  ensure_checkout.call(File.join(repo_root, "tmp/gems/addressable"), ADDRESSABLE_REPO, ADDRESSABLE_REF)
  ensure_checkout.call(File.join(repo_root, "tmp/gems/public_suffix"), PUBLIC_SUFFIX_REPO, PUBLIC_SUFFIX_REF)
  ensure_uriparser.call(File.join(repo_root, "tmp/gems/uriparser"))
end

ruby_dir = non_empty_env.call("RUBY_DIR")
max_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "4096")
base_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_input.to_s,
  FUZZ_DIFF_SKIP_KNOWN: non_empty_env.call("FUZZ_DIFF_SKIP_KNOWN") || "1",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30",
  AFL_FRAMESHIFT_DISABLE: non_empty_env.call("AFL_FRAMESHIFT_DISABLE") || "1"
}

DIFF_COMMON_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  harness: "harnesses/uri_addr_diff/harness.rb",
  with_ext: %w[stringio],
  instrument_ruby: [
    "lib/uri.rb",
    "lib/uri:uri",
    "tmp/gems/addressable/lib/addressable.rb",
    "tmp/gems/addressable/lib/addressable:addressable"
  ],
  gem_dirs: [
    "tmp/gems/addressable",
    "tmp/gems/public_suffix"
  ],
  cflags: %w[-DFUZZ_WITH_URIPARSER=1]
}.freeze

RubyFuzzer.campaign "uri_addr_diff" do
  workspace "tmp/fuzz-uri-addr-diff", build_dir: "tmp/fuzz-uri-addr-diff/build"
  defaults max_input_size: max_input
  after_run { report }

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  corpus_generator :corpus_uri_addr_diff,
                   source: :cruby,
                   script: "harnesses/uri_addr_diff/gen_seeds.rb",
                   dir: "corpus-uri-addr-diff",
                   max_input_size: max_input

  fuzzer "fuzz.uri_addr_diff.fast",   **DIFF_COMMON_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [], afl: :pcguard
  fuzzer "fuzz.uri_addr_diff.cmplog", **DIFF_COMMON_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [], afl: :cmplog
  fuzzer "fuzz.uri_addr_diff.ijon",   **DIFF_COMMON_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true

  # 16-worker pure-Ruby differential fleet (10 fast/cmplog + 6 ijon)
  [
    { id: :"diff-main",    fuzzer: "fuzz.uri_addr_diff.fast", role: :main, cmplog: "fuzz.uri_addr_diff.cmplog", schedule: "explore", afl_flags: [],          env: {}, color: "#60a5fa" },
    { id: :"diff-cmplog",  fuzzer: "fuzz.uri_addr_diff.fast", role: nil,   cmplog: "fuzz.uri_addr_diff.cmplog", schedule: "fast",    afl_flags: [],          env: {}, color: "#3b82f6" },
    { id: :"diff-fast-1",  fuzzer: "fuzz.uri_addr_diff.fast", role: nil,   cmplog: nil,                         schedule: "fast",    afl_flags: [],          env: {}, color: "#93c5fd" },
    { id: :"diff-fast-2",  fuzzer: "fuzz.uri_addr_diff.fast", role: nil,   cmplog: nil,                         schedule: "explore", afl_flags: [],          env: {}, color: "#60a5fa" },
    { id: :"diff-havoc-1", fuzzer: "fuzz.uri_addr_diff.fast", role: nil,   cmplog: nil,                         schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#bfdbfe" },
    { id: :"diff-havoc-2", fuzzer: "fuzz.uri_addr_diff.fast", role: nil,   cmplog: nil,                         schedule: "fast",    afl_flags: ["-L", "0"], env: {}, color: "#93c5fd" },
    { id: :"diff-lin",     fuzzer: "fuzz.uri_addr_diff.fast", role: nil,   cmplog: nil,                         schedule: "lin",     afl_flags: [],          env: {}, color: "#dbeafe" },
    { id: :"diff-quad",    fuzzer: "fuzz.uri_addr_diff.fast", role: nil,   cmplog: nil,                         schedule: "quad",    afl_flags: [],          env: {}, color: "#38bdf8" },
    { id: :"diff-rare",    fuzzer: "fuzz.uri_addr_diff.fast", role: nil,   cmplog: nil,                         schedule: "rare",    afl_flags: [],          env: {}, color: "#0ea5e9" },
    { id: :"diff-exploit", fuzzer: "fuzz.uri_addr_diff.fast", role: nil,   cmplog: nil,                         schedule: "exploit", afl_flags: [],          env: {}, color: "#0284c7" },
    { id: :"diff-ijon-1",  fuzzer: "fuzz.uri_addr_diff.ijon", role: nil,   cmplog: nil,                         schedule: "explore", afl_flags: [],          env: {}, color: "#f59e0b" },
    { id: :"diff-ijon-2",  fuzzer: "fuzz.uri_addr_diff.ijon", role: nil,   cmplog: nil,                         schedule: "fast",    afl_flags: [],          env: {}, color: "#fbbf24" },
    { id: :"diff-ijon-3",  fuzzer: "fuzz.uri_addr_diff.ijon", role: nil,   cmplog: nil,                         schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#fcd34d" },
    { id: :"diff-ijon-4",  fuzzer: "fuzz.uri_addr_diff.ijon", role: nil,   cmplog: nil,                         schedule: "rare",    afl_flags: [],          env: {}, color: "#d97706" },
    { id: :"diff-ijon-5",  fuzzer: "fuzz.uri_addr_diff.ijon", role: nil,   cmplog: nil,                         schedule: "lin",     afl_flags: [],          env: {}, color: "#f97316" },
    { id: :"diff-ijon-6",  fuzzer: "fuzz.uri_addr_diff.ijon", role: nil,   cmplog: nil,                         schedule: "quad",    afl_flags: [],          env: {}, color: "#ea580c" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      dict "uri.dict"
      seeds from: :corpus_uri_addr_diff, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**base_env.merge(w[:env]))
      color w[:color]
    end
  end
end
