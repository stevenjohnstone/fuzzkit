#!/usr/bin/env ruby
# frozen_string_literal: true

# Addressable::URI Security & Normalization Campaign (`addressable`):
#   Fuzzes `sporkmonger/addressable` (`Addressable::URI`, `Addressable::Template`,
#   `Addressable::IDNA`) using `:ruby_afl` with Prism AST edge instrumentation,
#   `# afl:ijon_*`, RedQueen/CmpLog, and Prism autodict.
#
# Usage:
#   ./campaigns/addressable.rb validate
#   ./campaigns/addressable.rb build
#   ./campaigns/addressable.rb run
#   ./campaigns/addressable.rb report

require "fileutils"

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_RUBY_REF = "b43c5d7f6e19f52c918d2f6c554b38061cb005e8"
ADDRESSABLE_REPO = "https://github.com/sporkmonger/addressable.git"
ADDRESSABLE_REF = "2c44d9c1865707c5458a4daa0e599272a1e3cbe4"
PUBLIC_SUFFIX_REPO = "https://github.com/weppos/publicsuffix-ruby.git"
PUBLIC_SUFFIX_REF = "bf936f75631b96c11f429809870496f8cfe86197"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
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
end

ruby_dir = non_empty_env.call("RUBY_DIR")
max_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "4096")
base_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_input.to_s,
  FUZZ_ADDR_CHECK_ROUNDTRIP: non_empty_env.call("FUZZ_ADDR_CHECK_ROUNDTRIP") || "1",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30",
  AFL_FRAMESHIFT_DISABLE: non_empty_env.call("AFL_FRAMESHIFT_DISABLE") || "1"
}

ADDR_COMMON_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  harness: "harnesses/addressable/harness.rb",
  with_ext: %w[stringio],
  instrument_ruby: [
    "tmp/gems/addressable/lib/addressable.rb",
    "tmp/gems/addressable/lib/addressable:addressable"
  ],
  gem_dirs: [
    "tmp/gems/addressable",
    "tmp/gems/public_suffix"
  ]
}.freeze

RubyFuzzer.campaign "addressable" do
  workspace "tmp/fuzz-addressable", build_dir: "tmp/fuzz-addressable/build"
  defaults max_input_size: max_input
  after_run { report }

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  corpus_generator :corpus_addressable,
                   source: :cruby,
                   script: "harnesses/addressable/gen_seeds.rb",
                   dir: "corpus-addressable",
                   max_input_size: max_input

  fuzzer "fuzz.addressable.fast",   **ADDR_COMMON_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [], afl: :pcguard
  fuzzer "fuzz.addressable.cmplog", **ADDR_COMMON_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [], afl: :cmplog
  fuzzer "fuzz.addressable.ijon",   **ADDR_COMMON_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true

  # 16-worker pure-Ruby fleet (10 fast/cmplog + 6 ijon; no sanitizer overhead)
  [
    { id: :"addr-main",    fuzzer: "fuzz.addressable.fast", role: :main, cmplog: "fuzz.addressable.cmplog", schedule: "explore", afl_flags: [],          env: {}, color: "#60a5fa" },
    { id: :"addr-cmplog",  fuzzer: "fuzz.addressable.fast", role: nil,   cmplog: "fuzz.addressable.cmplog", schedule: "fast",    afl_flags: [],          env: {}, color: "#3b82f6" },
    { id: :"addr-fast-1",  fuzzer: "fuzz.addressable.fast", role: nil,   cmplog: nil,                       schedule: "fast",    afl_flags: [],          env: {}, color: "#93c5fd" },
    { id: :"addr-fast-2",  fuzzer: "fuzz.addressable.fast", role: nil,   cmplog: nil,                       schedule: "explore", afl_flags: [],          env: {}, color: "#60a5fa" },
    { id: :"addr-havoc-1", fuzzer: "fuzz.addressable.fast", role: nil,   cmplog: nil,                       schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#bfdbfe" },
    { id: :"addr-havoc-2", fuzzer: "fuzz.addressable.fast", role: nil,   cmplog: nil,                       schedule: "fast",    afl_flags: ["-L", "0"], env: {}, color: "#93c5fd" },
    { id: :"addr-lin",     fuzzer: "fuzz.addressable.fast", role: nil,   cmplog: nil,                       schedule: "lin",     afl_flags: [],          env: {}, color: "#dbeafe" },
    { id: :"addr-quad",    fuzzer: "fuzz.addressable.fast", role: nil,   cmplog: nil,                       schedule: "quad",    afl_flags: [],          env: {}, color: "#38bdf8" },
    { id: :"addr-rare",    fuzzer: "fuzz.addressable.fast", role: nil,   cmplog: nil,                       schedule: "rare",    afl_flags: [],          env: {}, color: "#0ea5e9" },
    { id: :"addr-exploit", fuzzer: "fuzz.addressable.fast", role: nil,   cmplog: nil,                       schedule: "exploit", afl_flags: [],          env: {}, color: "#0284c7" },
    { id: :"addr-ijon-1",  fuzzer: "fuzz.addressable.ijon", role: nil,   cmplog: nil,                       schedule: "explore", afl_flags: [],          env: {}, color: "#f59e0b" },
    { id: :"addr-ijon-2",  fuzzer: "fuzz.addressable.ijon", role: nil,   cmplog: nil,                       schedule: "fast",    afl_flags: [],          env: {}, color: "#fbbf24" },
    { id: :"addr-ijon-3",  fuzzer: "fuzz.addressable.ijon", role: nil,   cmplog: nil,                       schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#fcd34d" },
    { id: :"addr-ijon-4",  fuzzer: "fuzz.addressable.ijon", role: nil,   cmplog: nil,                       schedule: "rare",    afl_flags: [],          env: {}, color: "#d97706" },
    { id: :"addr-ijon-5",  fuzzer: "fuzz.addressable.ijon", role: nil,   cmplog: nil,                       schedule: "lin",     afl_flags: [],          env: {}, color: "#f97316" },
    { id: :"addr-ijon-6",  fuzzer: "fuzz.addressable.ijon", role: nil,   cmplog: nil,                       schedule: "quad",    afl_flags: [],          env: {}, color: "#ea580c" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      dict "uri.dict"
      seeds from: :corpus_addressable, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**base_env.merge(w[:env]))
      color w[:color]
    end
  end
end
