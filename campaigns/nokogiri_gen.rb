#!/usr/bin/env ruby
# frozen_string_literal: true

# Structure-Aware Nokogiri Single-Document Generator -> Parser Campaign (`nokogiri_gen`):
#   Builds a single acyclic XML/HTML/HTML5/DTD document via bytecode opcodes,
#   unconditionally serializes it (optionally with light post-serialization
#   corruption), and feeds the generated markup into Nokogiri's XML, HTML4,
#   HTML5 (libgumbo), SAX, and XML::Reader parsers.
#
# Usage:
#   ./campaigns/nokogiri_gen.rb validate
#   ./campaigns/nokogiri_gen.rb build
#   ./campaigns/nokogiri_gen.rb run
#   ./campaigns/nokogiri_gen.rb report

require "fileutils"

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_RUBY_REF = "b43c5d7f6e19f52c918d2f6c554b38061cb005e8"
NOKOGIRI_REPO = "https://github.com/sparklemotion/nokogiri.git"
NOKOGIRI_REF = "c40984af6355a1fbb95b4a6825d2d347c99d06d1"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ensure_checkout = ->(dir, repo, ref) do
  return if File.directory?(File.join(dir, "ext/nokogiri"))

  FileUtils.mkdir_p(File.dirname(dir))
  system("git", "clone", "--depth", "1", repo, dir) || abort("Failed to clone #{repo}")
  system("git", "-C", dir, "fetch", "--depth", "1", "origin", ref)
  system("git", "-C", dir, "checkout", "--quiet", ref)
end

if !ARGV.empty? && !%w[validate clean help -h --help].include?(ARGV.first)
  repo_root = File.expand_path("..", __dir__)
  ensure_checkout.call(File.join(repo_root, "tmp/gems/nokogiri"), NOKOGIRI_REPO, NOKOGIRI_REF)
end

ruby_dir = non_empty_env.call("RUBY_DIR")
max_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "512")
base_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_NO_AUTODICT: non_empty_env.call("FUZZ_RUBY_NO_AUTODICT") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_input.to_s,
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30"
}

NOKO_GEN_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  harness: "harnesses/nokogiri_gen/harness.rb",
  with_ext: %w[stringio strscan],
  instrument_ruby: [
    "tmp/gems/nokogiri/lib/nokogiri.rb",
    "tmp/gems/nokogiri/lib/nokogiri:nokogiri"
  ],
  gem_dirs: [
    "tmp/gems/nokogiri"
  ]
}.freeze

RubyFuzzer.campaign "nokogiri_gen" do
  workspace "tmp/fuzz-nokogiri-gen", build_dir: "tmp/fuzz-nokogiri-gen/build"
  defaults max_input_size: max_input
  after_run { report }

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  corpus_generator :corpus_nokogiri_gen,
                   source: :cruby,
                   script: "harnesses/nokogiri_gen/gen_seeds.rb",
                   dir: "corpus-nokogiri-gen",
                   max_input_size: max_input

  fuzzer "fuzz.nokogiri_gen.fast",   **NOKO_GEN_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.nokogiri_gen.cmplog", **NOKO_GEN_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [],             afl: :cmplog
  fuzzer "fuzz.nokogiri_gen.ijon",   **NOKO_GEN_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.nokogiri_gen.ubsan",  **NOKO_GEN_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: [:ubsan],       afl: :pcguard
  fuzzer "fuzz.nokogiri_gen.asan",   **NOKO_GEN_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: %i[asan ubsan], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true

  # 16-worker mixed fleet (fast + IJON + UBSan + ASan for parser & serializer fuzzing)
  [
    { id: :"gen-main",    fuzzer: "fuzz.nokogiri_gen.fast",  role: :main, cmplog: "fuzz.nokogiri_gen.cmplog", schedule: "explore", afl_flags: [],          env: {}, color: "#60a5fa" },
    { id: :"gen-fast-1",  fuzzer: "fuzz.nokogiri_gen.fast",  role: nil,   cmplog: nil,                        schedule: "fast",    afl_flags: [],          env: {}, color: "#93c5fd" },
    { id: :"gen-havoc",   fuzzer: "fuzz.nokogiri_gen.fast",  role: nil,   cmplog: nil,                        schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#bfdbfe" },
    { id: :"gen-ijon-1",  fuzzer: "fuzz.nokogiri_gen.ijon",  role: nil,   cmplog: nil,                        schedule: "explore", afl_flags: [],          env: {}, color: "#f59e0b" },
    { id: :"gen-ijon-2",  fuzzer: "fuzz.nokogiri_gen.ijon",  role: nil,   cmplog: nil,                        schedule: "fast",    afl_flags: [],          env: {}, color: "#fbbf24" },
    { id: :"gen-ijon-3",  fuzzer: "fuzz.nokogiri_gen.ijon",  role: nil,   cmplog: nil,                        schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#fcd34d" },
    { id: :"gen-ubsan-1", fuzzer: "fuzz.nokogiri_gen.ubsan", role: nil,   cmplog: nil,                        schedule: "fast",    afl_flags: [],          env: {}, color: "#34d399" },
    { id: :"gen-ubsan-2", fuzzer: "fuzz.nokogiri_gen.ubsan", role: nil,   cmplog: nil,                        schedule: "explore", afl_flags: [],          env: {}, color: "#10b981" },
    { id: :"gen-ubsan-3", fuzzer: "fuzz.nokogiri_gen.ubsan", role: nil,   cmplog: nil,                        schedule: "coe",     afl_flags: [],          env: {}, color: "#6ee7b7" },
    { id: :"gen-ubsan-4", fuzzer: "fuzz.nokogiri_gen.ubsan", role: nil,   cmplog: nil,                        schedule: "quad",    afl_flags: [],          env: {}, color: "#059669" },
    { id: :"gen-asan-1",  fuzzer: "fuzz.nokogiri_gen.asan",  role: nil,   cmplog: nil,                        schedule: "fast",    afl_flags: [],          env: {}, color: "#fb7185" },
    { id: :"gen-asan-2",  fuzzer: "fuzz.nokogiri_gen.asan",  role: nil,   cmplog: nil,                        schedule: "explore", afl_flags: [],          env: {}, color: "#f43f5e" },
    { id: :"gen-asan-3",  fuzzer: "fuzz.nokogiri_gen.asan",  role: nil,   cmplog: nil,                        schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#fda4af" },
    { id: :"gen-asan-4",  fuzzer: "fuzz.nokogiri_gen.asan",  role: nil,   cmplog: nil,                        schedule: "lin",     afl_flags: [],          env: {}, color: "#e11d48" },
    { id: :"gen-asan-5",  fuzzer: "fuzz.nokogiri_gen.asan",  role: nil,   cmplog: nil,                        schedule: "rare",    afl_flags: [],          env: {}, color: "#be123c" },
    { id: :"gen-asan-6",  fuzzer: "fuzz.nokogiri_gen.asan",  role: nil,   cmplog: nil,                        schedule: "quad",    afl_flags: [],          env: {}, color: "#9f1239" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_nokogiri_gen, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict :none
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**base_env.merge(w[:env]))
      color w[:color]
    end
  end
end
