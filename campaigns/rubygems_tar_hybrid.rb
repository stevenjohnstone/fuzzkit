#!/usr/bin/env ruby
# frozen_string_literal: true

# Hybrid Structure-Aware + Raw-Byte RubyGems Tar Campaign (`rubygems_tar_hybrid`):
#   Runs two cooperating AFL++ sync groups in the same container:
#     1. `gen` (4 workers): `rubygems_tar_gen` bytecode workers synthesizing
#        valid multi-entry tar archives (real octal checksums, symlinks,
#        hardlinks, PAX `x`/`g`, GNU `LongLink` `L`/`K`, USTAR `prefix`,
#        duplicate entries, multi-hop symlink chains) and extracting them via
#        `Gem::Package#extract_tar_gz` inside a real `/tmp` sandbox with strict
#        out-of-directory / canary / realpath / hardlink escape invariants.
#     2. `gen-bridge` (1 generator worker): continuously runs
#        `harnesses/rubygems_tar_gen/bridge_exporter.rb` inside
#        `fuzz.tar_gen.fast` to export newly discovered valid tar archives.
#     3. `afl` (12 workers): `rubygems_tar` raw-byte workers whose `tar-main`
#        continuously ingests the exported tar archives via AFL++ `-F` foreign
#        sync and mutates them at the raw byte level under ASan/UBSan/IJON/CmpLog.
#
# Usage:
#   ./campaigns/rubygems_tar_hybrid.rb validate
#   ./campaigns/rubygems_tar_hybrid.rb build
#   ./campaigns/rubygems_tar_hybrid.rb run
#   ./campaigns/rubygems_tar_hybrid.rb report

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_RUBY_REF = "b43c5d7f6e19f52c918d2f6c554b38061cb005e8"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ruby_dir = non_empty_env.call("RUBY_DIR")
max_gen_input = Integer(non_empty_env.call("FUZZ_GEN_MAX_INPUT_SIZE") || "512")
max_tar_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "8192")

gen_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_NO_AUTODICT: non_empty_env.call("FUZZ_RUBY_NO_AUTODICT") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_gen_input.to_s,
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30"
}

tar_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_tar_input.to_s,
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30"
}

TAR_BASE_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  with_ext: %w[zlib stringio],
  instrument_ruby: ["lib/rubygems:rubygems:package.rb,package/**/*.rb"]
}.freeze

TAR_GEN_OPTS = TAR_BASE_OPTS.merge(harness: "harnesses/rubygems_tar_gen/harness.rb").freeze
TAR_RAW_OPTS = TAR_BASE_OPTS.merge(harness: "harnesses/rubygems_tar/harness.rb").freeze

RubyFuzzer.campaign "rubygems_tar_hybrid" do
  workspace "tmp/fuzz-rubygems-tar-hybrid", build_dir: "tmp/fuzz-rubygems-tar-hybrid/build"
  defaults max_input_size: max_tar_input
  after_run { report }

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  corpus_generator :corpus_tar_gen,
                   source: :cruby,
                   script: "harnesses/rubygems_tar_gen/gen_seeds.rb",
                   dir: "corpus-tar-gen",
                   max_input_size: max_gen_input

  corpus_generator :corpus_tar_raw,
                   source: :cruby,
                   script: "harnesses/rubygems_tar/gen_seeds.rb",
                   dir: "corpus-tar-raw",
                   max_input_size: max_tar_input

  # Bytecode generator fuzzers
  fuzzer "fuzz.tar_gen.fast",   **TAR_GEN_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.tar_gen.cmplog", **TAR_GEN_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [],             afl: :cmplog
  fuzzer "fuzz.tar_gen.ijon",   **TAR_GEN_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.tar_gen.asan",   **TAR_GEN_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: %i[asan ubsan], afl: :pcguard

  # Raw-byte tar/gzip fuzzers
  fuzzer "fuzz.tar.fast",   **TAR_RAW_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.tar.cmplog", **TAR_RAW_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [],             afl: :cmplog
  fuzzer "fuzz.tar.ijon",   **TAR_RAW_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.tar.ubsan",  **TAR_RAW_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: [:ubsan],       afl: :pcguard
  fuzzer "fuzz.tar.asan",   **TAR_RAW_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: %i[asan ubsan], afl: :pcguard

  sync_group "gen", dir: "afl-gen"
  sync_group "afl", dir: "afl", primary: true

  # Continuous bytecode -> raw tar bridge exporting into AFL++ -F dir
  grammar_generator :tar_gen_bridge,
                    source: :cruby,
                    script: "harnesses/rubygems_tar_gen/bridge_exporter.rb",
                    seeds_dir: "tmp/fuzz-rubygems-tar-hybrid/gen-exported",
                    sync_group: "gen",
                    fuzzer: "fuzz.tar_gen.fast",
                    schedule: "bridge",
                    max_input_size: max_tar_input

  worker :"gen-bridge", kind: :generator, generator: :tar_gen_bridge, color: "#c084fc"

  # 4 bytecode generator workers (synthesizing valid multi-entry tar archives)
  [
    { id: :"gen-main",  fuzzer: "fuzz.tar_gen.fast", role: :main, cmplog: "fuzz.tar_gen.cmplog", schedule: "explore", afl_flags: [],          color: "#60a5fa" },
    { id: :"gen-havoc", fuzzer: "fuzz.tar_gen.fast", role: nil,   cmplog: nil,                   schedule: "coe",     afl_flags: ["-L", "0"], color: "#93c5fd" },
    { id: :"gen-ijon",  fuzzer: "fuzz.tar_gen.ijon", role: nil,   cmplog: nil,                   schedule: "fast",    afl_flags: [],          color: "#f59e0b" },
    { id: :"gen-asan",  fuzzer: "fuzz.tar_gen.asan", role: nil,   cmplog: nil,                   schedule: "explore", afl_flags: [],          color: "#fb7185" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "gen", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_tar_gen, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict :none
      max_input_size max_gen_input
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**gen_env)
      color w[:color]
    end
  end

  # 12 raw-byte tar/gzip workers (mutating exported tar archives + raw seeds)
  [
    { id: :"tar-main",    fuzzer: "fuzz.tar.fast",  role: :main, cmplog: "fuzz.tar.cmplog", foreign: true,  schedule: "explore", afl_flags: [],          env: {}, color: "#38bdf8" },
    { id: :"tar-fast",    fuzzer: "fuzz.tar.fast",  role: nil,   cmplog: nil,               foreign: false, schedule: "fast",    afl_flags: [],          env: {}, color: "#7dd3fc" },
    { id: :"tar-havoc",   fuzzer: "fuzz.tar.fast",  role: nil,   cmplog: nil,               foreign: false, schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#bae6fd" },
    { id: :"tar-ijon-1",  fuzzer: "fuzz.tar.ijon",  role: nil,   cmplog: nil,               foreign: false, schedule: "explore", afl_flags: [],          env: {}, color: "#fbbf24" },
    { id: :"tar-ijon-2",  fuzzer: "fuzz.tar.ijon",  role: nil,   cmplog: nil,               foreign: false, schedule: "fast",    afl_flags: [],          env: {}, color: "#fcd34d" },
    { id: :"tar-ubsan-1", fuzzer: "fuzz.tar.ubsan", role: nil,   cmplog: nil,               foreign: false, schedule: "fast",    afl_flags: [],          env: {}, color: "#34d399" },
    { id: :"tar-ubsan-2", fuzzer: "fuzz.tar.ubsan", role: nil,   cmplog: nil,               foreign: false, schedule: "explore", afl_flags: [],          env: {}, color: "#10b981" },
    { id: :"tar-ubsan-3", fuzzer: "fuzz.tar.ubsan", role: nil,   cmplog: nil,               foreign: false, schedule: "coe",     afl_flags: [],          env: {}, color: "#6ee7b7" },
    { id: :"tar-asan-1",  fuzzer: "fuzz.tar.asan",  role: nil,   cmplog: nil,               foreign: false, schedule: "fast",    afl_flags: [],          env: {}, color: "#f43f5e" },
    { id: :"tar-asan-2",  fuzzer: "fuzz.tar.asan",  role: nil,   cmplog: nil,               foreign: false, schedule: "explore", afl_flags: [],          env: {}, color: "#e11d48" },
    { id: :"tar-asan-3",  fuzzer: "fuzz.tar.asan",  role: nil,   cmplog: nil,               foreign: false, schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#be123c" },
    { id: :"tar-asan-4",  fuzzer: "fuzz.tar.asan",  role: nil,   cmplog: nil,               foreign: false, schedule: "quad",    afl_flags: [],          env: { FUZZ_TAR_CHECK_EXCEPTIONS: "1" }, color: "#9f1239" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      foreign_sync :tar_gen_bridge if w[:foreign]
      schedule w[:schedule]
      seeds from: :corpus_tar_raw, filter: :self_pass, cache_key: "#{w[:fuzzer]}#{w[:env].empty? ? '' : '_strict'}_pass"
      dict "tar.dict"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**tar_env.merge(w[:env]))
      color w[:color]
    end
  end
end
