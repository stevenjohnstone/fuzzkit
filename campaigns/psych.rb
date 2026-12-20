#!/usr/bin/env ruby
# frozen_string_literal: true

# Psych YAML Round-Trip Campaign (`psych-roundtrip`):
#   Fuzzes Ruby's `YAML.safe_load` / `YAML.safe_load_stream` / `Psych.parse_stream`
#   -> `YAML.dump` / `to_yaml` -> re-parse round-trip pipeline across BOTH C backends:
#     - `libyaml`  (default YAML 1.1 backend, built from source with AFL++ + ASan/UBSan)
#     - `libfyaml` (experimental Ruby 4.1 YAML 1.2 backend, built from source with AFL++ + ASan/UBSan)
#
#   Runs in AFL++ persistent mode (`__AFL_LOOP(1000)`) with a shared YAML corpus so
#   interesting structures discovered against either backend sync to both.
#
# Usage:
#   ./campaigns/psych.rb validate
#   ./campaigns/psych.rb build
#   ./campaigns/psych.rb run
#   ./campaigns/psych.rb report

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_RUBY_REF = "b43c5d7f6e19f52c918d2f6c554b38061cb005e8"
PSYCH_DEFAULT_REPO = "https://github.com/ruby/psych.git"
PSYCH_DEFAULT_REF = "dd4727e315c48fd4b1cadc432e6779a5737ba6a8"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ruby_dir = non_empty_env.call("RUBY_DIR")
psych_dir = non_empty_env.call("PSYCH_DIR") || "tmp/gems/psych"
max_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "4096")
base_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_PSYCH_LOOP") || non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_input.to_s,
  FUZZ_PSYCH_CHECK_DUMP_ERRORS: non_empty_env.call("FUZZ_PSYCH_CHECK_DUMP_ERRORS") || "1",
  FUZZ_PSYCH_CHECK_REPARSE: non_empty_env.call("FUZZ_PSYCH_CHECK_REPARSE") || "1",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30",
  AFL_FRAMESHIFT_DISABLE: non_empty_env.call("AFL_FRAMESHIFT_DISABLE") || "1"
}

PSYCH_COMMON_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  harness: "harnesses/psych/harness.rb",
  with_ext: %w[stringio strscan date],
  instrument_ruby: ["#{psych_dir}/lib"],
  gem_dirs: [psych_dir]
}.freeze

RubyFuzzer.campaign "psych-roundtrip" do
  workspace "tmp/fuzz-psych", build_dir: "tmp/fuzz-psych/build"
  defaults max_input_size: max_input
  after_run { report }

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  gem_source :psych,
             repo: non_empty_env.call("PSYCH_REPO") || PSYCH_DEFAULT_REPO,
             ref: non_empty_env.call("PSYCH_REF") || PSYCH_DEFAULT_REF,
             check: "ext/psych",
             dir: psych_dir

  corpus_generator :corpus_psych,
                   source: :cruby,
                   script: "harnesses/psych/gen_seeds.rb",
                   dir: "corpus-psych",
                   max_input_size: max_input

  # libyaml backend binaries (fast + cmplog + ijon + ubsan + asan)
  fuzzer "fuzz.psych.libyaml.fast",   **PSYCH_COMMON_OPTS, mode: "libyaml",  vm_check: false, ijon: false, cmp: false, sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.psych.libyaml.cmplog", **PSYCH_COMMON_OPTS, mode: "libyaml",  vm_check: false, ijon: false, cmp: true,  sanitizers: [],             afl: :cmplog
  fuzzer "fuzz.psych.libyaml.ijon",   **PSYCH_COMMON_OPTS, mode: "libyaml",  vm_check: false, ijon: true,  cmp: true,  sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.psych.libyaml.ubsan",  **PSYCH_COMMON_OPTS, mode: "libyaml",  vm_check: true,  ijon: false, cmp: false, sanitizers: [:ubsan],       afl: :pcguard
  fuzzer "fuzz.psych.libyaml.asan",   **PSYCH_COMMON_OPTS, mode: "libyaml",  vm_check: true,  ijon: false, cmp: false, sanitizers: %i[asan ubsan], afl: :pcguard

  # libfyaml backend binaries (fast + cmplog + ijon + ubsan + asan)
  fuzzer "fuzz.psych.libfyaml.fast",   **PSYCH_COMMON_OPTS, mode: "libfyaml", vm_check: false, ijon: false, cmp: false, sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.psych.libfyaml.cmplog", **PSYCH_COMMON_OPTS, mode: "libfyaml", vm_check: false, ijon: false, cmp: true,  sanitizers: [],             afl: :cmplog
  fuzzer "fuzz.psych.libfyaml.ijon",   **PSYCH_COMMON_OPTS, mode: "libfyaml", vm_check: false, ijon: true,  cmp: true,  sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.psych.libfyaml.ubsan",  **PSYCH_COMMON_OPTS, mode: "libfyaml", vm_check: true,  ijon: false, cmp: false, sanitizers: [:ubsan],       afl: :pcguard
  fuzzer "fuzz.psych.libfyaml.asan",   **PSYCH_COMMON_OPTS, mode: "libfyaml", vm_check: true,  ijon: false, cmp: false, sanitizers: %i[asan ubsan], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true

  # 8 libyaml workers (fast/cmplog + ijon + ubsan + asan)
  [
    { id: :"libyaml-main",    fuzzer: "fuzz.psych.libyaml.fast",  role: :main, cmplog: "fuzz.psych.libyaml.cmplog", schedule: "explore", afl_flags: [],          env: {}, color: "#60a5fa" },
    { id: :"libyaml-fast-1",  fuzzer: "fuzz.psych.libyaml.fast",  role: nil,   cmplog: nil,                         schedule: "fast",    afl_flags: [],          env: {}, color: "#93c5fd" },
    { id: :"libyaml-ijon",    fuzzer: "fuzz.psych.libyaml.ijon",  role: nil,   cmplog: nil,                         schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#f59e0b" },
    { id: :"libyaml-ubsan-1", fuzzer: "fuzz.psych.libyaml.ubsan", role: nil,   cmplog: nil,                         schedule: "fast",    afl_flags: [],          env: {}, color: "#38bdf8" },
    { id: :"libyaml-ubsan-2", fuzzer: "fuzz.psych.libyaml.ubsan", role: nil,   cmplog: nil,                         schedule: "lin",     afl_flags: [],          env: {}, color: "#0ea5e9" },
    { id: :"libyaml-asan-1",  fuzzer: "fuzz.psych.libyaml.asan",  role: nil,   cmplog: nil,                         schedule: "fast",    afl_flags: [],          env: {}, color: "#3b82f6" },
    { id: :"libyaml-asan-2",  fuzzer: "fuzz.psych.libyaml.asan",  role: nil,   cmplog: nil,                         schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#2563eb" },
    { id: :"libyaml-rare",    fuzzer: "fuzz.psych.libyaml.asan",  role: nil,   cmplog: nil,                         schedule: "rare",    afl_flags: [],          env: { FUZZ_PSYCH_CHECK_ROUNDTRIP_EQ: non_empty_env.call("FUZZ_PSYCH_CHECK_ROUNDTRIP_EQ") || "1" }, color: "#1d4ed8" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      dict "psych.dict"
      seeds from: :corpus_psych, filter: :self_pass, cache_key: "#{w[:fuzzer]}#{w[:env].empty? ? '' : '_eq'}_pass"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**base_env.merge(w[:env]))
      color w[:color]
    end
  end

  # 8 libfyaml workers (sharing the same AFL sync group so YAML discoveries cross-pollinate;
  # CHECK_REPARSE=0 avoids flooding on the known libfyaml `Psych.dump({a: [nil]})` -> `"- \n"` bug)
  libfyaml_env = base_env.merge(FUZZ_PSYCH_CHECK_REPARSE: "0")
  [
    { id: :"libfyaml-main",    fuzzer: "fuzz.psych.libfyaml.fast",  cmplog: "fuzz.psych.libfyaml.cmplog", schedule: "explore", afl_flags: [],          env: {}, color: "#34d399" },
    { id: :"libfyaml-fast-1",  fuzzer: "fuzz.psych.libfyaml.fast",  cmplog: nil,                          schedule: "fast",    afl_flags: [],          env: {}, color: "#6ee7b7" },
    { id: :"libfyaml-ijon",    fuzzer: "fuzz.psych.libfyaml.ijon",  cmplog: nil,                          schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#fbbf24" },
    { id: :"libfyaml-ubsan-1", fuzzer: "fuzz.psych.libfyaml.ubsan", cmplog: nil,                          schedule: "fast",    afl_flags: [],          env: {}, color: "#2dd4bf" },
    { id: :"libfyaml-ubsan-2", fuzzer: "fuzz.psych.libfyaml.ubsan", cmplog: nil,                          schedule: "lin",     afl_flags: [],          env: {}, color: "#14b8a6" },
    { id: :"libfyaml-asan-1",  fuzzer: "fuzz.psych.libfyaml.asan",  cmplog: nil,                          schedule: "fast",    afl_flags: [],          env: {}, color: "#10b981" },
    { id: :"libfyaml-asan-2",  fuzzer: "fuzz.psych.libfyaml.asan",  cmplog: nil,                          schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#059669" },
    { id: :"libfyaml-rare",    fuzzer: "fuzz.psych.libfyaml.asan",  cmplog: nil,                          schedule: "rare",    afl_flags: [],          env: { FUZZ_PSYCH_CHECK_ROUNDTRIP_EQ: non_empty_env.call("FUZZ_PSYCH_CHECK_ROUNDTRIP_EQ") || "1" }, color: "#047857" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl" do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      dict "psych.dict"
      seeds from: :corpus_psych, filter: :self_pass, cache_key: "#{w[:fuzzer]}#{w[:env].empty? ? '' : '_eq'}_pass"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**libfyaml_env.merge(w[:env]))
      color w[:color]
    end
  end
end
