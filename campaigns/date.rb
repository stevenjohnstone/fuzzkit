#!/usr/bin/env ruby
# frozen_string_literal: true

# Date / DateTime Round-Trip Campaign (`date-roundtrip`):
#   Fuzzes CRuby's `ext/date` C extension (~14,889 LoC across `date_core.c`,
#   `date_parse.c`, `date_strptime.c`, `date_strftime.c`, and `zonetab.h`):
#   `Date.parse`, `DateTime.parse`, `iso8601`, `rfc2822`, `rfc3339`, `httpdate`,
#   `xmlschema`, `jisx0301`, `strptime`, `_strptime`, `strftime`, packed integer
#   constructors (`new`/`jd`/`ordinal`/`commercial`), calendar reform boundaries,
#   and `Marshal.dump`/`load` round-trips.
#
#   Runs in AFL++ persistent mode (`__AFL_LOOP(1000)`) across a 16-worker mixed
#   fleet (`fast` + `cmplog` + `ubsan` + `asan`).
#
# Usage:
#   ./campaigns/date.rb validate
#   ./campaigns/date.rb build
#   ./campaigns/date.rb run
#   ./campaigns/date.rb report

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_RUBY_REF = "b43c5d7f6e19f52c918d2f6c554b38061cb005e8"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ruby_dir = non_empty_env.call("RUBY_DIR")
max_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "4096")
base_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_DATE_LOOP") || non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_input.to_s,
  FUZZ_DATE_CHECK_FMT_ERRORS: non_empty_env.call("FUZZ_DATE_CHECK_FMT_ERRORS") || "1",
  FUZZ_DATE_CHECK_REPARSE: non_empty_env.call("FUZZ_DATE_CHECK_REPARSE") || "1",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30",
  AFL_FRAMESHIFT_DISABLE: non_empty_env.call("AFL_FRAMESHIFT_DISABLE") || "1"
}

DATE_COMMON_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  harness: "harnesses/date/harness.rb",
  with_ext: %w[date],
  instrument_ruby: ["ext/date/lib"]
}.freeze

RubyFuzzer.campaign "date-roundtrip" do
  workspace "tmp/fuzz-date", build_dir: "tmp/fuzz-date/build"
  defaults max_input_size: max_input
  after_run { report }

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  corpus_generator :corpus_date,
                   source: :cruby,
                   script: "harnesses/date/gen_seeds.rb",
                   dir: "corpus-date",
                   max_input_size: max_input

  fuzzer "fuzz.date.fast",   **DATE_COMMON_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.date.cmplog", **DATE_COMMON_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [],             afl: :cmplog
  fuzzer "fuzz.date.ijon",   **DATE_COMMON_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.date.ubsan",  **DATE_COMMON_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: [:ubsan],       afl: :pcguard
  fuzzer "fuzz.date.asan",   **DATE_COMMON_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: %i[asan ubsan], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true

  # 16-worker mixed fleet (4 fast/cmplog + 2 ijon + 4 ubsan + 6 asan)
  [
    { id: :"date-main",    fuzzer: "fuzz.date.fast",  role: :main, cmplog: "fuzz.date.cmplog", schedule: "explore", afl_flags: [],          env: {}, color: "#60a5fa" },
    { id: :"date-fast-1",  fuzzer: "fuzz.date.fast",  role: nil,   cmplog: nil,                schedule: "fast",    afl_flags: [],          env: {}, color: "#93c5fd" },
    { id: :"date-havoc",   fuzzer: "fuzz.date.fast",  role: nil,   cmplog: nil,                schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#bfdbfe" },
    { id: :"date-lin",     fuzzer: "fuzz.date.fast",  role: nil,   cmplog: nil,                schedule: "lin",     afl_flags: [],          env: {}, color: "#dbeafe" },
    { id: :"date-ijon-1",  fuzzer: "fuzz.date.ijon",  role: nil,   cmplog: nil,                schedule: "explore", afl_flags: [],          env: {}, color: "#f59e0b" },
    { id: :"date-ijon-2",  fuzzer: "fuzz.date.ijon",  role: nil,   cmplog: nil,                schedule: "fast",    afl_flags: [],          env: {}, color: "#fbbf24" },
    { id: :"date-ubsan-1", fuzzer: "fuzz.date.ubsan", role: nil,   cmplog: nil,                schedule: "fast",    afl_flags: [],          env: {}, color: "#34d399" },
    { id: :"date-ubsan-2", fuzzer: "fuzz.date.ubsan", role: nil,   cmplog: nil,                schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#10b981" },
    { id: :"date-ubsan-3", fuzzer: "fuzz.date.ubsan", role: nil,   cmplog: nil,                schedule: "lin",     afl_flags: [],          env: {}, color: "#059669" },
    { id: :"date-ubsan-4", fuzzer: "fuzz.date.ubsan", role: nil,   cmplog: nil,                schedule: "exploit", afl_flags: [],          env: {}, color: "#047857" },
    { id: :"date-asan-1",  fuzzer: "fuzz.date.asan",  role: nil,   cmplog: nil,                schedule: "fast",    afl_flags: [],          env: {}, color: "#f472b6" },
    { id: :"date-asan-2",  fuzzer: "fuzz.date.asan",  role: nil,   cmplog: nil,                schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#ec4899" },
    { id: :"date-asan-3",  fuzzer: "fuzz.date.asan",  role: nil,   cmplog: nil,                schedule: "lin",     afl_flags: [],          env: {}, color: "#db2777" },
    { id: :"date-asan-4",  fuzzer: "fuzz.date.asan",  role: nil,   cmplog: nil,                schedule: "explore", afl_flags: [],          env: {}, color: "#be185d" },
    { id: :"date-rare-1",  fuzzer: "fuzz.date.asan",  role: nil,   cmplog: nil,                schedule: "rare",    afl_flags: [],          env: { FUZZ_DATE_CHECK_ROUNDTRIP_EQ: "1" }, color: "#a78bfa" },
    { id: :"date-rare-2",  fuzzer: "fuzz.date.ubsan", role: nil,   cmplog: nil,                schedule: "rare",    afl_flags: [],          env: { FUZZ_DATE_CHECK_ROUNDTRIP_EQ: "1" }, color: "#8b5cf6" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      dict "date.dict"
      seeds from: :corpus_date, filter: :self_pass, cache_key: "#{w[:fuzzer]}#{w[:env].empty? ? '' : '_eq'}_pass"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**base_env.merge(w[:env]))
      color w[:color]
    end
  end
end
