#!/usr/bin/env ruby
# frozen_string_literal: true

# mikel/mail Fuzzing Campaign (`mail`):
#   Fuzzes `mikel/mail` (RFC 5322 / MIME / RFC 2045-2047 / RFC 2231 parsers)
#   with Prism AST edge instrumentation, CmpLog, IJON, ReDoS time budget,
#   unhandled-exception checks, and 4 dedicated Python `email.parser`
#   differential workers (address spoofing & multipart part-count diffs).
#
# Usage:
#   ./campaigns/mail.rb validate
#   ./campaigns/mail.rb build
#   ./campaigns/mail.rb run
#   ./campaigns/mail.rb report

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_RUBY_REF = "b43c5d7f6e19f52c918d2f6c554b38061cb005e8"
MAIL_DEFAULT_REPO = "https://github.com/mikel/mail.git"
MAIL_DEFAULT_REF = "d645d7b5b7d03218b0bc8971ef041c991a63f5f7"
MINI_MIME_DEFAULT_REPO = "https://github.com/discourse/mini_mime.git"
MINI_MIME_DEFAULT_REF = "6493de98c9e2a8277e2bc008d7c6bae1a124634c"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ruby_dir = non_empty_env.call("RUBY_DIR")
mail_dir = non_empty_env.call("MAIL_DIR") || "tmp/gems/mail"
mini_mime_dir = non_empty_env.call("MINI_MIME_DIR") || "tmp/gems/mini_mime"
max_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "2048")
base_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_input.to_s,
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30",
  AFL_FRAMESHIFT_DISABLE: non_empty_env.call("AFL_FRAMESHIFT_DISABLE") || "1"
}

MAIL_COMMON_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  harness: "harnesses/mail/harness.rb",
  with_ext: %w[stringio strscan date digest],
  instrument_ruby: [
    "#{mail_dir}/lib"
  ],
  gem_dirs: [mail_dir, mini_mime_dir]
}.freeze

RubyFuzzer.campaign "mail" do
  workspace "tmp/fuzz-mail", build_dir: "tmp/fuzz-mail/build"
  defaults max_input_size: max_input
  after_run { report }

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  gem_source :mail,
             repo: non_empty_env.call("MAIL_REPO") || MAIL_DEFAULT_REPO,
             ref: non_empty_env.call("MAIL_REF") || MAIL_DEFAULT_REF,
             check: "lib/mail.rb",
             dir: mail_dir

  gem_source :mini_mime,
             repo: non_empty_env.call("MINI_MIME_REPO") || MINI_MIME_DEFAULT_REPO,
             ref: non_empty_env.call("MINI_MIME_REF") || MINI_MIME_DEFAULT_REF,
             check: "lib/mini_mime.rb",
             dir: mini_mime_dir

  corpus_generator :corpus_mail,
                   source: :cruby,
                   script: "harnesses/mail/gen_seeds.rb",
                   dir: "corpus-mail",
                   max_input_size: max_input

  fuzzer "fuzz.mail.fast",   **MAIL_COMMON_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [], afl: :pcguard
  fuzzer "fuzz.mail.cmplog", **MAIL_COMMON_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [], afl: :cmplog
  fuzzer "fuzz.mail.ijon",   **MAIL_COMMON_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true

  # 12-worker fleet: 8 fast/cmplog/ijon + 4 Python email.parser diff workers
  [
    { id: :"mail-main",     fuzzer: "fuzz.mail.fast", role: :main, cmplog: "fuzz.mail.cmplog", schedule: "explore", afl_flags: [],          env: {}, color: "#60a5fa" },
    { id: :"mail-fast-1",   fuzzer: "fuzz.mail.fast", role: nil,   cmplog: nil,                schedule: "fast",    afl_flags: [],          env: {}, color: "#93c5fd" },
    { id: :"mail-fast-2",   fuzzer: "fuzz.mail.fast", role: nil,   cmplog: nil,                schedule: "coe",     afl_flags: [],          env: {}, color: "#bfdbfe" },
    { id: :"mail-havoc1",   fuzzer: "fuzz.mail.fast", role: nil,   cmplog: nil,                schedule: "explore", afl_flags: ["-L", "0"], env: {}, color: "#38bdf8" },
    { id: :"mail-ijon-1",   fuzzer: "fuzz.mail.ijon", role: nil,   cmplog: nil,                schedule: "explore", afl_flags: [],          env: {}, color: "#f59e0b" },
    { id: :"mail-ijon-2",   fuzzer: "fuzz.mail.ijon", role: nil,   cmplog: nil,                schedule: "fast",    afl_flags: [],          env: {}, color: "#fbbf24" },
    { id: :"mail-ijon-3",   fuzzer: "fuzz.mail.ijon", role: nil,   cmplog: nil,                schedule: "coe",     afl_flags: [],          env: {}, color: "#fcd34d" },
    { id: :"mail-ijon-4",   fuzzer: "fuzz.mail.ijon", role: nil,   cmplog: nil,                schedule: "rare",    afl_flags: ["-L", "0"], env: {}, color: "#f97316" },
    { id: :"mail-pydiff-1", fuzzer: "fuzz.mail.fast", role: nil,   cmplog: nil,                schedule: "explore", afl_flags: [],          env: { FUZZ_MAIL_CHECK_PY_DIFF: "1" }, cache_suffix: "_pydiff", color: "#a855f7" },
    { id: :"mail-pydiff-2", fuzzer: "fuzz.mail.fast", role: nil,   cmplog: nil,                schedule: "fast",    afl_flags: [],          env: { FUZZ_MAIL_CHECK_PY_DIFF: "1" }, cache_suffix: "_pydiff", color: "#c084fc" },
    { id: :"mail-pydiff-3", fuzzer: "fuzz.mail.ijon", role: nil,   cmplog: nil,                schedule: "explore", afl_flags: [],          env: { FUZZ_MAIL_CHECK_PY_DIFF: "1" }, cache_suffix: "_pydiff", color: "#e879f9" },
    { id: :"mail-pydiff-4", fuzzer: "fuzz.mail.fast", role: nil,   cmplog: nil,                schedule: "rare",    afl_flags: ["-L", "0"], env: { FUZZ_MAIL_CHECK_PY_DIFF: "1" }, cache_suffix: "_pydiff", color: "#d946ef" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_mail, filter: :self_pass, cache_key: "#{w[:fuzzer]}#{w[:cache_suffix]}_pass"
      dict "dict/mail.dict"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**base_env.merge(w[:env]))
      color w[:color]
    end
  end
end
