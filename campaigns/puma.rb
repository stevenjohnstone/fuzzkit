#!/usr/bin/env ruby
# frozen_string_literal: true

# Hybrid Bytecode-VM + Raw-Byte Puma HTTP/1.1 & `llhttp` Smuggling Campaign (`puma`):
#   Fuzzes `puma/puma` (`ext/puma_http11/*.c` Ragel parser + `lib/puma/client.rb`
#   framing/chunked decoder) against instrumented `nodejs/llhttp` v9.5.0
#   in a single LibAFL LLMP sync group:
#     1. `gen-*` (4 workers): LibAFL `BytecodePluginMutator` workers mutating
#        `BytecodeMeta` in Rust, rendering 1..4 pipelined HTTP/1.1 requests
#        (Content-Length / hex chunk framing, chunk extensions, trailers, and
#        CL.TE/TE.CL/CL.CL/TE.TE smuggling conflicts) via dlopen'd
#        `libhttp11_gen.so` (`gen_render`), executing `fuzz.puma.*` directly,
#        and broadcasting rendered streams + `BytecodeMeta` over LLMP.
#     2. `puma-*` (12 workers): raw-byte `fast` + `cmplog` + `ijon` + `ubsan` +
#        `asan` workers ingesting LLMP-broadcast streams and hammering
#        `ext/puma_http11`, `llhttp`, 1-byte/7-byte chunking, and header/body diffs.
#
# Usage:
#   ./campaigns/puma.rb validate
#   ./campaigns/puma.rb build
#   ./campaigns/puma.rb run
#   ./campaigns/puma.rb report

require "fileutils"

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

PUMA_REPO = "https://github.com/puma/puma.git"
PUMA_REF = "d4b4645ff1b538fc0ca1a54a4e15701674b3efee"
LLHTTP_REPO = "https://github.com/nodejs/llhttp.git"
LLHTTP_REF = "ef74aca5c673d6f682214a63ec9f5d23aff977f4"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ensure_checkout = ->(dir, repo, ref, sentinel) do
  if !File.directory?(File.join(dir, sentinel))
    FileUtils.mkdir_p(File.dirname(dir))
    system("git", "clone", "--depth", "1", repo, dir) || abort("Failed to clone #{repo}")
  end
  cur = `git -C #{dir} rev-parse HEAD 2>/dev/null`.strip
  return if cur == ref

  system("git", "-C", dir, "fetch", "--depth", "1", "origin", ref)
  system("git", "-C", dir, "checkout", "--quiet", ref)
end

if !ARGV.empty? && !%w[validate clean help -h --help].include?(ARGV.first)
  repo_root = File.expand_path("..", __dir__)
  ensure_checkout.call(File.join(repo_root, "tmp/gems/puma"), PUMA_REPO, PUMA_REF, "ext/puma_http11")
  ensure_checkout.call(File.join(repo_root, "tmp/gems/llhttp"), LLHTTP_REPO, LLHTTP_REF, "src")
end

ruby_dir = non_empty_env.call("RUBY_DIR")
max_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "4096")

raw_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_input.to_s,
  FUZZ_PUMA_CHECK_DIFF: non_empty_env.call("FUZZ_PUMA_CHECK_DIFF") || "1",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30",
  AFL_FRAMESHIFT_DISABLE: non_empty_env.call("AFL_FRAMESHIFT_DISABLE") || "1"
}

PUMA_INSTRUMENT = [
  "tmp/gems/puma/lib/puma:puma:client.rb,client_env.rb,const.rb,io_buffer.rb,minissl.rb"
].freeze

PUMA_BASE_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  with_ext: %w[stringio socket io/wait strscan],
  gem_dirs: [
    "tmp/gems/puma",
    "oracles/llhttp"
  ]
}.freeze

PUMA_RAW_OPTS = PUMA_BASE_OPTS.merge(
  harness: "harnesses/puma/harness.rb",
  instrument_ruby: PUMA_INSTRUMENT
).freeze

RubyFuzzer.campaign "puma" do
  workspace "tmp/fuzz-puma", build_dir: "tmp/fuzz-puma/build"
  defaults max_input_size: max_input
  after_run { report }

ruby_ref = non_empty_env.call("RUBY_REF")
ruby :cruby,
     repo: non_empty_env.call("RUBY_REPO"),
     ref: ruby_ref,
     dir: ruby_dir || (ruby_ref ? nil : "/opt/ruby")

  corpus_generator :corpus_puma,
                   source: :cruby,
                   script: "harnesses/puma/gen_seeds.rb",
                   dir: "corpus-puma",
                   max_input_size: max_input

  # Raw-byte C-ext + smuggling differential fuzzers
  fuzzer "fuzz.puma.fast",   **PUMA_RAW_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.puma.cmplog", **PUMA_RAW_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [],             afl: :cmplog
  fuzzer "fuzz.puma.ijon",   **PUMA_RAW_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.puma.ubsan",  **PUMA_RAW_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: [:ubsan],       afl: :pcguard
  fuzzer "fuzz.puma.asan",   **PUMA_RAW_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: %i[asan ubsan], afl: :pcguard

  sync_group "afl", dir: "afl", primary: true

  # 4 LibAFL BytecodePluginMutator workers rendering HTTP/1.1 via libhttp11_gen.so
  [
    { id: :"gen-main",  fuzzer: "fuzz.puma.fast", role: nil, schedule: "explore", only: "1", color: "#60a5fa" },
    { id: :"gen-fast",  fuzzer: "fuzz.puma.fast", role: nil, schedule: "fast",    only: "1", color: "#93c5fd" },
    { id: :"gen-havoc", fuzzer: "fuzz.puma.fast", role: nil, schedule: "coe",     only: "0", color: "#bfdbfe" },
    { id: :"gen-ijon",  fuzzer: "fuzz.puma.ijon", role: nil, schedule: "explore", only: "1", color: "#f59e0b" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      schedule w[:schedule]
      seeds from: :corpus_puma, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict "dict/http11.dict"
      gen_plugin "libhttp11_gen.so"
      max_input_size max_input
      mem_limit :none
      env(**raw_env, AFL_CUSTOM_MUTATOR_ONLY: w[:only])
      color w[:color]
    end
  end

  # 12 raw-byte C-ext + smuggling workers (heavy ASan/UBSan + CmpLog/IJON)
  [
    { id: :"puma-main",    fuzzer: "fuzz.puma.fast",  role: :main, cmplog: "fuzz.puma.cmplog", schedule: "explore", afl_flags: [],          env: {}, color: "#38bdf8" },
    { id: :"puma-fast-1",  fuzzer: "fuzz.puma.fast",  role: nil,   cmplog: nil,                schedule: "fast",    afl_flags: [],          env: {}, color: "#7dd3fc" },
    { id: :"puma-ijon-1",  fuzzer: "fuzz.puma.ijon",  role: nil,   cmplog: nil,                schedule: "explore", afl_flags: [],          env: {}, color: "#f59e0b" },
    { id: :"puma-ijon-2",  fuzzer: "fuzz.puma.ijon",  role: nil,   cmplog: nil,                schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#fbbf24" },
    { id: :"puma-ubsan-1", fuzzer: "fuzz.puma.ubsan", role: nil,   cmplog: nil,                schedule: "fast",    afl_flags: [],          env: {}, color: "#34d399" },
    { id: :"puma-ubsan-2", fuzzer: "fuzz.puma.ubsan", role: nil,   cmplog: nil,                schedule: "explore", afl_flags: [],          env: {}, color: "#10b981" },
    { id: :"puma-ubsan-3", fuzzer: "fuzz.puma.ubsan", role: nil,   cmplog: nil,                schedule: "coe",     afl_flags: [],          env: {}, color: "#059669" },
    { id: :"puma-asan-1",  fuzzer: "fuzz.puma.asan",  role: nil,   cmplog: nil,                schedule: "fast",    afl_flags: [],          env: {}, color: "#fb7185" },
    { id: :"puma-asan-2",  fuzzer: "fuzz.puma.asan",  role: nil,   cmplog: nil,                schedule: "explore", afl_flags: [],          env: {}, color: "#f43f5e" },
    { id: :"puma-asan-3",  fuzzer: "fuzz.puma.asan",  role: nil,   cmplog: nil,                schedule: "coe",     afl_flags: ["-L", "0"], env: {}, color: "#fda4af" },
    { id: :"puma-asan-4",  fuzzer: "fuzz.puma.asan",  role: nil,   cmplog: nil,                schedule: "lin",     afl_flags: [],          env: {}, color: "#e11d48" },
    { id: :"puma-asan-5",  fuzzer: "fuzz.puma.asan",  role: nil,   cmplog: nil,                schedule: "quad",    afl_flags: [],          env: { FUZZ_PUMA_CHECK_EXCEPTIONS: "1" }, color: "#9f1239" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_puma, filter: :self_pass, cache_key: "#{w[:fuzzer]}#{w[:env].empty? ? '' : '_strict'}_pass"
      dict "dict/http11.dict"
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**raw_env.merge(w[:env]))
      color w[:color]
    end
  end
end
