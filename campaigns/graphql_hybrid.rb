#!/usr/bin/env ruby
# frozen_string_literal: true

# Hybrid Bytecode-VM + Raw-Byte GraphQL & `graphql-c_parser` Campaign (`graphql_hybrid`):
#   Fuzzes `rmosolgo/graphql-ruby` (`2.6.16`) + `graphql-c_parser` (Ragel C lexer
#   + Bison C parser in `graphql-c_parser/ext/graphql_c_parser_ext/`) under ASan,
#   UBSan, `VM_CHECK_MODE`, CmpLog, and IJON across two cooperating AFL++ sync groups:
#     1. `gen` (4 workers): `GraphqlGen` BytecodeVM synthesizing valid & borderline
#        GraphQL operations, fragments, directives, block strings, Unicode escapes,
#        and SDL definitions.
#     2. `gen-bridge` (1 bridge worker): exports generated GraphQL docs into `gen-exported/`.
#     3. `afl` (12 workers): raw-byte `fast` + `cmplog` + `ijon` + `ubsan` + `asan`
#        workers ingesting exported docs via `-F` foreign sync and hammering C parser
#        memory safety, C-vs-Ruby parser differentials, validation, and complexity.
#
# Usage:
#   ./campaigns/graphql_hybrid.rb validate
#   ./campaigns/graphql_hybrid.rb build
#   ./campaigns/graphql_hybrid.rb run --detach
#   ./campaigns/graphql_hybrid.rb report

fuzz_lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(fuzz_lib) unless $LOAD_PATH.include?(fuzz_lib)
require "ruby_fuzzer"

DEFAULT_RUBY_REF = "b43c5d7f6e19f52c918d2f6c554b38061cb005e8"
GRAPHQL_DEFAULT_REPO = "https://github.com/rmosolgo/graphql-ruby.git"
GRAPHQL_DEFAULT_REF = "dccfd48d774c508894941b2e3c7ccb515bbe002e"
BASE64_DEFAULT_REPO = "https://github.com/ruby/base64.git"
BASE64_DEFAULT_REF = "1d79eefff911092d1d3420721fc527bd3d4f374f"
FIBER_STORAGE_DEFAULT_REPO = "https://github.com/ioquatix/fiber-storage.git"
FIBER_STORAGE_DEFAULT_REF = "7071c47ded58b88bb1d202bac886d9d029aba23b"
LOGGER_DEFAULT_REPO = "https://github.com/ruby/logger.git"
LOGGER_DEFAULT_REF = "fc001a089cc9b83e2b695c79b7811452d522a562"

non_empty_env = ->(key) do
  val = ENV[key].to_s.strip
  val.empty? ? nil : val
end

ruby_dir = non_empty_env.call("RUBY_DIR")
graphql_dir = non_empty_env.call("GRAPHQL_DIR") || "tmp/gems/graphql-ruby"
base64_dir = non_empty_env.call("BASE64_DIR") || "tmp/gems/base64"
fiber_storage_dir = non_empty_env.call("FIBER_STORAGE_DIR") || "tmp/gems/fiber-storage"
logger_dir = non_empty_env.call("LOGGER_DIR") || "tmp/gems/logger"
max_gen_input = Integer(non_empty_env.call("FUZZ_GEN_MAX_INPUT_SIZE") || "256")
max_raw_input = Integer(non_empty_env.call("FUZZ_MAX_INPUT_SIZE") || "4096")

base_env = {
  FUZZ_RUBY_LOOP: non_empty_env.call("FUZZ_RUBY_LOOP") || "1000",
  FUZZ_RUBY_CHECK_EXCEPTIONS: non_empty_env.call("FUZZ_RUBY_CHECK_EXCEPTIONS") || "1",
  FUZZ_GRAPHQL_CHECK_DIFF: non_empty_env.call("FUZZ_GRAPHQL_CHECK_DIFF") || "1",
  FUZZ_GRAPHQL_CHECK_EXEC_DIFF: non_empty_env.call("FUZZ_GRAPHQL_CHECK_EXEC_DIFF") || "1",
  AFL_FAST_CAL: non_empty_env.call("AFL_FAST_CAL") || "1",
  AFL_SYNC_TIME: non_empty_env.call("AFL_SYNC_TIME") || "30",
  AFL_FRAMESHIFT_DISABLE: non_empty_env.call("AFL_FRAMESHIFT_DISABLE") || "1"
}

gen_env = base_env.merge(
  FUZZ_RUBY_NO_AUTODICT: non_empty_env.call("FUZZ_RUBY_NO_AUTODICT") || "1",
  FUZZ_RUBY_MAX_INPUT_SIZE: max_gen_input.to_s
)
raw_env = base_env.merge(FUZZ_RUBY_MAX_INPUT_SIZE: max_raw_input.to_s)

GRAPHQL_BASE_OPTS = {
  shape: :ruby_afl,
  ruby: :cruby,
  with_ext: %w[stringio strscan date json digest digest/sha2],
  gem_dirs: [graphql_dir, "#{graphql_dir}/graphql-c_parser", base64_dir, fiber_storage_dir, logger_dir]
}.freeze

GRAPHQL_INSTRUMENT = [
  "#{graphql_dir}/lib/graphql/language:graphql/language:lexer.rb,parser.rb,block_string.rb,printer.rb,sanitized_printer.rb,definition_slice.rb,visitor.rb",
  "#{graphql_dir}/graphql-c_parser/lib/graphql:graphql:c_parser.rb",
  "#{graphql_dir}/lib/graphql/analysis:graphql/analysis:analyzer.rb,field_usage.rb,max_query_complexity.rb,max_query_depth.rb,query_complexity.rb,query_depth.rb,visitor.rb",
  "#{graphql_dir}/lib/graphql/static_validation:graphql/static_validation:validator.rb,validation_context.rb,definition_dependencies.rb,interpreter_visitor.rb",
  "#{graphql_dir}/lib/graphql/query:graphql/query:validation_pipeline.rb,fingerprint.rb,input_validation_result.rb",
  "#{graphql_dir}/lib/graphql/execution:graphql/execution:interpreter.rb,variable_values.rb,input_values.rb,directive_checks.rb,next.rb,runner.rb,selections_step.rb,field_resolve_step.rb,load_argument_step.rb,prepare_object_step.rb,resolve_type_step.rb,finalize.rb",
  "#{graphql_dir}/lib/graphql/schema:graphql/schema:build_from_definition.rb,printer.rb,type_expression.rb,input_object.rb,warden.rb"
].freeze

GRAPHQL_RAW_OPTS = GRAPHQL_BASE_OPTS.merge(
  harness: "harnesses/graphql/harness.rb",
  instrument_ruby: GRAPHQL_INSTRUMENT
).freeze

GRAPHQL_GEN_OPTS = GRAPHQL_BASE_OPTS.merge(
  harness: "harnesses/graphql_gen/harness.rb",
  input_formatter: "harnesses/graphql_gen/input_formatter.rb",
  instrument_ruby: [
    "harnesses/graphql_gen/graphql_gen.rb",
    "harnesses/graphql/harness.rb:graphql_raw"
  ] + GRAPHQL_INSTRUMENT
).freeze

RubyFuzzer.campaign "graphql_hybrid" do
  workspace "tmp/fuzz-graphql-hybrid", build_dir: "tmp/fuzz-graphql-hybrid/build"
  defaults max_input_size: max_raw_input
  after_run { report }

  ruby :cruby,
       repo: non_empty_env.call("RUBY_REPO") || RubyFuzzer::CampaignDSL::RUBY_DEFAULT_REPO,
       ref: non_empty_env.call("RUBY_REF") || (ruby_dir ? nil : DEFAULT_RUBY_REF),
       dir: ruby_dir

  gem_source :graphql,
             repo: non_empty_env.call("GRAPHQL_REPO") || GRAPHQL_DEFAULT_REPO,
             ref: non_empty_env.call("GRAPHQL_REF") || GRAPHQL_DEFAULT_REF,
             check: "lib/graphql.rb",
             dir: graphql_dir

  gem_source :base64,
             repo: non_empty_env.call("BASE64_REPO") || BASE64_DEFAULT_REPO,
             ref: non_empty_env.call("BASE64_REF") || BASE64_DEFAULT_REF,
             check: "lib/base64.rb",
             dir: base64_dir

  gem_source :fiber_storage,
             repo: non_empty_env.call("FIBER_STORAGE_REPO") || FIBER_STORAGE_DEFAULT_REPO,
             ref: non_empty_env.call("FIBER_STORAGE_REF") || FIBER_STORAGE_DEFAULT_REF,
             check: "lib/fiber/storage.rb",
             dir: fiber_storage_dir

  gem_source :logger,
             repo: non_empty_env.call("LOGGER_REPO") || LOGGER_DEFAULT_REPO,
             ref: non_empty_env.call("LOGGER_REF") || LOGGER_DEFAULT_REF,
             check: "lib/logger.rb",
             dir: logger_dir

  corpus_generator :corpus_graphql_gen,
                   source: :cruby,
                   script: "harnesses/graphql_gen/gen_seeds.rb",
                   dir: "corpus-graphql-gen",
                   max_input_size: max_gen_input

  corpus_generator :corpus_graphql_raw,
                   source: :cruby,
                   script: "harnesses/graphql/gen_seeds.rb",
                   dir: "corpus-graphql-raw",
                   max_input_size: max_raw_input

  # Raw-byte C-ext + differential fuzzers (fast + cmplog + ijon + ubsan + asan)
  fuzzer "fuzz.graphql.fast",   **GRAPHQL_RAW_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.graphql.cmplog", **GRAPHQL_RAW_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [],             afl: :cmplog
  fuzzer "fuzz.graphql.ijon",   **GRAPHQL_RAW_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [],             afl: :pcguard
  fuzzer "fuzz.graphql.ubsan",  **GRAPHQL_RAW_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: [:ubsan],       afl: :pcguard
  fuzzer "fuzz.graphql.asan",   **GRAPHQL_RAW_OPTS, vm_check: true,  ijon: false, cmp: false, sanitizers: %i[asan ubsan], afl: :pcguard

  # Bytecode-VM generator fuzzers
  fuzzer "fuzz.graphql_gen.fast",   **GRAPHQL_GEN_OPTS, vm_check: false, ijon: false, cmp: false, sanitizers: [], afl: :pcguard
  fuzzer "fuzz.graphql_gen.cmplog", **GRAPHQL_GEN_OPTS, vm_check: false, ijon: false, cmp: true,  sanitizers: [], afl: :cmplog
  fuzzer "fuzz.graphql_gen.ijon",   **GRAPHQL_GEN_OPTS, vm_check: false, ijon: true,  cmp: true,  sanitizers: [], afl: :pcguard

  sync_group "gen", dir: "afl-gen"
  sync_group "afl", dir: "afl", primary: true

  bridge :graphql_gen_bridge,
         from: "gen",
         generator: "harnesses/graphql_gen/graphql_gen.rb",
         source: :cruby,
         fuzzer: "fuzz.graphql_gen.fast",
         seeds_dir: "tmp/fuzz-graphql-hybrid/gen-exported",
         worker_id: :"gen-bridge",
         max_input_size: max_raw_input,
         prefix: "gql",
         color: "#c084fc"

  # 4 BytecodeVM GraphQL generator workers
  [
    { id: :"gen-main",  fuzzer: "fuzz.graphql_gen.fast", role: :main, cmplog: "fuzz.graphql_gen.cmplog", schedule: "explore", afl_flags: [],          color: "#60a5fa" },
    { id: :"gen-fast",  fuzzer: "fuzz.graphql_gen.fast", role: nil,   cmplog: nil,                       schedule: "fast",    afl_flags: [],          color: "#93c5fd" },
    { id: :"gen-havoc", fuzzer: "fuzz.graphql_gen.fast", role: nil,   cmplog: nil,                       schedule: "coe",     afl_flags: ["-L", "0"], color: "#bfdbfe" },
    { id: :"gen-ijon",  fuzzer: "fuzz.graphql_gen.ijon", role: nil,   cmplog: nil,                       schedule: "explore", afl_flags: [],          color: "#f59e0b" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "gen", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_graphql_gen, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict :none
      max_input_size max_gen_input
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**gen_env)
      color w[:color]
    end
  end

  # 12 raw-byte C-ext + differential workers (heavy ASan/UBSan weighting)
  [
    { id: :"gql-main",    fuzzer: "fuzz.graphql.fast",  role: :main, cmplog: "fuzz.graphql.cmplog", foreign: true,  schedule: "explore", afl_flags: [],          color: "#38bdf8" },
    { id: :"gql-fast",    fuzzer: "fuzz.graphql.fast",  role: nil,   cmplog: nil,                   foreign: false, schedule: "fast",    afl_flags: [],          color: "#7dd3fc" },
    { id: :"gql-ijon-1",  fuzzer: "fuzz.graphql.ijon",  role: nil,   cmplog: nil,                   foreign: false, schedule: "explore", afl_flags: [],          color: "#f59e0b" },
    { id: :"gql-ijon-2",  fuzzer: "fuzz.graphql.ijon",  role: nil,   cmplog: nil,                   foreign: false, schedule: "coe",     afl_flags: ["-L", "0"], color: "#fbbf24" },
    { id: :"gql-ubsan-1", fuzzer: "fuzz.graphql.ubsan", role: nil,   cmplog: nil,                   foreign: false, schedule: "fast",    afl_flags: [],          color: "#34d399" },
    { id: :"gql-ubsan-2", fuzzer: "fuzz.graphql.ubsan", role: nil,   cmplog: nil,                   foreign: false, schedule: "explore", afl_flags: [],          color: "#10b981" },
    { id: :"gql-ubsan-3", fuzzer: "fuzz.graphql.ubsan", role: nil,   cmplog: nil,                   foreign: false, schedule: "coe",     afl_flags: [],          color: "#059669" },
    { id: :"gql-asan-1",  fuzzer: "fuzz.graphql.asan",  role: nil,   cmplog: nil,                   foreign: false, schedule: "fast",    afl_flags: [],          color: "#fb7185" },
    { id: :"gql-asan-2",  fuzzer: "fuzz.graphql.asan",  role: nil,   cmplog: nil,                   foreign: false, schedule: "explore", afl_flags: [],          color: "#f43f5e" },
    { id: :"gql-asan-3",  fuzzer: "fuzz.graphql.asan",  role: nil,   cmplog: nil,                   foreign: false, schedule: "coe",     afl_flags: ["-L", "0"], color: "#fda4af" },
    { id: :"gql-asan-4",  fuzzer: "fuzz.graphql.asan",  role: nil,   cmplog: nil,                   foreign: false, schedule: "lin",     afl_flags: [],          color: "#e11d48" },
    { id: :"gql-asan-5",  fuzzer: "fuzz.graphql.asan",  role: nil,   cmplog: nil,                   foreign: false, schedule: "rare",    afl_flags: [],          color: "#be123c" }
  ].each do |w|
    worker w[:id], fuzzer: w[:fuzzer], sync_group: "afl", afl_role: w[:role] do
      cmplog w[:cmplog] if w[:cmplog]
      schedule w[:schedule]
      seeds from: :corpus_graphql_raw, filter: :self_pass, cache_key: "#{w[:fuzzer]}_pass"
      dict "harnesses/graphql/graphql.dict"
      foreign_sync :graphql_gen_bridge if w[:foreign]
      afl_flags(*w[:afl_flags]) unless w[:afl_flags].empty?
      mem_limit :none
      env(**raw_env)
      color w[:color]
    end
  end
end
