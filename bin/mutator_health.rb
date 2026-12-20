#!/usr/bin/env ruby
# frozen_string_literal: true

# Benchmarks libprismmutator.so raw output quality (before AFL++ coverage filtering):
#   - % parse cleanly (Prism.parse_success?)
#   - % compile cleanly (RubyVM::InstructionSequence.compile)
#   - % execute cleanly / runtime_error / budget_hit / alloc_cap (via FUZZ_CRUBY_TRACE=1)
#
# Supports regression gating via --min-parse-pct, --min-compile-pct, --min-ok-pct,
# and --min-exec-pct (exits non-zero if any benchmarked profile falls below threshold).
#
# Usage:
#   ./bin/mutator_health.rb [options]
#   ./bin/mutator_health.rb --samples 500 --profiles hybrid,torture,syntax
#   ./bin/mutator_health.rb --samples 500 --profiles hybrid --min-parse-pct 90 --min-ok-pct 25

require "fiddle"
require "fileutils"
require "json"
require "open3"
require "optparse"
require "tmpdir"

module MutatorHealth
  DEFAULT_IMAGE = ENV.fetch("FUZZ_DOCKER_IMAGE", "ruby-fuzzer")
  DEFAULT_HEADER = "\x00\x00\x03\x01".b.freeze

  PROFILE_ENVS = {
    "syntax" => { "PRISM_MUTATOR_RUNTIME" => "0", "PRISM_MUTATOR_PROFILE" => "", "PRISM_MUTATOR_REPAIR_ERRORS" => "1" },
    "hybrid" => { "PRISM_MUTATOR_RUNTIME" => "1", "PRISM_MUTATOR_PROFILE" => "", "PRISM_MUTATOR_REPAIR_ERRORS" => "1" },
    "torture" => { "PRISM_MUTATOR_RUNTIME" => "1", "PRISM_MUTATOR_PROFILE" => "torture", "PRISM_MUTATOR_REPAIR_ERRORS" => "1" },
    "semantic" => { "PRISM_MUTATOR_RUNTIME" => "1", "PRISM_MUTATOR_PROFILE" => "semantic", "PRISM_MUTATOR_REPAIR_ERRORS" => "1" }
  }.freeze

  module_function

  def strip_header(raw)
    b = raw.b
    if b.bytesize >= 4 && b.getbyte(0) == 0x00 && (b.getbyte(1) == 0x00 || b.getbyte(1) == 0x20)
      b.byteslice(4, b.bytesize - 4)
    else
      b
    end
  end

  def pct(part, total)
    return 0.0 if total <= 0

    (part * 100.0) / total
  end

  def parse_trace_output(text)
    records = []
    text.each_line do |line|
      next unless line.start_with?("TRACE\t")

      parts = line.chomp.split("\t", 8)
      next unless parts.size == 8

      records << {
        outcome: parts[1],
        exc_class: parts[2],
        bytes: parts[6].to_i,
        path: parts[7]
      }
    end
    records
  end

  def check_thresholds(results, opts)
    failures = []
    results.each do |r|
      prof = r[:profile]
      if opts[:min_parse_pct] && r[:parse_pct] < opts[:min_parse_pct]
        failures << "#{prof}: parse_pct #{format('%.1f%%', r[:parse_pct])} < #{opts[:min_parse_pct]}%"
      end
      if opts[:min_compile_pct] && r[:compile_pct] < opts[:min_compile_pct]
        failures << "#{prof}: compile_pct #{format('%.1f%%', r[:compile_pct])} < #{opts[:min_compile_pct]}%"
      end
      if opts[:min_ok_pct]
        if r[:traced] == 0
          failures << "#{prof}: --min-ok-pct requested but execution trace unavailable"
        elsif r[:ok_pct] < opts[:min_ok_pct]
          failures << "#{prof}: ok_pct #{format('%.1f%%', r[:ok_pct])} < #{opts[:min_ok_pct]}%"
        end
      end
      if opts[:min_exec_pct]
        if r[:traced] == 0
          failures << "#{prof}: --min-exec-pct requested but execution trace unavailable"
        elsif r[:exec_pct] < opts[:min_exec_pct]
          failures << "#{prof}: exec_pct #{format('%.1f%%', r[:exec_pct])} < #{opts[:min_exec_pct]}%"
        end
      end
    end
    failures
  end

  def format_table(results, top_n:)
    lines = []
    lines << "libprismmutator Raw Output Health"
    lines << ""
    lines << format(
      "%-12s %7s %7s %7s %7s %7s %7s %7s %6s",
      "profile", "samples", "parse%", "comp%", "traced", "ok%", "rt_err%", "budg%", "alloc%"
    )
    lines << ("-" * 80)

    results.each do |r|
      traced_str = r[:traced] > 0 ? r[:traced].to_s : "-"
      ok_s = r[:traced] > 0 ? format("%6.1f%%", r[:ok_pct]) : "      -"
      rt_s = r[:traced] > 0 ? format("%6.1f%%", r[:rt_err_pct]) : "      -"
      bg_s = r[:traced] > 0 ? format("%6.1f%%", r[:budget_pct]) : "      -"
      al_s = r[:traced] > 0 ? format("%5.1f%%", r[:alloc_pct]) : "     -"
      lines << format(
        "%-12s %7d %6.1f%% %6.1f%% %7s %s %s %s %s",
        r[:profile], r[:samples], r[:parse_pct], r[:compile_pct], traced_str, ok_s, rt_s, bg_s, al_s
      )
    end

    exc_totals = Hash.new(0)
    total_traced = 0
    total_rt = 0
    results.each do |r|
      total_traced += r[:traced]
      total_rt += r[:rt_err]
      (r[:exc_counts] || {}).each { |k, v| exc_totals[k] += v }
    end

    if total_rt > 0
      lines << ""
      lines << "Runtime Exception Breakdown (total runtime_error=#{total_rt} / #{total_traced} traced, #{format('%.1f%%', pct(total_rt, total_traced))})"
      lines << format("%-28s %8s %9s %9s", "exception_class", "count", "%rt_err", "%all")
      lines << ("-" * 58)
      exc_totals.sort_by { |k, v| [-v, k] }.first(top_n).each do |klass, cnt|
        lines << format("%-28s %8d %8.1f%% %8.1f%%", klass, cnt, pct(cnt, total_rt), pct(cnt, total_traced))
      end
    end

    lines.join("\n")
  end

  # Loads libprismmutator.so via Fiddle and invokes afl_custom_fuzz().
  class NativeMutator
    def initialize(so_path)
      @handle = Fiddle.dlopen(so_path)
      @init_fn = Fiddle::Function.new(@handle["afl_custom_init"], [Fiddle::TYPE_VOIDP, Fiddle::TYPE_UINT], Fiddle::TYPE_VOIDP)
      @deinit_fn = Fiddle::Function.new(@handle["afl_custom_deinit"], [Fiddle::TYPE_VOIDP], Fiddle::TYPE_VOID)
      @fuzz_fn = Fiddle::Function.new(
        @handle["afl_custom_fuzz"],
        [
          Fiddle::TYPE_VOIDP,  # state
          Fiddle::TYPE_VOIDP,  # buf
          Fiddle::TYPE_SIZE_T, # buf_size
          Fiddle::TYPE_VOIDP,  # out_buf (uint8_t **)
          Fiddle::TYPE_VOIDP,  # add_buf
          Fiddle::TYPE_SIZE_T, # add_buf_size
          Fiddle::TYPE_SIZE_T  # max_size
        ],
        Fiddle::TYPE_SIZE_T
      )
    end

    def with_profile(profile_name, seed:, extra_env: {})
      env_map = PROFILE_ENVS.fetch(profile_name) do
        raise ArgumentError, "Unknown profile '#{profile_name}' (expected one of: #{PROFILE_ENVS.keys.join(', ')})"
      end.merge(extra_env)
      saved = {}
      env_map.each do |k, v|
        saved[k] = ENV[k]
        if v.empty?
          ENV.delete(k)
        else
          ENV[k] = v
        end
      end
      state = @init_fn.call(Fiddle::NULL, seed)
      yield state
    ensure
      @deinit_fn.call(state) if state && !state.null?
      saved&.each do |k, v|
        if v.nil?
          ENV.delete(k)
        else
          ENV[k] = v
        end
      end
    end

    def mutate(state, input_bytes, donor_bytes, max_size:)
      in_ptr = Fiddle::Pointer[input_bytes]
      donor_ptr = donor_bytes ? Fiddle::Pointer[donor_bytes] : Fiddle::NULL
      donor_len = donor_bytes ? donor_bytes.bytesize : 0
      out_ptr_buf = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP, Fiddle::RUBY_FREE)
      out_len = @fuzz_fn.call(state, in_ptr, input_bytes.bytesize, out_ptr_buf, donor_ptr, donor_len, max_size)
      return nil if out_len == 0

      ptr_val = out_ptr_buf[0, Fiddle::SIZEOF_VOIDP].unpack1(Fiddle::SIZEOF_VOIDP == 8 ? "Q" : "L")
      return nil if ptr_val == 0

      Fiddle::Pointer.new(ptr_val)[0, out_len]
    end
  end

  class Runner
    def initialize(repo_root:, opts:)
      @repo_root = File.expand_path(repo_root)
      @opts = opts
    end

    def locate_mutator
      return File.expand_path(@opts[:mutator]) if @opts[:mutator]

      candidates = [
        File.join(@repo_root, "tmp", "fuzz-cruby", "bin", "libprismmutator.so"),
        File.join(@repo_root, "tmp", "fuzz-cruby", "build", "libprismmutator.so"),
        File.join(@repo_root, "tmp", "fuzz", "bin", "libprismmutator.so"),
        File.join(@repo_root, "tmp", "fuzz", "build", "libprismmutator.so")
      ]
      found = candidates.find { |p| File.file?(p) }
      raise "No libprismmutator.so found (pass --mutator PATH)" unless found

      found
    end

    def locate_binary
      return nil if @opts[:parse_only]
      return File.expand_path(@opts[:binary]) if @opts[:binary]

      candidates = [
        File.join(@repo_root, "tmp", "fuzz-cruby", "bin", "fuzz.cruby.fast"),
        File.join(@repo_root, "tmp", "fuzz-cruby", "build", "fuzz.cruby.fast")
      ]
      candidates.find { |p| File.file?(p) }
    end

    def load_seeds
      if @opts[:seeds]
        dir = File.expand_path(@opts[:seeds])
        files = Dir.glob(File.join(dir, "*")).select { |p| File.file?(p) }.sort
        raise "No seed files found in #{dir}" if files.empty?

        return files.map { |p| File.binread(p) }
      end

      corpus_dir = File.join(@repo_root, "tmp", "fuzz-cruby", "corpus")
      if Dir.exist?(corpus_dir)
        files = Dir.glob(File.join(corpus_dir, "*")).select { |p| File.file?(p) }.sort
        return files.map { |p| File.binread(p) } unless files.empty?
      end

      # Fallback: curated CRUBY_RUNTIME_SEEDS from runtime/corpus.rb.
      require File.join(@repo_root, "runtime", "corpus")
      RubyFuzzer::Corpus::CRUBY_RUNTIME_SEEDS.map { |_name, code| DEFAULT_HEADER + code.b }
    end

    def run_native
      require "prism"
      mutator = NativeMutator.new(locate_mutator)
      seeds = load_seeds
      trace_bin = locate_binary
      max_size = @opts[:max_size]
      samples = @opts[:samples]

      results = @opts[:profiles].map do |prof|
        benchmark_profile(mutator, prof, seeds: seeds, trace_bin: trace_bin, samples: samples, max_size: max_size)
      end
      results
    end

    def benchmark_profile(mutator, prof, seeds:, trace_bin:, samples:, max_size:)
      rng = Random.new(@opts[:seed])
      outputs = []
      parse_ok = 0
      compile_ok = 0

      extra_env = {}
      extra_env["PRISM_MUTATOR_HEADER_MASK"] = @opts[:header_mask].to_s if @opts[:header_mask]
      extra_env["PRISM_MUTATOR_VALIDATE_PARSE"] = @opts[:validate_parse].to_s unless @opts[:validate_parse].nil?

      mutator.with_profile(prof, seed: @opts[:seed], extra_env: extra_env) do |state|
        samples.times do
          base = seeds[rng.rand(seeds.size)]
          donor = seeds[rng.rand(seeds.size)]
          mutated = mutator.mutate(state, base, donor, max_size: max_size) || base
          outputs << mutated

          src = MutatorHealth.strip_header(mutated)
          if ::Prism.parse_success?(src)
            parse_ok += 1
            old_v = $VERBOSE
            $VERBOSE = nil
            begin
              RubyVM::InstructionSequence.compile(src, "fuzz.rb", "fuzz.rb", 1)
              compile_ok += 1
            rescue StandardError, SyntaxError
              nil
            ensure
              $VERBOSE = old_v
            end
          end
        end
      end

      traced = 0
      counts = Hash.new(0)
      exc_counts = Hash.new(0)

      if trace_bin
        Dir.mktmpdir("mutator-health-") do |tmpdir|
          paths = outputs.each_with_index.map do |raw, idx|
            p = File.join(tmpdir, format("m%06d", idx))
            File.binwrite(p, raw)
            p
          end
          env = {
            "FUZZ_CRUBY_TRACE" => "1",
            "FUZZ_CRUBY_ENGINE" => @opts[:engine] || "interp",
            "FUZZ_CRUBY_MAX_OPS" => @opts[:max_ops].to_s,
            "FUZZ_CRUBY_TIMEOUT_MS" => @opts[:timeout_ms].to_s,
            "FUZZ_CRUBY_MAX_ALLOC_MB" => @opts[:max_alloc_mb].to_s,
            "RUBY_BOX" => "1"
          }
          stdin_list = paths.join("\n") << "\n"
          out, _err, _st = Open3.capture3(env, trace_bin, "--stdin-list", stdin_data: stdin_list)
          records = MutatorHealth.parse_trace_output(out)
          traced = records.size
          records.each do |rec|
            counts[rec[:outcome]] += 1
            if rec[:outcome] == "runtime_error" && rec[:exc_class] != "-"
              exc_counts[rec[:exc_class]] += 1
            end
          end
        end
      end

      executed = traced - counts["syntax_error"] - counts["skip"]
      {
        profile: prof,
        samples: samples,
        parse_ok: parse_ok,
        parse_pct: MutatorHealth.pct(parse_ok, samples),
        compile_ok: compile_ok,
        compile_pct: MutatorHealth.pct(compile_ok, samples),
        traced: traced,
        ok: counts["ok"],
        ok_pct: MutatorHealth.pct(counts["ok"], traced),
        rt_err: counts["runtime_error"],
        rt_err_pct: MutatorHealth.pct(counts["runtime_error"], traced),
        syntax_err: counts["syntax_error"],
        budget_hit: counts["budget_hit"],
        budget_pct: MutatorHealth.pct(counts["budget_hit"], traced),
        alloc_cap: counts["alloc_cap"],
        alloc_pct: MutatorHealth.pct(counts["alloc_cap"], traced),
        exec_pct: MutatorHealth.pct(executed, traced),
        exc_counts: exc_counts.sort_by { |k, v| [-v, k] }.to_h
      }
    end
  end

  module CLI
    module_function

    def parse_args(argv)
      opts = {
        mutator: nil,
        seeds: nil,
        binary: nil,
        profiles: %w[hybrid torture syntax],
        samples: 500,
        max_size: 512,
        seed: 42,
        top: 15,
        engine: "interp",
        header_mask: "0000fc00",
        validate_parse: 4,
        max_ops: 50_000,
        timeout_ms: 100,
        max_alloc_mb: 512,
        parse_only: false,
        json: false,
        no_docker: false,
        docker_image: DEFAULT_IMAGE,
        min_parse_pct: nil,
        min_compile_pct: nil,
        min_ok_pct: nil,
        min_exec_pct: nil
      }

      parser = OptionParser.new do |o|
        o.banner = "Usage: #{$PROGRAM_NAME} [options]"
        o.on("--mutator PATH", "Path to libprismmutator.so") { |v| opts[:mutator] = v }
        o.on("--seeds DIR", "Seed directory (default: tmp/fuzz-cruby/corpus or curated CRUBY_RUNTIME_SEEDS)") { |v| opts[:seeds] = v }
        o.on("--binary PATH", "Trace-capable fuzz.cruby.fast binary (default: auto-detect)") { |v| opts[:binary] = v }
        o.on("--profiles LIST", "Comma-separated profiles (default: hybrid,torture,syntax)") { |v| opts[:profiles] = v.split(",").map(&:strip) }
        o.on("--samples N", Integer, "Mutated samples per profile (default: 500)") { |v| opts[:samples] = v }
        o.on("--max-size N", Integer, "Max mutated output size in bytes (default: 512)") { |v| opts[:max_size] = v }
        o.on("--seed N", Integer, "Deterministic RNG seed (default: 42)") { |v| opts[:seed] = v }
        o.on("--top N", Integer, "Top N runtime exception classes (default: 15)") { |v| opts[:top] = v }
        o.on("--engine NAME", "CRuby engine: interp, yjit, zjit (default: interp)") { |v| opts[:engine] = v }
        o.on("--header-mask HEX", "PRISM_MUTATOR_HEADER_MASK hex byte mask (default: 0000fc00)") { |v| opts[:header_mask] = v }
        o.on("--validate-parse N", Integer, "PRISM_MUTATOR_VALIDATE_PARSE retries (default: 4, 0=off)") { |v| opts[:validate_parse] = v }
        o.on("--max-ops N", Integer, "FUZZ_CRUBY_MAX_OPS (default: 50000)") { |v| opts[:max_ops] = v }
        o.on("--timeout-ms N", Integer, "FUZZ_CRUBY_TIMEOUT_MS (default: 100)") { |v| opts[:timeout_ms] = v }
        o.on("--max-alloc-mb N", Integer, "FUZZ_CRUBY_MAX_ALLOC_MB (default: 512)") { |v| opts[:max_alloc_mb] = v }
        o.on("--parse-only", "Skip CRuby execution trace (measure Prism parse + ISeq compile only)") { opts[:parse_only] = true }
        o.on("--min-parse-pct PCT", Float, "Fail (exit 1) if any profile parse% is below PCT") { |v| opts[:min_parse_pct] = v }
        o.on("--min-compile-pct PCT", Float, "Fail (exit 1) if any profile compile% is below PCT") { |v| opts[:min_compile_pct] = v }
        o.on("--min-ok-pct PCT", Float, "Fail (exit 1) if any profile clean-exec ok% is below PCT") { |v| opts[:min_ok_pct] = v }
        o.on("--min-exec-pct PCT", Float, "Fail (exit 1) if any profile executed% is below PCT") { |v| opts[:min_exec_pct] = v }
        o.on("--docker-image IMAGE", "Docker image for macOS execution (default: #{DEFAULT_IMAGE})") { |v| opts[:docker_image] = v }
        o.on("--no-docker", "Run directly on host even on non-Linux") { opts[:no_docker] = true }
        o.on("--json", "Emit JSON output") { opts[:json] = true }
      end

      parser.parse(argv)
      opts
    end

    def run_in_docker(repo_root, argv, image)
      cmd = [
        "docker", "run", "--rm",
        "-v", "#{repo_root}:/work",
        "-w", "/work",
        image,
        "/usr/local/bin/ruby", "/work/bin/mutator_health.rb", "--no-docker", *argv
      ]
      system(*cmd)
      $?.exitstatus || 1
    end

    def run(argv = ARGV)
      opts = parse_args(argv)
      repo_root = File.expand_path("..", __dir__)

      if !RUBY_PLATFORM.include?("linux") && !opts[:no_docker]
        return run_in_docker(repo_root, argv, opts[:docker_image])
      end

      runner = Runner.new(repo_root: repo_root, opts: opts)
      results = runner.run_native

      if opts[:json]
        puts JSON.pretty_generate(samples: opts[:samples], seed: opts[:seed], profiles: results)
      else
        puts MutatorHealth.format_table(results, top_n: opts[:top])
      end

      failures = MutatorHealth.check_thresholds(results, opts)
      unless failures.empty?
        failures.each { |f| warn "FAIL: #{f}" }
        return 1
      end

      0
    end
  end
end

exit(MutatorHealth::CLI.run(ARGV)) if $PROGRAM_NAME == __FILE__
