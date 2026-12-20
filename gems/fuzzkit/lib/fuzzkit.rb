# frozen_string_literal: true

require "coverage"
require "fileutils"
require "json"

if ENV["FUZZKIT_COV_DIR"] && !ENV["FUZZKIT_COV_DIR"].empty? && !::Coverage.running?
  ::Coverage.start(lines: true, branches: true)
end

begin
  require "fuzzkit/fuzzkit"
rescue LoadError
  module FuzzKit
    module Native
      module_function

      def edge(_id) = nil
      def edge_xor(_id) = nil
      def reset_prev = nil
      def set_edge_base(_base) = nil
      def cmp_str(_id, _a, _b) = nil
      def cmp_int(_id, _a, _b) = nil
      def ijon_max(_id, _val) = nil
      def ijon_set(_id, _val) = nil
      def active? = false
      def map_size = 65_536
      def abort! = Process.kill("ABRT", Process.pid)

      def fuzz_loop(_max_iters = 1000)
        yield $stdin.binmode.read
        false
      end
    end
  end
end

require_relative "fuzzkit/version"
require_relative "fuzzkit/instrumenter"
require_relative "fuzzkit/source"
require_relative "fuzzkit/data_provider"
require_relative "fuzzkit/bytecode_vm"

module FuzzKit
  class AllocLimitError < StandardError; end

  ALLOC_ORACLE_COUNT_SLOT = 0x414c_4c01
  ALLOC_ORACLE_RATIO_SLOT = 0x414c_4c02

  class << self
    def instrumenter
      @instrumenter ||= Instrumenter.new(cache_dir: File.join(workdir, "cache"))
    end

    def workdir
      ENV.fetch("FUZZKIT_WORKDIR", ".fuzzkit")
    end

    def ignored_exceptions
      @ignored_exceptions ||= []
    end

    def instrument(path = nil, gem: nil)
      instrumenter.add_gem(gem) if gem
      instrumenter.add_path(path) if path
      instrumenter
    end

    def source(url_or_path, ref: nil, tag: nil, sha: nil)
      Source.resolve(url_or_path, ref: ref, tag: tag, sha: sha, workdir: workdir, instrumenter: instrumenter)
    end

    def ignore_exceptions(*classes)
      ignored_exceptions.concat(classes.flatten)
    end

    def format_input(&block)
      @input_formatter = block if block
      @input_formatter
    end

    def campaign(name, **opts, &block)
      caller_path = caller_locations(1, 1)&.first&.absolute_path
      framework_lib = locate_framework_lib

      if framework_lib
        $LOAD_PATH.unshift(framework_lib) unless $LOAD_PATH.include?(framework_lib)
        require "ruby_fuzzer"
        return RubyFuzzer.campaign(name, **opts, source_path: caller_path, &block)
      end

      require_relative "fuzzkit/cli"
      if caller_path && File.file?($PROGRAM_NAME) && File.file?(caller_path) &&
         File.realpath($PROGRAM_NAME) == File.realpath(caller_path)
        CLI.start(["campaign", $PROGRAM_NAME, *ARGV])
        exit 0
      end

      raise LoadError,
            "FuzzKit.campaign requires the ruby-fuzzer runtime (execute the campaign file directly " \
            "or run via `fuzzkit campaign <file.rb>`, which executes inside #{CLI::DEFAULT_IMAGE})."
    end

    def locate_framework_lib
      [
        (ENV["FUZZ_ROOT"] && !ENV["FUZZ_ROOT"].empty? ? File.join(ENV["FUZZ_ROOT"], "lib") : nil),
        "/opt/ruby-fuzzer/lib",
        File.expand_path("../../../lib", __dir__)
      ].compact.find { |d| File.file?(File.join(d, "ruby_fuzzer.rb")) }
    end

    def ijon_max(id, val)
      Native.ijon_max(id.to_i, val.to_i)
    end

    def ijon_min(id, val)
      Native.ijon_max(id.to_i, (val.to_i & 0xFFFF_FFFF_FFFF_FFFF) ^ 0xFFFF_FFFF_FFFF_FFFF)
    end

    def ijon_set(id, val)
      Native.ijon_set(id.to_i, val.to_i)
    end

    def ijon_str(id, str)
      h = 0x811c9dc5
      str.to_s.each_byte { |b| h = ((h ^ b) * 0x01000193) & 0xFFFF_FFFF }
      Native.ijon_set(id.to_i, h)
    end

    def fuzz(max_iters: 1000, alloc_oracle: nil, alloc_limit: nil, &block)
      raise ArgumentError, "FuzzKit.fuzz requires a block" unless block

      limit = alloc_limit
      if limit.nil? && ENV["FUZZKIT_ALLOC_LIMIT"] && !ENV["FUZZKIT_ALLOC_LIMIT"].empty?
        limit = ENV["FUZZKIT_ALLOC_LIMIT"].to_i
      end
      limit = nil if limit && limit <= 0
      use_alloc = if alloc_oracle.nil?
                    ENV["FUZZKIT_ALLOC_ORACLE"] == "1" || !limit.nil?
                  else
                    !!alloc_oracle
                  end

      if (dict_path = ENV["FUZZKIT_WRITE_AUTODICT"]) && !dict_path.empty?
        instrumenter.write_autodict(dict_path)
      end

      if (fmt_file = ENV["FUZZKIT_FORMAT_FILE"]) && !fmt_file.empty?
        raw = File.binread(fmt_file)
        out = @input_formatter ? @input_formatter.call(raw) : raw.inspect
        puts out
        return
      end

      if (replay_file = ENV["FUZZKIT_REPLAY_FILE"]) && !replay_file.empty?
        raw = File.binread(replay_file)
        run_once(raw, raise_on_crash: true, alloc_oracle: use_alloc, alloc_limit: limit, &block)
        return
      end

      if (cov_dir = ENV["FUZZKIT_COV_DIR"]) && !cov_dir.empty?
        run_coverage(cov_dir, &block)
        return
      end

      iters = ENV["FUZZKIT_LOOP"] ? ENV["FUZZKIT_LOOP"].to_i : max_iters
      Native.fuzz_loop(iters) do |data|
        run_once(data, raise_on_crash: false, alloc_oracle: use_alloc, alloc_limit: limit, &block)
      end
    end

    private

    def run_once(data, raise_on_crash:, alloc_oracle: false, alloc_limit: nil, &block)
      if alloc_oracle
        before = GC.stat(:total_allocated_objects)
        block.call(data)
        allocs = GC.stat(:total_allocated_objects) - before
        if allocs > 0
          len = data.bytesize > 0 ? data.bytesize : 1
          # Quantize to 64-object buckets and integer allocs/byte so small
          # lazy-memoization jitter doesn't degrade AFL++ stability.
          ratio = allocs / len
          count_bucket = allocs >> 6
          Native.ijon_max(ALLOC_ORACLE_RATIO_SLOT, ratio) if ratio > 0
          Native.ijon_max(ALLOC_ORACLE_COUNT_SLOT, count_bucket) if count_bucket > 0
          if alloc_limit && allocs >= alloc_limit
            raise AllocLimitError, "allocated #{allocs} objects on #{data.bytesize}-byte input (limit=#{alloc_limit})"
          end
        end
      else
        block.call(data)
      end
    rescue StandardError => e
      return if ignored_exceptions.any? { |klass| e.is_a?(klass) }
      raise if raise_on_crash

      frame = e.backtrace&.first || "(no backtrace)"
      warn "CRASH[fuzzkit]: #{e.class}: #{e.message} (#{frame})"
      Native.abort!
    end

    def run_coverage(cov_dir, &block)
      files = Dir.glob(File.join(cov_dir, "**", "*")).select do |f|
        File.file?(f) && !File.basename(f).start_with?(".") && File.basename(f) != "README.txt"
      end.sort

      ::Coverage.start(lines: true, branches: true) unless ::Coverage.running?
      errors = 0
      files.each do |f|
        raw = File.binread(f)
        begin
          block.call(raw)
        rescue StandardError => e
          errors += 1 unless ignored_exceptions.any? { |klass| e.is_a?(klass) }
        end
      end
      result = ::Coverage.result

      roots = instrumenter.roots
      rows = []
      total_lines = 0
      covered_lines = 0
      total_branches = 0
      covered_branches = 0

      result.sort.each do |file, data|
        next unless roots.empty? || roots.any? { |r| file == r || file.start_with?("#{r}/") }

        lines = data[:lines] || []
        exec_lines = lines.compact
        l_tot = exec_lines.size
        l_cov = exec_lines.count(&:positive?)

        b_tot = 0
        b_cov = 0
        (data[:branches] || {}).each_value do |targets|
          targets.each_value do |cnt|
            b_tot += 1
            b_cov += 1 if cnt.positive?
          end
        end

        total_lines += l_tot
        covered_lines += l_cov
        total_branches += b_tot
        covered_branches += b_cov
        rows << { file: file, lines: l_tot, covered_lines: l_cov, branches: b_tot, covered_branches: b_cov }
      end

      puts "=== FuzzKit Coverage (#{files.size} inputs, #{errors} errors) ==="
      rows.each do |r|
        lp = r[:lines].positive? ? format("%.1f%%", 100.0 * r[:covered_lines] / r[:lines]) : "n/a"
        bp = r[:branches].positive? ? format("%.1f%%", 100.0 * r[:covered_branches] / r[:branches]) : "n/a"
        puts format("  %-50s lines: %4d/%-4d (%6s)  branches: %4d/%-4d (%6s)",
                    r[:file].sub("#{Dir.pwd}/", ""), r[:covered_lines], r[:lines], lp, r[:covered_branches], r[:branches], bp)
      end
      lp = total_lines.positive? ? format("%.1f%%", 100.0 * covered_lines / total_lines) : "n/a"
      bp = total_branches.positive? ? format("%.1f%%", 100.0 * covered_branches / total_branches) : "n/a"
      puts format("  %-50s lines: %4d/%-4d (%6s)  branches: %4d/%-4d (%6s)",
                  "TOTAL", covered_lines, total_lines, lp, covered_branches, total_branches, bp)
    end
  end
end
