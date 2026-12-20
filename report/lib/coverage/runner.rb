# frozen_string_literal: true

require "fileutils"
require "open3"

module RubyFuzz
  module Coverage
    # Shape-agnostic coverage replay, profile merge, and llvm-cov rendering driven
    # entirely by a pair's Manifest.
    module Runner
      def self.can_reuse_cached?(manifest:, prev_pair_dir:, cache_dir:, cache_hit:, delta_count:)
        return false unless cache_hit && delta_count.zero?

        ec = manifest.extra_coverage
        if ec && ec["required_report_file"]
          return false unless File.file?(File.join(prev_pair_dir, "report", ec["required_report_file"].to_s))
        end

        File.file?(File.join(prev_pair_dir, "coverage.profdata")) &&
          File.size(File.join(prev_pair_dir, "coverage.profdata")).positive? &&
          File.file?(File.join(prev_pair_dir, "lcov.info")) &&
          File.file?(File.join(prev_pair_dir, "summary.txt")) &&
          File.size(File.join(prev_pair_dir, "summary.txt")).positive? &&
          File.file?(File.join(prev_pair_dir, "report", "index.html")) &&
          File.file?(File.join(cache_dir, "summary.json")) &&
          File.size(File.join(cache_dir, "summary.json")).positive?
      end

      def self.read_nul_list(path)
        return [] unless File.file?(path) && File.size(path).positive?

        File.binread(path).split("\0").reject(&:empty?)
      end

      def self.run_batch(env:, bin:, files:, timeout_str:, single_timeout:, no_fallback:, chdir:)
        opts = { out: File::NULL, err: File::NULL }
        opts[:chdir] = chdir if chdir
        ok = system(env, "timeout", "-k", "1s", timeout_str, bin, *files, **opts)
        return if ok || no_fallback

        files.each do |f|
          system(env, "timeout", "-k", "1s", single_timeout, bin, f, **opts)
        end
      end

      def self.run_parallel_batches(files:, batch_size:, jobs:, &block)
        return if files.empty?

        q = Thread::Queue.new
        files.each_slice([batch_size, 1].max) { |slice| q.push(slice) }
        n_threads = [jobs, q.size, 1].max
        n_threads = [n_threads, jobs].min

        Array.new(n_threads) do
          Thread.new do
            loop do
              slice = begin
                q.pop(true)
              rescue ThreadError
                break
              end
              block.call(slice)
            end
          end
        end.each(&:join)
      end

      def self.replay_lists(manifest:, queue_list:, crash_list:, profraw_dir:, pair_work:, jobs:)
        r = manifest.replay
        replay_jobs = ENV["COVERAGE_JOBS"].to_s.strip.empty? ? jobs : ENV["COVERAGE_JOBS"].to_i
        if ENV["COVERAGE_JOBS"].to_s.strip.empty? && r["max_jobs"] && replay_jobs > r["max_jobs"].to_i
          replay_jobs = r["max_jobs"].to_i
        end
        replay_jobs = [replay_jobs, 1].max

        batch_size = ENV["COVERAGE_BATCH_SIZE"].to_s.strip.empty? ? (r["batch_size"] || 256).to_i : ENV["COVERAGE_BATCH_SIZE"].to_i
        crash_batch = ENV["COVERAGE_CRASH_BATCH_SIZE"].to_s.strip.empty? ? (r["crash_batch_size"] || 1).to_i : ENV["COVERAGE_CRASH_BATCH_SIZE"].to_i
        batch_timeout = ENV["COVERAGE_BATCH_TIMEOUT"].to_s.strip.empty? ? (r["batch_timeout"] || "15s").to_s : ENV["COVERAGE_BATCH_TIMEOUT"].to_s
        single_timeout = ENV["COVERAGE_SINGLE_TIMEOUT"].to_s.strip.empty? ? (r["single_timeout"] || "0.2s").to_s : ENV["COVERAGE_SINGLE_TIMEOUT"].to_s
        no_fallback = if ENV.key?("COVERAGE_NO_SINGLE_FALLBACK")
                        ENV["COVERAGE_NO_SINGLE_FALLBACK"] == "1"
                      else
                        !!r["no_single_fallback"]
                      end

        env = (r["env"] || {}).transform_values(&:to_s)
        env["LLVM_PROFILE_FILE"] = File.join(profraw_dir, "coverage-%p-%m.profraw")

        workdir = nil
        if r["isolated_workdir"]
          workdir = File.join(pair_work, "replay-wd")
          FileUtils.rm_rf(workdir)
          FileUtils.mkdir_p(workdir)
        end

        bin = manifest.binary
        begin
          q_files = read_nul_list(queue_list)
          run_parallel_batches(files: q_files, batch_size: batch_size, jobs: replay_jobs) do |slice|
            run_batch(env: env, bin: bin, files: slice, timeout_str: batch_timeout, single_timeout: single_timeout, no_fallback: no_fallback, chdir: workdir)
          end

          c_files = read_nul_list(crash_list)
          if crash_batch > 1
            run_parallel_batches(files: c_files, batch_size: crash_batch, jobs: replay_jobs) do |slice|
              run_batch(env: env, bin: bin, files: slice, timeout_str: batch_timeout, single_timeout: single_timeout, no_fallback: no_fallback, chdir: workdir)
            end
          else
            run_parallel_batches(files: c_files, batch_size: 1, jobs: replay_jobs) do |slice|
              run_batch(env: env, bin: bin, files: slice, timeout_str: single_timeout, single_timeout: single_timeout, no_fallback: true, chdir: workdir)
            end
          end
        ensure
          FileUtils.rm_rf(workdir) if workdir
        end
      end

      def self.collect_profraw_list(profraw_dir:, cache_profdata:, cache_hit:, list_path:)
        entries = []
        entries << cache_profdata if cache_hit && cache_profdata && File.file?(cache_profdata) && File.size(cache_profdata).positive?
        entries.concat(Dir.glob(File.join(profraw_dir, "coverage-*.profraw")).sort)
        File.write(list_path, entries.map { |e| "#{e}\n" }.join)
        entries
      end

      def self.merge_profdata(list_path:, out_profdata:)
        system("llvm-profdata", "merge", "-sparse", "-f", list_path, "-o", out_profdata)
      end

      def self.run_cmd_capture_to_file!(cmd, out_path:, chdir: nil)
        opts = chdir ? { chdir: chdir } : {}
        File.open(out_path, "wb") do |f|
          ok = system(*cmd, out: f, **opts)
          return if ok

          rc = $?.respond_to?(:exitstatus) && $?.exitstatus ? $?.exitstatus : 1
          exit(rc)
        end
      end

      def self.run_cmd_tee_to_file!(cmd, out_path:, chdir: nil)
        opts = chdir ? { chdir: chdir } : {}
        status = nil
        File.open(out_path, "wb") do |f|
          Open3.popen2(*cmd, **opts) do |_stdin, stdout, wait_thr|
            while (chunk = stdout.read(16_384))
              $stdout.write(chunk)
              f.write(chunk)
            end
            $stdout.flush
            status = wait_thr.value
          end
        end
        return if status&.success?

        rc = status&.exitstatus || 1
        exit(rc)
      end

      def self.run_cmd_checked!(cmd, chdir: nil, env: {})
        opts = chdir ? { chdir: chdir } : {}
        return if system(env, *cmd, **opts)

        rc = $?.respond_to?(:exitstatus) && $?.exitstatus ? $?.exitstatus : 1
        exit(rc)
      end

      def self.render_llvm_cov(manifest:, profdata:, lcov_path:, summary_txt:, summary_json:, report_dir:, pair_label:, queue_list:, crash_list:, on_summary_ready: nil)
        FileUtils.mkdir_p(report_dir)
        prof_abs = File.expand_path(profdata)
        report_abs = File.expand_path(report_dir)
        obj_args = manifest.llvm_cov_object_args
        src_root = manifest.coverage_src_root
        ignore_re = manifest.coverage_ignore_regex
        filter_paths = manifest.coverage_filter_paths

        chdir = manifest.use_compilation_dir? ? nil : src_root
        comp_dir_args = manifest.use_compilation_dir? ? ["--compilation-dir=#{src_root}"] : []

        run_cmd_capture_to_file!(
          ["llvm-cov", "export", *obj_args, "-instr-profile=#{prof_abs}", *comp_dir_args, "--summary-only", "--ignore-filename-regex=#{ignore_re}", *filter_paths],
          out_path: summary_json,
          chdir: chdir
        )

        run_cmd_capture_to_file!(
          ["llvm-cov", "export", *obj_args, "-instr-profile=#{prof_abs}", *comp_dir_args, "--format=lcov", "--ignore-filename-regex=#{ignore_re}", *filter_paths],
          out_path: lcov_path,
          chdir: chdir
        )

        puts ""
        puts "=== Coverage Summary: #{pair_label} ==="
        run_cmd_tee_to_file!(
          ["llvm-cov", "report", *obj_args, "-instr-profile=#{prof_abs}", *comp_dir_args, "--ignore-filename-regex=#{ignore_re}", *filter_paths],
          out_path: summary_txt,
          chdir: chdir
        )

        on_summary_ready&.call

        run_cmd_checked!(
          ["llvm-cov", "show", *obj_args, "-instr-profile=#{prof_abs}", *comp_dir_args, "--format=html", "--show-branches=count", "--show-line-counts-or-regions", "--ignore-filename-regex=#{ignore_re}", "-o", report_abs, *filter_paths],
          chdir: chdir
        )

        extra_cmd = manifest.resolve_extra_cmd(
          "binary" => manifest.binary,
          "src_root" => src_root,
          "queue_list" => queue_list,
          "crash_list" => crash_list,
          "report_dir" => report_abs,
          "lcov_path" => lcov_path,
          "summary_path" => summary_txt
        )
        if extra_cmd
          extra_env = (manifest.extra_coverage["env"] || {}).transform_values(&:to_s)
          unless system(extra_env, *extra_cmd)
            warn "Warning: extra coverage collection failed for #{pair_label}."
          end
        end
      end

      def self.copy_primary_artifacts(manifest:, pair_out:, coverage_dir:)
        FileUtils.cp(File.join(pair_out, "coverage.profdata"), File.join(coverage_dir, "coverage.profdata"))
        FileUtils.cp(File.join(pair_out, "lcov.info"), File.join(coverage_dir, "lcov.info"))
        FileUtils.cp(File.join(pair_out, "summary.txt"), File.join(coverage_dir, "summary.txt"))
        ec = manifest.extra_coverage
        return unless ec && ec["primary_copy_files"].is_a?(Array)

        ec["primary_copy_files"].each do |fname|
          src = File.join(pair_out, "report", fname.to_s)
          FileUtils.cp(src, File.join(coverage_dir, fname.to_s)) if File.file?(src)
        end
      end
    end
  end
end
