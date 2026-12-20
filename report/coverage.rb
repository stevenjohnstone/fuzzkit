#!/usr/bin/env ruby
# frozen_string_literal: true

# Collects LLVM source-based code coverage across (source, target) pairs from the
# active campaign topology and emits LCOV, text summaries, llvm-cov HTML, and
# unified coverage.json under <ws>/report/coverage/.
#
# Each pair's coverage binary is accompanied by a `<binary>.manifest.json`
# describing its source root, filter paths, object files, replay parameters,
# and optional extra coverage collector (e.g. report/ruby_coverage.rb).

require "etc"
require "fileutils"
require "json"
require "open3"
require "shellwords"
require "tmpdir"

require_relative "lib/coverage/manifest"
require_relative "lib/coverage/collector"
require_relative "lib/coverage/emitter"
require_relative "lib/coverage/builder"
require_relative "lib/coverage/runner"

module RubyFuzz
  module Coverage
    module CLI
      def self.load_workspace_paths!(repo_root)
        topo_bin = File.join(repo_root, "bin", "topology.rb")
        return unless File.file?(topo_bin)

        out, st = Open3.capture2("ruby", topo_bin, "paths", "--relative", "--shell", err: File::NULL)
        return unless st.success? && !out.empty?

        out.each_line do |line|
          line = line.chomp
          next if line.empty?

          key, raw_val = line.split("=", 2)
          next unless key&.match?(/\AWORKSPACE_[A-Z0-9_]+\z/)

          tokens = begin
            Shellwords.split(raw_val.to_s)
          rescue ArgumentError
            next
          end
          next if tokens.size > 1

          ENV[key] = tokens.empty? ? "" : tokens[0]
        end
      end

      def self.probe_fs_clock_ns(clock_probe)
        File.binwrite(clock_probe, "")
        st = File.lstat(clock_probe)
        st.mtime.tv_sec * 1_000_000_000 + st.mtime.tv_nsec
      rescue SystemCallError, IOError
        t = Time.now
        t.tv_sec * 1_000_000_000 + t.tv_nsec
      ensure
        begin
          File.unlink(clock_probe) if File.exist?(clock_probe)
        rescue SystemCallError
          nil
        end
      end

      def self.clang_version_line
        out, st = Open3.capture2("clang", "--version", err: File::NULL)
        st.success? ? out.lines.first.to_s.strip : ""
      rescue SystemCallError
        ""
      end

      def self.load_pair(pairs_meta_path, pid)
        doc = JSON.parse(File.read(pairs_meta_path, encoding: "UTF-8"))
        doc["pairs"].find { |p| p["id"].to_s == pid.to_s } || abort("missing pair #{pid}")
      end

      def self.run!
        $stdout.sync = true
        llvm_ver = ENV["LLVM_VERSION"].to_s.strip
        if !llvm_ver.empty? && Dir.exist?("/usr/lib/llvm-#{llvm_ver}/bin")
          ENV["PATH"] = "/usr/lib/llvm-#{llvm_ver}/bin:#{ENV.fetch('PATH', '')}"
        end

        repo_root = Dir.pwd
        load_workspace_paths!(repo_root)

        ws_dir = ENV["WORKSPACE_DIR"].to_s.empty? ? "tmp/fuzz" : ENV["WORKSPACE_DIR"]
        report_dir = ENV["WORKSPACE_REPORT_DIR"].to_s.empty? ? File.join(ws_dir, "report") : ENV["WORKSPACE_REPORT_DIR"]
        build_root = ENV["WORKSPACE_BUILD_DIR"].to_s.empty? ? File.join(ws_dir, "build") : ENV["WORKSPACE_BUILD_DIR"]
        topo_json = ENV["FUZZ_TOPOLOGY_RESOLVED"].to_s.empty? ? File.join(build_root, "topology.resolved.json") : ENV["FUZZ_TOPOLOGY_RESOLVED"]
        final_coverage_dir = ENV["WORKSPACE_COVERAGE_DIR"].to_s.empty? ? File.join(report_dir, "coverage") : ENV["WORKSPACE_COVERAGE_DIR"]
        cache_root = ENV["FUZZ_COVERAGE_CACHE_DIR"].to_s.empty? ? File.join(ws_dir, ".coverage-cache") : ENV["FUZZ_COVERAGE_CACHE_DIR"]
        coverage_no_cache = ENV.fetch("FUZZ_COVERAGE_NO_CACHE", "0")
        coverage_final = ENV.fetch("FUZZ_COVERAGE_FINAL", "0")
        coverage_live = ENV.fetch("FUZZ_COVERAGE_LIVE", "0")

        FileUtils.mkdir_p([build_root, ws_dir, report_dir])

        work_dir = Dir.mktmpdir
        pairs_meta_path = File.join(work_dir, "pairs_meta.json")
        live_seeds_dir = File.join(work_dir, "live_seeds")
        coverage_tmp_bin = File.join(build_root, ".fuzz.coverage.tmp.#{Process.pid}")
        clock_probe = File.join(ws_dir, ".cov_clock_probe.#{Process.pid}")
        coverage_dir = File.join(ws_dir, ".coverage.tmp.#{Process.pid}")
        old_coverage_dir = File.join(ws_dir, ".coverage.old.#{Process.pid}")

        ENV["REPO_ROOT"] = repo_root
        ENV["WS_DIR"] = ws_dir
        ENV["BUILD_ROOT"] = build_root
        ENV["FINAL_COVERAGE_DIR"] = final_coverage_dir
        ENV["REPORT_DIR"] = report_dir
        ENV["CACHE_ROOT"] = cache_root
        ENV["COVERAGE_NO_CACHE"] = coverage_no_cache
        ENV["COVERAGE_FINAL"] = coverage_final
        ENV["COVERAGE_LIVE"] = coverage_live
        ENV["CLANG_VER_LINE"] = clang_version_line
        ENV["LLVM_COV_BIN_PATH"] = Builder.find_exe("llvm-cov").to_s

        success = false
        trap("INT") { exit 130 }
        trap("TERM") { exit 143 }

        begin
          live_tar = ENV["FUZZ_LIVE_SEEDS_TAR"].to_s
          unless live_tar.empty?
            if File.file?(live_tar) && File.size(live_tar).positive?
              FileUtils.mkdir_p(live_seeds_dir)
              unless system("tar", "-C", live_seeds_dir, "-xf", live_tar, err: File::NULL)
                FileUtils.rm_rf(live_seeds_dir)
              end
            end
            FileUtils.rm_f(live_tar)
          end

          ENV["NOW_FS_NS"] = probe_fs_clock_ns(clock_probe).to_s

          # 1. Resolve (source, target) pairs from the topology and collect deduplicated inputs.
          Collector.run(work_dir: work_dir, pairs_meta_path: pairs_meta_path, live_seeds_dir: live_seeds_dir)

          meta_doc = JSON.parse(File.read(pairs_meta_path, encoding: "UTF-8"))
          pairs = meta_doc["pairs"] || []
          total_inputs = pairs.sum { |p| p["input_count"].to_i }
          if total_inputs.zero?
            afl_hint = ENV["WORKSPACE_AFL_DIR"].to_s.empty? ? File.join(ws_dir, "afl") : ENV["WORKSPACE_AFL_DIR"]
            warn "No fuzz inputs found in #{afl_hint}. Run fuzzing first."
            exit 1
          end

          detected_cpus = begin
            Etc.nprocessors
          rescue StandardError
            4
          end
          explicit_jobs = ENV["JOBS"].to_s.strip
          explicit_jobs = ENV["FUZZ_BUILD_JOBS"].to_s.strip if explicit_jobs.empty?
          jobs = explicit_jobs.empty? ? detected_cpus : [explicit_jobs.to_i, 1].max
          build_jobs = if !explicit_jobs.empty?
                         jobs
                       elsif detected_cpus > 16
                         16
                       else
                         detected_cpus
                       end

          FileUtils.rm_rf(coverage_dir)
          FileUtils.mkdir_p(File.join(coverage_dir, "pairs"))

          emit_running = lambda do |stage|
            Emitter.emit(
              work_dir: work_dir,
              pairs_meta_path: pairs_meta_path,
              coverage_dir: coverage_dir,
              out_json_path: File.join(coverage_dir, "coverage.json"),
              repo_root: repo_root,
              report_dir: report_dir,
              final_coverage_dir: final_coverage_dir,
              mode: "running",
              stage: stage
            )
          end

          emit_running.call("replaying")

          # 2. Build (if stale) and run coverage for each (source, target) pair.
          pairs.each do |initial_pair|
            pid = initial_pair["id"].to_s
            pair = load_pair(pairs_meta_path, pid)
            pair_work = File.join(work_dir, "pairs", pid)
            pair_out = File.join(coverage_dir, "pairs", pid)
            pair_report = File.join(pair_out, "report")
            pair_profraw = File.join(pair_work, "profraw")
            pair_cache = File.join(cache_root, pid)
            FileUtils.mkdir_p([pair_out, pair_profraw])

            if pair["input_count"].to_i.zero?
              puts "Skipping coverage replay for pair '#{pair['label']}' (0 inputs)."
              next
            end

            cov_bin, manifest, pair = Builder.ensure_built(
              pair: pair,
              pair_work: pair_work,
              build_root: build_root,
              repo_root: repo_root,
              topo_json: topo_json,
              tmp_bin: coverage_tmp_bin,
              work_dir: work_dir,
              build_jobs: build_jobs,
              on_rebuild: lambda do |cur_pair|
                if cur_pair["cache_hit"]
                  FileUtils.rm_rf(pair_cache)
                  Collector.run(work_dir: work_dir, pairs_meta_path: pairs_meta_path, live_seeds_dir: live_seeds_dir, recollect_pair_id: pid)
                  load_pair(pairs_meta_path, pid)
                else
                  cur_pair
                end
              end
            )

            p_profdata = File.join(pair_out, "coverage.profdata")
            p_lcov = File.join(pair_out, "lcov.info")
            p_summary_txt = File.join(pair_out, "summary.txt")
            p_summary_json = File.join(pair_work, "summary.json")
            prev_pair_dir = File.join(final_coverage_dir, "pairs", pid)

            if Runner.can_reuse_cached?(
              manifest: manifest,
              prev_pair_dir: prev_pair_dir,
              cache_dir: pair_cache,
              cache_hit: !!pair["cache_hit"],
              delta_count: pair["delta_input_count"].to_i
            )
              puts "Reusing cached coverage for #{pair['label']} (0 new inputs, #{pair['cached_input_count']} cached)..."
              FileUtils.rm_rf([pair_out, pair_profraw])
              FileUtils.cp_r(prev_pair_dir, pair_out)
              FileUtils.cp(File.join(pair_cache, "summary.json"), p_summary_json)
              File.write(File.join(pair_work, "reused_prev_html"), "")
              puts ""
              puts "=== Coverage Summary: #{pair['label']} (cached) ==="
              $stdout.write(File.read(p_summary_txt))
              Runner.copy_primary_artifacts(manifest: manifest, pair_out: pair_out, coverage_dir: coverage_dir) if pair["primary"]
              emit_running.call("replaying")
              Emitter.commit_cache(cache_root: cache_root, pair_id: pid, cov_bin: cov_bin, pair_work: pair_work, profdata_src: p_profdata, summary_json_src: p_summary_json)
              next
            end

            q_list = File.join(pair_work, "queue.list")
            c_list = File.join(pair_work, "crash.list")
            if pair["cache_hit"]
              if pair["delta_input_count"].to_i.positive?
                puts "Replaying #{pair['delta_input_count']} new inputs for #{pair['label']} (+#{pair['cached_input_count']} cached, #{jobs} workers)..."
                Runner.replay_lists(manifest: manifest, queue_list: q_list, crash_list: c_list, profraw_dir: pair_profraw, pair_work: pair_work, jobs: jobs)
              else
                puts "Rendering coverage from cached profile for #{pair['label']} (#{pair['cached_input_count']} cached inputs)..."
              end
            else
              puts "Replaying #{pair['delta_input_count']} inputs for #{pair['label']} (#{jobs} workers)..."
              Runner.replay_lists(manifest: manifest, queue_list: q_list, crash_list: c_list, profraw_dir: pair_profraw, pair_work: pair_work, jobs: jobs)
            end

            profraw_list = File.join(pair_work, "profraw.list")
            entries = Runner.collect_profraw_list(
              profraw_dir: pair_profraw,
              cache_profdata: File.join(pair_cache, "cached.profdata"),
              cache_hit: !!pair["cache_hit"],
              list_path: profraw_list
            )
            if entries.empty?
              warn "Warning: no profile data produced for #{pair['label']}."
              next
            end

            unless Runner.merge_profdata(list_path: profraw_list, out_profdata: p_profdata)
              if pair["cache_hit"]
                warn "Warning: cached profile merge failed for #{pair['label']}; replaying full pair corpus..."
                FileUtils.rm_rf([pair_cache, pair_profraw])
                FileUtils.mkdir_p(pair_profraw)
                Collector.run(work_dir: work_dir, pairs_meta_path: pairs_meta_path, live_seeds_dir: live_seeds_dir, recollect_pair_id: pid)
                pair = load_pair(pairs_meta_path, pid)
                Runner.replay_lists(manifest: manifest, queue_list: q_list, crash_list: c_list, profraw_dir: pair_profraw, pair_work: pair_work, jobs: jobs)
                entries = Runner.collect_profraw_list(profraw_dir: pair_profraw, cache_profdata: nil, cache_hit: false, list_path: profraw_list)
                if entries.empty?
                  warn "Warning: no profile data produced for #{pair['label']}."
                  next
                end
                exit 1 unless Runner.merge_profdata(list_path: profraw_list, out_profdata: p_profdata)
              else
                exit 1
              end
            end
            FileUtils.rm_rf(pair_profraw)

            Runner.render_llvm_cov(
              manifest: manifest,
              profdata: p_profdata,
              lcov_path: p_lcov,
              summary_txt: p_summary_txt,
              summary_json: p_summary_json,
              report_dir: pair_report,
              pair_label: pair["label"].to_s,
              queue_list: q_list,
              crash_list: c_list,
              on_summary_ready: -> { emit_running.call("rendering_html") }
            )

            Runner.copy_primary_artifacts(manifest: manifest, pair_out: pair_out, coverage_dir: coverage_dir) if pair["primary"]
            Emitter.commit_cache(cache_root: cache_root, pair_id: pid, cov_bin: cov_bin, pair_work: pair_work, profdata_src: p_profdata, summary_json_src: p_summary_json)
          end

          # 3. Assemble report/coverage/coverage.json and coverage.js across all pairs.
          Emitter.emit(
            work_dir: work_dir,
            pairs_meta_path: pairs_meta_path,
            coverage_dir: coverage_dir,
            out_json_path: File.join(coverage_dir, "coverage.json"),
            repo_root: repo_root,
            report_dir: report_dir,
            final_coverage_dir: final_coverage_dir,
            mode: "complete"
          )

          FileUtils.rm_rf(old_coverage_dir)
          FileUtils.mv(final_coverage_dir, old_coverage_dir) if Dir.exist?(final_coverage_dir)
          FileUtils.mv(coverage_dir, final_coverage_dir)
          FileUtils.rm_rf(old_coverage_dir)

          if (coverage_final == "1" || coverage_no_cache == "1") && Dir.exist?(cache_root)
            FileUtils.rm_rf(cache_root)
            puts "Cleaned up incremental coverage cache (#{cache_root})." if coverage_final == "1"
          end

          puts ""
          puts "Coverage artifacts written to #{final_coverage_dir}:"
          puts "  - JSON breakdown:         #{final_coverage_dir}/coverage.json"
          puts "  - Pair reports:           #{final_coverage_dir}/pairs/<source>__<target>/report/index.html"
          puts "  - Primary LCOV / Summary: #{final_coverage_dir}/lcov.info, #{final_coverage_dir}/summary.txt"
          success = true
        ensure
          if !File.exist?(final_coverage_dir) && Dir.exist?(old_coverage_dir)
            begin
              FileUtils.mv(old_coverage_dir, final_coverage_dir)
            rescue SystemCallError
              nil
            end
          end
          Emitter.restore_live_js(final_coverage_dir) unless success
          FileUtils.rm_rf([work_dir, coverage_tmp_bin, clock_probe, coverage_dir, old_coverage_dir])
        end
      end
    end
  end
end

RubyFuzz::Coverage::CLI.run! if $PROGRAM_NAME == __FILE__
