#!/usr/bin/env ruby
# frozen_string_literal: true

# Measures mruby or CRuby fuzzing queue health: syntax-error rate, runtime-error rate,
# clean execution rate, opcode/allocation budget hits, execution depth/ops,
# runtime exception class breakdown, and mutator-profile comparison
# (semantic vs hybrid vs havoc/other).
#
# Usage:
#   ./bin/queue_health.rb [WORKSPACE_OR_QUEUE_DIR] [options]
#   ./bin/queue_health.rb tmp/fuzz-mruby --mutated-only --sample 300
#   ./bin/queue_health.rb tmp/fuzz-cruby --mutated-only --sample 200
#   ./bin/queue_health.rb tmp/fuzz-mruby --workers mruby-ijon-1,mruby-ijon-2
#   ./bin/queue_health.rb tmp/fuzz-mruby --json

require "fileutils"
require "json"
require "open3"
require "optparse"
require "shellwords"
require "tmpdir"

module QueueHealth
  OUTCOMES = %w[ok runtime_error syntax_error budget_hit alloc_cap skip].freeze

  # Parses TRACE TSV lines emitted by mruby_exec with FUZZ_MRUBY_TRACE=1.
  module TraceParser
    module_function

    def parse_line(line)
      return nil unless line.start_with?("TRACE\t")

      parts = line.chomp.split("\t", 8)
      return nil unless parts.size == 8

      {
        outcome: parts[1],
        exc_class: parts[2],
        ops: parts[3].to_i,
        ci_depth: parts[4].to_i,
        live_objs: parts[5].to_i,
        bytes: parts[6].to_i,
        path: parts[7]
      }
    end

    def parse_output(text)
      records = []
      text.each_line do |line|
        rec = parse_line(line)
        records << rec if rec
      end
      records
    end
  end

  # Aggregates per-worker, per-profile, and overall outcome + exception stats.
  module Stats
    module_function

    def percentile(sorted, pct)
      return 0 if sorted.empty?

      idx = ((sorted.size - 1) * pct / 100.0).round
      sorted[[idx, sorted.size - 1].min]
    end

    def summarize_records(records)
      counts = OUTCOMES.to_h { |k| [k, 0] }
      exc_counts = Hash.new(0)
      ops_list = []
      max_ci = 0
      max_live = 0

      records.each do |r|
        outcome = r[:outcome]
        counts[outcome] = (counts[outcome] || 0) + 1
        exc_counts[r[:exc_class]] += 1 if outcome == "runtime_error" && r[:exc_class] != "-"
        ops_list << r[:ops] if outcome != "syntax_error" && outcome != "skip"
        max_ci = r[:ci_depth] if r[:ci_depth] > max_ci
        max_live = r[:live_objs] if r[:live_objs] > max_live
      end

      ops_list.sort!
      total = records.size
      executed = total - counts["syntax_error"] - counts["skip"]

      {
        total: total,
        executed: executed,
        counts: counts,
        exc_counts: exc_counts.sort_by { |k, v| [-v, k] }.to_h,
        median_ops: percentile(ops_list, 50),
        p95_ops: percentile(ops_list, 95),
        max_ci: max_ci,
        max_live: max_live
      }
    end

    def merge_summaries(worker_rows)
      all_records = worker_rows.flat_map { |row| row[:records] }
      summarize_records(all_records)
    end

    def profile_for_worker(worker_meta)
      return "unknown" unless worker_meta

      mut = worker_meta["mutator"].to_s
      env = worker_meta["env"] || {}
      return "havoc/other" if mut.empty?

      prof = env["PRISM_MUTATOR_PROFILE"].to_s
      if !prof.empty?
        prof
      elsif !env["PRISM_MUTATOR_RUNTIME"].to_s.empty? && env["PRISM_MUTATOR_RUNTIME"].to_s != "0"
        "hybrid"
      else
        "syntax"
      end
    end
  end

  # Discovers worker queues, ensures a trace-capable probe binary, and executes batches.
  class Runner
    DEFAULT_IMAGE = ENV.fetch("FUZZ_DOCKER_IMAGE", "ruby-fuzzer")

    def initialize(repo_root:, workspace:, opts:)
      @repo_root = File.expand_path(repo_root)
      @workspace = File.expand_path(workspace)
      @opts = opts
    end

    SQLITE_WORKERS_PY = <<~PY
      import json, sqlite3, sys
      conn = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
      workers = [
          r[0]
          for r in conn.execute(
              "SELECT DISTINCT worker FROM entries ORDER BY worker ASC"
          )
      ]
      conn.close()
      print(json.dumps(workers))
    PY

    SQLITE_ENTRIES_PY = <<~PY
      import json, sqlite3, sys
      db_path, worker_id = sys.argv[1], sys.argv[2]
      conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
      conn.row_factory = sqlite3.Row
      rows = [
          dict(r)
          for r in conn.execute(
              """
              SELECT MIN(e.id) AS id,
                     lower(hex(b.sha256)) AS sha256_hex,
                     MIN(e.worker) AS worker,
                     MIN(e.sync_group) AS sync_group,
                     MIN(e.parent_id) AS parent_id,
                     MIN(e.created_at) AS created_at,
                     b.len AS len
              FROM blobs b
              JOIN entries e ON e.sha256 = b.sha256
              WHERE e.worker = ?
              GROUP BY b.sha256
              ORDER BY MIN(e.id) ASC
              """,
              (worker_id,),
          )
      ]
      conn.close()
      print(json.dumps(rows))
    PY

    SQLITE_MATERIALIZE_PY = <<~PY
      import json, os, sqlite3, sys
      db_path, out_dir = sys.argv[1], sys.argv[2]
      plan = json.load(sys.stdin)
      os.makedirs(out_dir, exist_ok=True)
      conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
      written = []
      for item in plan:
          sha = bytes.fromhex(item["sha256_hex"])
          row = conn.execute("SELECT data FROM blobs WHERE sha256 = ?", (sha,)).fetchone()
          if row is None:
              continue
          dest = os.path.join(out_dir, item["filename"])
          with open(dest, "wb") as f:
              f.write(row[0])
          written.append(dest)
      conn.close()
      print(json.dumps(written))
    PY

    def corpus_db_path
      return @workspace if File.file?(@workspace) && @workspace.end_with?(".db")

      candidate = File.join(@workspace, "corpus.db")
      File.file?(candidate) ? candidate : nil
    end

    def load_worker_profiles
      candidates = [
        File.join(@workspace, "build", "topology.resolved.json"),
        File.join(@workspace, "snapshot", "topology.resolved.json"),
        File.join(@workspace, "snapshot", "topology.json"),
        File.join(@workspace, "bin", "topology.json")
      ]
      topo_path = candidates.find { |p| File.file?(p) }
      return {} unless topo_path

      data = JSON.parse(File.read(topo_path))
      workers = data["workers"] || []
      if workers.is_a?(Array)
        workers.each_with_object({}) do |meta, acc|
          wid = meta["id"].to_s
          acc[wid] = Stats.profile_for_worker(meta) unless wid.empty?
        end
      else
        workers.transform_values { |meta| Stats.profile_for_worker(meta) }
      end
    rescue StandardError
      {}
    end

    def discover_queues
      if File.directory?(File.join(@workspace, "queue"))
        return [{ id: File.basename(@workspace), dir: File.join(@workspace, "queue"), source: :dir, profile: "direct" }]
      end

      if Dir.exist?(@workspace) && Dir.glob(File.join(@workspace, "id:*")).any?
        return [{ id: File.basename(File.dirname(@workspace)), dir: @workspace, source: :dir, profile: "direct" }]
      end

      profiles = load_worker_profiles
      queues = []
      Dir.glob(File.join(@workspace, "afl*", "*", "queue")).sort.each do |qdir|
        worker_dir = File.dirname(qdir)
        next if File.symlink?(worker_dir) || File.symlink?(qdir)

        wid = File.basename(worker_dir)
        next if @opts[:workers] && !@opts[:workers].include?(wid)

        queues << {
          id: wid,
          dir: qdir,
          source: :dir,
          profile: profiles[wid] || "unknown"
        }
      end

      if queues.empty? && (db_path = corpus_db_path)
        out, err, status = Open3.capture3("python3", "-c", SQLITE_WORKERS_PY, db_path)
        raise "Failed to read workers from #{db_path}: #{err.strip}" unless status.success?

        JSON.parse(out).each do |wid|
          next if @opts[:workers] && !@opts[:workers].include?(wid)

          queues << {
            id: wid,
            dir: nil,
            db_path: db_path,
            source: :sqlite,
            profile: profiles[wid] || "unknown"
          }
        end
      end

      queues
    end

    def select_sqlite_entries(db_path, worker_id)
      out, err, status = Open3.capture3("python3", "-c", SQLITE_ENTRIES_PY, db_path, worker_id.to_s)
      raise "Failed to read entries for #{worker_id} from #{db_path}: #{err.strip}" unless status.success?

      entries = JSON.parse(out)
      if @opts[:mutated_only] || @opts[:own_only]
        entries = entries.reject { |e| e["parent_id"].nil? }
      end
      if @opts[:sample] && entries.size > @opts[:sample]
        rng = Random.new(@opts[:seed])
        entries = entries.sample(@opts[:sample], random: rng).sort_by { |e| e["id"].to_i }
      end
      entries
    end

    def materialize_sqlite_entries(db_path, entries, out_dir)
      FileUtils.mkdir_p(out_dir)
      return [] if entries.empty?

      plan = entries.map do |e|
        {
          "sha256_hex" => e["sha256_hex"],
          "filename" => format("id:%06d,sha:%s", e["id"].to_i, e["sha256_hex"].to_s[0, 16])
        }
      end
      out, err, status = Open3.capture3(
        "python3", "-c", SQLITE_MATERIALIZE_PY,
        db_path, out_dir,
        stdin_data: JSON.generate(plan)
      )
      raise "Failed to materialize entries from #{db_path}: #{err.strip}" unless status.success?

      JSON.parse(out)
    end

    def make_stage_dir
      if use_docker? && @workspace.start_with?("#{@repo_root}/") && Dir.exist?(@workspace)
        Dir.mktmpdir(".queue_health_sqlite_", @workspace)
      else
        Dir.mktmpdir("queue_health_sqlite_")
      end
    end

    def select_files(queue_dir)
      files = Dir.glob(File.join(queue_dir, "id:*")).select { |p| File.file?(p) }.sort
      if @opts[:mutated_only] || @opts[:own_only]
        files = files.reject { |p| File.basename(p).include?(",orig:") }
      end
      if @opts[:own_only]
        files = files.reject { |p| File.basename(p).include?(",sync:") }
      end
      if @opts[:sample] && files.size > @opts[:sample]
        rng = Random.new(@opts[:seed])
        files = files.sample(@opts[:sample], random: rng).sort
      end
      files
    end

    def detect_target
      return @opts[:target] if @opts[:target]

      if File.file?(File.join(@workspace, "bin", "fuzz.cruby.fast")) ||
         File.file?(File.join(@workspace, "build", "fuzz.cruby.fast")) ||
         Dir.exist?(File.join(@workspace, "build", "cruby-build-fuzz-nosan")) ||
         File.basename(@workspace).include?("cruby")
        "cruby"
      else
        "mruby"
      end
    end

    def ensure_probe_binary!
      return @opts[:binary] if @opts[:binary]

      if detect_target == "cruby"
        candidates = [
          File.join(@workspace, "bin", "fuzz.cruby.fast"),
          File.join(@workspace, "build", "fuzz.cruby.fast"),
          File.join(@workspace, "bin", "fuzz.ijon.cruby.fast"),
          File.join(@workspace, "build", "fuzz.ijon.cruby.fast")
        ]
        found = candidates.find { |p| File.file?(p) }
        raise "No CRuby trace-capable binary found under #{@workspace} (tried #{candidates.join(', ')})" unless found

        return found
      end

      # Prefer a workspace-cached probe built from current harnesses/mruby/mruby_exec.c
      # so running fuzzers (fuzz.mruby.fast) are never touched and FUZZ_MRUBY_TRACE=1 is guaranteed.
      mruby_exec_src = File.join(@repo_root, "harnesses", "mruby", "mruby_exec.c")
      nosan_dir = File.join(@workspace, "build", "mruby-build-fuzz-nosan")
      libmruby = File.join(nosan_dir, "lib", "libmruby.a")
      probe_out = File.join(@workspace, "build", ".mruby_queue_probe")

      unless File.file?(libmruby)
        fallback = File.join(@workspace, "build", "fuzz.mruby.fast")
        raise "Neither #{libmruby} nor #{fallback} found in #{@workspace}" unless File.file?(fallback)

        return fallback
      end

      needs_build = !File.file?(probe_out) ||
                    File.mtime(probe_out) < File.mtime(mruby_exec_src) ||
                    File.mtime(probe_out) < File.mtime(libmruby)
      return probe_out unless needs_build

      mruby_src_inc = File.join(@workspace, "build", "targets", "mruby", "include")
      inc_flags = ["-I#{to_exec_path(File.join(nosan_dir, 'include'))}"]
      inc_flags << "-I#{to_exec_path(mruby_src_inc)}" if Dir.exist?(mruby_src_inc)

      cmd = [
        "afl-clang-fast", "-O2",
        "-DMRB_USE_DEBUG_HOOK", "-DMRB_UTF8_STRING",
        *inc_flags,
        to_exec_path(mruby_exec_src),
        to_exec_path(libmruby),
        "-lm",
        "-o", to_exec_path(probe_out)
      ]
      _out, err, status = run_exec(cmd)
      raise "Failed to compile mruby queue probe:\n#{err}" unless status.success?

      probe_out
    end

    def trace_files(probe_bin, files)
      return [] if files.empty?

      env_vars = if detect_target == "cruby"
                   {
                     "FUZZ_CRUBY_TRACE" => "1",
                     "FUZZ_CRUBY_ENGINE" => @opts[:engine] || "interp",
                     "FUZZ_CRUBY_MAX_OPS" => (@opts[:max_ops] || 50_000).to_s,
                     "FUZZ_CRUBY_TIMEOUT_MS" => (@opts[:timeout_ms] || 100).to_s,
                     "FUZZ_CRUBY_MAX_ALLOC_MB" => (@opts[:max_alloc_mb] || 512).to_s,
                     "RUBY_BOX" => "1"
                   }
                 else
                   {
                     "FUZZ_MRUBY_TRACE" => "1",
                     "FUZZ_MRUBY_PRELUDE" => @opts[:prelude].to_s,
                     "FUZZ_MRUBY_MAX_OPS" => (@opts[:max_ops] || 5000).to_s,
                     "FUZZ_MRUBY_MAX_ALLOC_MB" => (@opts[:max_alloc_mb] || 1).to_s,
                     "FUZZ_MAX_INPUT_SIZE" => @opts[:max_input_size].to_s,
                     "FUZZ_MRUBY_RAW" => @opts[:raw] ? "1" : "0"
                   }
                 end

      exec_paths = files.map { |f| to_exec_path(f) }.join("\n") << "\n"
      out, err, status = run_exec([to_exec_path(probe_bin), "--stdin-list"], env: env_vars, stdin_data: exec_paths)
      unless status.success? || out.include?("TRACE\t")
        warn "queue_health: probe exited #{status.exitstatus}: #{err.lines.first(3).join}"
      end
      TraceParser.parse_output(out)
    end

    private

    def use_docker?
      !RUBY_PLATFORM.include?("linux") && !@opts[:no_docker]
    end

    def to_exec_path(host_path)
      return host_path unless use_docker?

      rel = host_path.delete_prefix("#{@repo_root}/")
      raise "Path #{host_path} is outside repo root #{@repo_root} (required for Docker mount)" if rel == host_path

      "/work/#{rel}"
    end

    def run_exec(cmd, env: {}, stdin_data: nil)
      if use_docker?
        docker_cmd = ["docker", "run", "--rm", "-i", "-v", "#{@repo_root}:/work", "-w", "/work"]
        env.each { |k, v| docker_cmd.push("-e", "#{k}=#{v}") }
        docker_cmd << (@opts[:docker_image] || DEFAULT_IMAGE)
        docker_cmd.concat(cmd)
        Open3.capture3(*docker_cmd, stdin_data: stdin_data)
      else
        Open3.capture3(env, *cmd, stdin_data: stdin_data)
      end
    end
  end

  # Formats human-readable tables or JSON reports.
  module Formatter
    module_function

    def pct(part, total)
      return 0.0 if total <= 0

      (part * 100.0) / total
    end

    def format_table(worker_rows, top_n:, mode_label:, target: "mruby")
      lines = []
      lines << "#{target} Queue Health (#{mode_label})"
      lines << ""
      lines << format(
        "%-20s %-11s %6s %7s %7s %7s %7s %6s %7s %7s %6s",
        "worker", "profile", "files", "ok%", "rt_err%", "syn%", "budg%", "alloc%", "med_op", "p95_op", "max_ci"
      )
      lines << ("-" * 102)

      worker_rows.each do |row|
        s = row[:summary]
        c = s[:counts]
        t = s[:total]
        lines << format(
          "%-20s %-11s %6d %6.1f%% %6.1f%% %6.1f%% %6.1f%% %5.1f%% %7d %7d %6d",
          row[:id],
          row[:profile],
          t,
          pct(c["ok"], t),
          pct(c["runtime_error"], t),
          pct(c["syntax_error"], t),
          pct(c["budget_hit"], t),
          pct(c["alloc_cap"], t),
          s[:median_ops],
          s[:p95_ops],
          s[:max_ci]
        )
      end

      by_profile = worker_rows.group_by { |r| r[:profile] }
      if by_profile.size > 1
        lines << ""
        lines << "By Mutator Profile"
        lines << format(
          "%-20s %-11s %6s %7s %7s %7s %7s %6s %7s %7s %6s",
          "profile", "workers", "files", "ok%", "rt_err%", "syn%", "budg%", "alloc%", "med_op", "p95_op", "max_ci"
        )
        lines << ("-" * 102)
        by_profile.sort_by { |k, _| k }.each do |prof, rows|
          s = Stats.merge_summaries(rows)
          c = s[:counts]
          t = s[:total]
          lines << format(
            "%-20s %-11d %6d %6.1f%% %6.1f%% %6.1f%% %6.1f%% %5.1f%% %7d %7d %6d",
            prof,
            rows.size,
            t,
            pct(c["ok"], t),
            pct(c["runtime_error"], t),
            pct(c["syntax_error"], t),
            pct(c["budget_hit"], t),
            pct(c["alloc_cap"], t),
            s[:median_ops],
            s[:p95_ops],
            s[:max_ci]
          )
        end
      end

      overall = Stats.merge_summaries(worker_rows)
      rt_total = overall[:counts]["runtime_error"]
      lines << ""
      lines << "Runtime Exception Breakdown (total runtime_error=#{rt_total} / #{overall[:total]} inputs, #{format('%.1f%%', pct(rt_total, overall[:total]))})"
      if rt_total > 0
        lines << format("%-28s %8s %9s %9s", "exception_class", "count", "%rt_err", "%all")
        lines << ("-" * 58)
        overall[:exc_counts].first(top_n).each do |klass, count|
          lines << format(
            "%-28s %8d %8.1f%% %8.1f%%",
            klass, count, pct(count, rt_total), pct(count, overall[:total])
          )
        end
      else
        lines << "  (none)"
      end

      lines.join("\n")
    end

    def format_json(worker_rows, top_n:, mutated_only:)
      by_profile = worker_rows.group_by { |r| r[:profile] }.transform_values do |rows|
        s = Stats.merge_summaries(rows)
        s.merge(workers: rows.map { |r| r[:id] })
      end
      overall = Stats.merge_summaries(worker_rows)
      overall[:exc_counts] = overall[:exc_counts].first(top_n).to_h

      JSON.pretty_generate(
        mutated_only: mutated_only,
        overall: overall,
        by_profile: by_profile,
        workers: worker_rows.map { |r| { id: r[:id], profile: r[:profile], summary: r[:summary] } }
      )
    end
  end

  module CLI
    module_function

    def parse_args(argv)
      opts = {
        target: nil,
        engine: "interp",
        mutated_only: false,
        own_only: false,
        sample: nil,
        seed: 42,
        top: 15,
        prelude: 1,
        max_ops: nil,
        timeout_ms: nil,
        max_alloc_mb: nil,
        max_input_size: 4096,
        raw: false,
        json: false,
        no_docker: false,
        workers: nil,
        binary: nil,
        docker_image: nil
      }

      parser = OptionParser.new do |o|
        o.banner = "Usage: #{$PROGRAM_NAME} [WORKSPACE_OR_QUEUE_DIR] [options]"
        o.on("--target NAME", "Target runtime: mruby or cruby (default: auto-detect)") { |v| opts[:target] = v }
        o.on("--engine NAME", "CRuby engine: interp, yjit, zjit (default: interp)") { |v| opts[:engine] = v }
        o.on("--workers LIST", "Comma-separated worker IDs to analyze") { |v| opts[:workers] = v.split(",").map(&:strip) }
        o.on("--mutated-only", "Exclude orig: seed inputs (measure fuzzer-generated queue entries only)") { opts[:mutated_only] = true }
        o.on("--own-only", "Exclude both orig: and sync: inputs (measure only each worker's own mutations)") { opts[:own_only] = true }
        o.on("--sample N", Integer, "Sample up to N files per worker") { |v| opts[:sample] = v }
        o.on("--seed N", Integer, "RNG seed for --sample (default: 42)") { |v| opts[:seed] = v }
        o.on("--top N", Integer, "Show top N runtime exception classes (default: 15)") { |v| opts[:top] = v }
        o.on("--prelude N", Integer, "FUZZ_MRUBY_PRELUDE (0 or 1, default: 1)") { |v| opts[:prelude] = v }
        o.on("--max-ops N", Integer, "Op budget (default: 5000 for mruby, 50000 for cruby)") { |v| opts[:max_ops] = v }
        o.on("--timeout-ms N", Integer, "CRuby ITIMER_VIRTUAL timeout in ms (default: 100)") { |v| opts[:timeout_ms] = v }
        o.on("--max-alloc-mb N", Integer, "Alloc/RLIMIT_AS cap in MiB (default: 1 for mruby, 512 for cruby)") { |v| opts[:max_alloc_mb] = v }
        o.on("--max-input-size N", Integer, "FUZZ_MAX_INPUT_SIZE (default: 4096)") { |v| opts[:max_input_size] = v }
        o.on("--raw", "Inputs have no 4-byte fuzz header (FUZZ_MRUBY_RAW=1)") { opts[:raw] = true }
        o.on("--binary PATH", "Explicit trace-capable mruby_exec or cruby_exec binary") { |v| opts[:binary] = v }
        o.on("--docker-image IMAGE", "Docker image for macOS execution (default: #{Runner::DEFAULT_IMAGE})") { |v| opts[:docker_image] = v }
        o.on("--no-docker", "Run binary directly on host even on non-Linux") { opts[:no_docker] = true }
        o.on("--json", "Emit JSON instead of text tables") { opts[:json] = true }
      end

      rest = parser.parse(argv)
      workspace = rest.first || "tmp/fuzz-mruby"
      [workspace, opts]
    end

    def run(argv = ARGV)
      workspace, opts = parse_args(argv)
      repo_root = File.expand_path("..", __dir__)
      runner = Runner.new(repo_root: repo_root, workspace: workspace, opts: opts)
      queues = runner.discover_queues
      if queues.empty?
        warn "queue_health: no queues found under #{workspace}"
        return 1
      end

      probe_bin = runner.ensure_probe_binary!
      stage_root = queues.any? { |q| q[:source] == :sqlite } ? runner.make_stage_dir : nil
      begin
        files_by_worker = {}
        all_files = []
        resolved_queues = queues.map do |q|
          if q[:source] == :sqlite
            wdir = File.join(stage_root, q[:id].gsub(/[^A-Za-z0-9_.-]/, "_"))
            entries = runner.select_sqlite_entries(q[:db_path], q[:id])
            files = runner.materialize_sqlite_entries(q[:db_path], entries, wdir)
            q = q.merge(dir: wdir)
          else
            files = runner.select_files(q[:dir])
          end
          files_by_worker[q[:id]] = files
          all_files.concat(files)
          q
        end

        all_records = runner.trace_files(probe_bin, all_files)
      ensure
        FileUtils.rm_rf(stage_root) if stage_root
      end

      by_worker_records = Hash.new { |h, k| h[k] = [] }
      resolved_queues.each do |q|
        prefix = "#{q[:dir]}/"
        exec_prefix = "/work/#{prefix.delete_prefix("#{repo_root}/")}"
        all_records.each do |rec|
          p = rec[:path]
          if p.start_with?(prefix) || p.start_with?(exec_prefix)
            by_worker_records[q[:id]] << rec
          end
        end
      end

      worker_rows = resolved_queues.map do |q|
        recs = by_worker_records[q[:id]]
        {
          id: q[:id],
          profile: q[:profile],
          records: recs,
          summary: Stats.summarize_records(recs)
        }
      end

      mode_label = if opts[:own_only]
                     "own-only (excl. orig: & sync:)"
                   elsif opts[:mutated_only]
                     "mutated-only (excl. orig:)"
                   else
                     "all queue files"
                   end

      if opts[:json]
        puts Formatter.format_json(worker_rows, top_n: opts[:top], mutated_only: opts[:mutated_only] || opts[:own_only])
      else
        puts Formatter.format_table(worker_rows, top_n: opts[:top], mode_label: mode_label, target: runner.detect_target)
      end
      0
    end
  end
end

exit(QueueHealth::CLI.run(ARGV)) if $PROGRAM_NAME == __FILE__
