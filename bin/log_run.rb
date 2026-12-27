#!/usr/bin/env ruby
# frozen_string_literal: true

# Append a structured fuzzing run record (positive or negative result) to
# `bugs/RUNS.jsonl` and regenerate the Markdown table `bugs/RUNS.md`.
#
# Usage:
#   ./bin/log_run.rb puma --note "Clean overnight run (HTTP/1.1 + MiniSSL)"
#   ./bin/log_run.rb tmp/fuzz-liquid-hybrid --note "3 bugs (see bugs/INDEX.md)"
#   ./bin/log_run.rb --rebuild-md
#
# IMPORTANT: Never include embargoed vulnerability details in `--note`.

require "json"
require "optparse"
require "rbconfig"
require "time"
require "tmpdir"

module RunLogger
  REPO_ROOT = File.expand_path("..", __dir__)
  JSONL_PATH = File.join(REPO_ROOT, "bugs", "RUNS.jsonl")
  MD_PATH = File.join(REPO_ROOT, "bugs", "RUNS.md")

  module_function

  def git_short(dir)
    return nil unless File.directory?(dir)

    out = IO.popen(["git", "-C", dir, "rev-parse", "--short=9", "HEAD"], err: File::NULL, &:read).to_s.strip
    out.empty? ? nil : out
  rescue StandardError
    nil
  end

  def resolve_workspace(arg)
    return File.expand_path(arg, REPO_ROOT) if File.directory?(File.expand_path(arg, REPO_ROOT))

    slug = arg.tr("_", "-")
    cand = File.join(REPO_ROOT, "tmp", "fuzz-#{slug}")
    return cand if File.directory?(cand)

    abort "log_run.rb: workspace not found for '#{arg}' (tried #{cand})"
  end

  def parse_fuzzer_stats(ws)
    corpus_db = File.join(ws, "corpus.db")
    if File.file?(corpus_db)
      require_relative "../report/lib/stats_ingest"
      data = RubyFuzzerReport::StatsProvider::LibAflProvider.load(ws)
      stabs = data[:fuzzers].filter_map { |f| f[:stability].to_s =~ /([\d.]+)%/ ? Regexp.last_match(1).to_f : nil }
      dur = data[:fleet_max_runtime].to_i
      execs = data[:fleet_execs].to_i
      rate = dur > 0 ? (execs.to_f / dur).round(1) : data[:fleet_speed].to_f.round(1)
      return {
        "engine" => "libafl",
        "workers" => data[:fuzzers].size,
        "duration_s" => dur,
        "execs" => execs,
        "execs_per_sec" => rate,
        "max_corpus" => data[:fleet_max_corpus].to_i,
        "unique_blobs" => data.dig(:libafl_meta, :unique_blobs).to_i,
        "min_stability" => stabs.min,
        "crashes" => data[:fleet_crashes].to_i,
        "hangs" => data[:fleet_hangs].to_i
      }
    end

    stat_files = Dir.glob(File.join(ws, "afl*", "*", "fuzzer_stats")).sort
    return nil if stat_files.empty?

    workers = 0
    execs = 0
    crashes = 0
    hangs = 0
    max_corpus = 0
    max_runtime = 0
    min_stab = nil
    sum_rate = 0.0

    stat_files.each do |path|
      kv = {}
      File.foreach(path) do |line|
        k, v = line.split(":", 2)
        kv[k.strip] = v.strip if k && v
      end
      workers += 1
      execs += kv["execs_done"].to_i
      crashes += kv["saved_crashes"].to_i
      hangs += kv["saved_hangs"].to_i
      max_corpus = [max_corpus, kv["corpus_count"].to_i].max
      max_runtime = [max_runtime, kv["run_time"].to_i].max
      sum_rate += kv["execs_per_sec"].to_f
      if kv["stability"] =~ /([\d.]+)%/
        s = Regexp.last_match(1).to_f
        min_stab = min_stab.nil? ? s : [min_stab, s].min
      end
    end

    rate = max_runtime > 0 ? (execs.to_f / max_runtime).round(1) : sum_rate.round(1)
    {
      "workers" => workers,
      "duration_s" => max_runtime,
      "execs" => execs,
      "execs_per_sec" => rate,
      "max_corpus" => max_corpus,
      "min_stability" => min_stab,
      "crashes" => crashes,
      "hangs" => hangs
    }
  end

  def percentile(sorted, p)
    return nil if sorted.empty?

    idx = ((sorted.size - 1) * p).round
    sorted[idx]
  end

  def parse_triage(ws)
    path = File.join(ws, "report", "triage", "clusters.json")
    return { "buckets" => nil, "clusters" => nil, "find_times_ms" => nil } unless File.file?(path)

    data = JSON.parse(File.read(path))
    sum = data["summary"] || {}
    times_ms = Array(data["clusters"])
               .filter_map { |c| c["first_elapsed_ms"] }
               .map(&:to_i)
               .select { |v| v >= 0 }
               .sort
    find_times = if times_ms.empty?
                   nil
                 else
                   {
                     "count" => times_ms.size,
                     "min" => times_ms.first,
                     "p50" => percentile(times_ms, 0.50),
                     "p90" => percentile(times_ms, 0.90),
                     "max" => times_ms.last,
                     "all" => times_ms
                   }
                 end
    {
      "buckets" => sum["bucket_count"],
      "clusters" => sum["cluster_count"],
      "find_times_ms" => find_times
    }
  rescue StandardError
    { "buckets" => nil, "clusters" => nil, "find_times_ms" => nil }
  end

  def parse_coverage(ws)
    path = File.join(ws, "report", "coverage", "coverage.json")
    return {} unless File.file?(path)

    data = JSON.parse(File.read(path))
    out = {}
    if (totals = data["totals"])
      out["c_lines"] = fmt_cov_hash(totals["lines"]) if totals["lines"]
      out["c_branches"] = fmt_cov_hash(totals["branches"]) if totals["branches"]
      out["c_regions"] = fmt_cov_hash(totals["regions"]) if totals["regions"]
    end
    pair0 = data["pairs"].is_a?(Array) ? data["pairs"].first : nil
    rb_tot = pair0&.dig("ruby_coverage", "totals")
    if rb_tot
      out["ruby_lines"] = fmt_cov_hash(rb_tot["lines"]) if rb_tot["lines"]
      out["ruby_branches"] = fmt_cov_hash(rb_tot["branches"]) if rb_tot["branches"]
    end
    out
  rescue StandardError
    {}
  end

  def fmt_cov_hash(h)
    { "covered" => h["covered"], "count" => h["count"], "percent" => h["percent"] }
  end

  def detect_targets(ws, versions, extra_targets)
    targets = {}
    if (rb_rev = versions.dig("ruby_parse_y", "revision"))
      targets["cruby"] = rb_rev[0, 9]
    end
    if (topo = versions["topology"]) && topo["name"]
      camp = topo["name"]
      camp_file = File.join(REPO_ROOT, "campaigns", "#{camp}.rb")
      if File.file?(camp_file)
        txt = File.read(camp_file)
        txt.scan(%r{tmp/gems/([a-zA-Z0-9._-]+)}).flatten.uniq.each do |gem_name|
          sha = git_short(File.join(REPO_ROOT, "tmp", "gems", gem_name))
          targets[gem_name] = sha if sha
        end
      end
    end
    extra_targets.each { |k, v| targets[k] = v }
    targets
  end

  def build_record(arg, note:, extra_targets:, timestamp:, c_lines_override:, ruby_lines_override:, clusters_override:)
    ws = resolve_workspace(arg)
    vpath = File.join(ws, "build", "fuzz.versions.json")
    versions = File.file?(vpath) ? JSON.parse(File.read(vpath)) : {}
    campaign = versions.dig("topology", "name") || File.basename(ws).sub(/\Afuzz-/, "").tr("-", "_")

    repo_sha = versions.dig("fuzz_repo", "git_short") || git_short(REPO_ROOT) || "unknown"
    repo_dirty = versions.dig("fuzz_repo", "git_dirty")
    stats = parse_fuzzer_stats(ws) || {}
    triage = parse_triage(ws)
    triage["clusters"] = clusters_override unless clusters_override.nil?
    cov = parse_coverage(ws)
    cov["c_lines_note"] = c_lines_override if c_lines_override
    cov["ruby_lines_note"] = ruby_lines_override if ruby_lines_override

    {
      "timestamp" => timestamp || Time.now.utc.iso8601,
      "campaign" => campaign,
      "repo_sha" => repo_dirty ? "#{repo_sha}*" : repo_sha,
      "targets" => detect_targets(ws, versions, extra_targets),
      "workers" => stats["workers"],
      "duration_s" => stats["duration_s"],
      "execs" => stats["execs"],
      "execs_per_sec" => stats["execs_per_sec"],
      "max_corpus" => stats["max_corpus"],
      "min_stability" => stats["min_stability"],
      "crashes" => stats["crashes"],
      "hangs" => stats["hangs"],
      "buckets" => triage["buckets"],
      "clusters" => triage["clusters"],
      "find_times_ms" => triage["find_times_ms"],
      "coverage" => cov,
      "notes" => note.to_s
    }
  end

  def human_execs(n)
    return "—" unless n

    if n >= 1_000_000_000
      format("%.2fB", n / 1e9)
    elsif n >= 1_000_000
      format("%.1fM", n / 1e6)
    elsif n >= 1_000
      format("%.1fk", n / 1e3)
    else
      n.to_s
    end
  end

  def human_dur(sec)
    return "—" unless sec

    if sec >= 3600
      format("%.1fh", sec / 3600.0)
    elsif sec >= 60
      format("%dm", (sec / 60.0).round)
    else
      "#{sec}s"
    end
  end

  def format_cov_cell(cov)
    parts = []
    if cov["c_lines"]
      parts << format("C %.1f%%L", cov["c_lines"]["percent"])
      parts << format("%.1f%%B", cov["c_branches"]["percent"]) if cov["c_branches"]
    elsif cov["c_lines_note"]
      parts << "C #{cov["c_lines_note"]}"
    end
    if cov["ruby_lines"]
      parts << format("Rb %.1f%%L", cov["ruby_lines"]["percent"])
      parts << format("%.1f%%B", cov["ruby_branches"]["percent"]) if cov["ruby_branches"]
    elsif cov["ruby_lines_note"]
      parts << "Rb #{cov["ruby_lines_note"]}"
    end
    parts.empty? ? "—" : parts.join(" / ")
  end

  def human_dur_ms(ms)
    return "—" unless ms

    if ms < 1000
      "#{ms}ms"
    else
      human_dur((ms / 1000.0).round)
    end
  end

  def format_find_times_cell(ft)
    return "—" unless ft.is_a?(Hash) && ft["min"]

    if ft["count"].to_i <= 1
      human_dur_ms(ft["min"])
    else
      "#{human_dur_ms(ft["min"])} / #{human_dur_ms(ft["p50"])} / #{human_dur_ms(ft["max"])}"
    end
  end

  def rebuild_markdown
    records = []
    if File.file?(JSONL_PATH)
      File.foreach(JSONL_PATH) do |line|
        s = line.strip
        records << JSON.parse(s) unless s.empty?
      end
    end

    lines = [
      "# Fuzzing Run Log (`bugs/RUNS.md`)",
      "",
      "Tracked log of completed fuzzing campaigns, including **clean negative results**.",
      "Generated from [`bugs/RUNS.jsonl`](RUNS.jsonl) via `./bin/log_run.rb`.",
      "",
      "> [!NOTE]",
      "> Never record embargoed vulnerability details here — use generic notes (e.g. `1 private finding`) until upstream publishes.",
      "",
      "| Date (UTC) | Campaign | Repo SHA | Targets | Duration | Execs (Rate) | Corpus | Coverage | Crashes / Hangs | Clusters | Find Times (min/p50/max) | Notes |",
      "| --- | --- | --- | --- | ---: | ---: | ---: | --- | ---: | ---: | ---: | --- |"
    ]

    records.reverse_each do |r|
      date = r["timestamp"].to_s[0, 10]
      targets = (r["targets"] || {}).map { |k, v| "`#{k}@#{v}`" }.join(", ")
      targets = "—" if targets.empty?
      rate = r["execs_per_sec"] ? " (#{human_execs(r["execs_per_sec"].to_i)}/s)" : ""
      exec_str = r["execs"] ? "#{human_execs(r["execs"])}#{rate}" : "—"
      corpus = r["max_corpus"] ? r["max_corpus"].to_s : "—"
      ch = if r["crashes"].nil? && r["hangs"].nil?
             "—"
           else
             "#{r["crashes"] || 0} / #{r["hangs"] || 0}"
           end
      clusters = r["clusters"].nil? ? "—" : r["clusters"].to_s
      find_times = format_find_times_cell(r["find_times_ms"])
      note = r["notes"].to_s.gsub("|", "\\|")
      lines << "| #{date} | `#{r["campaign"]}` | `#{r["repo_sha"]}` | #{targets} | #{human_dur(r["duration_s"])} | #{exec_str} | #{corpus} | #{format_cov_cell(r["coverage"] || {})} | #{ch} | #{clusters} | #{find_times} | #{note} |"
    end

    File.write(MD_PATH, "#{lines.join("\n")}\n")
    puts "Updated #{MD_PATH} (#{records.size} run(s))"
  end

  def main(argv)
    opts = { note: "", extra_targets: {}, timestamp: nil, rebuild_md: false, c_lines: nil, ruby_lines: nil, clusters: nil, run_id: nil }
    parser = OptionParser.new do |o|
      o.banner = "Usage: #{$PROGRAM_NAME} <campaign|workspace> [options]\n       #{$PROGRAM_NAME} --run-id ID [options]"
      o.on("--run-id ID", "Pull artifacts from a hermetic run volume into a temp dir and log it") { |v| opts[:run_id] = v }
      o.on("--note TEXT", "Result summary / notes (no embargoed details!)") { |v| opts[:note] = v }
      o.on("--target K=V", "Override or add target SHA (repeatable)") do |v|
        k, val = v.split("=", 2)
        opts[:extra_targets][k] = val if k && val
      end
      o.on("--timestamp ISO", "Override UTC timestamp (ISO-8601)") { |v| opts[:timestamp] = v }
      o.on("--c-cov TEXT", "Override C coverage note (e.g. '78.6%L')") { |v| opts[:c_lines] = v }
      o.on("--ruby-cov TEXT", "Override Ruby coverage note (e.g. '92.0%L')") { |v| opts[:ruby_lines] = v }
      o.on("--clusters N", Integer, "Override final cluster count") { |v| opts[:clusters] = v }
      o.on("--rebuild-md", "Regenerate bugs/RUNS.md from bugs/RUNS.jsonl without appending") { opts[:rebuild_md] = true }
    end
    parser.parse!(argv)

    if opts[:rebuild_md]
      rebuild_markdown
      return
    end

    if opts[:run_id]
      Dir.mktmpdir("log-run-") do |tmp_dir|
        pull_ok = system(RbConfig.ruby, File.join(REPO_ROOT, "bin", "campaign.rb"), "pull", "--run-id", opts[:run_id], "--out-dir", tmp_dir)
        abort "Failed to pull hermetic run '#{opts[:run_id]}'" unless pull_ok

        meta_path = File.join(tmp_dir, "run.meta.json")
        meta = File.file?(meta_path) ? JSON.parse(File.read(meta_path)) : {}
        ws_rel = meta["workspace_rel"].to_s.strip
        pulled_ws = ws_rel.empty? ? Dir.glob(File.join(tmp_dir, "tmp", "fuzz*")).first : File.join(tmp_dir, ws_rel)
        abort "Could not locate pulled workspace inside #{tmp_dir}" unless pulled_ws && File.directory?(pulled_ws)

        rec = build_record(
          pulled_ws,
          note: opts[:note],
          extra_targets: opts[:extra_targets],
          timestamp: opts[:timestamp],
          c_lines_override: opts[:c_lines],
          ruby_lines_override: opts[:ruby_lines],
          clusters_override: opts[:clusters]
        )
        rec["campaign"] = meta["campaign"] if meta["campaign"] && !meta["campaign"].to_s.empty?
        rec["run_id"] = opts[:run_id]
        File.open(JSONL_PATH, "a") { |f| f.puts(JSON.generate(rec)) }
        puts "Appended #{rec["campaign"]} (#{human_execs(rec["execs"])} execs) [run_id=#{opts[:run_id]}] to #{JSONL_PATH}"
        rebuild_markdown
      end
      return
    end

    target = argv.shift
    abort parser.to_s unless target

    rec = build_record(
      target,
      note: opts[:note],
      extra_targets: opts[:extra_targets],
      timestamp: opts[:timestamp],
      c_lines_override: opts[:c_lines],
      ruby_lines_override: opts[:ruby_lines],
      clusters_override: opts[:clusters]
    )
    File.open(JSONL_PATH, "a") { |f| f.puts(JSON.generate(rec)) }
    puts "Appended #{rec["campaign"]} (#{human_execs(rec["execs"])} execs) to #{JSONL_PATH}"
    rebuild_markdown
  end
end

RunLogger.main(ARGV) if $PROGRAM_NAME == __FILE__
