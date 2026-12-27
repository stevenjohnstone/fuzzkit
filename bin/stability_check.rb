#!/usr/bin/env ruby
# frozen_string_literal: true

# Diagnoses stability drops by replaying corpus inputs multiple times
# inside a single `afl-showmap -i` forkserver (matching real afl-fuzz
# calibration with identical ASLR/pre-fork state) and attributing noisy edge
# IDs back to C/Rust functions via LTO `<fuzzer>.edge_ids.txt` when available.
# Supports both SQLite `corpus.db` (LibAFL) and AFL++ `afl/*/queue` directories.
#
# Usage:
#   ./bin/stability_check.rb WORKSPACE --worker ID [options] [FILE ...]
#   ./bin/stability_check.rb tmp/fuzz-cruby --worker arm32 --orig-only
#   ./bin/stability_check.rb tmp/fuzz-cruby --worker yjit-1 --auto-drops
#   ./bin/stability_check.rb tmp/fuzz-cruby --worker main --window 4390..4415
#   ./bin/stability_check.rb tmp/fuzz-cruby --worker interp-1 --sample 200 --runs 3

require "fileutils"
require "json"
require "open3"
require "optparse"
require "tmpdir"

module StabilityCheck
  DEFAULT_IMAGE = ENV.fetch("FUZZ_DOCKER_IMAGE", "ruby-fuzzer")
  CROSS_ARCH = {
    "arm32" => { qemu: "/usr/bin/qemu-arm", sysroot: "/usr/arm-linux-gnueabihf" },
    "ppc" => { qemu: "/usr/bin/qemu-ppc", sysroot: "/usr/powerpc-linux-gnu" }
  }.freeze

  module_function

  def load_topology(workspace)
    candidates = [
      File.join(workspace, "build", "topology.resolved.json"),
      File.join(workspace, "snapshot", "topology.resolved.json")
    ]
    path = candidates.find { |p| File.exist?(p) }
    raise "No topology.resolved.json found under #{workspace}" unless path

    JSON.parse(File.read(path))
  end

  def resolve_worker(topo, workspace, worker_id, require_binary: true)
    workers = Array(topo["workers"])
    wspec = workers.find { |w| w["id"].to_s == worker_id.to_s }
    raise "Worker '#{worker_id}' not found in topology (available: #{workers.map { |w| w['id'] }.join(', ')})" unless wspec

    fuzzer_id = wspec.fetch("fuzzer").to_s
    fspec = topo.fetch("fuzzers").fetch(fuzzer_id)
    bin_path = File.join(workspace, "bin", fuzzer_id)
    raise "Fuzzer binary not found: #{bin_path}" if require_binary && !File.executable?(bin_path)

    sg_id = wspec["sync_group"].to_s
    sg_dir = topo.dig("sync_groups", sg_id, "dir") || "afl"
    queue_dir = File.join(workspace, sg_dir, worker_id, "queue")

    edge_ids_path = File.join(workspace, "build", "#{fuzzer_id}.edge_ids.txt")
    edge_ids_path = nil unless File.exist?(edge_ids_path)

    ruby_edge_map_path = File.join(workspace, "build", "edge_map_#{fuzzer_id}.json")
    ruby_edge_map_path = nil unless File.exist?(ruby_edge_map_path)

    arch = fspec["arch"].to_s
    arch_cfg = CROSS_ARCH[arch]

    env = {}
    (wspec["env"] || {}).each { |k, v| env[k.to_s] = v.to_s }
    env["AFL_IGNORE_TIMEOUTS"] ||= "1"
    env["UBSAN_OPTIONS"] ||= "abort_on_error=1:symbolize=0"

    target_cmd = if arch_cfg
                   env["AFL_SKIP_BIN_CHECK"] = "1"
                   env["__AFL_DEFER_FORKSRV"] = "1"
                   [arch_cfg[:qemu], "-L", arch_cfg[:sysroot], bin_path]
                 else
                   [bin_path]
                 end

    {
      worker_id: worker_id,
      fuzzer_id: fuzzer_id,
      sync_group: sg_id.empty? ? nil : sg_id,
      shape: fspec["shape"].to_s,
      arch: arch.empty? ? nil : arch,
      bin_path: bin_path,
      target_cmd: target_cmd,
      queue_dir: queue_dir,
      edge_ids_path: edge_ids_path,
      ruby_edge_map_path: ruby_edge_map_path,
      env: env
    }
  end

  def detect_map_size(worker)
    return nil unless worker[:arch]

    out, = Open3.capture2({ "AFL_DUMP_MAP_SIZE" => "1" }, *worker[:target_cmd])
    size = out.strip
    size.match?(/\A\d+\z/) ? size : nil
  end

  def detect_ruby_edge_base(worker)
    return nil unless worker[:ruby_edge_map_path]

    env_base = worker.dig(:env, "FUZZ_RUBY_EDGE_BASE").to_s
    return env_base.to_i if env_base.match?(/\A\d+\z/) && env_base.to_i > 0

    out, status = Open3.capture2(worker[:env].merge("FUZZ_RUBY_DUMP_EDGE_BASE" => "1"), *worker[:target_cmd])
    line = out.lines.last.to_s.strip
    status.success? && line.match?(/\A\d+\z/) ? line.to_i : nil
  rescue StandardError
    nil
  end

  def load_ruby_edge_map(path, base, needed_ids)
    return {} unless path && base && File.exist?(path) && !needed_ids.empty?

    want = needed_ids.each_with_object({}) { |id, h| h[id] = true }
    doc = JSON.parse(File.read(path))
    map = {}
    Array(doc["edges"]).each do |e|
      eid = base + e["id"].to_i
      next unless want[eid]

      map[eid] = "#{e['file']}:#{e['line']} (#{e['kind']})"
    end
    map
  rescue StandardError
    {}
  end

  def load_edge_ids(path, needed_ids)
    return {} unless path && File.exist?(path) && !needed_ids.empty?

    want = needed_ids.each_with_object({}) { |id, h| h[id] = true }
    map = {}
    File.foreach(path) do |line|
      next unless line =~ /Function=(\S+)\s+edgeID=(\d+)/

      eid = Regexp.last_match(2).to_i
      map[eid] = Regexp.last_match(1) if want[eid]
    end
    map
  end

  def find_drop_windows(workspace, worker_id, count: 3, pad_sec: 10)
    metrics_path = File.join(workspace, "report", "live_metrics.jsonl")
    return [nil, []] unless File.exist?(metrics_path)

    run_id = nil
    pts = []
    File.foreach(metrics_path) do |line|
      rec = JSON.parse(line)
      run_id ||= rec["run_id"].to_i if rec["run_id"]
      next unless rec["w"].to_s == worker_id.to_s && rec["stability"]

      pts << [rec["t"].to_f, rec["stability"].to_f]
    rescue JSON::ParserError
      next
    end
    return [run_id, []] if pts.size < 2 || run_id.nil?

    drops = []
    pts.each_cons(2) do |(t1, s1), (t2, s2)|
      delta = s2 - s1
      drops << { delta: delta, t1: t1, t2: t2, s1: s1, s2: s2 } if delta < 0
    end
    top = drops.sort_by { |d| d[:delta] }.first(count)
    windows = top.map do |d|
      d.merge(mtime_range: (run_id + d[:t1].to_i - pad_sec)..(run_id + d[:t2].to_i + pad_sec))
    end
    [run_id, windows]
  end

  def read_run_id(workspace)
    metrics_path = File.join(workspace, "report", "live_metrics.jsonl")
    return nil unless File.exist?(metrics_path)

    first = File.open(metrics_path, &:gets)
    return nil unless first

    JSON.parse(first)["run_id"]&.to_i
  rescue JSON::ParserError
    nil
  end

  def corpus_db_for(workspace)
    path = File.join(workspace, "corpus.db")
    File.file?(path) ? path : nil
  end

  SQLITE_LIST_PY = <<~PY
    import json, sqlite3, sys
    db_path = sys.argv[1]
    worker_id = sys.argv[2]
    sync_group = sys.argv[3]
    explicit_group = sys.argv[4] == "1"

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row

    def query_where(clause, params):
        where_sql = f"WHERE {clause}" if clause else ""
        sql = f"""
            SELECT MIN(e.id) AS id,
                   lower(hex(b.sha256)) AS sha256_hex,
                   MIN(e.worker) AS worker,
                   MIN(e.sync_group) AS sync_group,
                   MIN(e.parent_id) AS parent_id,
                   MIN(e.created_at) AS created_at,
                   b.len AS len
            FROM blobs b
            JOIN entries e ON e.sha256 = b.sha256
            {where_sql}
            GROUP BY b.sha256
            ORDER BY MIN(e.id) ASC
        """
        return [dict(r) for r in conn.execute(sql, params)]

    rows = []
    if explicit_group and sync_group:
        rows = query_where("e.sync_group = ?", (sync_group,))
    else:
        if worker_id:
            rows = query_where("e.worker = ?", (worker_id,))
        if not rows and sync_group:
            rows = query_where("e.sync_group = ?", (sync_group,))
        if not rows:
            rows = query_where("", ())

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

  SQLITE_STABILITY_PY = <<~PY
    import base64, json, sqlite3, sys

    db_path = sys.argv[1]
    opts = json.load(sys.stdin)
    worker_id = opts.get("worker_id") or ""
    sync_group = opts.get("sync_group") or ""
    explicit_group = bool(opts.get("explicit_group"))
    orig_only = bool(opts.get("orig_only"))
    mutated_only = bool(opts.get("mutated_only"))
    time_ranges = opts.get("time_ranges") or []
    sample = int(opts.get("sample") or 0)
    min_diff = max(1, int(opts.get("min_diff") or 1))

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row

    def count_scope(clause, params):
        where_sql = f"WHERE {clause}" if clause else ""
        sql = f"SELECT COUNT(*) FROM entries e {where_sql}"
        return conn.execute(sql, params).fetchone()[0]

    clauses = []
    all_params = []
    if explicit_group and sync_group:
        clauses.append("e.sync_group = ?")
        all_params.append(sync_group)
    else:
        if worker_id and count_scope("e.worker = ?", (worker_id,)) > 0:
            clauses.append("e.worker = ?")
            all_params.append(worker_id)
        elif sync_group and count_scope("e.sync_group = ?", (sync_group,)) > 0:
            clauses.append("e.sync_group = ?")
            all_params.append(sync_group)

    if orig_only:
        clauses.append("e.parent_id IS NULL")
    elif mutated_only:
        clauses.append("e.parent_id IS NOT NULL")

    if time_ranges:
        range_parts = []
        for start_ts, end_ts in time_ranges:
            range_parts.append("(e.created_at BETWEEN ? AND ?)")
            all_params.extend([int(start_ts), int(end_ts)])
        clauses.append("(" + " OR ".join(range_parts) + ")")

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""

    stats_sql = f"""
        SELECT COUNT(*) AS total_entries,
               SUM(CASE WHEN (e.trace_hash IS NOT NULL OR e.unstable_edges > 0) THEN 1 ELSE 0 END) AS calibrated_entries,
               SUM(CASE WHEN e.quarantined = 1 THEN 1 ELSE 0 END) AS quarantined_entries,
               SUM(CASE WHEN e.unstable_edges >= ? THEN 1 ELSE 0 END) AS total_noisy_entries
        FROM entries e
        {where_sql}
    """
    stats = conn.execute(stats_sql, [min_diff] + all_params).fetchone()
    total_entries = int(stats["total_entries"] or 0)
    calibrated_entries = int(stats["calibrated_entries"] or 0)
    quarantined_entries = int(stats["quarantined_entries"] or 0)
    total_noisy_entries = int(stats["total_noisy_entries"] or 0)

    if calibrated_entries == 0:
        conn.close()
        print(json.dumps({
            "total_entries": total_entries,
            "calibrated_entries": 0,
            "quarantined_entries": quarantined_entries,
            "total_noisy_entries": 0,
            "noisy_rows": [],
        }))
        sys.exit(0)

    limit_sql = "LIMIT ?" if sample > 0 else ""
    noisy_where = "WHERE " + " AND ".join(clauses + ["e.unstable_edges >= ?"])
    noisy_params = all_params + [min_diff] + ([sample] if sample > 0 else [])

    noisy_sql = f"""
        SELECT e.id AS id,
               lower(hex(b.sha256)) AS sha256_hex,
               e.worker AS worker,
               e.sync_group AS sync_group,
               e.parent_id AS parent_id,
               e.created_at AS created_at,
               b.len AS len,
               substr(b.data, 1, 256) AS data_prefix,
               e.bitmap_cnt AS bitmap_cnt,
               e.trace_hash AS trace_hash,
               e.unstable_edges AS unstable_edges,
               e.unstable_edge_ids AS unstable_edge_ids,
               e.quarantined AS quarantined
        FROM entries e
        JOIN blobs b ON b.sha256 = e.sha256
        {noisy_where}
        ORDER BY e.unstable_edges DESC, e.id ASC
        {limit_sql}
    """

    noisy_rows = []
    for r in conn.execute(noisy_sql, noisy_params):
        prefix = r["data_prefix"] or b""
        if isinstance(prefix, str):
            prefix = prefix.encode("utf-8", errors="replace")
        noisy_rows.append({
            "id": r["id"],
            "sha256_hex": r["sha256_hex"],
            "worker": r["worker"],
            "sync_group": r["sync_group"],
            "parent_id": r["parent_id"],
            "created_at": r["created_at"],
            "len": r["len"],
            "data_prefix_b64": base64.b64encode(prefix).decode("ascii"),
            "bitmap_cnt": r["bitmap_cnt"],
            "trace_hash": r["trace_hash"],
            "unstable_edges": r["unstable_edges"],
            "unstable_edge_ids": r["unstable_edge_ids"],
            "quarantined": r["quarantined"],
        })

    conn.close()
    print(json.dumps({
        "total_entries": total_entries,
        "calibrated_entries": calibrated_entries,
        "quarantined_entries": quarantined_entries,
        "total_noisy_entries": total_noisy_entries,
        "noisy_rows": noisy_rows,
    }))
  PY

  def query_sqlite_stability(db_path, opts_hash)
    out, err, status = Open3.capture3(
      "python3", "-c", SQLITE_STABILITY_PY,
      db_path,
      stdin_data: JSON.generate(opts_hash)
    )
    raise "Failed to query SQLite stability #{db_path}: #{err.strip}" unless status.success?

    JSON.parse(out)
  end

  def parse_unstable_edge_ids(raw)
    return [] if raw.nil? || raw.to_s.strip.empty?

    parsed = JSON.parse(raw.to_s)
    return [] unless parsed.is_a?(Array)

    parsed.map(&:to_i).uniq.sort
  rescue JSON::ParserError
    []
  end

  def run_check_from_sqlite(db_path, worker, workspace, opts)
    explicit_group = !opts[:sync_group].to_s.empty?
    sync_group = explicit_group ? opts[:sync_group].to_s : worker[:sync_group].to_s

    drops_info = []
    time_ranges = []
    if opts[:auto_drops]
      _, windows = find_drop_windows(workspace, worker[:worker_id], count: opts[:auto_drops])
      drops_info = windows
      time_ranges = windows.map { |w| [w[:mtime_range].begin, w[:mtime_range].end] }
    elsif opts[:window]
      run_id = read_run_id(workspace)
      raise "Cannot resolve --window without #{workspace}/report/live_metrics.jsonl" unless run_id

      t_start, t_end = opts[:window]
      time_ranges = [[run_id + t_start, run_id + t_end]]
    end

    payload = query_sqlite_stability(
      db_path,
      {
        "worker_id" => worker[:worker_id],
        "sync_group" => sync_group,
        "explicit_group" => explicit_group,
        "orig_only" => !!opts[:orig_only],
        "mutated_only" => !!opts[:mutated_only],
        "time_ranges" => time_ranges,
        "sample" => opts[:sample].to_i,
        "min_diff" => [opts[:min_diff].to_i, 1].max
      }
    )

    return [nil, drops_info] unless payload["calibrated_entries"].to_i > 0

    all_noisy_edges = Hash.new(0)
    noisy_inputs = payload["noisy_rows"].map do |row|
      edge_ids = parse_unstable_edge_ids(row["unstable_edge_ids"])
      edge_ids.each { |e| all_noisy_edges[e] += 1 }

      safe_worker = row["worker"].to_s.gsub(/[^A-Za-z0-9_.-]/, "_")
      basename = format("id:%06d,w:%s,sha:%s", row["id"].to_i, safe_worker, row["sha256_hex"].to_s[0, 16])
      raw_prefix = row["data_prefix_b64"] ? row["data_prefix_b64"].unpack1("m0") : "".b
      body = strip_fuzz_header(raw_prefix).force_encoding(Encoding::UTF_8).scrub("?")

      {
        id: row["id"].to_i,
        sha256: row["sha256_hex"],
        worker: row["worker"],
        sync_group: row["sync_group"],
        basename: basename,
        bytes: row["len"].to_i,
        edges_run0: row["bitmap_cnt"],
        diff_count: row["unstable_edges"].to_i,
        diff_edges: edge_ids,
        trace_hash: row["trace_hash"],
        quarantined: row["quarantined"].to_i == 1,
        preview: body.inspect[0, 180]
      }
    end

    edge_map = load_edge_ids(worker[:edge_ids_path], all_noisy_edges.keys)
    env_ruby_base = worker.dig(:env, "FUZZ_RUBY_EDGE_BASE").to_s
    ruby_base = env_ruby_base.match?(/\A\d+\z/) && env_ruby_base.to_i > 0 ? env_ruby_base.to_i : nil
    ruby_edge_map = load_ruby_edge_map(worker[:ruby_edge_map_path], ruby_base, all_noisy_edges.keys)
    edge_map.merge!(ruby_edge_map)

    fn_counts = Hash.new { |h, k| h[k] = { edges: 0, input_hits: 0 } }
    all_noisy_edges.each do |edge, hits|
      fn = edge_map[edge] || "edge_#{edge}"
      fn_counts[fn][:edges] += 1
      fn_counts[fn][:input_hits] += hits
    end

    noisy_inputs.each do |item|
      fns = item[:diff_edges].map { |e| edge_map[e] || "edge_#{e}" }.tally.sort_by { |_, c| -c }
      item[:top_functions] = fns.first(6).map { |fn, c| { function: fn, edges: c } }
    end
    noisy_inputs.sort_by! { |x| [-x[:diff_count], x[:id]] }

    result = {
      source: "corpus.db",
      cached_calibration: true,
      worker: worker[:worker_id],
      fuzzer: worker[:fuzzer_id],
      arch: worker[:arch] || "host",
      edge_ids_loaded: !worker[:edge_ids_path].nil? || !ruby_base.nil?,
      total_inputs: payload["total_entries"].to_i,
      calibrated_inputs: payload["calibrated_entries"].to_i,
      tested_inputs: payload["calibrated_entries"].to_i,
      quarantined_count: payload["quarantined_entries"].to_i,
      noisy_input_count: noisy_inputs.size,
      total_noisy_inputs: payload["total_noisy_entries"].to_i,
      unique_noisy_edges: all_noisy_edges.size,
      top_functions: fn_counts.sort_by { |_, v| [-v[:input_hits], -v[:edges]] }.map { |fn, v|
        { function: fn, unique_edges: v[:edges], input_hits: v[:input_hits] }
      },
      noisy_inputs: noisy_inputs
    }

    [result, drops_info]
  end

  def query_sqlite_entries(db_path, worker_id:, sync_group: nil, explicit_group: false)
    out, err, status = Open3.capture3(
      "python3", "-c", SQLITE_LIST_PY,
      db_path, worker_id.to_s, sync_group.to_s, explicit_group ? "1" : "0"
    )
    raise "Failed to query SQLite corpus #{db_path}: #{err.strip}" unless status.success?

    JSON.parse(out)
  end

  def materialize_sqlite_entries(db_path, rows, out_dir)
    return [] if rows.empty?

    plan = rows.map do |r|
      safe_worker = r["worker"].to_s.gsub(/[^A-Za-z0-9_.-]/, "_")
      {
        "sha256_hex" => r["sha256_hex"],
        "filename" => format("id:%06d,w:%s,sha:%s", r["id"].to_i, safe_worker, r["sha256_hex"].to_s[0, 16])
      }
    end
    out, err, status = Open3.capture3(
      "python3", "-c", SQLITE_MATERIALIZE_PY,
      db_path, out_dir,
      stdin_data: JSON.generate(plan)
    )
    raise "Failed to materialize SQLite corpus #{db_path}: #{err.strip}" unless status.success?

    JSON.parse(out)
  end

  def select_inputs_from_sqlite(db_path, worker, workspace, opts, materialize_dir: nil)
    explicit_group = !opts[:sync_group].to_s.empty?
    sync_group = explicit_group ? opts[:sync_group].to_s : worker[:sync_group].to_s
    rows = query_sqlite_entries(
      db_path,
      worker_id: worker[:worker_id],
      sync_group: sync_group,
      explicit_group: explicit_group
    )
    drops_info = []

    if opts[:orig_only]
      rows = rows.select { |r| r["parent_id"].nil? }
    elsif opts[:mutated_only]
      rows = rows.reject { |r| r["parent_id"].nil? }
    end

    if opts[:auto_drops]
      _, windows = find_drop_windows(workspace, worker[:worker_id], count: opts[:auto_drops])
      drops_info = windows
      unless windows.empty?
        rows = rows.select do |r|
          ts = r["created_at"].to_i
          windows.any? { |w| w[:mtime_range].include?(ts) }
        end
      end
    elsif opts[:window]
      run_id = read_run_id(workspace)
      raise "Cannot resolve --window without #{workspace}/report/live_metrics.jsonl" unless run_id

      t_start, t_end = opts[:window]
      range = (run_id + t_start)..(run_id + t_end)
      rows = rows.select { |r| range.include?(r["created_at"].to_i) }
    end

    if opts[:sample] && opts[:sample] > 0 && rows.size > opts[:sample]
      step = rows.size.to_f / opts[:sample]
      rows = Array.new(opts[:sample]) { |i| rows[(i * step).to_i] }
    end

    out_dir = materialize_dir || Dir.mktmpdir("stability_sqlite_")
    files = materialize_sqlite_entries(db_path, rows, out_dir)
    [files, drops_info]
  end

  def select_inputs(worker, workspace, opts, explicit_files, materialize_dir: nil)
    unless explicit_files.empty?
      files = explicit_files.map { |f| File.expand_path(f) }
      missing = files.reject { |f| File.file?(f) }
      raise "Input file(s) not found: #{missing.join(', ')}" unless missing.empty?

      return [files, []]
    end

    qdir = worker[:queue_dir]
    qdir_files = if Dir.exist?(qdir)
                   Dir.children(qdir).reject { |f| f.start_with?(".") }.sort.map { |f| File.join(qdir, f) }
                 else
                   []
                 end

    if qdir_files.empty? && (db_path = corpus_db_for(workspace))
      return select_inputs_from_sqlite(db_path, worker, workspace, opts, materialize_dir: materialize_dir)
    end

    raise "Queue directory not found: #{qdir}" unless Dir.exist?(qdir)

    all = qdir_files
    drops_info = []

    if opts[:orig_only]
      all = all.select { |p| File.basename(p).include?("orig:") }
    elsif opts[:mutated_only]
      all = all.reject { |p| File.basename(p).include?("orig:") }
    end

    if opts[:auto_drops]
      _, windows = find_drop_windows(workspace, worker[:worker_id], count: opts[:auto_drops])
      drops_info = windows
      unless windows.empty?
        all = all.select do |p|
          mt = File.mtime(p).to_i
          windows.any? { |w| w[:mtime_range].include?(mt) }
        end
      end
    elsif opts[:window]
      run_id = read_run_id(workspace)
      raise "Cannot resolve --window without #{workspace}/report/live_metrics.jsonl" unless run_id

      t_start, t_end = opts[:window]
      range = (run_id + t_start)..(run_id + t_end)
      all = all.select { |p| range.include?(File.mtime(p).to_i) }
    end

    if opts[:sample] && opts[:sample] > 0 && all.size > opts[:sample]
      step = all.size.to_f / opts[:sample]
      all = Array.new(opts[:sample]) { |i| all[(i * step).to_i] }
    end

    [all, drops_info]
  end

  def parse_map(path)
    return nil unless File.exist?(path)

    File.readlines(path).each_with_object({}) do |line, h|
      k, v = line.split(":", 2)
      h[k.to_i] = v.to_i if v
    end
  end

  def strip_fuzz_header(raw)
    if raw.bytesize >= 4 && raw.getbyte(0) == 0x00 && (raw.getbyte(1) == 0x00 || raw.getbyte(1) == 0x20)
      raw.byteslice(4..) || "".b
    else
      raw
    end
  end

  def run_check(worker, files, runs:, timeout_ms:, batch_size:, min_diff:)
    env = worker[:env].dup
    if (ms = detect_map_size(worker))
      env["AFL_MAP_SIZE"] = ms
    end

    noisy_inputs = []
    all_noisy_edges = Hash.new(0)
    missing_maps = 0
    total_elapsed = 0.0

    files.each_slice(batch_size) do |batch|
      Dir.mktmpdir("stability_check_") do |tmp|
        in_dir = File.join(tmp, "in")
        out_dir = File.join(tmp, "out")
        FileUtils.mkdir_p([in_dir, out_dir])

        batch.each_with_index do |path, idx|
          runs.times do |r|
            FileUtils.cp(path, File.join(in_dir, format("r%d_%05d", r, idx)))
          end
        end

        t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        Open3.capture2e(
          env,
          "afl-showmap", "-q", "-t", timeout_ms.to_s, "-m", "none",
          "-i", in_dir, "-o", out_dir, "--", *worker[:target_cmd]
        )
        total_elapsed += Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0

        batch.each_with_index do |path, idx|
          maps = Array.new(runs) { |r| parse_map(File.join(out_dir, format("r%d_%05d", r, idx))) }.compact
          if maps.size < 2
            missing_maps += 1
            next
          end

          base = maps.first
          diff_edges = {}
          maps[1..].each do |m|
            (base.keys | m.keys).each do |edge|
              diff_edges[edge] = true if base[edge] != m[edge]
            end
          end

          next if diff_edges.size < min_diff

          diff_list = diff_edges.keys.sort
          diff_list.each { |e| all_noisy_edges[e] += 1 }
          raw = File.binread(path)
          body = strip_fuzz_header(raw).force_encoding(Encoding::UTF_8).scrub("?")
          noisy_inputs << {
            file: path,
            basename: File.basename(path),
            bytes: raw.bytesize,
            edges_run0: base.size,
            diff_count: diff_list.size,
            diff_edges: diff_list,
            preview: body.inspect[0, 180]
          }
        end
      end
    end

    edge_map = load_edge_ids(worker[:edge_ids_path], all_noisy_edges.keys)
    ruby_base = detect_ruby_edge_base(worker)
    ruby_edge_map = load_ruby_edge_map(worker[:ruby_edge_map_path], ruby_base, all_noisy_edges.keys)
    edge_map.merge!(ruby_edge_map)
    fn_counts = Hash.new { |h, k| h[k] = { edges: 0, input_hits: 0 } }
    all_noisy_edges.each do |edge, hits|
      fn = edge_map[edge] || "edge_#{edge}"
      fn_counts[fn][:edges] += 1
      fn_counts[fn][:input_hits] += hits
    end

    noisy_inputs.each do |item|
      fns = item[:diff_edges].map { |e| edge_map[e] || "edge_#{e}" }.tally.sort_by { |_, c| -c }
      item[:top_functions] = fns.first(6).map { |fn, c| { function: fn, edges: c } }
    end
    noisy_inputs.sort_by! { |x| -x[:diff_count] }

    {
      worker: worker[:worker_id],
      fuzzer: worker[:fuzzer_id],
      arch: worker[:arch] || "host",
      edge_ids_loaded: !worker[:edge_ids_path].nil? || !ruby_base.nil?,
      tested_inputs: files.size,
      runs_per_input: runs,
      timeout_ms: timeout_ms,
      elapsed_sec: total_elapsed.round(2),
      missing_or_timed_out: missing_maps,
      noisy_input_count: noisy_inputs.size,
      unique_noisy_edges: all_noisy_edges.size,
      top_functions: fn_counts.sort_by { |_, v| [-v[:input_hits], -v[:edges]] }.map { |fn, v|
        { function: fn, unique_edges: v[:edges], input_hits: v[:input_hits] }
      },
      noisy_inputs: noisy_inputs
    }
  end

  def print_report(result, drops_info, top_n:)
    puts "Stability Check: worker=#{result[:worker]} fuzzer=#{result[:fuzzer]} arch=#{result[:arch]}"
    if result[:source] == "corpus.db"
      puts "  source=corpus.db (cached calibration, use --recheck to re-execute)"
      puts "  calibrated=#{result[:calibrated_inputs]} / #{result[:total_inputs]} " \
           "| noisy_inputs=#{result[:noisy_input_count]} " \
           "| quarantined=#{result[:quarantined_count]} " \
           "| unique_noisy_edges=#{result[:unique_noisy_edges]} " \
           "| lto_edge_ids=#{result[:edge_ids_loaded] ? 'yes' : 'no'}"
    else
      puts "  tested=#{result[:tested_inputs]} inputs x #{result[:runs_per_input]} runs " \
           "(timeout=#{result[:timeout_ms]}ms, elapsed=#{result[:elapsed_sec]}s, " \
           "lto_edge_ids=#{result[:edge_ids_loaded] ? 'yes' : 'no'})"
    end
    unless drops_info.empty?
      puts "  auto-drop windows from live_metrics.jsonl:"
      drops_info.each do |d|
        puts format("    t=%.0fs->%.0fs: %.2f%% -> %.2f%% (%.2f%%)", d[:t1], d[:t2], d[:s1], d[:s2], d[:delta])
      end
    end
    unless result[:source] == "corpus.db"
      puts "  noisy_inputs=#{result[:noisy_input_count]} / #{result[:tested_inputs]} " \
           "| unique_noisy_edges=#{result[:unique_noisy_edges]} " \
           "| timeouts/missing=#{result[:missing_or_timed_out]}"
    end

    if result[:noisy_inputs].empty?
      puts "\nNo non-deterministic inputs detected."
      return
    end

    puts "\nTop noisy functions (across all noisy inputs):"
    result[:top_functions].first(top_n).each do |row|
      puts format("  %-48s unique_edges=%4d  hits=%5d", row[:function], row[:unique_edges], row[:input_hits])
    end

    puts "\nTop noisy inputs:"
    result[:noisy_inputs].first(top_n).each do |item|
      fns = item[:top_functions].map { |f| "#{f[:function]}(#{f[:edges]})" }.join(", ")
      base_str = item[:edges_run0] ? " (base=#{item[:edges_run0]})" : ""
      tags = []
      tags << "[quarantined]" if item[:quarantined]
      tags << format("trace_hash=0x%x", item[:trace_hash] & 0xffffffffffffffff) unless item[:trace_hash].nil?
      tag_str = tags.empty? ? "" : " #{tags.join(' ')}"
      puts "  diff=#{item[:diff_count]}#{base_str} #{item[:basename]} (#{item[:bytes]}B)#{tag_str}"
      puts "    code: #{item[:preview]}"
      puts "    fns:  #{fns}" unless fns.empty?
    end
  end

  def run(argv)
    opts = {
      worker: nil,
      sync_group: nil,
      orig_only: false,
      mutated_only: false,
      auto_drops: nil,
      window: nil,
      sample: 200,
      runs: 2,
      timeout_ms: nil,
      batch_size: 150,
      min_diff: 1,
      top: 15,
      json: false,
      recheck: false,
      no_docker: false,
      docker_image: ENV.fetch("FUZZ_DOCKER_IMAGE", DEFAULT_IMAGE)
    }

    parser = OptionParser.new do |o|
      o.banner = "Usage: #{$PROGRAM_NAME} WORKSPACE --worker ID [options] [FILE ...]"
      o.on("-w", "--worker ID", "Worker ID from topology.resolved.json (required)") { |v| opts[:worker] = v }
      o.on("--sync-group ID", "Filter SQLite corpus.db entries by sync_group instead of worker") { |v| opts[:sync_group] = v }
      o.on("--orig-only", "Only test initial orig: seeds") { opts[:orig_only] = true }
      o.on("--mutated-only", "Exclude orig: seeds") { opts[:mutated_only] = true }
      o.on("--auto-drops [N]", Integer, "Select queue files from top N stability drops in live_metrics.jsonl (default: 3)") { |v| opts[:auto_drops] = v || 3 }
      o.on("--window RANGE", "Select queue files by elapsed seconds range, e.g. 4390..4415") do |v|
        m = v.match(/\A(\d+)\.\.(\d+)\z/)
        raise OptionParser::InvalidArgument, "expected START..END (e.g. 4390..4415)" unless m

        opts[:window] = [m[1].to_i, m[2].to_i]
      end
      o.on("--sample N", Integer, "Max queue inputs to test (0 = all, default: #{opts[:sample]})") { |v| opts[:sample] = v }
      o.on("--runs N", Integer, "Repetitions per input in one forkserver (default: #{opts[:runs]})") { |v| opts[:runs] = [v, 2].max }
      o.on("--timeout MS", Integer, "Per-exec afl-showmap -t timeout in ms (default: 1000 native / 2000 cross)") { |v| opts[:timeout_ms] = v }
      o.on("--batch-size N", Integer, "Inputs per forkserver batch (default: #{opts[:batch_size]})") { |v| opts[:batch_size] = [v, 1].max }
      o.on("--min-diff N", Integer, "Minimum differing edges to report an input (default: #{opts[:min_diff]})") { |v| opts[:min_diff] = [v, 1].max }
      o.on("--top N", Integer, "Show top N functions and inputs (default: #{opts[:top]})") { |v| opts[:top] = v }
      o.on("--json", "Emit JSON report") { opts[:json] = true }
      o.on("--recheck", "Force live target re-execution even when corpus.db has cached calibration data") { opts[:recheck] = true }
      o.on("--docker-image IMAGE", "Docker image for non-Linux hosts (default: #{opts[:docker_image]})") { |v| opts[:docker_image] = v }
      o.on("--no-docker", "Do not auto-reexec inside Docker") { opts[:no_docker] = true }
    end

    orig_argv = argv.dup
    rest = parser.parse(argv)
    workspace_arg = rest.shift
    if workspace_arg.nil? || opts[:worker].nil?
      warn parser.to_s
      exit 2
    end

    repo_root = File.expand_path("..", __dir__)
    workspace = File.expand_path(workspace_arg, repo_root)

    if rest.empty? && !opts[:recheck] && (db_path = corpus_db_for(workspace))
      topo = load_topology(workspace)
      worker = resolve_worker(topo, workspace, opts[:worker], require_binary: false)
      result, drops_info = run_check_from_sqlite(db_path, worker, workspace, opts)
      if result
        if opts[:json]
          result[:drops] = drops_info.map { |d| d.reject { |k, _| k == :mtime_range } }
          puts JSON.pretty_generate(result)
        else
          print_report(result, drops_info, top_n: opts[:top])
        end
        return
      end
    end

    unless opts[:no_docker] || File.exist?("/.dockerenv") || system("command -v afl-showmap >/dev/null 2>&1")
      docker_cmd = [
        "docker", "run", "--rm", "--security-opt", "seccomp=unconfined",
        "-v", "#{repo_root}:/ruby-fuzzer",
        "-w", "/ruby-fuzzer",
        opts[:docker_image],
        "ruby", "bin/stability_check.rb", "--no-docker", *orig_argv
      ]
      exec(*docker_cmd)
    end

    topo ||= load_topology(workspace)
    worker = resolve_worker(topo, workspace, opts[:worker])
    materialize_dir = corpus_db_for(workspace) ? Dir.mktmpdir("stability_sqlite_") : nil
    begin
      files, drops_info = select_inputs(worker, workspace, opts, rest, materialize_dir: materialize_dir)
      timeout_ms = opts[:timeout_ms] || (worker[:arch] ? 2000 : 1000)

      result = run_check(
        worker, files,
        runs: opts[:runs],
        timeout_ms: timeout_ms,
        batch_size: opts[:batch_size],
        min_diff: opts[:min_diff]
      )
    ensure
      FileUtils.rm_rf(materialize_dir) if materialize_dir
    end

    if opts[:json]
      result[:drops] = drops_info.map { |d| d.reject { |k, _| k == :mtime_range } }
      puts JSON.pretty_generate(result)
    else
      print_report(result, drops_info, top_n: opts[:top])
    end
  end
end

StabilityCheck.run(ARGV) if __FILE__ == $PROGRAM_NAME
