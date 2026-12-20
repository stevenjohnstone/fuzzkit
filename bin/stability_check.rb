#!/usr/bin/env ruby
# frozen_string_literal: true

# Diagnoses AFL++ stability drops by replaying queue inputs multiple times
# inside a single `afl-showmap -i` forkserver (matching real afl-fuzz
# calibration with identical ASLR/pre-fork state) and attributing noisy edge
# IDs back to C/Rust functions via LTO `<fuzzer>.edge_ids.txt` when available.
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

  def resolve_worker(topo, workspace, worker_id)
    workers = Array(topo["workers"])
    wspec = workers.find { |w| w["id"].to_s == worker_id.to_s }
    raise "Worker '#{worker_id}' not found in topology (available: #{workers.map { |w| w['id'] }.join(', ')})" unless wspec

    fuzzer_id = wspec.fetch("fuzzer").to_s
    fspec = topo.fetch("fuzzers").fetch(fuzzer_id)
    bin_path = File.join(workspace, "bin", fuzzer_id)
    raise "Fuzzer binary not found: #{bin_path}" unless File.executable?(bin_path)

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

  def select_inputs(worker, workspace, opts, explicit_files)
    unless explicit_files.empty?
      files = explicit_files.map { |f| File.expand_path(f) }
      missing = files.reject { |f| File.file?(f) }
      raise "Input file(s) not found: #{missing.join(', ')}" unless missing.empty?

      return [files, []]
    end

    qdir = worker[:queue_dir]
    raise "Queue directory not found: #{qdir}" unless Dir.exist?(qdir)

    all = Dir.children(qdir).reject { |f| f.start_with?(".") }.sort.map { |f| File.join(qdir, f) }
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
    puts "  tested=#{result[:tested_inputs]} inputs x #{result[:runs_per_input]} runs " \
         "(timeout=#{result[:timeout_ms]}ms, elapsed=#{result[:elapsed_sec]}s, " \
         "lto_edge_ids=#{result[:edge_ids_loaded] ? 'yes' : 'no'})"
    unless drops_info.empty?
      puts "  auto-drop windows from live_metrics.jsonl:"
      drops_info.each do |d|
        puts format("    t=%.0fs->%.0fs: %.2f%% -> %.2f%% (%.2f%%)", d[:t1], d[:t2], d[:s1], d[:s2], d[:delta])
      end
    end
    puts "  noisy_inputs=#{result[:noisy_input_count]} / #{result[:tested_inputs]} " \
         "| unique_noisy_edges=#{result[:unique_noisy_edges]} " \
         "| timeouts/missing=#{result[:missing_or_timed_out]}"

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
      puts "  diff=#{item[:diff_count]} (base=#{item[:edges_run0]}) #{item[:basename]} (#{item[:bytes]}B)"
      puts "    code: #{item[:preview]}"
      puts "    fns:  #{fns}" unless fns.empty?
    end
  end

  def run(argv)
    opts = {
      worker: nil,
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
      no_docker: false,
      docker_image: ENV.fetch("FUZZ_DOCKER_IMAGE", DEFAULT_IMAGE)
    }

    parser = OptionParser.new do |o|
      o.banner = "Usage: #{$PROGRAM_NAME} WORKSPACE --worker ID [options] [FILE ...]"
      o.on("-w", "--worker ID", "Worker ID from topology.resolved.json (required)") { |v| opts[:worker] = v }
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

    workspace = File.expand_path(workspace_arg, repo_root)
    topo = load_topology(workspace)
    worker = resolve_worker(topo, workspace, opts[:worker])
    files, drops_info = select_inputs(worker, workspace, opts, rest)
    timeout_ms = opts[:timeout_ms] || (worker[:arch] ? 2000 : 1000)

    result = run_check(
      worker, files,
      runs: opts[:runs],
      timeout_ms: timeout_ms,
      batch_size: opts[:batch_size],
      min_diff: opts[:min_diff]
    )

    if opts[:json]
      result[:drops] = drops_info.map { |d| d.reject { |k, _| k == :mtime_range } }
      puts JSON.pretty_generate(result)
    else
      print_report(result, drops_info, top_n: opts[:top])
    end
  end
end

StabilityCheck.run(ARGV) if __FILE__ == $PROGRAM_NAME
