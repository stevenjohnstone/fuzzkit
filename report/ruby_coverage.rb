#!/usr/bin/env ruby
# frozen_string_literal: true

# Collects Ruby stdlib `Coverage` (lines + branches) for `:ruby_afl` targets by
# replaying a deduplicated corpus list in-process against the uninstrumented
# target Ruby files + harness.
#
# Recommended invocation:
#   ruby --disable-gems report/ruby_coverage.rb \
#     --ruby-dir /path/to/cruby-src \
#     --harness harnesses/rubygems_tar/harness.rb \
#     --instrument-ruby "lib/rubygems:rubygems:package.rb,package/**/*.rb" \
#     --list queue.list [--list crash.list] \
#     --out-dir report/coverage/pairs/<id>/report \
#     [--append-lcov lcov.info] [--append-summary summary.txt]

require "cgi"
require "coverage"
require "fileutils"
require "json"
require "optparse"
require "set"

opts = {
  ruby_dir: nil,
  harness: nil,
  instrument_specs: [],
  lists: [],
  extra_load_paths: [],
  out_dir: nil,
  append_lcov: nil,
  append_summary: nil,
  max_input_size: 0
}

OptionParser.new do |o|
  o.banner = "Usage: ruby --disable-gems report/ruby_coverage.rb [options]"
  o.on("--ruby-dir DIR", "CRuby source root (prepends DIR/lib to $LOAD_PATH)") { |v| opts[:ruby_dir] = v }
  o.on("--harness FILE", "Path to RubyAflHarness file (uninstrumented)") { |v| opts[:harness] = v }
  o.on("--instrument-ruby SPEC", "Same SPEC as build_ruby_afl.sh (repeatable)") { |v| opts[:instrument_specs] << v }
  o.on("--extra-load-path DIR", "Additional $LOAD_PATH dir (repeatable)") { |v| opts[:extra_load_paths] << v }
  o.on("--list FILE", "Newline-delimited corpus file list (repeatable)") { |v| opts[:lists] << v }
  o.on("--out-dir DIR", "Output directory for ruby_coverage.{txt,json,lcov,html}") { |v| opts[:out_dir] = v }
  o.on("--append-lcov FILE", "Append Ruby LCOV records to FILE") { |v| opts[:append_lcov] = v }
  o.on("--append-summary FILE", "Append Ruby summary table to FILE") { |v| opts[:append_summary] = v }
  o.on("--max-input-size N", Integer, "Truncate inputs to N bytes if > 0") { |v| opts[:max_input_size] = v }
end.parse!(ARGV)

abort "ruby_coverage.rb: --harness and --out-dir are required" unless opts[:harness] && opts[:out_dir]

harness_abs = File.expand_path(opts[:harness])
ruby_dir_abs = opts[:ruby_dir] ? File.expand_path(opts[:ruby_dir]) : nil

# Resolve target Ruby files from --instrument-ruby specs (same syntax as build_ruby_afl.sh).
glob_match = lambda do |g, rel|
  flags = File::FNM_PATHNAME | File::FNM_EXTGLOB
  return true if File.fnmatch?(g, rel, flags)
  return true if g.end_with?("/**") && File.fnmatch?("#{g}/*", rel, flags)

  false
end

target_files = Set.new([harness_abs])
display_names = { harness_abs => File.basename(harness_abs) }

opts[:instrument_specs].each do |spec|
  parts = spec.split(":", 3)
  src_spec = parts[0].to_s
  sub_dir = parts[1].to_s
  glob_csv = parts[2].to_s
  globs = glob_csv.split(",").map(&:strip).reject(&:empty?)

  src_abs = if File.exist?(src_spec)
              File.expand_path(src_spec)
            elsif ruby_dir_abs && File.exist?(File.join(ruby_dir_abs, src_spec))
              File.expand_path(File.join(ruby_dir_abs, src_spec))
            else
              next
            end

  if File.file?(src_abs)
    target_files << src_abs
    display_names[src_abs] = sub_dir.empty? ? File.basename(src_abs) : File.join(sub_dir, File.basename(src_abs))
  else
    Dir.glob(File.join(src_abs, "**", "*.rb")).sort.each do |f|
      rel = f.delete_prefix("#{src_abs}/")
      next unless globs.empty? || globs.any? { |g| glob_match.call(g, rel) }

      abs = File.expand_path(f)
      target_files << abs
      display_names[abs] = sub_dir.empty? ? rel : File.join(sub_dir, rel)
    end
  end
end

# Prepend target Ruby lib dir(s) to $LOAD_PATH so we cover the exact target files.
opts[:extra_load_paths].reverse_each do |lp|
  abs = File.expand_path(lp)
  $LOAD_PATH.unshift(abs) if Dir.exist?(abs) && !$LOAD_PATH.include?(abs)
end
if ruby_dir_abs && Dir.exist?(File.join(ruby_dir_abs, "lib"))
  lib_dir = File.join(ruby_dir_abs, "lib")
  $LOAD_PATH.unshift(lib_dir) unless $LOAD_PATH.include?(lib_dir)
end

# Stub AflFuzz in case any harness references it directly.
unless defined?(AflFuzz)
  module AflFuzz
    def self.e(_id); end
    def self.ijon_max(_loc, _val); end
    def self.ijon_min(_loc, _val); end
    def self.ijon_set(_loc, _val); end
    def self.ijon_str(_loc, _str); end
    def self.abort_invariant(_msg); end
  end
end

# Start Coverage before requiring the harness so definitions + warmup + run are tracked.
Coverage.start(lines: true, branches: true)

require harness_abs

if defined?(RubyAflHarness) && RubyAflHarness.respond_to?(:warmup)
  begin
    RubyAflHarness.warmup
  rescue StandardError => e
    warn "ruby_coverage.rb: warmup raised #{e.class}: #{e.message}"
  end
end

# Collect deduplicated corpus paths from --list files (supports both NUL- and newline-delimited lists).
input_paths = []
seen_paths = Set.new
opts[:lists].each do |list_path|
  next unless list_path && File.file?(list_path)

  raw_list = File.binread(list_path)
  sep = raw_list.include?("\0") ? "\0" : "\n"
  raw_list.split(sep).each do |entry|
    p = entry.chomp
    next if p.empty? || p.include?("\0") || seen_paths.include?(p) || !File.file?(p)
    # Skip AFL++ hangs/ directories: known hanging inputs produce no coverage
    # when SIGKILLed and only burn timeout budget during replay.
    next if p.include?("/hangs/")

    seen_paths << p
    input_paths << p
  end
end

replayed = 0
errors = 0
max_sz = opts[:max_input_size]

merge_cov = lambda do |dst, src|
  src.each do |file, entry|
    next unless entry.is_a?(Hash)

    cur = (dst[file] ||= {})
    if entry[:lines].is_a?(Array)
      cur_lines = (cur[:lines] ||= Array.new(entry[:lines].size))
      entry[:lines].each_with_index do |v, idx|
        next unless v.is_a?(Integer)

        cur_lines[idx] = (cur_lines[idx] || 0) + v
      end
    end
    if entry[:branches].is_a?(Hash)
      cur_br = (cur[:branches] ||= {})
      entry[:branches].each do |bkey, targets|
        next unless targets.is_a?(Hash)

        dst_targets = (cur_br[bkey] ||= {})
        targets.each do |tkey, cnt|
          next unless cnt.is_a?(Integer)

          dst_targets[tkey] = (dst_targets[tkey] || 0) + cnt
        end
      end
    end
  end
end

if Process.respond_to?(:fork) && !input_paths.empty?
  # Capture definition + warmup coverage before forking workers.
  cov_raw = {}
  base = Coverage.result(clear: true, stop: false)
  merge_cov.call(cov_raw, base.select { |k, _| target_files.include?(k) })

  batch_size = [ENV.fetch("FUZZ_RUBY_COV_BATCH_SIZE", "64").to_i, 1].max
  batch_timeout = [ENV.fetch("FUZZ_RUBY_COV_BATCH_TIMEOUT", "15").to_f, 1.0].max
  item_timeout = [ENV.fetch("FUZZ_RUBY_COV_ITEM_TIMEOUT", "2").to_f, 0.5].max

  run_fork_batch = lambda do |batch, limit_s|
    r_io, w_io = IO.pipe
    r_io.binmode
    w_io.binmode
    pid = Process.fork do
      r_io.close
      c_replayed = 0
      c_errors = 0
      batch.each do |path|
        begin
          raw = File.binread(path)
          raw = raw.byteslice(0, max_sz) if max_sz > 0 && raw.bytesize > max_sz
          RubyAflHarness.run(raw)
          c_replayed += 1
        rescue StandardError, ScriptError, NoMemoryError
          c_errors += 1
        end
      end
      res = Coverage.result(stop: true, clear: true).select { |k, _| target_files.include?(k) }
      w_io.write(Marshal.dump([c_replayed, c_errors, res]))
      w_io.close
      exit!(0)
    end
    w_io.close

    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + limit_s
    buf = +"".b
    timed_out = false
    loop do
      rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      if rem <= 0
        timed_out = true
        break
      end
      ready = IO.select([r_io], nil, nil, [rem, 0.25].min)
      next unless ready

      chunk = r_io.read_nonblock(65_536, exception: false)
      break if chunk.nil?
      next if chunk == :wait_readable

      buf << chunk
    end
    r_io.close

    if timed_out
      begin
        Process.kill("KILL", pid)
      rescue Errno::ESRCH
        nil
      end
      begin
        Process.waitpid2(pid)
      rescue Errno::ECHILD
        nil
      end
      return nil
    end

    _, st = Process.waitpid2(pid)
    return nil unless st&.success? && !buf.empty?

    Marshal.load(buf)
  rescue StandardError
    begin
      Process.kill("KILL", pid) if pid
      Process.waitpid2(pid) if pid
    rescue StandardError
      nil
    end
    nil
  end

  replay_safe = nil
  replay_safe = lambda do |batch|
    limit_s = [item_timeout * batch.size, batch_timeout].min
    res = run_fork_batch.call(batch, limit_s)
    if res
      replayed += res[0]
      errors += res[1]
      merge_cov.call(cov_raw, res[2])
    elsif batch.size > 1
      mid = batch.size / 2
      replay_safe.call(batch[0...mid])
      replay_safe.call(batch[mid..])
    else
      errors += 1
      warn "ruby_coverage.rb: skipped hanging/crashing input #{batch.first}"
    end
  end

  input_paths.each_slice(batch_size) { |slice| replay_safe.call(slice) }
  Coverage.result(stop: true, clear: true)
else
  input_paths.each do |path|
    begin
      raw = File.binread(path)
      raw = raw.byteslice(0, max_sz) if max_sz > 0 && raw.bytesize > max_sz
      RubyAflHarness.run(raw)
      replayed += 1
    rescue StandardError, ScriptError, NoMemoryError
      errors += 1
    end
  end
  cov_raw = Coverage.result
end

# Build structured per-file coverage metrics.
files_data = []
tot_lines = 0
cov_lines = 0
tot_branches = 0
cov_branches = 0

target_files.to_a.sort_by { |p| display_names[p] || p }.each do |abs_path|
  entry = cov_raw[abs_path]
  rel_name = display_names[abs_path] || abs_path
  src_lines = File.exist?(abs_path) ? File.readlines(abs_path, chomp: true) : []

  line_counts = entry ? entry[:lines] : nil
  branch_map = entry ? entry[:branches] : nil

  l_tot = 0
  l_cov = 0
  uncovered_lines = []
  if line_counts
    line_counts.each_with_index do |cnt, idx|
      next if cnt.nil?

      l_tot += 1
      if cnt > 0
        l_cov += 1
      else
        uncovered_lines << (idx + 1)
      end
    end
  end

  b_tot = 0
  b_cov = 0
  branches_by_line = Hash.new { |h, k| h[k] = [] }
  if branch_map
    branch_map.each do |(_type, _id, s_line, _s_col, _e_line, _e_col), targets|
      targets.each do |(b_type, b_id, b_line, _b_col, _be_line, _be_col), hit_cnt|
        b_tot += 1
        b_cov += 1 if hit_cnt > 0
        branches_by_line[b_line] << { type: b_type.to_s, id: b_id, parent_line: s_line, hits: hit_cnt }
      end
    end
  end

  tot_lines += l_tot
  cov_lines += l_cov
  tot_branches += b_tot
  cov_branches += b_cov

  files_data << {
    file: rel_name,
    abs_path: abs_path,
    loaded: !entry.nil?,
    lines_total: l_tot,
    lines_covered: l_cov,
    lines_pct: l_tot > 0 ? (100.0 * l_cov / l_tot).round(2) : 0.0,
    branches_total: b_tot,
    branches_covered: b_cov,
    branches_pct: b_tot > 0 ? (100.0 * b_cov / b_tot).round(2) : 0.0,
    uncovered_lines: uncovered_lines,
    line_counts: line_counts,
    branches_by_line: branches_by_line,
    source_lines: src_lines
  }
end

total_lines_pct = tot_lines > 0 ? (100.0 * cov_lines / tot_lines).round(2) : 0.0
total_branches_pct = tot_branches > 0 ? (100.0 * cov_branches / tot_branches).round(2) : 0.0

FileUtils.mkdir_p(opts[:out_dir])

# 1. Text summary table (matches llvm-cov report style)
txt_lines = []
txt_lines << "=== Ruby Coverage Summary (replayed #{replayed} inputs, #{errors} errors) ==="
txt_lines << format("%-42s %8s %8s %8s   %8s %8s %8s", "Filename", "Lines", "Missed", "Cover", "Branches", "Missed", "Cover")
txt_lines << ("-" * 96)
files_data.each do |f|
  l_miss = f[:lines_total] - f[:lines_covered]
  b_miss = f[:branches_total] - f[:branches_covered]
  l_str = f[:lines_total] > 0 ? format("%7.2f%%", f[:lines_pct]) : "     n/a"
  b_str = f[:branches_total] > 0 ? format("%7.2f%%", f[:branches_pct]) : "     n/a"
  txt_lines << format("%-42s %8d %8d %8s   %8d %8d %8s",
                      f[:file], f[:lines_total], l_miss, l_str,
                      f[:branches_total], b_miss, b_str)
end
txt_lines << ("-" * 96)
txt_lines << format("%-42s %8d %8d %7.2f%%   %8d %8d %7.2f%%",
                    "TOTAL", tot_lines, tot_lines - cov_lines, total_lines_pct,
                    tot_branches, tot_branches - cov_branches, total_branches_pct)
txt_out = txt_lines.join("\n") + "\n"

File.write(File.join(opts[:out_dir], "ruby_coverage.txt"), txt_out)
puts "\n#{txt_out}"

if opts[:append_summary] && File.exist?(opts[:append_summary])
  File.open(opts[:append_summary], "a") { |io| io.write("\n#{txt_out}") }
end

# 2. JSON summary
json_payload = {
  schema_version: 1,
  replayed_inputs: replayed,
  replay_errors: errors,
  totals: {
    lines: { count: tot_lines, covered: cov_lines, percent: total_lines_pct },
    branches: { count: tot_branches, covered: cov_branches, percent: total_branches_pct }
  },
  files: files_data.map do |f|
    {
      file: f[:file],
      loaded: f[:loaded],
      lines: { count: f[:lines_total], covered: f[:lines_covered], percent: f[:lines_pct] },
      branches: { count: f[:branches_total], covered: f[:branches_covered], percent: f[:branches_pct] },
      uncovered_lines: f[:uncovered_lines]
    }
  end
}
File.write(File.join(opts[:out_dir], "ruby_coverage.json"), JSON.pretty_generate(json_payload) + "\n")

# 3. LCOV output
lcov_lines = []
files_data.each do |f|
  next unless f[:line_counts]

  lcov_lines << "TN:"
  lcov_lines << "SF:#{f[:abs_path]}"
  f[:line_counts].each_with_index do |cnt, idx|
    lcov_lines << "DA:#{idx + 1},#{cnt}" unless cnt.nil?
  end
  lcov_lines << "LF:#{f[:lines_total]}"
  lcov_lines << "LH:#{f[:lines_covered]}"
  b_idx = 0
  f[:branches_by_line].sort.each do |line_no, bs|
    bs.each_with_index do |b, bi|
      lcov_lines << "BRDA:#{line_no},#{b_idx},#{bi},#{b[:hits]}"
    end
    b_idx += 1
  end
  lcov_lines << "BRF:#{f[:branches_total]}"
  lcov_lines << "BRH:#{f[:branches_covered]}"
  lcov_lines << "end_of_record"
end
lcov_out = lcov_lines.join("\n") + (lcov_lines.empty? ? "" : "\n")
File.write(File.join(opts[:out_dir], "ruby_coverage.lcov"), lcov_out)

if opts[:append_lcov] && File.exist?(opts[:append_lcov]) && !lcov_out.empty?
  File.open(opts[:append_lcov], "a") { |io| io.write(lcov_out) }
end

# 4. Self-contained HTML report with annotated source
html = +<<~HTML
  <!doctype html>
  <html lang="en">
  <head>
  <meta charset="utf-8">
  <title>Ruby Coverage Report</title>
  <style>
    body { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; background: #0f172a; color: #e2e8f0; margin: 24px; }
    h1, h2 { color: #f8fafc; }
    table { border-collapse: collapse; width: 100%; margin-bottom: 24px; }
    th, td { border: 1px solid #334155; padding: 6px 10px; text-align: right; }
    th:first-child, td:first-child { text-align: left; }
    th { background: #1e293b; }
    a { color: #60a5fa; text-decoration: none; }
    a:hover { text-decoration: underline; }
    .hi { color: #4ade80; } .mid { color: #fbbf24; } .lo { color: #f87171; }
    pre.src { background: #111827; border: 1px solid #334155; padding: 10px; overflow-x: auto; font-size: 12px; line-height: 1.45; }
    .ln { display: block; }
    .ln-hit { background: rgba(34, 197, 94, 0.12); }
    .ln-miss { background: rgba(239, 68, 68, 0.22); }
    .ln-part { background: rgba(251, 191, 36, 0.18); }
    .lno { color: #64748b; display: inline-block; width: 48px; user-select: none; }
    .cnt { color: #94a3b8; display: inline-block; width: 64px; text-align: right; margin-right: 12px; user-select: none; }
  </style>
  </head>
  <body>
  <h1>Ruby Coverage Report</h1>
  <p>Replayed #{replayed} inputs (#{errors} errors) &mdash; Lines: <b>#{cov_lines}/#{tot_lines} (#{format('%.2f%%', total_lines_pct)})</b>, Branches: <b>#{cov_branches}/#{tot_branches} (#{format('%.2f%%', total_branches_pct)})</b></p>
  <table>
    <thead><tr><th>File</th><th>Lines</th><th>Covered</th><th>Line %</th><th>Branches</th><th>Covered</th><th>Branch %</th></tr></thead>
    <tbody>
HTML

pct_class = ->(p) { p >= 80.0 ? "hi" : (p >= 50.0 ? "mid" : "lo") }

files_data.each_with_index do |f, idx|
  html << format(
    "<tr><td><a href=\"#file-%d\">%s</a></td><td>%d</td><td>%d</td><td class=\"%s\">%.2f%%</td><td>%d</td><td>%d</td><td class=\"%s\">%.2f%%</td></tr>\n",
    idx, CGI.escapeHTML(f[:file]),
    f[:lines_total], f[:lines_covered], pct_class.call(f[:lines_pct]), f[:lines_pct],
    f[:branches_total], f[:branches_covered], pct_class.call(f[:branches_pct]), f[:branches_pct]
  )
end

html << "</tbody></table>\n"

files_data.each_with_index do |f, idx|
  html << "<h2 id=\"file-#{idx}\">#{CGI.escapeHTML(f[:file])} (#{f[:lines_covered]}/#{f[:lines_total]} lines, #{f[:branches_covered]}/#{f[:branches_total]} branches)</h2>\n"
  html << "<pre class=\"src\">"
  f[:source_lines].each_with_index do |line, li|
    lineno = li + 1
    cnt = f[:line_counts] ? f[:line_counts][li] : nil
    bs = f[:branches_by_line][lineno]
    cls = if cnt.nil?
            ""
          elsif cnt == 0
            " ln-miss"
          elsif bs && !bs.empty? && bs.any? { |b| b[:hits] == 0 }
            " ln-part"
          else
            " ln-hit"
          end
    cnt_str = cnt.nil? ? "" : cnt.to_s
    b_note = if bs && !bs.empty? && bs.any? { |b| b[:hits] == 0 }
               missed_b = bs.count { |b| b[:hits] == 0 }
               "  # [#{missed_b}/#{bs.size} branch missed]"
             else
               ""
             end
    html << "<span class=\"ln#{cls}\"><span class=\"lno\">#{lineno}</span><span class=\"cnt\">#{cnt_str}</span>#{CGI.escapeHTML(line)}#{CGI.escapeHTML(b_note)}</span>\n"
  end
  html << "</pre>\n"
end

html << "</body></html>\n"
File.write(File.join(opts[:out_dir], "ruby_coverage.html"), html)
