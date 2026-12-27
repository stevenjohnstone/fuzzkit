#!/usr/bin/env ruby
# frozen_string_literal: true

require "json"
require "open3"
require "rbconfig"

module RubyFuzzer
  # LibAFL-native terminal dashboard backed by SQLite `corpus.db`.
  module Status
    topology_lib = File.join(__dir__, "topology.rb")
    require topology_lib if File.file?(topology_lib)

    BOLD = "\e[1m"
    DIM = "\e[2m"
    RED = "\e[31m"
    GREEN = "\e[32m"
    YELLOW = "\e[33m"
    CYAN = "\e[36m"
    RESET = "\e[0m"

    ALIVE_THRESHOLD_SEC = 30

    SQLITE_QUERY_PY = <<~PY
      import json, sqlite3, sys

      db_path = sys.argv[1]
      conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2.0)
      conn.row_factory = sqlite3.Row

      tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}

      workers = []
      if "worker_stats" in tables:
          cols = {r[1] for r in conn.execute("PRAGMA table_info(worker_stats)")}
          has_st = "start_time" in cols
          has_ms = "map_size" in cols
          has_rss = "rss_kb" in cols
          has_stab = "stability" in cols
          for r in conn.execute("SELECT * FROM worker_stats ORDER BY worker ASC"):
              workers.append({
                  "worker": r["worker"],
                  "start_time": int(r["start_time"]) if has_st and r["start_time"] is not None else 0,
                  "map_size": int(r["map_size"]) if has_ms and r["map_size"] is not None else 0,
                  "execs": int(r["execs"] or 0),
                  "execs_per_sec": float(r["execs_per_sec"] or 0.0),
                  "corpus_count": int(r["corpus_count"] or 0),
                  "edges": int(r["edges"] or 0),
                  "crashes": int(r["crashes"] or 0),
                  "timeouts": int(r["timeouts"] or 0),
                  "stability": float(r["stability"]) if has_stab and r["stability"] is not None else None,
                  "rss_kb": int(r["rss_kb"]) if has_rss and r["rss_kb"] is not None else 0,
                  "updated_at": int(r["updated_at"] or 0),
              })

      entry_aggs = {}
      if "entries" in tables:
          ecols = {r[1] for r in conn.execute("PRAGMA table_info(entries)")}
          unstable_expr = "SUM(CASE WHEN unstable_edges > 0 THEN 1 ELSE 0 END)" if "unstable_edges" in ecols else "0"
          quar_expr = "SUM(quarantined)" if "quarantined" in ecols else "0"
          for r in conn.execute(
              f"SELECT worker, {unstable_expr} AS unstable_cnt, {quar_expr} AS quarantined_cnt "
              "FROM entries GROUP BY worker"
          ):
              entry_aggs[r["worker"]] = {
                  "unstable_cnt": int(r["unstable_cnt"] or 0),
                  "quarantined_cnt": int(r["quarantined_cnt"] or 0),
              }

      unique_blobs = 0
      if "blobs" in tables:
          unique_blobs = int(conn.execute("SELECT COUNT(*) FROM blobs").fetchone()[0])

      open_clusters = 0
      fixed_clusters = 0
      clusters = []
      if "clusters" in tables:
          for r in conn.execute("SELECT status, COUNT(*) AS cnt FROM clusters GROUP BY status"):
              st = (r["status"] or "open").lower()
              if st == "open":
                  open_clusters += int(r["cnt"] or 0)
              elif st == "fixed":
                  fixed_clusters += int(r["cnt"] or 0)

          for r in conn.execute(
              "SELECT id, signature, count, smallest_len, status "
              "FROM clusters "
              "ORDER BY (status = 'open') DESC, count DESC, id ASC "
              "LIMIT 10"
          ):
              clusters.append({
                  "id": int(r["id"]),
                  "signature": r["signature"] or "",
                  "count": int(r["count"] or 0),
                  "smallest_len": int(r["smallest_len"]) if r["smallest_len"] is not None else None,
                  "status": r["status"] or "open",
              })

      conn.close()
      print(json.dumps({
          "workers": workers,
          "entry_aggs": entry_aggs,
          "unique_blobs": unique_blobs,
          "open_clusters": open_clusters,
          "fixed_clusters": fixed_clusters,
          "clusters": clusters,
      }))
    PY

    module_function

    def format_int(num)
      num.to_i.to_s.reverse.gsub(/(\d{3})(?=\d)/, '\\1,').reverse
    end

    def format_fit(num, width)
      full = format_int(num)
      return full if full.length <= width

      n = num.to_f
      if n >= 1_000_000_000
        format("%.1fB", n / 1_000_000_000.0)
      elsif n >= 1_000_000
        s = format("%.2fM", n / 1_000_000.0)
        s.length <= width ? s : format("%.1fM", n / 1_000_000.0)
      elsif n >= 1_000
        s = format("%.1fK", n / 1_000.0)
        s.length <= width ? s : format("%dK", (n / 1_000.0).round)
      else
        full
      end
    end

    def format_rate(rate)
      r = rate.to_f
      if r >= 10.0
        "#{format_int(r.round)}/s"
      else
        format("%.1f/s", r)
      end
    end

    def format_duration(seconds)
      seconds = seconds.to_i
      return "0s" if seconds <= 0

      hours = seconds / 3600
      mins = (seconds % 3600) / 60
      secs = seconds % 60

      if hours > 0
        format("%dh %02dm %02ds", hours, mins, secs)
      elsif mins > 0
        format("%dm %02ds", mins, secs)
      else
        format("%ds", secs)
      end
    end

    def format_rss(rss_kb)
      kb = rss_kb.to_i
      return "-" if kb <= 0

      if kb >= 1024 * 1024
        format("%.1fG", kb / (1024.0 * 1024.0))
      elsif kb >= 1024
        format("%.1fM", kb / 1024.0)
      else
        "#{kb}K"
      end
    end

    def state_badge(state, pad = nil)
      label = case state
              when :alive then "RUNNING"
              when :starting then "STARTING"
              else "STOPPED"
              end
      color = case state
              when :alive then GREEN
              when :starting then YELLOW
              else RED
              end
      formatted = pad ? format("%-#{pad}s", label) : label
      "#{color}#{formatted}#{RESET}"
    end

    def corpus_db_for(path)
      return nil if path.nil? || path.to_s.empty?

      expanded = File.expand_path(path)
      return expanded if File.file?(expanded)

      [
        File.join(expanded, "corpus.db"),
        File.join(File.dirname(expanded), "corpus.db")
      ].find { |p| File.file?(p) }
    end

    def query_db(db_path)
      out, err, st = Open3.capture3("python3", "-c", SQLITE_QUERY_PY, db_path)
      raise "sqlite query failed: #{err.strip}" unless st.success?

      JSON.parse(out)
    end

    def worker_schedule(name, topo)
      return nil unless topo.is_a?(Hash)

      w = Array(topo["workers"]).find { |item| item.is_a?(Hash) && item["id"].to_s == name.to_s }
      return nil unless w

      s = w["schedule"].to_s
      s.empty? ? nil : s
    end

    def collect_data(afl_dir, expected_fuzzers = [], now: Time.now.to_i, topo: nil)
      db_path = corpus_db_for(afl_dir)
      return { db_path: nil, rows: [], unique_blobs: 0, open_clusters: 0, fixed_clusters: 0, clusters: [] } unless db_path

      payload = query_db(db_path)
      raw_workers = payload["workers"] || []
      entry_aggs = payload["entry_aggs"] || {}
      by_name = raw_workers.each_with_object({}) { |w, h| h[w["worker"].to_s] = w }
      names = (Array(expected_fuzzers).map(&:to_s) + by_name.keys).uniq

      rows = names.map do |name|
        agg = entry_aggs[name] || {}
        if (w = by_name[name])
          updated_at = w["updated_at"].to_i
          alive = updated_at > 0 && (now - updated_at) <= ALIVE_THRESHOLD_SEC
          map_size = w["map_size"].to_i
          edges = w["edges"].to_i
          bitmap_pct = map_size > 0 ? format("%.2f%%", (edges.to_f / map_size) * 100.0) : "-"
          stab = w["stability"]
          stab_pct = stab.nil? ? "-" : format("%.1f%%", stab.to_f)
          {
            name: name,
            state: alive ? :alive : :dead,
            sched: worker_schedule(name, topo) || "fast",
            start_time: w["start_time"].to_i,
            map_size: map_size,
            execs: w["execs"].to_i,
            execs_per_sec: w["execs_per_sec"].to_f,
            corpus_count: w["corpus_count"].to_i,
            edges: edges,
            bitmap_pct: bitmap_pct,
            stability_pct: stab_pct,
            crashes: w["crashes"].to_i,
            timeouts: w["timeouts"].to_i,
            rss_kb: w["rss_kb"].to_i,
            unstable_cnt: agg["unstable_cnt"].to_i,
            quarantined_cnt: agg["quarantined_cnt"].to_i,
            updated_at: updated_at
          }
        else
          {
            name: name,
            state: :starting,
            sched: worker_schedule(name, topo) || "-",
            start_time: 0,
            map_size: 0,
            execs: 0,
            execs_per_sec: 0.0,
            corpus_count: 0,
            edges: 0,
            bitmap_pct: "-",
            stability_pct: "-",
            crashes: 0,
            timeouts: 0,
            rss_kb: 0,
            unstable_cnt: agg["unstable_cnt"].to_i,
            quarantined_cnt: agg["quarantined_cnt"].to_i,
            updated_at: 0
          }
        end
      end

      clusters = Array(payload["clusters"]).map do |c|
        {
          id: c["id"].to_i,
          signature: c["signature"].to_s.gsub(/[\r\n\t]+/, " ").strip,
          count: c["count"].to_i,
          smallest_len: c["smallest_len"]&.to_i,
          status: c["status"].to_s
        }
      end

      {
        db_path: db_path,
        rows: rows,
        unique_blobs: payload["unique_blobs"].to_i,
        open_clusters: payload["open_clusters"].to_i,
        fixed_clusters: payload["fixed_clusters"].to_i,
        clusters: clusters
      }
    end

    def render_dashboard(afl_dir, expected_fuzzers = [], started_at: Time.now.to_i, page: 1, now: Time.now.to_i, topo: nil, clear: true)
      resolved_topo = if !topo.nil?
                        topo == false ? nil : topo
                      elsif defined?(RubyFuzzer::Topology)
                        RubyFuzzer::Topology.discover(afl_dir: afl_dir)
                      end

      page1_tab = page == 1 ? "#{BOLD}#{CYAN}[1: Overview]#{RESET}" : "#{DIM} 1: Overview #{RESET}"
      page2_tab = page == 2 ? "#{BOLD}#{CYAN}[2: Diagnostics & Clusters]#{RESET}" : "#{DIM} 2: Diagnostics & Clusters #{RESET}"

      campaign_name = resolved_topo.is_a?(Hash) ? resolved_topo["name"].to_s.strip : ""
      dashboard_title = campaign_name.empty? ? "LibAFL Fleet Dashboard" : "#{campaign_name} — LibAFL Fleet Dashboard"

      out = clear ? +"\e[H\e[J" : +""

      begin
        data = collect_data(afl_dir, expected_fuzzers, now: now, topo: resolved_topo)
      rescue StandardError => e
        out << "#{BOLD}#{CYAN}#{dashboard_title}#{RESET} #{DIM}(dir: #{afl_dir})#{RESET}   #{page1_tab} #{page2_tab}\n\n"
        out << "  #{YELLOW}Waiting for corpus.db...#{RESET} #{DIM}(#{e.message})#{RESET}\n\n"
        out << "#{DIM}[Tab/Space/1/2] Switch page   [q / Ctrl+C] Detach#{RESET}\n"
        return out
      end

      if data[:db_path].nil?
        out << "#{BOLD}#{CYAN}#{dashboard_title}#{RESET} #{DIM}(dir: #{afl_dir})#{RESET}   #{page1_tab} #{page2_tab}\n\n"
        out << "  #{YELLOW}Waiting for corpus.db...#{RESET} #{DIM}(dir: #{afl_dir})#{RESET}\n\n"
        out << "#{DIM}[Tab/Space/1/2] Switch page   [q / Ctrl+C] Detach#{RESET}\n"
        return out
      end

      rows = data[:rows]
      alive_count = rows.count { |r| r[:state] == :alive }
      total_execs_sec = rows.select { |r| r[:state] == :alive }.sum { |r| r[:execs_per_sec] }
      total_execs = rows.sum { |r| r[:execs] }
      total_crashes = rows.sum { |r| r[:crashes] }
      total_rss_kb = rows.sum { |r| r[:rss_kb] }
      earliest_start = rows.map { |r| r[:start_time] }.reject(&:zero?).min || started_at
      uptime = format_duration(now - earliest_start)

      out << "#{BOLD}#{CYAN}#{dashboard_title}#{RESET} "
      out << "#{DIM}(uptime: #{uptime}, db: #{data[:db_path]})#{RESET}   #{page1_tab} #{page2_tab}\n\n"

      crash_color = total_crashes > 0 ? "#{BOLD}#{RED}" : GREEN
      cluster_color = data[:open_clusters] > 0 ? "#{BOLD}#{RED}" : GREEN
      out << format(
        "  #{BOLD}Workers:#{RESET} %d/%d alive   " \
        "#{BOLD}Uptime:#{RESET} %s   " \
        "#{BOLD}Execs:#{RESET} %s   " \
        "#{BOLD}Speed:#{RESET} %s\n",
        alive_count, rows.size,
        uptime,
        format_int(total_execs),
        format_rate(total_execs_sec)
      )
      out << format(
        "  #{BOLD}Corpus Blobs:#{RESET} %s   " \
        "#{BOLD}Clusters:#{RESET} #{cluster_color}%d open#{RESET} / %d fixed   " \
        "#{BOLD}Crashes:#{RESET} #{crash_color}%s#{RESET}   " \
        "#{BOLD}RSS:#{RESET} %s\n\n",
        format_int(data[:unique_blobs]),
        data[:open_clusters],
        data[:fixed_clusters],
        format_int(total_crashes),
        format_rss(total_rss_kb)
      )

      name_width = ([10] + rows.map { |r| r[:name].length }).max
      sched_width = ([7] + rows.map { |r| r[:sched].length }).max

      if page == 1
        header = format(
          "%-#{name_width}s %-9s %-#{sched_width}s %11s %9s %17s %7s %8s %8s %8s",
          "WORKER", "STATE", "SCHED", "EXECS/S", "BITMAP %", "EDGES", "STAB %", "CORPUS", "CRASHES", "RSS"
        )
        out << "#{BOLD}#{header}#{RESET}\n"
        out << ("-" * header.length) << "\n"

        if rows.empty?
          out << "  #{DIM}(no workers reported yet)#{RESET}\n"
        else
          rows.each do |r|
            state_str = state_badge(r[:state], 9)
            edges_str = r[:map_size] > 0 ? "#{format_int(r[:edges])} / #{format_int(r[:map_size])}" : format_int(r[:edges])
            crashes_str = if r[:crashes] > 0
                            "#{BOLD}#{RED}#{format('%8s', format_int(r[:crashes]))}#{RESET}"
                          else
                            format("%8s", "0")
                          end
            out << format(
              "%-#{name_width}s %s %-#{sched_width}s %11s %9s %17s %7s %8s %s %8s\n",
              r[:name],
              state_str,
              r[:sched],
              format_rate(r[:execs_per_sec]),
              r[:bitmap_pct],
              edges_str,
              r[:stability_pct],
              format_fit(r[:corpus_count], 8),
              crashes_str,
              format_rss(r[:rss_kb])
            )
          end
        end
        out << ("-" * header.length) << "\n"
      else
        header = format(
          "%-#{name_width}s %-9s %14s %11s %9s %9s %12s %8s",
          "WORKER", "STATE", "EXECS", "EXECS/S", "TIMEOUTS", "UNSTABLE", "QUARANTINED", "RSS"
        )
        out << "#{BOLD}#{header}#{RESET}\n"
        out << ("-" * header.length) << "\n"

        if rows.empty?
          out << "  #{DIM}(no workers reported yet)#{RESET}\n"
        else
          rows.each do |r|
            state_str = state_badge(r[:state], 9)
            tmout_str = if r[:timeouts] > 0
                          "#{YELLOW}#{format('%9s', format_int(r[:timeouts]))}#{RESET}"
                        else
                          format("%9s", "0")
                        end
            out << format(
              "%-#{name_width}s %s %14s %11s %s %9s %12s %8s\n",
              r[:name],
              state_str,
              format_int(r[:execs]),
              format_rate(r[:execs_per_sec]),
              tmout_str,
              format_int(r[:unstable_cnt]),
              format_int(r[:quarantined_cnt]),
              format_rss(r[:rss_kb])
            )
          end
        end
        out << ("-" * header.length) << "\n\n"

        out << "#{BOLD}CLUSTERS#{RESET}\n"
        clusters = data[:clusters]
        if clusters.empty?
          out << "  #{DIM}(no crash clusters)#{RESET}\n"
        else
          c_header = format("%-8s %7s %9s  %s", "STATUS", "COUNT", "MIN LEN", "SIGNATURE")
          out << "#{BOLD}#{c_header}#{RESET}\n"
          out << ("-" * [c_header.length, header.length].max) << "\n"
          clusters.each do |c|
            st_label = c[:status].upcase
            st_color = case c[:status].downcase
                       when "open" then "#{BOLD}#{RED}"
                       when "fixed" then GREEN
                       else YELLOW
                       end
            st_str = "#{st_color}#{format('%-8s', st_label)}#{RESET}"
            min_len_str = c[:smallest_len] ? "#{format_int(c[:smallest_len])}B" : "-"
            out << format(
              "%s %7s %9s  %s\n",
              st_str,
              format_int(c[:count]),
              min_len_str,
              c[:signature]
            )
          end
        end
      end

      out << "\n#{DIM}[Tab/Space/1/2] Switch page   [q / Ctrl+C] Detach#{RESET}\n"
      out
    end

    def render(afl_dir, expected_fuzzers = [], started_at = Time.now.to_i, page = 1, _contribs = nil, topo: nil, ctx: nil, clear: true)
      resolved_topo = topo.nil? && ctx.is_a?(Hash) ? ctx[:topo] : topo
      out = render_dashboard(afl_dir, expected_fuzzers, started_at: started_at, page: page, topo: resolved_topo, clear: clear)
      $stdout.write(out)
      $stdout.flush
    rescue Errno::EPIPE
      exit 0
    end

    def run_cli(argv = ARGV)
      args = argv.dup
      once = false
      page = 1
      positional = []

      until args.empty?
        tok = args.shift
        case tok
        when "--once"
          once = true
        when "--page", "-p"
          val = args.shift.to_i
          page = val == 2 ? 2 : 1
        when /\A--page=(\d+)\z/
          page = Regexp.last_match(1).to_i == 2 ? 2 : 1
        else
          positional << tok
        end
      end

      default_topo = defined?(RubyFuzzer::Topology) ? RubyFuzzer::Topology.discover : nil
      afl_dir = positional[0] || (default_topo ? RubyFuzzer::Topology.workspace_paths(default_topo)[:afl_dir] : "./tmp/fuzz/afl")
      expected_fuzzers = positional[1..] || []
      started_at = Time.now.to_i

      if once
        render(afl_dir, expected_fuzzers, started_at, page, clear: false)
        return 0
      end

      if $stdin.tty?
        system("stty -icanon -echo 2>/dev/null")
      end
      $stdout.write("\e[?25l") if $stdout.tty?
      at_exit do
        if $stdin.tty?
          system("stty icanon echo 2>/dev/null")
        end
        if $stdout.tty?
          begin
            $stdout.write("\e[?25h\n")
            $stdout.flush
          rescue Errno::EPIPE
            nil
          end
        end
      end

      Signal.trap("INT") { exit(0) }
      Signal.trap("TERM") { exit(0) }

      script_mtime = File.mtime(__FILE__)
      stdin_open = !$stdin.closed?

      loop do
        if File.exist?(__FILE__) && File.mtime(__FILE__) != script_mtime
          exec(RbConfig.ruby, __FILE__, *argv)
        end
        render(afl_dir, expected_fuzzers, started_at, page, clear: true)
        if stdin_open
          if IO.select([$stdin], nil, nil, 1.0)
            begin
              key = $stdin.read_nonblock(16)
              case key
              when "1"
                page = 1
              when "2"
                page = 2
              when "\t", " ", "\e[C", "\e[D", "h", "l", "n", "p"
                page = page == 1 ? 2 : 1
              when "q", "Q", "\u0003"
                break
              end
            rescue IO::WaitReadable
              # ignore
            rescue EOFError, IOError, Errno::EBADF
              stdin_open = false
              sleep 1.0
            end
          end
        else
          sleep 1.0
        end
      end
      0
    end
  end
end

if __FILE__ == $PROGRAM_NAME && ENV["STATUS_LIB_ONLY"] != "1"
  RubyFuzzer::Status.run_cli(ARGV)
end
