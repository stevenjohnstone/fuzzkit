#!/usr/bin/env ruby
# frozen_string_literal: true

require "io/console"
require "json"
require "open3"
require "optparse"
require "rbconfig"
require "shellwords"
require "socket"
require "time"

begin
  require "sqlite3"
rescue LoadError
  # Optional: only needed when inspecting local host corpus.db workspaces.
end

require_relative "../runtime/campaign"

module FuzzKitTuiHub
  DEFAULT_REFRESH_SEC = 3.0
  DEFAULT_SNAPSHOT_TIMEOUT_SEC = 2.0

  module Ansi
    RESET = "\e[0m"
    BOLD = "\e[1m"
    DIM = "\e[2m"
    INVERSE = "\e[7m"
    RED = "\e[31m"
    GREEN = "\e[32m"
    YELLOW = "\e[33m"
    BLUE = "\e[34m"
    MAGENTA = "\e[35m"
    CYAN = "\e[36m"
    WHITE = "\e[37m"
    BRIGHT_GREEN = "\e[92m"
    BRIGHT_YELLOW = "\e[93m"
    BRIGHT_CYAN = "\e[96m"
    BRIGHT_WHITE = "\e[97m"
    BG_BLUE = "\e[44m"
    BG_DARK = "\e[48;5;236m"

    module_function

    def wrap(text, *codes, enabled: true)
      return text.to_s unless enabled && !codes.empty?

      "#{codes.join}#{text}#{RESET}"
    end

    def strip(str)
      str.to_s.gsub(/\e\[[0-9;]*[A-Za-z]/, "")
    end

    def visible_len(str)
      strip(str).length
    end
  end

  module Format
    module_function

    def truncate(str, max_len)
      s = str.to_s
      return "" if max_len <= 0
      return s if s.length <= max_len
      return s[0, max_len] if max_len == 1

      "#{s[0, max_len - 1]}…"
    end

    def pad(str, width, align: :left)
      vlen = Ansi.visible_len(str)
      return str if vlen >= width

      pad_str = " " * (width - vlen)
      align == :right ? "#{pad_str}#{str}" : "#{str}#{pad_str}"
    end

    def int(val)
      return "-" if val.nil?

      val.to_i.to_s.reverse.gsub(/(\d{3})(?=\d)/, '\\1,').reverse
    end

    def rate(eps)
      return "-" if eps.nil?

      v = eps.to_f
      if v >= 1_000_000.0
        format("%.1fM/s", v / 1_000_000.0)
      elsif v >= 1_000.0
        format("%.1fk/s", v / 1_000.0)
      elsif v >= 10.0 || v == 0.0
        format("%.0f/s", v)
      else
        format("%.1f/s", v)
      end
    end

    def rss_kb(kb)
      return "-" if kb.nil? || kb.to_i <= 0

      v = kb.to_f
      if v >= 1024.0 * 1024.0
        format("%.1fG", v / (1024.0 * 1024.0))
      elsif v >= 1024.0
        format("%.0fM", v / 1024.0)
      else
        format("%.0fK", v)
      end
    end

    def uptime(sec)
      return "-" if sec.nil? || sec.to_i < 0

      s = sec.to_i
      days = s / 86_400
      hours = (s % 86_400) / 3_600
      mins = (s % 3_600) / 60
      secs = s % 60
      if days > 0
        "#{days}d#{hours}h"
      elsif hours > 0
        "#{hours}h#{mins}m"
      elsif mins > 0
        "#{mins}m#{secs}s"
      else
        "#{secs}s"
      end
    end
  end

  module_function

  def safe_runtime_name
    RubyFuzzer::Campaign::ContainerRuntime.runtime_name
  rescue StandardError
    "none"
  end

  def capture_with_timeout(cmd, timeout_sec: DEFAULT_SNAPSHOT_TIMEOUT_SEC)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout_sec
    Open3.popen3(*cmd) do |stdin, stdout, stderr, wait_thr|
      stdin.close
      out_buf = +""
      err_buf = +""
      out_t = Thread.new do
        out_buf << stdout.read.to_s
      rescue IOError
        nil
      end
      err_t = Thread.new do
        err_buf << stderr.read.to_s
      rescue IOError
        nil
      end

      remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      finished = remaining > 0 ? wait_thr.join(remaining) : nil
      unless finished
        begin
          Process.kill("KILL", wait_thr.pid)
        rescue Errno::ESRCH, Errno::EPERM
          nil
        end
        wait_thr.join(0.2)
        out_t.kill
        err_t.kill
        return [nil, "timeout", false]
      end

      out_t.join(0.2)
      err_t.join(0.2)
      [out_buf, err_buf, wait_thr.value.success?]
    end
  rescue Errno::ENOENT, StandardError => e
    [nil, e.message, false]
  end

  def resolve_guest_workspace(run)
    ws = run["workspace"].to_s.strip
    unless ws.empty?
      return ws if ws.start_with?("/")

      return "/ruby-fuzzer/#{ws}"
    end

    camp = run["campaign"].to_s.strip
    return "/ruby-fuzzer/tmp/fuzz-#{camp.tr('_', '-')}" unless camp.empty?

    nil
  end

  def parse_snapshot_json(raw)
    return nil if raw.nil? || raw.strip.empty?

    parsed = JSON.parse(raw)
    parsed.is_a?(Hash) ? parsed : nil
  rescue JSON::ParserError
    nil
  end

  def query_container_snapshot(cname, guest_ws: nil, timeout_sec: DEFAULT_SNAPSHOT_TIMEOUT_SEC)
    rt = RubyFuzzer::Campaign::ContainerRuntime
    start = Process.clock_gettime(Process::CLOCK_MONOTONIC)

    if guest_ws && !guest_ws.empty?
      cmd = rt.exec_cmd(cname, ["/usr/local/bin/fuzzkit-libafl", "snapshot", guest_ws])
      out, _err, ok = capture_with_timeout(cmd, timeout_sec: timeout_sec)
      snap = ok ? parse_snapshot_json(out) : nil
      return snap if snap
    end

    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - start
    remaining = timeout_sec - elapsed
    return nil if remaining <= 0.15

    find_script = <<~'SH'.tr("\n", " ").strip
      db=$(ls -t /ruby-fuzzer/tmp/*/corpus.db /ruby-fuzzer/tmp/fuzz/corpus.db /work/.fuzzkit/*/corpus.db 2>/dev/null | head -n 1);
      [ -z "$db" ] && exit 1;
      /usr/local/bin/fuzzkit-libafl snapshot "$(dirname "$db")" 2>/dev/null && exit 0;
      ruby -rsqlite3 -rjson -e '
        db = SQLite3::Database.new(ARGV[0], readonly: true, results_as_hash: true); db.busy_timeout = 1000;
        now = Time.now.to_i; ws = db.execute("SELECT * FROM worker_stats");
        st = ws.map { |w| w["start_time"].to_i }.select(&:positive?);
        cl = db.execute("SELECT status, COUNT(*) AS c FROM clusters GROUP BY status") rescue [];
        cr = db.get_first_value("SELECT COUNT(*) FROM crashes").to_i rescue 0;
        puts JSON.generate({
          "db_ready" => true,
          "workers_total" => ws.size,
          "workers_alive" => ws.count { |w| (now - w["updated_at"].to_i) <= 60 },
          "uptime_sec" => st.empty? ? 0 : [now - st.min, 0].max,
          "total_execs" => ws.sum { |w| w["execs"].to_i },
          "fleet_eps" => ws.sum { |w| w["execs_per_sec"].to_f },
          "max_edges" => ws.map { |w| w["edges"].to_i }.max || 0,
          "open_clusters" => cl.select { |r| r["status"].to_s.downcase == "open" }.sum { |r| r["c"].to_i },
          "fixed_clusters" => cl.select { |r| r["status"].to_s.downcase == "fixed" }.sum { |r| r["c"].to_i },
          "total_crashes" => cr.positive? ? cr : ws.sum { |w| w["crashes"].to_i },
          "total_rss_kb" => ws.sum { |w| w["rss_kb"].to_i }
        })
      ' "$db"
    SH
    cmd = rt.exec_cmd(cname, ["sh", "-c", find_script])
    out, _err, ok = capture_with_timeout(cmd, timeout_sec: remaining)
    ok ? parse_snapshot_json(out) : nil
  rescue StandardError
    nil
  end

  def query_local_snapshot(db_path)
    return nil unless defined?(SQLite3::Database) && File.file?(db_path)

    db = SQLite3::Database.new(db_path, readonly: true, results_as_hash: true)
    db.busy_timeout = 1000
    snap = {}

    begin
      workers = db.execute("SELECT * FROM worker_stats")
      now = Time.now.to_i
      snap["workers_total"] = workers.size
      snap["workers_alive"] = workers.count { |w| (now - w["updated_at"].to_i) <= 30 }
      snap["total_execs"] = workers.sum { |w| w["execs"].to_i }
      snap["fleet_eps"] = workers.sum { |w| w["execs_per_sec"].to_f }
      snap["max_edges"] = workers.map { |w| w["edges"].to_i }.max || 0
      snap["total_rss_kb"] = workers.sum { |w| w["rss_kb"].to_i }
      started_vals = workers.map { |w| w["start_time"].to_i }.select(&:positive?)
      snap["uptime_sec"] = started_vals.empty? ? nil : [now - started_vals.min, 0].max
    rescue SQLite3::Exception
      nil
    end

    begin
      snap["unique_blobs"] = db.get_first_value("SELECT COUNT(*) FROM blobs").to_i
    rescue SQLite3::Exception
      nil
    end

    begin
      snap["open_clusters"] = db.get_first_value("SELECT COUNT(*) FROM clusters WHERE status = 'open'").to_i
      snap["fixed_clusters"] = db.get_first_value("SELECT COUNT(*) FROM clusters WHERE status = 'fixed'").to_i
    rescue SQLite3::Exception
      nil
    end

    begin
      snap["total_crashes"] = db.get_first_value("SELECT COUNT(*) FROM crashes").to_i
    rescue SQLite3::Exception
      nil
    end

    snap.empty? ? nil : snap
  rescue StandardError
    nil
  ensure
    db&.close
  end

  def discover_runs(fuzz_root: RubyFuzzer::Topology.locate_fuzz_root, query_live: true, snapshot_timeout: DEFAULT_SNAPSHOT_TIMEOUT_SEC)
    runs = []
    seen_containers = {}
    seen_run_ids = {}

    hermetic_runs = begin
      RubyFuzzer::Campaign::WorkspaceBackend.list_runs
    rescue StandardError
      []
    end

    hermetic_runs.each do |r|
      rid = r["run_id"].to_s
      next if rid.empty?

      entry = {
        "run_id" => rid,
        "campaign" => r["campaign"].to_s.empty? ? rid : r["campaign"].to_s,
        "campaign_file" => r["campaign_file"],
        "workspace" => r["workspace"],
        "status" => r["status"].to_s == "running" ? "running" : "stopped",
        "container" => r["container"],
        "volume" => r["volume"],
        "created_at" => r["created_at"],
        "source" => :hermetic,
        "snapshot" => nil
      }
      runs << entry
      seen_run_ids[rid] = true
      seen_containers[entry["container"]] = true if entry["container"]
    end

    containers = begin
      RubyFuzzer::Campaign::ContainerRuntime.list_containers
    rescue StandardError
      []
    end

    containers.each do |c|
      cname = c["name"].to_s
      next if cname.empty? || seen_containers[cname]

      rid = c["run_id"].to_s
      rid = cname.delete_prefix("ruby-fuzzer-run-").delete_prefix("ruby-fuzzer-") if rid.empty?
      next if seen_run_ids[rid]

      running = c["status"].to_s.downcase.include?("up") || c["status"].to_s.downcase == "running"
      camp = c["campaign"].to_s
      camp = rid if camp.empty?

      runs << {
        "run_id" => rid,
        "campaign" => camp,
        "campaign_file" => c["campaign_file"],
        "workspace" => c["workspace"],
        "status" => running ? "running" : "stopped",
        "container" => cname,
        "volume" => nil,
        "source" => :container,
        "snapshot" => nil
      }
      seen_containers[cname] = true
      seen_run_ids[rid] = true
    end

    if fuzz_root && Dir.exist?(fuzz_root)
      patterns = [
        File.join(fuzz_root, "tmp", "fuzz-*", "corpus.db"),
        File.join(fuzz_root, "tmp", "fuzz", "corpus.db")
      ]
      patterns.flat_map { |p| Dir.glob(p) }.uniq.sort.each do |db_path|
        ws_dir = File.dirname(db_path)
        base = File.basename(ws_dir)
        camp = base.delete_prefix("fuzz-")
        camp = "default" if camp.empty?
        runs << {
          "run_id" => "local:#{base}",
          "campaign" => camp,
          "workspace" => ws_dir,
          "local_dir" => ws_dir,
          "db_path" => db_path,
          "status" => "local",
          "container" => nil,
          "volume" => nil,
          "source" => :local,
          "snapshot" => query_local_snapshot(db_path)
        }
      end
    end

    if query_live
      running_entries = runs.select { |r| r["status"] == "running" && r["container"] }
      threads = running_entries.map do |entry|
        Thread.new(entry) do |r|
          guest_ws = resolve_guest_workspace(r)
          r["snapshot"] = query_container_snapshot(r["container"], guest_ws: guest_ws, timeout_sec: snapshot_timeout)
        end
      end
      threads.each { |t| t.join(snapshot_timeout + 0.5) }
    end

    sort_runs(runs)
  end

  def sort_runs(runs)
    order = { "running" => 0, "local" => 1, "stopped" => 2 }
    runs.sort_by { |r| [order.fetch(r["status"].to_s, 3), r["run_id"].to_s] }
  end

  def find_free_port(start_port = 8080, attempts = 50)
    attempts.times do |offset|
      port = start_port + offset
      begin
        srv = TCPServer.new("127.0.0.1", port)
        srv.close
        return port
      rescue Errno::EADDRINUSE, Errno::EACCES
        next
      end
    end
    0
  end

  def locate_local_libafl_bin
    candidates = [
      ENV["FUZZKIT_LIBAFL_BIN"],
      "/usr/local/bin/fuzzkit-libafl"
    ].compact.reject(&:empty?)
    candidates.each { |p| return p if File.executable?(p) && !File.directory?(p) }
    ENV.fetch("PATH", "").split(File::PATH_SEPARATOR).each do |dir|
      next if dir.empty?

      p = File.join(dir, "fuzzkit-libafl")
      return p if File.executable?(p) && !File.directory?(p)
    end
    nil
  end

  class App
    attr_reader :runs, :selected, :confirm, :toast, :last_refresh, :monitors

    def initialize(
      discover: nil,
      runtime_name: nil,
      fuzz_root: nil,
      on_attach: nil,
      on_stop: nil,
      on_triage: nil,
      on_monitor: nil,
      on_delete: nil,
      now_proc: -> { Time.now }
    )
      @fuzz_root = fuzz_root || RubyFuzzer::Topology.locate_fuzz_root
      @discover = discover || -> { FuzzKitTuiHub.discover_runs(fuzz_root: @fuzz_root) }
      @runtime_name_source = runtime_name || -> { FuzzKitTuiHub.safe_runtime_name }
      @on_attach = on_attach
      @on_stop = on_stop || method(:default_stop)
      @on_triage = on_triage || method(:default_triage)
      @on_monitor = on_monitor || method(:default_monitor)
      @on_delete = on_delete || method(:default_delete)
      @now_proc = now_proc

      @runs = []
      @selected = 0
      @confirm = nil
      @toast = nil
      @last_refresh = nil
      @monitors = {}
      @quitting = false
      @mutex = Mutex.new
    end

    def quitting?
      @quitting
    end

    def runtime_name
      @runtime_name_source.respond_to?(:call) ? @runtime_name_source.call.to_s : @runtime_name_source.to_s
    end

    def refresh!
      prev_id = selected_run&.dig("run_id")
      discovered = Array(@discover.call).map { |r| normalize_run(r) }
      @runs = FuzzKitTuiHub.sort_runs(discovered)
      if prev_id && (idx = @runs.index { |r| r["run_id"] == prev_id })
        @selected = idx
      else
        clamp_selection!
      end
      @last_refresh = @now_proc.call
      @runs
    end

    def selected_run
      return nil if @runs.empty?

      @runs[@selected]
    end

    def set_toast(text, level: :info)
      @mutex.synchronize do
        @toast = { text: text.to_s, level: level, at: @now_proc.call }
      end
    end

    def current_toast
      @mutex.synchronize { @toast&.dup }
    end

    def handle_key(key)
      return nil if key.nil?

      if key == "\u0003"
        @quitting = true
        return :quit
      end

      if @confirm
        return handle_confirm_key(key)
      end

      case key
      when "q", "Q"
        @quitting = true
        :quit
      when "j", :down
        move_down
        :moved
      when "k", :up
        move_up
        :moved
      when "g"
        @selected = 0
        :moved
      when "G"
        @selected = [@runs.size - 1, 0].max
        :moved
      when "r", "R"
        refresh!
        set_toast("Refreshed (#{@runs.size} run#{'s' unless @runs.size == 1}).", level: :info)
        :refreshed
      when "\r", "\n", :enter
        run = selected_run
        unless run
          set_toast("No campaign selected.", level: :warn)
          return :noop
        end
        if @on_attach
          @on_attach.call(run)
        end
        :attach
      when "x"
        request_stop
      when "d"
        request_delete
      when "t"
        trigger_triage
      when "m"
        trigger_monitor
      else
        :noop
      end
    end

    def move_down
      return if @runs.empty?

      @selected = [@selected + 1, @runs.size - 1].min
    end

    def move_up
      return if @runs.empty?

      @selected = [@selected - 1, 0].max
    end

    def render_frame(width: 120, height: 30, color: true)
      w = [width.to_i, 76].max
      inner = w - 2
      lines = []

      running_count = @runs.count { |r| r["status"] == "running" }
      total_count = @runs.size
      ts = (@last_refresh || @now_proc.call).strftime("%H:%M:%S")

      # Top border
      lines << Ansi.wrap("┌#{'─' * inner}┐", Ansi::CYAN, enabled: color)

      # Header bar
      left_hdr = " #{Ansi.wrap('fuzzkit', Ansi::BOLD, Ansi::BRIGHT_CYAN, enabled: color)} #{Ansi.wrap('— Campaigns Hub', Ansi::BOLD, Ansi::BRIGHT_WHITE, enabled: color)}"
      rt_badge = Ansi.wrap("runtime: #{runtime_name}", Ansi::DIM, enabled: color)
      cnt_badge = if running_count > 0
                    Ansi.wrap("#{running_count} running", Ansi::BRIGHT_GREEN, enabled: color) +
                      Ansi.wrap(" / #{total_count} total", Ansi::DIM, enabled: color)
                  else
                    Ansi.wrap("0 running / #{total_count} total", Ansi::DIM, enabled: color)
                  end
      right_hdr = "#{rt_badge}  #{cnt_badge}  #{Ansi.wrap(ts, Ansi::DIM, enabled: color)} "
      gap = [inner - Ansi.visible_len(left_hdr) - Ansi.visible_len(right_hdr), 1].max
      hdr_content = "#{left_hdr}#{' ' * gap}#{right_hdr}"
      lines << box_line(hdr_content, inner, color: color)

      # Header separator
      lines << Ansi.wrap("├#{'─' * inner}┤", Ansi::CYAN, enabled: color)

      # Column layout
      cols = compute_columns(inner)
      header_cells = cols.map do |col|
        label = Format.truncate(col[:label], col[:w])
        padded = Format.pad(label, col[:w], align: col[:align])
        Ansi.wrap(padded, Ansi::BOLD, Ansi::CYAN, enabled: color)
      end
      lines << box_line("  #{header_cells.join(' ')}", inner, color: color)
      lines << box_line(Ansi.wrap("─" * (inner - 2), Ansi::DIM, enabled: color).then { |s| " #{s} " }, inner, color: color)

      # Table body
      reserved = 8 # top, hdr, sep, colhdr, colsep, sep, footer, bottom
      reserved += 1 if @confirm
      reserved += 1 if current_toast
      max_rows = [height.to_i - reserved, 3].max

      if @runs.empty?
        empty_msg = " No campaigns or workspaces discovered. Start one with ./campaigns/<name>.rb run -d"
        lines << box_line(Ansi.wrap(Format.truncate(empty_msg, inner), Ansi::DIM, enabled: color), inner, color: color)
      else
        start_idx = 0
        if @selected >= max_rows
          start_idx = @selected - max_rows + 1
        end
        visible_runs = @runs[start_idx, max_rows] || []
        visible_runs.each_with_index do |run, i|
          idx = start_idx + i
          is_sel = (idx == @selected)
          lines << render_row(run, cols, inner, selected: is_sel, color: color)
        end
      end

      # Confirmation prompt bar
      if @confirm
        lines << Ansi.wrap("├#{'─' * inner}┤", Ansi::YELLOW, enabled: color)
        prompt_text = " ⚠ #{@confirm[:message]}"
        lines << box_line(Ansi.wrap(Format.truncate(prompt_text, inner), Ansi::BOLD, Ansi::BRIGHT_YELLOW, enabled: color), inner, color: color)
      end

      # Toast / status bar
      if (t = current_toast)
        lines << Ansi.wrap("├#{'─' * inner}┤", Ansi::CYAN, enabled: color)
        toast_color = case t[:level]
                      when :ok then Ansi::BRIGHT_GREEN
                      when :warn then Ansi::BRIGHT_YELLOW
                      when :error then Ansi::RED
                      else Ansi::BRIGHT_CYAN
                      end
        toast_text = " #{t[:text]}"
        lines << box_line(Ansi.wrap(Format.truncate(toast_text, inner), toast_color, enabled: color), inner, color: color)
      end

      # Footer bar
      lines << Ansi.wrap("├#{'─' * inner}┤", Ansi::CYAN, enabled: color)
      footer = if @confirm
                 " [y] Confirm  [n/Esc] Cancel  [Ctrl+C] Quit"
               else
                 " [↑/↓ j/k] Select  [Enter] Attach TUI  [x] Stop  [t] Triage  [m] Monitor  [d] Delete  [r] Refresh  [q] Quit"
               end
      lines << box_line(Ansi.wrap(Format.truncate(footer, inner), Ansi::DIM, enabled: color), inner, color: color)
      lines << Ansi.wrap("└#{'─' * inner}┘", Ansi::CYAN, enabled: color)

      lines.join("\n")
    end

    def cleanup!
      @monitors.each_value do |info|
        pid = info[:pid]
        next unless pid

        begin
          Process.kill("TERM", pid)
        rescue Errno::ESRCH, Errno::EPERM
          nil
        end
      end
      @monitors.clear
    end

    private

    def normalize_run(r)
      h = r.transform_keys(&:to_s)
      h["status"] = (h["status"] || "stopped").to_s
      h["run_id"] = (h["run_id"] || h["container"] || "unknown").to_s
      h["campaign"] = (h["campaign"] || h["run_id"]).to_s
      if h["snapshot"].is_a?(Hash)
        h["snapshot"] = h["snapshot"].transform_keys(&:to_s)
      end
      h
    end

    def clamp_selection!
      if @runs.empty?
        @selected = 0
      else
        @selected = [[@selected, 0].max, @runs.size - 1].min
      end
    end

    def handle_confirm_key(key)
      pending = @confirm
      case key
      when "y", "Y"
        @confirm = nil
        execute_confirmed(pending)
      else
        @confirm = nil
        set_toast("Cancelled.", level: :info)
        :cancelled
      end
    end

    def execute_confirmed(pending)
      run = pending[:run]
      case pending[:action]
      when :stop
        ok, msg = @on_stop.call(run)
        set_toast(msg || (ok ? "Stopped #{run['run_id']}." : "Failed to stop #{run['run_id']}."), level: ok ? :ok : :error)
        refresh! if ok
        :stopped
      when :delete
        ok, msg = @on_delete.call(run)
        set_toast(msg || (ok ? "Deleted #{run['run_id']}." : "Failed to delete #{run['run_id']}."), level: ok ? :ok : :error)
        refresh! if ok
        :deleted
      else
        :noop
      end
    end

    def request_stop
      run = selected_run
      unless run
        set_toast("No campaign selected.", level: :warn)
        return :noop
      end
      unless run["status"] == "running" && run["container"]
        set_toast("Selected run '#{run['run_id']}' is not running.", level: :warn)
        return :noop
      end

      @confirm = {
        action: :stop,
        run: run,
        message: "Stop running container '#{run['container']}' (#{run['run_id']})? [y/N]"
      }
      :confirm
    end

    def request_delete
      run = selected_run
      unless run
        set_toast("No campaign selected.", level: :warn)
        return :noop
      end
      if run["status"] == "running"
        set_toast("Cannot delete running run '#{run['run_id']}' — stop it first with 'x'.", level: :warn)
        return :noop
      end
      unless run["volume"] && !run["volume"].to_s.empty?
        set_toast("Selected run '#{run['run_id']}' has no removable hermetic volume.", level: :warn)
        return :noop
      end

      @confirm = {
        action: :delete,
        run: run,
        message: "Delete stopped volume '#{run['volume']}' (#{run['run_id']})? [y/N]"
      }
      :confirm
    end

    def trigger_triage
      run = selected_run
      unless run
        set_toast("No campaign selected.", level: :warn)
        return :noop
      end
      unless run["status"] == "running" && run["container"]
        set_toast("Triage requires a running container.", level: :warn)
        return :noop
      end

      ok, msg = @on_triage.call(run)
      set_toast(msg || (ok ? "Triage triggered for #{run['run_id']}." : "Triage failed for #{run['run_id']}."), level: ok ? :info : :error)
      :triage
    end

    def trigger_monitor
      run = selected_run
      unless run
        set_toast("No campaign selected.", level: :warn)
        return :noop
      end

      ok, msg = @on_monitor.call(run)
      set_toast(msg || (ok ? "Monitor started." : "Failed to start monitor."), level: ok ? :ok : :error)
      :monitor
    end

    def default_stop(run)
      cname = run["container"]
      rid = run["run_id"]
      rt = RubyFuzzer::Campaign::ContainerRuntime
      Thread.new do
        ok = if rt.respond_to?(:stop_container!)
               rt.stop_container!(cname)
             else
               RubyFuzzer::Campaign.stop_container!(cname, quiet: true)
             end
        if ok
          set_toast("Stopped '#{rid}' (#{cname}).", level: :ok)
          refresh!
        else
          set_toast("Container '#{cname}' was not running.", level: :warn)
        end
      rescue StandardError => e
        set_toast("Stop failed for '#{rid}': #{e.message}", level: :error)
      end
      [true, "Stopping '#{rid}' (#{cname})..."]
    end

    def default_delete(run)
      vol = run["volume"]
      rid = run["run_id"]
      rt = RubyFuzzer::Campaign::ContainerRuntime
      Thread.new do
        if rt.respond_to?(:remove_volume!)
          rt.remove_volume!(vol)
        else
          rt.volume_rm(vol)
        end
        set_toast("Deleted volume '#{vol}' (#{rid}).", level: :ok)
        refresh!
      rescue StandardError => e
        set_toast("Delete failed for '#{rid}': #{e.message}", level: :error)
      end
      [true, "Deleting volume '#{vol}'..."]
    end

    def default_triage(run)
      cname = run["container"]
      rid = run["run_id"]
      guest_ws = FuzzKitTuiHub.resolve_guest_workspace(run) || "/ruby-fuzzer/tmp/fuzz-#{run['campaign']}"
      cmd = RubyFuzzer::Campaign::ContainerRuntime.exec_cmd(
        cname,
        ["ruby", "/ruby-fuzzer/runtime/live_triage.rb", "--workspace", guest_ws, "--once"],
        workdir: "/ruby-fuzzer"
      )
      Thread.new do
        _out, err, st = Open3.capture3(*cmd)
        if st.success?
          set_toast("Triage completed for '#{rid}'.", level: :ok)
        else
          msg = err.to_s.lines.first.to_s.strip
          msg = "exit #{st.exitstatus}" if msg.empty?
          set_toast("Triage failed for '#{rid}': #{msg}", level: :error)
        end
      rescue StandardError => e
        set_toast("Triage error for '#{rid}': #{e.message}", level: :error)
      end
      [true, "Triage started in background for '#{rid}'..."]
    end

    def default_monitor(run)
      rid = run["run_id"]
      existing = @monitors[rid]
      if existing && process_alive?(existing[:pid])
        return [true, "Monitor already running for '#{rid}': #{existing[:url]}"]
      end

      port = FuzzKitTuiHub.find_free_port(8080)
      return [false, "No free local port available for monitor."] if port <= 0

      campaign_bin = File.join(@fuzz_root, "bin", "campaign.rb")
      args = if run["source"] == :local && run["local_dir"]
               [RbConfig.ruby, campaign_bin, "monitor", "--fuzz-dir", run["local_dir"], "--port", port.to_s]
             else
               [RbConfig.ruby, campaign_bin, "monitor", "--run-id", rid, "--port", port.to_s]
             end
      pid = Process.spawn(*args, chdir: @fuzz_root, in: File::NULL, out: File::NULL, err: File::NULL)
      Process.detach(pid)
      url = "http://127.0.0.1:#{port}"
      @monitors[rid] = { pid: pid, port: port, url: url }
      [true, "Monitor launched for '#{rid}': #{url}"]
    rescue StandardError => e
      [false, "Monitor failed: #{e.message}"]
    end

    def process_alive?(pid)
      return false unless pid

      Process.kill(0, pid)
      true
    rescue Errno::ESRCH, Errno::EPERM
      false
    end

    def compute_columns(inner)
      # 2 chars left prefix ("▸ " or "  ") + 9 single-space separators = 11 chars overhead
      avail = inner - 11
      fixed = if inner < 96
                [
                  { key: :state,    label: "STATE",  w: 7, align: :left },
                  { key: :workers,  label: "WRK",    w: 5, align: :right },
                  { key: :eps,      label: "EXEC/S", w: 7, align: :right },
                  { key: :edges,    label: "EDGES",  w: 6, align: :right },
                  { key: :clusters, label: "CLST",   w: 5, align: :right },
                  { key: :crashes,  label: "CRSH",   w: 5, align: :right },
                  { key: :rss,      label: "RSS",    w: 5, align: :right },
                  { key: :uptime,   label: "UP",     w: 6, align: :right }
                ]
              else
                [
                  { key: :state,    label: "STATE",    w: 7, align: :left },
                  { key: :workers,  label: "WORKERS",  w: 7, align: :right },
                  { key: :eps,      label: "EXECS/S",  w: 8, align: :right },
                  { key: :edges,    label: "EDGES",    w: 8, align: :right },
                  { key: :clusters, label: "CLUSTERS", w: 8, align: :right },
                  { key: :crashes,  label: "CRASHES",  w: 7, align: :right },
                  { key: :rss,      label: "RSS",      w: 6, align: :right },
                  { key: :uptime,   label: "UPTIME",   w: 7, align: :right }
                ]
              end
      fixed_sum = fixed.sum { |c| c[:w] }
      flex = [avail - fixed_sum, 12].max
      run_w = [(flex * 0.62).to_i, 7].max
      camp_w = [flex - run_w, 5].max

      [
        { key: :run_id,   label: "RUN ID",   w: run_w,  align: :left },
        { key: :campaign, label: "CAMPAIGN", w: camp_w, align: :left },
        *fixed
      ]
    end

    def render_row(run, cols, inner, selected:, color:)
      snap = run["snapshot"].is_a?(Hash) ? run["snapshot"] : nil
      state = run["status"].to_s

      workers_str = if snap && !snap["workers_total"].nil?
                      "#{snap['workers_alive'].to_i}/#{snap['workers_total'].to_i}"
                    else
                      "-"
                    end
      clusters_str = if snap && (!snap["open_clusters"].nil? || !snap["fixed_clusters"].nil?)
                       "#{snap['open_clusters'].to_i}/#{snap['fixed_clusters'].to_i}"
                     else
                       "-"
                     end

      raw_vals = {
        run_id: run["run_id"].to_s,
        campaign: run["campaign"].to_s,
        state: state.upcase,
        workers: workers_str,
        eps: snap ? Format.rate(snap["fleet_eps"]) : "-",
        edges: snap ? Format.int(snap["max_edges"]) : "-",
        clusters: clusters_str,
        crashes: snap ? Format.int(snap["total_crashes"]) : "-",
        rss: snap ? Format.rss_kb(snap["total_rss_kb"]) : "-",
        uptime: snap ? Format.uptime(snap["uptime_sec"]) : "-"
      }

      cells = cols.map do |col|
        txt = Format.truncate(raw_vals[col[:key]], col[:w])
        padded = Format.pad(txt, col[:w], align: col[:align])
        if selected
          padded
        elsif col[:key] == :state
          case state
          when "running" then Ansi.wrap(padded, Ansi::BOLD, Ansi::BRIGHT_GREEN, enabled: color)
          when "local"   then Ansi.wrap(padded, Ansi::CYAN, enabled: color)
          else                Ansi.wrap(padded, Ansi::DIM, enabled: color)
          end
        elsif col[:key] == :crashes && snap && snap["total_crashes"].to_i > 0
          Ansi.wrap(padded, Ansi::BOLD, Ansi::RED, enabled: color)
        elsif state == "stopped"
          Ansi.wrap(padded, Ansi::DIM, enabled: color)
        else
          padded
        end
      end

      prefix = selected ? "▸ " : "  "
      row_str = "#{prefix}#{cells.join(' ')}"
      if selected
        padded_row = Format.pad(row_str, inner)
        row_str = Ansi.wrap(padded_row, Ansi::BOLD, Ansi::BG_DARK, Ansi::BRIGHT_WHITE, enabled: color)
      end
      box_line(row_str, inner, color: color)
    end

    def box_line(content, inner, color: true)
      border = Ansi.wrap("│", Ansi::CYAN, enabled: color)
      vlen = Ansi.visible_len(content)
      body = if vlen > inner
               Format.truncate(Ansi.strip(content), inner)
             elsif vlen < inner
               "#{content}#{' ' * (inner - vlen)}"
             else
               content
             end
      "#{border}#{body}#{border}"
    end
  end

  class Runner
    def initialize(app:, fuzz_root:, refresh_sec: DEFAULT_REFRESH_SEC, color: true)
      @app = app
      @fuzz_root = fuzz_root
      @refresh_sec = refresh_sec
      @color = color
    end

    def run_once(io = $stdout)
      @app.refresh!
      width, height = terminal_size
      io.puts @app.render_frame(width: width, height: height, color: @color)
      0
    end

    def run_interactive
      return run_once unless $stdin.tty? && $stdout.tty?

      @app.refresh!
      last_auto_refresh = Process.clock_gettime(Process::CLOCK_MONOTONIC)

      enter_alt_screen
      begin
        $stdin.raw do
          until @app.quitting?
            draw_screen
            now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
            wait = [@refresh_sec - (now - last_auto_refresh), 0.1].max
            if IO.select([$stdin], nil, nil, wait)
              key = read_key($stdin)
              result = @app.handle_key(key)
              if result == :attach
                run = @app.selected_run
                drill_down(run) if run
                @app.refresh!
                last_auto_refresh = Process.clock_gettime(Process::CLOCK_MONOTONIC)
              end
            else
              @app.refresh!
              last_auto_refresh = Process.clock_gettime(Process::CLOCK_MONOTONIC)
            end
          end
        end
      ensure
        leave_alt_screen
        @app.cleanup!
      end
      0
    end

    private

    def terminal_size
      return [120, 30] unless $stdout.tty?

      rows, cols = $stdout.winsize
      [cols > 0 ? cols : 120, rows > 0 ? rows : 30]
    rescue StandardError
      [120, 30]
    end

    def enter_alt_screen
      $stdout.write("\e[?1049h\e[?25l\e[2J\e[H")
      $stdout.flush
    end

    def leave_alt_screen
      $stdout.write("\e[?25h\e[?1049l")
      $stdout.flush
    end

    def draw_screen
      width, height = terminal_size
      frame = @app.render_frame(width: width, height: height, color: @color)
      $stdout.write("\e[H\e[2J#{frame}")
      $stdout.flush
    end

    def read_key(io)
      ch = io.read_nonblock(1)
      return ch unless ch == "\e"

      if IO.select([io], nil, nil, 0.05)
        seq = ch + io.read_nonblock(1)
        if seq == "\e[" && IO.select([io], nil, nil, 0.05)
          code = io.read_nonblock(1)
          return :up if code == "A"
          return :down if code == "B"
          return :right if code == "C"
          return :left if code == "D"
        end
      end
      "\e"
    rescue IO::WaitReadable, EOFError
      nil
    end

    def drill_down(run)
      if run["status"] == "running" && run["container"]
        cname = run["container"]
        guest_ws = FuzzKitTuiHub.resolve_guest_workspace(run) || "/ruby-fuzzer/tmp/fuzz-#{run['campaign']}"
        title = run["campaign"] || run["run_id"]
        cmd = RubyFuzzer::Campaign::ContainerRuntime.exec_cmd(
          cname,
          ["/usr/local/bin/fuzzkit-libafl", "tui", guest_ws, "--title", title],
          interactive: true,
          tty: true
        )
        ok = with_restored_terminal { system(*cmd) }
        unless ok
          @app.set_toast("Failed to attach to '#{cname}' (fuzzkit-libafl tui exited non-zero).", level: :error)
        end
      elsif run["source"] == :local && run["local_dir"]
        libafl = FuzzKitTuiHub.locate_local_libafl_bin
        status_rb = File.join(@fuzz_root, "runtime", "status.rb")
        if libafl
          with_restored_terminal { system(libafl, "tui", run["local_dir"], "--title", run["campaign"]) }
        elsif File.file?(status_rb)
          with_restored_terminal do
            system(RbConfig.ruby, status_rb, run["local_dir"])
            $stdout.write("\nPress any key to return to Campaigns Hub...")
            $stdout.flush
            $stdin.getch
          end
        else
          @app.set_toast("Local workspace: #{run['local_dir']} (no local fuzzkit-libafl binary).", level: :info)
        end
      else
        @app.set_toast("Run '#{run['run_id']}' is stopped. Pull artifacts: ./bin/campaign.rb pull --run-id #{run['run_id']}", level: :info)
      end
    end

    def with_restored_terminal
      $stdin.cooked! if $stdin.respond_to?(:cooked!)
      leave_alt_screen
      yield
    ensure
      enter_alt_screen
      $stdin.raw! if $stdin.respond_to?(:raw!)
    end
  end

  def run_cli(argv = ARGV)
    opts = {
      once: false,
      color: ENV["NO_COLOR"].to_s.empty?,
      refresh: DEFAULT_REFRESH_SEC
    }
    parser = OptionParser.new do |op|
      op.banner = "Usage: #{File.basename($PROGRAM_NAME)} [options]"
      op.on("--once", "Render one frame to stdout and exit 0") { opts[:once] = true }
      op.on("--no-color", "Disable ANSI color output") { opts[:color] = false }
      op.on("--refresh SEC", Float, "Auto-refresh interval in seconds (default: #{DEFAULT_REFRESH_SEC})") { |v| opts[:refresh] = [v, 0.5].max }
      op.on("-h", "--help", "Show help") { puts op; return 0 }
    end
    parser.parse!(argv.dup)

    fuzz_root = RubyFuzzer::Topology.locate_fuzz_root
    app = App.new(fuzz_root: fuzz_root)
    runner = Runner.new(app: app, fuzz_root: fuzz_root, refresh_sec: opts[:refresh], color: opts[:color])
    opts[:once] ? runner.run_once : runner.run_interactive
  end
end

exit(FuzzKitTuiHub.run_cli(ARGV)) if __FILE__ == $PROGRAM_NAME
