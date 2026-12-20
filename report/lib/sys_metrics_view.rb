# frozen_string_literal: true

require "cgi/escape"
require "json"
require_relative "charts"
require_relative "helpers"

module RubyFuzzerReport
  # Renders container system-health charts (CPU breakdown, RAM/Swap/Forkserver
  # parent VmSwap, and anomaly summary pills) from <workspace>/report/sys_metrics.jsonl.
  module SysMetricsView
    module_function

    def load_samples(path)
      return [] unless path && File.file?(path)

      samples = []
      File.foreach(path) do |line|
        line = line.strip
        next if line.empty?

        rec = JSON.parse(line)
        samples << rec if rec.is_a?(Hash) && rec["ts"]
      rescue JSON::ParserError
        next
      end
      samples
    end

    def render_section(samples, baseline_ts: nil)
      return "" if samples.nil? || samples.size < 2

      t0 = baseline_ts ? baseline_ts.to_f : samples.first["ts"].to_f
      x_of = ->(s) { [(s["ts"].to_f - t0), 0.0].max }

      cpu_rows = samples.select { |s| s.key?("us_pct") && s.key?("sy_pct") }
      cpu_chart = Charts.render_svg_chart(
        title: "Container CPU Breakdown",
        subtitle: "User vs kernel (sy%) vs I/O wait (wa%) across the campaign",
        y_format: :percent,
        series: [
          { name: "user %",   color: "#22c55e", points: cpu_rows.map { |s| [x_of[s], s["us_pct"].to_f] } },
          { name: "sys %",    color: "#ef4444", points: cpu_rows.map { |s| [x_of[s], s["sy_pct"].to_f] } },
          { name: "iowait %", color: "#f59e0b", points: cpu_rows.map { |s| [x_of[s], s["iowait_pct"].to_f] } },
          { name: "steal %",  color: "#a855f7", points: cpu_rows.map { |s| [x_of[s], s["steal_pct"].to_f] } }
        ]
      )

      mem_chart = Charts.render_svg_chart(
        title: "Memory, Swap & Forkserver Parent Swap",
        subtitle: "Container RAM/Swap (MiB) and max fuzz.* forkserver parent VmSwap (MiB)",
        y_format: :compact,
        series: [
          { name: "Mem Used (MiB)",      color: "#38bdf8", points: samples.filter_map { |s| s["mem_used_mb"] ? [x_of[s], s["mem_used_mb"].to_f] : nil } },
          { name: "Swap Used (MiB)",     color: "#ef4444", points: samples.filter_map { |s| s["swap_used_mb"] ? [x_of[s], s["swap_used_mb"].to_f] : nil } },
          { name: "Parent RSS Sum (MiB)", color: "#a855f7", points: samples.filter_map { |s| s["sum_parent_rss_mb"] ? [x_of[s], s["sum_parent_rss_mb"].to_f] : nil } },
          { name: "Max Parent Swap (MiB)", color: "#f97316", points: samples.filter_map { |s| s["max_parent_swap_kb"] ? [x_of[s], (s["max_parent_swap_kb"].to_f / 1024.0).round(2)] : nil } }
        ]
      )

      peak_sy = cpu_rows.map { |s| s["sy_pct"].to_f }.max || 0.0
      peak_swap = samples.map { |s| s["swap_used_mb"].to_f }.max || 0.0
      peak_pswap_kb = samples.map { |s| s["max_parent_swap_kb"].to_i }.max || 0
      peak_vmas = samples.map { |s| s["max_parent_vmas"].to_i }.max || 0
      peak_threads = samples.map { |s| s["threads"].to_i }.max || 0
      peak_zombies = samples.map { |s| s["zombies"].to_i }.max || 0
      peak_tmpfs = samples.filter_map { |s| s["tmpfs_used_mb"]&.to_i }.max
      min_disk = samples.filter_map { |s| s["disk_avail_mb"]&.to_i }.min
      sleep_gaps = samples.count { |s| s["dt_wall_s"].to_f > 90.0 }

      pills = []
      sy_cls = peak_sy >= 40.0 ? "text-danger" : ""
      pills << %(<span>Peak sys CPU: <strong class="#{sy_cls}">#{format('%.1f%%', peak_sy)}</strong></span>)
      swap_cls = peak_swap > 0 ? "text-danger" : ""
      pills << %(<span>Peak Swap: <strong class="#{swap_cls}">#{format('%.0f MiB', peak_swap)}</strong></span>)
      pswap_cls = peak_pswap_kb > 0 ? "text-danger" : ""
      pills << %(<span>Max Parent VmSwap: <strong class="#{pswap_cls}">#{Helpers.format_int(peak_pswap_kb)} KiB</strong></span>)
      pills << %(<span>Max Parent VMAs: <strong>#{Helpers.format_int(peak_vmas)}</strong></span>)
      pills << %(<span>Peak Threads/Zombies: <strong>#{Helpers.format_int(peak_threads)}</strong> / <strong>#{Helpers.format_int(peak_zombies)}</strong></span>)
      pills << %(<span>Peak /tmp: <strong>#{Helpers.format_int(peak_tmpfs)} MiB</strong></span>) if peak_tmpfs
      pills << %(<span>Min Disk Avail: <strong>#{Helpers.format_int(min_disk)} MiB</strong></span>) if min_disk
      pills << %(<span class="text-danger">Host sleep / pause gaps (&gt;90s): <strong>#{sleep_gaps}</strong></span>) if sleep_gaps > 0

      <<~HTML
        <div class="table-card" style="padding:12px 16px;margin-bottom:16px;">
          <div style="display:flex;flex-wrap:wrap;gap:16px;font-size:0.82rem;align-items:center;">
            <strong>System Health (#{samples.size} samples):</strong>
            #{pills.join("\n            ")}
          </div>
        </div>
        <div class="charts-grid">
          #{cpu_chart}
          #{mem_chart}
        </div>
      HTML
    end

    def render_detail_section(samples, baseline_ts: nil)
      if samples.nil? || samples.size < 2
        return <<~HTML
          <div class="table-card" style="padding:18px 20px;">
            <strong>System Metrics</strong>
            <div class="muted" style="margin-top:6px;">Waiting for at least 2 samples in <code>sys_metrics.jsonl</code>&hellip;</div>
          </div>
        HTML
      end

      t0 = baseline_ts ? baseline_ts.to_f : samples.first["ts"].to_f
      x_of = ->(s) { [(s["ts"].to_f - t0), 0.0].max }
      last = samples.last

      cpu_rows = samples.select { |s| s.key?("us_pct") && s.key?("sy_pct") }
      psi_rows = samples.select { |s| s.key?("psi_cpu_some_pct") || s.key?("psi_io_some_pct") || s.key?("psi_mem_some_pct") }

      peak_us = cpu_rows.map { |s| s["us_pct"].to_f }.max || 0.0
      peak_sy = cpu_rows.map { |s| s["sy_pct"].to_f }.max || 0.0
      peak_wa = cpu_rows.map { |s| s["iowait_pct"].to_f }.max || 0.0
      peak_psi_cpu = psi_rows.map { |s| s["psi_cpu_some_pct"].to_f }.max || 0.0
      peak_psi_io = psi_rows.map { |s| s["psi_io_some_pct"].to_f }.max || 0.0
      peak_psi_mem = psi_rows.map { |s| s["psi_mem_some_pct"].to_f }.max || 0.0
      peak_mem = samples.map { |s| s["mem_used_mb"].to_f }.max || 0.0
      peak_swap = samples.map { |s| s["swap_used_mb"].to_f }.max || 0.0
      peak_pswap_kb = samples.map { |s| s["max_parent_swap_kb"].to_i }.max || 0
      peak_ctxt = samples.map { |s| s["ctxt_per_s"].to_f }.max || 0.0
      peak_majflt = samples.map { |s| s["pgmajfault_per_s"].to_f }.max || 0.0
      peak_load = samples.map { |s| s["load1"].to_f }.max || 0.0
      peak_blocked = samples.map { |s| s["procs_blocked"].to_i }.max || 0
      peak_vmas = samples.map { |s| s["max_parent_vmas"].to_i }.max || 0
      peak_threads = samples.map { |s| s["threads"].to_i }.max || 0
      peak_zombies = samples.map { |s| s["zombies"].to_i }.max || 0
      peak_tmpfs = samples.filter_map { |s| s["tmpfs_used_mb"]&.to_i }.max
      min_disk = samples.filter_map { |s| s["disk_avail_mb"]&.to_i }.min
      sleep_gaps = samples.count { |s| s["dt_wall_s"].to_f > 90.0 }

      cpu_chart = Charts.render_svg_chart(
        title: "Container CPU Breakdown",
        subtitle: "User vs kernel (sy%) vs I/O wait (wa%) vs idle% across the campaign",
        y_format: :percent,
        series: [
          { name: "user %",   color: "#22c55e", points: cpu_rows.map { |s| [x_of[s], s["us_pct"].to_f] } },
          { name: "sys %",    color: "#ef4444", points: cpu_rows.map { |s| [x_of[s], s["sy_pct"].to_f] } },
          { name: "iowait %", color: "#f59e0b", points: cpu_rows.map { |s| [x_of[s], s["iowait_pct"].to_f] } },
          { name: "idle %",   color: "#64748b", points: cpu_rows.map { |s| [x_of[s], s["idle_pct"].to_f] } },
          { name: "steal %",  color: "#a855f7", points: cpu_rows.map { |s| [x_of[s], s["steal_pct"].to_f] } }
        ]
      )

      psi_chart = if psi_rows.size >= 2
                    Charts.render_svg_chart(
                      title: "Linux PSI Off-CPU Pressure Stalls (%)",
                      subtitle: "Fraction of wall time tasks spent stalled waiting for CPU, I/O, or memory (/proc/pressure/*)",
                      y_format: :percent,
                      series: [
                        { name: "CPU some %",  color: "#38bdf8", points: psi_rows.filter_map { |s| s.key?("psi_cpu_some_pct") ? [x_of[s], s["psi_cpu_some_pct"].to_f] : nil } },
                        { name: "I/O some %",  color: "#f59e0b", points: psi_rows.filter_map { |s| s.key?("psi_io_some_pct") ? [x_of[s], s["psi_io_some_pct"].to_f] : nil } },
                        { name: "I/O full %",  color: "#ef4444", points: psi_rows.filter_map { |s| s.key?("psi_io_full_pct") ? [x_of[s], s["psi_io_full_pct"].to_f] : nil } },
                        { name: "Mem some %",  color: "#a855f7", points: psi_rows.filter_map { |s| s.key?("psi_mem_some_pct") ? [x_of[s], s["psi_mem_some_pct"].to_f] : nil } },
                        { name: "Mem full %",  color: "#ec4899", points: psi_rows.filter_map { |s| s.key?("psi_mem_full_pct") ? [x_of[s], s["psi_mem_full_pct"].to_f] : nil } }
                      ]
                    )
                  else
                    <<~CARD
                      <div class="chart-card">
                        <h3>Linux PSI Off-CPU Pressure Stalls (%)</h3>
                        <p class="chart-sub">Waiting for PSI samples from <code>/proc/pressure/*</code> (recorded on next sampler start)</p>
                      </div>
                    CARD
                  end

      mem_chart = Charts.render_svg_chart(
        title: "Memory, Swap & Forkserver Parent Swap",
        subtitle: "Container RAM/Swap (MiB) and fuzz.* forkserver parent RSS / VmSwap (MiB)",
        y_format: :compact,
        series: [
          { name: "Mem Used (MiB)",        color: "#38bdf8", points: samples.filter_map { |s| s["mem_used_mb"] ? [x_of[s], s["mem_used_mb"].to_f] : nil } },
          { name: "Mem Avail (MiB)",       color: "#22c55e", points: samples.filter_map { |s| s["mem_avail_mb"] ? [x_of[s], s["mem_avail_mb"].to_f] : nil } },
          { name: "Swap Used (MiB)",       color: "#ef4444", points: samples.filter_map { |s| s["swap_used_mb"] ? [x_of[s], s["swap_used_mb"].to_f] : nil } },
          { name: "Parent RSS Sum (MiB)",  color: "#a855f7", points: samples.filter_map { |s| s["sum_parent_rss_mb"] ? [x_of[s], s["sum_parent_rss_mb"].to_f] : nil } },
          { name: "Max Parent Swap (MiB)", color: "#f97316", points: samples.filter_map { |s| s["max_parent_swap_kb"] ? [x_of[s], (s["max_parent_swap_kb"].to_f / 1024.0).round(2)] : nil } }
        ]
      )

      sched_chart = Charts.render_svg_chart(
        title: "Context Switches & Page Faults",
        subtitle: "Kernel context switches/sec (ctxt/s) and major page faults / swap I/O rate",
        y_format: :compact,
        series: [
          { name: "ctxt/s",       color: "#38bdf8", points: samples.filter_map { |s| s["ctxt_per_s"] ? [x_of[s], s["ctxt_per_s"].to_f] : nil } },
          { name: "pgmajfault/s", color: "#f59e0b", points: samples.filter_map { |s| s["pgmajfault_per_s"] ? [x_of[s], s["pgmajfault_per_s"].to_f] : nil } },
          { name: "pswpin/s",     color: "#ef4444", points: samples.filter_map { |s| s["pswpin_per_s"] ? [x_of[s], s["pswpin_per_s"].to_f] : nil } },
          { name: "pswpout/s",    color: "#ec4899", points: samples.filter_map { |s| s["pswpout_per_s"] ? [x_of[s], s["pswpout_per_s"].to_f] : nil } }
        ]
      )

      load_chart = Charts.render_svg_chart(
        title: "Load Average & Task States",
        subtitle: "1-minute load average, runnable tasks (R), uninterruptible I/O-blocked tasks (D), and zombies (Z)",
        y_format: :compact,
        series: [
          { name: "load1",         color: "#38bdf8", points: samples.filter_map { |s| s["load1"] ? [x_of[s], s["load1"].to_f] : nil } },
          { name: "procs_running", color: "#22c55e", points: samples.filter_map { |s| s["procs_running"] ? [x_of[s], s["procs_running"].to_f] : nil } },
          { name: "procs_blocked", color: "#ef4444", points: samples.filter_map { |s| s["procs_blocked"] ? [x_of[s], s["procs_blocked"].to_f] : nil } },
          { name: "zombies",       color: "#f59e0b", points: samples.filter_map { |s| s["zombies"] ? [x_of[s], s["zombies"].to_f] : nil } }
        ]
      )

      proc_chart = Charts.render_svg_chart(
        title: "Processes, Threads, VMAs & /tmp Usage",
        subtitle: "Container process/thread count, max forkserver parent VMAs, and /tmp tmpfs usage (MiB)",
        y_format: :compact,
        series: [
          { name: "procs",           color: "#38bdf8", points: samples.filter_map { |s| s["procs"] ? [x_of[s], s["procs"].to_f] : nil } },
          { name: "threads",         color: "#a855f7", points: samples.filter_map { |s| s["threads"] ? [x_of[s], s["threads"].to_f] : nil } },
          { name: "max_parent_vmas", color: "#22c55e", points: samples.filter_map { |s| s["max_parent_vmas"] ? [x_of[s], s["max_parent_vmas"].to_f] : nil } },
          { name: "/tmp (MiB)",      color: "#f59e0b", points: samples.filter_map { |s| s["tmpfs_used_mb"] ? [x_of[s], s["tmpfs_used_mb"].to_f] : nil } }
        ]
      )

      psi_kpi_val = psi_rows.empty? ? "&mdash;" : format("%.1f%%", peak_psi_cpu)
      psi_kpi_sub = psi_rows.empty? ? "awaiting PSI samples" : format("I/O %.1f%% &bull; Mem %.1f%% (peak some)", peak_psi_io, peak_psi_mem)

      <<~HTML
        <div class="kpi-grid">
          <div class="kpi-card">
            <div class="kpi-label">CPU (Latest / Peak)</div>
            <div class="kpi-value">#{format('%.0f%% / %.0f%%', last['us_pct'].to_f, last['sy_pct'].to_f)}</div>
            <div class="kpi-sub">us / sy &bull; peak us #{format('%.1f%%', peak_us)}, sy #{format('%.1f%%', peak_sy)}, wa #{format('%.1f%%', peak_wa)}</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Off-CPU PSI Stall (Peak CPU)</div>
            <div class="kpi-value #{peak_psi_cpu >= 25.0 ? 'text-danger' : ''}">#{psi_kpi_val}</div>
            <div class="kpi-sub">#{psi_kpi_sub}</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Peak RAM / Swap</div>
            <div class="kpi-value #{peak_swap > 0 || peak_pswap_kb > 0 ? 'text-danger' : ''}">#{format('%.1f GiB', peak_mem / 1024.0)}</div>
            <div class="kpi-sub">Swap #{format('%.0f MiB', peak_swap)} &bull; Parent VmSwap #{Helpers.format_int(peak_pswap_kb)} KiB</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Peak Scheduler / Faults</div>
            <div class="kpi-value">#{Helpers.format_compact(peak_ctxt.round)}/s</div>
            <div class="kpi-sub">ctxt/s &bull; peak majflt #{format('%.1f/s', peak_majflt)}</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Load / Blocked (Peak)</div>
            <div class="kpi-value">#{format('%.1f', peak_load)}</div>
            <div class="kpi-sub">blocked(D) #{peak_blocked} &bull; threads #{Helpers.format_int(peak_threads)} &bull; zombies #{peak_zombies}</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Storage &amp; VMAs</div>
            <div class="kpi-value">#{peak_tmpfs ? "#{Helpers.format_int(peak_tmpfs)} MiB" : '&mdash;'}</div>
            <div class="kpi-sub">/tmp peak#{min_disk ? " &bull; disk min #{Helpers.format_int(min_disk)} MiB" : ''} &bull; VMAs #{Helpers.format_int(peak_vmas)}#{sleep_gaps > 0 ? " &bull; #{sleep_gaps} sleep gaps" : ''}</div>
          </div>
        </div>
        <div class="charts-grid">
          #{cpu_chart}
          #{psi_chart}
          #{mem_chart}
          #{sched_chart}
          #{load_chart}
          #{proc_chart}
        </div>
      HTML
    end
  end
end
