#!/usr/bin/env ruby
# frozen_string_literal: true

# Lightweight live fleet monitoring server reusing the existing report dashboard
# (KPI cards, overview SVG charts, fleet summary table, peer sync matrix, system
# metrics, plus live-sampled Stability % and Imported Queue Share % charts).
#
# Zero external dependencies (uses Ruby stdlib TCPServer).
#
# Usage:
#   ./bin/monitor.rb [WORKSPACE_OR_AFL_DIR] [options]
#   ./bin/monitor.rb tmp/fuzz-cruby --port 8080 --interval 10
#   ./bin/monitor.rb tmp/fuzz-cruby --once

require "cgi/escape"
require "json"
require "optparse"
require "socket"
require "time"

require_relative "../report/report"

module FuzzMonitor
  DEFAULT_HOST = "127.0.0.1"
  DEFAULT_PORT = 8080
  DEFAULT_INTERVAL = 10
  MAX_HISTORY_POINTS = 360

  # Tracks live-sampled time-series that AFL++ plot_data does not record
  # (stability % and imported queue share % per worker) across the whole run,
  # persisting to live_metrics.jsonl and downsampling evenly for rendering.
  class LiveHistory
    def initialize(max_points: MAX_HISTORY_POINTS, persist_path: nil)
      @max_points = max_points
      @persist_path = persist_path
      @mutex = Mutex.new
      @run_id = nil
      @series = Hash.new { |h, k| h[k] = [] }
      load_persisted
    end

    def record(fleet)
      fuzzers = fleet[:afl_fuzzers] || []
      return if fuzzers.empty?

      @mutex.synchronize do
        run_id = detect_run_id(fuzzers)
        if run_id && @run_id && (run_id - @run_id).abs > 60
          @series.clear
          @run_id = run_id
          reset_persisted_file
        elsif run_id && @run_id.nil?
          @run_id = run_id
        end

        new_records = []
        fuzzers.each do |f|
          st = f[:stats] || {}
          t = f[:run_time].to_f
          stab_str = st["stability"].to_s.strip
          stab = stab_str.empty? ? nil : stab_str.delete_suffix("%").to_f
          stab = nil if stab && stab <= 0.0
          corp = f[:corpus_count].to_i
          imp = st["corpus_imported"].to_i
          imp_pct = corp > 0 ? (imp * 100.0 / corp) : 0.0
          pts = @series[f[:name]]

          # If a worker restarted with a smaller run_time, start a fresh series for it.
          pts.clear if !pts.empty? && t < (pts.last[:t] - 5.0)

          # Avoid duplicate timestamps if polled faster than AFL++ updates fuzzer_stats.
          if pts.empty? || (t - pts.last[:t]) >= 1.0
            pt = { t: t, stability: stab, imported_pct: imp_pct }
            pts << pt
            new_records << { run_id: @run_id, w: f[:name], t: t, stability: stab, imported_pct: imp_pct }
          else
            pts[-1] = { t: t, stability: stab, imported_pct: imp_pct }
          end
        end
        append_persisted(new_records) unless new_records.empty?
      end
    end

    def render_charts(fleet)
      snapshot = @mutex.synchronize { @series.transform_values(&:dup) }
      color_by_name = fleet[:color_by_name] || {}
      fuzzers = fleet[:afl_fuzzers] || []

      stab_workers = fuzzers.select { |f| (snapshot[f[:name]] || []).count { |p| p[:stability] && p[:stability] > 0.0 } >= 2 }
      imp_workers = fuzzers.select { |f| (snapshot[f[:name]] || []).size >= 2 }

      stab_html = if stab_workers.empty?
                    sample_count = fuzzers.map { |f| (snapshot[f[:name]] || []).count { |p| p[:stability] && p[:stability] > 0.0 } }.max.to_i
                    render_placeholder_card("Live Stability (%)", "Waiting for #{[2 - sample_count, 1].max} more sample(s) from fuzzer_stats...")
                  else
                    stab_series = stab_workers.map do |f|
                      valid_pts = snapshot[f[:name]].select { |p| p[:stability] && p[:stability] > 0.0 }
                      pts = downsample(valid_pts, @max_points)
                      {
                        name: f[:name],
                        color: color_by_name[f[:name]] || "#60a5fa",
                        points: pts.map { |p| [p[:t], p[:stability]] }
                      }
                    end
                    RubyFuzzerReport::Charts.render_svg_chart(
                      title: "Live Stability (%)",
                      subtitle: "Whole-run history sampled from fuzzer_stats",
                      series: stab_series,
                      y_format: :percent,
                      zero_base: false,
                      chart_id: "live-stability"
                    )
                  end

      imp_html = if imp_workers.empty?
                   sample_count = fuzzers.map { |f| (snapshot[f[:name]] || []).size }.max.to_i
                   render_placeholder_card("Imported Queue Share (%)", "Waiting for #{[2 - sample_count, 1].max} more sample(s) from fuzzer_stats...")
                 else
                   imp_series = imp_workers.map do |f|
                     pts = downsample(snapshot[f[:name]], @max_points)
                     {
                       name: f[:name],
                       color: color_by_name[f[:name]] || "#60a5fa",
                       points: pts.map { |p| [p[:t], p[:imported_pct]] }
                     }
                   end
                   RubyFuzzerReport::Charts.render_svg_chart(
                     title: "Imported Queue Share (%)",
                     subtitle: "Whole-run corpus_imported / corpus_count per worker",
                     series: imp_series,
                     y_format: :percent,
                     zero_base: true,
                     chart_id: "live-imported"
                   )
                 end

      [stab_html, imp_html].join("\n")
    end

    private

    def detect_run_id(fuzzers)
      starts = fuzzers.filter_map do |f|
        s = (f[:start_time] || (f[:stats] || {})["start_time"]).to_i
        s > 0 ? s : nil
      end
      starts.min
    end

    def downsample(pts, max_n)
      return pts if max_n <= 2 || pts.size <= max_n

      step = (pts.size - 1).to_f / (max_n - 1)
      out = Array.new(max_n) { |i| pts[(i * step).round] }
      out[0] = pts.first
      out[-1] = pts.last
      out
    end

    def render_placeholder_card(title, msg)
      <<~HTML
        <div class="chart-card">
          <div class="chart-head">
            <div>
              <div class="chart-title">#{CGI.escapeHTML(title)}</div>
              <div class="chart-sub">#{CGI.escapeHTML(msg)}</div>
            </div>
          </div>
          <div class="chart-empty" style="padding:24px 12px;color:#94a3b8;font-size:13px;">#{CGI.escapeHTML(msg)}</div>
        </div>
      HTML
    end

    def load_persisted
      return unless @persist_path && File.file?(@persist_path)

      File.foreach(@persist_path) do |line|
        rec = JSON.parse(line)
        next unless rec.is_a?(Hash) && rec["w"]

        @run_id ||= rec["run_id"] if rec["run_id"]
        stab_val = rec["stability"]
        stab_val = stab_val.nil? ? nil : stab_val.to_f
        stab_val = nil if stab_val && stab_val <= 0.0
        @series[rec["w"]] << {
          t: rec["t"].to_f,
          stability: stab_val,
          imported_pct: rec["imported_pct"].to_f
        }
      rescue JSON::ParserError
        next
      end
    rescue StandardError
      nil
    end

    def reset_persisted_file
      return unless @persist_path

      FileUtils.mkdir_p(File.dirname(@persist_path))
      File.write(@persist_path, "")
    rescue StandardError
      nil
    end

    def append_persisted(records)
      return unless @persist_path

      FileUtils.mkdir_p(File.dirname(@persist_path))
      File.open(@persist_path, "a") do |io|
        records.each { |r| io.puts(JSON.generate(r)) }
      end
    rescue StandardError
      nil
    end
  end

  class Dashboard
    EMPTY_COV_INFO = {
      cov_available: false,
      cov_pairs: [],
      cov_pairs_by_id: {},
      cov_worker_pairs: {},
      cov_js_rel_path: nil,
      cov_base_rel_path: nil,
      status: nil,
      sequence: 0,
      generated_at: nil,
      coverage_pending: false
    }.freeze

    EMPTY_LINEAGE = {
      by_worker: {},
      total_corpus_crashes: 0,
      crashes_by_worker: {},
      unique_roots: 0
    }.freeze

    def initialize(afl_dir:, title: nil, interval: DEFAULT_INTERVAL, history: nil, triage_dir: nil)
      @afl_dir = afl_dir
      @title = title
      @interval = interval
      @triage_dir = triage_dir && !triage_dir.to_s.strip.empty? ? File.expand_path(triage_dir) : File.join(File.dirname(@afl_dir.to_s), "report", "triage")
      persist_path = File.join(File.dirname(@afl_dir.to_s), "report", "live_metrics.jsonl")
      @history = history || LiveHistory.new(persist_path: persist_path)
      @root_dir = File.expand_path("..", __dir__)
      @cache_mutex = Mutex.new
      @cached_at = nil
      @cached_fleet = nil
      @cached_topo_ctx = nil
      @cached_triage_mtime = nil
      @cached_triage_view = nil
    end

    attr_reader :afl_dir, :interval, :triage_dir

    def load_triage_view(topo: nil)
      return nil unless @triage_dir && File.directory?(@triage_dir)

      clusters_path = File.join(@triage_dir, "clusters.json")
      meta_path = File.join(@triage_dir, "metadata.json")
      return nil unless File.file?(clusters_path) || File.file?(meta_path)

      mtime = [
        File.file?(clusters_path) ? File.mtime(clusters_path).to_f : nil,
        File.file?(meta_path) ? File.mtime(meta_path).to_f : nil
      ]
      @cache_mutex.synchronize do
        if @cached_triage_view && @cached_triage_mtime == mtime
          return @cached_triage_view
        end
      end

      tv = RubyFuzzerReport::TriageView.load_triage_view_data(
        triage_dir: @triage_dir,
        afl_dir: @afl_dir,
        out_dir_abs: File.dirname(@triage_dir),
        sankey_top: 10,
        topo: topo
      )
      @cache_mutex.synchronize do
        @cached_triage_mtime = mtime
        @cached_triage_view = tv
      end
      tv
    rescue StandardError
      nil
    end

    def serve_triage_file(rel_path)
      return nil unless @triage_dir && File.directory?(@triage_dir)

      base = File.realpath(@triage_dir)
      candidate = File.expand_path(rel_path, base)
      return nil unless candidate.start_with?("#{base}/") && File.file?(candidate)

      real = File.realpath(candidate)
      return nil unless real.start_with?("#{base}/")

      ct = case File.extname(real).downcase
           when ".json" then "application/json; charset=utf-8"
           when ".html" then "text/html; charset=utf-8"
           else "text/plain; charset=utf-8"
           end
      [ct, File.binread(real)]
    rescue StandardError
      nil
    end

    def render_triage_partial
      _, topo_ctx = load_fleet_and_context
      topo = topo_ctx[:topology]
      tv = load_triage_view(topo: topo)
      return nil unless tv

      camp_cmd = RubyFuzzerReport::TriageView.resolve_campaign_cmd(topo: topo, triage_dir: @triage_dir)
      RubyFuzzerReport::TriageView.render_triage_tab_html(
        tv,
        triage_dir: @triage_dir,
        has_sankey: false,
        inner_only: true,
        campaign_cmd: camp_cmd,
        topo: topo
      )
    end

    def load_fleet_and_context(force: false)
      @cache_mutex.synchronize do
        now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        if !force && @cached_fleet && @cached_topo_ctx && @cached_at && (now - @cached_at) < 2.0
          return [@cached_fleet, @cached_topo_ctx]
        end

        topo = if defined?(RubyFuzzer::Topology)
                 RubyFuzzer::Topology.discover(afl_dir: @afl_dir, start_dir: @root_dir)
               end
        topo_ctx = RubyFuzzerReport::Helpers.topology_context(topo)
        fleet = RubyFuzzerReport::StatsIngest.ingest_fuzzers(@afl_dir, topo_ctx: topo_ctx)
        @history.record(fleet)
        @cached_fleet = fleet
        @cached_topo_ctx = topo_ctx
        @cached_at = now
        [fleet, topo_ctx]
      end
    end

    def load_fleet(force: false)
      load_fleet_and_context(force: force).first
    end

    def stats_payload
      fleet = load_fleet
      {
        generated_at: Time.now.utc.iso8601,
        afl_dir: @afl_dir,
        workers_count: fleet[:afl_fuzzers].size,
        fleet_speed: fleet[:fleet_speed].round(2),
        fleet_execs: fleet[:fleet_execs],
        fleet_crashes: fleet[:fleet_crashes],
        fleet_hangs: fleet[:fleet_hangs],
        fleet_max_corpus: fleet[:fleet_max_corpus],
        fleet_max_runtime: fleet[:fleet_max_runtime],
        workers: fleet[:afl_fuzzers].map do |f|
          st = f[:stats] || {}
          {
            name: f[:name],
            execs_per_sec: f[:execs_per_sec].round(2),
            execs_done: f[:execs_done],
            corpus_count: f[:corpus_count],
            corpus_imported: st["corpus_imported"].to_i,
            pending_total: st["pending_total"].to_i,
            edges_found: f[:edges_found],
            total_edges: f[:total_edges],
            bitmap_cvg: f[:bitmap_cvg],
            stability: st["stability"],
            saved_crashes: f[:saved_crashes],
            saved_hangs: f[:saved_hangs],
            cycles_done: f[:cycles_done]
          }
        end
      }
    end

    def render_worker_partial(worker_name)
      fleet, topo_ctx = load_fleet_and_context
      f = fleet[:worker_by_name][worker_name] || fleet[:fuzzers].find { |x| x[:name] == worker_name }
      return nil unless f

      RubyFuzzerReport::PageRenderer.render_fuzzer_panel(
        f,
        fleet: fleet,
        fleet_lineage: EMPTY_LINEAGE,
        cov_info: EMPTY_COV_INFO,
        topo_ctx: topo_ctx,
        inner_only: true
      )
    end

    def render_partial
      t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      fleet, topo_ctx = load_fleet_and_context
      topo = topo_ctx[:topology]
      topo_colors = topo_ctx[:colors]
      main_fuzzer = fleet[:main_fuzzer] || fleet[:afl_fuzzers].first
      overview_charts = RubyFuzzerReport::Charts.render_overview_charts(fleet)
      live_charts = @history.render_charts(fleet)
      peer_sync_card = RubyFuzzerReport::PageRenderer.render_peer_sync_card(fleet)
      summary_rows = RubyFuzzerReport::PageRenderer.render_summary_rows(fleet, EMPTY_COV_INFO)

      topology_overview_html = if topo
                                 RubyFuzzerReport::TopologyView.render_topology_overview_card(
                                   topo,
                                   diagram_svg: RubyFuzzerReport::TopologyView.render_topology_diagram_svg(
                                     topo,
                                     worker_by_name: fleet[:worker_by_name],
                                     color_by_name: fleet[:color_by_name],
                                     peer_sync_by_name: fleet[:peer_sync_by_name],
                                     peer_import_stats: fleet[:peer_import_stats] || {},
                                     id_prefix: "ov-topo",
                                     topo_colors: topo_colors
                                   )
                                 )
                               else
                                 ""
                               end

      sys_metrics_path = File.file?(File.join(@afl_dir.to_s, "report", "sys_metrics.jsonl")) ? File.join(@afl_dir.to_s, "report", "sys_metrics.jsonl") : File.join(File.dirname(@afl_dir.to_s), "report", "sys_metrics.jsonl")
      sys_samples = RubyFuzzerReport::SysMetricsView.load_samples(sys_metrics_path)
      fleet_start_ts = fleet[:fuzzers].filter_map do |f|
        s = (f[:start_time] || (f[:stats] || {})["start_time"]).to_i
        s > 0 ? s : nil
      end.min
      sys_metrics_html = RubyFuzzerReport::SysMetricsView.render_section(sys_samples, baseline_ts: fleet_start_ts)

      avg_stab = begin
        vals = fleet[:afl_fuzzers].filter_map do |f|
          s = (f[:stats] || {})["stability"].to_s
          s.empty? ? nil : s.delete_suffix("%").to_f
        end
        vals.empty? ? nil : (vals.sum / vals.size)
      end
      render_ms = ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) * 1000.0).round
      triage_view = load_triage_view(topo: topo)
      triage_kpi_html = if triage_view
                          tc = triage_view[:clusters].size
                          tb = triage_view[:summary]["bucket_count"] || triage_view[:clusters].sum { |c| c["bucket_count"].to_i }
                          <<~KPI
                            <div class="kpi-card clickable-row" onclick="selectTab('triage')">
                              <div class="kpi-label">Triage Clusters</div>
                              <div class="kpi-value #{tc > 0 ? 'text-danger' : ''}">#{tc}</div>
                              <div class="kpi-sub">#{tb} buckets &bull; click to inspect</div>
                            </div>
                          KPI
                        else
                          ""
                        end

      <<~HTML
        <div class="kpi-grid">
          <div class="kpi-card">
            <div class="kpi-label">Fuzzer Workers</div>
            <div class="kpi-value">#{fleet[:afl_fuzzers].size}</div>
            <div class="kpi-sub">Uptime #{RubyFuzzerReport::Helpers.format_duration(fleet[:fleet_max_runtime])}</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Fleet Speed</div>
            <div class="kpi-value">#{RubyFuzzerReport::Helpers.format_int(fleet[:fleet_speed].round)}/s</div>
            <div class="kpi-sub">#{RubyFuzzerReport::Helpers.format_compact(fleet[:fleet_execs])} total execs</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">#{main_fuzzer[:name] == 'main' ? 'Main Coverage' : "Hub Coverage (#{CGI.escapeHTML(main_fuzzer[:name])})"}</div>
            <div class="kpi-value">#{format('%.2f%%', main_fuzzer[:bitmap_cvg])}</div>
            <div class="kpi-sub">#{RubyFuzzerReport::Helpers.format_int(main_fuzzer[:edges_found])} / #{RubyFuzzerReport::Helpers.format_int(main_fuzzer[:total_edges])} edges</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Max Queue Size</div>
            <div class="kpi-value">#{RubyFuzzerReport::Helpers.format_int(fleet[:fleet_max_corpus])}</div>
            <div class="kpi-sub">#{avg_stab ? format('Avg stability %.1f%%', avg_stab) : 'across LibAFL workers'}</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Saved Crashes</div>
            <div class="kpi-value #{fleet[:fleet_crashes] > 0 ? 'text-danger' : ''}">#{fleet[:fleet_crashes]}</div>
            <div class="kpi-sub">#{fleet[:fleet_hangs]} hangs &bull; rendered in #{render_ms}ms</div>
          </div>
          #{triage_kpi_html}
        </div>

        #{topology_overview_html}

        <div class="charts-grid">
          #{overview_charts}
          #{live_charts}
        </div>

        #{sys_metrics_html}
        #{peer_sync_card}

        <div class="table-card">
          <table>
            <thead>
              <tr>
                <th>Fuzzer</th>
                <th>Binary</th>
                <th>Schedule</th>
                <th>Runtime</th>
                <th>Execs</th>
                <th>Speed</th>
                <th>Coverage</th>
                <th>Corpus</th>
                <th>Crashes</th>
                <th>Hangs</th>
                <th>Cycles</th>
                <th>Stability</th>
              </tr>
            </thead>
            <tbody>
              #{summary_rows}
            </tbody>
          </table>
        </div>
      HTML
    end

    def render_system_partial
      fleet, = load_fleet_and_context
      sys_metrics_path = File.file?(File.join(@afl_dir.to_s, "report", "sys_metrics.jsonl")) ? File.join(@afl_dir.to_s, "report", "sys_metrics.jsonl") : File.join(File.dirname(@afl_dir.to_s), "report", "sys_metrics.jsonl")
      sys_samples = RubyFuzzerReport::SysMetricsView.load_samples(sys_metrics_path)
      fleet_start_ts = fleet[:fuzzers].filter_map do |f|
        s = (f[:start_time] || (f[:stats] || {})["start_time"]).to_i
        s > 0 ? s : nil
      end.min
      RubyFuzzerReport::SysMetricsView.render_detail_section(sys_samples, baseline_ts: fleet_start_ts)
    end

    def render_page
      fleet, topo_ctx = load_fleet_and_context
      campaign_name = topo_ctx[:topology].is_a?(Hash) ? topo_ctx[:topology]["name"].to_s.strip : ""
      default_label = campaign_name.empty? ? File.basename(File.dirname(@afl_dir)) : campaign_name
      page_title = @title || "Live Fleet Monitor — #{default_label}"
      worker_nav_html = RubyFuzzerReport::PageRenderer.render_worker_nav(fleet)
      triage_view = load_triage_view(topo: topo_ctx[:topology])
      triage_tab_html = if triage_view
                          %(<button class="tab-btn" data-tab="triage" onclick="selectTab('triage')">Triage (#{triage_view[:clusters].size})</button>)
                        else
                          ""
                        end
      sys_metrics_path = File.file?(File.join(@afl_dir.to_s, "report", "sys_metrics.jsonl")) ? File.join(@afl_dir.to_s, "report", "sys_metrics.jsonl") : File.join(File.dirname(@afl_dir.to_s), "report", "sys_metrics.jsonl")
      system_tab_html = if File.file?(sys_metrics_path)
                          %(<button class="tab-btn" data-tab="system" onclick="selectTab('system')">System</button>)
                        else
                          ""
                        end
      body_html = render_partial
      <<~HTML
        <!DOCTYPE html>
        <html lang="en">
        <head>
          <meta charset="utf-8" />
          <meta name="viewport" content="width=device-width, initial-scale=1" />
          <title>#{CGI.escapeHTML(page_title)}</title>
          <style>
            #{RubyFuzzerReport::PageRenderer::REPORT_CSS}
            .live-bar { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; font-size: 13px; color: var(--muted); }
            .live-dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; background: #22c55e; margin-right: 4px; }
            .live-dot.paused { background: #94a3b8; }
            .live-dot.err { background: #ef4444; }
            .live-btn, .live-select { background: var(--surface-2, #1e293b); color: var(--text, #e2e8f0); border: 1px solid var(--border, #334155); border-radius: 6px; padding: 4px 10px; font-size: 12px; cursor: pointer; }
            .live-btn:hover { border-color: #60a5fa; }
            @media (max-width: 680px) {
              .live-source { display: none; }
              .live-bar { width: 100%; gap: 8px; font-size: 13px; }
              .live-btn { padding: 6px 12px; font-size: 13px; min-height: 34px; }
              .live-select { padding: 5px 10px; font-size: 16px; min-height: 34px; }
            }
          </style>
        </head>
        <body>
          <header>
            <div class="header-top">
              <div class="header-title">
                <h1>#{CGI.escapeHTML(page_title)}</h1>
                <span class="header-sub"><span class="live-source">Source: <code>#{CGI.escapeHTML(@afl_dir)}</code> &bull; </span><span id="live-status"><span class="live-dot" id="live-dot"></span>Live &bull; Updated <span id="live-ts">#{Time.now.strftime('%H:%M:%S')}</span></span></span>
              </div>
              <div class="live-bar">
                <label>Refresh:
                  <select id="live-interval" class="live-select">
                    <option value="5" #{@interval == 5 ? 'selected' : ''}>5s</option>
                    <option value="10" #{@interval == 10 ? 'selected' : ''}>10s</option>
                    <option value="30" #{@interval == 30 ? 'selected' : ''}>30s</option>
                    <option value="0" #{@interval == 0 ? 'selected' : ''}>Paused</option>
                  </select>
                </label>
                <button id="live-refresh" class="live-btn" type="button">Refresh now</button>
                <a class="live-btn" href="/api/stats.json" target="_blank" rel="noopener">JSON &nearr;</a>
              </div>
            </div>
            <nav class="tabs-bar">
              <div class="tabs-primary">
                <button class="tab-btn active" data-tab="overview" onclick="selectTab('overview')">Fleet Overview</button>
                #{system_tab_html}
                #{triage_tab_html}
              </div>
              #{worker_nav_html}
            </nav>
          </header>
          <main>
            <section id="live-body" class="tab-panel active">
              #{body_html}
            </section>
          </main>
          <script>
            #{RubyFuzzerReport::PageRenderer::REPORT_JS}
            (function() {
              var timer = null;
              var currentTab = 'overview';
              var sel = document.getElementById('live-interval');
              var btn = document.getElementById('live-refresh');
              var dot = document.getElementById('live-dot');
              var ts = document.getElementById('live-ts');
              var body = document.getElementById('live-body');
              var workerSelect = document.getElementById('worker-select');
              var workerNav = document.querySelector('.worker-nav');
              var ovBtn = document.querySelector('.tab-btn[data-tab="overview"]');
              var sysBtn = document.querySelector('.tab-btn[data-tab="system"]');
              var triBtn = document.querySelector('.tab-btn[data-tab="triage"]');

              function endpointFor(tab) {
                if (!tab || tab === 'overview' || tab === 'topology') return '/partial';
                if (tab === 'system') return '/system';
                if (tab === 'triage') return '/triage';
                return '/worker/' + encodeURIComponent(tab);
              }

              function updateNavState() {
                var isOv = (currentTab === 'overview');
                var isSys = (currentTab === 'system');
                var isTri = (currentTab === 'triage');
                if (ovBtn) ovBtn.classList.toggle('active', isOv);
                if (sysBtn) sysBtn.classList.toggle('active', isSys);
                if (triBtn) triBtn.classList.toggle('active', isTri);
                if (workerNav) workerNav.classList.toggle('has-active', !isOv && !isSys && !isTri);
                if (workerSelect) workerSelect.value = (isOv || isSys || isTri) ? '' : currentTab;
              }

              function refreshNow(isAuto) {
                // Avoid clobbering expanded triage details or search input during periodic auto-refresh.
                if (isAuto && currentTab === 'triage') return;
                fetch(endpointFor(currentTab), { cache: 'no-store' })
                  .then(function(r) {
                    if (!r.ok) throw new Error('HTTP ' + r.status);
                    return r.text();
                  })
                  .then(function(html) {
                    body.innerHTML = html;
                    if (typeof initCharts === 'function') initCharts(body);
                    dot.classList.remove('err');
                    ts.textContent = new Date().toLocaleTimeString();
                  })
                  .catch(function() {
                    dot.classList.add('err');
                  });
              }

              window.selectTab = function(tab) {
                currentTab = (!tab || tab === 'topology') ? 'overview' : tab;
                updateNavState();
                refreshNow(false);
              };

              window.stepWorkerTab = function(delta) {
                if (!workerSelect) return;
                var opts = Array.prototype.filter.call(workerSelect.options, function(o) { return o.value; });
                if (!opts.length) return;
                var idx = opts.findIndex(function(o) { return o.value === currentTab; });
                var next = idx < 0 ? (delta > 0 ? 0 : opts.length - 1) : (idx + delta + opts.length) % opts.length;
                window.selectTab(opts[next].value);
              };

              function schedule() {
                if (timer) { clearInterval(timer); timer = null; }
                var sec = parseInt(sel.value, 10) || 0;
                dot.classList.toggle('paused', sec === 0);
                if (sec > 0) {
                  timer = setInterval(function() { refreshNow(true); }, sec * 1000);
                }
              }

              sel.addEventListener('change', schedule);
              btn.addEventListener('click', function() { refreshNow(false); });
              updateNavState();
              schedule();
            })();
          </script>
        </body>
        </html>
      HTML
    end
  end

  # Minimal stdlib HTTP/1.1 server (no webrick dependency).
  class Server
    def initialize(dashboard:, host:, port:)
      @dashboard = dashboard
      @host = host
      @port = port
    end

    def handle_request(method, path)
      return [405, "text/plain", "Method Not Allowed\n"] unless method == "GET"

      clean_path = path.split("?", 2).first
      case clean_path
      when "/", "/index.html"
        [200, "text/html; charset=utf-8", @dashboard.render_page]
      when "/partial"
        [200, "text/html; charset=utf-8", @dashboard.render_partial]
      when "/system"
        [200, "text/html; charset=utf-8", @dashboard.render_system_partial]
      when "/triage"
        html = @dashboard.render_triage_partial
        html ? [200, "text/html; charset=utf-8", html] : [404, "text/plain; charset=utf-8", "No triage data available\n"]
      when /\A\/triage\/(.+)\z/
        rel = CGI.unescape(Regexp.last_match(1))
        served = @dashboard.serve_triage_file(rel)
        served ? [200, served[0], served[1]] : [404, "text/plain; charset=utf-8", "Not Found\n"]
      when /\A\/worker\/(.+)\z/
        wname = CGI.unescape(Regexp.last_match(1))
        html = @dashboard.render_worker_partial(wname)
        html ? [200, "text/html; charset=utf-8", html] : [404, "text/plain; charset=utf-8", "Worker not found: #{wname}\n"]
      when "/api/stats.json"
        [200, "application/json; charset=utf-8", JSON.pretty_generate(@dashboard.stats_payload)]
      when "/healthz"
        [200, "text/plain; charset=utf-8", "ok\n"]
      else
        [404, "text/plain; charset=utf-8", "Not Found\n"]
      end
    rescue StandardError => e
      [500, "text/plain; charset=utf-8", "Error: #{e.class}: #{e.message}\n"]
    end

    def start
      server = TCPServer.new(@host, @port)
      wake_r, wake_w = IO.pipe
      sampler = start_background_sampler
      puts "Live fleet monitor listening on http://#{@host}:#{@port} (watching #{@dashboard.afl_dir})"
      puts "Press Ctrl-C to stop."

      stop = false
      prev_traps = {}
      %w[INT TERM].each do |sig|
        prev_traps[sig] = trap(sig) do
          if stop
            exit!(130)
          else
            stop = true
            begin
              wake_w.write_nonblock(".")
            rescue IO::WaitWritable, IOError
              nil
            end
          end
        end
      end

      until stop
        ready = begin
          IO.select([server, wake_r], nil, nil, 0.5)
        rescue Errno::EINTR
          next
        end
        next unless ready
        break if stop || ready[0].include?(wake_r)

        client = begin
          server.accept_nonblock
        rescue IO::WaitReadable, Errno::EINTR
          next
        rescue IOError, Errno::EBADF
          break
        end
        serve_client(client, wake_r: wake_r)
      end
    ensure
      prev_traps&.each { |sig, prev| trap(sig, prev || "DEFAULT") }
      sampler&.kill
      server&.close unless server&.closed?
      wake_r&.close unless wake_r&.closed?
      wake_w&.close unless wake_w&.closed?
    end

    private

    def start_background_sampler
      sec = [@dashboard.interval, 5].max
      Thread.new do
        loop do
          begin
            @dashboard.load_fleet(force: true)
          rescue StandardError
            nil
          end
          sleep sec
        end
      end
    end

    def read_line_with_timeout(client, wake_r:, timeout: 2.0)
      watched = wake_r ? [client, wake_r] : [client]
      ready = IO.select(watched, nil, nil, timeout)
      return nil unless ready
      return nil if wake_r && ready[0].include?(wake_r)

      client.gets
    rescue Errno::EINTR
      nil
    end

    def serve_client(client, wake_r: nil)
      req_line = read_line_with_timeout(client, wake_r: wake_r, timeout: 2.0)
      return unless req_line

      method, path, = req_line.strip.split(" ", 3)
      while (hdr = read_line_with_timeout(client, wake_r: wake_r, timeout: 1.0)) && hdr != "\r\n" && hdr != "\n"
        # drain headers
      end
      status, content_type, body = handle_request(method, path || "/")
      body_bytes = body.b
      reason = { 200 => "OK", 404 => "Not Found", 405 => "Method Not Allowed", 500 => "Internal Server Error" }.fetch(status, "OK")
      client.write(
        "HTTP/1.1 #{status} #{reason}\r\n" \
        "Content-Type: #{content_type}\r\n" \
        "Content-Length: #{body_bytes.bytesize}\r\n" \
        "Cache-Control: no-store\r\n" \
        "Connection: close\r\n\r\n"
      )
      client.write(body_bytes)
    rescue StandardError
      nil
    ensure
      client&.close
    end
  end

  module CLI
    module_function

    def contains_fuzzer_dirs?(dir)
      return false unless File.directory?(dir)
      return true if File.file?(File.join(dir, "corpus.db"))

      Dir.glob(File.join(dir, "*")).any? do |sub|
        File.directory?(sub) &&
          !File.basename(sub).start_with?(".") &&
          (File.exist?(File.join(sub, "fuzzer_stats")) || File.exist?(File.join(sub, "plot_data")))
      end
    end

    def primary_sync_group_dir(workspace_dir)
      return nil unless defined?(RubyFuzzer::Topology)

      topo = RubyFuzzer::Topology.discover(
        bin_dir: File.join(workspace_dir, "bin"),
        start_dir: workspace_dir
      )
      return nil unless topo.is_a?(Hash) && topo["sync_groups"].is_a?(Hash)

      groups = topo["sync_groups"].values.select { |sg| sg.is_a?(Hash) && sg["dir"] }
      ordered = groups.sort_by { |sg| sg["primary"] ? 0 : 1 }
      ordered.each do |sg|
        cand = File.join(workspace_dir, sg["dir"])
        return cand if File.directory?(cand)
      end
      nil
    rescue StandardError
      nil
    end

    def resolve_afl_dir(arg)
      if arg && !arg.empty?
        expanded = File.expand_path(arg)
        return expanded if contains_fuzzer_dirs?(expanded)

        default_afl = File.join(expanded, "afl")
        return default_afl if File.directory?(default_afl)

        topo_dir = primary_sync_group_dir(expanded)
        return topo_dir if topo_dir

        if File.directory?(expanded)
          subdirs = Dir.glob(File.join(expanded, "*")).sort.select { |d| contains_fuzzer_dirs?(d) }
          afl_like = subdirs.find { |d| File.basename(d).start_with?("afl") }
          return afl_like || subdirs.first if afl_like || subdirs.first
        end

        return expanded
      end

      root = File.expand_path("..", __dir__)
      %w[tmp/fuzz-cruby/afl tmp/fuzz-mruby/afl tmp/fuzz/afl].each do |rel|
        cand = File.join(root, rel)
        return cand if File.directory?(cand)
      end
      File.join(root, "tmp", "fuzz", "afl")
    end

    def parse_args(argv)
      opts = {
        host: DEFAULT_HOST,
        port: DEFAULT_PORT,
        interval: DEFAULT_INTERVAL,
        title: nil,
        triage_dir: nil,
        once: false
      }
      parser = OptionParser.new do |o|
        o.banner = "Usage: #{$PROGRAM_NAME} [WORKSPACE_OR_AFL_DIR] [options]"
        o.on("--host HOST", "Bind address (default: #{DEFAULT_HOST})") { |v| opts[:host] = v }
        o.on("--port PORT", Integer, "HTTP port (default: #{DEFAULT_PORT})") { |v| opts[:port] = v }
        o.on("--interval SEC", Integer, "Auto-refresh & sampling interval in seconds (default: #{DEFAULT_INTERVAL})") { |v| opts[:interval] = v }
        o.on("--title TITLE", "Custom dashboard title") { |v| opts[:title] = v }
        o.on("--triage-dir DIR", "Triage directory (default: <workspace>/report/triage)") { |v| opts[:triage_dir] = v }
        o.on("--once", "Render once and print summary instead of starting HTTP server") { opts[:once] = true }
      end
      rest = parser.parse(argv)
      [resolve_afl_dir(rest.first), opts]
    end

    def run(argv = ARGV)
      afl_dir, opts = parse_args(argv)
      unless File.directory?(afl_dir)
        warn "monitor: AFL directory not found: #{afl_dir}"
        return 1
      end

      dashboard = Dashboard.new(afl_dir: afl_dir, title: opts[:title], interval: opts[:interval], triage_dir: opts[:triage_dir])
      if opts[:once]
        html = dashboard.render_page
        payload = dashboard.stats_payload
        puts "Rendered live monitor (#{html.bytesize} bytes): #{payload[:workers_count]} workers, #{payload[:fleet_speed]} execs/s, #{payload[:fleet_crashes]} crashes"
        return 0
      end

      Server.new(dashboard: dashboard, host: opts[:host], port: opts[:port]).start
      0
    end
  end
end

exit(FuzzMonitor::CLI.run(ARGV)) if $PROGRAM_NAME == __FILE__
