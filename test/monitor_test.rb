# frozen_string_literal: true

require "minitest/autorun"
require "tmpdir"
require_relative "../bin/monitor"

class FuzzMonitorTest < Minitest::Test
  def create_fake_afl_dir(root)
    afl_dir = File.join(root, "afl")
    FileUtils.mkdir_p(afl_dir)
    db = File.join(root, "corpus.db")
    py = <<~PY
      import sqlite3, sys
      conn = sqlite3.connect(sys.argv[1])
      conn.executescript("""
        CREATE TABLE blobs (sha256 BLOB PRIMARY KEY, len INT, data BLOB);
        CREATE TABLE entries (id INTEGER PRIMARY KEY, sha256 BLOB, worker TEXT, arm INT, is_crash INT DEFAULT 0);
        CREATE TABLE worker_stats (
          worker TEXT PRIMARY KEY, start_time INT, map_size INT, execs INT,
          execs_per_sec REAL, corpus_count INT, edges INT, crashes INT,
          timeouts INT, stability REAL, updated_at INT
        );
        CREATE TABLE stats_history (
          ts INT, worker TEXT, execs INT, execs_per_sec REAL,
          corpus_count INT, edges INT, crashes INT, timeouts INT
        );
      """)
      conn.execute(
        "INSERT INTO worker_stats VALUES ('w-main', 1700000000, 10000, 25000, 250.0, 100, 1250, 2, 1, 92.0, 1700000100)"
      )
      conn.execute("INSERT INTO stats_history VALUES (1700000010, 'w-main', 2000, 200.0, 50, 800, 0, 0)")
      conn.execute("INSERT INTO stats_history VALUES (1700000060, 'w-main', 14000, 240.0, 80, 1050, 1, 0)")
      conn.execute("INSERT INTO stats_history VALUES (1700000100, 'w-main', 25000, 250.0, 100, 1250, 2, 1)")
      conn.commit()
    PY
    assert system("python3", "-c", py, db)
    afl_dir
  end

  def test_dashboard_renders_html_partial_and_json
    Dir.mktmpdir do |dir|
      afl_dir = create_fake_afl_dir(dir)
      dash = FuzzMonitor::Dashboard.new(afl_dir: afl_dir, title: "Test Live")

      html = dash.render_page
      assert_includes html, "Test Live"
      assert_includes html, "Execution Throughput"
      assert_includes html, "w-main"

      partial = dash.render_partial
      assert_includes partial, "Fleet Speed"
      assert_includes partial, "250/s"

      payload = dash.stats_payload
      assert_equal 1, payload[:workers_count]
      assert_equal 250.0, payload[:fleet_speed]
      assert_equal 2, payload[:fleet_crashes]
      assert_equal "92.00%", payload[:workers].first[:stability]
    end
  end

  def test_live_history_renders_placeholder_then_charts_and_persists
    Dir.mktmpdir do |dir|
      persist = File.join(dir, "report", "live_metrics.jsonl")
      history = FuzzMonitor::LiveHistory.new(max_points: 5, persist_path: persist)
      fleet0 = {
        afl_fuzzers: [{ name: "w1", start_time: 1_700_000_000, run_time: 1, corpus_count: 100, stats: { "stability" => "0.00%", "corpus_imported" => "0" } }],
        color_by_name: { "w1" => "#60a5fa" }
      }
      fleet1 = {
        afl_fuzzers: [{ name: "w1", start_time: 1_700_000_000, run_time: 10, corpus_count: 100, stats: { "stability" => "95.00%", "corpus_imported" => "20" } }],
        color_by_name: { "w1" => "#60a5fa" }
      }
      fleet2 = {
        afl_fuzzers: [{ name: "w1", start_time: 1_700_000_000, run_time: 20, corpus_count: 150, stats: { "stability" => "88.00%", "corpus_imported" => "60" } }],
        color_by_name: { "w1" => "#60a5fa" }
      }

      history.record(fleet0)
      history.record(fleet1)
      placeholder = history.render_charts(fleet1)
      assert_includes placeholder, "Live Stability (%)"
      assert_includes placeholder, "Waiting for"

      history.record(fleet2)
      svg = history.render_charts(fleet2)
      assert_includes svg, "Live Stability (%)"
      assert_includes svg, "Imported Queue Share (%)"
      assert_includes svg, "<svg"
      stab_svg = svg.split('<div class="chart-card"')[1]
      refute_includes stab_svg, "[1.0,0.0"
      assert_includes stab_svg, 'data-min-x="10.0"'

      # Add more points than max_points and verify whole-run downsampling preserves t=10
      (3..10).each do |i|
        history.record(
          afl_fuzzers: [{ name: "w1", start_time: 1_700_000_000, run_time: i * 10, corpus_count: 150, stats: { "stability" => "90.00%", "corpus_imported" => "60" } }],
          color_by_name: { "w1" => "#60a5fa" }
        )
      end

      # Reload from disk and verify chart renders immediately without waiting for 2 new samples
      reloaded = FuzzMonitor::LiveHistory.new(max_points: 5, persist_path: persist)
      svg_reloaded = reloaded.render_charts(fleet2)
      assert_includes svg_reloaded, "<svg"
      assert_includes svg_reloaded, 'data-min-x="10.0"'
      assert_includes svg_reloaded, 'data-max-x="100.0"'

      # New run_id (different start_time) resets history cleanly
      new_run = {
        afl_fuzzers: [{ name: "w1", start_time: 1_700_005_000, run_time: 5, corpus_count: 50, stats: { "stability" => "99.00%", "corpus_imported" => "0" } }],
        color_by_name: { "w1" => "#60a5fa" }
      }
      reloaded.record(new_run)
      assert_includes reloaded.render_charts(new_run), "Waiting for"
    end
  end

  def test_server_routes
    Dir.mktmpdir do |dir|
      afl_dir = create_fake_afl_dir(dir)
      dash = FuzzMonitor::Dashboard.new(afl_dir: afl_dir)
      srv = FuzzMonitor::Server.new(dashboard: dash, host: "127.0.0.1", port: 0)

      st, ct, body = srv.handle_request("GET", "/")
      assert_equal 200, st
      assert_includes ct, "text/html"
      assert_includes body, "live-body"

      st, ct, body = srv.handle_request("GET", "/partial")
      assert_equal 200, st
      assert_includes ct, "text/html"
      assert_includes body, "kpi-grid"

      st, ct, body = srv.handle_request("GET", "/worker/w-main")
      assert_equal 200, st
      assert_includes ct, "text/html"
      assert_includes body, "w-main"

      st, = srv.handle_request("GET", "/worker/does-not-exist")
      assert_equal 404, st

      st, ct, body = srv.handle_request("GET", "/api/stats.json")
      assert_equal 200, st
      assert_includes ct, "application/json"
      assert_equal 1, JSON.parse(body)["workers_count"]

      st, = srv.handle_request("GET", "/nope")
      assert_equal 404, st

      st, = srv.handle_request("POST", "/")
      assert_equal 405, st

      st, = srv.handle_request("GET", "/triage")
      assert_equal 404, st
    end
  end

  def test_triage_tab_and_route_when_triage_dir_present
    Dir.mktmpdir do |dir|
      afl_dir = create_fake_afl_dir(dir)
      triage_dir = File.join(dir, "report", "triage")
      FileUtils.mkdir_p(triage_dir)
      File.write(File.join(triage_dir, "metadata.json"), JSON.generate(
        "schema_version" => 1,
        "generated_at" => "2026-12-09T16:52:10Z",
        "buckets" => [
          {
            "bucket_id" => "b1",
            "category" => "undefined-behavior",
            "reason" => "SIGSEGV in vm_exec_core",
            "crash_count" => 2,
            "fuzzers" => ["w-main"],
            "frames" => ["vm_exec_core"]
          }
        ],
        "unreproducible" => []
      ))
      File.write(File.join(triage_dir, "clusters.json"), JSON.generate(
        "schema_version" => 1,
        "generated_at" => "2026-12-09T16:52:10Z",
        "clusters" => [
          {
            "cluster_id" => "cluster-01",
            "headline" => "SIGSEGV in vm_exec_core",
            "bucket_ids" => ["b1"],
            "bucket_count" => 1,
            "total_crashes" => 2,
            "categories" => ["undefined-behavior"],
            "fuzzers" => ["w-main"]
          }
        ]
      ))

      dash = FuzzMonitor::Dashboard.new(afl_dir: afl_dir)
      srv = FuzzMonitor::Server.new(dashboard: dash, host: "127.0.0.1", port: 0)

      st, _, page = srv.handle_request("GET", "/")
      assert_equal 200, st
      assert_includes page, "Triage (1)"
      assert_includes page, "Triage Clusters"

      st, ct, tri_html = srv.handle_request("GET", "/triage")
      assert_equal 200, st
      assert_includes ct, "text/html"
      assert_includes tri_html, "Triage Clusters"
      assert_includes tri_html, "cluster-01"

      st, ct, body = srv.handle_request("GET", "/triage/clusters.json")
      assert_equal 200, st
      assert_includes ct, "application/json"
      assert_includes body, "cluster-01"

      st, = srv.handle_request("GET", "/triage/../../etc/passwd")
      assert_equal 404, st
    end
  end

  def test_resolve_afl_dir_handles_custom_sync_groups
    Dir.mktmpdir do |tmp|
      afl_128 = File.join(tmp, "afl-128")
      afl_4k = File.join(tmp, "afl-4k")
      FileUtils.mkdir_p(File.join(afl_128, "fast-main"))
      FileUtils.mkdir_p(File.join(afl_4k, "4k-main"))
      File.write(File.join(afl_128, "fast-main", "fuzzer_stats"), "execs_per_sec : 100.0\n")
      File.write(File.join(afl_4k, "4k-main", "fuzzer_stats"), "execs_per_sec : 50.0\n")

      assert_equal afl_128, FuzzMonitor::CLI.resolve_afl_dir(tmp)
      assert_equal afl_4k, FuzzMonitor::CLI.resolve_afl_dir(afl_4k)
    end
  end
end
