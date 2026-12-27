# frozen_string_literal: true

require "minitest/autorun"
require "open3"
require "rbconfig"
require "tmpdir"

require_relative "../bin/tui"

class TuiHubTest < Minitest::Test
  def sample_runs
    [
      {
        "run_id" => "prism-swift-fox",
        "campaign" => "prism",
        "status" => "running",
        "container" => "ruby-fuzzer-run-prism-swift-fox",
        "volume" => "ruby-fuzz-run-prism-swift-fox",
        "workspace" => "tmp/fuzz-prism",
        "source" => :hermetic,
        "snapshot" => {
          "workers_alive" => 6,
          "workers_total" => 8,
          "uptime_sec" => 8100, # 2h15m
          "total_execs" => 4_500_000,
          "fleet_eps" => 12_400.0,
          "max_edges" => 14_230,
          "unique_blobs" => 2_310,
          "open_clusters" => 3,
          "fixed_clusters" => 5,
          "total_crashes" => 19,
          "total_rss_kb" => 524_288 # 512M
        }
      },
      {
        "run_id" => "rexml-calm-oak",
        "campaign" => "rexml",
        "status" => "stopped",
        "container" => nil,
        "volume" => "ruby-fuzz-run-rexml-calm-oak",
        "workspace" => "tmp/fuzz-rexml",
        "source" => :hermetic,
        "snapshot" => nil
      },
      {
        "run_id" => "local:fuzz-yaml",
        "campaign" => "yaml",
        "status" => "local",
        "container" => nil,
        "volume" => nil,
        "local_dir" => "/tmp/fuzz-yaml",
        "source" => :local,
        "snapshot" => {
          "workers_alive" => 0,
          "workers_total" => 2,
          "uptime_sec" => 95,
          "total_execs" => 10_000,
          "fleet_eps" => 450.0,
          "max_edges" => 1_024,
          "unique_blobs" => 88,
          "open_clusters" => 1,
          "fixed_clusters" => 0,
          "total_crashes" => 2,
          "total_rss_kb" => 1_572_864 # 1.5G
        }
      }
    ]
  end

  def test_navigation_clamping_and_empty_safety
    app = FuzzKitTuiHub::App.new(
      discover: -> { sample_runs },
      runtime_name: "container",
      now_proc: -> { Time.utc(2026, 12, 27, 16, 30, 0) }
    )
    app.refresh!
    # Sorted order: running -> local -> stopped
    assert_equal %w[prism-swift-fox local:fuzz-yaml rexml-calm-oak], app.runs.map { |r| r["run_id"] }
    assert_equal 0, app.selected

    # Clamp at top
    app.handle_key("k")
    assert_equal 0, app.selected
    app.handle_key(:up)
    assert_equal 0, app.selected

    # Move down with j and :down
    app.handle_key("j")
    assert_equal 1, app.selected
    app.handle_key(:down)
    assert_equal 2, app.selected

    # Clamp at bottom
    app.handle_key("j")
    assert_equal 2, app.selected

    # Jump to top / bottom
    app.handle_key("g")
    assert_equal 0, app.selected
    app.handle_key("G")
    assert_equal 2, app.selected

    # Empty runs safety
    empty_app = FuzzKitTuiHub::App.new(discover: -> { [] }, runtime_name: "docker")
    empty_app.refresh!
    assert_nil empty_app.selected_run
    empty_app.handle_key("j")
    empty_app.handle_key("k")
    empty_app.handle_key("x")
    empty_app.handle_key("d")
    assert_equal 0, empty_app.selected
    assert_nil empty_app.confirm
  end

  def test_confirm_stop_cancel_and_confirm
    stopped_calls = []
    runs = sample_runs
    app = FuzzKitTuiHub::App.new(
      discover: -> { runs },
      runtime_name: "container",
      on_stop: lambda { |run|
        stopped_calls << run["container"]
        runs = runs.map { |r| r["run_id"] == run["run_id"] ? r.merge("status" => "stopped", "container" => nil) : r }
        [true, "Stopped #{run['container']}"]
      }
    )
    app.refresh!
    assert_equal "prism-swift-fox", app.selected_run["run_id"]

    # Press x -> confirmation modal active
    assert_equal :confirm, app.handle_key("x")
    refute_nil app.confirm
    assert_equal :stop, app.confirm[:action]
    assert_includes app.confirm[:message], "[y/N]"

    # Press n -> cancels without calling stop
    assert_equal :cancelled, app.handle_key("n")
    assert_nil app.confirm
    assert_empty stopped_calls
    assert_equal "Cancelled.", app.current_toast[:text]

    # Press x then y -> invokes stop callback and refreshes
    app.handle_key("x")
    assert_equal :stopped, app.handle_key("y")
    assert_nil app.confirm
    assert_equal ["ruby-fuzzer-run-prism-swift-fox"], stopped_calls
    assert_includes app.current_toast[:text], "Stopped"
    assert_equal "stopped", app.runs.find { |r| r["run_id"] == "prism-swift-fox" }["status"]
  end

  def test_delete_refuses_running_and_confirms_stopped
    deleted_vols = []
    runs = sample_runs
    app = FuzzKitTuiHub::App.new(
      discover: -> { runs },
      runtime_name: "docker",
      on_delete: lambda { |run|
        deleted_vols << run["volume"]
        runs = runs.reject { |r| r["run_id"] == run["run_id"] }
        [true, "Deleted #{run['volume']}"]
      }
    )
    app.refresh!

    # Index 0 is running -> d refuses with helpful toast
    assert_equal "running", app.selected_run["status"]
    assert_equal :noop, app.handle_key("d")
    assert_nil app.confirm
    assert_includes app.current_toast[:text], "stop it first"
    assert_empty deleted_vols

    # Move to stopped hermetic run (index 2: rexml-calm-oak)
    app.handle_key("G")
    assert_equal "rexml-calm-oak", app.selected_run["run_id"]
    assert_equal "stopped", app.selected_run["status"]

    # Press d -> confirmation modal -> y invokes delete
    assert_equal :confirm, app.handle_key("d")
    assert_equal :delete, app.confirm[:action]
    assert_equal :deleted, app.handle_key("y")
    assert_nil app.confirm
    assert_equal ["ruby-fuzz-run-rexml-calm-oak"], deleted_vols
    refute app.runs.any? { |r| r["run_id"] == "rexml-calm-oak" }
  end

  def test_triage_monitor_attach_and_quit_keys
    events = []
    app = FuzzKitTuiHub::App.new(
      discover: -> { sample_runs },
      runtime_name: "container",
      on_attach: ->(r) { events << [:attach, r["run_id"]] },
      on_triage: ->(r) { events << [:triage, r["run_id"]]; [true, "Triaging #{r['run_id']}"] },
      on_monitor: ->(r) { events << [:monitor, r["run_id"]]; [true, "http://127.0.0.1:8080"] }
    )
    app.refresh!

    assert_equal :triage, app.handle_key("t")
    assert_equal :monitor, app.handle_key("m")
    assert_equal :attach, app.handle_key("\r")
    assert_equal [
      [:triage, "prism-swift-fox"],
      [:monitor, "prism-swift-fox"],
      [:attach, "prism-swift-fox"]
    ], events

    # Triage on stopped run is refused
    app.handle_key("G")
    assert_equal :noop, app.handle_key("t")
    assert_includes app.current_toast[:text], "running container"

    refute app.quitting?
    assert_equal :quit, app.handle_key("q")
    assert app.quitting?
  end

  def test_render_frame_includes_metrics_states_confirm_and_toast
    app = FuzzKitTuiHub::App.new(
      discover: -> { sample_runs },
      runtime_name: "container",
      now_proc: -> { Time.utc(2026, 12, 27, 16, 35, 42) }
    )
    app.refresh!

    frame = app.render_frame(width: 120, height: 24, color: false)
    assert_includes frame, "fuzzkit — Campaigns Hub"
    assert_includes frame, "runtime: container"
    assert_includes frame, "1 running / 3 total"
    assert_includes frame, "16:35:42"
    %w[RUN\ ID CAMPAIGN STATE WORKERS EXECS/S EDGES CLUSTERS CRASHES RSS UPTIME].each do |col|
      assert_includes frame, col
    end
    assert_includes frame, "prism-swift-fox"
    assert_includes frame, "RUNNING"
    assert_includes frame, "6/8"
    assert_includes frame, "12.4k/s"
    assert_includes frame, "14,230"
    assert_includes frame, "3/5"
    assert_includes frame, "19"
    assert_includes frame, "512M"
    assert_includes frame, "2h15m"
    assert_includes frame, "rexml-calm-oak"
    assert_includes frame, "STOPPED"
    assert_includes frame, "local:fuzz-yaml"
    assert_includes frame, "LOCAL"
    assert_includes frame, "1.5G"

    # Trigger confirm modal and verify it renders
    app.handle_key("x")
    confirm_frame = app.render_frame(width: 120, height: 24, color: true)
    assert_includes FuzzKitTuiHub::Ansi.strip(confirm_frame), "[y/N]"
    assert_includes confirm_frame, "\e["
  end

  def test_discover_local_workspace_and_graceful_missing_runtime
    Dir.mktmpdir do |dir|
      ws = File.join(dir, "tmp", "fuzz-demo")
      FileUtils.mkdir_p(ws)
      db_path = File.join(ws, "corpus.db")
      if defined?(SQLite3::Database)
        db = SQLite3::Database.new(db_path)
        db.execute("CREATE TABLE worker_stats (worker TEXT, execs INTEGER, execs_per_sec REAL, edges INTEGER, rss_kb INTEGER, started_at INTEGER, updated_at INTEGER)")
        now = Time.now.to_i
        db.execute("INSERT INTO worker_stats VALUES ('w0', 1200, 320.5, 512, 65536, ?, ?)", [now - 120, now])
        db.execute("CREATE TABLE blobs (sha256 TEXT)")
        db.execute("INSERT INTO blobs VALUES ('abc')")
        db.execute("CREATE TABLE clusters (status TEXT)")
        db.execute("INSERT INTO clusters VALUES ('open')")
        db.execute("CREATE TABLE crashes (id INTEGER)")
        db.execute("INSERT INTO crashes VALUES (1)")
        db.close
      else
        File.write(db_path, "")
      end

      old_rt = ENV["FUZZ_CONTAINER_RUNTIME"]
      begin
        ENV["FUZZ_CONTAINER_RUNTIME"] = "nonexistent-runtime-for-test"
        runs = FuzzKitTuiHub.discover_runs(fuzz_root: dir, query_live: false)
        assert_equal 1, runs.size
        local = runs.first
        assert_equal "local:fuzz-demo", local["run_id"]
        assert_equal "demo", local["campaign"]
        assert_equal "local", local["status"]
        if defined?(SQLite3::Database)
          assert_equal 1, local["snapshot"]["workers_total"]
          assert_equal 512, local["snapshot"]["max_edges"]
          assert_equal 1, local["snapshot"]["open_clusters"]
          assert_equal 1, local["snapshot"]["total_crashes"]
        end
      ensure
        old_rt.nil? ? ENV.delete("FUZZ_CONTAINER_RUNTIME") : ENV["FUZZ_CONTAINER_RUNTIME"] = old_rt
      end
    end
  end

  def test_cmds_tui_registers_command
    fuzz_root = File.expand_path("..", __dir__)
    RubyFuzzer::Campaign::Commands.discover!(fuzz_root: fuzz_root)
    cmd = RubyFuzzer::Campaign::Commands["tui"]
    refute_nil cmd
    refute cmd.in_container?
    assert cmd.offline?
    refute cmd.requires_campaign?
  end

  def test_bin_tui_once_smoke_exits_zero_with_missing_runtime
    tui_bin = File.expand_path("../bin/tui.rb", __dir__)
    assert File.executable?(tui_bin), "bin/tui.rb must be executable"

    out, err, st = Open3.capture3(
      { "FUZZ_CONTAINER_RUNTIME" => "nonexistent-runtime-for-test", "NO_COLOR" => "1" },
      RbConfig.ruby, tui_bin, "--once"
    )
    assert st.success?, "bin/tui.rb --once failed: status=#{st.exitstatus} stderr=#{err}"
    assert_includes out, "fuzzkit — Campaigns Hub"
    assert_includes out, "runtime: none"
  end
end
