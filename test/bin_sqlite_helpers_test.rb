# frozen_string_literal: true

require "minitest/autorun"
require "fileutils"
require "json"
require "open3"
require "tmpdir"

require_relative "../bin/stability_check"
require_relative "../bin/queue_health"

class BinSqliteHelpersTest < Minitest::Test
  STORE_SCHEMA_SQL = <<~SQL
    CREATE TABLE IF NOT EXISTS builds (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        binary_sha256   BLOB NOT NULL,
        fuzzer          TEXT NOT NULL,
        fuzzkit_commit  TEXT,
        target_versions TEXT,
        created_at      INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS blobs (
        sha256 BLOB PRIMARY KEY,
        len    INTEGER NOT NULL,
        data   BLOB NOT NULL
    );
    CREATE TABLE IF NOT EXISTS entries (
        id                INTEGER PRIMARY KEY AUTOINCREMENT,
        sha256            BLOB NOT NULL REFERENCES blobs(sha256),
        worker            TEXT NOT NULL,
        fuzzer            TEXT NOT NULL DEFAULT '',
        sync_group        TEXT NOT NULL DEFAULT 'afl',
        build_id          INTEGER REFERENCES builds(id),
        parent_id         INTEGER,
        created_at        INTEGER NOT NULL,
        exec_us           INTEGER,
        bitmap_cnt        INTEGER,
        arm               INTEGER,
        node_type         INTEGER,
        node_idx          INTEGER,
        trace_hash        INTEGER,
        unstable_edges    INTEGER NOT NULL DEFAULT 0,
        unstable_edge_ids TEXT,
        quarantined       INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS idx_entries_worker ON entries(worker);
    CREATE INDEX IF NOT EXISTS idx_entries_group  ON entries(sync_group);
    CREATE INDEX IF NOT EXISTS idx_entries_sha    ON entries(sha256);
    CREATE TABLE IF NOT EXISTS clusters (
        id               INTEGER PRIMARY KEY AUTOINCREMENT,
        signature        TEXT NOT NULL UNIQUE,
        bucket           TEXT NOT NULL,
        first_build_id   INTEGER REFERENCES builds(id),
        last_build_id    INTEGER REFERENCES builds(id),
        fixed_build_id   INTEGER REFERENCES builds(id),
        first_seen_at    INTEGER NOT NULL,
        last_seen_at     INTEGER NOT NULL,
        count            INTEGER NOT NULL DEFAULT 1,
        smallest_sha256  BLOB REFERENCES blobs(sha256),
        smallest_len     INTEGER,
        minimized_sha256 BLOB REFERENCES blobs(sha256),
        status           TEXT NOT NULL DEFAULT 'open',
        sample_output    TEXT
    );
    CREATE TABLE IF NOT EXISTS crashes (
        id                INTEGER PRIMARY KEY AUTOINCREMENT,
        sha256            BLOB NOT NULL REFERENCES blobs(sha256),
        worker            TEXT NOT NULL,
        fuzzer            TEXT NOT NULL DEFAULT '',
        sync_group        TEXT NOT NULL DEFAULT 'afl',
        found_build_id    INTEGER REFERENCES builds(id),
        verified_build_id INTEGER REFERENCES builds(id),
        created_at        INTEGER NOT NULL,
        cluster_id        INTEGER REFERENCES clusters(id),
        triaged_at        INTEGER,
        state             TEXT NOT NULL DEFAULT 'new',
        exit_signal       INTEGER
    );
    CREATE TABLE IF NOT EXISTS worker_stats (
        worker        TEXT PRIMARY KEY,
        start_time    INTEGER NOT NULL DEFAULT 0,
        map_size      INTEGER NOT NULL DEFAULT 0,
        execs         INTEGER NOT NULL,
        execs_per_sec REAL NOT NULL,
        corpus_count  INTEGER NOT NULL,
        edges         INTEGER NOT NULL,
        crashes       INTEGER NOT NULL,
        timeouts      INTEGER NOT NULL,
        stability     REAL,
        rss_kb        INTEGER NOT NULL DEFAULT 0,
        updated_at    INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS stats_history (
        ts            INTEGER NOT NULL,
        worker        TEXT NOT NULL,
        execs         INTEGER NOT NULL,
        execs_per_sec REAL NOT NULL,
        corpus_count  INTEGER NOT NULL,
        edges         INTEGER NOT NULL,
        crashes       INTEGER NOT NULL,
        timeouts      INTEGER NOT NULL,
        rss_kb        INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS idx_stats_history_worker_ts ON stats_history(worker, ts);
  SQL

  def seed_corpus_db(db_path, rows)
    py = <<~PY
      import base64, hashlib, json, sqlite3, sys
      db_path = sys.argv[1]
      schema = sys.argv[2]
      rows = json.load(sys.stdin)
      conn = sqlite3.connect(db_path)
      conn.executescript(schema)
      for r in rows:
          data = base64.b64decode(r["data_b64"])
          h = hashlib.sha256(data).digest()
          conn.execute(
              "INSERT OR IGNORE INTO blobs (sha256, len, data) VALUES (?, ?, ?)",
              (h, len(data), data),
          )
          if r.get("crash"):
              conn.execute(
                  """
                  INSERT INTO crashes
                      (sha256, worker, fuzzer, sync_group, created_at, state, exit_signal)
                  VALUES (?, ?, ?, ?, ?, ?, ?)
                  """,
                  (
                      h,
                      r["worker"],
                      r.get("fuzzer", ""),
                      r.get("sync_group", "afl"),
                      r.get("created_at", 1_700_000_000),
                      r.get("state", "new"),
                      r.get("exit_signal", 11),
                  ),
              )
          else:
              conn.execute(
                  """
                  INSERT INTO entries
                      (sha256, worker, fuzzer, sync_group, build_id, parent_id, created_at, exec_us, bitmap_cnt, arm,
                       trace_hash, unstable_edges, unstable_edge_ids, quarantined)
                  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                  """,
                  (
                      h,
                      r["worker"],
                      r.get("fuzzer", ""),
                      r.get("sync_group", "afl"),
                      r.get("build_id"),
                      r.get("parent_id"),
                      r.get("created_at", 1_700_000_000),
                      r.get("exec_us", 100),
                      r.get("bitmap_cnt"),
                      r.get("arm"),
                      r.get("trace_hash"),
                      r.get("unstable_edges", 0),
                      r.get("unstable_edge_ids"),
                      1 if r.get("quarantined") else 0,
                  ),
              )
      conn.commit()
      conn.close()
    PY
    payload = rows.map { |r| r.merge("data_b64" => [r.fetch("data")].pack("m0")) }
    _out, err, status = Open3.capture3("python3", "-c", py, db_path, STORE_SCHEMA_SQL, stdin_data: JSON.generate(payload))
    assert status.success?, "Failed to seed corpus.db: #{err}"
  end

  def write_topology(ws, workers:)
    FileUtils.mkdir_p(File.join(ws, "build"))
    FileUtils.mkdir_p(File.join(ws, "bin"))
    bin_path = File.join(ws, "bin", "fuzz.cruby.fast")
    File.write(bin_path, "#!/bin/sh\nexit 0\n")
    File.chmod(0o755, bin_path)

    topo = {
      "name" => "cruby-test",
      "fuzzers" => {
        "fuzz.cruby.fast" => { "shape" => "cruby_exec" }
      },
      "sync_groups" => {
        "afl" => { "dir" => "afl" },
        "afl-large" => { "dir" => "afl-large" }
      },
      "workers" => workers
    }
    File.write(File.join(ws, "build", "topology.resolved.json"), JSON.pretty_generate(topo))
    topo
  end

  def test_stability_check_loads_filters_and_materializes_from_sqlite
    Dir.mktmpdir("fuzz-stab-sqlite") do |dir|
      ws = File.join(dir, "ws")
      topo = write_topology(ws, workers: [
        { "id" => "w0", "fuzzer" => "fuzz.cruby.fast", "sync_group" => "afl" },
        { "id" => "w1", "fuzzer" => "fuzz.cruby.fast", "sync_group" => "afl" },
        { "id" => "w2", "fuzzer" => "fuzz.cruby.fast", "sync_group" => "afl-large" }
      ])

      seed_corpus_db(File.join(ws, "corpus.db"), [
        { "worker" => "w0", "sync_group" => "afl", "parent_id" => nil, "created_at" => 1010, "data" => "\x00\x00\x00\x00orig_a\n" },
        { "worker" => "w0", "sync_group" => "afl", "parent_id" => 1,   "created_at" => 1020, "data" => "\x00\x00\x00\x00mut_a\n" },
        { "worker" => "w0", "sync_group" => "afl", "parent_id" => 1,   "created_at" => 1050, "data" => "\x00\x00\x00\x00mut_b\n" },
        { "worker" => "w0", "sync_group" => "afl", "parent_id" => 1,   "created_at" => 1025, "data" => "\x00\x00\x00\x00crash\n", "crash" => true },
        { "worker" => "w2", "sync_group" => "afl-large", "parent_id" => 1, "created_at" => 1030, "data" => "\x00\x00\x00\x00large_a\n" }
      ])

      FileUtils.mkdir_p(File.join(ws, "report"))
      File.write(File.join(ws, "report", "live_metrics.jsonl"), "#{JSON.generate({ run_id: 1000, w: 'w0', t: 10, stability: 99.5 })}\n")

      worker_w0 = StabilityCheck.resolve_worker(topo, ws, "w0")
      assert_equal "afl", worker_w0[:sync_group]

      # Default: worker w0 non-crash entries (3 blobs, crash excluded)
      out_all = File.join(dir, "mat_all")
      files, = StabilityCheck.select_inputs(worker_w0, ws, { sample: 0 }, [], materialize_dir: out_all)
      assert_equal 3, files.size
      assert_equal(
        ["\x00\x00\x00\x00mut_a\n", "\x00\x00\x00\x00mut_b\n", "\x00\x00\x00\x00orig_a\n"],
        files.map { |p| File.binread(p) }.sort
      )

      # --orig-only selects parent_id IS NULL
      out_orig = File.join(dir, "mat_orig")
      orig_files, = StabilityCheck.select_inputs(worker_w0, ws, { orig_only: true, sample: 0 }, [], materialize_dir: out_orig)
      assert_equal ["\x00\x00\x00\x00orig_a\n"], orig_files.map { |p| File.binread(p) }

      # --mutated-only selects parent_id IS NOT NULL
      out_mut = File.join(dir, "mat_mut")
      mut_files, = StabilityCheck.select_inputs(worker_w0, ws, { mutated_only: true, sample: 0 }, [], materialize_dir: out_mut)
      assert_equal ["\x00\x00\x00\x00mut_a\n", "\x00\x00\x00\x00mut_b\n"], mut_files.map { |p| File.binread(p) }.sort

      # --window filters by created_at relative to run_id (1000 + 15..30 => 1015..1030 => mut_a)
      out_win = File.join(dir, "mat_win")
      win_files, = StabilityCheck.select_inputs(worker_w0, ws, { window: [15, 30], sample: 0 }, [], materialize_dir: out_win)
      assert_equal ["\x00\x00\x00\x00mut_a\n"], win_files.map { |p| File.binread(p) }

      # --sample caps count
      out_samp = File.join(dir, "mat_samp")
      samp_files, = StabilityCheck.select_inputs(worker_w0, ws, { sample: 2 }, [], materialize_dir: out_samp)
      assert_equal 2, samp_files.size

      # Worker w1 has 0 own entries -> falls back to sync_group "afl"
      worker_w1 = StabilityCheck.resolve_worker(topo, ws, "w1")
      out_w1 = File.join(dir, "mat_w1")
      w1_files, = StabilityCheck.select_inputs(worker_w1, ws, { sample: 0 }, [], materialize_dir: out_w1)
      assert_equal 3, w1_files.size

      # Explicit --sync-group filters strictly to afl-large
      out_sg = File.join(dir, "mat_sg")
      sg_files, = StabilityCheck.select_inputs(worker_w0, ws, { sync_group: "afl-large", sample: 0 }, [], materialize_dir: out_sg)
      assert_equal ["\x00\x00\x00\x00large_a\n"], sg_files.map { |p| File.binread(p) }
    end
  end

  def test_queue_health_discovers_selects_and_traces_from_sqlite
    Dir.mktmpdir("fuzz-qh-sqlite") do |dir|
      ws = File.join(dir, "ws")
      write_topology(ws, workers: [
        { "id" => "sem-0", "fuzzer" => "fuzz.cruby.fast", "mutator" => "libprism.so", "env" => { "PRISM_MUTATOR_PROFILE" => "semantic" } },
        { "id" => "hav-0", "fuzzer" => "fuzz.cruby.fast", "env" => {} }
      ])

      seed_corpus_db(File.join(ws, "corpus.db"), [
        { "worker" => "sem-0", "parent_id" => nil, "data" => "puts 0\n" },
        { "worker" => "sem-0", "parent_id" => 1,   "data" => "puts 1\n" },
        { "worker" => "sem-0", "parent_id" => 1,   "data" => "puts 2\n" },
        { "worker" => "sem-0", "parent_id" => 1,   "data" => "crash!\n", "crash" => true },
        { "worker" => "hav-0", "parent_id" => 1,   "data" => "1 + nil\n" },
        { "worker" => "crash-only", "parent_id" => 1, "data" => "boom\n", "crash" => true }
      ])

      runner = QueueHealth::Runner.new(
        repo_root: dir,
        workspace: ws,
        opts: { mutated_only: true, own_only: false, sample: nil, seed: 42, workers: nil, no_docker: true }
      )

      queues = runner.discover_queues
      assert_equal %w[hav-0 sem-0], queues.map { |q| q[:id] }
      assert queues.all? { |q| q[:source] == :sqlite }
      assert_equal({ "sem-0" => "semantic", "hav-0" => "havoc/other" }, queues.to_h { |q| [q[:id], q[:profile]] })

      sem_entries = runner.select_sqlite_entries(File.join(ws, "corpus.db"), "sem-0")
      assert_equal 2, sem_entries.size # orig (parent_id=nil) and crash excluded

      mat_dir = File.join(dir, "mat_sem")
      mat_files = runner.materialize_sqlite_entries(File.join(ws, "corpus.db"), sem_entries, mat_dir)
      assert_equal ["puts 1\n", "puts 2\n"], mat_files.map { |p| File.binread(p) }.sort

      # Deterministic --sample
      runner_sampled = QueueHealth::Runner.new(
        repo_root: dir,
        workspace: ws,
        opts: { mutated_only: true, own_only: false, sample: 1, seed: 42, workers: %w[sem-0], no_docker: true }
      )
      assert_equal %w[sem-0], runner_sampled.discover_queues.map { |q| q[:id] }
      assert_equal 1, runner_sampled.select_sqlite_entries(File.join(ws, "corpus.db"), "sem-0").size

      # End-to-end CLI run with a stub trace binary
      stub_probe = File.join(dir, "stub_probe.sh")
      File.write(stub_probe, <<~SH)
        #!/bin/sh
        while IFS= read -r f; do
          if grep -q "nil" "$f"; then
            printf "TRACE\\truntime_error\\tTypeError\\t50\\t2\\t20\\t8\\t%s\\n" "$f"
          else
            printf "TRACE\\tok\\t-\\t120\\t3\\t40\\t7\\t%s\\n" "$f"
          fi
        done
      SH
      File.chmod(0o755, stub_probe)

      script = File.expand_path("../bin/queue_health.rb", __dir__)
      out, err, status = Open3.capture3(
        "ruby", script, ws,
        "--target", "cruby",
        "--binary", stub_probe,
        "--no-docker",
        "--mutated-only",
        "--json"
      )
      assert status.success?, "queue_health CLI failed: #{err}"
      parsed = JSON.parse(out)
      assert_equal 3, parsed.dig("overall", "total")
      assert_equal 2, parsed.dig("overall", "counts", "ok")
      assert_equal 1, parsed.dig("overall", "counts", "runtime_error")
      assert_equal 1, parsed.dig("overall", "exc_counts", "TypeError")
      assert_equal %w[sem-0], parsed.dig("by_profile", "semantic", "workers")
      assert_equal %w[hav-0], parsed.dig("by_profile", "havoc/other", "workers")
    end
  end

  def test_stability_check_cached_calibration_fast_path_and_filters
    Dir.mktmpdir("fuzz-stab-cached") do |dir|
      ws = File.join(dir, "ws")
      topo = write_topology(ws, workers: [
        { "id" => "w0", "fuzzer" => "fuzz.cruby.fast", "sync_group" => "afl" },
        { "id" => "w1", "fuzzer" => "fuzz.cruby.fast", "sync_group" => "afl" },
        { "id" => "w2", "fuzzer" => "fuzz.cruby.fast", "sync_group" => "afl-large" }
      ])

      # Replace target binary with a trap that records if it is ever executed
      exec_marker = File.join(dir, "target_executed")
      bin_path = File.join(ws, "bin", "fuzz.cruby.fast")
      File.write(bin_path, "#!/bin/sh\ntouch #{exec_marker}\nexit 99\n")
      File.chmod(0o755, bin_path)

      # LTO edge IDs map
      File.write(File.join(ws, "build", "fuzz.cruby.fast.edge_ids.txt"), <<~TXT)
        Function=rb_gc_mark edgeID=831
        Function=rb_gc_mark edgeID=838
        Function=vm_exec_core edgeID=973
        Function=yjit_compile edgeID=1200
      TXT

      seed_corpus_db(File.join(ws, "corpus.db"), [
        # Stable calibrated entry for w0
        {
          "worker" => "w0", "fuzzer" => "fuzz.cruby.fast", "sync_group" => "afl",
          "parent_id" => nil, "created_at" => 1010, "bitmap_cnt" => 400,
          "trace_hash" => 0x1111, "unstable_edges" => 0, "unstable_edge_ids" => nil, "quarantined" => false,
          "data" => "\x00\x00\x00\x00stable_orig\n"
        },
        # Noisy non-quarantined entry for w0
        {
          "worker" => "w0", "fuzzer" => "fuzz.cruby.fast", "sync_group" => "afl",
          "parent_id" => 1, "created_at" => 1020, "bitmap_cnt" => 420,
          "trace_hash" => 0x2222, "unstable_edges" => 2, "unstable_edge_ids" => "[831, 973]", "quarantined" => false,
          "data" => "\x00\x00\x00\x00noisy_kept\n"
        },
        # Noisy QUARANTINED culprit for w0 (must be included!)
        {
          "worker" => "w0", "fuzzer" => "fuzz.cruby.fast", "sync_group" => "afl",
          "parent_id" => 1, "created_at" => 1030, "bitmap_cnt" => 450,
          "trace_hash" => 0xdeadbeef, "unstable_edges" => 5, "unstable_edge_ids" => "[831, 838, 973]", "quarantined" => true,
          "data" => "\x00\x00\x00\x00noisy_quarantined\n"
        },
        # Crash row lives in `crashes` table (must be excluded from corpus stability reports)
        {
          "worker" => "w0", "fuzzer" => "fuzz.cruby.fast", "sync_group" => "afl",
          "created_at" => 1035, "crash" => true, "data" => "\x00\x00\x00\x00crash_noisy\n"
        },
        # Noisy entry in another sync_group (w2 / afl-large)
        {
          "worker" => "w2", "fuzzer" => "fuzz.cruby.fast", "sync_group" => "afl-large",
          "parent_id" => nil, "created_at" => 1040, "bitmap_cnt" => 300,
          "trace_hash" => 0x4444, "unstable_edges" => 4, "unstable_edge_ids" => "[1200]", "quarantined" => true,
          "data" => "\x00\x00\x00\x00large_noisy\n"
        }
      ])

      FileUtils.mkdir_p(File.join(ws, "report"))
      File.write(File.join(ws, "report", "live_metrics.jsonl"), "#{JSON.generate({ run_id: 1000, w: 'w0', t: 10, stability: 98.0 })}\n")

      script = File.expand_path("../bin/stability_check.rb", __dir__)

      # 1. Human-readable CLI output via cached calibration fast path (ZERO target executions)
      out, err, status = Open3.capture3("ruby", script, ws, "--worker", "w0", "--no-docker")
      assert status.success?, "stability_check CLI failed: #{err}"
      refute File.exist?(exec_marker), "Target binary must NOT be executed on cached calibration fast path"
      assert_includes out, "source=corpus.db (cached calibration, use --recheck to re-execute)"
      assert_includes out, "calibrated=3 / 3 | noisy_inputs=2 | quarantined=1"
      assert_includes out, "rb_gc_mark"
      assert_includes out, "vm_exec_core"
      assert_includes out, "[quarantined]"
      assert_includes out, "trace_hash=0xdeadbeef"
      refute_includes out, "yjit_compile"
      refute_includes out, "crash_noisy"

      # 2. JSON CLI output via cached calibration fast path
      json_out, err, status = Open3.capture3("ruby", script, ws, "--worker", "w0", "--no-docker", "--json")
      assert status.success?, "stability_check --json failed: #{err}"
      parsed = JSON.parse(json_out)
      assert_equal "corpus.db", parsed["source"]
      assert_equal true, parsed["cached_calibration"]
      assert_equal 3, parsed["calibrated_inputs"]
      assert_equal 1, parsed["quarantined_count"]
      assert_equal 2, parsed["noisy_input_count"]
      assert_equal 3, parsed["unique_noisy_edges"]
      assert_equal [5, 2], parsed["noisy_inputs"].map { |i| i["diff_count"] }
      assert_equal [true, false], parsed["noisy_inputs"].map { |i| i["quarantined"] }
      assert_equal 0xdeadbeef, parsed["noisy_inputs"][0]["trace_hash"]
      top_fns = parsed["top_functions"].to_h { |f| [f["function"], [f["unique_edges"], f["input_hits"]]] }
      assert_equal({ "rb_gc_mark" => [2, 3], "vm_exec_core" => [1, 2] }, top_fns)

      # 3. Worker w1 has 0 own rows -> falls back to sync_group "afl"
      worker_w1 = StabilityCheck.resolve_worker(topo, ws, "w1", require_binary: false)
      w1_res, = StabilityCheck.run_check_from_sqlite(File.join(ws, "corpus.db"), worker_w1, ws, { sample: 0, min_diff: 1 })
      assert_equal 2, w1_res[:noisy_input_count]

      # 4. Explicit --sync-group afl-large filters strictly to w2's noisy entry
      sg_out, err, status = Open3.capture3("ruby", script, ws, "--worker", "w0", "--sync-group", "afl-large", "--no-docker", "--json")
      assert status.success?, "stability_check --sync-group failed: #{err}"
      sg_parsed = JSON.parse(sg_out)
      assert_equal 1, sg_parsed["calibrated_inputs"]
      assert_equal 1, sg_parsed["noisy_input_count"]
      assert_equal ["yjit_compile"], sg_parsed["top_functions"].map { |f| f["function"] }

      # 5. --window and --sample filtering on DB-backed fast path
      win_out, err, status = Open3.capture3("ruby", script, ws, "--worker", "w0", "--window", "15..25", "--no-docker", "--json")
      assert status.success?, "stability_check --window failed: #{err}"
      win_parsed = JSON.parse(win_out)
      assert_equal 1, win_parsed["noisy_input_count"]
      assert_equal 2, win_parsed["noisy_inputs"][0]["diff_count"]

      samp_out, err, status = Open3.capture3("ruby", script, ws, "--worker", "w0", "--sample", "1", "--no-docker", "--json")
      assert status.success?, "stability_check --sample failed: #{err}"
      samp_parsed = JSON.parse(samp_out)
      assert_equal 1, samp_parsed["noisy_input_count"]
      assert_equal 5, samp_parsed["noisy_inputs"][0]["diff_count"]

      refute File.exist?(exec_marker), "Target binary must never be executed during DB-backed checks"
    end
  end

  def test_stability_check_uncalibrated_db_and_recheck_fall_back_to_live_path
    Dir.mktmpdir("fuzz-stab-recheck") do |dir|
      ws = File.join(dir, "ws")
      topo = write_topology(ws, workers: [
        { "id" => "w0", "fuzzer" => "fuzz.cruby.fast", "sync_group" => "afl" }
      ])

      # Seed DB with uncalibrated rows (trace_hash=NULL, unstable_edges=0)
      seed_corpus_db(File.join(ws, "corpus.db"), [
        {
          "worker" => "w0", "fuzzer" => "fuzz.cruby.fast", "sync_group" => "afl",
          "parent_id" => nil, "created_at" => 1010,
          "trace_hash" => nil, "unstable_edges" => 0, "unstable_edge_ids" => nil, "quarantined" => false,
          "data" => "\x00\x00\x00\x00uncalibrated\n"
        }
      ])

      # run_check_from_sqlite returns nil when there are no calibrated rows -> triggers live fallback
      worker_w0 = StabilityCheck.resolve_worker(topo, ws, "w0", require_binary: false)
      res, = StabilityCheck.run_check_from_sqlite(File.join(ws, "corpus.db"), worker_w0, ws, { sample: 0, min_diff: 1 })
      assert_nil res

      # Now add a calibrated row and verify --recheck bypasses the cached DB fast path
      # by invoking a stub afl-showmap in PATH.
      seed_corpus_db(File.join(ws, "corpus.db"), [
        {
          "worker" => "w0", "fuzzer" => "fuzz.cruby.fast", "sync_group" => "afl",
          "parent_id" => 1, "created_at" => 1020,
          "trace_hash" => 0x9999, "unstable_edges" => 3, "unstable_edge_ids" => "[10, 20, 30]", "quarantined" => true,
          "data" => "\x00\x00\x00\x00calibrated_noisy\n"
        }
      ])

      stub_bin_dir = File.join(dir, "stub_bin")
      FileUtils.mkdir_p(stub_bin_dir)
      showmap_marker = File.join(dir, "showmap_invoked")
      stub_showmap = File.join(stub_bin_dir, "afl-showmap")
      File.write(stub_showmap, <<~SH)
        #!/bin/sh
        touch #{showmap_marker}
        # Parse -i and -o args and emit identical maps so live check completes cleanly
        while [ $# -gt 0 ]; do
          case "$1" in
            -i) IN_DIR="$2"; shift 2 ;;
            -o) OUT_DIR="$2"; shift 2 ;;
            --) shift; break ;;
            *) shift ;;
          esac
        done
        for f in "$IN_DIR"/*; do
          base=$(basename "$f")
          printf "000010:1\\n000020:1\\n" > "$OUT_DIR/$base"
        done
      SH
      File.chmod(0o755, stub_showmap)

      script = File.expand_path("../bin/stability_check.rb", __dir__)
      env = { "PATH" => "#{stub_bin_dir}:#{ENV.fetch('PATH', '')}" }
      out, err, status = Open3.capture3(env, "ruby", script, ws, "--worker", "w0", "--recheck", "--no-docker", "--json")
      assert status.success?, "stability_check --recheck failed: #{err}"
      assert File.exist?(showmap_marker), "--recheck must invoke live afl-showmap re-execution"
      parsed = JSON.parse(out)
      assert_nil parsed["source"]
      assert_equal 2, parsed["tested_inputs"]
      assert_equal 0, parsed["noisy_input_count"]
    end
  end
end
