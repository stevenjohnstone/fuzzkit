# frozen_string_literal: true

require "digest"
require "fileutils"
require "json"
require "minitest/autorun"
require "open3"
require "tmpdir"

require_relative "../triage/lib/crash_store"
require_relative "../runtime/live_triage"
require_relative "../triage/retriage"

class CrashStoreTest < Minitest::Test
  PHASE7_SCHEMA_SQL = <<~SQL
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;

    CREATE TABLE blobs (
      sha256 BLOB PRIMARY KEY,
      len INTEGER NOT NULL,
      data BLOB NOT NULL
    );

    CREATE TABLE builds (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      binary_sha256 TEXT UNIQUE NOT NULL,
      fuzzer TEXT NOT NULL,
      fuzzkit_commit TEXT,
      target_versions TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );

    CREATE TABLE entries (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      sha256 BLOB NOT NULL REFERENCES blobs(sha256),
      worker TEXT NOT NULL,
      fuzzer TEXT NOT NULL DEFAULT '',
      build_id INTEGER REFERENCES builds(id),
      sync_group TEXT NOT NULL DEFAULT 'afl',
      parent_id INTEGER,
      created_at INTEGER NOT NULL,
      exec_us INTEGER,
      bitmap_cnt INTEGER,
      arm INTEGER,
      node_type INTEGER,
      node_idx INTEGER,
      trace_hash INTEGER,
      unstable_edges INTEGER NOT NULL DEFAULT 0,
      unstable_edge_ids TEXT,
      quarantined INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE clusters (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      signature TEXT UNIQUE NOT NULL,
      bucket TEXT,
      first_build_id INTEGER REFERENCES builds(id),
      last_build_id INTEGER REFERENCES builds(id),
      fixed_build_id INTEGER REFERENCES builds(id),
      first_seen_at INTEGER NOT NULL,
      last_seen_at INTEGER NOT NULL,
      count INTEGER NOT NULL DEFAULT 0,
      smallest_sha256 BLOB REFERENCES blobs(sha256),
      smallest_len INTEGER,
      minimized_sha256 BLOB REFERENCES blobs(sha256),
      status TEXT NOT NULL DEFAULT 'open',
      sample_output TEXT
    );

    CREATE TABLE crashes (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      sha256 BLOB NOT NULL REFERENCES blobs(sha256),
      worker TEXT NOT NULL,
      fuzzer TEXT NOT NULL,
      sync_group TEXT NOT NULL DEFAULT 'afl',
      found_build_id INTEGER REFERENCES builds(id),
      verified_build_id INTEGER REFERENCES builds(id),
      created_at INTEGER NOT NULL,
      cluster_id INTEGER REFERENCES clusters(id),
      triaged_at INTEGER,
      state TEXT NOT NULL DEFAULT 'new',
      exit_signal INTEGER,
      UNIQUE(sha256, fuzzer)
    );
  SQL

  def create_db(path)
    py = <<~PY
      import sqlite3, sys
      conn = sqlite3.connect(sys.argv[1])
      conn.executescript(sys.stdin.read())
      conn.commit()
      conn.close()
    PY
    _out, err, status = Open3.capture3("python3", "-c", py, path, stdin_data: PHASE7_SCHEMA_SQL)
    assert status.success?, "Failed to initialize test DB: #{err}"
  end

  def seed_crash(db_path, data:, worker: "w0", fuzzer: "fuzz.test", sync_group: "afl", found_build_id: nil)
    py = <<~PY
      import base64, hashlib, json, sqlite3, sys, time
      db_path = sys.argv[1]
      p = json.load(sys.stdin)
      raw = base64.b64decode(p["data_b64"])
      sha = hashlib.sha256(raw).digest()
      conn = sqlite3.connect(db_path, timeout=15.0)
      conn.execute("PRAGMA foreign_keys = ON")
      with conn:
          conn.execute("INSERT OR IGNORE INTO blobs (sha256, len, data) VALUES (?, ?, ?)", (sha, len(raw), raw))
          cur = conn.execute(
              "INSERT INTO crashes (sha256, worker, fuzzer, sync_group, found_build_id, created_at) VALUES (?, ?, ?, ?, ?, ?)",
              (sha, p["worker"], p["fuzzer"], p["sync_group"], p["found_build_id"], int(time.time())),
          )
          cid = cur.lastrowid
      conn.close()
      print(json.dumps({"id": cid, "sha256_hex": sha.hex(), "len": len(raw)}))
    PY
    payload = {
      "data_b64" => [data].pack("m0"),
      "worker" => worker,
      "fuzzer" => fuzzer,
      "sync_group" => sync_group,
      "found_build_id" => found_build_id
    }
    out, err, status = Open3.capture3("python3", "-c", py, db_path, stdin_data: JSON.generate(payload))
    assert status.success?, "Failed to seed crash: #{err}"
    JSON.parse(out)
  end

  def fetch_entries(db_path)
    py = <<~PY
      import json, sqlite3, sys
      conn = sqlite3.connect(sys.argv[1])
      conn.row_factory = sqlite3.Row
      rows = [dict(r) for r in conn.execute("SELECT id, lower(hex(sha256)) AS sha256_hex, worker, fuzzer, build_id, sync_group FROM entries ORDER BY id ASC")]
      conn.close()
      print(json.dumps(rows))
    PY
    out, err, status = Open3.capture3("python3", "-c", py, db_path)
    assert status.success?, "Failed to fetch entries: #{err}"
    JSON.parse(out)
  end

  def test_register_build_idempotency_and_versions_json
    Dir.mktmpdir("crash-store-builds-") do |dir|
      db = File.join(dir, "corpus.db")
      create_db(db)

      id1 = Triage::CrashStore.register_build(
        db,
        binary_sha256: "a" * 64,
        fuzzer: "fuzz.prism",
        fuzzkit_commit: "deadbeef",
        target_versions: { "prism" => "1.2.3" }
      )
      id2 = Triage::CrashStore.register_build(
        db,
        binary_sha256: "a" * 64,
        fuzzer: "fuzz.prism",
        fuzzkit_commit: "deadbeef",
        target_versions: { "prism" => "1.2.3" }
      )
      id3 = Triage::CrashStore.register_build(
        db,
        binary_sha256: "b" * 64,
        fuzzer: "fuzz.prism",
        fuzzkit_commit: "cafebabe"
      )

      assert_kind_of Integer, id1
      assert_equal id1, id2
      refute_equal id1, id3

      bin_dir = File.join(dir, "bin")
      FileUtils.mkdir_p(bin_dir)
      File.write(File.join(bin_dir, "versions.json"), JSON.generate({
        "fuzz_repo" => { "commit" => "11223344" },
        "prism" => { "version" => "1.4.0" },
        "binaries" => {
          "fuzz.prism" => { "sha256" => "c" * 64 }
        }
      }))

      vid1 = Triage::CrashStore.register_build_from_versions_json(db, bin_dir: bin_dir, fuzzer: "fuzz.prism")
      vid2 = Triage::CrashStore.register_build_from_versions_json(db, bin_dir: bin_dir, fuzzer: "fuzz.prism")
      assert_equal vid1, vid2
      refute_equal id1, vid1

      # Fallback to hashing bin_dir/<fuzzer> when not present in versions.json
      fallback_bin = File.join(bin_dir, "fuzz.other")
      File.binwrite(fallback_bin, "#!/bin/sh\nexit 0\n")
      fid1 = Triage::CrashStore.register_build_from_versions_json(db, bin_dir: bin_dir, fuzzer: "fuzz.other")
      fid2 = Triage::CrashStore.register_build_from_versions_json(db, bin_dir: bin_dir, fuzzer: "fuzz.other")
      assert_equal fid1, fid2
      refute_equal vid1, fid1
    end
  end

  def test_triage_clustering_smallest_repro_and_non_repro
    Dir.mktmpdir("crash-store-triage-") do |dir|
      db = File.join(dir, "corpus.db")
      create_db(db)

      assert_equal 0, Triage::CrashStore.new_crash_count(db)

      b1 = Triage::CrashStore.register_build(db, binary_sha256: "1" * 64, fuzzer: "fuzz.prism")
      c_big = seed_crash(db, data: "A" * 40, fuzzer: "fuzz.prism", found_build_id: b1)
      c_small = seed_crash(db, data: "B" * 8, fuzzer: "fuzz.prism", found_build_id: b1)
      c_flaky = seed_crash(db, data: "C" * 16, fuzzer: "fuzz.prism", found_build_id: b1)

      assert_equal 3, Triage::CrashStore.new_crash_count(db)
      assert_equal 2, Triage::CrashStore.list_crashes(db, state: "new", limit: 2).size

      # Materialize blob and verify byte-exact contents
      mat_path = File.join(dir, "out", "small.bin")
      returned_path = Triage::CrashStore.materialize_blob(db, c_small["sha256_hex"], mat_path)
      assert_equal mat_path, returned_path
      assert_equal "B" * 8, File.binread(mat_path)

      # Triage big crash -> creates cluster
      r1 = Triage::CrashStore.record_triage_result(
        db,
        crash_id: c_big["id"],
        signature: "sig_deadbeef0001",
        verified_build_id: b1,
        bucket: "asan/heap-oob",
        exit_signal: 6,
        sample_output: "ERROR: AddressSanitizer: heap-buffer-overflow"
      )
      assert_equal 1, r1["count"]
      assert_equal 40, r1["smallest_len"]
      assert_equal "open", r1["status"]
      refute r1["reopened"]

      # Triage smaller crash with same signature -> increments count and updates smallest repro
      r2 = Triage::CrashStore.record_triage_result(
        db,
        crash_id: c_small["id"],
        signature: "sig_deadbeef0001",
        verified_build_id: b1,
        exit_signal: 6
      )
      assert_equal r1["cluster_id"], r2["cluster_id"]
      assert_equal 2, r2["count"]
      assert_equal 8, r2["smallest_len"]

      # Mark third crash as non_repro
      Triage::CrashStore.mark_crash_non_repro(db, crash_id: c_flaky["id"], verified_build_id: b1)
      assert_equal 0, Triage::CrashStore.new_crash_count(db)

      clusters = Triage::CrashStore.list_clusters(db, status: "open")
      assert_equal 1, clusters.size
      cl = clusters.first
      assert_equal "sig_deadbeef0001", cl["signature"]
      assert_equal "asan/heap-oob", cl["bucket"]
      assert_equal 2, cl["count"]
      assert_equal 8, cl["smallest_len"]
      assert_equal c_small["sha256_hex"], cl["smallest_sha256_hex"]
      assert_equal b1, cl["first_build_id"]
      assert_equal b1, cl["last_build_id"]
      assert_nil cl["fixed_build_id"]

      non_repros = Triage::CrashStore.list_crashes(db, state: "non_repro")
      assert_equal [c_flaky["id"]], non_repros.map { |r| r["id"] }
    end
  end

  def test_promote_fixed_crash_and_regression_reopen
    Dir.mktmpdir("crash-store-promote-") do |dir|
      db = File.join(dir, "corpus.db")
      create_db(db)

      b1 = Triage::CrashStore.register_build(db, binary_sha256: "1" * 64, fuzzer: "fuzz.ruby")
      b2 = Triage::CrashStore.register_build(db, binary_sha256: "2" * 64, fuzzer: "fuzz.ruby")
      b3 = Triage::CrashStore.register_build(db, binary_sha256: "3" * 64, fuzzer: "fuzz.ruby")

      c1 = seed_crash(db, data: "crash-one", worker: "w1", fuzzer: "fuzz.ruby", found_build_id: b1)
      c2 = seed_crash(db, data: "crash-two", worker: "w2", fuzzer: "fuzz.ruby", found_build_id: b1)

      r1 = Triage::CrashStore.record_triage_result(db, crash_id: c1["id"], signature: "sig_bug_1", verified_build_id: b1)
      Triage::CrashStore.record_triage_result(db, crash_id: c2["id"], signature: "sig_bug_1", verified_build_id: b1)

      # Promote first crash: cluster still has c2 open, so cluster remains open
      p1 = Triage::CrashStore.promote_fixed_crash!(db, crash_id: c1["id"], verified_build_id: b2)
      assert_equal "promoted", p1["state"]
      assert p1["promoted_to_entries"]
      refute p1["cluster_fixed"]

      # Re-promoting c1 for same build does not insert duplicate entry
      p1_dup = Triage::CrashStore.promote_fixed_crash!(db, crash_id: c1["id"], verified_build_id: b2)
      refute p1_dup["promoted_to_entries"]

      # Promote second crash: all crashes in cluster are now promoted -> cluster becomes fixed!
      p2 = Triage::CrashStore.promote_fixed_crash!(db, crash_id: c2["id"], verified_build_id: b2)
      assert p2["promoted_to_entries"]
      assert p2["cluster_fixed"]

      entries = fetch_entries(db)
      assert_equal 2, entries.size
      assert_equal [c1["sha256_hex"], c2["sha256_hex"]], entries.map { |e| e["sha256_hex"] }
      assert_equal [b2, b2], entries.map { |e| e["build_id"] }

      fixed_clusters = Triage::CrashStore.list_clusters(db, status: "fixed")
      assert_equal 1, fixed_clusters.size
      assert_equal r1["cluster_id"], fixed_clusters.first["id"]
      assert_equal b2, fixed_clusters.first["fixed_build_id"]

      # Regression on newer build b3 reopens the fixed cluster and clears fixed_build_id
      c3 = seed_crash(db, data: "reg", worker: "w3", fuzzer: "fuzz.ruby", found_build_id: b3)
      r3 = Triage::CrashStore.record_triage_result(
        db,
        crash_id: c3["id"],
        signature: "sig_bug_1",
        verified_build_id: b3,
        exit_signal: 11
      )
      assert r3["reopened"]
      assert_equal "open", r3["status"]
      assert_equal r1["cluster_id"], r3["cluster_id"]
      assert_equal 3, r3["count"]
      assert_equal 3, r3["smallest_len"]

      open_clusters = Triage::CrashStore.list_clusters(db, status: "open")
      assert_equal 1, open_clusters.size
      assert_nil open_clusters.first["fixed_build_id"]
      assert_equal b3, open_clusters.first["last_build_id"]
    end
  end

  def test_live_triage_and_retriage_end_to_end
    Dir.mktmpdir("crash-store-e2e-") do |dir|
      ws = File.join(dir, "ws")
      bin_dir = File.join(ws, "bin")
      FileUtils.mkdir_p(bin_dir)
      db = File.join(ws, "corpus.db")
      create_db(db)

      # v1 binary: crashes on inputs containing "CRASH", exits 0 on "BENIGN"
      fuzzer_bin = File.join(bin_dir, "fuzz.mock")
      File.write(fuzzer_bin, <<~SH)
        #!/bin/sh
        if grep -q "CRASH" "$1"; then
          echo "INVARIANT[mock_bug]: boom" >&2
          exit 134
        fi
        exit 0
      SH
      File.chmod(0o755, fuzzer_bin)

      c_crash = seed_crash(db, data: "CRASH_payload_1", fuzzer: "fuzz.mock")
      c_nonrepro = seed_crash(db, data: "BENIGN_payload", fuzzer: "fuzz.mock")

      lt = RubyFuzzer::LiveTriage.triage_pending_crashes(db, bin_dir: bin_dir, timeout_sec: 5)
      assert_equal({ checked: 2, triaged: 1, non_repro: 1, skipped: 0 }, lt)
      assert_equal 0, Triage::CrashStore.new_crash_count(db)

      triaged = Triage::CrashStore.list_crashes(db, state: "triaged")
      assert_equal [c_crash["id"]], triaged.map { |c| c["id"] }
      assert_equal 6, triaged.first["exit_signal"]

      non_repro = Triage::CrashStore.list_crashes(db, state: "non_repro")
      assert_equal [c_nonrepro["id"]], non_repro.map { |c| c["id"] }

      # v2 binary: bug is fixed! Exits 0 on all inputs
      File.write(fuzzer_bin, <<~SH)
        #!/bin/sh
        exit 0
      SH
      File.chmod(0o755, fuzzer_bin)

      summary = FuzzRetriage.retriage_corpus_db!(ws, { timeout: 5, quiet: true })
      assert_equal 1, summary["checked"]
      assert_equal 0, summary["still_repro"]
      assert_equal 1, summary["promoted_to_corpus"]
      assert_equal 1, summary["fixed_clusters"].size

      fixed = Triage::CrashStore.list_clusters(db, status: "fixed")
      assert_equal 1, fixed.size
      refute_nil fixed.first["fixed_build_id"]

      entries = fetch_entries(db)
      assert_equal [c_crash["sha256_hex"]], entries.map { |e| e["sha256_hex"] }
    end
  end
end
