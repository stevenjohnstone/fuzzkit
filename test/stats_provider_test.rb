# frozen_string_literal: true

require "digest"
require "fileutils"
require "minitest/autorun"
require "sqlite3"
require "tmpdir"

require_relative "../report/lib/stats_ingest"

class StatsProviderTest < Minitest::Test
  def test_sqlite_provider_is_sole_provider_and_handles_missing_db_gracefully
    refute defined?(RubyFuzzerReport::StatsProvider::AflProvider)

    Dir.mktmpdir("fuzz-sqlite-empty") do |dir|
      afl_dir = File.join(dir, "afl")
      FileUtils.mkdir_p(afl_dir)

      assert_equal :libafl, RubyFuzzerReport::StatsProvider.engine_for(afl_dir)
      assert_equal RubyFuzzerReport::StatsProvider::SqliteProvider,
                   RubyFuzzerReport::StatsProvider.for(afl_dir)
      assert_equal RubyFuzzerReport::StatsProvider::SqliteProvider,
                   RubyFuzzerReport::StatsProvider.provider_for(afl_dir)

      res = RubyFuzzerReport::StatsProvider.for(afl_dir).load(afl_dir)
      assert_equal :libafl, res[:engine]
      assert_equal [], res[:fuzzers]
      assert_equal [], res[:afl_fuzzers]
      assert_nil res[:main_fuzzer]
      assert_equal 0, res[:fleet_execs]
      assert_equal 0.0, res[:fleet_speed]
      assert_equal 0, res[:fleet_crashes]
      assert_equal 0, res[:fleet_hangs]
      assert_nil res.dig(:libafl_meta, :db_path)
    end
  end

  def test_sqlite_provider_dispatch_history_and_metadata
    Dir.mktmpdir("fuzz-libafl-provider") do |dir|
      db_path = File.join(dir, "corpus.db")
      db = SQLite3::Database.new(db_path)
      begin
        db.execute_batch(<<~SQL)
          CREATE TABLE builds (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            binary_sha256 BLOB NOT NULL,
            fuzzer TEXT NOT NULL,
            fuzzkit_commit TEXT,
            target_versions TEXT,
            created_at INTEGER NOT NULL
          );
          CREATE TABLE blobs (sha256 BLOB PRIMARY KEY, len INTEGER NOT NULL, data BLOB NOT NULL);
          CREATE TABLE entries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sha256 BLOB NOT NULL REFERENCES blobs(sha256),
            worker TEXT NOT NULL,
            fuzzer TEXT NOT NULL DEFAULT '',
            sync_group TEXT NOT NULL DEFAULT 'afl',
            build_id INTEGER REFERENCES builds(id),
            arm INTEGER,
            trace_hash INTEGER,
            unstable_edges INTEGER NOT NULL DEFAULT 0,
            unstable_edge_ids TEXT,
            quarantined INTEGER NOT NULL DEFAULT 0
          );
          CREATE TABLE clusters (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            signature TEXT NOT NULL UNIQUE,
            bucket TEXT NOT NULL,
            first_build_id INTEGER REFERENCES builds(id),
            last_build_id INTEGER REFERENCES builds(id),
            fixed_build_id INTEGER REFERENCES builds(id),
            first_seen_at INTEGER NOT NULL,
            last_seen_at INTEGER NOT NULL,
            count INTEGER NOT NULL DEFAULT 1,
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
            fuzzer TEXT NOT NULL DEFAULT '',
            sync_group TEXT NOT NULL DEFAULT 'afl',
            found_build_id INTEGER REFERENCES builds(id),
            verified_build_id INTEGER REFERENCES builds(id),
            created_at INTEGER NOT NULL,
            cluster_id INTEGER REFERENCES clusters(id),
            triaged_at INTEGER,
            state TEXT NOT NULL DEFAULT 'new',
            exit_signal INTEGER
          );
          CREATE TABLE worker_stats (
            worker TEXT PRIMARY KEY, start_time INT, map_size INT, execs INT,
            execs_per_sec REAL, corpus_count INT, edges INT, crashes INT,
            timeouts INT, stability REAL, updated_at INT
          );
          CREATE TABLE stats_history (
            ts INT, worker TEXT, execs INT, execs_per_sec REAL,
            corpus_count INT, edges INT, crashes INT, timeouts INT
          );
        SQL
        [["zjit-0", 2, "a".b], ["yjit-0", 2, "b".b], ["zjit-0", 5, "c".b]].each do |w, arm, data|
          h = SQLite3::Blob.new(Digest::SHA256.digest(data))
          db.execute("INSERT OR IGNORE INTO blobs VALUES (?, ?, ?)", [h, data.bytesize, SQLite3::Blob.new(data)])
          db.execute("INSERT INTO entries (sha256, worker, arm) VALUES (?, ?, ?)", [h, w, arm])
        end
        db.execute("INSERT INTO worker_stats VALUES ('zjit-0', 1000, 277888, 500, 25.0, 120, 30500, 1, 2, 99.8, 1020)")
        db.execute("INSERT INTO worker_stats VALUES ('yjit-0', 1000, 277888, 480, 24.0, 110, 29800, 0, 1, 99.9, 1020)")
        db.execute("INSERT INTO stats_history VALUES (1010, 'zjit-0', 250, 25.0, 60, 20000, 0, 1)")
        db.execute("INSERT INTO stats_history VALUES (1020, 'zjit-0', 500, 25.0, 120, 30500, 1, 2)")
      ensure
        db.close
      end

      afl_dir = File.join(dir, "afl")
      assert_equal :libafl, RubyFuzzerReport::StatsProvider.engine_for(afl_dir)
      assert_equal RubyFuzzerReport::StatsProvider::SqliteProvider,
                   RubyFuzzerReport::StatsProvider.for(afl_dir)
      res = RubyFuzzerReport::StatsIngest.ingest_fuzzers(afl_dir)

      assert_equal :libafl, res[:engine]
      assert_equal 2, res[:fuzzers].size
      assert_equal 980, res[:fleet_execs]
      assert_equal 1, res[:fleet_crashes]
      assert_equal 0, res[:fleet_hangs]
      assert_equal 2, res[:worker_by_name]["zjit-0"][:total_tmout]
      assert_equal 3, res.dig(:libafl_meta, :unique_blobs)
      assert_equal({ "2" => 2, "5" => 1 }, res.dig(:libafl_meta, :arm_counts))

      zjit = res[:worker_by_name]["zjit-0"]
      assert_equal 2, zjit[:sample_count]
      assert_equal [10, 20], zjit[:samples].map { |s| s[:relative_time] }
      assert_equal [20000, 30500], zjit[:samples].map { |s| s[:edges_found] }
    end
  end

  def test_clusters_summary_returns_empty_without_db_and_queries_clusters
    Dir.mktmpdir("fuzz-clusters-summary") do |dir|
      afl_dir = File.join(dir, "afl")
      FileUtils.mkdir_p(afl_dir)

      # Missing corpus.db -> []
      assert_equal [], RubyFuzzerReport::StatsProvider.clusters_summary(afl_dir)
      assert_equal [], RubyFuzzerReport::StatsProvider::SqliteProvider.clusters_summary(dir)

      db_path = File.join(dir, "corpus.db")
      db = SQLite3::Database.new(db_path)
      begin
        db.execute_batch(<<~SQL)
          CREATE TABLE builds (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            binary_sha256 BLOB NOT NULL,
            fuzzer TEXT NOT NULL,
            fuzzkit_commit TEXT,
            target_versions TEXT,
            created_at INTEGER NOT NULL
          );
          CREATE TABLE blobs (sha256 BLOB PRIMARY KEY, len INTEGER NOT NULL, data BLOB NOT NULL);
          CREATE TABLE clusters (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            signature TEXT NOT NULL UNIQUE,
            bucket TEXT NOT NULL,
            first_build_id INTEGER REFERENCES builds(id),
            last_build_id INTEGER REFERENCES builds(id),
            fixed_build_id INTEGER REFERENCES builds(id),
            first_seen_at INTEGER NOT NULL,
            last_seen_at INTEGER NOT NULL,
            count INTEGER NOT NULL DEFAULT 1,
            smallest_sha256 BLOB REFERENCES blobs(sha256),
            smallest_len INTEGER,
            minimized_sha256 BLOB REFERENCES blobs(sha256),
            status TEXT NOT NULL DEFAULT 'open',
            sample_output TEXT
          );
        SQL
        db.execute("INSERT INTO builds (binary_sha256, fuzzer, fuzzkit_commit, created_at) VALUES (?, 'fuzz.cruby.fast', 'abc123', 1000)", [SQLite3::Blob.new("\x01".b * 32)])
        db.execute("INSERT INTO builds (binary_sha256, fuzzer, fuzzkit_commit, created_at) VALUES (?, 'fuzz.cruby.fast', 'def456', 2000)", [SQLite3::Blob.new("\x02".b * 32)])

        s1 = SQLite3::Blob.new(Digest::SHA256.digest("crash1"))
        m1 = SQLite3::Blob.new(Digest::SHA256.digest("c1"))
        s2 = SQLite3::Blob.new(Digest::SHA256.digest("crash2_longer"))
        s3 = SQLite3::Blob.new(Digest::SHA256.digest("fixed_crash"))
        [[s1, "crash1".b], [m1, "c1".b], [s2, "crash2_longer".b], [s3, "fixed_crash".b]].each do |h, d|
          db.execute("INSERT OR IGNORE INTO blobs VALUES (?, ?, ?)", [h, d.bytesize, SQLite3::Blob.new(d)])
        end

        db.execute(
          <<~SQL,
            INSERT INTO clusters
              (signature, bucket, first_build_id, last_build_id, fixed_build_id,
               first_seen_at, last_seen_at, count, smallest_sha256, smallest_len,
               minimized_sha256, status, sample_output)
            VALUES
              ('SIGSEGV:vm_exec_core', 'segv', 1, 2, NULL, 1000, 1500, 7, ?, 6, ?, 'open', 'SEGV at vm_exec_core'),
              ('SIGABRT:rb_bug', 'abort', 1, 1, 2, 1000, 1200, 12, ?, 11, NULL, 'fixed', 'rb_bug: assertion failed'),
              ('SIGSEGV:gc_mark', 'segv', 2, 2, NULL, 1600, 1700, 2, ?, 13, NULL, 'open', 'SEGV at gc_mark')
          SQL
          [s1, m1, s3, s2]
        )
      ensure
        db.close
      end

      clusters = RubyFuzzerReport::StatsProvider.clusters_summary(afl_dir)
      assert_equal 3, clusters.size

      # Open clusters first (sorted by count DESC), then fixed clusters
      assert_equal ["SIGSEGV:vm_exec_core", "SIGSEGV:gc_mark", "SIGABRT:rb_bug"], clusters.map { |c| c[:signature] }
      assert_equal %w[open open fixed], clusters.map { |c| c[:status] }
      assert_equal [7, 2, 12], clusters.map { |c| c[:count] }
      assert_equal [6, 13, 11], clusters.map { |c| c[:smallest_len] }

      first = clusters[0]
      assert_equal "segv", first[:bucket]
      assert_equal 1, first[:first_build_id]
      assert_equal 2, first[:last_build_id]
      assert_nil first[:fixed_build_id]
      assert_equal 64, first[:smallest_sha256].length
      assert_equal 64, first[:minimized_sha256].length
      assert_equal "SEGV at vm_exec_core", first[:sample_output]

      fixed = clusters[2]
      assert_equal 2, fixed[:fixed_build_id]
      assert_nil fixed[:minimized_sha256]
    end
  end
end
