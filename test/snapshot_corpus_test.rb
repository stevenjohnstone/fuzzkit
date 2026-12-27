# frozen_string_literal: true

require "minitest/autorun"
require "digest"
require "fileutils"
require "json"
require "rubygems/package"
require "sqlite3"
require "tmpdir"
require "zlib"
require_relative "../bin/snapshot_corpus"

class SnapshotCorpusTest < Minitest::Test
  def test_export_deduplicates_across_workers_and_filters_max_bytes
    Dir.mktmpdir do |dir|
      ws = File.join(dir, "ws")
      out = File.join(dir, "out")
      q1 = File.join(ws, "afl", "w1", "queue")
      q2 = File.join(ws, "afl", "w2", "queue")
      q3 = File.join(ws, "afl-large", "w3", "queue")
      [q1, q2, q3].each { |q| FileUtils.mkdir_p(q) }

      File.binwrite(File.join(q1, "id:000001"), "puts 1\n")
      File.binwrite(File.join(q1, ".state"), "ignored")
      File.binwrite(File.join(q2, "id:000001"), "puts 1\n") # duplicate
      File.binwrite(File.join(q2, "id:000002"), "puts 2\n")
      File.binwrite(File.join(q3, "id:000001"), "a" * 100)

      res = FuzzSnapshotCorpus.export_snapshot(
        workspace: ws,
        out_dir: out,
        max_bytes: 50,
        run_id: "test-run",
        campaign: "cruby-diff-jit"
      )
      manifest = res[:manifest]

      assert_equal 2, manifest["seed_count"]
      assert_equal 4, manifest["source_queue_files"]
      assert_equal 1, manifest["skipped_over_max_bytes"]
      assert_equal %w[afl afl-large], manifest["sync_groups"]
      assert_equal "test-run", manifest["run_id"]

      exported = Dir.children(File.join(out, "corpus"))
      assert_equal 2, exported.size
      assert exported.all? { |name| name.match?(/\A[0-9a-f]{16}\z/) }

      parsed = JSON.parse(File.read(File.join(out, "manifest.json")))
      assert_equal 2, parsed["seed_count"]
    end
  end

  def test_dry_run_does_not_write_output
    Dir.mktmpdir do |dir|
      ws = File.join(dir, "ws")
      out = File.join(dir, "out")
      oci = File.join(dir, "out.oci")
      q1 = File.join(ws, "afl", "w1", "queue")
      FileUtils.mkdir_p(q1)
      File.binwrite(File.join(q1, "id:000001"), "1 + 1\n")

      res = FuzzSnapshotCorpus.export_snapshot(
        workspace: ws,
        out_dir: out,
        oci_dir: oci,
        dry_run: true
      )

      assert_equal 1, res[:manifest]["seed_count"]
      refute Dir.exist?(out)
      refute Dir.exist?(oci)
    end
  end

  def test_auto_strips_header_bytes_from_array_topology_and_emits_valid_oci_layout
    Dir.mktmpdir do |dir|
      ws = File.join(dir, "ws")
      oci = File.join(dir, "corpus.oci")
      q1 = File.join(ws, "afl", "w1", "queue")
      FileUtils.mkdir_p(q1)
      FileUtils.mkdir_p(File.join(ws, "build"))
      File.write(File.join(ws, "build", "topology.resolved.json"), JSON.generate({
        "name" => "cruby-diff-jit",
        "fuzzers" => { "fuzz.cruby.diff" => { "shape" => "cruby_exec" } },
        "workers" => [{ "id" => "w1", "fuzzer" => "fuzz.cruby.diff", "sync_group" => "afl" }]
      }))

      File.binwrite(File.join(q1, "id:000001"), "\x00\x00\x03\x01puts 1\n")
      File.binwrite(File.join(q1, "id:000002"), "\x00\x00\x33\x01puts 1\n") # same body after strip
      File.binwrite(File.join(q1, "id:000003"), "\x00\x00\x03\x01puts 2\n")

      res = FuzzSnapshotCorpus.export_snapshot(
        workspace: ws,
        oci_dir: oci,
        tag: "cruby-4.1.0-test",
        run_id: "run-123"
      )
      assert_equal 2, res[:manifest]["seed_count"]
      assert_equal 3, res[:manifest]["headers_stripped"]

      # Verify OCI 1.1 Image Layout structure & SHA256 integrity
      layout = JSON.parse(File.read(File.join(oci, "oci-layout")))
      assert_equal "1.0.0", layout["imageLayoutVersion"]

      index = JSON.parse(File.read(File.join(oci, "index.json")))
      assert_equal 2, index["schemaVersion"]
      assert_equal 1, index["manifests"].size
      mdesc = index["manifests"].first
      assert_equal FuzzSnapshotCorpus::ARTIFACT_TYPE, mdesc["artifactType"]
      assert_equal "cruby-4.1.0-test", mdesc.dig("annotations", "org.opencontainers.image.ref.name")

      m_sha = mdesc["digest"].delete_prefix("sha256:")
      m_bytes = File.binread(File.join(oci, "blobs", "sha256", m_sha))
      assert_equal m_sha, Digest::SHA256.hexdigest(m_bytes)
      oci_manifest = JSON.parse(m_bytes)
      assert_equal FuzzSnapshotCorpus::ARTIFACT_TYPE, oci_manifest["artifactType"]
      assert_equal FuzzSnapshotCorpus::OCI_EMPTY_MEDIA_TYPE, oci_manifest.dig("config", "mediaType")
      assert_equal 2, oci_manifest["layers"].size

      # Verify corpus.tar.gz layer decompresses cleanly to pure Ruby files
      corpus_layer = oci_manifest["layers"].find { |l| l["mediaType"] == FuzzSnapshotCorpus::CORPUS_LAYER_MEDIA_TYPE }
      c_sha = corpus_layer["digest"].delete_prefix("sha256:")
      c_bytes = File.binread(File.join(oci, "blobs", "sha256", c_sha))
      assert_equal c_sha, Digest::SHA256.hexdigest(c_bytes)

      extracted = {}
      Zlib::GzipReader.wrap(StringIO.new(c_bytes)) do |gz|
        Gem::Package::TarReader.new(gz) do |tar|
          tar.each { |entry| extracted[entry.full_name] = entry.read }
        end
      end
      assert_equal ["puts 1\n", "puts 2\n"], extracted.values.sort
      assert extracted.keys.all? { |k| k.match?(/\Acorpus\/[0-9a-f]{16}\z/) }
    end
  end

  def test_sqlite_corpus_snapshot_strips_headers_and_skips_crashes_and_quarantined
    Dir.mktmpdir("fuzz-sqlite-snap") do |dir|
      ws = File.join(dir, "ws")
      out = File.join(dir, "out")
      FileUtils.mkdir_p(File.join(ws, "build"))
      File.write(File.join(ws, "build", "topology.resolved.json"), JSON.generate({
        "name" => "cruby-diff-jit",
        "fuzzers" => { "fuzz.cruby.diff" => { "shape" => "cruby_exec" } },
        "workers" => [{ "id" => "zjit-0", "fuzzer" => "fuzz.cruby.diff", "sync_group" => "afl" }]
      }))

      db_path = File.join(ws, "corpus.db")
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
            created_at INTEGER NOT NULL DEFAULT 0,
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
            created_at INTEGER NOT NULL DEFAULT 0,
            cluster_id INTEGER REFERENCES clusters(id),
            triaged_at INTEGER,
            state TEXT NOT NULL DEFAULT 'new',
            exit_signal INTEGER
          );
        SQL
        [
          ["zjit-0", "\x00\x00\x03\x01x = 1\n".b, 0],
          ["zjit-0", "\x00\x00\x33\x01x = 1\n".b, 0],
          ["zjit-0", "\x00\x00\x03\x01y = 2\n".b, 0],
          ["zjit-0", "\x00\x00\x03\x01noisy = 3\n".b, 1]
        ].each do |worker, data, quarantined|
          h = SQLite3::Blob.new(Digest::SHA256.digest(data))
          db.execute("INSERT OR IGNORE INTO blobs VALUES (?, ?, ?)", [h, data.bytesize, SQLite3::Blob.new(data)])
          db.execute("INSERT INTO entries (sha256, worker, quarantined) VALUES (?, ?, ?)", [h, worker, quarantined])
        end

        crash_data = "\x00\x00\x03\x01boom\n".b
        ch = SQLite3::Blob.new(Digest::SHA256.digest(crash_data))
        db.execute("INSERT OR IGNORE INTO blobs VALUES (?, ?, ?)", [ch, crash_data.bytesize, SQLite3::Blob.new(crash_data)])
        db.execute("INSERT INTO crashes (sha256, worker, exit_signal) VALUES (?, ?, 11)", [ch, "zjit-0"])
      ensure
        db.close
      end

      res = FuzzSnapshotCorpus.export_snapshot(workspace: ws, out_dir: out)
      assert_equal 2, res[:manifest]["seed_count"]
      assert_equal 3, res[:manifest]["headers_stripped"]
      contents = Dir.glob(File.join(out, "corpus", "*")).map { |p| File.binread(p) }.sort
      assert_equal ["x = 1\n", "y = 2\n"], contents
    end
  end
end
