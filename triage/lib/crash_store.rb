# frozen_string_literal: true

require "digest"
require "fileutils"
require "json"
require "sqlite3"

module Triage
  # WAL-safe SQLite access layer for Phase 7 crash/cluster/build tracking in `corpus.db`.
  # Uses native Ruby `sqlite3` (`busy_timeout = 15_000`, WAL mode, foreign keys).
  module CrashStore
    BUSY_TIMEOUT_MS = 15_000

    class Error < StandardError; end

    module_function

    def with_db(db_path, readonly: false)
      db = if readonly
             SQLite3::Database.new(db_path.to_s, readonly: true, results_as_hash: true)
           else
             SQLite3::Database.new(db_path.to_s, results_as_hash: true)
           end
      db.busy_timeout = BUSY_TIMEOUT_MS
      db.execute("PRAGMA foreign_keys = ON")
      db.execute("PRAGMA journal_mode = WAL") unless readonly
      yield db
    rescue SQLite3::Exception => e
      raise Error, "CrashStore failed on #{db_path}: #{e.message}"
    ensure
      db&.close
    end

    def wrap_blob(val)
      val.nil? ? nil : SQLite3::Blob.new(val)
    end

    def register_build(db_path, binary_sha256:, fuzzer:, fuzzkit_commit: nil, target_versions: {})
      tv_json = target_versions.is_a?(String) ? target_versions : JSON.generate(target_versions || {})
      now_ts = Time.now.to_i
      with_db(db_path, readonly: false) do |db|
        db.transaction(:immediate) do
          db.execute(
            <<~SQL,
              INSERT OR IGNORE INTO builds
                  (binary_sha256, fuzzer, fuzzkit_commit, target_versions, created_at)
              VALUES (?, ?, ?, ?, ?)
            SQL
            [binary_sha256.to_s, fuzzer.to_s, fuzzkit_commit, tv_json, now_ts]
          )
        end
        row = db.get_first_row("SELECT id FROM builds WHERE binary_sha256 = ?", [binary_sha256.to_s])
        raise Error, "Failed to fetch registered build id for #{binary_sha256}" unless row

        row["id"].to_i
      end
    end

    def register_build_from_versions_json(db_path, bin_dir:, fuzzer:)
      fuzzer_str = fuzzer.to_s
      versions = nil
      %w[versions.json fuzz.versions.json].each do |name|
        cand = File.join(bin_dir, name)
        next unless File.file?(cand)

        parsed = JSON.parse(File.read(cand))
        if parsed.is_a?(Hash)
          versions = parsed
          break
        end
      rescue JSON::ParserError, SystemCallError
        next
      end

      binary_sha256 = nil
      fuzzkit_commit = nil
      target_versions = {}

      if versions
        bins = versions["binaries"]
        if bins.is_a?(Hash)
          info = bins[fuzzer_str] || bins[File.basename(fuzzer_str)]
          binary_sha256 = info["sha256"] if info.is_a?(Hash) && !info["sha256"].to_s.empty?
        end

        fuzz_repo = versions["fuzz_repo"]
        fuzzkit_commit = if fuzz_repo.is_a?(Hash)
                           fuzz_repo["commit"] || fuzz_repo["git_commit"]
                         else
                           versions["fuzzkit_commit"]
                         end

        %w[prism prism_b ruby_parse_y container].each do |k|
          target_versions[k] = versions[k] if versions[k]
        end
        sources = versions.dig("topology", "sources")
        target_versions["sources"] = sources if sources.is_a?(Hash) && !sources.empty?
      end

      if binary_sha256.nil? || binary_sha256.empty?
        bin_path = File.join(bin_dir, fuzzer_str)
        bin_path = File.join(bin_dir, File.basename(fuzzer_str)) unless File.file?(bin_path)
        raise Error, "Cannot determine binary_sha256 for fuzzer '#{fuzzer_str}' under #{bin_dir}" unless File.file?(bin_path)

        binary_sha256 = Digest::SHA256.file(bin_path).hexdigest
      end

      register_build(
        db_path,
        binary_sha256: binary_sha256,
        fuzzer: fuzzer_str,
        fuzzkit_commit: fuzzkit_commit,
        target_versions: target_versions
      )
    end

    def new_crash_count(db_path)
      return 0 unless db_path && File.file?(db_path)

      with_db(db_path, readonly: true) do |db|
        db.get_first_value("SELECT COUNT(*) FROM crashes WHERE state = 'new'").to_i
      end
    end

    def list_crashes(db_path, state: nil, fuzzer: nil, cluster_id: nil, limit: nil)
      return [] unless db_path && File.file?(db_path)

      with_db(db_path, readonly: true) do |db|
        clauses = []
        params = []
        unless state.nil?
          clauses << "c.state = ?"
          params << state
        end
        unless fuzzer.nil?
          clauses << "c.fuzzer = ?"
          params << fuzzer
        end
        unless cluster_id.nil?
          clauses << "c.cluster_id = ?"
          params << cluster_id.to_i
        end

        where_sql = clauses.empty? ? "" : "WHERE #{clauses.join(' AND ')}"
        limit_sql = ""
        if !limit.nil? && limit.to_i > 0
          limit_sql = "LIMIT ?"
          params << limit.to_i
        end

        sql = <<~SQL
          SELECT c.id,
                 lower(hex(c.sha256)) AS sha256_hex,
                 b.len AS len,
                 c.worker,
                 c.fuzzer,
                 c.sync_group,
                 c.found_build_id,
                 c.verified_build_id,
                 c.cluster_id,
                 c.state,
                 c.exit_signal,
                 c.created_at,
                 c.triaged_at
          FROM crashes c
          JOIN blobs b ON b.sha256 = c.sha256
          #{where_sql}
          ORDER BY c.id ASC
          #{limit_sql}
        SQL
        db.execute(sql, params)
      end
    end

    def list_clusters(db_path, status: nil)
      return [] unless db_path && File.file?(db_path)

      with_db(db_path, readonly: true) do |db|
        clauses = []
        params = []
        unless status.nil?
          clauses << "cl.status = ?"
          params << status
        end
        where_sql = clauses.empty? ? "" : "WHERE #{clauses.join(' AND ')}"

        sql = <<~SQL
          SELECT cl.id,
                 cl.signature,
                 cl.bucket,
                 cl.first_build_id,
                 cl.last_build_id,
                 cl.fixed_build_id,
                 cl.first_seen_at,
                 cl.last_seen_at,
                 cl.count,
                 CASE WHEN cl.smallest_sha256 IS NOT NULL THEN lower(hex(cl.smallest_sha256)) ELSE NULL END AS smallest_sha256_hex,
                 cl.smallest_len,
                 CASE WHEN cl.minimized_sha256 IS NOT NULL THEN lower(hex(cl.minimized_sha256)) ELSE NULL END AS minimized_sha256_hex,
                 cl.status,
                 cl.sample_output,
                 fb.binary_sha256 AS first_build_sha256,
                 fb.fuzzer AS first_build_fuzzer,
                 lb.binary_sha256 AS last_build_sha256,
                 xb.binary_sha256 AS fixed_build_sha256
          FROM clusters cl
          LEFT JOIN builds fb ON fb.id = cl.first_build_id
          LEFT JOIN builds lb ON lb.id = cl.last_build_id
          LEFT JOIN builds xb ON xb.id = cl.fixed_build_id
          #{where_sql}
          ORDER BY cl.count DESC, cl.id ASC
        SQL
        db.execute(sql, params)
      end
    end

    def materialize_blob(db_path, sha256_hex, dst_path)
      with_db(db_path, readonly: true) do |db|
        sha_blob = SQLite3::Blob.new([sha256_hex.to_s].pack("H*"))
        row = db.get_first_row("SELECT data FROM blobs WHERE sha256 = ?", [sha_blob])
        raise Error, "Blob not found for sha256=#{sha256_hex}" unless row

        dst = dst_path.to_s
        FileUtils.mkdir_p(File.dirname(File.expand_path(dst)))
        File.binwrite(dst, row["data"])
        dst
      end
    end

    def record_triage_result(db_path, crash_id:, signature:, verified_build_id:, bucket: nil, exit_signal: nil, sample_output: nil, state: "triaged")
      cid = crash_id.to_i
      sig = signature.to_s
      state_str = (state || "triaged").to_s
      ts = Time.now.to_i

      with_db(db_path, readonly: false) do |db|
        cluster_id = nil
        reopened = false
        new_count = nil
        new_smallest_len = nil
        new_status = nil

        db.transaction(:immediate) do
          crash = db.get_first_row(
            <<~SQL,
              SELECT c.id, c.sha256, b.len AS blob_len, c.cluster_id, c.state
              FROM crashes c
              JOIN blobs b ON b.sha256 = c.sha256
              WHERE c.id = ?
            SQL
            [cid]
          )
          raise Error, "Crash not found for id=#{cid}" unless crash

          crash_sha = wrap_blob(crash["sha256"])
          crash_len = crash["blob_len"].to_i
          prev_cluster_id = crash["cluster_id"]

          existing = db.get_first_row(
            <<~SQL,
              SELECT id, bucket, count, smallest_sha256, smallest_len, status, fixed_build_id, sample_output
              FROM clusters
              WHERE signature = ?
            SQL
            [sig]
          )

          if existing.nil?
            db.execute(
              <<~SQL,
                INSERT INTO clusters
                    (signature, bucket, first_build_id, last_build_id, fixed_build_id,
                     first_seen_at, last_seen_at, count, smallest_sha256, smallest_len,
                     status, sample_output)
                VALUES (?, ?, ?, ?, NULL, ?, ?, 1, ?, ?, 'open', ?)
              SQL
              [
                sig,
                bucket,
                verified_build_id,
                verified_build_id,
                ts,
                ts,
                crash_sha,
                crash_len,
                sample_output
              ]
            )
            cluster_id = db.last_insert_row_id.to_i
            new_count = 1
            new_smallest_len = crash_len
            new_status = "open"
          else
            cluster_id = existing["id"].to_i
            same_cluster = !prev_cluster_id.nil? && prev_cluster_id.to_i == cluster_id
            new_count = same_cluster ? existing["count"].to_i : existing["count"].to_i + 1

            if existing["smallest_len"].nil? || crash_len < existing["smallest_len"].to_i
              new_smallest_sha = crash_sha
              new_smallest_len = crash_len
            else
              new_smallest_sha = wrap_blob(existing["smallest_sha256"])
              new_smallest_len = existing["smallest_len"].to_i
            end

            if existing["status"] == "fixed"
              new_status = "open"
              new_fixed_build_id = nil
              reopened = true
            else
              new_status = existing["status"]
              new_fixed_build_id = existing["fixed_build_id"]
            end

            new_bucket = bucket.nil? ? existing["bucket"] : bucket
            new_sample = sample_output.nil? ? existing["sample_output"] : sample_output

            db.execute(
              <<~SQL,
                UPDATE clusters
                SET bucket = ?,
                    last_build_id = ?,
                    fixed_build_id = ?,
                    last_seen_at = ?,
                    count = ?,
                    smallest_sha256 = ?,
                    smallest_len = ?,
                    status = ?,
                    sample_output = ?
                WHERE id = ?
              SQL
              [
                new_bucket,
                verified_build_id,
                new_fixed_build_id,
                ts,
                new_count,
                new_smallest_sha,
                new_smallest_len,
                new_status,
                new_sample,
                cluster_id
              ]
            )
          end

          if !prev_cluster_id.nil? && prev_cluster_id.to_i != cluster_id
            db.execute(
              "UPDATE clusters SET count = CASE WHEN count > 0 THEN count - 1 ELSE 0 END WHERE id = ?",
              [prev_cluster_id.to_i]
            )
          end

          db.execute(
            <<~SQL,
              UPDATE crashes
              SET cluster_id = ?,
                  verified_build_id = ?,
                  triaged_at = ?,
                  state = ?,
                  exit_signal = ?
              WHERE id = ?
            SQL
            [cluster_id, verified_build_id, ts, state_str, exit_signal, cid]
          )
        end

        {
          "crash_id" => cid,
          "cluster_id" => cluster_id,
          "signature" => sig,
          "state" => state_str,
          "reopened" => reopened,
          "count" => new_count,
          "smallest_len" => new_smallest_len,
          "status" => new_status
        }
      end
    end

    def mark_crash_non_repro(db_path, crash_id:, verified_build_id:)
      cid = crash_id.to_i
      ts = Time.now.to_i
      with_db(db_path, readonly: false) do |db|
        db.transaction(:immediate) do
          db.execute(
            <<~SQL,
              UPDATE crashes
              SET state = 'non_repro',
                  verified_build_id = ?,
                  triaged_at = ?
              WHERE id = ?
            SQL
            [verified_build_id, ts, cid]
          )
          raise Error, "Crash not found for id=#{cid}" if db.changes == 0
        end
        {
          "crash_id" => cid,
          "state" => "non_repro",
          "verified_build_id" => verified_build_id
        }
      end
    end

    def promote_fixed_crash!(db_path, crash_id:, verified_build_id:)
      cid = crash_id.to_i
      ts = Time.now.to_i
      with_db(db_path, readonly: false) do |db|
        cluster_id = nil
        promoted_to_entries = false
        cluster_fixed = false

        db.transaction(:immediate) do
          crash = db.get_first_row(
            <<~SQL,
              SELECT id, sha256, worker, fuzzer, sync_group, cluster_id
              FROM crashes
              WHERE id = ?
            SQL
            [cid]
          )
          raise Error, "Crash not found for id=#{cid}" unless crash

          crash_sha = wrap_blob(crash["sha256"])

          db.execute(
            <<~SQL,
              UPDATE crashes
              SET state = 'promoted',
                  verified_build_id = ?,
                  triaged_at = ?
              WHERE id = ?
            SQL
            [verified_build_id, ts, cid]
          )

          exists = db.get_first_row(
            "SELECT 1 FROM entries WHERE sha256 = ? AND build_id IS ? LIMIT 1",
            [crash_sha, verified_build_id]
          )
          if exists.nil?
            db.execute(
              <<~SQL,
                INSERT INTO entries
                    (sha256, worker, fuzzer, build_id, sync_group, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
              SQL
              [
                crash_sha,
                crash["worker"],
                crash["fuzzer"],
                verified_build_id,
                crash["sync_group"],
                ts
              ]
            )
            promoted_to_entries = true
          end

          cluster_id = crash["cluster_id"]
          unless cluster_id.nil?
            rem = db.get_first_value(
              <<~SQL,
                SELECT COUNT(*)
                FROM crashes
                WHERE cluster_id = ?
                  AND state NOT IN ('fixed', 'promoted', 'non_repro')
              SQL
              [cluster_id.to_i]
            ).to_i
            if rem == 0
              db.execute(
                <<~SQL,
                  UPDATE clusters
                  SET status = 'fixed',
                      fixed_build_id = ?
                  WHERE id = ?
                SQL
                [verified_build_id, cluster_id.to_i]
              )
              cluster_fixed = true
            end
          end
        end

        {
          "crash_id" => cid,
          "cluster_id" => cluster_id.nil? ? nil : cluster_id.to_i,
          "state" => "promoted",
          "verified_build_id" => verified_build_id,
          "promoted_to_entries" => promoted_to_entries,
          "cluster_fixed" => cluster_fixed
        }
      end
    end
  end
end
