# frozen_string_literal: true

require "digest"
require "fileutils"
require "json"
require "open3"

module Triage
  # WAL-safe SQLite access layer for Phase 7 crash/cluster/build tracking in `corpus.db`.
  # Uses `python3 -c` with stdlib `sqlite3` (`timeout=15.0`, WAL mode, foreign keys)
  # to avoid requiring native Ruby sqlite3 gems inside containers or host environments.
  module CrashStore
    SQLITE_TIMEOUT_SEC = 15.0

    SQLITE_OP_PY = <<~PY
      import json
      import os
      import sqlite3
      import sys
      import time

      db_path = sys.argv[1]
      op = sys.argv[2]
      payload = json.load(sys.stdin)

      def connect(read_only=False):
          if read_only:
              conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=15.0)
          else:
              conn = sqlite3.connect(db_path, timeout=15.0)
          conn.row_factory = sqlite3.Row
          conn.execute("PRAGMA busy_timeout = 15000")
          conn.execute("PRAGMA foreign_keys = ON")
          if not read_only:
              conn.execute("PRAGMA journal_mode = WAL")
          return conn

      def now_ts():
          return int(time.time())

      if op == "register_build":
          conn = connect(read_only=False)
          try:
              with conn:
                  conn.execute(
                      """
                      INSERT OR IGNORE INTO builds
                          (binary_sha256, fuzzer, fuzzkit_commit, target_versions, created_at)
                      VALUES (?, ?, ?, ?, ?)
                      """,
                      (
                          payload["binary_sha256"],
                          payload["fuzzer"],
                          payload.get("fuzzkit_commit"),
                          payload["target_versions"],
                          int(payload.get("created_at") or now_ts()),
                      ),
                  )
              row = conn.execute(
                  "SELECT id FROM builds WHERE binary_sha256 = ?",
                  (payload["binary_sha256"],),
              ).fetchone()
              print(json.dumps({"id": int(row["id"])}))
          finally:
              conn.close()

      elif op == "new_crash_count":
          if not os.path.isfile(db_path):
              print(json.dumps({"count": 0}))
              sys.exit(0)
          conn = connect(read_only=True)
          try:
              row = conn.execute("SELECT COUNT(*) AS cnt FROM crashes WHERE state = 'new'").fetchone()
              print(json.dumps({"count": int(row["cnt"] or 0)}))
          finally:
              conn.close()

      elif op == "list_crashes":
          if not os.path.isfile(db_path):
              print("[]")
              sys.exit(0)
          conn = connect(read_only=True)
          try:
              clauses = []
              params = []
              if payload.get("state") is not None:
                  clauses.append("c.state = ?")
                  params.append(payload["state"])
              if payload.get("fuzzer") is not None:
                  clauses.append("c.fuzzer = ?")
                  params.append(payload["fuzzer"])
              if payload.get("cluster_id") is not None:
                  clauses.append("c.cluster_id = ?")
                  params.append(int(payload["cluster_id"]))

              where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
              limit_sql = ""
              if payload.get("limit") is not None and int(payload["limit"]) > 0:
                  limit_sql = "LIMIT ?"
                  params.append(int(payload["limit"]))

              sql = f"""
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
                  {where_sql}
                  ORDER BY c.id ASC
                  {limit_sql}
              """
              rows = [dict(r) for r in conn.execute(sql, params)]
              print(json.dumps(rows))
          finally:
              conn.close()

      elif op == "list_clusters":
          if not os.path.isfile(db_path):
              print("[]")
              sys.exit(0)
          conn = connect(read_only=True)
          try:
              clauses = []
              params = []
              if payload.get("status") is not None:
                  clauses.append("cl.status = ?")
                  params.append(payload["status"])
              where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""

              sql = f"""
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
                  {where_sql}
                  ORDER BY cl.count DESC, cl.id ASC
              """
              rows = [dict(r) for r in conn.execute(sql, params)]
              print(json.dumps(rows))
          finally:
              conn.close()

      elif op == "materialize_blob":
          conn = connect(read_only=True)
          try:
              sha_bytes = bytes.fromhex(payload["sha256_hex"])
              row = conn.execute("SELECT data FROM blobs WHERE sha256 = ?", (sha_bytes,)).fetchone()
              if row is None:
                  sys.stderr.write(f"Blob not found for sha256={payload['sha256_hex']}\\n")
                  sys.exit(2)
              dst = payload["dst_path"]
              parent = os.path.dirname(os.path.abspath(dst))
              if parent:
                  os.makedirs(parent, exist_ok=True)
              with open(dst, "wb") as f:
                  f.write(row["data"])
              print(json.dumps({"path": dst, "len": len(row["data"])}))
          finally:
              conn.close()

      elif op == "record_triage_result":
          conn = connect(read_only=False)
          try:
              crash_id = int(payload["crash_id"])
              signature = payload["signature"]
              verified_build_id = payload.get("verified_build_id")
              bucket = payload.get("bucket")
              exit_signal = payload.get("exit_signal")
              sample_output = payload.get("sample_output")
              state = payload.get("state") or "triaged"
              ts = int(payload.get("ts") or now_ts())

              with conn:
                  crash = conn.execute(
                      """
                      SELECT c.id, c.sha256, b.len AS blob_len, c.cluster_id, c.state
                      FROM crashes c
                      JOIN blobs b ON b.sha256 = c.sha256
                      WHERE c.id = ?
                      """,
                      (crash_id,),
                  ).fetchone()
                  if crash is None:
                      sys.stderr.write(f"Crash not found for id={crash_id}\\n")
                      sys.exit(2)

                  crash_sha = crash["sha256"]
                  crash_len = int(crash["blob_len"])
                  prev_cluster_id = crash["cluster_id"]

                  existing = conn.execute(
                      """
                      SELECT id, bucket, count, smallest_sha256, smallest_len, status, fixed_build_id, sample_output
                      FROM clusters
                      WHERE signature = ?
                      """,
                      (signature,),
                  ).fetchone()

                  reopened = False
                  if existing is None:
                      cur = conn.execute(
                          """
                          INSERT INTO clusters
                              (signature, bucket, first_build_id, last_build_id, fixed_build_id,
                               first_seen_at, last_seen_at, count, smallest_sha256, smallest_len,
                               status, sample_output)
                          VALUES (?, ?, ?, ?, NULL, ?, ?, 1, ?, ?, 'open', ?)
                          """,
                          (
                              signature,
                              bucket,
                              verified_build_id,
                              verified_build_id,
                              ts,
                              ts,
                              crash_sha,
                              crash_len,
                              sample_output,
                          ),
                      )
                      cluster_id = int(cur.lastrowid)
                      new_count = 1
                      new_smallest_len = crash_len
                      new_status = "open"
                  else:
                      cluster_id = int(existing["id"])
                      same_cluster = (prev_cluster_id is not None and int(prev_cluster_id) == cluster_id)
                      new_count = int(existing["count"]) if same_cluster else int(existing["count"]) + 1

                      if existing["smallest_len"] is None or crash_len < int(existing["smallest_len"]):
                          new_smallest_sha = crash_sha
                          new_smallest_len = crash_len
                      else:
                          new_smallest_sha = existing["smallest_sha256"]
                          new_smallest_len = int(existing["smallest_len"])

                      if existing["status"] == "fixed":
                          new_status = "open"
                          new_fixed_build_id = None
                          reopened = True
                      else:
                          new_status = existing["status"]
                          new_fixed_build_id = existing["fixed_build_id"]

                      new_bucket = bucket if bucket is not None else existing["bucket"]
                      new_sample = sample_output if sample_output is not None else existing["sample_output"]

                      conn.execute(
                          """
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
                          """,
                          (
                              new_bucket,
                              verified_build_id,
                              new_fixed_build_id,
                              ts,
                              new_count,
                              new_smallest_sha,
                              new_smallest_len,
                              new_status,
                              new_sample,
                              cluster_id,
                          ),
                      )

                  if prev_cluster_id is not None and int(prev_cluster_id) != cluster_id:
                      conn.execute(
                          "UPDATE clusters SET count = CASE WHEN count > 0 THEN count - 1 ELSE 0 END WHERE id = ?",
                          (int(prev_cluster_id),),
                      )

                  conn.execute(
                      """
                      UPDATE crashes
                      SET cluster_id = ?,
                          verified_build_id = ?,
                          triaged_at = ?,
                          state = ?,
                          exit_signal = ?
                      WHERE id = ?
                      """,
                      (cluster_id, verified_build_id, ts, state, exit_signal, crash_id),
                  )

              print(json.dumps({
                  "crash_id": crash_id,
                  "cluster_id": cluster_id,
                  "signature": signature,
                  "state": state,
                  "reopened": reopened,
                  "count": new_count,
                  "smallest_len": new_smallest_len,
                  "status": new_status,
              }))
          finally:
              conn.close()

      elif op == "mark_crash_non_repro":
          conn = connect(read_only=False)
          try:
              crash_id = int(payload["crash_id"])
              verified_build_id = payload.get("verified_build_id")
              ts = int(payload.get("ts") or now_ts())
              with conn:
                  cur = conn.execute(
                      """
                      UPDATE crashes
                      SET state = 'non_repro',
                          verified_build_id = ?,
                          triaged_at = ?
                      WHERE id = ?
                      """,
                      (verified_build_id, ts, crash_id),
                  )
                  if cur.rowcount == 0:
                      sys.stderr.write(f"Crash not found for id={crash_id}\\n")
                      sys.exit(2)
              print(json.dumps({
                  "crash_id": crash_id,
                  "state": "non_repro",
                  "verified_build_id": verified_build_id,
              }))
          finally:
              conn.close()

      elif op == "promote_fixed_crash":
          conn = connect(read_only=False)
          try:
              crash_id = int(payload["crash_id"])
              verified_build_id = payload.get("verified_build_id")
              ts = int(payload.get("ts") or now_ts())
              with conn:
                  crash = conn.execute(
                      """
                      SELECT id, sha256, worker, fuzzer, sync_group, cluster_id
                      FROM crashes
                      WHERE id = ?
                      """,
                      (crash_id,),
                  ).fetchone()
                  if crash is None:
                      sys.stderr.write(f"Crash not found for id={crash_id}\\n")
                      sys.exit(2)

                  conn.execute(
                      """
                      UPDATE crashes
                      SET state = 'promoted',
                          verified_build_id = ?,
                          triaged_at = ?
                      WHERE id = ?
                      """,
                      (verified_build_id, ts, crash_id),
                  )

                  exists = conn.execute(
                      "SELECT 1 FROM entries WHERE sha256 = ? AND build_id IS ? LIMIT 1",
                      (crash["sha256"], verified_build_id),
                  ).fetchone()
                  promoted_to_entries = False
                  if exists is None:
                      conn.execute(
                          """
                          INSERT INTO entries
                              (sha256, worker, fuzzer, build_id, sync_group, created_at)
                          VALUES (?, ?, ?, ?, ?, ?)
                          """,
                          (
                              crash["sha256"],
                              crash["worker"],
                              crash["fuzzer"],
                              verified_build_id,
                              crash["sync_group"],
                              ts,
                          ),
                      )
                      promoted_to_entries = True

                  cluster_id = crash["cluster_id"]
                  cluster_fixed = False
                  if cluster_id is not None:
                      rem = conn.execute(
                          """
                          SELECT COUNT(*) AS cnt
                          FROM crashes
                          WHERE cluster_id = ?
                            AND state NOT IN ('fixed', 'promoted', 'non_repro')
                          """,
                          (int(cluster_id),),
                      ).fetchone()
                      if int(rem["cnt"] or 0) == 0:
                          conn.execute(
                              """
                              UPDATE clusters
                              SET status = 'fixed',
                                  fixed_build_id = ?
                              WHERE id = ?
                              """,
                              (verified_build_id, int(cluster_id)),
                          )
                          cluster_fixed = True

              print(json.dumps({
                  "crash_id": crash_id,
                  "cluster_id": int(cluster_id) if cluster_id is not None else None,
                  "state": "promoted",
                  "verified_build_id": verified_build_id,
                  "promoted_to_entries": promoted_to_entries,
                  "cluster_fixed": cluster_fixed,
              }))
          finally:
              conn.close()

      else:
          sys.stderr.write(f"Unknown CrashStore op: {op}\\n")
          sys.exit(1)
    PY

    class Error < StandardError; end

    module_function

    def run_op(db_path, op, payload = {})
      out, err, status = Open3.capture3(
        "python3", "-c", SQLITE_OP_PY,
        db_path.to_s, op.to_s,
        stdin_data: JSON.generate(payload)
      )
      raise Error, "CrashStore.#{op} failed on #{db_path}: #{err.strip}" unless status.success?

      JSON.parse(out)
    end

    def register_build(db_path, binary_sha256:, fuzzer:, fuzzkit_commit: nil, target_versions: {})
      tv_json = target_versions.is_a?(String) ? target_versions : JSON.generate(target_versions || {})
      res = run_op(db_path, "register_build", {
        "binary_sha256" => binary_sha256.to_s,
        "fuzzer" => fuzzer.to_s,
        "fuzzkit_commit" => fuzzkit_commit,
        "target_versions" => tv_json
      })
      res.fetch("id").to_i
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

      run_op(db_path, "new_crash_count").fetch("count").to_i
    end

    def list_crashes(db_path, state: nil, fuzzer: nil, cluster_id: nil, limit: nil)
      return [] unless db_path && File.file?(db_path)

      run_op(db_path, "list_crashes", {
        "state" => state,
        "fuzzer" => fuzzer,
        "cluster_id" => cluster_id,
        "limit" => limit
      })
    end

    def list_clusters(db_path, status: nil)
      return [] unless db_path && File.file?(db_path)

      run_op(db_path, "list_clusters", { "status" => status })
    end

    def materialize_blob(db_path, sha256_hex, dst_path)
      res = run_op(db_path, "materialize_blob", {
        "sha256_hex" => sha256_hex.to_s,
        "dst_path" => dst_path.to_s
      })
      res.fetch("path")
    end

    def record_triage_result(db_path, crash_id:, signature:, verified_build_id:, bucket: nil, exit_signal: nil, sample_output: nil, state: "triaged")
      run_op(db_path, "record_triage_result", {
        "crash_id" => crash_id.to_i,
        "signature" => signature.to_s,
        "verified_build_id" => verified_build_id,
        "bucket" => bucket,
        "exit_signal" => exit_signal,
        "sample_output" => sample_output,
        "state" => state.to_s
      })
    end

    def mark_crash_non_repro(db_path, crash_id:, verified_build_id:)
      run_op(db_path, "mark_crash_non_repro", {
        "crash_id" => crash_id.to_i,
        "verified_build_id" => verified_build_id
      })
    end

    def promote_fixed_crash!(db_path, crash_id:, verified_build_id:)
      run_op(db_path, "promote_fixed_crash", {
        "crash_id" => crash_id.to_i,
        "verified_build_id" => verified_build_id
      })
    end
  end
end
