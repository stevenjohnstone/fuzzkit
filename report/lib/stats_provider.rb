# frozen_string_literal: true

require "json"
require "open3"
require_relative "helpers"

module RubyFuzzerReport
  # SQLite-backed statistics provider for LibAFL (`corpus.db` SQLite WAL:
  # `worker_stats`, `stats_history`, `blobs`, `entries`, `crashes`, `clusters`, `builds`).
  #
  # Returns the normalized fleet hash consumed by `bin/monitor.rb`,
  # `report/report.rb`, `runtime/status.rb`, and `bin/log_run.rb`, with
  # `:engine => :libafl` and `:libafl_meta`.
  module StatsProvider
    module_function

    def corpus_db_for(afl_dir)
      return nil if afl_dir.nil? || afl_dir.to_s.empty?

      expanded = File.expand_path(afl_dir)
      [
        File.join(expanded, "corpus.db"),
        File.join(File.dirname(expanded), "corpus.db")
      ].find { |p| File.file?(p) }
    end

    def engine_for(_afl_dir = nil)
      :libafl
    end

    def for(_fuzz_dir = nil, **_opts)
      SqliteProvider
    end

    def provider_for(afl_dir = nil)
      self.for(afl_dir)
    end

    def load(afl_dir, topo_ctx: nil)
      self.for(afl_dir).load(afl_dir, topo_ctx: topo_ctx)
    end

    def clusters_summary(fuzz_dir)
      self.for(fuzz_dir).clusters_summary(fuzz_dir)
    end

    module SqliteProvider
      SQLITE_QUERY_PY = <<~PY
        import json, os, sqlite3, sys
        db_path = sys.argv[1]
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row

        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        workers = []
        if "worker_stats" in tables:
            cols = {r[1] for r in conn.execute("PRAGMA table_info(worker_stats)")}
            has_st = "start_time" in cols
            has_ms = "map_size" in cols
            has_rss = "rss_kb" in cols
            for r in conn.execute("SELECT * FROM worker_stats ORDER BY worker ASC"):
                workers.append({
                    "worker": r["worker"],
                    "start_time": int(r["start_time"]) if has_st and r["start_time"] is not None else 0,
                    "map_size": int(r["map_size"]) if has_ms and r["map_size"] is not None else 0,
                    "execs": int(r["execs"] or 0),
                    "execs_per_sec": float(r["execs_per_sec"] or 0.0),
                    "corpus_count": int(r["corpus_count"] or 0),
                    "edges": int(r["edges"] or 0),
                    "crashes": int(r["crashes"] or 0),
                    "timeouts": int(r["timeouts"] or 0),
                    "stability": float(r["stability"]) if r["stability"] is not None else None,
                    "rss_kb": int(r["rss_kb"]) if has_rss and r["rss_kb"] is not None else 0,
                    "updated_at": int(r["updated_at"] or 0),
                })

        history = {}
        if "stats_history" in tables:
            for r in conn.execute(
                "SELECT ts, worker, execs, execs_per_sec, corpus_count, edges, crashes, timeouts "
                "FROM stats_history ORDER BY worker ASC, ts ASC"
            ):
                history.setdefault(r["worker"], []).append({
                    "ts": int(r["ts"] or 0),
                    "execs": int(r["execs"] or 0),
                    "execs_per_sec": float(r["execs_per_sec"] or 0.0),
                    "corpus_count": int(r["corpus_count"] or 0),
                    "edges": int(r["edges"] or 0),
                    "crashes": int(r["crashes"] or 0),
                    "timeouts": int(r["timeouts"] or 0),
                })

        unique_blobs = 0
        total_entries = 0
        arm_counts = {}
        if "blobs" in tables:
            unique_blobs = int(conn.execute("SELECT COUNT(*) FROM blobs").fetchone()[0])
        if "entries" in tables:
            total_entries = int(conn.execute("SELECT COUNT(*) FROM entries").fetchone()[0])
            for arm, cnt in conn.execute(
                "SELECT arm, COUNT(*) FROM entries WHERE arm IS NOT NULL GROUP BY arm ORDER BY arm ASC"
            ):
                arm_counts[str(arm)] = int(cnt)

        db_bytes = 0
        for suffix in ("", "-wal", "-shm"):
            p = db_path + suffix
            if os.path.isfile(p):
                db_bytes += os.path.getsize(p)

        conn.close()
        print(json.dumps({
            "workers": workers,
            "history": history,
            "unique_blobs": unique_blobs,
            "total_entries": total_entries,
            "arm_counts": arm_counts,
            "db_bytes": db_bytes,
        }))
      PY

      SQLITE_CLUSTERS_PY = <<~PY
        import json, sqlite3, sys
        db_path = sys.argv[1]
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row

        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "clusters" not in tables:
            conn.close()
            print("[]")
            sys.exit(0)

        def to_hex(val):
            if val is None:
                return None
            if isinstance(val, (bytes, bytearray, memoryview)):
                return bytes(val).hex()
            return str(val)

        rows = []
        for r in conn.execute(
            """
            SELECT id, signature, bucket, first_build_id, last_build_id, fixed_build_id,
                   first_seen_at, last_seen_at, count, smallest_sha256, smallest_len,
                   minimized_sha256, status, sample_output
            FROM clusters
            ORDER BY CASE WHEN status = 'open' THEN 0 ELSE 1 END, count DESC, id ASC
            """
        ):
            rows.append({
                "id": int(r["id"]),
                "signature": r["signature"] or "",
                "bucket": r["bucket"],
                "first_build_id": int(r["first_build_id"]) if r["first_build_id"] is not None else None,
                "last_build_id": int(r["last_build_id"]) if r["last_build_id"] is not None else None,
                "fixed_build_id": int(r["fixed_build_id"]) if r["fixed_build_id"] is not None else None,
                "first_seen_at": int(r["first_seen_at"] or 0),
                "last_seen_at": int(r["last_seen_at"] or 0),
                "count": int(r["count"] or 0),
                "smallest_sha256": to_hex(r["smallest_sha256"]),
                "smallest_len": int(r["smallest_len"]) if r["smallest_len"] is not None else None,
                "minimized_sha256": to_hex(r["minimized_sha256"]),
                "status": r["status"] or "open",
                "sample_output": r["sample_output"],
            })

        conn.close()
        print(json.dumps(rows))
      PY

      module_function

      def query_db(db_path)
        out, err, st = Open3.capture3("python3", "-c", SQLITE_QUERY_PY, db_path)
        raise StatsIngest::InputError, "Failed to query LibAFL corpus.db (#{db_path}): #{err.strip}" unless st.success?

        JSON.parse(out)
      end

      def clusters_summary(fuzz_dir)
        db_path = StatsProvider.corpus_db_for(fuzz_dir)
        return [] unless db_path

        out, err, st = Open3.capture3("python3", "-c", SQLITE_CLUSTERS_PY, db_path)
        raise StatsIngest::InputError, "Failed to query clusters from corpus.db (#{db_path}): #{err.strip}" unless st.success?

        JSON.parse(out).map do |r|
          {
            id: r["id"].to_i,
            signature: r["signature"].to_s,
            bucket: r["bucket"],
            first_build_id: r["first_build_id"]&.to_i,
            last_build_id: r["last_build_id"]&.to_i,
            fixed_build_id: r["fixed_build_id"]&.to_i,
            first_seen_at: r["first_seen_at"].to_i,
            last_seen_at: r["last_seen_at"].to_i,
            count: r["count"].to_i,
            smallest_sha256: r["smallest_sha256"],
            smallest_len: r["smallest_len"]&.to_i,
            minimized_sha256: r["minimized_sha256"],
            status: r["status"].to_s,
            sample_output: r["sample_output"]
          }
        end
      end

      def empty_fleet(db_path: nil, unique_blobs: 0, total_entries: 0, db_bytes: 0, arm_counts: {})
        {
          engine: :libafl,
          libafl_meta: {
            db_path: db_path,
            unique_blobs: unique_blobs,
            total_entries: total_entries,
            db_bytes: db_bytes,
            arm_counts: arm_counts
          },
          fuzzers: [],
          afl_fuzzers: [],
          main_fuzzer: nil,
          main_name: nil,
          group_masters: [],
          color_by_name: {},
          worker_by_name: {},
          peer_sync_by_name: {},
          sync_rows: [],
          peer_import_stats: {},
          fleet_execs: 0,
          fleet_speed: 0.0,
          fleet_crashes: 0,
          fleet_hangs: 0,
          fleet_max_corpus: 0,
          fleet_max_runtime: 0
        }
      end

      def load(afl_dir, topo_ctx: nil)
        db_path = StatsProvider.corpus_db_for(afl_dir)
        return empty_fleet unless db_path

        payload = query_db(db_path)
        raw_workers = payload["workers"] || []
        if raw_workers.empty?
          return empty_fleet(
            db_path: db_path,
            unique_blobs: payload["unique_blobs"].to_i,
            total_entries: payload["total_entries"].to_i,
            db_bytes: payload["db_bytes"].to_i,
            arm_counts: payload["arm_counts"] || {}
          )
        end

        history_by_worker = payload["history"] || {}
        topo_colors = (topo_ctx && topo_ctx[:colors]) || {}
        expanded_afl = File.expand_path(afl_dir)

        fuzzers = raw_workers.each_with_index.map do |w, idx|
          name = w["worker"].to_s
          start_t = w["start_time"].to_i
          updated_t = w["updated_at"].to_i
          run_time = start_t.positive? && updated_t >= start_t ? (updated_t - start_t) : 0
          map_size = w["map_size"].to_i
          edges = w["edges"].to_i
          bitmap_cvg = map_size.positive? ? ((edges.to_f / map_size) * 100.0) : 0.0
          stab_num = w["stability"]
          stability_str = stab_num.nil? ? "n/a" : format("%.2f%%", stab_num.to_f)

          hist_rows = history_by_worker[name] || []
          base_ts = start_t.positive? ? start_t : (hist_rows.first ? hist_rows.first["ts"].to_i : updated_t)
          samples = hist_rows.map do |h|
            rel = [h["ts"].to_i - base_ts, 0].max
            cov_pct = map_size.positive? ? ((h["edges"].to_f / map_size) * 100.0) : 0.0
            {
              relative_time: rel,
              cycles_done: 0,
              cur_item: 0,
              corpus_count: h["corpus_count"].to_i,
              pending_total: 0,
              pending_favs: 0,
              map_size: cov_pct,
              saved_crashes: h["crashes"].to_i,
              saved_hangs: 0,
              total_tmout: h["timeouts"].to_i,
              max_depth: 1,
              execs_per_sec: h["execs_per_sec"].to_f,
              total_execs: h["execs"].to_i,
              edges_found: h["edges"].to_i,
              total_crashes: h["crashes"].to_i,
              synced_count: 0,
              local_count: h["corpus_count"].to_i,
              seed_count: 0
            }
          end

          sched = StatsIngest.topology_worker_schedule(name, topo_ctx: topo_ctx) || "fast"
          stats_hash = {
            "start_time" => start_t.to_s,
            "last_update" => updated_t.to_s,
            "run_time" => run_time.to_s,
            "execs_done" => w["execs"].to_i.to_s,
            "execs_per_sec" => format("%.2f", w["execs_per_sec"].to_f),
            "corpus_count" => w["corpus_count"].to_i.to_s,
            "corpus_found" => w["corpus_count"].to_i.to_s,
            "corpus_imported" => "0",
            "edges_found" => edges.to_s,
            "total_edges" => map_size.to_s,
            "bitmap_cvg" => format("%.2f%%", bitmap_cvg),
            "saved_crashes" => w["crashes"].to_i.to_s,
            "saved_hangs" => "0",
            "total_tmout" => w["timeouts"].to_i.to_s,
            "stability" => stability_str,
            "peak_rss_mb" => (w["rss_kb"].to_i / 1024.0).round(1).to_s,
            "afl_version" => "libafl-0.15",
            "afl_banner" => name
          }

          {
            name: name,
            dir: File.join(expanded_afl, name),
            role: :fuzzer,
            color: topo_colors[name] || Helpers::PALETTE[idx % Helpers::PALETTE.size],
            sched: sched,
            banner: name,
            stats: stats_hash,
            origins: { prefix_sync: [0], prefix_local: [0], prefix_seed: [0], by_source: {}, max_src_by_source: {} },
            synced_cursors: {},
            samples: samples,
            sample_count: samples.size,
            edges_found: edges,
            total_edges: map_size,
            bitmap_cvg: bitmap_cvg,
            execs_done: w["execs"].to_i,
            execs_per_sec: w["execs_per_sec"].to_f,
            corpus_count: w["corpus_count"].to_i,
            corpus_found: w["corpus_count"].to_i,
            corpus_imported: 0,
            pending_total: 0,
            pending_favs: 0,
            saved_crashes: w["crashes"].to_i,
            saved_hangs: 0,
            total_tmout: w["timeouts"].to_i,
            cycles_done: 0,
            max_depth: 1,
            run_time: run_time,
            stability: stability_str
          }
        end

        color_by_name = fuzzers.to_h { |f| [f[:name], f[:color]] }
        main_fuzzer = fuzzers.first

        {
          engine: :libafl,
          libafl_meta: {
            db_path: db_path,
            unique_blobs: payload["unique_blobs"].to_i,
            total_entries: payload["total_entries"].to_i,
            db_bytes: payload["db_bytes"].to_i,
            arm_counts: payload["arm_counts"] || {}
          },
          fuzzers: fuzzers,
          afl_fuzzers: fuzzers,
          main_fuzzer: main_fuzzer,
          main_name: main_fuzzer[:name],
          group_masters: [main_fuzzer[:name]],
          color_by_name: color_by_name,
          worker_by_name: fuzzers.each_with_object({}) { |f, h| h[f[:name]] = f },
          peer_sync_by_name: {},
          sync_rows: [],
          peer_import_stats: {},
          fleet_execs: fuzzers.sum { |f| f[:execs_done] },
          fleet_speed: fuzzers.sum { |f| f[:execs_per_sec] },
          fleet_crashes: fuzzers.sum { |f| f[:saved_crashes] },
          fleet_hangs: fuzzers.sum { |f| f[:saved_hangs] },
          fleet_max_corpus: fuzzers.map { |f| f[:corpus_count] }.max || 0,
          fleet_max_runtime: fuzzers.map { |f| f[:run_time] }.max || 0
        }
      end
    end

    LibAflProvider = SqliteProvider
  end
end
