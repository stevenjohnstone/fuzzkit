# frozen_string_literal: true

require "digest"
require "fileutils"
require "json"
require "shellwords"

module RubyFuzz
  module Coverage
    module Collector
      def self.run(work_dir:, pairs_meta_path:, live_seeds_dir:, recollect_pair_id: nil)
        repo_root = ENV.fetch("REPO_ROOT", Dir.pwd)
        ws_dir = ENV.fetch("WS_DIR", "tmp/fuzz")
        build_root = ENV.fetch("BUILD_ROOT", File.join(ws_dir, "build"))
        cache_root = ENV.fetch("CACHE_ROOT", File.join(ws_dir, ".coverage-cache"))
        ws_afl = ENV.fetch("WORKSPACE_AFL_DIR", File.join(ws_dir, "afl"))
        ws_corpus = ENV.fetch("WORKSPACE_CORPUS_DIR", File.join(ws_dir, "corpus"))
        no_cache = ENV["COVERAGE_NO_CACHE"] == "1"
        is_final = ENV["COVERAGE_FINAL"] == "1"
        is_live = ENV["COVERAGE_LIVE"] == "1"
        now_fs_ns = ENV.fetch("NOW_FS_NS").to_i
        clang_ver_line = ENV.fetch("CLANG_VER_LINE", "")
        llvm_cov_bin_path = ENV.fetch("LLVM_COV_BIN_PATH", "")

        # Settle margin of 50ms when fuzzers are actively writing so no concurrently
        # created file within the current kernel coarse tick falls behind cutoff_ns.
        live_margin_ns = 50_000_000
        base_cutoff_ns = if is_final || no_cache
                           nil
                         elsif is_live
                           now_fs_ns - live_margin_ns
                         else
                           now_fs_ns
                         end

        topo_rb = File.join(repo_root, "runtime", "topology.rb")
        require topo_rb if File.file?(topo_rb)
        topo = defined?(RubyFuzzer::Topology) ? RubyFuzzer::Topology.discover(start_dir: repo_root, afl_dir: ws_afl) : nil

        user_flags = Shellwords.split(ENV.fetch("FUZZ_FLAGS", ""))
        default_defines = if topo && defined?(RubyFuzzer::Topology)
                            RubyFuzzer::Topology.default_coverage_define_flags(topo)
                          else
                            %w[-DPRISM_EXCLUDE_JSON -DPRISM_EXCLUDE_PRETTYPRINT -DPM_INTEGER_DIVIDE_THRESHOLD=8 -DPRISM_DEPTH_MAXIMUM=128 -DFUZZ_MAX_INPUT_SIZE=1024 -DFUZZ_MAX_ALLOCATED=128 -DFUZZ_HARD_RSS_LIMIT=2048]
                          end

        pairs = if topo && defined?(RubyFuzzer::Topology)
                  RubyFuzzer::Topology.coverage_pairs(topo, fuzz_root: repo_root)
                else
                  []
                end

        if pairs.empty?
          abs_build_root = File.expand_path(build_root, repo_root)
          fallback_dir = ENV["PRISM_A_DIR"] || ENV["PRISM_DIR"] || File.join(abs_build_root, "targets", "prism_a")
          fallback_gen = ENV["PRISM_A_GEN_DIR"] || File.join(abs_build_root, "targets", "gen", "prism_a")
          pairs << {
            "id" => "prism_a__native",
            "label" => "prism_a (native)",
            "source" => "prism_a",
            "source_kind" => "prism",
            "source_path" => fallback_dir,
            "gen_dir" => fallback_gen,
            "target" => "native",
            "target_label" => "native",
            "cflags" => [],
            "fuzzers" => [],
            "workers" => [],
            "generators" => [],
            "cross_oracle_workers" => []
          }
        end

        worker_pairs = if topo && defined?(RubyFuzzer::Topology)
                         RubyFuzzer::Topology.worker_coverage_pairs(topo, fuzz_root: repo_root)
                       else
                         {}
                       end

        pairs.each do |p|
          sid = p["source"].to_s
          skind = (p["source_kind"] || "prism").to_s
          p["source_kind"] = skind
          abs_build_root = File.expand_path(build_root, repo_root)
          if p["source_path"].nil? || p["source_path"].to_s.empty?
            env_dir = if skind == "mruby"
                        ENV["MRUBY_DIR"]
                      elsif skind == "ruby"
                        ENV["RUBY_DIR"] || ENV["RUBY_ORACLE_DIR"]
                      elsif sid == "prism_a"
                        ENV["PRISM_A_DIR"] || ENV["PRISM_DIR"]
                      elsif sid == "prism_b"
                        ENV["PRISM_B_DIR"]
                      end
            p["source_path"] = env_dir || File.join(abs_build_root, "targets", sid)
          end
          src_root = p["source_path"].to_s
          case skind
          when "mruby"
            p["gen_dir"] = ""
            unless File.file?(File.join(src_root, "include", "mruby.h")) && File.file?(File.join(src_root, "Rakefile"))
              abort "Error: invalid mruby target directory '#{src_root}' for coverage pair '#{p["id"]}' (run build/sync first)."
            end
          when "ruby"
            p["gen_dir"] = ""
            unless File.file?(File.join(src_root, "configure.ac")) && File.file?(File.join(src_root, "vm_core.h"))
              abort "Error: invalid CRuby target directory '#{src_root}' for coverage pair '#{p["id"]}' (run build/sync first)."
            end
          else
            if p["gen_dir"].nil? || p["gen_dir"].to_s.empty?
              env_gen = sid == "prism_a" ? ENV["PRISM_A_GEN_DIR"] : (sid == "prism_b" ? ENV["PRISM_B_GEN_DIR"] : nil)
              cand_gen = File.join(abs_build_root, "targets", "gen", sid)
              p["gen_dir"] = File.file?(File.join(cand_gen, "node_locations.inc")) ? cand_gen : (env_gen || cand_gen)
            end
            unless File.file?(File.join(src_root, "include", "prism.h")) && File.directory?(File.join(src_root, "src"))
              abort "Error: invalid Prism target directory '#{src_root}' for coverage pair '#{p["id"]}' (run make targets-sync first)."
            end
            if defined?(RubyFuzzer::Topology) && (!File.file?(File.join(p["gen_dir"].to_s, "node_locations.inc")) || !File.file?(File.join(p["gen_dir"].to_s, "prism_fuzz_compat.h")))
              RubyFuzzer::Topology.ensure_harness_generated_inc!(src_root, p["gen_dir"].to_s, fuzz_root: repo_root)
            end
          end
        end

        topo_roots = if topo && defined?(RubyFuzzer::Topology)
                       RubyFuzzer::Topology.sync_group_dirs(topo, base_dir: ws_dir)
                     else
                       []
                     end
        sync_roots = (topo_roots + [ws_afl, File.join(ws_dir, "afl-ijon")]).map { |p| File.expand_path(p) }.uniq
        worker_dirs = {}
        sync_roots.each do |root|
          next unless Dir.exist?(root)

          Dir.children(root).sort.each do |w|
            next if w.start_with?(".")
            d = File.join(root, w)
            next unless File.directory?(d) && !File.symlink?(File.join(d, "queue"))
            worker_dirs[w] ||= d
          end
        end

        # When cross-oracle queues contain PM64 oracle envelopes ("PM64" LE uint32 magic + olen + AST + raw payload),
        # unwrap the raw 4-byte-header + Ruby payload into a staged file before deduplication and replay.
        oracle32_magic = 0x504D3634
        unwrap_pm64_if_present = lambda do |data|
          return data if data.bytesize < 17

          magic, olen = data.byteslice(0, 8).unpack("V2")
          return data unless magic == oracle32_magic
          return data if olen < 9 || olen > data.bytesize - 8
          return data unless data.byteslice(8, 5) == "PRISM"

          data.byteslice(8 + olen, data.bytesize - 8 - olen)
        end

        defined_macro_names = lambda do |flags|
          names = {}
          i = 0
          while i < flags.size
            tok = flags[i].to_s
            if tok == "-D" && i + 1 < flags.size
              names[flags[i + 1].to_s.split("=", 2).first] = true
              i += 2
              next
            elsif tok.start_with?("-D")
              names[tok.delete_prefix("-D").split("=", 2).first] = true
            end
            i += 1
          end
          names
        end

        stat_mtime_ns = lambda do |full|
          lst = File.lstat(full)
          if lst.symlink?
            st = File.stat(full)
            return nil unless st.file?

            l_ns = lst.mtime.tv_sec * 1_000_000_000 + lst.mtime.tv_nsec
            s_ns = st.mtime.tv_sec * 1_000_000_000 + st.mtime.tv_nsec
            l_ns > s_ns ? l_ns : s_ns
          elsif lst.file?
            lst.mtime.tv_sec * 1_000_000_000 + lst.mtime.tv_nsec
          end
        rescue SystemCallError
          nil
        end

        sources_newer_than = lambda do |bin_mtime_ns, dirs|
          dirs.any? do |d|
            next false unless d && !d.to_s.empty? && Dir.exist?(d)

            Dir.glob(File.join(d, "**", "*")).any? do |f|
              begin
                st = File.lstat(f)
                st.file? && (st.mtime.tv_sec * 1_000_000_000 + st.mtime.tv_nsec) > bin_mtime_ns
              rescue SystemCallError
                false
              end
            end
          end
        end

        read_worker_start_time = lambda do |wdir|
          sf = File.join(wdir, "fuzzer_stats")
          return nil unless File.file?(sf)

          File.foreach(sf, encoding: "UTF-8", invalid: :replace) do |ln|
            k, v = ln.split(":", 2)
            return v.strip if k && v && k.strip == "start_time" && !v.strip.empty?
          end
          nil
        rescue SystemCallError, IOError
          nil
        end

        rd_flags = File::RDONLY | (defined?(File::NOATIME) ? File::NOATIME : 0)
        generators_cfg = topo && topo["generators"].is_a?(Hash) ? topo["generators"] : {}

        collect_for_pair = lambda do |pair, idx, force_uncached: false|
          pid = pair["id"].to_s
          pwork = File.join(work_dir, "pairs", pid)
          staged_dir = File.join(pwork, "staged")
          FileUtils.rm_rf(staged_dir)
          FileUtils.mkdir_p(staged_dir)

          pair_workers = Array(pair["workers"]).map(&:to_s)
          if pair_workers.empty? && topo.nil? && idx == 0
            pair_workers = worker_dirs.keys.sort
          end

          pair_flags = Array(pair["cflags"]).map(&:to_s)
          explicit_macros = defined_macro_names.call(pair_flags + user_flags)
          effective_defaults = default_defines.reject do |tok|
            macro = tok.sub(/\A-D/, "").split("=", 2).first
            explicit_macros[macro]
          end
          compile_flags = effective_defaults + pair_flags + user_flags

          source_kind = (pair["source_kind"] || "prism").to_s
          pair_shape = pair["shape"].to_s
          pair_mode = pair["mode"].to_s
          prism_root = pair["source_path"].to_s
          prism_gen = pair["gen_dir"].to_s
          watch_dirs = if source_kind == "mruby"
                         [File.join(prism_root, "src"), File.join(prism_root, "include"), File.join(prism_root, "mrbgems"), File.join(repo_root, "harnesses/mruby")]
                       elsif source_kind == "ruby" && pair_shape == "ruby_afl"
                         [File.join(repo_root, "harnesses/ruby_afl"), File.join(repo_root, "harnesses/common"), File.join(repo_root, "tools/ruby_afl_instrument.rb")]
                       elsif source_kind == "ruby"
                         [File.join(repo_root, "harnesses/cruby"), File.join(repo_root, "patches/cruby")]
                       else
                         [File.join(prism_root, "src"), File.join(prism_root, "include"), prism_gen, File.join(repo_root, "harnesses/prism")]
                       end
          build_key = Digest::SHA256.hexdigest(JSON.generate([
            source_kind,
            pair_shape,
            pair_mode,
            prism_root,
            prism_gen,
            compile_flags.join(" "),
            clang_ver_line,
            ENV["LLVM_VERSION"].to_s,
            llvm_cov_bin_path
          ]))

          # Compute current persistent queue/crash/hang/corpus inventory and worker start_time markers
          worker_start_times = {}
          persistent_file_count = 0
          pair_workers.each do |w|
            d = worker_dirs[w]
            next unless d

            st_val = read_worker_start_time.call(d)
            worker_start_times[w] = st_val if st_val

            q_dir = File.join(d, "queue")
            if Dir.exist?(q_dir)
              Dir.children(q_dir).each do |fname|
                next if fname.start_with?(".")
                persistent_file_count += 1 if stat_mtime_ns.call(File.join(q_dir, fname))
              end
            end
            %w[crashes hangs].each do |sub|
              s_dir = File.join(d, sub)
              next unless Dir.exist?(s_dir)

              Dir.children(s_dir).each do |fname|
                next unless fname.start_with?("id")
                next if fname.end_with?(".bt", ".min", ".md")
                persistent_file_count += 1 if stat_mtime_ns.call(File.join(s_dir, fname))
              end
            end
          end

          corpus_dirs = []
          Array(pair["generators"]).each do |gid|
            g = generators_cfg[gid]
            next unless g.is_a?(Hash) && g["kind"].to_s == "corpus"

            c_dir = if defined?(RubyFuzzer::Topology)
                      RubyFuzzer::Topology.resolve_corpus_generator_dir(
                        g["dir"],
                        fuzz_dir: File.expand_path(ws_dir, repo_root),
                        fuzz_root: repo_root,
                        ws_raw_dir: topo&.dig("workspace", "dir"),
                        default_corpus_dir: File.expand_path(ws_corpus, repo_root)
                      )
                    else
                      g["dir"] ? File.expand_path(g["dir"], repo_root) : File.expand_path(ws_corpus, repo_root)
                    end
            corpus_dirs << c_dir if Dir.exist?(c_dir)
          end
          if topo.nil? && idx == 0 && Dir.exist?(ws_corpus)
            corpus_dirs << ws_corpus
          end
          corpus_dirs.each do |c_dir|
            Dir.children(c_dir).each do |fname|
              next if fname.start_with?(".") || fname.start_with?("README")
              persistent_file_count += 1 if stat_mtime_ns.call(File.join(c_dir, fname))
            end
          end

          # Validate existing per-pair incremental cache
          pcache = File.join(cache_root, pid)
          state_path = File.join(pcache, "state.json")
          prof_path = File.join(pcache, "cached.profdata")
          seen_path = File.join(pcache, "seen.sha256")
          cov_bin = File.join(build_root, "fuzz.coverage.#{pid}")
          stamp_file = File.join(build_root, ".fuzz.coverage.#{pid}.stamp")

          prev_state = nil
          if !no_cache && !force_uncached && persistent_file_count > 0 && File.file?(state_path) && File.size?(prof_path) && File.file?(seen_path) && File.size?(cov_bin) && File.file?(stamp_file)
            loaded_state = begin
              JSON.parse(File.read(state_path, encoding: "UTF-8"))
            rescue SystemCallError, IOError, JSON::ParserError
              nil
            end
            stamp_val = begin
              File.read(stamp_file, encoding: "UTF-8")
            rescue SystemCallError, IOError
              nil
            end
            bin_mtime_ns = stat_mtime_ns.call(cov_bin)
            if loaded_state.is_a?(Hash) &&
               loaded_state["schema_version"] == 1 &&
               loaded_state["pair_id"] == pid &&
               loaded_state["build_key"] == build_key &&
               stamp_val == build_key &&
               loaded_state["persistent_file_count"].to_i > 0 &&
               persistent_file_count >= loaded_state["persistent_file_count"].to_i &&
               bin_mtime_ns &&
               !sources_newer_than.call(bin_mtime_ns, watch_dirs)
              prev_starts = loaded_state["worker_start_times"].is_a?(Hash) ? loaded_state["worker_start_times"] : {}
              restarted = prev_starts.any? { |w, prev_t| worker_start_times.key?(w) && worker_start_times[w] != prev_t }
              seen_bytes = loaded_state["seen_bytes"].to_i
              seen_size_ok = seen_bytes >= 0 && (seen_bytes % 32).zero? && File.size(seen_path) >= seen_bytes
              if !restarted && seen_size_ok
                bin_sha = begin
                  Digest::SHA256.file(cov_bin).hexdigest
                rescue SystemCallError, IOError
                  nil
                end
                prev_state = loaded_state if bin_sha && bin_sha == loaded_state["bin_sha256"]
              end
            end
          end

          use_cache = !prev_state.nil?
          last_cutoff_ns = use_cache ? prev_state["last_cutoff_ns"].to_i : nil
          prev_queue_count = use_cache ? prev_state["cumulative_queue_count"].to_i : 0
          prev_crash_count = use_cache ? prev_state["cumulative_crash_count"].to_i : 0
          prev_seen_bytes = use_cache ? prev_state["seen_bytes"].to_i : 0

          base_seen = {}
          if use_cache && prev_seen_bytes > 0
            raw_seen = File.binread(seen_path, prev_seen_bytes)
            pos = 0
            while pos < prev_seen_bytes
              base_seen[raw_seen.byteslice(pos, 32)] = true
              pos += 32
            end
          end

          cross_set = Array(pair["cross_oracle_workers"]).each_with_object({}) { |w, h| h[w.to_s] = true }

          scan_window = lambda do |upper_cutoff_ns|
            FileUtils.rm_rf(staged_dir)
            FileUtils.mkdir_p(staged_dir)
            seen = base_seen.dup
            new_digests = []
            queue_files = []
            crash_files = []
            staged_seq = 0
            deferred_after = 0

            add_raw_file = lambda do |full, target_list, unwrap_cross: false, copy_always: false|
              mtime_ns = stat_mtime_ns.call(full)
              return if mtime_ns.nil?
              return if last_cutoff_ns && mtime_ns <= last_cutoff_ns

              if upper_cutoff_ns && mtime_ns > upper_cutoff_ns
                deferred_after += 1
                return
              end

              data = begin
                begin
                  File.open(full, rd_flags, &:read)
                rescue Errno::EPERM, Errno::EINVAL, Errno::EOPNOTSUPP
                  File.binread(full)
                end
              rescue Errno::ENOENT
                nil
              rescue Errno::EACCES, SystemCallError => e
                warn "coverage.sh: failed to read '#{full}': #{e.class}: #{e.message}"
                nil
              end
              return if data.nil?

              rewrapped = false
              if unwrap_cross
                unwrapped = unwrap_pm64_if_present.call(data)
                if unwrapped.object_id != data.object_id
                  data = unwrapped
                  rewrapped = true
                end
              end

              digest = Digest::SHA256.digest(data)
              return if seen[digest]

              seen[digest] = true
              new_digests << digest
              if rewrapped || copy_always
                staged_path = File.join(staged_dir, "#{staged_seq}_#{File.basename(full)}")
                staged_seq += 1
                File.binwrite(staged_path, data)
                target_list << staged_path
              else
                target_list << full
              end
            end

            # 1. Worker queues and crashes/hangs
            pair_workers.each do |w|
              d = worker_dirs[w]
              next unless d

              unwrap = cross_set[w]
              q_dir = File.join(d, "queue")
              if Dir.exist?(q_dir)
                Dir.children(q_dir).sort.each do |fname|
                  next if fname.start_with?(".")
                  add_raw_file.call(File.join(q_dir, fname), queue_files, unwrap_cross: unwrap)
                end
              end

              # Cap crashes/hangs replayed during coverage collection so a noisy
              # differential or sanitizer bug (e.g. 90k+ duplicate crash files)
              # does not turn a 5s coverage pass into a multi-minute abort storm.
              max_cov_crashes = Integer(ENV.fetch("FUZZ_COV_MAX_CRASHES", "200"))
              %w[crashes hangs].each do |sub|
                break if crash_files.size >= max_cov_crashes

                s_dir = File.join(d, sub)
                next unless Dir.exist?(s_dir)

                Dir.children(s_dir).sort.each do |fname|
                  break if crash_files.size >= max_cov_crashes
                  next unless fname.start_with?("id")
                  next if fname.end_with?(".bt", ".min", ".md")
                  add_raw_file.call(File.join(s_dir, fname), crash_files, unwrap_cross: unwrap)
                end
              end
            end

            # 1b. LibAFL SQLite WAL corpus (corpus.db)
            corpus_db = File.join(File.expand_path(ws_dir, repo_root), "corpus.db")
            if File.file?(corpus_db)
              libafl_dir = File.join(pwork, "libafl_queue")
              FileUtils.rm_rf(libafl_dir)
              FileUtils.mkdir_p(libafl_dir)
              py_script = <<~PY
                import os, sqlite3, sys
                db_path, out_dir = sys.argv[1], sys.argv[2]
                workers = [w for w in sys.argv[3:] if w]
                conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
                if workers:
                    ph = ",".join("?" * len(workers))
                    sql = f"""
                        SELECT DISTINCT b.rowid, b.sha256, b.data
                        FROM blobs b
                        JOIN entries e ON e.sha256 = b.sha256
                        WHERE e.is_crash = 0 AND e.worker IN ({ph})
                        ORDER BY b.rowid ASC
                    """
                    rows = conn.execute(sql, workers).fetchall()
                else:
                    rows = []
                if not rows:
                    rows = conn.execute("""
                        SELECT b.rowid, b.sha256, b.data
                        FROM blobs b
                        WHERE NOT EXISTS (SELECT 1 FROM entries e WHERE e.sha256 = b.sha256 AND e.is_crash = 1)
                        ORDER BY b.rowid ASC
                    """).fetchall()
                for idx, (_, sha, data) in enumerate(rows):
                    hx = sha.hex()[:16] if isinstance(sha, (bytes, bytearray)) else str(idx)
                    with open(os.path.join(out_dir, f"id:{idx:06d},{hx}"), "wb") as f:
                        f.write(data)
                conn.close()
              PY
              if system("python3", "-c", py_script, corpus_db, libafl_dir, *pair_workers.map(&:to_s))
                Dir.children(libafl_dir).sort.each do |fname|
                  next if fname.start_with?(".")
                  add_raw_file.call(File.join(libafl_dir, fname), queue_files)
                end
              else
                warn "Warning: failed to export LibAFL corpus from #{corpus_db}"
              end
            end

            # 2. Generators targeting this pair source (initial corpus seeds)
            Array(pair["generators"]).each do |gid|
              g = generators_cfg[gid]
              next unless g.is_a?(Hash)

              if g["kind"].to_s == "corpus"
                c_dir = if defined?(RubyFuzzer::Topology)
                          RubyFuzzer::Topology.resolve_corpus_generator_dir(
                            g["dir"],
                            fuzz_dir: File.expand_path(ws_dir, repo_root),
                            fuzz_root: repo_root,
                            ws_raw_dir: topo&.dig("workspace", "dir"),
                            default_corpus_dir: File.expand_path(ws_corpus, repo_root)
                          )
                        else
                          g["dir"] ? File.expand_path(g["dir"], repo_root) : File.expand_path(ws_corpus, repo_root)
                        end
                if Dir.exist?(c_dir)
                  Dir.children(c_dir).sort.each do |fname|
                    next if fname.start_with?(".") || fname.start_with?("README")
                    add_raw_file.call(File.join(c_dir, fname), queue_files)
                  end
                end
              end
            end

            # Standalone fallback corpus when no topology exists
            if topo.nil? && idx == 0 && Dir.exist?(ws_corpus)
              Dir.children(ws_corpus).sort.each do |fname|
                next if fname.start_with?(".") || fname.start_with?("README")
                add_raw_file.call(File.join(ws_corpus, fname), queue_files)
              end
            end

            [queue_files, crash_files, new_digests, seen.size, deferred_after]
          end

          eff_cutoff_ns = if base_cutoff_ns && last_cutoff_ns && base_cutoff_ns < last_cutoff_ns
                            last_cutoff_ns
                          else
                            base_cutoff_ns
                          end

          queue_files, crash_files, new_digests, total_seen_count, deferred_after = scan_window.call(eff_cutoff_ns)

          # If a live report ran <50ms after campaign launch so every initial seed fell inside the
          # 50ms settle margin with an empty prior cache, widen cutoff to now_fs_ns so initial report succeeds.
          if is_live && !use_cache && queue_files.empty? && crash_files.empty? && deferred_after > 0
            eff_cutoff_ns = now_fs_ns
            queue_files, crash_files, new_digests, total_seen_count, deferred_after = scan_window.call(eff_cutoff_ns)
          end

          File.open(File.join(pwork, "queue.list"), "wb") { |f| queue_files.each { |p| f.write(File.expand_path(p)); f.write("\0") } }
          File.open(File.join(pwork, "crash.list"), "wb") { |f| crash_files.each { |p| f.write(File.expand_path(p)); f.write("\0") } }
          File.binwrite(File.join(pwork, "new_digests.sha256"), new_digests.join)

          cum_queue = prev_queue_count + queue_files.size
          cum_crash = prev_crash_count + crash_files.size
          cum_total = cum_queue + cum_crash
          delta_total = queue_files.size + crash_files.size

          next_state = {
            "schema_version" => 1,
            "pair_id" => pid,
            "build_key" => build_key,
            "last_cutoff_ns" => eff_cutoff_ns || now_fs_ns,
            "cumulative_queue_count" => cum_queue,
            "cumulative_crash_count" => cum_crash,
            "cumulative_input_count" => cum_total,
            "seen_bytes" => total_seen_count * 32,
            "prev_seen_bytes" => prev_seen_bytes,
            "worker_start_times" => worker_start_times,
            "persistent_file_count" => persistent_file_count,
            "cache_hit" => use_cache,
            "cacheable" => (!no_cache && !is_final && persistent_file_count > 0)
          }
          File.write(File.join(pwork, "next_state.json"), "#{JSON.pretty_generate(next_state)}\n")

          pair.merge(
            "primary" => (idx == 0),
            "compile_flags" => compile_flags,
            "build_key" => build_key,
            "cache_hit" => use_cache,
            "cached_input_count" => prev_queue_count + prev_crash_count,
            "delta_queue_count" => queue_files.size,
            "delta_crash_count" => crash_files.size,
            "delta_input_count" => delta_total,
            "deferred_after_cutoff" => deferred_after,
            "queue_count" => cum_queue,
            "crash_count" => cum_crash,
            "input_count" => cum_total
          )
        end

        if recollect_pair_id && !recollect_pair_id.empty?
          doc = JSON.parse(File.read(pairs_meta_path, encoding: "UTF-8"))
          idx = pairs.index { |p| p["id"].to_s == recollect_pair_id }
          abort "Error: unknown coverage pair '#{recollect_pair_id}'" unless idx
          updated = collect_for_pair.call(pairs[idx], idx, force_uncached: true)
          doc["pairs"] = doc.fetch("pairs").map { |p| p["id"].to_s == recollect_pair_id ? updated : p }
          File.write(pairs_meta_path, JSON.pretty_generate(doc))
        else
          pairs_out = pairs.each_with_index.map { |pair, idx| collect_for_pair.call(pair, idx) }
          File.write(pairs_meta_path, JSON.pretty_generate({
            "pairs" => pairs_out,
            "worker_pairs" => worker_pairs
          }))
          summary_parts = pairs_out.map do |p|
            if p["cache_hit"]
              "#{p["label"]}=#{p["input_count"]} inputs (#{p["delta_input_count"]} new, #{p["cached_input_count"]} cached)"
            else
              "#{p["label"]}=#{p["input_count"]} inputs"
            end
          end
          puts "Prepared #{pairs_out.size} coverage pair(s): #{summary_parts.join(', ')}"
        end
      end
    end
  end
end
