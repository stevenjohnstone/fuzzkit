# frozen_string_literal: true

module FuzzTriage
  # Minimizes crash and hang testcases (halfempty / afl-tmin) and normalizes
  # 4-byte fuzzer option headers and IJON stream-mode bits.
  module Minimizer
    include Config
    include CrashParser
    extend self

    def signal_pgroup_or_pid(sig, pid)
      Process.kill(sig, -pid)
    rescue Errno::ESRCH, Errno::EPERM
      begin
        Process.kill(sig, pid)
      rescue Errno::ESRCH
        nil
      end
    end

    def drain_pipe_nonblock!(io, buf)
      while (chunk = io.read_nonblock(65_536))
        buf << chunk
      end
    rescue IO::WaitReadable, EOFError
      nil
    end

    def run_bounded_pgroup(env, *cmd, max_time_sec:, stop_signal: "INT", grace_sec: 2.0)
      r, w = IO.pipe
      r.binmode
      out = +"".b
      timed_out = false
      reaped_status = nil
      pid = Process.spawn(env, *cmd, in: File::NULL, out: w, err: w, pgroup: true)
      w.close

      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + max_time_sec
      loop do
        remain = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        if remain <= 0
          timed_out = true
          signal_pgroup_or_pid(stop_signal, pid)
          grace_deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + grace_sec
          while (g_rem = grace_deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)) > 0
            _, st = Process.waitpid2(pid, Process::WNOHANG)
            if st
              reaped_status = st
              break
            end
            ready = IO.select([r], nil, nil, [g_rem, 0.05].min)
            drain_pipe_nonblock!(r, out) if ready
          end
          signal_pgroup_or_pid("KILL", pid) unless reaped_status
          break
        end

        ready = IO.select([r], nil, nil, [remain, 0.25].min)
        next unless ready

        begin
          out << r.read_nonblock(65_536)
        rescue IO::WaitReadable
          nil
        rescue EOFError
          break
        end
      end

      drain_pipe_nonblock!(r, out)
      r.close unless r.closed?
      status = reaped_status || begin
        Process.waitpid2(pid).last
      rescue Errno::ECHILD
        nil
      end
      [out, status, timed_out]
    ensure
      w.close if w && !w.closed?
      r.close if r && !r.closed?
    end

    def run_afl_tmin_hang(crash, minimized_input, executable, max_time_sec: env_hang_minimize_max_time_seconds)
      max_mb = env_max_allocated_mb
      hard_mb = env_hard_rss_limit_mb
      asan_opts = env_sanitizer_env(executable: executable)
                    .fetch("ASAN_OPTIONS")
                    .sub(":handle_abort=1", ":handle_abort=0")
      worker_env = Thread.current[:triage_worker_env]
      env = {
        "AFL_NO_IJON" => "1",
        "AFL_TMIN_EXACT" => "1",
        "FUZZ_DIFF_BACKTRACE" => "0",
        "ASAN_OPTIONS" => "#{asan_opts}:symbolize=0",
        "UBSAN_OPTIONS" => "abort_on_error=1:symbolize=0",
        "MSAN_OPTIONS" => "exit_code=86:abort_on_error=1:max_allocation_size_mb=#{max_mb}:hard_rss_limit_mb=#{hard_mb}:symbolize=0"
      }
      env.merge!(worker_env) if worker_env && !worker_env.empty?
      tmin_ms = Integer(ENV.fetch("AFL_TMIN_HANG_MS", "500")).to_s
      run_bounded_pgroup(
        env,
        "afl-tmin", "-H", "-t", tmin_ms, "-i", crash, "-o", minimized_input, "--", executable, "@@",
        max_time_sec: max_time_sec
      )
    end

    def run_testcase_with_retries(executable, path, symbolize: true, retries: 1)
      attempts = [retries.to_i, 1].max
      last = nil
      attempts.times do
        out, crashed, timed_out = run_testcase(executable, path, symbolize: symbolize)
        return [out, crashed, timed_out] if crashed

        last = [out, crashed, timed_out]
      end
      last
    end

    def minimize_options_header(minimized_input, executable, sig_lines, profile: nil, retries: 1)
      return unless File.exist?(minimized_input) && File.size(minimized_input) >= 4

      raw = File.binread(minimized_input)
      orig_hdr = raw.bytes[0, 4]
      hdr = orig_hdr.dup
      return if hdr == DEFAULT_HEADER_BYTES

      orig_out, orig_crashed, = run_testcase_with_retries(executable, minimized_input, symbolize: false, retries: retries)
      if orig_crashed && !invariant_line_present?(orig_out)
        sym_out, sym_crashed, = run_testcase_with_retries(executable, minimized_input, symbolize: true, retries: retries)
        orig_out, orig_crashed = sym_out, sym_crashed if sym_crashed
      end
      return unless orig_crashed

      fast_inv = invariant_line_present?(orig_out)
      orig_sig = testcase_output_signature(orig_out, sig_lines)
      body = raw.bytesize > 4 ? raw.byteslice(4..) : "".b
      tmp_file = "#{minimized_input}.hdrtmp"
      tested = Set.new([hdr.dup])

      try_hdr = lambda do |cand|
        return true if cand == hdr
        return false unless tested.add?(cand.dup)

        File.binwrite(tmp_file, cand.pack("C4") + body)
        out, crashed, = run_testcase_with_retries(executable, tmp_file, symbolize: !fast_inv, retries: retries)
        if crashed && testcase_output_signature(out, sig_lines) == orig_sig
          hdr = cand.dup
          true
        else
          false
        end
      end

      prof = profile || profile_for(executable: executable)

      begin
        unless try_hdr.call(DEFAULT_HEADER_BYTES)
          prof.minimize_header(-> { hdr }, try_hdr)
        end

        File.binwrite(minimized_input, hdr.pack("C4") + body) if hdr != orig_hdr
      ensure
        FileUtils.rm_f(tmp_file)
      end
    end

    COARSE_ONLY_REASONS = %w[stack-overflow allocation-size-too-big out-of-memory].freeze

    def ast_reduce_crash(crash, out_path, executable, sig_lines, profile: nil, retries: 1, triage_dir: TESTCASES_DIR)
      return nil unless ENV.fetch("TRIAGE_AST_REDUCE", "1") != "0"
      return nil unless defined?(FuzzTriage::AstReducer) && FuzzTriage::AstReducer.available?

      hdr_len = header_bytes_for(executable: executable, triage_dir: triage_dir)
      return nil unless File.exist?(crash) && File.size(crash) > hdr_len

      prof = profile || profile_for(executable: executable, triage_dir: triage_dir)
      return nil unless prof.ast_reducible?

      raw = File.binread(crash)
      hdr = hdr_len > 0 ? raw.byteslice(0, hdr_len) : "".b
      body = hdr_len > 0 ? (raw.byteslice(hdr_len..) || "".b) : raw
      return nil unless FuzzTriage::AstReducer.safe_valid_ruby?(body)

      orig_out, orig_crashed, = run_testcase_with_retries(executable, crash, symbolize: false, retries: retries)
      fast_inv = orig_crashed && invariant_line_present?(orig_out)
      unless orig_crashed && fast_inv
        sym_out, sym_crashed, = run_testcase_with_retries(executable, crash, symbolize: true, retries: retries)
        orig_out, orig_crashed = sym_out, sym_crashed if sym_crashed
      end
      return nil unless orig_crashed

      orig_sig = testcase_output_signature(orig_out, sig_lines)
      return nil if orig_sig.empty?

      max_time = Float(ENV.fetch("AST_REDUCE_MAX_TIME", FuzzTriage::AstReducer::DEFAULT_MAX_TIME_SEC.to_s))
      max_probes = Integer(ENV.fetch("AST_REDUCE_MAX_PROBES", FuzzTriage::AstReducer::DEFAULT_MAX_PROBES.to_s))
      tmp_file = "#{out_path}.asttmp"

      focus_idx = FuzzTriage::AstReducer.parse_focus_node_idx(crash)
      reduced_body = FuzzTriage::AstReducer.reduce_source(
        body, max_time_sec: max_time, max_probes: max_probes, focus_node_idx: focus_idx
      ) do |cand_body|
        File.binwrite(tmp_file, hdr + cand_body)
        out, crashed, = run_testcase_with_retries(executable, tmp_file, symbolize: !fast_inv, retries: retries)
        crashed && testcase_output_signature(out, sig_lines) == orig_sig
      end

      return nil unless reduced_body && reduced_body.bytesize < body.bytesize

      File.binwrite(out_path, hdr + reduced_body)
      out_path
    rescue StandardError
      nil
    ensure
      FileUtils.rm_f(tmp_file) if tmp_file
    end

    def ast_reduce_hang(crash, out_path, executable, profile: nil, triage_dir: TESTCASES_DIR)
      return nil unless ENV.fetch("TRIAGE_AST_REDUCE", "1") != "0"
      return nil unless defined?(FuzzTriage::AstReducer) && FuzzTriage::AstReducer.available?

      hdr_len = header_bytes_for(executable: executable, triage_dir: triage_dir)
      return nil unless File.exist?(crash) && File.size(crash) > hdr_len

      prof = profile || profile_for(executable: executable, triage_dir: triage_dir)
      return nil unless prof.ast_reducible?

      raw = File.binread(crash)
      hdr = hdr_len > 0 ? raw.byteslice(0, hdr_len) : "".b
      body = hdr_len > 0 ? (raw.byteslice(hdr_len..) || "".b) : raw
      return nil unless FuzzTriage::AstReducer.safe_valid_ruby?(body)

      probe_sec = [Integer(ENV.fetch("AFL_TMIN_HANG_MS", "500")) / 1000.0, 0.25].max
      _, orig_crashed, orig_timed_out = with_testcase_timeout(probe_sec) do
        run_testcase(executable, crash, symbolize: false)
      end
      return nil unless !orig_crashed && orig_timed_out

      max_time = Float(ENV.fetch("AST_REDUCE_HANG_MAX_TIME", "15"))
      max_probes = Integer(ENV.fetch("AST_REDUCE_HANG_MAX_PROBES", "40"))
      tmp_file = "#{out_path}.asttmp"

      focus_idx = FuzzTriage::AstReducer.parse_focus_node_idx(crash)
      reduced_body = FuzzTriage::AstReducer.reduce_source(
        body, max_time_sec: max_time, max_probes: max_probes, focus_node_idx: focus_idx
      ) do |cand_body|
        File.binwrite(tmp_file, hdr + cand_body)
        _, crashed, timed_out = with_testcase_timeout(probe_sec) do
          run_testcase(executable, tmp_file, symbolize: false)
        end
        !crashed && timed_out
      end

      return nil unless reduced_body && reduced_body.bytesize < body.bytesize

      File.binwrite(out_path, hdr + reduced_body)
      out_path
    rescue StandardError
      nil
    ensure
      FileUtils.rm_f(tmp_file) if tmp_file
    end

    def minimize(crash, reason, minimized_input, executable, sig_lines, flaky: false, triage_dir: TESTCASES_DIR)
      retries = flaky ? Integer(ENV.fetch("TRIAGE_FLAKY_MIN_RETRIES", "3")) : 1
      hdr_len = header_bytes_for(executable: executable, triage_dir: triage_dir)
      puts "minimizing #{crash}#{flaky ? " (flaky, retries=#{retries})" : ''}"
      t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      pre_min_size = File.size(crash)
      ast_tmp = nil
      ast_bytes = nil
      ast_ms = 0
      byte_phase = reason == "hang" ? "afl-tmin" : "halfempty"
      byte_bytes = pre_min_size
      byte_ms = 0
      header_minimized = false

      if reason == "hang"
        tmin_input = crash
        ast_cand = "#{minimized_input}.astmin"
        t_ast = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        if ast_reduce_hang(crash, ast_cand, executable, triage_dir: triage_dir)
          ast_tmp = ast_cand
          tmin_input = ast_cand
          ast_bytes = File.size(ast_cand)
        end
        ast_ms = ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - t_ast) * 1000.0).round

        t_byte = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        run_afl_tmin_hang(tmin_input, minimized_input, executable)
        byte_ms = ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - t_byte) * 1000.0).round

        if ast_tmp
          tmin_ok = File.exist?(minimized_input) &&
                    File.size(minimized_input) > hdr_len &&
                    File.size(minimized_input) <= File.size(ast_tmp)
          if tmin_ok && hdr_len > 0 && File.binread(minimized_input, hdr_len) != File.binread(ast_tmp, hdr_len)
            probe_sec = [Integer(ENV.fetch("AFL_TMIN_HANG_MS", "500")) / 1000.0, 0.25].max
            _, crashed, timed_out = with_testcase_timeout(probe_sec) { run_testcase(executable, minimized_input, symbolize: false) }
            tmin_ok = crashed || timed_out
          end
          FileUtils.cp(ast_tmp, minimized_input) unless tmin_ok
        end
      else
        he_input = crash
        unless COARSE_ONLY_REASONS.include?(reason.to_s)
          ast_cand = "#{minimized_input}.astmin"
          t_ast = Process.clock_gettime(Process::CLOCK_MONOTONIC)
          if ast_reduce_crash(crash, ast_cand, executable, sig_lines, retries: retries, triage_dir: triage_dir)
            ast_tmp = ast_cand
            he_input = ast_cand
            ast_bytes = File.size(ast_cand)
          end
          ast_ms = ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - t_ast) * 1000.0).round
        end

        extra_he_env = {
          "SIGLINES" => sig_lines.to_s,
          "HALFEMPTY_THREADS" => env_halfempty_threads.to_s,
          "HALFEMPTY_HDR_BYTES" => hdr_len.to_s
        }
        extra_he_env["HALFEMPTY_RETRIES"] = retries.to_s if retries > 1
        if (mruby_arch = FuzzVerifyProfile.mruby_cross_arch(executable: executable))
          cfg = FuzzVerifyProfile::CROSS_ORACLE_TARGETS.fetch(mruby_arch)
          extra_he_env["FUZZ_QEMU_BIN"] = mruby_arch == "arm32" ? "/usr/bin/qemu-arm" : "/usr/bin/qemu-ppc"
          extra_he_env["FUZZ_QEMU_SYSROOT"] = cfg.fetch(:sysroot)
        end
        if COARSE_ONLY_REASONS.include?(reason.to_s)
          extra_he_env["HALFEMPTY_SKIP_FINE"] = "1"
          extra_he_env["HALFEMPTY_MAX_TIME"] = ENV.fetch("HALFEMPTY_MAX_TIME", "20")
        end
        t_byte = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        Open3.capture2e(
          env_sanitizer_env(executable: executable).merge(extra_he_env),
          triage_script_path("halfempty.sh"), executable, he_input, minimized_input,
          pgroup: true
        )
        byte_ms = ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - t_byte) * 1000.0).round
        if ast_tmp && (!File.exist?(minimized_input) || File.size(minimized_input) > File.size(ast_tmp))
          FileUtils.cp(ast_tmp, minimized_input)
        end
      end
      min_invalid = !File.exist?(minimized_input) ||
                    File.size(minimized_input) < hdr_len ||
                    (File.size(minimized_input) == hdr_len && pre_min_size > hdr_len)
      FileUtils.cp(ast_tmp && File.exist?(ast_tmp) ? ast_tmp : crash, minimized_input) if min_invalid
      byte_bytes = File.size(minimized_input)
      if hdr_len == 4 && reason != "hang" && !COARSE_ONLY_REASONS.include?(reason.to_s)
        hdr_before = File.size(minimized_input) >= 4 ? File.binread(minimized_input, 4) : nil
        minimize_options_header(minimized_input, executable, sig_lines, retries: retries)
        hdr_after = File.size(minimized_input) >= 4 ? File.binread(minimized_input, 4) : nil
        header_minimized = !hdr_before.nil? && hdr_before != hdr_after
      end
      post_min_size = File.size(minimized_input)
      elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
      bytes_saved = pre_min_size - post_min_size
      reduction_pct = pre_min_size > 0 ? ((bytes_saved * 100.0) / pre_min_size).round(1) : 0.0
      ast_label = ast_bytes ? "#{ast_bytes}/#{format('%.1fs', ast_ms / 1000.0)}" : "noop/#{format('%.1fs', ast_ms / 1000.0)}"
      puts "#{crash} minimized #{pre_min_size} => #{post_min_size} (ast=#{ast_label}, #{byte_phase}=#{byte_bytes}/#{format('%.1fs', byte_ms / 1000.0)}, total=#{format('%.1fs', elapsed)})"

      {
        "raw_bytes" => pre_min_size,
        "ast_bytes" => ast_bytes,
        "ast_elapsed_ms" => ast_ms,
        "byte_phase" => byte_phase,
        "byte_bytes" => byte_bytes,
        "byte_elapsed_ms" => byte_ms,
        "header_minimized" => header_minimized,
        "final_bytes" => post_min_size,
        "bytes_saved" => bytes_saved,
        "reduction_pct" => reduction_pct,
        "elapsed_ms" => (elapsed * 1000.0).round,
        "skipped_reason" => nil
      }
    ensure
      FileUtils.rm_f(ast_tmp) if ast_tmp
    end

    def normalize_ijon_crash_bytes(raw)
      return nil unless raw.bytesize >= 4 && (raw.getbyte(0) & 0x40) != 0

      out = raw.b.dup
      out.setbyte(0, out.getbyte(0) & ~0x40)
      out
    end
  end
end
