#!/usr/bin/env ruby
# frozen_string_literal: true

# Periodic low-priority live triage sidecar launched by runtime/run.sh.
# Polls `corpus.db` for crashes with `state = 'new'`, replays them against
# their fuzzer binary, computes crash signatures via `triage/signature.sh`,
# and records cluster/triage results directly in `corpus.db` (zero `.seen` files).

require "digest"
require "fileutils"
require "json"
require "open3"
require "optparse"
require "time"
require "tmpdir"

require_relative "../triage/lib/crash_store"

module RubyFuzzer
  module LiveTriage
    DEFAULT_REPLAY_TIMEOUT_SEC = 10
    MAX_SAMPLE_OUTPUT_BYTES = 16_384

    module_function

    def corpus_db_path(workspace, db_override = nil)
      return File.expand_path(db_override) if db_override && !db_override.to_s.empty?

      File.join(workspace, "corpus.db")
    end

    def resolve_bin_dir(workspace, snapshot_dir = nil, bin_dir_override = nil)
      return File.expand_path(bin_dir_override) if bin_dir_override && !bin_dir_override.to_s.empty?

      candidates = [
        File.join(workspace, "bin"),
        snapshot_dir ? File.join(snapshot_dir, "bin") : nil,
        File.join(workspace, "build")
      ].compact
      candidates.find { |d| File.directory?(d) } || File.join(workspace, "bin")
    end

    def load_topology(workspace, snapshot_dir = nil)
      candidates = [
        File.join(workspace, "build", "topology.resolved.json"),
        snapshot_dir ? File.join(snapshot_dir, "topology.resolved.json") : nil,
        File.join(workspace, "snapshot", "topology.resolved.json"),
        File.join(workspace, "bin", "topology.json")
      ].compact
      path = candidates.find { |p| File.file?(p) }
      return nil unless path

      JSON.parse(File.read(path))
    rescue JSON::ParserError, SystemCallError
      nil
    end

    def resolve_fuzzer_binary(fuzzer_name, bin_dir:, topology: nil)
      name = fuzzer_name.to_s
      return nil if name.empty?

      candidates = []
      if topology.is_a?(Hash)
        fspec = topology.dig("fuzzers", name)
        if fspec.is_a?(Hash) && !fspec["binary"].to_s.empty?
          b = fspec["binary"].to_s
          candidates << File.join(bin_dir, File.basename(b))
          candidates << b if File.absolute_path?(b)
        end
      end
      candidates << File.join(bin_dir, name)
      candidates << File.join(bin_dir, File.basename(name))

      candidates.uniq.find { |p| File.file?(p) && File.executable?(p) }
    end

    def resolve_signature_script(snapshot_dir = nil)
      live_scripts = ENV["TRIAGE_LIVE_SCRIPTS"] == "1"
      if !live_scripts && snapshot_dir
        snap = File.join(snapshot_dir, "triage", "signature.sh")
        return snap if File.file?(snap)
      end
      File.expand_path("../triage/signature.sh", __dir__)
    end

    def compute_signature(output, signature_script:)
      out, _err, status = Open3.capture3("bash", signature_script, stdin_data: output.to_s)
      sig = out.to_s.strip
      return sig if status.success? && !sig.empty?

      Digest::SHA256.hexdigest(output.to_s)[0, 16]
    rescue SystemCallError
      Digest::SHA256.hexdigest(output.to_s)[0, 16]
    end

    # Replay `input_path` against `binary_path` with a hard timeout.
    # Returns `{ crashed: bool, exit_status: int|nil, exit_signal: int|nil, timed_out: bool, output: String }`.
    def replay_crash(binary_path, input_path, timeout_sec: DEFAULT_REPLAY_TIMEOUT_SEC, env: {})
      r_io, w_io = IO.pipe
      pid = Process.spawn(
        env,
        binary_path, input_path,
        pgroup: true,
        in: File::NULL,
        out: w_io,
        err: w_io
      )
      w_io.close

      output = +""
      reader = Thread.new do
        while (chunk = r_io.read(4096))
          output << chunk if output.bytesize < MAX_SAMPLE_OUTPUT_BYTES * 2
        end
      rescue IOError
        nil
      ensure
        r_io.close unless r_io.closed?
      end

      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout_sec
      status = nil
      timed_out = false

      loop do
        _, status = Process.wait2(pid, Process::WNOHANG)
        break if status

        if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
          timed_out = true
          begin
            Process.kill("KILL", -pid)
          rescue Errno::ESRCH, Errno::EPERM
            begin
              Process.kill("KILL", pid)
            rescue Errno::ESRCH, Errno::EPERM
              nil
            end
          end
          _, status = Process.wait2(pid)
          break
        end
        sleep 0.05
      end

      reader.join(2)
      output = output.byteslice(0, MAX_SAMPLE_OUTPUT_BYTES) || ""

      exit_signal = nil
      exit_status = nil
      if status
        if status.signaled?
          exit_signal = status.termsig
        else
          exit_status = status.exitstatus
          exit_signal = exit_status - 128 if exit_status && exit_status > 128
        end
      end

      crashed = timed_out || exit_signal != nil || (exit_status != 0)
      {
        crashed: crashed,
        exit_status: exit_status,
        exit_signal: exit_signal,
        timed_out: timed_out,
        output: output
      }
    ensure
      w_io.close if w_io && !w_io.closed?
      r_io.close if r_io && !r_io.closed?
    end

    def append_log(log_file, msg)
      return unless log_file

      File.open(log_file, "a") { |f| f.puts("[#{Time.now.utc.iso8601}] #{msg}") }
    rescue SystemCallError
      nil
    end

    def with_triage_lock(triage_dir)
      lock_path = File.join(triage_dir, ".triage.lock")
      File.open(lock_path, File::RDWR | File::CREAT, 0o644) do |f|
        return false unless f.flock(File::LOCK_EX | File::LOCK_NB)

        begin
          yield
        ensure
          f.flock(File::LOCK_UN)
        end
      end
      true
    rescue SystemCallError
      false
    end

    def triage_pending_crashes(corpus_db, bin_dir:, topology: nil, signature_script: nil, timeout_sec: DEFAULT_REPLAY_TIMEOUT_SEC, log_file: nil)
      pending = Triage::CrashStore.list_crashes(corpus_db, state: "new")
      return { checked: 0, triaged: 0, non_repro: 0, skipped: 0 } if pending.empty?

      sig_script = signature_script || resolve_signature_script
      build_ids = {}
      counts = { checked: 0, triaged: 0, non_repro: 0, skipped: 0 }

      Dir.mktmpdir("live-triage-") do |tmpdir|
        pending.each do |crash|
          fuzzer = crash["fuzzer"].to_s
          bin_path = resolve_fuzzer_binary(fuzzer, bin_dir: bin_dir, topology: topology)
          unless bin_path
            append_log(log_file, "skipping crash id=#{crash['id']} (fuzzer binary '#{fuzzer}' not found in #{bin_dir})")
            counts[:skipped] += 1
            next
          end

          build_id = build_ids[fuzzer] ||= Triage::CrashStore.register_build_from_versions_json(
            corpus_db,
            bin_dir: bin_dir,
            fuzzer: fuzzer
          )

          input_path = File.join(tmpdir, "crash_#{crash['id']}_#{crash['sha256_hex'][0, 12]}")
          Triage::CrashStore.materialize_blob(corpus_db, crash["sha256_hex"], input_path)

          res = replay_crash(bin_path, input_path, timeout_sec: timeout_sec)
          counts[:checked] += 1

          if res[:crashed]
            sig_input = res[:timed_out] ? "HANG[timeout]: #{fuzzer}\n#{res[:output]}" : res[:output]
            sig = compute_signature(sig_input, signature_script: sig_script)
            Triage::CrashStore.record_triage_result(
              corpus_db,
              crash_id: crash["id"],
              signature: sig,
              verified_build_id: build_id,
              exit_signal: res[:exit_signal],
              sample_output: res[:output]
            )
            counts[:triaged] += 1
          else
            Triage::CrashStore.mark_crash_non_repro(
              corpus_db,
              crash_id: crash["id"],
              verified_build_id: build_id
            )
            counts[:non_repro] += 1
          end
        end
      end

      counts
    end

    def run(argv)
      options = {
        workspace: nil,
        db: nil,
        bin_dir: nil,
        triage_dir: nil,
        corpus_dir: nil,
        snapshot_dir: nil,
        log_file: nil,
        interval: 300,
        threads: 2,
        minimize: false,
        timeout: DEFAULT_REPLAY_TIMEOUT_SEC,
        once: false
      }

      OptionParser.new do |opts|
        opts.on("--workspace DIR", "Campaign workspace directory") { |v| options[:workspace] = v }
        opts.on("--db PATH", "Path to corpus.db (default: <workspace>/corpus.db)") { |v| options[:db] = v }
        opts.on("--bin-dir DIR", "Directory containing fuzzer binaries") { |v| options[:bin_dir] = v }
        opts.on("--triage-dir DIR", "Output triage directory (used for lock file)") { |v| options[:triage_dir] = v }
        opts.on("--corpus-dir DIR", "Corpus directory (accepted for CLI compatibility)") { |v| options[:corpus_dir] = v }
        opts.on("--snapshot-dir DIR", "Snapshot directory") { |v| options[:snapshot_dir] = v }
        opts.on("--log FILE", "Log file path") { |v| options[:log_file] = v }
        opts.on("--interval SEC", Integer, "Polling interval in seconds") { |v| options[:interval] = [v, 5].max }
        opts.on("--threads N", Integer, "Triage worker threads") { |v| options[:threads] = [v, 1].max }
        opts.on("--minimize VAL", "Enable minimization (0 or 1)") { |v| options[:minimize] = (v.to_s == "1" || v.to_s == "true") }
        opts.on("--timeout SEC", Integer, "Per-crash replay timeout in seconds") { |v| options[:timeout] = [v, 1].max }
        opts.on("--once", "Run a single triage pass and exit") { options[:once] = true }
      end.parse!(argv)

      abort "live_triage.rb: --workspace is required" unless options[:workspace]

      workspace = File.expand_path(options[:workspace])
      corpus_db = corpus_db_path(workspace, options[:db])
      triage_dir = File.expand_path(options[:triage_dir] || File.join(workspace, "report", "triage"))
      snapshot_dir = options[:snapshot_dir] ? File.expand_path(options[:snapshot_dir]) : File.join(workspace, "snapshot")
      bin_dir = resolve_bin_dir(workspace, snapshot_dir, options[:bin_dir])
      log_file = options[:log_file] ? File.expand_path(options[:log_file]) : File.join(workspace, "logs", "live_triage.log")

      FileUtils.mkdir_p(File.dirname(log_file))
      FileUtils.mkdir_p(triage_dir)

      stop_requested = false
      handle_stop = proc { stop_requested = true }
      Signal.trap("TERM", &handle_stop)
      Signal.trap("INT", &handle_stop)

      append_log(
        log_file,
        "live_triage started (db=#{corpus_db}, interval=#{options[:interval]}s, timeout=#{options[:timeout]}s)"
      )

      sig_script = resolve_signature_script(snapshot_dir)

      loop do
        unless options[:once]
          options[:interval].times do
            break if stop_requested

            sleep 1
          end
          break if stop_requested
        end

        pending_count = Triage::CrashStore.new_crash_count(corpus_db)
        if pending_count > 0
          started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
          got_lock = with_triage_lock(triage_dir) do
            append_log(log_file, "running live triage pass (new_crashes=#{pending_count})")
            topo = load_topology(workspace, snapshot_dir)
            counts = triage_pending_crashes(
              corpus_db,
              bin_dir: bin_dir,
              topology: topo,
              signature_script: sig_script,
              timeout_sec: options[:timeout],
              log_file: log_file
            )
            elapsed = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - started).round(2)
            append_log(
              log_file,
              "live triage pass complete (checked=#{counts[:checked]}, triaged=#{counts[:triaged]}, " \
              "non_repro=#{counts[:non_repro]}, skipped=#{counts[:skipped]}, #{elapsed}s)"
            )
          end
          append_log(log_file, "skipping pass (triage lock held by another process)") unless got_lock
        end

        break if options[:once] || stop_requested
      end

      append_log(log_file, "live_triage stopped")
    end
  end
end

RubyFuzzer::LiveTriage.run(ARGV) if $PROGRAM_NAME == __FILE__
