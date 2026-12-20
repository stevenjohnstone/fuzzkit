#!/usr/bin/env ruby
# frozen_string_literal: true

# Periodic low-priority live triage sidecar launched by runtime/run.sh.
# Runs incremental triage (default TRIAGE_MINIMIZE=0, 2 threads, nice -n 15)
# whenever new crashes/hangs appear so bin/monitor.rb displays live deduplicated
# clusters while fuzzing is still in progress.

require "fileutils"
require "optparse"
require "rbconfig"
require "time"

module RubyFuzzer
  module LiveTriage
    module_function

    def crash_fingerprint(workspace)
      count = 0
      newest_mtime = 0
      Dir.glob(File.join(workspace, "afl*", "*", "{crashes,hangs}", "id:*")).each do |path|
        next if path.end_with?(".tmp")

        st = begin
          File.stat(path)
        rescue SystemCallError
          next
        end
        next unless st.file?

        count += 1
        mt = st.mtime.to_i
        newest_mtime = mt if mt > newest_mtime
      end
      [count, newest_mtime]
    end

    def resolve_triage_script(snapshot_dir)
      live_scripts = ENV["TRIAGE_LIVE_SCRIPTS"] == "1"
      snap = File.join(snapshot_dir, "triage", "triage.rb")
      (!live_scripts && File.file?(snap)) ? snap : File.expand_path("../triage/triage.rb", __dir__)
    end

    def append_log(log_file, msg)
      File.open(log_file, "a") { |f| f.puts("[#{Time.now.utc.iso8601}] #{msg}") }
    rescue SystemCallError
      nil
    end

    def lock_busy?(triage_dir)
      lock_path = File.join(triage_dir, ".triage.lock")
      File.open(lock_path, File::RDWR | File::CREAT, 0o644) do |f|
        got = f.flock(File::LOCK_EX | File::LOCK_NB)
        f.flock(File::LOCK_UN) if got
        !got
      end
    rescue SystemCallError
      false
    end

    def run(argv)
      options = {
        workspace: nil,
        triage_dir: nil,
        corpus_dir: nil,
        snapshot_dir: nil,
        log_file: nil,
        interval: 300,
        threads: 2,
        minimize: false
      }

      OptionParser.new do |opts|
        opts.on("--workspace DIR", "Campaign workspace directory") { |v| options[:workspace] = v }
        opts.on("--triage-dir DIR", "Output triage directory") { |v| options[:triage_dir] = v }
        opts.on("--corpus-dir DIR", "Corpus directory") { |v| options[:corpus_dir] = v }
        opts.on("--snapshot-dir DIR", "Snapshot directory") { |v| options[:snapshot_dir] = v }
        opts.on("--log FILE", "Log file path") { |v| options[:log_file] = v }
        opts.on("--interval SEC", Integer, "Polling interval in seconds") { |v| options[:interval] = [v, 5].max }
        opts.on("--threads N", Integer, "Triage worker threads") { |v| options[:threads] = [v, 1].max }
        opts.on("--minimize VAL", "Enable minimization (0 or 1)") { |v| options[:minimize] = (v.to_s == "1" || v.to_s == "true") }
      end.parse!(argv)

      abort "live_triage.rb: --workspace is required" unless options[:workspace]

      workspace = File.expand_path(options[:workspace])
      triage_dir = File.expand_path(options[:triage_dir] || File.join(workspace, "report", "triage"))
      corpus_dir = options[:corpus_dir] ? File.expand_path(options[:corpus_dir]) : nil
      snapshot_dir = options[:snapshot_dir] ? File.expand_path(options[:snapshot_dir]) : File.join(workspace, "snapshot")
      log_file = options[:log_file] ? File.expand_path(options[:log_file]) : File.join(workspace, "logs", "live_triage.log")

      FileUtils.mkdir_p(File.dirname(log_file))
      FileUtils.mkdir_p(triage_dir)

      stop_requested = false
      child_pid = nil

      handle_stop = proc do
        stop_requested = true
        if child_pid
          begin
            Process.kill("TERM", -child_pid)
          rescue Errno::ESRCH, Errno::EPERM
            begin
              Process.kill("TERM", child_pid)
            rescue Errno::ESRCH, Errno::EPERM
              nil
            end
          end
        end
      end

      Signal.trap("TERM", &handle_stop)
      Signal.trap("INT", &handle_stop)

      append_log(
        log_file,
        "live_triage started (interval=#{options[:interval]}s, threads=#{options[:threads]}, minimize=#{options[:minimize] ? 1 : 0})"
      )

      last_fp = [0, 0]

      until stop_requested
        options[:interval].times do
          break if stop_requested

          sleep 1
        end
        break if stop_requested

        fp = crash_fingerprint(workspace)
        next if fp[0] == 0 || fp == last_fp

        if lock_busy?(triage_dir)
          append_log(log_file, "skipping pass (triage lock held by another process)")
          next
        end

        script = resolve_triage_script(snapshot_dir)
        env = {
          "TRIAGE_DIR" => triage_dir,
          "TRIAGE_THREADS" => options[:threads].to_s,
          "TRIAGE_MINIMIZE" => options[:minimize] ? "1" : "0",
          "TRIAGE_HEARTBEAT_SECONDS" => "60"
        }
        env["TRIAGE_CORPUS_DIR"] = corpus_dir if corpus_dir && !corpus_dir.empty?

        append_log(log_file, "running live triage pass (crashes/hangs=#{fp[0]})")
        started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        begin
          File.open(log_file, "a") do |log_io|
            child_pid = Process.spawn(
              env,
              "nice", "-n", "15", RbConfig.ruby, script,
              pgroup: true,
              out: log_io,
              err: log_io
            )
          end
          _, status = Process.wait2(child_pid)
          child_pid = nil
          elapsed = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - started).round(1)
          if status.success?
            last_fp = fp
            append_log(log_file, "live triage pass complete (#{elapsed}s)")
          else
            append_log(log_file, "live triage pass exited with status=#{status.exitstatus || status.termsig} (#{elapsed}s)")
          end
        rescue SystemCallError => e
          child_pid = nil
          append_log(log_file, "live triage pass failed: #{e.class}: #{e.message}")
        end
      end

      append_log(log_file, "live_triage stopped")
    end
  end
end

RubyFuzzer::LiveTriage.run(ARGV) if $PROGRAM_NAME == __FILE__
