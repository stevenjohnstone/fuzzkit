#!/usr/bin/env ruby
# frozen_string_literal: true

require "fileutils"
require "json"
require "open3"
require "optparse"
require "tempfile"
require "timeout"

# Subprocess-per-input verifier for execution harnesses (e.g. cruby_exec) whose
# embedded VM cannot be safely re-initialized across multiple inputs in one process.
# Emits the same text/JSON summary schema and exit codes (0=PASS, 1=FAIL) as verify_runner.c.
module FuzzVerifyExec
  module_function

  def read_tar_entries(io)
    entries = []
    loop do
      hdr = io.read(512)
      break if hdr.nil? || hdr.bytesize < 512 || hdr.bytes.all?(&:zero?)

      name = hdr[0, 100].split("\0", 2).first.to_s
      size_oct = hdr[124, 12].split("\0", 2).first.to_s.strip
      typeflag = hdr[156, 1]
      prefix = hdr[345, 155].split("\0", 2).first.to_s
      full_name = prefix.empty? ? name : "#{prefix}/#{name}"
      size = size_oct.empty? ? 0 : size_oct.to_i(8)
      data = size > 0 ? (io.read(size) || "".b) : "".b
      pad = (512 - (size % 512)) % 512
      io.read(pad) if pad > 0
      next unless ["\0", "0", ""].include?(typeflag) && !full_name.empty?

      entries << { name: File.basename(full_name), data: data }
    end
    entries
  end

  def read_pack_entries(path)
    entries = []
    File.open(path, "rb") do |io|
      until io.eof?
        hdr = io.read(8)
        break if hdr.nil? || hdr.bytesize < 8

        nlen, dlen = hdr.unpack("VV")
        name = io.read(nlen)
        data = io.read(dlen)
        break if name.nil? || data.nil? || name.bytesize < nlen || data.bytesize < dlen

        entries << { name: File.basename(name), data: data }
      end
    end
    entries
  end

  def extract_headline(output)
    output.to_s.each_line do |ln|
      s = ln.strip
      next if s.empty?
      return s[0, 255] if s.match?(/SUMMARY:|ERROR:|runtime error:|Assertion|\[BUG\]|\[FATAL\]|INVARIANT\[|CRASH\[|SEGV|AddressSanitizer|UndefinedBehaviorSanitizer/)
    end
    first = output.to_s.each_line.map(&:strip).find { |s| !s.empty? }
    (first || "")[0, 255]
  end

  def run_one(binary, data, timeout_sec)
    tmp = Tempfile.new(["pf-exec-", ".bin"])
    tmp.binmode
    tmp.write(data)
    tmp.flush
    tmp.close

    out_r, out_w = IO.pipe
    pid = Process.spawn(binary, tmp.path, out: out_w, err: out_w, pgroup: true)
    out_w.close

    output = +"".b
    reader = Thread.new do
      begin
        while (chunk = out_r.read(8192))
          output << chunk if output.bytesize < 262_144
        end
      rescue IOError
        nil
      ensure
        out_r.close unless out_r.closed?
      end
    end

    timed_out = false
    status = nil
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout_sec
    loop do
      wpid, st = Process.waitpid2(pid, Process::WNOHANG)
      if wpid
        status = st
        break
      end
      if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
        timed_out = true
        begin
          Process.kill("KILL", -pid)
        rescue Errno::ESRCH
          nil
        end
        _, status = Process.waitpid2(pid)
        break
      end
      sleep 0.01
    end
    reader.join(0.5)
    text = output.force_encoding("UTF-8").scrub("?")
    exit_status = status&.exited? ? status.exitstatus : -1
    term_signal = status&.signaled? ? status.termsig : 0
    ok = !timed_out && exit_status == 0 && term_signal == 0
    { ok: ok, timed_out: timed_out, exit_status: exit_status, signal: term_signal, output: text }
  ensure
    tmp&.unlink
  end

  def run(argv = ARGV)
    opts = {
      binary: nil,
      timeout: 5,
      max_failures: 0,
      extract_dir: nil,
      quiet: false,
      verbose: false,
      json: false,
      tar: nil,
      packs: []
    }
    parser = OptionParser.new do |op|
      op.on("--binary PATH") { |v| opts[:binary] = v }
      op.on("--timeout SEC", Integer) { |v| opts[:timeout] = [v, 1].max }
      op.on("--max-failures N", Integer) { |v| opts[:max_failures] = [v, 0].max }
      op.on("--extract-dir DIR") { |v| opts[:extract_dir] = v }
      op.on("--quiet") { opts[:quiet] = true }
      op.on("--verbose") { opts[:verbose] = true }
      op.on("--json") { opts[:json] = true }
      op.on("--tar PATH") { |v| opts[:tar] = v }
      op.on("--pack PATH") { |v| opts[:packs] << v }
    end
    files = parser.parse(argv)
    abort "verify_exec.rb: --binary is required" if opts[:binary].nil? || opts[:binary].empty?

    entries = []
    files.each do |f|
      next unless File.file?(f)

      entries << { name: File.basename(f), data: File.binread(f) }
    end
    opts[:packs].each do |p|
      entries.concat(read_pack_entries(p)) if File.file?(p)
    end
    if opts[:tar] == "-"
      $stdin.binmode
      entries.concat(read_tar_entries($stdin))
    elsif opts[:tar] && File.file?(opts[:tar])
      File.open(opts[:tar], "rb") { |io| entries.concat(read_tar_entries(io)) }
    end

    failures = []
    passed = 0
    timed_out_count = 0
    FileUtils.mkdir_p(opts[:extract_dir]) if opts[:extract_dir]

    entries.each do |ent|
      res = run_one(opts[:binary], ent[:data], opts[:timeout])
      if res[:ok]
        passed += 1
        next
      end

      timed_out_count += 1 if res[:timed_out]
      headline = extract_headline(res[:output])
      failures << {
        "name" => ent[:name],
        "size_bytes" => ent[:data].bytesize,
        "timed_out" => res[:timed_out],
        "exit_status" => res[:exit_status],
        "signal" => res[:signal],
        "headline" => headline,
        "output" => opts[:verbose] ? res[:output] : res[:output][0, 1024]
      }
      if opts[:extract_dir]
        safe = ent[:name].gsub(%r{[^A-Za-z0-9._:+-]}, "_")
        File.binwrite(File.join(opts[:extract_dir], safe), ent[:data])
      end
      break if opts[:max_failures] > 0 && failures.size >= opts[:max_failures]
    end

    checked = passed + failures.size
    if opts[:json]
      puts JSON.generate(
        "total" => entries.size,
        "checked" => checked,
        "passed" => passed,
        "failed" => failures.size,
        "timed_out" => timed_out_count,
        "failures" => failures
      )
    elsif failures.empty?
      puts "PASS: #{passed}/#{entries.size} inputs passed"
    else
      puts "FAIL: #{failures.size}/#{checked} inputs failed (#{passed} passed, #{timed_out_count} timed out; #{entries.size} total)"
      failures.each_with_index do |f, i|
        if f["timed_out"]
          puts "  [#{i + 1}] #{f["name"]} (#{f["size_bytes"]} B) TIMEOUT (#{opts[:timeout]}s)"
        else
          puts "  [#{i + 1}] #{f["name"]} (#{f["size_bytes"]} B) sig=#{f["signal"]} exit=#{f["exit_status"]} #{f["headline"]}"
        end
        if !opts[:quiet] && !f["output"].to_s.empty?
          $stderr.puts f["output"]
        end
      end
    end

    failures.empty? ? 0 : 1
  end
end

exit(FuzzVerifyExec.run(ARGV)) if __FILE__ == $PROGRAM_NAME
