#!/usr/bin/env ruby
# frozen_string_literal: true

# Live Bytecode-to-Raw-Tar Bridge Exporter for `campaigns/rubygems_tar_hybrid.rb`.
#
# Watches a `rubygems_tar_gen` AFL++ sync directory (`<sync_dir>/*/queue/id:*`),
# executes `RubyAflHarness.generate_tar(raw)` inside the statically linked
# `fuzz.tar_gen.fast` binary (`--ruby-script`), deduplicates the resulting tar
# archives by 64-bit FNV-1a, and atomically writes them into `<out_seeds_dir>`
# with `harnesses/rubygems_tar/harness.rb`'s 2-byte header (mode 3 = raw tar ->
# gzip -> sandboxed `extract_tar_gz`) so AFL++ `-F` foreign sync workers mutate
# valid multi-entry tar archives at the raw byte level.
#
# Usage:
#   ruby harnesses/rubygems_tar_gen/bridge_exporter.rb <gen_sync_dir> <out_seeds_dir> [--once]

require "fileutils"

unless defined?(AflFuzz)
  bin_dir = ENV["FUZZ_BIN_DIR"].to_s
  gram_bin = ENV["FUZZ_GRAMMAR_BIN"].to_s
  cand = if !bin_dir.empty? && !gram_bin.empty?
           File.join(bin_dir, gram_bin)
         elsif !ENV["FUZZ_BRIDGE_BIN"].to_s.empty?
           ENV["FUZZ_BRIDGE_BIN"].to_s
         end
  exec(cand, "--ruby-script", File.expand_path(__FILE__), *ARGV) if cand && File.executable?(cand)
end

require_relative "harness"

module TarGenBridge
  MAX_TRACKED_HASHES = 50_000
  POLL_INTERVAL_SEC = 3.0

  module_function

  def fnv1a_64_hex(str)
    h = 0xcbf29ce484222325
    str.each_byte do |b|
      h ^= b
      h = (h * 0x100000001b3) & 0xffffffffffffffff
    end
    format("%016x", h)
  end

  def run(argv)
    once = argv.delete("--once") ? true : false
    sync_dir = argv[0]
    out_dir = argv[1]
    abort("usage: bridge_exporter.rb <gen_sync_dir> <out_seeds_dir> [--once]") unless sync_dir && out_dir

    max_size = Integer(ENV.fetch("FUZZ_MAX_INPUT_SIZE", "8192"))
    max_payload = [max_size - 2, 512].max
    FileUtils.mkdir_p(out_dir)

    stop = false
    %w[INT TERM].each { |sig| trap(sig) { stop = true } }

    seen_queue = {}
    seen_hashes = {}
    exported = 0

    loop do
      new_in_pass = 0
      Dir.glob(File.join(sync_dir, "*", "queue", "id:*")).sort.each do |qfile|
        break if stop
        next if seen_queue[qfile]

        seen_queue[qfile] = true
        raw = begin
          File.binread(qfile)
        rescue SystemCallError
          next
        end

        tar_bytes, run_flags = begin
          RubyAflHarness.generate_tar(raw)
        rescue StandardError
          next
        end
        next if tar_bytes.empty? || tar_bytes.bytesize > max_payload

        digest = fnv1a_64_hex(tar_bytes)
        next if seen_hashes[digest]

        seen_hashes.clear if seen_hashes.size >= MAX_TRACKED_HASHES
        seen_hashes[digest] = true

        # Export with rubygems_tar/harness.rb 2-byte header:
        #   byte 0: mode 3 (raw tar -> gzip -> extract_tar_gz) + opt_bit (double_extract)
        #   byte 1: extra_flags (dir_mode / pattern)
        b0 = 3 | (run_flags & 0x04)
        b1 = run_flags & 0x03
        framed = [b0, b1].pack("CC") + tar_bytes

        dst = File.join(out_dir, "tar_#{digest}")
        next if File.exist?(dst)

        tmp = "#{dst}.tmp.#{Process.pid}"
        begin
          File.binwrite(tmp, framed)
          File.rename(tmp, dst)
          exported += 1
          new_in_pass += 1
        rescue SystemCallError
          FileUtils.rm_f(tmp)
        end
      end

      if new_in_pass > 0 || once
        warn "[tar_bridge] exported #{new_in_pass} new tar archive(s) (total=#{exported}, queue_seen=#{seen_queue.size})"
      end

      break if once || stop

      sleep POLL_INTERVAL_SEC
    end
  end
end

TarGenBridge.run(ARGV.dup) if __FILE__ == $PROGRAM_NAME
