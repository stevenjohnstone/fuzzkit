#!/usr/bin/env ruby
# frozen_string_literal: true

# Live Bytecode-to-Raw-XML Bridge Exporter for `campaigns/ox_hybrid.rb`.
#
# Watches an `ox_gen` AFL++ sync directory (`<sync_dir>/*/queue/id:*`),
# executes `OxXmlGen.generate(raw)` to materialize well-formed XML documents,
# deduplicates them by 64-bit FNV-1a, and atomically writes them into
# `<out_seeds_dir>` so AFL++ `-F` foreign sync workers mutate valid XML at the
# raw byte level under `fuzz.ox.*`.
#
# Usage:
#   ruby harnesses/ox_gen/bridge_exporter.rb <gen_sync_dir> <out_seeds_dir> [--once]

require "fileutils"
require_relative "xml_gen"

module OxGenBridge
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

    max_size = Integer(ENV.fetch("FUZZ_MAX_INPUT_SIZE", "4096"))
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

        xml = begin
          OxXmlGen.generate(raw)
        rescue StandardError
          next
        end
        next if xml.empty? || xml.bytesize > max_size

        digest = fnv1a_64_hex(xml)
        next if seen_hashes[digest]

        seen_hashes.clear if seen_hashes.size >= MAX_TRACKED_HASHES
        seen_hashes[digest] = true

        dst = File.join(out_dir, "xml_#{digest}")
        next if File.exist?(dst)

        tmp = "#{dst}.tmp.#{Process.pid}"
        begin
          File.binwrite(tmp, xml)
          File.rename(tmp, dst)
          exported += 1
          new_in_pass += 1
        rescue SystemCallError
          begin
            File.delete(tmp)
          rescue SystemCallError
            nil
          end
        end
      end

      if new_in_pass > 0 || once
        warn "[ox_gen_bridge] exported=#{exported} (+#{new_in_pass}) queue_seen=#{seen_queue.size}"
      end
      break if once || stop

      sleep POLL_INTERVAL_SEC
    end
  end
end

OxGenBridge.run(ARGV.dup) if __FILE__ == $PROGRAM_NAME
