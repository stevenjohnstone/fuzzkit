#!/usr/bin/env ruby
# frozen_string_literal: true

# Live Bytecode-to-Text Bridge Exporter for `campaigns/nokogiri_hybrid.rb`.
#
# Watches a `nokogiri_gen` AFL++ sync directory (`<sync_dir>/*/queue/id:*`),
# executes `RubyAflHarness.generate_markup(raw)` inside the statically linked
# `fuzz.nokogiri_gen.fast` binary (`--ruby-script`), deduplicates the resulting
# XML/HTML documents by SHA-256, and atomically writes them into `<seeds_dir>`
# with `harnesses/nokogiri/harness.rb`'s 2-byte header so AFL++ `-F` foreign
# sync workers continuously ingest and mutate structurally rich markup at the
# raw byte level.
#
# Usage:
#   ruby harnesses/nokogiri_gen/bridge_exporter.rb <gen_sync_dir> <out_seeds_dir> [--once]

require "fileutils"

# Re-exec inside the statically linked `fuzz.nokogiri_gen.*` binary so
# Nokogiri's C extension is already preloaded (no dynamic nokogiri.so needed).
unless defined?(AflFuzz)
  bin_dir = ENV["FUZZ_BIN_DIR"].to_s
  gram_bin = ENV["FUZZ_GRAMMAR_BIN"].to_s
  cand = if !bin_dir.empty? && !gram_bin.empty?
           File.join(bin_dir, gram_bin)
         elsif !ENV["FUZZ_BRIDGE_BIN"].to_s.empty?
           ENV["FUZZ_BRIDGE_BIN"].to_s
         end
  if cand && File.executable?(cand)
    exec(cand, "--ruby-script", File.expand_path(__FILE__), *ARGV)
  end
end

noko_lib = File.expand_path("../../tmp/gems/nokogiri/lib", __dir__)
$LOAD_PATH.unshift(noko_lib) if Dir.exist?(noko_lib) && !$LOAD_PATH.include?(noko_lib)

require_relative "harness"

module NokogiriGenBridge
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
    max_payload = [max_size - 2, 64].max
    FileUtils.mkdir_p(out_dir)

    RubyAflHarness.warmup

    stop = false
    %w[INT TERM].each do |sig|
      trap(sig) { stop = true }
    end

    seen_files = {}
    seen_hashes = {}
    exported = 0
    seq = 0

    $stdout.sync = true
    puts "[gen-bridge] watching #{sync_dir}/*/queue -> #{out_dir} (max_size=#{max_size}, once=#{once})"

    loop do
      new_in_pass = 0
      queue_files = Dir.glob(File.join(sync_dir, "*", "queue", "id:*")).sort
      queue_files.each do |qpath|
        break if stop
        next if seen_files[qpath]

        seen_files[qpath] = true
        raw = begin
          File.binread(qpath)
        rescue SystemCallError
          next
        end

        outputs = begin
          RubyAflHarness.generate_markup(raw)
        rescue StandardError
          []
        end

        outputs.each do |markup|
          next if markup.nil? || markup.empty? || markup.bytesize > max_payload

          # Export for HTML5 mode (mode=0, sub=0x03: fragment + mXSS) and/or XML mode (mode=1).
          is_html = markup.start_with?("<!DOCTYPE html", "<!doctype html", "<html")
          headers = is_html ? [[0x00, 0x03], [0x00, 0x02]] : [[0x01, 0x00], [0x00, 0x02]]

          headers.each do |b0, b1|
            payload = [b0, b1].pack("CC") + markup.b
            digest = fnv1a_64_hex(payload)
            next if seen_hashes[digest]

            seen_hashes.clear if seen_hashes.size >= MAX_TRACKED_HASHES
            seen_hashes[digest] = true

            seq += 1
            dst = File.join(out_dir, format("gen_%06d_%s", seq, digest[0, 12]))
            tmp = "#{dst}.tmp.#{Process.pid}"
            begin
              File.binwrite(tmp, payload)
              File.rename(tmp, dst)
              exported += 1
              new_in_pass += 1
            rescue SystemCallError
              File.delete(tmp) if File.exist?(tmp)
            end
          end
        end
      end

      if new_in_pass > 0 || once
        puts "[gen-bridge] queue_seen=#{seen_files.size} exported_total=#{exported} (+#{new_in_pass})"
      end

      break if once || stop

      sleep(POLL_INTERVAL_SEC)
    end
  end
end

NokogiriGenBridge.run(ARGV.dup) if __FILE__ == $PROGRAM_NAME
