#!/usr/bin/env ruby
# frozen_string_literal: true

# Generic Live Bytecode-to-Raw Bridge Exporter.
#
# Watches a bytecode-generator AFL++ sync directory (`<sync_dir>/*/queue/id:*`),
# invokes a configured Ruby generator module (`FUZZ_BRIDGE_GENERATOR`, exposing
# `.generate(raw)` or `.format(raw)`), deduplicates synthesized outputs by
# 64-bit FNV-1a, and atomically writes them into `<out_seeds_dir>` so AFL++ `-F`
# foreign sync workers mutate valid artifacts at the raw byte level.
#
# Usage:
#   FUZZ_BRIDGE_GENERATOR=harnesses/ox_gen/xml_gen.rb \
#     ruby runtime/bytecode_bridge.rb <gen_sync_dir> <out_seeds_dir> [--once]

require "fileutils"

module RubyFuzz
  module BytecodeBridge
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

    def load_generator(path)
      abs = File.expand_path(path.to_s)
      abort("bytecode_bridge: generator not found: #{abs}") unless File.file?(abs)

      mod = Module.new
      mod.module_eval(File.read(abs, encoding: "UTF-8"), abs, 1)
      return mod if mod.respond_to?(:generate) || mod.respond_to?(:format)

      mod.constants(false).each do |cname|
        val = mod.const_get(cname, false)
        return val if val.respond_to?(:generate) || val.respond_to?(:format)
      end

      abort("bytecode_bridge: #{abs} does not define a module/class responding to .generate or .format")
    end

    def synthesize(gen, raw)
      if gen.respond_to?(:generate)
        gen.generate(raw)
      else
        gen.format(raw)
      end
    end

    def run(argv)
      once = argv.delete("--once") ? true : false
      sync_dir = argv[0]
      out_dir = argv[1]
      abort("usage: bytecode_bridge.rb <gen_sync_dir> <out_seeds_dir> [--once]") unless sync_dir && out_dir

      gen_path = ENV["FUZZ_BRIDGE_GENERATOR"].to_s.strip
      abort("bytecode_bridge: FUZZ_BRIDGE_GENERATOR env var is required") if gen_path.empty?

      gen = load_generator(gen_path)
      prefix = ENV.fetch("FUZZ_BRIDGE_PREFIX", "gen").to_s.gsub(/[^a-zA-Z0-9_-]/, "")
      prefix = "gen" if prefix.empty?
      max_size = Integer(ENV.fetch("FUZZ_MAX_INPUT_SIZE", "4096"))
      label = ENV.fetch("FUZZ_BRIDGE_LABEL", File.basename(gen_path, ".rb"))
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

          out = begin
            synthesize(gen, raw)
          rescue StandardError
            next
          end
          next unless out.is_a?(String) && !out.empty? && out.bytesize <= max_size

          digest = fnv1a_64_hex(out)
          next if seen_hashes[digest]

          seen_hashes.clear if seen_hashes.size >= MAX_TRACKED_HASHES
          seen_hashes[digest] = true

          dst = File.join(out_dir, "#{prefix}_#{digest}")
          next if File.exist?(dst)

          tmp = "#{dst}.tmp.#{Process.pid}"
          begin
            File.binwrite(tmp, out)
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
          warn "[#{label}] exported=#{exported} (+#{new_in_pass}) queue_seen=#{seen_queue.size}"
        end
        break if once || stop

        sleep POLL_INTERVAL_SEC
      end
    end
  end
end

RubyFuzz::BytecodeBridge.run(ARGV.dup) if $PROGRAM_NAME == __FILE__
