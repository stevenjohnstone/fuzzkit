# frozen_string_literal: true

require "fileutils"
require "open3"
require "tmpdir"
require "tempfile"

module Triage
  # Parses self-framed persistent-mode crash ring logs (`crash-ring.rb`),
  # delta-reduces a stateful multi-input sequence to the minimal subset that
  # still crashes the target, and collapses it into a single standalone `.rb`
  # reproducer that can then be minimized by `Triage::Minimizer` / `AstReducer`.
  module RingMinimizer
    BANNER_RE = /\G# ========== CRASH pid=(\d+) sig=(\d+) seq=(\d+)(?: count=(\d+))? ==========\r?\n/
    INPUT_FRAMED_RE = /\G\r?\n?# --- RING_INPUT (\d+) len=(\d+) ---\r?\n/
    INPUT_LEGACY_RE = /\G\r?\n?# --- RING_INPUT (\d+) ---\r?\n/

    CrashRecord = Struct.new(:pid, :sig, :seq, :inputs, keyword_init: true)

    module_function

    # Parse a crash-ring log file into an array of CrashRecord structs.
    # Supports both self-framed (`len=<bytes>`) and legacy unframed entries.
    def parse_log(path)
      return [] unless path && File.file?(path)

      data = File.binread(path)
      records = []
      pos = 0
      len = data.bytesize

      while pos < len
        idx = data.index("# ========== CRASH ", pos)
        break unless idx

        m = BANNER_RE.match(data, idx)
        unless m
          pos = idx + 19
          next
        end

        pid = m[1].to_i
        sig = m[2].to_i
        seq = m[3].to_i
        expected_count = m[4]&.to_i
        cur = m.end(0)
        inputs = []

        if expected_count
          expected_count.times do
            im = INPUT_FRAMED_RE.match(data, cur)
            break unless im

            ilen = im[2].to_i
            start_off = im.end(0)
            break if start_off + ilen > len

            inputs << data.byteslice(start_off, ilen)
            cur = start_off + ilen
          end
        else
          # Legacy unframed fallback: slice up to next RING_INPUT or CRASH banner.
          next_banner = data.index("# ========== CRASH ", cur) || len
          chunk = data.byteslice(cur, next_banner - cur)
          parts = chunk.split(/\r?\n?# --- RING_INPUT \d+ ---\r?\n/)
          parts.shift if parts.first&.empty?
          inputs = parts
          cur = next_banner
        end

        records << CrashRecord.new(pid: pid, sig: sig, seq: seq, inputs: inputs) unless inputs.empty?
        pos = cur
      end

      records
    end

    # Locate ring sequences whose final input matches `crash_bytes`.
    def find_matching_sequences(log_path, crash_bytes)
      return [] unless crash_bytes && !crash_bytes.empty?

      parse_log(log_path).select { |rec| rec.inputs.last == crash_bytes }.map(&:inputs)
    end

    # Stage 1: ddmin over the sequence of inputs (keeping the last input as
    # anchor when needed, and dropping irrelevant preceding inputs).
    # `oracle` receives an Array<String> of input byte strings and returns true
    # if running them sequentially in one VM reproduces the crash.
    def reduce_sequence(inputs, &oracle)
      return inputs if inputs.size <= 1
      return [inputs.last] if oracle.call([inputs.last])

      # ddmin over prefix inputs [0...-1] while always keeping inputs.last
      prefix = inputs[0...-1].dup
      trigger = inputs.last
      n = 2

      while prefix.size >= 1
        chunk_size = (prefix.size.to_f / n).ceil
        reduced = false

        i = 0
        while i < prefix.size
          cand_prefix = prefix[0...i] + prefix[(i + chunk_size)..].to_a
          if oracle.call(cand_prefix + [trigger])
            prefix = cand_prefix
            n = [n - 1, 2].max
            reduced = true
            break
          end
          i += chunk_size
        end

        next if reduced

        if n < prefix.size
          n = [n * 2, prefix.size].min
        else
          break
        end
      end

      prefix + [trigger]
    end

    # Stage 2: collapse a reduced multi-input sequence `[setup..., trigger]`
    # into a single standalone Ruby file by wrapping each prefix input in
    # `begin ... rescue Exception; end` (mirroring `vm.rescueISeq`).
    # Returns the collapsed String if `single_oracle.call(code)` returns true,
    # else nil.
    def collapse_to_standalone(inputs, &single_oracle)
      return nil if inputs.empty?
      return inputs.last if inputs.size == 1 && single_oracle.call(inputs.last)

      prefix = inputs[0...-1]
      trigger = inputs.last.b

      # Try plain rescue-wrapped concatenation first (handles SyntaxError-free prefixes).
      wrapped = prefix.map { |src| "begin\n".b + src.b + "\nrescue Exception\nend\n".b }.join + "\n".b + trigger
      return wrapped if single_oracle.call(wrapped)

      # Fallback: eval each prefix string so even SyntaxError prefixes don't break parsing.
      eval_wrapped = prefix.map { |src| "begin; eval(#{src.inspect}); rescue Exception; end\n".b }.join + "\n".b + trigger
      return eval_wrapped if single_oracle.call(eval_wrapped)

      nil
    end

    # End-to-end recovery for an unreproducible persistent-mode crash:
    # locates matching ring sequence(s) in `ring_log_path`, ddmins the sequence
    # against `executable`, and collapses it to a standalone `.rb` String.
    def recover_standalone(crash_bytes, ring_log_path, executable, env: {}, timeout_s: 5)
      return nil unless ring_log_path && File.file?(ring_log_path) && executable && File.executable?(executable)

      seqs = find_matching_sequences(ring_log_path, crash_bytes)
      return nil if seqs.empty?

      Dir.mktmpdir("triage-ring-") do |dir|
        run_seq = lambda do |seq|
          paths = seq.each_with_index.map do |bytes, idx|
            p = File.join(dir, "in_#{idx}.rb")
            File.binwrite(p, bytes)
            p
          end
          _, _, st = Open3.capture3(env, "timeout", "#{timeout_s}s", executable, *paths)
          !st.success? && st.exitstatus != 124
        end

        run_single = lambda do |code|
          p = File.join(dir, "combined.rb")
          File.binwrite(p, code)
          _, _, st = Open3.capture3(env, "timeout", "#{timeout_s}s", executable, p)
          !st.success? && st.exitstatus != 124
        end

        seqs.each do |seq|
          next unless run_seq.call(seq)

          reduced = reduce_sequence(seq, &run_seq)
          standalone = collapse_to_standalone(reduced, &run_single)
          return standalone if standalone
        end
      end

      nil
    end

    # Locate a workspace crash-ring log near `triage_dir` or `crash_dir`.
    def locate_ring_log(triage_dir: nil, crash_dir: nil)
      candidates = []
      candidates << ENV["ZRUBY_CRASH_RING_LOG"] if ENV["ZRUBY_CRASH_RING_LOG"] && !ENV["ZRUBY_CRASH_RING_LOG"].empty?
      [triage_dir, crash_dir].compact.each do |d|
        cur = File.expand_path(d)
        4.times do
          candidates << File.join(cur, "logs", "crash-ring.rb")
          parent = File.dirname(cur)
          break if parent == cur

          cur = parent
        end
      end
      candidates.find { |p| File.file?(p) && File.size(p) > 0 }
    end
  end
end

if $PROGRAM_NAME == __FILE__
  if ARGV.size < 2
    warn "Usage: ruby #{$PROGRAM_NAME} <crash-ring.rb> <fuzzer_binary> [out_dir]"
    exit 2
  end

  log_path, exe, out_dir = ARGV[0], ARGV[1], ARGV[2]
  records = Triage::RingMinimizer.parse_log(log_path)
  puts "Parsed #{records.size} crash ring records from #{log_path}"

  seen_sigs = {}
  Dir.mktmpdir("ring-harvest-") do |dir|
    records.each_with_index do |rec, i|
      last = rec.inputs.last
      next unless last

      # Quick check on last input alone first, then full sequence
      p = File.join(dir, "probe.rb")
      File.binwrite(p, last)
      _, err, st = Open3.capture3("timeout", "5s", exe, p)
      standalone = nil
      if !st.success? && st.exitstatus != 124
        standalone = last
      else
        paths = rec.inputs.each_with_index.map do |b, k|
          fp = File.join(dir, "s_#{k}.rb")
          File.binwrite(fp, b)
          fp
        end
        _, err, st = Open3.capture3("timeout", "5s", exe, *paths)
        next if st.success? || st.exitstatus == 124

        sig_line = (err.lines.find { |l| l.include?("panic:") || l.include?("ERROR:") } || err.lines.first || "sig=#{rec.sig}").strip
        frame = err.lines.find { |l| l.include?(".zig:") || l.include?(".c:") }&.strip.to_s
        next if seen_sigs["#{sig_line} | #{frame}"]

        reduced = Triage::RingMinimizer.reduce_sequence(rec.inputs) do |seq|
          sp = seq.each_with_index.map do |b, k|
            fp = File.join(dir, "r_#{k}.rb")
            File.binwrite(fp, b)
            fp
          end
          _, _, s2 = Open3.capture3("timeout", "5s", exe, *sp)
          !s2.success? && s2.exitstatus != 124
        end
        standalone = Triage::RingMinimizer.collapse_to_standalone(reduced) do |code|
          File.binwrite(p, code)
          _, _, s2 = Open3.capture3("timeout", "5s", exe, p)
          !s2.success? && s2.exitstatus != 124
        end
      end

      sig_line = (err.lines.find { |l| l.include?("panic:") || l.include?("ERROR:") } || err.lines.first || "sig=#{rec.sig}").strip
      frame = err.lines.find { |l| l.include?(".zig:") || l.include?(".c:") }&.strip.to_s
      key = "#{sig_line} | #{frame}"
      next if seen_sigs[key]

      seen_sigs[key] = true
      puts "[UNIQUE ##{seen_sigs.size}] (record #{i}, seq=#{rec.seq}) #{key}"
      if standalone && out_dir
        FileUtils.mkdir_p(out_dir)
        out_path = File.join(out_dir, format("ring_%03d.rb", seen_sigs.size))
        File.binwrite(out_path, standalone)
        puts "  saved standalone repro (#{standalone.bytesize}B) -> #{out_path}"
      end
    end
  end
  puts "Done: #{seen_sigs.size} unique crash signatures."
end
