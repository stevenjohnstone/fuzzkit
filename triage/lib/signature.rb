# frozen_string_literal: true

module FuzzTriage
  # In-process crash output normalizer and XXH64 (seed 0) digest implementation
  # maintaining byte-for-byte parity with `triage/signature.sh` without spawning
  # external `bash | sed | awk | xxh64sum | cut` pipelines on every crash/probe.
  module Signature
    MASK64 = 0xffffffffffffffff
    PRIME64_1 = 0x9e3779b185ebca87
    PRIME64_2 = 0xc2b2ae3d27d4eb4f
    PRIME64_3 = 0x165667b19e3779f9
    PRIME64_4 = 0x85ebca77c2b2ae63
    PRIME64_5 = 0x27d4eb2f165667c5

    INV_PREFIX = "INVARIANT[".b.freeze
    HANG_PREFIX = "HANG[stack]: ".b.freeze
    EXEC_SUCCESS = "Execution successful.".b.freeze
    RT_ERR_MARKER = ": runtime error: ".b.freeze
    DIFF_HANDLER = "diff_fatal_signal_handler".b.freeze
    COMPILE_HANDLER = "compile_fatal_signal_handler".b.freeze
    SIGRETURN_1 = "__kernel_rt_sigreturn".b.freeze
    SIGRETURN_2 = "__restore_rt".b.freeze

    module_function

    def rotl64(val, bits)
      (((val << bits) & MASK64) | (val >> (64 - bits)))
    end

    def round64(acc, input)
      acc = (acc + ((input * PRIME64_2) & MASK64)) & MASK64
      acc = rotl64(acc, 31)
      (acc * PRIME64_1) & MASK64
    end

    def merge_round64(acc, val)
      val = round64(0, val)
      acc ^= val
      (((acc * PRIME64_1) & MASK64) + PRIME64_4) & MASK64
    end

    def xxh64(data, seed = 0)
      bytes = data.b
      len = bytes.bytesize
      pos = 0

      if len >= 32
        v1 = (seed + PRIME64_1 + PRIME64_2) & MASK64
        v2 = (seed + PRIME64_2) & MASK64
        v3 = seed & MASK64
        v4 = (seed - PRIME64_1) & MASK64
        limit = len - 32
        while pos <= limit
          v1 = round64(v1, bytes.unpack1("Q<", offset: pos))
          v2 = round64(v2, bytes.unpack1("Q<", offset: pos + 8))
          v3 = round64(v3, bytes.unpack1("Q<", offset: pos + 16))
          v4 = round64(v4, bytes.unpack1("Q<", offset: pos + 24))
          pos += 32
        end
        h64 = (rotl64(v1, 1) + rotl64(v2, 7) + rotl64(v3, 12) + rotl64(v4, 18)) & MASK64
        h64 = merge_round64(h64, v1)
        h64 = merge_round64(h64, v2)
        h64 = merge_round64(h64, v3)
        h64 = merge_round64(h64, v4)
      else
        h64 = (seed + PRIME64_5) & MASK64
      end

      h64 = (h64 + len) & MASK64

      while pos + 8 <= len
        k1 = round64(0, bytes.unpack1("Q<", offset: pos))
        h64 ^= k1
        h64 = (((rotl64(h64, 27) * PRIME64_1) & MASK64) + PRIME64_4) & MASK64
        pos += 8
      end

      if pos + 4 <= len
        u32 = bytes.unpack1("V", offset: pos)
        h64 ^= (u32 * PRIME64_1) & MASK64
        h64 = (((rotl64(h64, 23) * PRIME64_2) & MASK64) + PRIME64_3) & MASK64
        pos += 4
      end

      while pos < len
        b = bytes.getbyte(pos)
        h64 ^= (b * PRIME64_5) & MASK64
        h64 = (rotl64(h64, 11) * PRIME64_1) & MASK64
        pos += 1
      end

      h64 ^= h64 >> 33
      h64 = (h64 * PRIME64_2) & MASK64
      h64 ^= h64 >> 29
      h64 = (h64 * PRIME64_3) & MASK64
      h64 ^= h64 >> 32
      h64
    end

    def xxh64_hex(data, seed = 0)
      format("%016x", xxh64(data, seed))
    end

    def normalize_line(raw_line)
      line = raw_line.dup
      line.delete_suffix!("\n".b)

      return nil if line == EXEC_SUCCESS
      return nil if line.start_with?("Reading ".b) && line.match?(/\AReading [0-9]+ bytes from /n)
      return nil if line.include?(DIFF_HANDLER) || line.include?(COMPILE_HANDLER)
      return nil if line.include?(SIGRETURN_1) || line.include?(SIGRETURN_2)
      if line.include?("rb_".b) &&
         line.match?(/\((?:rb_print_backtrace|rb_vm_bugreport|rb_bug_without_die_internal|rb_bug_context|rb_bug_for_fatal_signal|rb_bug)(?:\+0x[0-9a-fA-F]+)?\)/n)
        return nil
      end
      return nil if line.start_with?("ruby ".b) && line.match?(/\Aruby [0-9]+\.[0-9]+.* \[[^\]]+\]\z/n)
      if line.start_with?("-- ".b) &&
         line.match?(/\A-- (?:Control frame|Ruby level backtrace|Threading|C level backtrace|Machine register|Other runtime) information -+\z/n)
        return nil
      end
      return nil if line.start_with?("c:".b) && line.match?(/\Ac:[0-9]{4} p:/n)
      if line.include?(":in ".b) && line.match?(/\A(?:-e|<compiled>|fuzz\.rb|<internal:[^>]+>):[0-9]+:in /n)
        return nil
      end
      if line.include?(": warning: ".b) && line.match?(/\A(?:-e|<compiled>|fuzz\.rb|[^:]+:[0-9]+): warning: /n)
        return nil
      end
      if line.include?("WARNING:".b) &&
         line.match?(/\A==[0-9]+==WARNING: (?:failed to fork|Failed to use and restart external symbolizer)/n)
        return nil
      end
      if (line.start_with?("Total ractor count: ".b) || line.start_with?("Ruby thread count for this ractor: ".b)) &&
         line.match?(/\A(?:Total ractor count|Ruby thread count for this ractor): [0-9]+\z/n)
        return nil
      end

      line.sub!(/\A[^:]+(?::[0-9]+)?: \[BUG\] /n, "[BUG] ".b) if line.include?(": [BUG] ".b)
      line.sub!(/\Athread [0-9]+ panic: /n, "panic: ".b) if line.include?("panic: ".b)
      line.sub!(/\A([ \t]*#[0-9]+[ \t][^()]*) \(.*\) (at|from) /n, '\1 () \2 ') if line.include?("#".b)

      line.sub!(/\A(?:[^ :]+\/)?fuzz(?:\.[A-Za-z0-9_.-]+)*:/n, "fuzz_bin:")
      line.gsub!(/(?:\/?[^ ("']+\/)?(?:build|bin)\/fuzz(?:\.[A-Za-z0-9_.-]+)*/n, "fuzz_bin")
      line.gsub!(/\.[A-Za-z0-9_]+-work-[A-Za-z0-9_.-]+/n, ".work")
      line.gsub!(/(?:\/[^ ("']+)?\/lib\/std\//n, "zig/std/")
      line.gsub!(/(?:\/?[^ ("']+\/)?build\/[A-Za-z0-9_.-]+/n, "fuzz_bin")
      line.gsub!(/__func_[0-9]+/n, "__func_N")
      line.gsub!(/\bindex [0-9]+, len [0-9]+\b/n, "index N, len N")
      line.gsub!(/\bstart [0-9]+, end [0-9]+\b/n, "start N, end N")
      line.gsub!(/(?:fuzz_bin\/\.\.\/(?:cruby|mruby)-src\/|\.\.\/(?:cruby|mruby)-src\/|\/opt\/ruby\/)/n, "src/")
      line.sub!(/ \[detail: .*\]\z/n, "")
      if line.match?(/\A[ \t]*#[0-9]+[ \t]+0x[0-9a-fA-F]+[ \t]+\(/n)
        line.sub!(/\+0x([0-9a-fA-F]+)\)/n, '+OFF_\1)')
      end
      line.gsub!(/0x[0-9a-fA-F]+/n, "")
      line.gsub!(/\+OFF_/n, "+0x")

      if line.include?(RT_ERR_MARKER)
        nil while line.sub!(/(: runtime error: .*[^A-Za-z0-9_])-?[0-9]+/n, '\1')
      end

      line.gsub!(/(READ|WRITE) of size [0-9]+/n, '\1 of size N')
      line.gsub!(/==[0-9]+==/n, "")
      line.gsub!(/T[0-9]+/n, "")
      line.gsub!(/[0-9]+ byte\(s\)/n, "")
      line.gsub!(/[0-9]+ object\(s\)/n, "")
      line.gsub!(/[0-9]+ bytes/n, "")
      line.gsub!(/[0-9]+-byte/n, "")
      line
    end

    def summarize_jit_diff_outcome(raw_val)
      s = raw_val.to_s.b.force_encoding(Encoding::UTF_8)
      s = s.scrub("?").strip
      return "UNKNOWN" if s.empty?
      return "EXC:#{Regexp.last_match(1)}" if s =~ /\AEXC\|([^|]+)/

      if s =~ /\AOK\|([^|]+)\|([^|]+)/
        r1 = Regexp.last_match(1)
        r2 = Regexp.last_match(2)
        [r1, r2].each do |r|
          return "CERR:#{Regexp.last_match(1)}" if r =~ /\ACERR:([^|,\]\s]+)/
        end
        t1 = r1[/\A([A-Za-z0-9_]+)/, 1] || "VAL"
        return "OK:#{t1}"
      end

      s[/\A([A-Za-z0-9_]+)/, 1] || "UNKNOWN"
    end

    def extract_jit_diff_invariant(raw_output)
      raw = raw_output.to_s.b
      return nil unless raw.include?("[BUG] [jit-diff] interp vs ".b)

      mode = nil
      interp_val = nil
      other_val = nil
      raw.each_line("\n".b) do |raw_line|
        s = raw_line.delete_suffix("\n".b).delete_suffix("\r".b)
        if mode.nil?
          if s =~ /\[BUG\] \[jit-diff\] interp vs ([A-Za-z0-9_]+) mismatch:/n
            mode = Regexp.last_match(1)
          end
        elsif interp_val.nil? && s =~ /\A[ \t]*interp:[ \t]*(.+)\z/n
          interp_val = Regexp.last_match(1)
        elsif other_val.nil? && s =~ /\A[ \t]*#{Regexp.escape(mode)}:[ \t]*(.+)\z/n
          other_val = Regexp.last_match(1)
          break
        end
      end
      return nil unless mode && interp_val && other_val

      cls_a = summarize_jit_diff_outcome(interp_val)
      cls_b = summarize_jit_diff_outcome(other_val)
      "INVARIANT[jit_diff]: mode=#{mode} interp=#{cls_a} other=#{cls_b}"
    end

    def normalized_payload(raw_output, siglines = 10)
      raw = raw_output.to_s.b
      return "".b if raw.empty?

      if (jd_inv = extract_jit_diff_invariant(raw))
        return "#{jd_inv}\n".b
      end

      max_lines = siglines.to_i
      may_have_invariant = raw.include?(INV_PREFIX) || raw.include?(HANG_PREFIX)
      zig_panic_off = (!may_have_invariant && raw.include?("panic: ".b)) ? (raw =~ /^thread [0-9]+ panic: /n) : nil
      scan_src = zig_panic_off ? raw.byteslice(zig_panic_off..) : raw
      kept = []
      nr = 0

      scan_src.each_line("\n".b) do |raw_line|
        norm = normalize_line(raw_line)
        next if norm.nil?

        nr += 1
        if may_have_invariant && (norm.start_with?(INV_PREFIX) || norm.start_with?(HANG_PREFIX))
          return "#{norm}\n".b
        end

        kept << norm if nr <= max_lines
        break if !may_have_invariant && nr >= max_lines
      end

      return "".b if kept.empty?

      kept << "".b
      kept.join("\n".b)
    end

    def compute(raw_output, siglines = 10)
      xxh64_hex(normalized_payload(raw_output, siglines))
    end
  end
end
