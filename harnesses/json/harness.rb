# frozen_string_literal: true

# JSON Round-Trip Fuzzing Harness (`:ruby_afl`).
#
# Targets CRuby's `ext/json` C extension (`json/parser`, `json/generator`) +
# `ext/json/lib/json/**/*.rb` with Prism AST edge instrumentation + `# afl:ijon_*`
# annotations across both SIMD and scalar (`nosimd`) builds.
#
# Input format:
#   Byte 0: parse_flags (bit 0: symbolize_names; bit 1: freeze; bit 2: allow_nan;
#                        bit 3: allow_trailing_comma; bit 4: max_nesting 10/100;
#                        bit 5: ResumableParser; bits 6..7: mode 0..3)
#   Byte 1: gen_flags   (bit 0: ascii_only; bit 1: script_safe/sort_keys;
#                        bit 2: allow_nan; bit 3: pretty; bit 4: strict/rfc8785;
#                        bit 5: JSON::Coder / State; bits 6..7: encoding)
#   Bytes 2..N: JSON payload

require "date"
require "json"

module RubyAflHarness
  ENCODINGS = [Encoding::UTF_8, Encoding::ASCII_8BIT, Encoding::UTF_16LE, Encoding::UTF_16BE].freeze
  ASAN_POISON = "\xBE\xBE\xBE".b.freeze
  DATE_MATCH = { /\A\d{4}-\d{2}-\d{2}\z/ => Date }.freeze
  HAS_CODER = defined?(JSON::Coder) ? true : false
  HAS_RESUMABLE = defined?(JSON::ResumableParser) ? true : false
  CHUNK_SIZES = [1, 3, 7, 16].freeze

  def self.warmup
    JSON.generate(JSON.parse('{"a":1}'))
    @check_gen = ENV.fetch("FUZZ_JSON_CHECK_GEN_ERRORS", "1") != "0"
    @check_reparse = ENV.fetch("FUZZ_JSON_CHECK_REPARSE", "1") != "0"
    @check_eq = ENV.fetch("FUZZ_JSON_CHECK_ROUNDTRIP_EQ", "0") != "0"
  end

  def self.check_leak(obj, max_str, check_poison, depth = 0, budget = [2000], seen = nil)
    return nil if depth > 32 || budget[0] <= 0

    budget[0] -= 1
    case obj
    when String
      return "leak_oracle: asan_uninit_0xbe_in_loaded" if check_poison && obj.b.include?(ASAN_POISON)
      return "leak_oracle: scalar_expansion (#{obj.bytesize} > #{max_str})" if max_str && obj.bytesize > max_str
    when Symbol
      s = obj.name
      return "leak_oracle: asan_uninit_0xbe_in_loaded" if check_poison && s.b.include?(ASAN_POISON)
      return "leak_oracle: scalar_expansion (#{s.bytesize} > #{max_str})" if max_str && s.bytesize > max_str
    when Array
      seen ||= {}
      return nil if seen[obj.object_id]

      seen[obj.object_id] = true
      obj.each do |v|
        r = check_leak(v, max_str, check_poison, depth + 1, budget, seen)
        return r if r
        return nil if budget[0] <= 0
      end
    when Hash
      seen ||= {}
      return nil if seen[obj.object_id]

      seen[obj.object_id] = true
      obj.each do |k, v|
        r = check_leak(k, max_str, check_poison, depth + 1, budget, seen)
        return r if r

        r = check_leak(v, max_str, check_poison, depth + 1, budget, seen)
        return r if r
        return nil if budget[0] <= 0
      end
    end
    nil
  end

  def self.check_error_leak(err, _raw_len, check_poison)
    msg = err.message
    return nil unless msg.is_a?(String)
    return "leak_oracle: asan_uninit_0xbe_in_error_message" if check_poison && msg.b.include?(ASAN_POISON)

    nil
  end

  def self.deep_eq?(a, b, depth = 0, budget = [2000])
    return true if a.equal?(b)
    return true if depth > 32 || budget[0] <= 0

    budget[0] -= 1
    if a.is_a?(Float) && b.is_a?(Float)
      return true if a.nan? && b.nan?

      return a == b
    end
    if a.is_a?(Array) && b.is_a?(Array)
      return false unless a.size == b.size

      return a.each_with_index.all? { |v, i| deep_eq?(v, b[i], depth + 1, budget) }
    end
    if a.is_a?(Hash) && b.is_a?(Hash)
      return false unless a.size == b.size

      return a.all? { |k, v| b.key?(k) && deep_eq?(v, b[k], depth + 1, budget) }
    end
    a == b
  end

  def self.run(raw)
    if raw.bytesize >= 2
      parse_flags = raw.getbyte(0)
      gen_flags = raw.getbyte(1)
      payload = raw.byteslice(2, raw.bytesize - 2)
    else
      parse_flags = 0
      gen_flags = 0
      payload = raw
    end

    enc = ENCODINGS[(gen_flags >> 6) & 3]
    src = payload.dup.force_encoding(enc)
    sym_names   = (parse_flags & 0x01) != 0
    freeze_o    = (parse_flags & 0x02) != 0
    allow_nan_p = (parse_flags & 0x04) != 0
    trailing    = (parse_flags & 0x08) != 0
    max_nest    = (parse_flags & 0x10) != 0 ? 10 : 100
    resumable   = (parse_flags & 0x20) != 0 && HAS_RESUMABLE
    mode        = (parse_flags >> 6) & 3

    parse_opts = {
      symbolize_names: sym_names,
      freeze: freeze_o,
      allow_nan: allow_nan_p,
      max_nesting: max_nest
    }
    parse_opts[:allow_trailing_comma] = true if trailing
    parse_opts[:match_string] = DATE_MATCH if mode == 3

    gen_opts = {
      ascii_only:  (gen_flags & 0x01) != 0,
      script_safe: (gen_flags & 0x02) != 0,
      allow_nan:   (gen_flags & 0x04) != 0,
      strict:      (gen_flags & 0x10) != 0,
      max_nesting: 100
    }
    pretty = (gen_flags & 0x08) != 0
    if pretty
      gen_opts[:indent]    = "  "
      gen_opts[:space]     = " "
      gen_opts[:space_before] = " " if (gen_flags & 0x02) != 0
      gen_opts[:object_nl] = "\n"
      gen_opts[:array_nl]  = "\n"
      gen_opts[:sort_keys] = true if (gen_flags & 0x02) != 0
      gen_opts[:buffer_initial_length] = 8 if (gen_flags & 0x01) != 0
      if (gen_flags & 0x10) != 0
        gen_opts = { rfc8785: true, max_nesting: 100 }
      end
    end
    use_coder = (gen_flags & 0x20) != 0 && HAS_CODER
    check_poison = !payload.include?(ASAN_POISON) && !payload.include?("\\".b)
    max_str = payload.bytesize * 2 + 64

    loaded = nil
    begin
      if resumable
        rp = JSON::ResumableParser.new(**parse_opts)
        csz = CHUNK_SIZES[gen_flags & 3]
        pos = 0
        steps = 0
        total = payload.bytesize
        while pos < total && steps < 64
          take = steps == 63 ? (total - pos) : csz
          chunk = payload.byteslice(pos, take).force_encoding(enc)
          pos += take
          steps += 1
          rp << chunk
          rp.parse
          if steps == 2
            pv = rp.partial_value
            pl = check_leak(pv, max_str, check_poison)
            return pl if pl

            GC.start(full_mark: false) if freeze_o
          end
          loaded = rp.value if rp.value?
        end
        if loaded.nil?
          rp << " "
          rp.parse
          loaded = rp.value if rp.value?
        end
        rp.clear
      else
        case mode
        when 0, 3
          loaded = JSON.parse(src, **parse_opts)
        when 1
          loaded = HAS_CODER ? JSON::Coder.new(**parse_opts).load(src) : JSON.parse(src, **parse_opts)
        when 2
          loaded = JSON::Ext::Parser.new(src, **parse_opts).parse
        end
      end
    rescue JSON::JSONError, EncodingError, ArgumentError, RangeError, SystemStackError, NoMemoryError, TypeError => e
      return check_error_leak(e, payload.bytesize, check_poison)
    end

    leak = check_leak(loaded, max_str, check_poison)
    return leak if leak

    generated = nil
    begin
      if use_coder && pretty
        generated = JSON::Ext::Generator::State.new(**gen_opts).generate(loaded)
      elsif use_coder
        coder_opts = gen_opts.merge(strict: true)
        generated = JSON::Coder.new(**coder_opts).dump(loaded)
      elsif pretty && !gen_opts[:rfc8785]
        generated = JSON.pretty_generate(loaded, **gen_opts)
      else
        generated = JSON.generate(loaded, **gen_opts)
      end
    rescue JSON::GeneratorError, JSON::NestingError, EncodingError => e
      return check_error_leak(e, payload.bytesize, check_poison)
    rescue SystemStackError, NoMemoryError
      return nil
    rescue StandardError => e
      return "gen_error: #{e.class}: #{e.message}" if @check_gen

      return nil
    end

    if generated.is_a?(String) && !generated.empty?
      # afl:ijon_max(generated.bytesize)
      return "leak_oracle: asan_uninit_0xbe_in_generated" if check_poison && generated.b.include?(ASAN_POISON)

      if @check_reparse
        begin
          reloaded = JSON.parse(generated, allow_nan: true, max_nesting: false, symbolize_names: sym_names)
        rescue JSON::ParserError => e
          return "reparse_error: #{e.class}: #{e.message}"
        rescue JSON::JSONError, EncodingError, SystemStackError, NoMemoryError => e
          return check_error_leak(e, payload.bytesize, check_poison)
        end
        if @check_eq && mode != 3 && !gen_opts[:rfc8785]
          unless deep_eq?(loaded, reloaded)
            return "roundtrip_mismatch: loaded (#{loaded.class}) != reloaded (#{reloaded.class})"
          end
        end
      end
    end
    nil
  end
end
