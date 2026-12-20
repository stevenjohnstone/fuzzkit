# frozen_string_literal: true

# Structure-Aware Bytecode JSON Generator (`JsonGen`).
#
# Deterministically decodes compact AFL++ bytecode inputs (first 2 bytes are
# forwarded verbatim as `harnesses/json/harness.rb` parse_flags + gen_flags;
# remaining bytes drive a recursive JSON AST/emitter VM) into valid and
# edge-case JSON documents exercising:
#   - Deeply nested objects & arrays (straddling max_nesting, duplicate keys)
#   - SIMD boundary-straddling strings (15/16/17/31/32/33/64 bytes)
#   - Unicode escapes, surrogate pairs, lone surrogates, `\u0000`, `\u2028`/`\u2029`,
#     `</script>` (script_safe), multibyte UTF-8, and `YYYY-MM-DD` date strings
#   - Edge-case numbers: `-0`, `INT64_MAX`/`MIN`, huge bignums, subnormals,
#     leading-zero exponents, `NaN`/`Infinity`/`-Infinity`
#   - Optional trailing commas and mixed RFC 8259 whitespace (` `, `\t`, `\r\n`)
#
# Exposes `.generate(raw)` (2-byte header + JSON for `bytecode_bridge.rb` and
# `harnesses/json_gen/harness.rb`) and `.generate_json(raw)` (JSON only).

module JsonGen
  MAX_DEPTH = 12
  MAX_STEPS = 64
  MAX_OUT_BYTES = 3800

  KEYS = [
    "a", "b", "c", "", "key", "2026-12-14",
    "a" * 16, "k" * 31, "x" * 32,
    "\\u0000", "\\u2028", "\\\"\\\\/", "🚀key"
  ].freeze

  STRINGS = [
    "", "a", "hello", "2026-12-14", "1970-01-01",
    "a" * 15, "a" * 16, "a" * 17, "a" * 31, "a" * 32, "a" * 33, "a" * 64,
    "line1\\nline2\\t\\r\\b\\f\\/\\\\\\\"",
    "\\u0000\\u0001\\u001f",
    "\\u2028\\u2029</script><script>",
    "\\uD83D\\uDE80",
    "\\u0041" * 8,
    "日本語テスト🚀🔥",
    "#{'x' * 15}\\n#{'y' * 16}",
    "#{'z' * 31}\\\"#{'w' * 16}"
  ].freeze

  NUMBERS = [
    "0", "-0", "1", "-1", "42", "9007199254740993",
    "9223372036854775807", "-9223372036854775808",
    "18446744073709551616", "1234567890123456789012345678901234567890",
    "0.0", "-0.0", "1.5", "1e10", "1E-10", "1.7976931348623157e308",
    "5e-324", "2.2250738585072014e-308", "1e309", "-1e309",
    "0.0e100", "1.00e-300", "1e+000005",
    "NaN", "Infinity", "-Infinity"
  ].freeze

  WS = ["", " ", "  ", "\t", "\n", "\r\n"].freeze

  class VM
    def initialize(bytes, allow_nan:, allow_trailing_comma:)
      @bytes = bytes
      @pos = 0
      @len = bytes.bytesize
      @allow_nan = allow_nan
      @allow_trailing_comma = allow_trailing_comma
      @out = +""
      @steps = 0
    end

    def next_byte
      return nil if @pos >= @len

      b = @bytes.getbyte(@pos)
      @pos += 1
      b
    end

    def pick(arr)
      b = next_byte
      return arr[0] if b.nil?

      arr[b % arr.size]
    end

    def build
      return "{}" if @len == 0

      @out << pick(WS)
      emit_value(0)
      @out << pick(WS)
      @out.empty? ? "{}" : @out
    end

    private

    def emit_value(depth)
      return if @out.bytesize >= MAX_OUT_BYTES

      @steps += 1
      if depth >= MAX_DEPTH || @steps >= MAX_STEPS || @pos >= @len
        emit_primitive
        return
      end

      case (next_byte || 0) % 7
      when 0, 1
        emit_object(depth)
      when 2, 3
        emit_array(depth)
      when 4
        emit_string
      when 5
        emit_number
      when 6
        emit_literal
      end
    end

    def emit_primitive
      case (next_byte || 0) % 3
      when 0 then emit_string
      when 1 then emit_number
      when 2 then emit_literal
      end
    end

    def emit_object(depth)
      count = (next_byte || 0) % 5
      @out << "{"
      count.times do |i|
        break if @out.bytesize >= MAX_OUT_BYTES || @steps >= MAX_STEPS

        @out << "," if i > 0
        @out << pick(WS) << '"' << pick(KEYS) << '"' << pick(WS) << ":" << pick(WS)
        emit_value(depth + 1)
      end
      @out << "," if @allow_trailing_comma && count > 0 && ((next_byte || 0) & 3) == 0
      @out << "}"
    end

    def emit_array(depth)
      count = (next_byte || 0) % 6
      @out << "["
      count.times do |i|
        break if @out.bytesize >= MAX_OUT_BYTES || @steps >= MAX_STEPS

        @out << "," if i > 0
        @out << pick(WS)
        emit_value(depth + 1)
      end
      @out << "," if @allow_trailing_comma && count > 0 && ((next_byte || 0) & 3) == 0
      @out << "]"
    end

    def emit_string
      @out << '"' << pick(STRINGS) << '"'
    end

    def emit_number
      n = pick(NUMBERS)
      n = "0" if !@allow_nan && %w[NaN Infinity -Infinity].include?(n)
      @out << n
    end

    def emit_literal
      @out << case (next_byte || 0) % 3
              when 0 then "true"
              when 1 then "false"
              else "null"
              end
    end
  end

  module_function

  def generate_json(raw)
    bytes = raw.is_a?(String) ? raw.b : raw.to_s.b
    pf = bytes.bytesize >= 1 ? bytes.getbyte(0) : 0
    allow_nan = (pf & 4) != 0
    allow_trailing_comma = (pf & 8) != 0
    body = bytes.bytesize > 2 ? bytes.byteslice(2..-1) : "".b
    VM.new(body, allow_nan: allow_nan, allow_trailing_comma: allow_trailing_comma).build
  end

  def generate(raw)
    bytes = raw.is_a?(String) ? raw.b : raw.to_s.b
    hdr = bytes.bytesize >= 2 ? bytes.byteslice(0, 2) : "\x00\x00".b
    (hdr + generate_json(bytes).b).b
  end
end
