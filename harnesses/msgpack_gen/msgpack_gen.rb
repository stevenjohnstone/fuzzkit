# frozen_string_literal: true

# Structure-Aware Bytecode MessagePack Generator (`MsgpackGen`).
#
# Deterministically decodes compact AFL++ bytecode inputs (byte 0 is forwarded
# verbatim as `harnesses/msgpack/harness.rb` flags; bytes 1..N drive a recursive
# binary MessagePack frame VM) into length-accurate valid & edge-case binary
# MessagePack streams:
#   - All int/uint/float wire encodings (including non-canonical overlong forms,
#     INT64_MIN/MAX, float32/64 NaN/±Infinity/-0.0)
#   - Strings/binaries (fixstr/str8/str16, bin8/bin16, NUL, invalid UTF-8)
#   - Nested arrays & maps (duplicate keys, non-string keys, deep nesting)
#   - Extension frames: Timestamp 32/64/96 (incl. edge nsec >= 1e9), Bigint
#     (0-byte, negative, multi-limb), Symbol (NUL/invalid UTF-8), RecursiveBox,
#     unknown ext types
#   - Multi-object concatenated streams
#
# Exposes `.generate(raw)` (1-byte flags + binary MessagePack for
# `bytecode_bridge.rb` and `harnesses/msgpack_gen/harness.rb`).

module MsgpackGen
  MAX_DEPTH = 14
  MAX_STEPS = 48
  MAX_OUT_BYTES = 3800

  STRINGS = [
    "", "a", "key", "hello", "a" * 31, "b" * 32,
    "\x00", "a\x00b", "\xff\xfe", "日本語🚀",
    "to_s", "class", "__id__"
  ].map(&:b).freeze

  class VM
    def initialize(bytes)
      @bytes = bytes.b
      @pos = 0
      @steps = 0
      @out = (+"").b
    end

    def build
      n_objs = 1 + ((next_byte || 0) % 3)
      n_objs.times do
        break if @out.bytesize >= MAX_OUT_BYTES || @steps >= MAX_STEPS

        emit_value(0)
      end
      @out = "\xc0".b if @out.empty?
      @out
    end

    private

    def next_byte
      return nil if @pos >= @bytes.bytesize

      b = @bytes.getbyte(@pos)
      @pos += 1
      b
    end

    def emit_value(depth)
      return if @out.bytesize >= MAX_OUT_BYTES

      @steps += 1
      if @steps > MAX_STEPS || depth >= MAX_DEPTH
        @out << 0xc0
        return
      end

      op = (next_byte || 0) % 14
      case op
      when 0 then @out << 0xc0                                # nil
      when 1 then @out << ((next_byte || 0).even? ? 0xc2 : 0xc3) # bool
      when 2 then emit_int
      when 3 then emit_float
      when 4 then emit_str
      when 5 then emit_bin
      when 6 then emit_array(depth + 1)
      when 7 then emit_map(depth + 1)
      when 8 then emit_timestamp
      when 9 then emit_bigint
      when 10 then emit_symbol_ext
      when 11 then emit_recursive_ext(depth + 1)
      when 12 then emit_unknown_ext
      else emit_raw_ext
      end
    end

    def emit_int
      kind = (next_byte || 0) % 9
      case kind
      when 0 then @out << ((next_byte || 0) & 0x7f)                    # pos fixint
      when 1 then @out << (0xe0 | ((next_byte || 0) & 0x1f))           # neg fixint
      when 2 then @out << 0xcc << (next_byte || 0xff)                  # uint8
      when 3 then @out << 0xcd << [(next_byte || 0) * 257].pack("n")   # uint16
      when 4 then @out << 0xce << [0xffffffff].pack("N")               # uint32 max
      when 5 then @out << 0xcf << [0xffffffffffffffff].pack("Q>")      # uint64 max
      when 6 then @out << 0xd0 << [0x80].pack("C")                     # int8 min (-128)
      when 7 then @out << 0xd2 << [-2_147_483_648].pack("l>")          # int32 min
      else        @out << 0xd3 << [-9_223_372_036_854_775_808].pack("q>") # int64 min
      end
    end

    def emit_float
      kind = (next_byte || 0) % 7
      case kind
      when 0 then @out << 0xca << [0.0].pack("g")
      when 1 then @out << 0xca << [-0.0].pack("g")
      when 2 then @out << 0xca << [Float::INFINITY].pack("g")
      when 3 then @out << 0xca << [Float::NAN].pack("g")
      when 4 then @out << 0xcb << [-Float::INFINITY].pack("G")
      when 5 then @out << 0xcb << [Float::NAN].pack("G")
      else        @out << 0xcb << [1.7976931348623157e+308].pack("G")
      end
    end

    def emit_str
      s = STRINGS[(next_byte || 0) % STRINGS.length]
      form = (next_byte || 0) % 3
      if form == 0 && s.bytesize < 32
        @out << (0xa0 | s.bytesize) << s
      elsif form == 1 && s.bytesize < 256
        @out << 0xd9 << s.bytesize << s
      else
        @out << 0xda << [s.bytesize].pack("n") << s
      end
    end

    def emit_bin
      s = STRINGS[(next_byte || 0) % STRINGS.length]
      if (next_byte || 0).even?
        @out << 0xc4 << s.bytesize << s
      else
        @out << 0xc5 << [s.bytesize].pack("n") << s
      end
    end

    def emit_array(depth)
      n = (next_byte || 0) % 6
      if (next_byte || 0).even?
        @out << (0x90 | n)
      else
        @out << 0xdc << [n].pack("n")
      end
      n.times { emit_value(depth) }
    end

    def emit_map(depth)
      n = (next_byte || 0) % 5
      if (next_byte || 0).even?
        @out << (0x80 | n)
      else
        @out << 0xde << [n].pack("n")
      end
      n.times do
        if (next_byte || 0) % 4 == 0
          emit_value(depth) # non-string key
        else
          emit_str
        end
        emit_value(depth)
      end
    end

    def emit_timestamp
      kind = (next_byte || 0) % 6
      case kind
      when 0 # ts32 (fixext4, type -1)
        @out << "\xd6\xff".b << [(next_byte || 0) * 1000].pack("N")
      when 1 # ts64 valid
        @out << "\xd7\xff".b << [((123_456 << 34) | 1_700_000_000)].pack("Q>")
      when 2 # ts64 invalid nsec (>= 1_000_000_000)
        @out << "\xd7\xff".b << [((1_000_000_000 << 34) | 1)].pack("Q>")
      when 3 # ts96 valid negative sec
        @out << "\xc7\x0c\xff".b << [999_999_999, -1].pack("Nq>")
      when 4 # ts96 extreme sec + invalid nsec
        @out << "\xc7\x0c\xff".b << [0xffffffff, -9_223_372_036_854_775_808].pack("Nq>")
      else   # ts malformed length (ext8 len=5)
        @out << "\xc7\x05\xff".b << "\x00\x00\x00\x00\x01".b
      end
    end

    def emit_bigint
      kind = (next_byte || 0) % 5
      payload = case kind
                when 0 then "".b                                         # empty
                when 1 then "\x00".b                                     # sign only
                when 2 then "\x00\xff\xff\xff\xff\xff\xff\xff\xff".b     # large positive
                when 3 then "\x01\xff\xff\xff\xff\xff\xff\xff\xff".b     # large negative
                else        "\x02\x01\x02\x03".b                         # bogus sign + misaligned bytes
                end
      @out << 0xc7 << payload.bytesize << 0x01 << payload
    end

    def emit_symbol_ext
      s = STRINGS[(next_byte || 0) % STRINGS.length]
      @out << 0xc7 << s.bytesize << 0x00 << s
    end

    def emit_recursive_ext(depth)
      # Build inner MessagePack payload for RecursiveBox (ext type 0x02)
      inner = VM.new(@bytes.byteslice(@pos, 16) || "".b).build
      @pos = [@pos + 4, @bytes.bytesize].min
      if inner.bytesize < 256
        @out << 0xc7 << inner.bytesize << 0x02 << inner
      else
        @out << 0xc8 << [inner.bytesize].pack("n") << 0x02 << inner
      end
    end

    def emit_unknown_ext
      t = (next_byte || 0x42)
      s = STRINGS[(next_byte || 0) % STRINGS.length]
      @out << 0xc7 << s.bytesize << t << s
    end

    def emit_raw_ext
      len = (next_byte || 0) % 8
      t = (next_byte || 0)
      @out << 0xc7 << len << t
      len.times { @out << (next_byte || 0) }
    end
  end

  module_function

  def generate_payload(raw)
    bytes = raw.is_a?(String) ? raw.b : raw.to_s.b
    body = bytes.bytesize > 1 ? bytes.byteslice(1..-1) : "".b
    VM.new(body).build
  end

  def generate(raw)
    bytes = raw.is_a?(String) ? raw.b : raw.to_s.b
    hdr = bytes.bytesize >= 1 ? bytes.byteslice(0, 1) : "\x00".b
    (hdr + generate_payload(bytes)).b
  end
end
