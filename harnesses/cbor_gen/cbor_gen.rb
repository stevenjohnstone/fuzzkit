# frozen_string_literal: true

# Structure-Aware Bytecode CBOR Frame Generator (`CborGen`).
#
# Deterministically decodes compact AFL++ bytecode into length-accurate binary
# CBOR frames (RFC 8949) covering all 8 major types, definite & indefinite
# lengths, semantic tags (1, 2, 3, 24, 32, 35, 55799, arbitrary), simple values,
# and float16/32/64.

module CborGen
  MAX_DEPTH = 6
  MAX_OUT_BYTES = 3800
  TAGS = [0, 1, 2, 3, 24, 32, 35, 18, 96, 55_799, 2**32 - 1, 2**64 - 1].freeze
  F16_SPECIALS = [
    0x0000, 0x8000, 0x3c00, 0xbc00, 0x7bff, 0x0001, 0x7c00, 0xfc00, 0x7e00
  ].freeze

  class VM
    def initialize(bytes)
      @bytes = bytes
      @len = bytes.bytesize
      @pos = 1 # byte 0 reserved for harness flags
      @out = (+"").b
    end

    def next_byte
      return 0 if @pos >= @len

      b = @bytes.getbyte(@pos)
      @pos += 1
      b
    end

    def next_bytes(n)
      return "".b if n <= 0

      avail = @len - @pos
      if avail <= 0
        "\x00".b * n
      elsif avail >= n
        s = @bytes.byteslice(@pos, n)
        @pos += n
        s
      else
        s = @bytes.byteslice(@pos, avail) + ("\x00".b * (n - avail))
        @pos = @len
        s
      end
    end

    def emit_head(major, val)
      m = major << 5
      if val < 24
        @out << (m | val).chr(Encoding::BINARY)
      elsif val <= 0xff
        @out << (m | 24).chr(Encoding::BINARY) << val.chr(Encoding::BINARY)
      elsif val <= 0xffff
        @out << (m | 25).chr(Encoding::BINARY) << [val].pack("n")
      elsif val <= 0xffff_ffff
        @out << (m | 26).chr(Encoding::BINARY) << [val].pack("N")
      else
        @out << (m | 27).chr(Encoding::BINARY) << [val].pack("Q>")
      end
    end

    def emit_int(major)
      case next_byte % 6
      when 0 then emit_head(major, next_byte % 24)
      when 1 then emit_head(major, next_byte)
      when 2 then emit_head(major, next_bytes(2).unpack1("n"))
      when 3 then emit_head(major, next_bytes(4).unpack1("N"))
      when 4 then emit_head(major, next_bytes(8).unpack1("Q>"))
      else emit_head(major, 0xffff_ffff_ffff_ffff)
      end
    end

    def emit_str(major, depth)
      if (next_byte & 3) == 0 && depth < MAX_DEPTH
        # Indefinite-length string
        @out << ((major << 5) | 31).chr(Encoding::BINARY)
        chunks = next_byte % 4
        chunks.times do
          break if @out.bytesize >= MAX_OUT_BYTES

          n = next_byte % 8
          emit_head(major, n)
          @out << (major == 3 ? ("a" * n) : next_bytes(n))
        end
        @out << "\xff".b
      else
        n = next_byte % 16
        emit_head(major, n)
        @out << (major == 3 ? ("a" * n) : next_bytes(n))
      end
    end

    def emit_item(depth = 0)
      return if @out.bytesize >= MAX_OUT_BYTES

      op = next_byte % 10
      op = op % 4 if depth >= MAX_DEPTH

      case op
      when 0 then emit_int(0)
      when 1 then emit_int(1)
      when 2 then emit_str(2, depth)
      when 3 then emit_str(3, depth)
      when 4
        # Array (definite or indefinite)
        if (next_byte & 3) == 0
          @out << "\x9f".b
          (next_byte % 5).times { emit_item(depth + 1) }
          @out << "\xff".b
        else
          n = next_byte % 5
          emit_head(4, n)
          n.times { emit_item(depth + 1) }
        end
      when 5
        # Map (definite or indefinite)
        if (next_byte & 3) == 0
          @out << "\xbf".b
          (next_byte % 4).times do
            emit_item(depth + 1)
            emit_item(depth + 1)
          end
          @out << "\xff".b
        else
          n = next_byte % 4
          emit_head(5, n)
          n.times do
            emit_item(depth + 1)
            emit_item(depth + 1)
          end
        end
      when 6
        # Semantic tag
        tag = TAGS[next_byte % TAGS.length]
        emit_head(6, tag)
        case tag
        when 2, 3
          n = next_byte % 16
          emit_head(2, n)
          @out << next_bytes(n)
        when 32
          s = "https://example.com/#{next_byte}"
          emit_head(3, s.bytesize)
          @out << s
        when 35
          s = "^a{1,#{1 + (next_byte % 3)}}$"
          emit_head(3, s.bytesize)
          @out << s
        else
          emit_item(depth + 1)
        end
      when 7
        # Simple values / bool / null / undefined
        v = [20, 21, 22, 23, next_byte % 24, next_byte][next_byte % 6]
        emit_head(7, v)
      when 8
        # Float16
        f = F16_SPECIALS[next_byte % F16_SPECIALS.length]
        @out << "\xf9".b << [f].pack("n")
      else
        # Float32 or Float64
        if (next_byte & 1) == 0
          @out << "\xfa".b << next_bytes(4)
        else
          @out << "\xfb".b << next_bytes(8)
        end
      end
    end

    def run
      count = 1 + (next_byte % 3)
      count.times { emit_item(0) }
      @out
    end
  end

  module_function

  def generate_payload(raw)
    b = raw.to_s.b
    VM.new(b).run
  end

  def generate(raw)
    b = raw.to_s.b
    flags = b.bytesize >= 1 ? b.getbyte(0) : 0
    flags.chr(Encoding::BINARY) + generate_payload(b)
  end
end
