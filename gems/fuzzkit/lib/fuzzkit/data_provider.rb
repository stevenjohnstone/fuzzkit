# frozen_string_literal: true

module FuzzKit
  # EOF-safe bounded byte-stream cursor for structure-aware fuzzing
  # (inspired by libFuzzer's FuzzedDataProvider).
  class DataProvider
    attr_reader :pos

    def initialize(raw)
      @raw = raw.to_s.b
      @len = @raw.bytesize
      @pos = 0
    end

    def remaining
      @len - @pos
    end

    def remaining?
      @pos < @len
    end

    def eof?
      @pos >= @len
    end

    def u8(default = 0)
      return default if @pos >= @len

      b = @raw.getbyte(@pos)
      @pos += 1
      b
    end

    def u16(default = 0)
      return default if @pos >= @len

      hi = u8
      lo = u8
      (hi << 8) | lo
    end

    def u32(default = 0)
      return default if @pos >= @len

      (u16 << 16) | u16
    end

    def bool
      (u8 & 1) == 1
    end

    def int(range)
      min = range.begin
      max = range.exclude_end? ? range.end - 1 : range.end
      return min if max <= min

      span = max - min + 1
      v = span <= 256 ? u8 : (span <= 65_536 ? u16 : u32)
      min + (v % span)
    end

    def pick(array, default = nil)
      return default if array.nil? || array.empty?

      array[int(0...array.size)]
    end

    def bytes(max_len = 32)
      return "".b if @pos >= @len || max_len <= 0

      n = u8 % (max_len + 1)
      n = remaining if n > remaining
      out = @raw.byteslice(@pos, n) || "".b
      @pos += out.bytesize
      out
    end

    def str(max_len = 32, encoding: Encoding::UTF_8)
      s = bytes(max_len)
      return s if encoding == Encoding::BINARY

      s.force_encoding(encoding)
      s.valid_encoding? ? s : s.encode(encoding, Encoding::BINARY, invalid: :replace, undef: :replace, replace: "")
    end

    def rest
      return "".b if @pos >= @len

      out = @raw.byteslice(@pos, remaining) || "".b
      @pos = @len
      out
    end
  end
end
