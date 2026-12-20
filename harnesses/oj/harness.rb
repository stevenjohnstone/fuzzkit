# frozen_string_literal: true

# Oj C-Extension Security, Memory-Safety & `ruby/json` Differential Harness (`:ruby_afl`).
#
# Targets `ohler55/oj` (`ext/oj/*.c` — strict, compat, rails, safe_load, saj,
# sc_parse, Oj::Parser usual/validate/saj2, Oj::Doc, StringWriter/StreamWriter,
# and dumpers) plus differential comparison against `ruby/json` under
# ASan, UBSan, `VM_CHECK_MODE`, CmpLog, and IJON.
#
# Input format:
#   Byte 0: mode (bits 0..2: 0..6) + encoding (bits 4..5)
#   Byte 1: sub-flags (parser options, StringIO vs String, indent, escape_mode)
#   Bytes 2..N: JSON payload

require "stringio"
require "date"
require "json"
require "oj"

module RubyAflHarness
  ENCODINGS = [
    Encoding::UTF_8,
    Encoding::ASCII_8BIT,
    Encoding::US_ASCII,
    Encoding::ISO_8859_1
  ].freeze

  RESCUED_ERRORS = [
    Oj::ParseError,
    Oj::DepthError,
    Oj::LoadError,
    Oj::Error,
    JSON::ParserError,
    JSON::NestingError,
    JSON::GeneratorError,
    EncodingError,
    ArgumentError,
    RangeError,
    TypeError,
    SystemStackError,
    NoMemoryError,
    IOError
  ].freeze

  class ChunkedIO
    def initialize(str, chunk = 7)
      @str = str
      @pos = 0
      @chunk = chunk
    end

    def read(maxlen = nil, outbuf = nil)
      if @pos >= @str.bytesize
        return maxlen ? nil : "".b
      end

      n = maxlen ? [maxlen, @chunk].min : @chunk
      slice = @str.byteslice(@pos, n)
      @pos += slice.bytesize
      if outbuf
        outbuf.replace(slice)
      else
        slice
      end
    end
  end

  class FuzzSaj < Oj::Saj
    def hash_start(_key) = nil
    def hash_end(_key) = nil
    def array_start(_key) = nil
    def array_end(_key) = nil
    def add_value(_value, _key) = nil
    def error(_message, _line, _column) = nil
  end

  class FuzzSc < Oj::ScHandler
    def hash_start = {}
    def hash_set(h, k, v) = (h[k] = v)
    def array_start = []
    def array_append(a, v) = (a << v)
  end

  def self.warmup
    @saj = FuzzSaj.new
    @sc = FuzzSc.new
    @parser_usual = Oj::Parser.new(:usual)
    @parser_validate = Oj::Parser.new(:validate)
    @parser_saj = Oj::Parser.new(:saj)
    @parser_saj.handler = @saj
    Oj.strict_load('{"a":1}')
    JSON.parse('{"a":1}')
    @check_diff = ENV.fetch("FUZZ_OJ_CHECK_DIFF", "1") != "0"
    @check_chunk_diff = ENV.fetch("FUZZ_OJ_CHECK_CHUNK_DIFF", "0") == "1"
    @chunk_size = [ENV.fetch("FUZZ_OJ_CHUNK_SIZE", "7").to_i, 1].max
    @end_gc = ENV.fetch("FUZZ_OJ_END_GC", "1") != "0"
    @check_strict_exc = ENV.fetch("FUZZ_OJ_CHECK_EXCEPTIONS", "0") == "1"
  end

  # Canonicalize parsed JSON value for differential comparison between Oj and
  # CRuby ext/json (handles -0.0 == 0.0, Float::NAN, BigDecimal -> Float).
  def self.canon_val(v, depth = 0)
    return :__deep__ if depth > 64

    case v
    when Hash
      v.each_with_object({}) { |(k, val), h| h[k.to_s] = canon_val(val, depth + 1) }
    when Array
      v.map { |x| canon_val(x, depth + 1) }
    when Float
      if v.nan?
        :__nan__
      elsif v.infinite?
        v > 0 ? :__pos_inf__ : :__neg_inf__
      elsif v == 0.0
        0.0
      else
        v
      end
    when Integer, String, TrueClass, FalseClass, NilClass
      v
    else
      v.to_s
    end
  end

  def self.run_diff_strict(src, sub)
    # Differential check only makes sense on valid UTF-8 strings (ext/json assumes UTF-8).
    utf8 = src.encoding == Encoding::UTF_8 ? src : src.dup.force_encoding(Encoding::UTF_8)
    valid_utf8 = utf8.valid_encoding?
    oj_input = valid_utf8 ? utf8 : src

    oj_ok = false
    oj_val = nil
    begin
      oj_val = Oj.strict_load(oj_input, allow_nan: false, bigdecimal_load: :float)
      oj_ok = true
    rescue *RESCUED_ERRORS
      oj_ok = false
    end

    # Exercise chunked IO on Oj.strict_load; gate diff returns on @check_chunk_diff
    # (known sparse.c diffs: -NaN, skip_comment EOF, ISO-8859-1 transcode).
    if oj_input.bytesize > @chunk_size && !oj_input.b.include?("\x00")
      ch_ok = false
      ch_val = nil
      begin
        ch_val = Oj.strict_load(ChunkedIO.new(oj_input, @chunk_size), allow_nan: false, bigdecimal_load: :float)
        ch_ok = true
      rescue *RESCUED_ERRORS
        ch_ok = false
      end
      if @check_chunk_diff && oj_ok != ch_ok
        return "oj_strict_chunk_status_diff: 1shot=#{oj_ok} chunk#{@chunk_size}=#{ch_ok}"
      end
      if @check_chunk_diff && oj_ok && canon_val(oj_val) != canon_val(ch_val)
        return "oj_strict_chunk_value_diff: 1shot=#{oj_val.class} chunk#{@chunk_size}=#{ch_val.class}"
      end
    end

    # Round-trip Oj.dump -> Oj.strict_load when Oj accepted it
    if oj_ok
      begin
        dumped = Oj.dump(oj_val, mode: :strict, indent: (sub & 1) == 0 ? 0 : 2)
        Oj.strict_load(dumped)
      rescue *RESCUED_ERRORS
        # e.g. Infinity/NaN or invalid UTF-8 string
      end
    end

    return nil unless @check_diff && valid_utf8

    json_ok = false
    json_val = nil
    begin
      json_val = JSON.parse(utf8, allow_nan: false, max_nesting: 100)
      json_ok = true
    rescue *RESCUED_ERRORS
      json_ok = false
    end

    if oj_ok && json_ok
      c_oj = canon_val(oj_val)
      c_js = canon_val(json_val)
      if c_oj != c_js
        return "oj_json_value_diff: oj=#{oj_val.class} json=#{json_val.class}"
      end
    end
    nil
  end

  def self.run_compat(src, sub)
    opts = {
      symbol_keys: (sub & 0x01) != 0,
      allow_nan: (sub & 0x02) != 0,
      nilnil: (sub & 0x04) != 0,
      empty_string: (sub & 0x08) != 0
    }
    input = (sub & 0x10) != 0 ? StringIO.new(src) : src
    val = Oj.compat_load(input, opts)
    Oj.dump(val, mode: :compat, indent: (sub & 0x20) != 0 ? 2 : 0)
    nil
  end

  def self.run_rails(src, sub)
    opts = {
      mode: :rails,
      symbol_keys: (sub & 0x01) != 0,
      allow_nan: (sub & 0x02) != 0
    }
    val = Oj.load(src, opts)
    esc = %i[json xss_safe ascii unicode_xss][(sub >> 2) & 3]
    Oj.dump(val, mode: :rails, escape_mode: esc)
    nil
  end

  def self.run_safe(src, _sub)
    val = Oj.safe_load(src)
    Oj.dump(val, mode: :strict)
    nil
  end

  def self.run_streaming(src, sub)
    if (sub & 0x02) != 0
      input = (sub & 0x01) != 0 ? ChunkedIO.new(src, @chunk_size) : StringIO.new(src)
      Oj.saj_parse(@saj, input)
    else
      ok1 = false
      val1 = nil
      begin
        val1 = Oj.sc_parse(@sc, src)
        ok1 = true
      rescue *RESCUED_ERRORS
        ok1 = false
      end
      if src.bytesize > @chunk_size && !src.b.include?("\x00")
        ok2 = false
        val2 = nil
        begin
          val2 = Oj.sc_parse(@sc, ChunkedIO.new(src, @chunk_size))
          ok2 = true
        rescue *RESCUED_ERRORS
          ok2 = false
        end
        if @check_chunk_diff && ok1 != ok2
          return "oj_sc_chunk_status_diff: 1shot=#{ok1} chunk#{@chunk_size}=#{ok2}"
        end
        if @check_chunk_diff && ok1 && canon_val(val1) != canon_val(val2)
          return "oj_sc_chunk_value_diff: 1shot=#{val1.class} chunk#{@chunk_size}=#{val2.class}"
        end
      end
    end
    nil
  end

  def self.run_new_parsers(src, sub)
    case sub & 0x03
    when 0
      val = @parser_usual.parse(src)
      Oj.dump(val, mode: :strict)
    when 1
      @parser_validate.parse(src)
    when 2
      @parser_saj.parse(src)
    else
      Oj.wab_load(src)
    end
    nil
  end

  def self.run_doc_and_writers(src, sub)
    if (sub & 0x01) == 0
      Oj::Doc.open(src) do |doc|
        doc.size
        doc.fetch("/")
        doc.dump
      end
    else
      val = Oj.strict_load(src)
      sw = Oj::StringWriter.new(indent: (sub & 0x02) != 0 ? 2 : 0)
      sw.push_value(val)
      sw.to_s
      io = StringIO.new
      stw = Oj::StreamWriter.new(io, indent: 0)
      stw.push_value(val)
      io.string
    end
    nil
  end

  def self.run(raw)
    return nil if raw.bytesize < 3

    flags = raw.getbyte(0)
    sub = raw.getbyte(1)
    mode = (flags & 0x07) % 7
    enc = ENCODINGS[(flags >> 4) & 3]
    payload = raw.byteslice(2, raw.bytesize - 2)
    src = payload.dup.force_encoding(enc)

    err = nil
    begin
      err = case mode
            when 0 then run_diff_strict(src, sub)
            when 1 then run_compat(src, sub)
            when 2 then run_rails(src, sub)
            when 3 then run_safe(src, sub)
            when 4 then run_streaming(src, sub)
            when 5 then run_new_parsers(src, sub)
            else run_doc_and_writers(src, sub)
            end
    rescue *RESCUED_ERRORS
      err = nil
    rescue StandardError => e
      err = "unexpected_exception: #{e.class}: #{e.message}" if @check_strict_exc
    end

    GC.start(full_mark: true, immediate_sweep: true) if @end_gc
    err
  end
end
