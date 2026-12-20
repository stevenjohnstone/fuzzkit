# frozen_string_literal: true

# CBOR (`cabo/cbor-ruby` 0.6.2.2) C-Extension Fuzzing Harness (`:ruby_afl`).
#
# Targets `ext/cbor/*.c` (`unpacker.c`, `packer.c`, `buffer.c`, `rmem.c`,
# `core_ext.c`, `*_class.c`) under ASan, UBSan, `VM_CHECK_MODE`, CmpLog, IJON.
#
# Input format:
#   Byte 0: flags
#     - bit 0: symbolize_keys: true
#     - bit 1: reconstruct_from_tags: [32, 35] (URI / Regexp)
#     - bit 2: streaming differential (1-shot vs 1B vs 3B vs StringIO)
#     - bit 3: CBOR.decode single-object API
#     - bit 4: low-level skip / skip_nil / read_array_header / read_map_header / reset
#   Bytes 1..N: binary CBOR payload

require "stringio"
require "uri"
require "cbor"

module RubyAflHarness
  EXPECTED_ERRORS = [
    CBOR::UnpackError,
    CBOR::MalformedFormatError,
    CBOR::StackError,
    CBOR::TypeError,
    EOFError,
    RegexpError,
    URI::InvalidURIError,
    URI::InvalidComponentError
  ].freeze

  def self.warmup
    @check_chunk_diff = ENV.fetch("FUZZ_CBOR_CHECK_CHUNK_DIFF", "1") != "0"
    @check_roundtrip = ENV.fetch("FUZZ_CBOR_CHECK_ROUNDTRIP", "1") != "0"
    @check_skip_indef = ENV.fetch("FUZZ_CBOR_CHECK_SKIP_INDEF", "1") != "0"
    @check_chunk_sym = ENV.fetch("FUZZ_CBOR_CHECK_CHUNK_SYM", "1") != "0"
    @check_rt_sym = ENV.fetch("FUZZ_CBOR_CHECK_RT_SYM", "1") != "0"
    @check_simple_rt = ENV.fetch("FUZZ_CBOR_CHECK_SIMPLE_RT", "1") != "0"
    @end_gc = ENV.fetch("FUZZ_CBOR_END_GC", "1") != "0"
    @iter = 0
    CBOR.decode(CBOR.encode({ "a" => [1, -1, 1.5, true, false, nil, CBOR::Tagged.new(24, "x".b), CBOR::Simple.new(23)] }))
  end

  def self.canon(obj, depth = 0)
    return :__deep__ if depth > 64

    case obj
    when Float
      if obj.nan?
        :__nan__
      elsif obj.infinite?
        obj > 0 ? :__pos_inf__ : :__neg_inf__
      elsif obj == 0.0
        0.0
      else
        obj
      end
    when Array
      obj.map { |x| canon(x, depth + 1) }
    when Hash
      obj.map { |k, v| [canon(k, depth + 1), canon(v, depth + 1)] }
    when String
      [obj.encoding.name, obj.b]
    when Time
      [:__time__, obj.tv_sec, obj.tv_nsec]
    when CBOR::Tagged
      [:__tag__, obj.tag, canon(obj.value, depth + 1)]
    when CBOR::Simple
      if !@check_simple_rt
        case obj.value
        when 20 then return false
        when 21 then return true
        when 22 then return nil
        end
      end
      [:__simple__, obj.value]
    when Regexp
      [:__re__, obj.source.b, obj.options]
    when URI::Generic
      [:__uri__, obj.to_s.b]
    else
      obj
    end
  end

  def self.make_unpacker(opts, io = nil)
    if io
      opts.empty? ? CBOR::Unpacker.new(io) : CBOR::Unpacker.new(io, opts)
    else
      opts.empty? ? CBOR::Unpacker.new : CBOR::Unpacker.new(opts)
    end
  end

  def self.unpack_all_1shot(payload, opts)
    objs = []
    u = make_unpacker(opts)
    u.feed(payload)
    u.each { |o| objs << o }
    [:ok, objs]
  rescue *EXPECTED_ERRORS => e
    [:err, e.class]
  end

  def self.unpack_all_chunked(payload, opts, chunk_size)
    objs = []
    u = make_unpacker(opts)
    pos = 0
    len = payload.bytesize
    while pos < len
      u.feed(payload.byteslice(pos, chunk_size))
      pos += chunk_size
      u.each { |o| objs << o }
    end
    [:ok, objs]
  rescue *EXPECTED_ERRORS => e
    [:err, e.class]
  end

  def self.unpack_all_io(payload, opts)
    objs = []
    u = make_unpacker(opts, StringIO.new(payload))
    u.each { |o| objs << o }
    [:ok, objs]
  rescue *EXPECTED_ERRORS => e
    [:err, e.class]
  end

  INDEF_RE = /[\x5f\x7f\x9f\xbf\xff]/n
  OVERLONG_SIMPLE_RE = /\xf8[\x14-\x16]/n

  def self.run_low_level(payload, opts)
    u = make_unpacker(opts)
    u.feed(payload)
    if @check_skip_indef || !INDEF_RE.match?(payload)
      4.times do
        break if u.buffer.empty?

        u.skip_nil
        break if u.buffer.empty?

        u.skip
      end
    end
    u.reset
    u.feed(payload)
    begin
      u.read_array_header
    rescue CBOR::TypeError
      nil
    end
    u.reset
    u.feed(payload)
    begin
      u.read_map_header
    rescue CBOR::TypeError
      nil
    end
  rescue *EXPECTED_ERRORS
    nil
  end

  def self.run(raw)
    return nil if raw.bytesize < 2

    flags = raw.getbyte(0)
    payload = raw.byteslice(1, raw.bytesize - 1).b

    opts = {}
    opts[:symbolize_keys] = true if (flags & 0x01) != 0
    opts[:reconstruct_from_tags] = [32, 35] if (flags & 0x02) != 0

    check_chunk = @check_chunk_diff && (flags & 0x04) != 0
    do_decode = (flags & 0x08) != 0
    do_low_level = (flags & 0x10) != 0

    err = nil
    begin
      run_low_level(payload, opts) if do_low_level

      if do_decode
        begin
          opts.empty? ? CBOR.decode(payload) : CBOR.decode(payload, opts)
        rescue *EXPECTED_ERRORS
          nil
        end
      end

      st1, res1 = unpack_all_1shot(payload, opts)

      if check_chunk && payload.bytesize <= 512 && (@check_chunk_sym || !opts[:symbolize_keys])
        [1, 3].each do |cs|
          stc, resc = unpack_all_chunked(payload, opts, cs)
          if st1 != stc
            err = "chunk#{cs}_status_diff:1shot=#{st1}_chunk=#{stc}"
            break
          elsif st1 == :ok && canon(res1) != canon(resc)
            err = "chunk#{cs}_value_diff"
            break
          end
        end

        if err.nil?
          st_io, res_io = unpack_all_io(payload, opts)
          if st1 != st_io
            err = "io_status_diff:1shot=#{st1}_io=#{st_io}"
          elsif st1 == :ok && canon(res1) != canon(res_io)
            err = "io_value_diff"
          end
        end
      end

      if err.nil? && @check_roundtrip && st1 == :ok && !res1.empty? &&
         (@check_rt_sym || !opts[:symbolize_keys]) &&
         (@check_simple_rt || !OVERLONG_SIMPLE_RE.match?(payload))
        res1.each do |obj|
          packed = CBOR.encode(obj)
          reloaded = opts.empty? ? CBOR.decode(packed) : CBOR.decode(packed, opts)
          if canon(obj) != canon(reloaded)
            err = "roundtrip_mismatch:#{obj.class}->#{reloaded.class}"
            break
          end
        rescue *EXPECTED_ERRORS, NoMethodError, RangeError
          # e.g. non-UTF-8 string/Time/Regexp/bignum edge case
        end
      end
    rescue *EXPECTED_ERRORS
      err = nil
    rescue StandardError, SystemStackError => e
      top = e.backtrace&.first.to_s.sub(%r{.*/}, "").sub(/:in .*/, "")
      err = "unexpected_exception:#{e.class}@#{top}"
    end

    @iter += 1
    if @end_gc && (@iter & 7) == 0
      GC.start(full_mark: true, immediate_sweep: true)
    end
    err
  end
end
