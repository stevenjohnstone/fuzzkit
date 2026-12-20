# frozen_string_literal: true

# MessagePack (`msgpack/msgpack-ruby`) C-Extension Fuzzing Harness (`:ruby_afl`).
#
# Targets `ext/msgpack/*.c` (`buffer.c`, `unpacker.c`, `packer.c`, `rmem.c`,
# `factory_class.c`, `extension_value_class.c`, `*_ext_registry.c`) plus
# `lib/msgpack/**/*.rb` (`timestamp.rb`, `bigint.rb`, `symbol.rb`, `time.rb`)
# under ASan, UBSan, `VM_CHECK_MODE`, CmpLog, and IJON.
#
# Input format:
#   Byte 0: flags
#     - bit 0: freeze: true
#     - bit 1: symbolize_keys: true
#     - bit 2: allow_unknown_ext: true
#     - bit 3: rich MessagePack::Factory (Time, Symbol, Bigint, recursive ext)
#     - bit 4: streaming chunk-size differential (1-shot vs 3B feed vs StringIO)
#     - bit 5: Factory#pool reuse vs fresh unpacker
#     - bit 6: exercise low-level skip / read_array_header / read_map_header C APIs
#   Bytes 1..N: binary MessagePack payload

require "stringio"
require "msgpack"
require "msgpack/bigint"

module RubyAflHarness
  RecursiveBox = Struct.new(:val)

  EXPECTED_ERRORS = [
    MessagePack::UnpackError,
    MessagePack::MalformedFormatError,
    MessagePack::StackError,
    MessagePack::UnknownExtTypeError,
    MessagePack::TypeError,
    EncodingError, # symbolize_keys on invalid UTF-8 calls rb_str_intern
    EOFError
  ].freeze

  def self.build_ext_factory
    f = MessagePack::Factory.new
    f.register_type(
      MessagePack::Timestamp::TYPE,
      Time,
      packer: MessagePack::Time::Packer,
      unpacker: MessagePack::Time::Unpacker
    )
    f.register_type(
      0x00,
      Symbol,
      packer: :to_msgpack_ext,
      unpacker: :from_msgpack_ext
    )
    f.register_type(
      0x01,
      Integer,
      packer: MessagePack::Bigint.method(:to_msgpack_ext),
      unpacker: MessagePack::Bigint.method(:from_msgpack_ext),
      oversized_integer_extension: true
    )
    f.register_type(
      0x02,
      RecursiveBox,
      packer: ->(obj, packer) { packer.write(obj.val) },
      unpacker: ->(unpacker) { RecursiveBox.new(unpacker.read) },
      recursive: true
    )
    f
  end

  def self.warmup
    @default_factory = MessagePack::Factory.new
    @ext_factory = build_ext_factory
    @default_pool = @default_factory.pool(2)
    @ext_pool = @ext_factory.pool(2)
    @check_chunk_diff = ENV.fetch("FUZZ_MSGPACK_CHECK_CHUNK_DIFF", "1") != "0"
    @check_roundtrip = ENV.fetch("FUZZ_MSGPACK_CHECK_ROUNDTRIP", "1") != "0"
    @end_gc = ENV.fetch("FUZZ_MSGPACK_END_GC", "1") != "0"
    @iter = 0
    @ext_factory.load(@ext_factory.dump({ "a" => [1, :sym, Time.at(0)] }))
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
    when MessagePack::ExtensionValue
      [:__ext__, obj.type, obj.payload.b]
    when RecursiveBox
      [:__box__, canon(obj.val, depth + 1)]
    else
      obj
    end
  end

  def self.unpack_all_1shot(factory, payload, opts, use_pool)
    objs = []
    if use_pool && opts.empty?
      pool = factory.equal?(@ext_factory) ? @ext_pool : @default_pool
      objs << pool.load(payload)
      return [:ok, objs]
    end

    u = factory.unpacker(opts)
    u.feed(payload)
    u.each { |o| objs << o }
    [:ok, objs]
  rescue *EXPECTED_ERRORS => e
    [:err, e.class, objs]
  end

  def self.unpack_all_chunked(factory, payload, opts, chunk_size)
    objs = []
    u = factory.unpacker(opts)
    pos = 0
    len = payload.bytesize
    while pos < len
      u.feed(payload.byteslice(pos, chunk_size))
      pos += chunk_size
      u.each { |o| objs << o }
    end
    [:ok, objs]
  rescue *EXPECTED_ERRORS => e
    [:err, e.class, objs]
  end

  def self.unpack_all_io(factory, payload, opts)
    objs = []
    u = factory.unpacker(StringIO.new(payload), opts)
    u.each { |o| objs << o }
    [:ok, objs]
  rescue *EXPECTED_ERRORS => e
    [:err, e.class, objs]
  end

  def self.run_low_level(factory, payload, opts)
    u = factory.unpacker(opts)
    u.feed(payload)
    4.times do
      break if u.buffer.empty?

      u.skip_nil
      break if u.buffer.empty?

      u.skip
    end
  rescue *EXPECTED_ERRORS
    nil
  end

  def self.run(raw)
    return nil if raw.bytesize < 2

    flags = raw.getbyte(0)
    payload = raw.byteslice(1, raw.bytesize - 1).b

    opts = {}
    opts[:freeze] = true if (flags & 0x01) != 0
    opts[:symbolize_keys] = true if (flags & 0x02) != 0
    opts[:allow_unknown_ext] = true if (flags & 0x04) != 0

    factory = (flags & 0x08) != 0 ? @ext_factory : @default_factory
    check_chunk = @check_chunk_diff && (flags & 0x10) != 0
    use_pool = (flags & 0x20) != 0
    do_low_level = (flags & 0x40) != 0

    err = nil
    begin
      if do_low_level
        run_low_level(factory, payload, opts)
      end

      st1, res1 = unpack_all_1shot(factory, payload, opts, use_pool)

      # Streaming chunk-size & StringIO differential (only when not using pool.load single-object mode)
      if check_chunk && !(use_pool && opts.empty?)
        st2, res2 = unpack_all_chunked(factory, payload, opts, 3)
        if st1 != st2
          err = "chunk_status_diff: 1shot=#{st1} chunk3=#{st2}"
        elsif st1 == :ok && canon(res1) != canon(res2)
          err = "chunk_value_diff: 1shot=#{res1.length} chunk3=#{res2.length}"
        else
          st3, res3 = unpack_all_io(factory, payload, opts)
          if st1 != st3
            err = "io_status_diff: 1shot=#{st1} io=#{st3}"
          elsif st1 == :ok && canon(res1) != canon(res3)
            err = "io_value_diff: 1shot=#{res1.length} io=#{res3.length}"
          end
        end
      end

      # Pack -> unpack round-trip on successfully unpacked objects
      if err.nil? && @check_roundtrip && st1 == :ok && !res1.empty?
        res1.each do |obj|
          packed = factory.dump(obj)
          reloaded = factory.load(packed, opts)
          if canon(obj) != canon(reloaded)
            err = "roundtrip_mismatch: orig=#{obj.class} reloaded=#{reloaded.class}"
            break
          end
        rescue MessagePack::PackError, MessagePack::UnpackError, RangeError
          # e.g. unrepresentable ext or integer without bigint ext
        end
      end
    rescue *EXPECTED_ERRORS
      err = nil
    rescue StandardError, SystemStackError => e
      msg = e.message.to_s.lines.first.to_s.strip.sub(/:".*$/, ':"..."')
      err = "unexpected_exception: #{e.class}: #{msg}"
    end

    @iter += 1
    if @end_gc && (@iter & 7) == 0
      GC.start(full_mark: true, immediate_sweep: true)
    end
    err
  end
end
