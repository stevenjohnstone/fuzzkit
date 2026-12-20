# frozen_string_literal: true

# Rack::QueryParser Fuzzing Harness (`:ruby_afl`).
#
# Targets `rack/rack` (`lib/rack/query_parser.rb`, `lib/rack/utils.rb`) with
# Prism AST edge instrumentation, CmpLog, IJON, unhandled-exception oracle
# (only `Rack::BadRequest` allowed on untrusted query strings), nesting-depth
# enforcement, and `build_nested_query` round-trip checks.
#
# Input format:
#   Byte 0: flags
#     - bits 0..1: separator (0=nil, 1=";", 2=";,", 3="&")
#     - bits 2..3: encoding (UTF-8, ASCII-8BIT, US-ASCII, ISO-8859-1)
#     - bit 4: small param_depth_limit (4 vs default 32)
#     - bit 5: small params_limit (16 vs default 4096)
#     - bit 6: check build_nested_query round-trip
#   Bytes 1..N: query string

require "uri"
require "rack/utils"
require "rack/query_parser"

module RubyAflHarness
  SEPARATORS = [nil, ";", ";,", "&"].freeze
  ENCODINGS = [
    Encoding::UTF_8,
    Encoding::ASCII_8BIT,
    Encoding::US_ASCII,
    Encoding::ISO_8859_1
  ].freeze

  def self.warmup
    @qp_default = Rack::QueryParser.make_default(32)
    @qp_small_depth = Rack::QueryParser.make_default(4)
    @qp_small_params = Rack::QueryParser.make_default(32, params_limit: 16)
    @qp_small_both = Rack::QueryParser.make_default(4, params_limit: 16)
    @check_roundtrip = ENV.fetch("FUZZ_RACK_QUERY_CHECK_ROUNDTRIP", "1") != "0"
    @qp_default.parse_nested_query("a[b][]=1&a[b][]=2")
  end

  def self.max_depth(obj, depth = 0)
    case obj
    when Hash
      return depth if obj.empty?

      obj.each_value.map { |v| max_depth(v, depth + 1) }.max
    when Array
      return depth if obj.empty?

      obj.map { |v| max_depth(v, depth + 1) }.max
    else
      depth
    end
  end

  def self.run(raw)
    return nil if raw.bytesize < 2

    flags = raw.getbyte(0)
    sep = SEPARATORS[flags & 0x03]
    enc = ENCODINGS[(flags >> 2) & 0x03]
    small_depth = (flags & 0x10) != 0
    small_params = (flags & 0x20) != 0
    do_rt = @check_roundtrip && (flags & 0x40) != 0

    qp = if small_depth && small_params
           @qp_small_both
         elsif small_depth
           @qp_small_depth
         elsif small_params
           @qp_small_params
         else
           @qp_default
         end

    qs = raw.byteslice(1, raw.bytesize - 1).dup.force_encoding(enc)

    # 1. Flat query parser
    begin
      qp.parse_query(qs, sep)
    rescue Rack::BadRequest
      # Expected on malformed input
    rescue StandardError, SystemStackError => e
      return "unexpected_parse_query_exception: #{e.class}: #{e.message}"
    end

    # 2. Query pairs parser
    begin
      qp.parse_query_pairs(qs, sep)
    rescue Rack::BadRequest
      # Expected
    rescue StandardError, SystemStackError => e
      return "unexpected_parse_query_pairs_exception: #{e.class}: #{e.message}"
    end

    # 3. Nested query parser
    nested = nil
    begin
      nested = qp.parse_nested_query(qs, sep)
    rescue Rack::BadRequest
      return nil
    rescue StandardError, SystemStackError => e
      return "unexpected_parse_nested_query_exception: #{e.class}: #{e.message}"
    end

    # 4. Depth-limit enforcement check (each `[][k]` adds Array+Hash per step -> 2*limit)
    limit = qp.param_depth_limit
    d = max_depth(nested)
    if d > (limit * 2) + 2
      return "depth_limit_bypass: depth=#{d} limit=#{limit}"
    end

    # 5. build_nested_query round-trip check
    if do_rt && nested.is_a?(Hash) && !nested.empty?
      begin
        rebuilt = Rack::Utils.build_nested_query(nested)
        qp.parse_nested_query(rebuilt) if rebuilt.is_a?(String)
      rescue Rack::BadRequest, ArgumentError
        # Expected for some edge shapes (e.g. non-Hash/Array edge keys)
      rescue StandardError, SystemStackError => e
        return "unexpected_roundtrip_exception: #{e.class}: #{e.message}"
      end
    end

    nil
  end
end
