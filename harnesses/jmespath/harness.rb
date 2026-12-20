# frozen_string_literal: true

# JMESPath (`jmespath/jmespath.rb`) Fuzzing Harness (`:ruby_afl`).
#
# Targets JMESPath's lexer, Pratt parser, AST optimizer, CachingParser,
# built-in functions, and evaluator (`lib/jmespath/**/*.rb`) with Prism AST
# edge instrumentation + CmpLog + IJON.
#
# Input format:
#   Byte 0: flags
#     - bits 0..2: dataset selector (0..7; 7 = expr\x00json_data)
#     - bit 3: disable_visit_errors (0 = false, 1 = true)
#     - bit 4: check unoptimized vs optimized differential
#     - bit 5: check CachingParser repeat-eval
#     - bits 6..7: expression encoding (UTF-8, ASCII-8BIT, US-ASCII, ISO-8859-1)
#   Bytes 1..N: JMESPath expression (or expr\x00json when dataset == 7)

require "json"
require "stringio"

# jmespath/version.rb reads `../../../VERSION` relative to __FILE__, which does
# not exist once `lib/` is copied into `instrumented_lib_*`. Pre-register it so
# `require "jmespath"` loads cleanly without touching the filesystem.
module JMESPath
  VERSION = "1.7.0"
end
$LOADED_FEATURES << File.join(__dir__, "jmespath", "version.rb")

require "jmespath"

module RubyAflHarness
  ENCODINGS = [
    Encoding::UTF_8,
    Encoding::ASCII_8BIT,
    Encoding::US_ASCII,
    Encoding::ISO_8859_1
  ].freeze

  InnerStruct = Struct.new(:b, :list, :num)
  OuterStruct = Struct.new(:a, :items, :name)

  def self.build_datasets
    by_id = {}.compare_by_identity
    by_id["a".dup] = [1, 2, 3]
    by_id["b".dup] = { "c" => "hello" }

    [
      # 0: Rich nested JSON-like structure (hashes, arrays, numbers, bools, nil, strings)
      {
        "a" => { "b" => { "c" => "val", "d" => [0, 1, -2, 3.5, nil, true, false, "", "foo"] } },
        "foo" => [
          { "bar" => 1, "name" => "b", "tags" => ["x", "y"] },
          { "bar" => 2, "name" => "a", "tags" => [] },
          { "bar" => nil, "name" => "c", "tags" => ["z"] }
        ],
        "nums" => [3, 1, 4, 1, 5, -9, 0, 2.5],
        "strs" => ["alpha", "beta", "gamma", ""],
        "nested" => [[1, [2, 3]], [], [4]],
        "empty_h" => {},
        "empty_a" => [],
        "null" => nil,
        "flag" => true
      },
      # 1: Array of mixed types at root
      [1, "two", nil, true, false, { "a" => 1, "b" => [10, 20] }, [3, 4], -0.0, 1e20],
      # 2: Struct-backed data (AWS SDK response style)
      OuterStruct.new(
        InnerStruct.new("hello", [1, 2, 3], 42),
        [InnerStruct.new("x", [], 1), InnerStruct.new("y", [9], 2)],
        "root"
      ),
      # 3: Symbol-keyed Hash (indifferent access)
      {
        a: { b: 1, c: [10, 20, 30] },
        items: [{ id: 1, name: "one" }, { id: 2, name: "two" }],
        flag: false
      },
      # 4: compare_by_identity Hash
      by_id,
      # 5: Edge numeric / Unicode / empty strings
      {
        "big" => 10**30,
        "neg" => -(10**30),
        "zero" => 0,
        "fzero" => -0.0,
        "uni" => "日本語\u{1F680}",
        "" => "empty_key",
        "1" => "digit_key"
      },
      # 6: Scalar root
      "scalar_root"
    ]
  end

  def self.warmup
    @datasets = build_datasets
    @parser_strict = JMESPath::Parser.new
    @parser_no_err = JMESPath::Parser.new(disable_visit_errors: true)
    @caching_strict = JMESPath::CachingParser.new
    @caching_no_err = JMESPath::CachingParser.new(disable_visit_errors: true)
    @check_opt_diff = ENV.fetch("FUZZ_JMESPATH_CHECK_OPT_DIFF", "1") != "0"
    @check_cache_diff = ENV.fetch("FUZZ_JMESPATH_CHECK_CACHE_DIFF", "1") != "0"
    JMESPath.search("a.b.c", @datasets[0])
  end

  # Guard against NaN != NaN in structural equality checks
  def self.same_result?(a, b, depth = 0)
    return true if a.equal?(b)
    return true if depth > 64

    case a
    when Float
      b.is_a?(Float) && ((a.nan? && b.nan?) || a == b)
    when Array
      b.is_a?(Array) && a.length == b.length &&
        a.each_with_index.all? { |x, i| same_result?(x, b[i], depth + 1) }
    when Hash
      b.is_a?(Hash) && a.length == b.length &&
        a.all? { |k, v| b.key?(k) && same_result?(v, b[k], depth + 1) }
    when JMESPath::Nodes::Expression
      b.is_a?(JMESPath::Nodes::Expression)
    else
      a == b
    end
  end

  def self.run(raw)
    return nil if raw.bytesize < 2

    flags = raw.getbyte(0)
    ds_idx = flags & 0x07
    disable_err = (flags & 0x08) != 0
    check_opt = @check_opt_diff && (flags & 0x10) != 0
    check_cache = @check_cache_diff && (flags & 0x20) != 0
    enc = ENCODINGS[(flags >> 6) & 3]

    body = raw.byteslice(1, raw.bytesize - 1)
    if ds_idx == 7
      sep = body.index("\x00")
      if sep
        expr_bytes = body.byteslice(0, sep)
        json_bytes = body.byteslice(sep + 1, body.bytesize - sep - 1)
        data = begin
          JSON.parse(json_bytes.force_encoding(Encoding::UTF_8))
        rescue JSON::ParserError, EncodingError, ArgumentError
          @datasets[0]
        end
      else
        expr_bytes = body
        data = @datasets[0]
      end
    else
      expr_bytes = body
      data = @datasets[ds_idx]
    end

    expr = expr_bytes.dup.force_encoding(enc)
    parser = disable_err ? @parser_no_err : @parser_strict

    # 1. Parse + evaluate (unoptimized AST if checking opt diff, else optimized)
    ast = nil
    begin
      ast = parser.parse(expr)
    rescue JMESPath::Errors::Error
      return nil
    rescue StandardError, SystemStackError => e
      return "unexpected_parse_exception: #{e.class}: #{e.message}"
    end

    opt_val = nil
    opt_err = nil
    begin
      opt_val = ast.optimize.visit(data)
    rescue JMESPath::Errors::Error => e
      if disable_err
        return "disable_visit_errors_leaked: #{e.class}: #{e.message}"
      end
      opt_err = e.class
    rescue StandardError, SystemStackError => e
      return "unexpected_visit_exception: #{e.class}: #{e.message}"
    end

    # 2. Unoptimized vs optimized AST differential
    if check_opt
      raw_val = nil
      raw_err = nil
      begin
        raw_val = ast.visit(data)
      rescue JMESPath::Errors::Error => e
        if disable_err
          return "disable_visit_errors_leaked_unopt: #{e.class}: #{e.message}"
        end
        raw_err = e.class
      rescue StandardError, SystemStackError => e
        return "unexpected_unopt_exception: #{e.class}: #{e.message}"
      end

      if opt_err != raw_err
        return "opt_error_diff: opt=#{opt_err.inspect} unopt=#{raw_err.inspect}"
      elsif opt_err.nil? && !same_result?(opt_val, raw_val)
        return "opt_value_diff: opt=#{opt_val.class} unopt=#{raw_val.class}"
      end
    end

    # 3. CachingParser repeat-eval differential
    if check_cache
      cparser = disable_err ? @caching_no_err : @caching_strict
      2.times do
        c_val = nil
        c_err = nil
        begin
          c_val = cparser.parse(expr).optimize.visit(data)
        rescue JMESPath::Errors::Error => e
          if disable_err
            return "disable_visit_errors_leaked_cache: #{e.class}: #{e.message}"
          end
          c_err = e.class
        rescue StandardError, SystemStackError => e
          return "unexpected_cache_exception: #{e.class}: #{e.message}"
        end

        if c_err != opt_err
          return "cache_error_diff: cache=#{c_err.inspect} direct=#{opt_err.inspect}"
        elsif c_err.nil? && !same_result?(c_val, opt_val)
          return "cache_value_diff: cache=#{c_val.class} direct=#{opt_val.class}"
        end
      end
    end

    nil
  end
end
