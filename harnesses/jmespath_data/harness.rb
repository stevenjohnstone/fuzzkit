# frozen_string_literal: true

# JMESPath Untrusted-JSON Fuzzing Harness (`:ruby_afl`).
#
# Evaluates real-world trusted JMESPath expressions (AWS SDK waiters + all 26
# JMESPath built-in functions) against fuzzer-mutated untrusted JSON documents.
# Matches `jmespath.rb`'s own threat model (expressions trusted, JSON untrusted).
#
# Input format:
#   Byte 0: expression selector (`TRUSTED_EXPRS[b0 % n]`)
#   Byte 1: flags
#     - bit 0: disable_visit_errors (0 = false, 1 = true — AWS SDK default)
#     - bit 1: check unoptimized vs optimized AST differential
#     - bit 2: check CachingParser repeat-eval
#     - bit 3: wrap top-level Hash in Struct (with __trap__ method) or compare_by_identity
#     - bit 4: symbolize top-level Hash keys
#   Bytes 2..N: untrusted JSON payload

require "json"
require "stringio"

# jmespath/version.rb reads `../../../VERSION` relative to __FILE__, which does
# not exist once `lib/` is copied into `instrumented_lib_*`.
module JMESPath
  VERSION = "1.7.0"
end
$LOADED_FEATURES << File.join(__dir__, "jmespath", "version.rb")
$LOADED_FEATURES << File.expand_path("../jmespath/version.rb", __dir__)

require "jmespath"
require "trusted_expressions"

module RubyAflHarness
  TrapStruct = Struct.new(:a, :b, :c, :d, :services, :reservations, :images) do
    def __trap__
      raise "called_non_member_method_on_struct"
    end
  end

  def self.warmup
    @exprs = JmespathTrustedExpressions::EXPRS
    @parser_strict = JMESPath::Parser.new
    @parser_no_err = JMESPath::Parser.new(disable_visit_errors: true)
    @caching_strict = JMESPath::CachingParser.new
    @caching_no_err = JMESPath::CachingParser.new(disable_visit_errors: true)
    @check_opt_diff = ENV.fetch("FUZZ_JMESPATH_CHECK_OPT_DIFF", "1") != "0"
    @check_cache_diff = ENV.fetch("FUZZ_JMESPATH_CHECK_CACHE_DIFF", "1") != "0"

    # Pre-parse trusted expressions (syntax is valid; invalid ones dropped)
    @asts_strict = @exprs.map { |e| @parser_strict.parse(e) }
    @asts_no_err = @exprs.map { |e| @parser_no_err.parse(e) }
    @opt_strict = @asts_strict.map(&:optimize)
    @opt_no_err = @asts_no_err.map(&:optimize)

    @opt_strict[0].visit({ "services" => [] })
  end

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
    else
      a == b
    end
  end

  def self.transform_data(data, flags)
    return data unless data.is_a?(Hash)

    if (flags & 0x08) != 0
      if (flags & 0x10) != 0
        s = TrapStruct.new
        s.members.each { |m| s[m] = data[m.to_s] if data.key?(m.to_s) }
        return s
      else
        h = {}.compare_by_identity
        data.each { |k, v| h[k.dup] = v }
        return h
      end
    elsif (flags & 0x10) != 0
      return data.each_with_object({}) { |(k, v), h| h[k.valid_encoding? ? k.to_sym : k] = v }
    end

    data
  end

  def self.eval_json(expr_idx, flags, json_str)
    data = begin
      JSON.parse(json_str, max_nesting: 100)
    rescue JSON::ParserError, JSON::NestingError, EncodingError, ArgumentError
      return nil
    end

    data = transform_data(data, flags)
    idx = expr_idx % @exprs.length
    disable_err = (flags & 0x01) != 0
    check_opt = @check_opt_diff && (flags & 0x02) != 0
    check_cache = @check_cache_diff && (flags & 0x04) != 0

    opt_ast = disable_err ? @opt_no_err[idx] : @opt_strict[idx]
    raw_ast = disable_err ? @asts_no_err[idx] : @asts_strict[idx]

    opt_val = nil
    opt_err = nil
    begin
      opt_val = opt_ast.visit(data)
    rescue JMESPath::Errors::Error => e
      if disable_err
        return "disable_visit_errors_leaked: expr=#{@exprs[idx].inspect} #{e.class}: #{e.message}"
      end
      opt_err = e.class
    rescue StandardError, SystemStackError => e
      return "unexpected_visit_exception: expr=#{@exprs[idx].inspect} #{e.class}: #{e.message}"
    end

    if check_opt
      raw_val = nil
      raw_err = nil
      begin
        raw_val = raw_ast.visit(data)
      rescue JMESPath::Errors::Error => e
        if disable_err
          return "disable_visit_errors_leaked_unopt: expr=#{@exprs[idx].inspect} #{e.class}: #{e.message}"
        end
        raw_err = e.class
      rescue StandardError, SystemStackError => e
        return "unexpected_unopt_exception: expr=#{@exprs[idx].inspect} #{e.class}: #{e.message}"
      end

      if opt_err != raw_err
        return "opt_error_diff: expr=#{@exprs[idx].inspect} opt=#{opt_err} unopt=#{raw_err}"
      elsif opt_err.nil? && !same_result?(opt_val, raw_val)
        return "opt_value_diff: expr=#{@exprs[idx].inspect} opt=#{opt_val.class} unopt=#{raw_val.class}"
      end
    end

    if check_cache
      cparser = disable_err ? @caching_no_err : @caching_strict
      c_val = nil
      c_err = nil
      begin
        c_val = cparser.parse(@exprs[idx]).optimize.visit(data)
      rescue JMESPath::Errors::Error => e
        if disable_err
          return "disable_visit_errors_leaked_cache: expr=#{@exprs[idx].inspect} #{e.class}: #{e.message}"
        end
        c_err = e.class
      rescue StandardError, SystemStackError => e
        return "unexpected_cache_exception: expr=#{@exprs[idx].inspect} #{e.class}: #{e.message}"
      end

      if c_err != opt_err
        return "cache_error_diff: expr=#{@exprs[idx].inspect} cache=#{c_err} direct=#{opt_err}"
      elsif c_err.nil? && !same_result?(c_val, opt_val)
        return "cache_value_diff: expr=#{@exprs[idx].inspect} cache=#{c_val.class} direct=#{opt_val.class}"
      end
    end

    nil
  end

  def self.run(raw)
    return nil if raw.bytesize < 3

    expr_idx = raw.getbyte(0)
    flags = raw.getbyte(1)
    json_str = raw.byteslice(2, raw.bytesize - 2).force_encoding(Encoding::UTF_8)
    eval_json(expr_idx, flags, json_str)
  end
end
