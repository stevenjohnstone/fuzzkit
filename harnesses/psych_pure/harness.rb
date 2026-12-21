# frozen_string_literal: true

# Psych::Pure YAML 1.2 Fuzzing Harness (`:ruby_afl`).
#
# Targets `kddnewton/psych-pure` (`lib/psych/pure.rb`: pure-Ruby YAML 1.2
# parser, comment-preserving LoadedObject/LoadedArray/LoadedHash delegators,
# and Emitter/SafeEmitter) with Prism AST edge instrumentation.
#
# Input format (compatible with `harnesses/psych/gen_seeds.rb` and `psych_gen`):
#   Byte 0: load_flags
#     bit 0: symbolize_names
#     bit 1: aliases
#     bit 2: freeze
#     bit 3: permitted Rails classes (Symbol, Date, Time, Regexp, Range)
#     bits 4..5: mode (0=safe_load+dump, 1=parse, 2=parse_stream, 3=safe_load_stream+dump_stream)
#     bit 6: comments (true/false)
#     bit 7: strict_integer
#   Byte 1: emit_flags
#     bit 0: parse_symbols
#     bit 1: use safe_dump instead of dump
#     bit 2: pass StringIO to dump
#     bit 3: exercise comment-mode parity (parse comments:false vs comments:true)
#   Bytes 2..N: UTF-8 YAML payload

require "date"
require "time"
require "stringio"
require "psych"
require "psych/pure"

module RubyAflHarness
  PERMITTED_RAILS = [Symbol, Date, Time, Regexp, Range].freeze
  PERMITTED_STRICT = [].freeze

  def self.warmup
    Psych::Pure.dump(Psych::Pure.safe_load("---\na: 1 # c\n", comments: true))
    @check_dump = ENV.fetch("FUZZ_PSYCH_PURE_CHECK_DUMP_ERRORS", "1") != "0"
    @check_reparse = ENV.fetch("FUZZ_PSYCH_PURE_CHECK_REPARSE", "1") != "0"
    @check_comments_parity = ENV.fetch("FUZZ_PSYCH_PURE_CHECK_COMMENTS_PARITY", "1") != "0"
    @check_idempotent = ENV.fetch("FUZZ_PSYCH_PURE_CHECK_IDEMPOTENT", "0") != "0"
  end

  def self.dump_and_reparse(obj, use_safe_dump:, use_io:, comments:, permitted: PERMITTED_STRICT, aliases: false, symbolize_names: false, freeze_objs: false, strict_integer: false, parse_symbols: true)
    dumped = begin
      if use_safe_dump
        use_io ? Psych::Pure.safe_dump(obj, StringIO.new).string : Psych::Pure.safe_dump(obj)
      else
        use_io ? Psych::Pure.dump(obj, StringIO.new).string : Psych::Pure.dump(obj)
      end
    rescue Psych::DisallowedClass, Psych::Exception
      return nil
    rescue StandardError => e
      raise "psych_pure_dump_error (#{e.class}): #{e.message}" if @check_dump

      return nil
    end

    if @check_reparse && dumped.is_a?(String) && !dumped.empty?
      begin
        Psych::Pure.parse(dumped, comments: comments)
      rescue Psych::SyntaxError => e
        raise "psych_pure_reparse_syntax_error (comments=#{comments}): #{e.message}"
      end
    end

    if @check_idempotent && dumped.is_a?(String) && !dumped.empty?
      begin
        obj2 = Psych::Pure.safe_load(
          dumped,
          permitted_classes: permitted,
          aliases: aliases,
          symbolize_names: symbolize_names,
          freeze: freeze_objs,
          strict_integer: strict_integer,
          parse_symbols: parse_symbols,
          comments: comments
        )
        dumped2 = use_safe_dump ? Psych::Pure.safe_dump(obj2) : Psych::Pure.dump(obj2)
        if dumped2 != dumped
          raise "psych_pure_roundtrip_not_idempotent (comments=#{comments}): len1=#{dumped.bytesize} len2=#{dumped2.bytesize}"
        end
      rescue Psych::Exception, EncodingError, ArgumentError, FrozenError
        nil
      end
    end
    nil
  end

  def self.check_comments_parity(yaml)
    ok_plain = false
    begin
      Psych::Pure.parse(yaml, comments: false)
      ok_plain = true
    rescue Psych::Exception, EncodingError, ArgumentError
      ok_plain = false
    end

    ok_comments = false
    err_comments = nil
    begin
      Psych::Pure.parse(yaml, comments: true)
      ok_comments = true
    rescue Psych::Exception, EncodingError, ArgumentError => e
      ok_comments = false
      err_comments = e
    end

    if ok_plain != ok_comments
      raise "psych_pure_comments_parity_diff: plain=#{ok_plain} comments=#{ok_comments} (#{err_comments&.class}: #{err_comments&.message})"
    end
  end

  def self.run(raw)
    return nil if raw.nil? || raw.bytesize < 3

    b0 = raw.getbyte(0)
    b1 = raw.getbyte(1)
    yaml = raw.byteslice(2, raw.bytesize - 2)
    yaml.force_encoding(Encoding::UTF_8)
    return nil unless yaml.valid_encoding?

    symbolize_names = (b0 & 1) != 0
    aliases = (b0 & 2) != 0
    freeze_objs = (b0 & 4) != 0
    permitted = (b0 & 8) != 0 ? PERMITTED_RAILS : PERMITTED_STRICT
    mode = (b0 >> 4) & 3
    comments = (b0 & 64) != 0
    strict_integer = (b0 & 128) != 0

    parse_symbols = (b1 & 1) != 0
    use_safe_dump = (b1 & 2) != 0
    use_io = (b1 & 4) != 0
    do_parity = @check_comments_parity && (b1 & 8) != 0

    begin
      case mode
      when 0
        obj = Psych::Pure.safe_load(
          yaml,
          permitted_classes: permitted,
          aliases: aliases,
          symbolize_names: symbolize_names,
          freeze: freeze_objs,
          strict_integer: strict_integer,
          parse_symbols: parse_symbols,
          comments: comments
        )
        dump_and_reparse(
          obj,
          use_safe_dump: use_safe_dump,
          use_io: use_io,
          comments: comments,
          permitted: permitted,
          aliases: aliases,
          symbolize_names: symbolize_names,
          freeze_objs: freeze_objs,
          strict_integer: strict_integer,
          parse_symbols: parse_symbols
        ) unless obj.nil?
      when 1
        Psych::Pure.parse(yaml, comments: comments)
      when 2
        Psych::Pure.parse_stream(yaml, comments: comments) { |_doc| }
      when 3
        # Note: blockless parse_stream / safe_load_stream currently raises
        # NoMethodError (`parser.handler`), so stream via block form.
        docs = []
        Psych::Pure.parse_stream(yaml, comments: comments) do |doc|
          docs << doc.to_ruby(symbolize_names: symbolize_names, freeze: freeze_objs, strict_integer: strict_integer, parse_symbols: parse_symbols, comments: comments) if docs.size < 16
        end
        if !docs.empty? && @check_dump
          docs.each do |doc|
            dump_and_reparse(doc, use_safe_dump: use_safe_dump, use_io: use_io, comments: comments) unless doc.nil?
          end
        end
      end

      check_comments_parity(yaml) if do_parity
    rescue Psych::Exception, EncodingError, ArgumentError
      nil
    rescue FrozenError
      raise unless freeze_objs && aliases
    rescue Psych::Pure::InternalException => e
      raise "psych_pure_internal_exception_leaked: #{e.message}"
    end
    nil
  end
end
