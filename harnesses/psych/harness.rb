# frozen_string_literal: true

# Psych YAML Round-Trip Fuzzing Harness (`:ruby_afl`).
#
# Targets CRuby's `ext/psych` C extension (`libyaml` or `libfyaml`) +
# `ext/psych/lib/psych/**/*.rb` (`ScalarScanner`, `TreeBuilder`, `ToRuby`,
# `YamlTree`, `Emitter`, etc.) with Prism AST edge instrumentation + `# afl:ijon_*`.
#
# Input format:
#   Byte 0: load_flags (bit 0: symbolize_names; bit 1: aliases; bit 2: freeze;
#                       bit 3: permitted Rails classes; bits 4..5: mode 0..3;
#                       bit 7: canonical)
#   Byte 1: emit_flags (bits 0..1: indent; bits 2..3: line_width; bit 4: header;
#                       bit 5: StringIO; bits 6..7: encoding)
#   Bytes 2..N: YAML payload

require "date"
require "time"
require "stringio"
require "psych"

module RubyAflHarness
  PERMITTED_RAILS = [Symbol, Date, Time, Regexp, Range].freeze
  PERMITTED_STRICT = [].freeze
  INDENTS = [2, 1, 4, 9].freeze
  WIDTHS = [-1, 80, 20, 1].freeze
  ENCODINGS = [Encoding::UTF_8, Encoding::ASCII_8BIT, Encoding::UTF_16LE, Encoding::UTF_16BE].freeze
  ASAN_POISON = "\xBE\xBE\xBE".b.freeze

  class ChunkedIO
    def initialize(str, chunk = 7)
      @str = str
      @pos = 0
      @chunk = chunk
    end

    def external_encoding
      @str.encoding
    end

    def read(maxlen = nil, outbuf = nil)
      if @pos >= @str.bytesize
        return maxlen ? nil : "".b
      end

      n = maxlen ? [maxlen, @chunk].min : (@str.bytesize - @pos)
      slice = @str.byteslice(@pos, n)
      @pos += slice.bytesize
      if outbuf
        outbuf.replace(slice)
      else
        slice
      end
    end
  end

  def self.warmup
    Psych.dump(Psych.safe_load("---\na: 1\n"))
    @check_dump = ENV.fetch("FUZZ_PSYCH_CHECK_DUMP_ERRORS", "1") != "0"
    @check_reparse = ENV.fetch("FUZZ_PSYCH_CHECK_REPARSE", "1") != "0"
    @check_eq = ENV.fetch("FUZZ_PSYCH_CHECK_ROUNDTRIP_EQ", "0") != "0"
    @check_chunk_diff = ENV.fetch("FUZZ_PSYCH_CHECK_CHUNK_DIFF", "1") != "0"
    @chunk_size = [ENV.fetch("FUZZ_PSYCH_CHUNK_SIZE", "7").to_i, 1].max
  end

  def self.canon_node(node, depth = 0, budget = [1000])
    return :__limit__ if depth > 32 || budget[0] <= 0

    budget[0] -= 1
    case node
    when Psych::Nodes::Scalar
      [:scalar, node.value.to_s.b, node.anchor&.b, node.tag&.b, node.plain, node.quoted, node.style]
    when Psych::Nodes::Alias
      [:alias, node.anchor&.b]
    when Psych::Nodes::Sequence
      [:seq, node.anchor&.b, node.tag&.b, node.implicit, node.style, (node.children || []).map { |c| canon_node(c, depth + 1, budget) }]
    when Psych::Nodes::Mapping
      [:map, node.anchor&.b, node.tag&.b, node.implicit, node.style, (node.children || []).map { |c| canon_node(c, depth + 1, budget) }]
    when Psych::Nodes::Document
      [:doc, node.version, node.tag_directives, node.implicit, node.implicit_end, (node.children || []).map { |c| canon_node(c, depth + 1, budget) }]
    when Psych::Nodes::Stream
      [:stream, (node.children || []).map { |c| canon_node(c, depth + 1, budget) }]
    else
      node.class.name
    end
  end

  def self.diff_psych_chunk(src)
    ok1 = false
    s1 = nil
    begin
      s1 = Psych.parse_stream(StringIO.new(src))
      ok1 = true
    rescue Psych::Exception, EncodingError, ArgumentError, RangeError, SystemStackError, NoMemoryError
      ok1 = false
    end

    ok2 = false
    s2 = nil
    begin
      s2 = Psych.parse_stream(ChunkedIO.new(src, @chunk_size))
      ok2 = true
    rescue Psych::Exception, EncodingError, ArgumentError, RangeError, SystemStackError, NoMemoryError
      ok2 = false
    end

    if ok1 != ok2
      return "psych_chunk_status_diff: 1shot=#{ok1} chunk#{@chunk_size}=#{ok2}"
    end
    return nil unless ok1

    if canon_node(s1) != canon_node(s2)
      return "psych_chunk_ast_diff: 1shot_docs=#{s1.children.size} chunk#{@chunk_size}_docs=#{s2.children.size}"
    end
    nil
  end

  def self.check_leak(obj, max_str, check_poison, depth = 0, budget = [2000], seen = nil)
    return nil if depth > 16 || budget[0] <= 0

    budget[0] -= 1
    case obj
    when String
      return "leak_oracle: asan_uninit_0xbe_in_loaded" if check_poison && obj.b.include?(ASAN_POISON)
      return "leak_oracle: scalar_expansion (#{obj.bytesize} > #{max_str})" if max_str && obj.bytesize > max_str
    when Symbol
      s = obj.name
      return "leak_oracle: asan_uninit_0xbe_in_loaded" if check_poison && s.b.include?(ASAN_POISON)
      return "leak_oracle: scalar_expansion (#{s.bytesize} > #{max_str})" if max_str && s.bytesize > max_str
    when Array
      seen ||= {}
      return nil if seen[obj.object_id]

      seen[obj.object_id] = true
      obj.each do |v|
        r = check_leak(v, max_str, check_poison, depth + 1, budget, seen)
        return r if r
        return nil if budget[0] <= 0
      end
    when Hash
      seen ||= {}
      return nil if seen[obj.object_id]

      seen[obj.object_id] = true
      obj.each do |k, v|
        r = check_leak(k, max_str, check_poison, depth + 1, budget, seen)
        return r if r

        r = check_leak(v, max_str, check_poison, depth + 1, budget, seen)
        return r if r
        return nil if budget[0] <= 0
      end
    when Psych::Nodes::Scalar
      v = obj.value
      if v.is_a?(String)
        return "leak_oracle: asan_uninit_0xbe_in_loaded" if check_poison && v.b.include?(ASAN_POISON)
        return "leak_oracle: scalar_expansion (#{v.bytesize} > #{max_str})" if max_str && v.bytesize > max_str
      end
    when Psych::Nodes::Node
      ch = obj.children
      if ch
        ch.each do |c|
          r = check_leak(c, max_str, check_poison, depth + 1, budget, seen)
          return r if r
          return nil if budget[0] <= 0
        end
      end
    end
    nil
  end

  def self.check_error_leak(err, _raw_len, check_poison, _aliases)
    msg = err.message
    return nil unless msg.is_a?(String)
    return "leak_oracle: asan_uninit_0xbe_in_error_message" if check_poison && msg.b.include?(ASAN_POISON)

    nil
  end

  def self.deep_merge(a, b, depth = 0, budget = [2000])
    return b if depth > 16 || budget[0] <= 0 || !a.is_a?(Hash) || !b.is_a?(Hash)

    budget[0] -= 1
    out = a.dup
    b.each do |k, v|
      break if budget[0] <= 0

      out[k] = (out.key?(k) && out[k].is_a?(Hash) && v.is_a?(Hash)) ? deep_merge(out[k], v, depth + 1, budget) : v
    end
    out
  end

  def self.deep_eq?(a, b, depth = 0, budget = [2000])
    return true if a.equal?(b)
    return true if depth > 16 || budget[0] <= 0

    budget[0] -= 1
    if a.is_a?(Float) && b.is_a?(Float)
      return true if a.nan? && b.nan?

      return a == b
    end
    if a.is_a?(Time) && b.is_a?(Time)
      return (a.to_r - b.to_r).abs < Rational(1, 1000)
    end
    if a.is_a?(Array) && b.is_a?(Array)
      return false unless a.size == b.size

      return a.each_with_index.all? { |v, i| deep_eq?(v, b[i], depth + 1, budget) }
    end
    if a.is_a?(Hash) && b.is_a?(Hash)
      return false unless a.size == b.size

      return a.all? { |k, v| b.key?(k) && deep_eq?(v, b[k], depth + 1, budget) }
    end
    a == b
  end

  def self.run(raw)
    if raw.bytesize >= 2
      load_flags = raw.getbyte(0)
      emit_flags = raw.getbyte(1)
      payload = raw.byteslice(2, raw.bytesize - 2)
    else
      load_flags = 0
      emit_flags = 0
      payload = raw
    end

    enc = ENCODINGS[(emit_flags >> 6) & 3]
    src = payload.dup.force_encoding(enc)
    sym_names = (load_flags & 0x01) != 0
    aliases   = (load_flags & 0x02) != 0
    freeze_o  = (load_flags & 0x04) != 0
    permitted = (load_flags & 0x08) != 0 ? PERMITTED_RAILS : PERMITTED_STRICT
    mode      = (load_flags >> 4) & 3
    canonical = (load_flags & 0x80) != 0
    dump_opts = {
      indentation: INDENTS[emit_flags & 3],
      line_width:  WIDTHS[(emit_flags >> 2) & 3],
      canonical:   canonical,
      header:      (emit_flags & 0x10) != 0
    }
    use_io = (emit_flags & 0x20) != 0
    check_poison = !payload.include?(ASAN_POISON) && !payload.include?("\\".b) && !payload.include?("binary".b)

    if @check_chunk_diff && mode == 2 && src.bytesize > @chunk_size && !payload.include?("\x00".b)
      cdiff = diff_psych_chunk(src)
      return cdiff if cdiff
    end

    loaded = nil
    begin
      case mode
      when 0
        loaded = Psych.safe_load(src, permitted_classes: permitted, aliases: aliases, symbolize_names: sym_names, freeze: freeze_o)
      when 1
        loaded = Psych.safe_load_stream(src, permitted_classes: permitted, aliases: aliases, symbolize_names: sym_names, freeze: freeze_o)
      when 2
        loaded = Psych.parse_stream(src)
      when 3
        docs = Psych.safe_load_stream(src, permitted_classes: permitted, aliases: aliases, symbolize_names: sym_names, freeze: freeze_o)
        merged = {}
        docs.each { |d| merged = deep_merge(merged, d) if d.is_a?(Hash) }
        loaded = merged
      end
    rescue Psych::Exception, EncodingError, ArgumentError, RangeError, RegexpError, SystemStackError, NoMemoryError, TypeError, ZeroDivisionError => e
      return check_error_leak(e, payload.bytesize, check_poison, aliases)
    end

    max_str = aliases ? nil : (payload.bytesize * 2 + 64)
    leak = check_leak(loaded, max_str, check_poison)
    return leak if leak

    dumped = nil
    begin
      case mode
      when 0, 3
        if use_io
          io = StringIO.new
          Psych.dump(loaded, io, **dump_opts)
          dumped = io.string
        else
          dumped = Psych.dump(loaded, **dump_opts)
        end
      when 1
        dumped = Psych.dump_stream(*loaded)
      when 2
        if use_io
          io = StringIO.new
          loaded.yaml(io, **dump_opts)
          dumped = io.string
        else
          dumped = loaded.to_yaml(nil, **dump_opts)
        end
      end
    rescue SystemStackError, NoMemoryError
      return nil
    rescue NotImplementedError
      return nil if dump_opts[:canonical]

      raise
    rescue StandardError => e
      return "dump_error: #{e.class}: #{e.message}" if @check_dump

      return nil
    end

    if dumped.is_a?(String) && !dumped.empty?
      # afl:ijon_max(dumped.bytesize)
      return "leak_oracle: asan_uninit_0xbe_in_dumped" if check_poison && dumped.b.include?(ASAN_POISON)

      skip_reparse = (mode == 2 && loaded.respond_to?(:encoding) && loaded.encoding != Psych::Nodes::Stream::UTF8)
      if @check_reparse && !skip_reparse
        begin
          Psych.parse_stream(dumped)
        rescue Psych::SyntaxError => e
          return "reparse_error: #{e.class}: #{e.message}"
        rescue Psych::Exception, EncodingError, SystemStackError, NoMemoryError => e
          return check_error_leak(e, payload.bytesize, check_poison, aliases)
        end
      end
      if @check_eq && !skip_reparse && (mode == 0 || mode == 3)
        begin
          reloaded = Psych.safe_load(dumped, permitted_classes: PERMITTED_RAILS, aliases: true, symbolize_names: false)
          unless deep_eq?(loaded, reloaded)
            return "roundtrip_mismatch: loaded (#{loaded.class}) != reloaded (#{reloaded.class})"
          end
        rescue Psych::Exception, EncodingError, SystemStackError, NoMemoryError => e
          return check_error_leak(e, payload.bytesize, check_poison, aliases)
        end
      end
    end
    nil
  end
end
