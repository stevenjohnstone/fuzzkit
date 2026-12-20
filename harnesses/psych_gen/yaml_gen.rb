# frozen_string_literal: true

# Structure-Aware Bytecode YAML Generator (`PsychYamlGen`).
#
# Deterministically decodes compact AFL++ bytecode inputs (first 2 bytes are
# forwarded verbatim as `harnesses/psych/harness.rb` load_flags + emit_flags;
# remaining bytes drive a recursive YAML 1.1/1.2 AST/emitter VM) into valid
# and subtly adversarial YAML documents exercising:
#   - `%YAML 1.1` / `%YAML 1.2` and `%TAG` directives + multi-document streams
#   - Block & flow mappings/sequences, complex `?` keys, empty nodes
#   - Balanced `&aN` anchors, `*aN` aliases, and `<<: *aN` / `<<: [*aN, ...]` merges
#   - Block scalars (`|`, `|-`, `|+`, `|2`, `>`, `>-`, `>+`) with indentation
#   - Single/double-quoted scalars with escapes (`\u`, `\x`, `\n`, `\0`)
#   - YAML 1.1/1.2 & Psych Ruby tags (`!binary`, `!omap`, `!set`, `!ruby/sym`,
#     `!ruby/regexp`, `!ruby/range`, `!ruby/object:...`, `!ruby/struct:...`,
#     `!ruby/hash-with-ivars`, `!ruby/data-with-ivars`, `!!str`, `!!int`, etc.)
#
# Exposes `.generate(raw)` (returns 2-byte header + YAML for `bytecode_bridge.rb`
# and `harnesses/psych_gen/harness.rb`) and `.generate_yaml(raw)` (YAML only).

module PsychYamlGen
  MAX_DEPTH = 5
  MAX_STEPS = 48
  MAX_OUT_BYTES = 3800

  KEYS = %w[
    a b key str members ivars << yes no null ~
    2026-12-14 :sym @ivar foo-bar
  ].freeze

  TAGS = [
    "", "", "", "",
    "!!str", "!!int", "!!float", "!!bool", "!!null", "!!seq", "!!map",
    "!!merge", "!binary", "!!binary", "!omap", "!set",
    "!ruby/sym", "!ruby/regexp", "!ruby/range",
    "!ruby/object:Object", "!ruby/object:Time", "!ruby/struct:Struct",
    "!ruby/hash-with-ivars", "!ruby/data-with-ivars", "!ruby/data",
    "!e!custom", "!local"
  ].freeze

  SCALARS = [
    "hello", "", "123", "-0x1f", "0o77", "1.5e+10", ".inf", "-.inf", ".nan",
    "true", "false", "null", "~", "yes", "no", "on", "off",
    "2026-12-14", "2026-12-14 12:34:56.789 Z", "3000-01-01 01:02:03",
    "YQ==", "/w==", "PDw=", "/abc/i", "1..10", ":foo", "a: b", "<<",
    "\"quoted\\n\\t\\u0041\\x42\"", "'single''quote'",
    "\"\\u0000\"", "\"\\ud83d\\ude80\"", "line1\n  line2"
  ].freeze

  BLOCK_STYLES = ["|", "|-", "|+", "|2", "|2+", ">", ">-", ">+", ">2"].freeze

  TAG_DIRECTIVES = [
    "%TAG !e! tag:example.com,2000:app/\n",
    "%TAG ! tag:yaml.org,2002:\n",
    "%TAG !! tag:yaml.org,2002:\n",
    "%TAG !r! tag:ruby.yaml.org,2002:\n"
  ].freeze

  class VM
    def initialize(bytes)
      @bytes = bytes
      @pos = 0
      @len = bytes.bytesize
      @out = +""
      @anchors = []
      @steps = 0
    end

    def next_byte
      return nil if @pos >= @len

      b = @bytes.getbyte(@pos)
      @pos += 1
      b
    end

    def pick(arr)
      b = next_byte
      return arr[0] if b.nil?

      arr[b % arr.size]
    end

    def build
      return "---\na: 1\n" if @len == 0

      hdr = next_byte || 0
      has_dir = false
      if (hdr & 0x03) == 1
        @out << "%YAML 1.1\n"
        has_dir = true
      elsif (hdr & 0x03) == 2
        @out << "%YAML 1.2\n"
        has_dir = true
      end
      if (hdr & 0x04) != 0
        @out << pick(TAG_DIRECTIVES)
        has_dir = true
      end
      doc_count = ((hdr >> 3) & 0x03) + 1
      doc_count = 2 if doc_count > 2

      doc_count.times do |di|
        break if @out.bytesize >= MAX_OUT_BYTES

        @out << "---\n" if di > 0 || has_dir || (hdr & 0x20) != 0
        emit_node(0, inline: false)
        @out << "\n" unless @out.end_with?("\n")
        @out << "...\n" if (hdr & 0x40) != 0
      end

      @out.empty? ? "---\n" : @out
    end

    private

    def maybe_anchor_and_tag
      b = next_byte || 0
      parts = []
      if (b & 0x07) == 1 && @anchors.size < 6
        name = "a#{@anchors.size}"
        @anchors << name
        parts << "&#{name}"
      end
      tag = TAGS[(b >> 3) % TAGS.size]
      parts << tag unless tag.empty?
      parts.empty? ? "" : "#{parts.join(' ')} "
    end

    def emit_node(depth, inline:)
      return if @out.bytesize >= MAX_OUT_BYTES

      @steps += 1
      if depth >= MAX_DEPTH || @steps >= MAX_STEPS || @pos >= @len
        emit_scalar(depth, inline: inline)
        return
      end

      op = (next_byte || 0) % 10
      case op
      when 0, 1
        emit_scalar(depth, inline: inline)
      when 2
        emit_block_mapping(depth, inline: inline)
      when 3
        emit_flow_mapping(depth)
      when 4
        emit_block_sequence(depth, inline: inline)
      when 5
        emit_flow_sequence(depth)
      when 6
        emit_block_scalar(depth)
      when 7
        emit_alias_or_scalar(depth, inline: inline)
      when 8
        emit_tagged_special(depth, inline: inline)
      when 9
        emit_json_hybrid(depth, inline: inline)
      end
    end

    def emit_scalar(_depth, inline:)
      prefix = maybe_anchor_and_tag
      s = pick(SCALARS)
      @out << prefix << s
      @out << "\n" unless inline
    end

    def emit_alias_or_scalar(depth, inline:)
      if !@anchors.empty?
        @out << "*" << pick(@anchors)
        @out << "\n" unless inline
      else
        emit_scalar(depth, inline: inline)
      end
    end

    def emit_block_scalar(depth)
      prefix = maybe_anchor_and_tag
      style = pick(BLOCK_STYLES)
      indent = "  " * (depth + 1)
      lines = ((next_byte || 0) % 3) + 1
      @out << prefix << style << "\n"
      lines.times do
        break if @out.bytesize >= MAX_OUT_BYTES

        @out << indent << pick(SCALARS).tr("\n", " ") << "\n"
      end
    end

    def emit_block_mapping(depth, inline:)
      prefix = maybe_anchor_and_tag
      indent = "  " * depth
      count = ((next_byte || 0) % 4) + 1
      if inline
        @out << prefix.rstrip unless prefix.empty?
        @out << "\n"
        indent = "  " * (depth + 1)
        depth += 1
      elsif !prefix.empty?
        @out << prefix.rstrip << "\n"
      end

      count.times do
        break if @out.bytesize >= MAX_OUT_BYTES || @steps >= MAX_STEPS

        kmode = (next_byte || 0) % 6
        @out << indent
        case kmode
        when 0, 1, 2
          @out << pick(KEYS) << ": "
          emit_node(depth + 1, inline: true)
          @out << "\n" unless @out.end_with?("\n")
        when 3
          # Merge key (single alias or sequence of aliases)
          @out << "<<: "
          if !@anchors.empty? && ((next_byte || 0) & 1) == 0
            @out << "*" << pick(@anchors) << "\n"
          elsif !@anchors.empty?
            @out << "[*" << pick(@anchors) << ", *" << pick(@anchors) << "]\n"
          else
            emit_flow_mapping(depth + 1)
            @out << "\n"
          end
        when 4
          # Complex explicit key (`? ... : ...`)
          @out << "? "
          emit_flow_sequence(depth + 1)
          @out << "\n" << indent << ": "
          emit_node(depth + 1, inline: true)
          @out << "\n" unless @out.end_with?("\n")
        when 5
          # Tagged key
          tag = pick(TAGS)
          @out << tag << " " unless tag.empty?
          @out << pick(KEYS) << ": "
          emit_node(depth + 1, inline: true)
          @out << "\n" unless @out.end_with?("\n")
        end
      end
    end

    def emit_flow_mapping(depth)
      prefix = maybe_anchor_and_tag
      count = ((next_byte || 0) % 3) + 1
      @out << prefix << "{"
      count.times do |i|
        break if @out.bytesize >= MAX_OUT_BYTES || @steps >= MAX_STEPS

        @out << ", " if i > 0
        @out << pick(KEYS) << ": "
        if depth + 1 >= MAX_DEPTH
          @out << pick(SCALARS)
        else
          emit_flow_value(depth + 1)
        end
      end
      @out << "}"
    end

    def emit_block_sequence(depth, inline:)
      prefix = maybe_anchor_and_tag
      indent = "  " * depth
      count = ((next_byte || 0) % 4) + 1
      if inline
        @out << prefix.rstrip unless prefix.empty?
        @out << "\n"
        indent = "  " * (depth + 1)
        depth += 1
      elsif !prefix.empty?
        @out << prefix.rstrip << "\n"
      end

      count.times do
        break if @out.bytesize >= MAX_OUT_BYTES || @steps >= MAX_STEPS

        @out << indent << "- "
        emit_node(depth + 1, inline: true)
        @out << "\n" unless @out.end_with?("\n")
      end
    end

    def emit_flow_sequence(depth)
      prefix = maybe_anchor_and_tag
      count = ((next_byte || 0) % 4) + 1
      @out << prefix << "["
      count.times do |i|
        break if @out.bytesize >= MAX_OUT_BYTES || @steps >= MAX_STEPS

        @out << ", " if i > 0
        if depth + 1 >= MAX_DEPTH
          @out << pick(SCALARS)
        else
          emit_flow_value(depth + 1)
        end
      end
      @out << "]"
    end

    def emit_flow_value(depth)
      @steps += 1
      case (next_byte || 0) % 5
      when 0, 1
        @out << pick(SCALARS)
      when 2
        emit_flow_sequence(depth)
      when 3
        emit_flow_mapping(depth)
      when 4
        if !@anchors.empty?
          @out << "*" << pick(@anchors)
        else
          @out << maybe_anchor_and_tag << pick(SCALARS)
        end
      end
    end

    def emit_tagged_special(_depth, inline:)
      case (next_byte || 0) % 6
      when 0
        @out << "!ruby/range {begin: 1, end: 5, excl: false}"
      when 1
        @out << "!ruby/regexp /foo[a-z]+/i"
      when 2
        @out << "!binary |\n  SGVsbG8gd29ybGQ=\n"
        return
      when 3
        @out << "!omap [a: 1, b: 2]"
      when 4
        @out << "!set {a: null, b: null}"
      when 5
        @out << "!ruby/hash-with-ivars {elements: {a: 1}, ivars: {'@x': 2}}"
      end
      @out << "\n" unless inline
    end

    def emit_json_hybrid(depth, inline:)
      # Tight JSON-in-YAML: quoted keys with no space after `:`, tabs in flow,
      # JSON+YAML escapes, and YAML anchors/tags embedded inside JSON objects.
      mode = (next_byte || 0) % 4
      prefix = maybe_anchor_and_tag
      sep = mode == 1 ? "\t" : ""
      count = ((next_byte || 0) % 4) + 1
      @out << prefix << "{"
      count.times do |i|
        break if @out.bytesize >= MAX_OUT_BYTES || @steps >= MAX_STEPS

        @out << "," << sep if i > 0
        key = pick(KEYS)
        if mode == 2 && i == 0
          # Unquoted key with no space after `:` (YAML plain scalar key -> nil!)
          @out << key << ":" << "1"
          next
        end
        @out << '"' << key << '":' << sep
        vkind = (next_byte || 0) % 6
        case vkind
        when 0
          @out << pick(SCALARS)
        when 1
          @out << '"\\u0041\\/\\x41\\N\\_\\L\\P"'
        when 2
          if !@anchors.empty?
            @out << "*" << pick(@anchors)
          else
            @out << "[1,2,true,null]"
          end
        when 3
          if @anchors.size < 6
            name = "a#{@anchors.size}"
            @anchors << name
            @out << "&#{name} [1,2]"
          else
            @out << '{"nested":true}'
          end
        when 4
          tag = pick(TAGS)
          @out << (tag.empty? ? "123" : "#{tag} 123")
        when 5
          if depth + 1 < MAX_DEPTH
            emit_flow_value(depth + 1)
          else
            @out << "null"
          end
        end
      end
      @out << "}"
      @out << "\n" unless inline
    end
  end

  module_function

  def generate_yaml(raw)
    bytes = raw.is_a?(String) ? raw.b : raw.to_s.b
    body = bytes.bytesize > 2 ? bytes.byteslice(2..-1) : "".b
    VM.new(body).build
  end

  def generate(raw)
    bytes = raw.is_a?(String) ? raw.b : raw.to_s.b
    hdr = if bytes.bytesize >= 2
            bytes.byteslice(0, 2)
          else
            "\x00\x00".b
          end
    (hdr + generate_yaml(bytes).b).b
  end
end
