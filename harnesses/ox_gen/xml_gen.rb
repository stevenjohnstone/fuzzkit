# frozen_string_literal: true

# Compact Bytecode-to-XML Generator (`OxXmlGen`).
#
# Interprets a short byte stream (<= 512 bytes) as an instruction stream that
# builds well-formed (and occasionally subtly malformed) XML documents covering:
#   - XML declarations (1.0 / encodings / standalone)
#   - DOCTYPE declarations with internal subsets (ELEMENT / ENTITY / ATTLIST)
#   - Balanced nested & self-closing elements, namespaces (`xmlns:`), UTF-8 tags
#   - Attributes (single/double quoted, entities, duplicates, whitespace, CRLF)
#   - Mixed text, `<![CDATA[...]]>`, numeric/hex/named character references
#   - Comments (`<!-- ... -->`) and Processing Instructions (`<?pi ...?>`)
#   - Ox `:limited` object-XML tags (`<a>`, `<h>`, `<i>`, `<f>`, `<s>`, `<x>`, `<t>`, `<m>`, `<k>`, `<z/>`)
#
# Because every opened element is tracked on a stack and closed at EOF, the
# generated XML consistently passes strict well-formedness checks in both Ox
# and Nokogiri (libxml2), driving deep DOM, entity, namespace, SAX, and
# differential coverage.

module OxXmlGen
  MAX_STEPS = 96
  MAX_DEPTH = 12
  MAX_OUT_BYTES = 4096

  TAGS = [
    "root", "item", "node", "doc", "ns:el", "a:b", "café",
    "a", "h", "i", "f", "s", "t", "m", "x", "k", "z", "y", "n", "o"
  ].map(&:b).freeze

  ATTR_NAMES = [
    "id", "name", "type", "ns:attr", "a:x", "xmlns", "xmlns:ns", "xmlns:a",
    "xml:space", "xml:lang", "c", "v", "名前", "k", "data-x", "empty"
  ].map(&:b).freeze

  ATTR_VALS = [
    "1", "", "test", "http://example.com/ns", "http://example.com/a",
    "preserve", "en", "a&amp;b", "&#65;&#x42;", "x&#x09;y",
    "a'b", 'a"b', "  spaced  ", "line1\r\nline2", "値", "Object"
  ].map(&:b).freeze

  TEXT_CHUNKS = [
    "hello", "42", "-99", "3.14", "1e-5", "2026-12-13T00:00:00Z",
    "YWJj", "sym", "key1", "a&amp;b&lt;c&gt;d&quot;e&apos;f",
    "&#65;&#x42;&#x1F600;", "こんにちは", "line1\r\nline2",
    "  leading and trailing  ", "]]&gt;", "a &amp; b"
  ].map(&:b).freeze

  CDATA_CHUNKS = [
    "<not>a&tag;</not>", "plain cdata", "a&amp;b&#65;", "]]", "line1\r\nline2",
    "<!-- not a comment -->", "<?not pi?>", "日本語"
  ].map(&:b).freeze

  PI_TARGETS = %w[pi xml-stylesheet target proc].freeze
  PI_DATA = ["", "data", 'type="text/xsl" href="a.xsl"', "a?b", "x = 1"].freeze
  COMMENTS = [" comment ", " a - b ", " <tag> &amp; ", "", "line1\r\nline2"].freeze

  DOCTYPES = [
    '<!DOCTYPE root [<!ELEMENT root ANY>]>',
    '<!DOCTYPE root [<!ELEMENT root (#PCDATA)><!ATTLIST root id CDATA #IMPLIED>]>',
    '<!DOCTYPE doc [<!ENTITY x "val">]>',
    "<!DOCTYPE a>"
  ].freeze

  PROLOGS = [
    "",
    '<?xml version="1.0"?>',
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
    "\xEF\xBB\xBF<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
  ].map(&:b).freeze

  # Safe ASCII/UTF-8 text sanitizer (strips NUL and illegal XML 1.0 control chars
  # unless raw-fault opcode is explicitly used).
  def self.sanitize_text(str)
    s = str.dup.force_encoding(Encoding::UTF_8)
    s = s.encode(Encoding::UTF_8, invalid: :replace, undef: :replace, replace: "x") unless s.valid_encoding?
    s.gsub(/[\x00-\x08\x0B\x0C\x0E-\x1F<>&"']/, "x").b
  end

  def self.format_attrs(buf, bytes, pos, count)
    used = {}
    count.times do
      break if pos + 1 >= bytes.size

      an = ATTR_NAMES[bytes[pos] % ATTR_NAMES.size]
      av_b = bytes[pos + 1]
      pos += 2

      # Allow occasional duplicate attribute only when high bit is set (differential probe)
      if used[an] && (av_b & 0x80).zero?
        an = "#{an}#{used.size}"
      end
      used[an] = true

      val = ATTR_VALS[av_b % ATTR_VALS.size]
      quote = (av_b & 0x40).zero? ? '"' : "'"
      val = val.gsub(quote, quote == '"' ? "&quot;" : "&apos;")
      buf << " " << an << "=" << quote << val << quote
    end
    pos
  end

  def self.generate(raw)
    bytes = raw.bytes
    return "<root/>" if bytes.empty?

    out = +""
    out.force_encoding(Encoding::BINARY)
    pos = 0

    # Header byte 0: prolog + doctype selection
    hdr = bytes[pos]
    pos += 1
    prolog = PROLOGS[hdr % PROLOGS.size]
    out << prolog unless prolog.empty?
    if (hdr & 0x20) != 0
      out << DOCTYPES[(hdr >> 3) % DOCTYPES.size]
    end
    if (hdr & 0x40) != 0
      out << "<!--" << COMMENTS[hdr % COMMENTS.size] << "-->"
    end

    # Root element
    root_b = pos < bytes.size ? bytes[pos] : 0
    pos += 1
    root_tag = TAGS[root_b % TAGS.size]
    root_nattrs = (root_b >> 5) & 0x03

    out << "<" << root_tag
    # Auto-declare ns:/a: prefix on root if tag uses one so libxml2 namespace strict mode passes
    out << ' xmlns:ns="http://example.com/ns"' if root_tag.start_with?("ns:")
    out << ' xmlns:a="http://example.com/a"' if root_tag.start_with?("a:")
    pos = format_attrs(out, bytes, pos, root_nattrs)
    out << ">"

    stack = [root_tag]
    ns_declared = { "ns" => root_tag.start_with?("ns:"), "a" => root_tag.start_with?("a:") }
    steps = 0

    while pos < bytes.size && steps < MAX_STEPS && out.bytesize < MAX_OUT_BYTES
      steps += 1
      op = bytes[pos]
      pos += 1
      kind = op & 0x0F
      arg = (op >> 4) & 0x0F

      case kind
      when 0, 1, 2
        # Open nested element
        next if stack.size >= MAX_DEPTH

        tag_b = pos < bytes.size ? bytes[pos] : arg
        pos += 1 if pos < bytes.size
        tag = TAGS[tag_b % TAGS.size]
        nattrs = arg & 0x03
        out << "<" << tag
        if tag.start_with?("ns:") && !ns_declared["ns"]
          out << ' xmlns:ns="http://example.com/ns"'
        elsif tag.start_with?("a:") && !ns_declared["a"]
          out << ' xmlns:a="http://example.com/a"'
        end
        pos = format_attrs(out, bytes, pos, nattrs)
        out << ">"
        stack << tag

      when 3, 4
        # Self-closing element
        tag_b = pos < bytes.size ? bytes[pos] : arg
        pos += 1 if pos < bytes.size
        tag = TAGS[tag_b % TAGS.size]
        nattrs = arg & 0x03
        out << "<" << tag
        if tag.start_with?("ns:") && !ns_declared["ns"]
          out << ' xmlns:ns="http://example.com/ns"'
        elsif tag.start_with?("a:") && !ns_declared["a"]
          out << ' xmlns:a="http://example.com/a"'
        end
        pos = format_attrs(out, bytes, pos, nattrs)
        out << "/>"

      when 5, 6
        # Close top element (keep root open until end)
        if stack.size > 1
          out << "</" << stack.pop << ">"
        end

      when 7, 8
        # Preset text chunk
        out << TEXT_CHUNKS[arg % TEXT_CHUNKS.size]

      when 9
        # Inline sanitized bytes from bytecode stream
        len = [arg + 1, bytes.size - pos].min
        if len > 0
          chunk = bytes[pos, len].pack("C*")
          pos += len
          out << sanitize_text(chunk)
        end

      when 10
        # CDATA section
        body = CDATA_CHUNKS[arg % CDATA_CHUNKS.size]
        out << "<![CDATA[" << body << "]]>"

      when 11
        # Comment
        out << "<!--" << COMMENTS[arg % COMMENTS.size] << "-->"

      when 12
        # Processing instruction
        tgt = PI_TARGETS[arg % PI_TARGETS.size]
        dat = PI_DATA[(arg >> 1) % PI_DATA.size]
        out << "<?" << tgt
        out << " " << dat unless dat.empty?
        out << "?>"

      when 13
        # Numeric / hex character reference
        cp = if pos < bytes.size
               b = bytes[pos]
               pos += 1
               (arg << 4) | (b & 0x0F)
             else
               65 + arg
             end
        # Keep in legal XML 1.0 Char range (avoiding 0x00..0x08/0x0B/0x0C/0x0E..0x1F)
        cp = 0x20 if cp < 0x20 && cp != 0x09 && cp != 0x0A && cp != 0x0D
        if (arg & 1).zero?
          out << "&##{cp};"
        else
          out << "&#x#{cp.to_s(16)};"
        end

      when 14
        # Whitespace / CRLF boundary
        ws = ["\n", "\r\n", "  \t  ", "\r\n  "][arg & 3]
        out << ws

      when 15
        # Occasional raw slice (for error-recovery / boundary fuzzing) when arg == 15
        if arg == 15 && pos < bytes.size
          len = [bytes[pos] & 0x07, bytes.size - pos - 1].min
          pos += 1
          if len > 0
            out << bytes[pos, len].pack("C*")
            pos += len
          end
        else
          out << TEXT_CHUNKS[arg % TEXT_CHUNKS.size]
        end
      end
    end

    # Close all remaining open elements in reverse order
    while (tag = stack.pop)
      out << "</" << tag << ">"
    end

    out
  end
end
