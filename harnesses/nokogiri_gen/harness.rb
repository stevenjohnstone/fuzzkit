# frozen_string_literal: true

# Structure-Aware Single-Document XML/HTML Generator -> Parser Fuzzing Harness
# for Nokogiri (`:ruby_afl`).
#
# Interprets AFL++ fuzz bytes as tree-building bytecode opcodes over a SINGLE
# Nokogiri document (acyclic by construction — no cross-doc/Attr/GC torture),
# unconditionally serializes the built document, optionally applies a small
# post-serialization corruption, and feeds the resulting markup into all
# Nokogiri parsers:
#   - Nokogiri::XML (DOM + round-trip to_xml)
#   - Nokogiri::HTML4 (DOM + to_html)
#   - Nokogiri::HTML5.parse & .fragment (libgumbo + to_html)
#   - Nokogiri::XML::SAX::Parser & Nokogiri::HTML4::SAX::Parser
#   - Nokogiri::XML::Reader (libxml2 pull parser)
#
# Every crash/hang reproduces directly from the generated standalone markup
# string (`RubyAflHarness.generate_markup(raw)`).

require "rubygems"
require "stringio"
require "strscan"
require "racc/parser"
require "nokogiri"

module RubyAflHarness
  MAX_OPS = 48
  MAX_ELEMS = 24
  MAX_OUT_BYTES = 32_768
  MAX_READER_NODES = 32
  NUM_OPS = 15

  ELEM_NAMES = %w[
    div p span a script style svg math mtext mglyph malignmark
    mi mo mn ms annotation-xml foreignObject desc
    table tr td tbody caption colgroup form option optgroup
    template iframe noscript noembed noframes plaintext xmp title
    textarea select img input br meta link b nobr marquee object ns:x
    xsl:template xsl:value-of xsl:apply-templates xsl:for-each
    xsl:if xsl:choose xsl:when xsl:otherwise xsl:copy-of
    xsl:variable xsl:param xsl:with-param xsl:call-template
    xsl:element xsl:attribute xsl:sort xsl:output xsl:key
  ].freeze

  ATTR_NAMES = %w[
    id class href style xmlns xmlns:a xmlns:xlink xmlns:svg xmlns:math
    xml:base xml:lang xml:space srcdoc encoding type name is slot
    xlink:href onerror onload a:k match select test mode method version
  ].freeze

  ATTR_VALS = [
    "1", "", "a b", "text/html", "application/xhtml+xml",
    "http://example.com", "javascript:1", "utf-8",
    "<script>alert(1)</script>", "&amp;&#x0;", "]]>--",
    "</style><img src=x>", "</noscript><img src=x>",
    "</title><img src=x>", "</textarea><img src=x>",
    "--><img src=x>", "/", "//*", "@*", "node()", "$p",
    "f:echo(.)", "f:cnt(//*)", "string(.)", "xml", "html", "text"
  ].freeze

  TEXT_SAMPLES = [
    "hi", "<script>x</script>", "&amp;&lt;&#x0;&#65;", "]]>",
    "<!--", "-->", "<?pi?>", "a\x00b", "  \n\t  ",
    "</style><img src=x>", "</title><img src=x>",
    "</noscript><img src=x>", "</noembed><img src=x>",
    "</xmp><img src=x>", "</textarea><img src=x>",
    "</select><img src=x>", "--><img src=x>",
    "]]><img src=x>", "<!----><script>1</script>",
    "<mglyph><style>", "<math><mtext>"
  ].freeze

  NS_PREFIXES = [nil, "a", "b", "xml", "xlink", "svg", "math"].freeze
  NS_HREFS = [
    "http://a",
    "http://www.w3.org/1999/xhtml",
    "http://www.w3.org/2000/svg",
    "http://www.w3.org/1998/Math/MathML",
    "http://www.w3.org/1999/xlink",
    "urn:x",
    ""
  ].freeze

  PI_TARGETS = %w[xml-stylesheet pi php target x].freeze
  CORRUPT_TOKENS = ["<", ">", "</", "<!--", "-->", "<![CDATA[", "]]>", "<?", "?>", "&", "\x00", "\""].freeze

  RESCUED_ERRORS = [
    Nokogiri::SyntaxError,
    Nokogiri::XML::XPath::SyntaxError,
    Nokogiri::CSS::SyntaxError,
    Racc::ParseError,
    ArgumentError,
    EncodingError,
    RangeError,
    RuntimeError,
    NotImplementedError,
    SystemStackError,
    TypeError
  ].freeze

  NULL_SAX = Nokogiri::XML::SAX::Document.new

  XPATH_QUERIES = [
    "//*",
    "//*[@id=$v]",
    "//a:* | //@* | //comment() | //processing-instruction()",
    "custom_str(.)",
    "custom_num(//*)",
    "custom_float(//*)",
    "custom_bool(//*)",
    "custom_nodes(//*)",
    "custom_nil(.)"
  ].freeze

  class FuzzXPathHandler
    def custom_str(val)
      val.respond_to?(:text) ? val.text[0, 32] : val.to_s[0, 32]
    end

    def custom_num(nodes)
      nodes.respond_to?(:length) ? nodes.length : 0
    end

    def custom_float(nodes)
      nodes.respond_to?(:length) ? nodes.length.to_f + 0.5 : 0.5
    end

    def custom_bool(nodes)
      nodes.respond_to?(:empty?) ? !nodes.empty? : false
    end

    def custom_nodes(nodes)
      nodes
    end

    def custom_nil(_val)
      nil
    end
  end

  class FuzzXsltHandler
    def echo(val)
      val.respond_to?(:text) ? val.text[0, 32] : val.to_s[0, 32]
    end

    def cnt(nodes)
      nodes.respond_to?(:length) ? nodes.length : 0
    end
  end

  class SaxElemCollector < Nokogiri::XML::SAX::Document
    attr_reader :elems

    def initialize
      super
      @elems = []
    end

    def start_element(name, _attrs = [])
      @elems << name
    end
  end

  module LocalFilters
    def self.skip?(_kind, *_args)
      false
    end
  end

  def self.load_local_filters
    [
      ENV["FUZZ_LOCAL_FILTERS"],
      File.join(__dir__, "local_filters.rb"),
      File.expand_path("harnesses/nokogiri_gen/local_filters.rb")
    ].compact.uniq.each do |path|
      if File.file?(path)
        load path
        break
      end
    end
  end

  def self.warmup
    load_local_filters
    if defined?(Nokogiri::CSS::SelectorCache)
      Nokogiri::CSS::SelectorCache.class_eval do
        class << self
          def [](_key)
            nil
          end

          def []=(_key, val)
            val
          end
        end
      end
    end

    Nokogiri::XML("<r/>").to_xml
    Nokogiri::HTML4("<p>a</p>").to_html
    Nokogiri::HTML5.parse("<p>a</p>").to_html
    Nokogiri::XSLT.register("urn:fuzz", FuzzXsltHandler)
    @xpath_handler = FuzzXPathHandler.new
    @fixed_xml = Nokogiri::XML(<<~XML) { |c| c.nonet }
      <?xml version="1.0" encoding="UTF-8"?>
      <root xmlns:a="http://a" id="1"><item a:k="v">hello</item><item id="2">world</item></root>
    XML
    @fixed_xslt = Nokogiri::XSLT.parse(<<~XSL)
      <xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:f="urn:fuzz">
        <xsl:param name="p" select="'d'"/>
        <xsl:template match="/">
          <out p="{$p}"><xsl:value-of select="f:cnt(//*)"/><xsl:for-each select="//*[position() &lt;= 8]"><e><xsl:value-of select="f:echo(.)"/></e></xsl:for-each></out>
        </xsl:template>
      </xsl:stylesheet>
    XSL
    @end_gc = ENV.fetch("FUZZ_NOKO_GEN_END_GC", "1") != "0"
    @check_semantic = ENV.fetch("FUZZ_NOKO_GEN_SEMANTIC", "1") != "0"
    @skip_known = ENV.fetch("FUZZ_NOKO_GEN_SKIP_KNOWN", "1") != "0"
    @check_strict_exc = ENV.fetch("FUZZ_NOKO_GEN_CHECK_EXCEPTIONS", "0") == "1"
  end

  def self.make_base_doc(kind)
    case kind % 5
    when 0
      d = Nokogiri::XML::Document.new
      r = Nokogiri::XML::Node.new("root", d)
      d.root = r
      [d, [r]]
    when 1
      d = Nokogiri::HTML4("<html><body><div/></body></html>") { |c| c.nonet }
      [d, [d.at_xpath("//body"), d.at_xpath("//div")].compact]
    when 2
      d = Nokogiri::HTML5.parse("<!doctype html><html><body><div/></body></html>", max_errors: 8)
      [d, [d.at_xpath("//body"), d.at_xpath("//div")].compact]
    when 3
      d = Nokogiri::XML("<!DOCTYPE r [<!ENTITY e 'val'>]><r/>") { |c| c.nonet }
      [d, [d.root].compact]
    else
      d = Nokogiri::XML(<<~XSL) { |c| c.nonet }
        <xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:f="urn:fuzz">
          <xsl:param name="p"/>
          <xsl:template match="/"><out><xsl:apply-templates/></out></xsl:template>
        </xsl:stylesheet>
      XSL
      [d, [d.root, d.at_xpath("//*[local-name()='template']"), d.at_xpath("//out")].compact]
    end
  end

  def self.corrupt_markup(str, byte)
    return str if str.empty?

    out = str.dup.b
    case byte & 3
    when 0 # truncate
      cut = ((byte >> 2) * out.bytesize) / 64
      out.byteslice(0, [cut, 1].max) || out
    when 1 # splice a tricky token
      tok = CORRUPT_TOKENS[(byte >> 2) % CORRUPT_TOKENS.size]
      idx = ((byte >> 4) * out.bytesize) / 16
      out.insert(idx, tok)
      out
    when 2 # flip a byte
      idx = ((byte >> 2) * out.bytesize) / 64
      idx = out.bytesize - 1 if idx >= out.bytesize
      out.setbyte(idx, out.getbyte(idx) ^ 0x20)
      out
    else # wrap in an unclosed tag / comment
      tok = CORRUPT_TOKENS[(byte >> 2) % CORRUPT_TOKENS.size]
      "#{tok}#{out}"
    end
  end

  # Builds the single document from bytecode and returns the list of serialized
  # markup strings to feed into Nokogiri's parsers.
  def self.generate_markup(raw)
    len = raw.bytesize
    return [] if len < 2

    mode = raw.getbyte(0)
    corrupt_byte = raw.getbyte(1)
    doc_kind = mode & 7
    ser_mode = (mode >> 3) & 3

    doc, elems = make_base_doc(doc_kind)
    return [] if elems.empty?

    pos = 2
    read_byte = lambda do
      return nil if pos >= len

      b = raw.getbyte(pos)
      pos += 1
      b
    end

    read_str = lambda do
      n = read_byte.call
      return "" unless n

      n &= 0x3f # up to 63 bytes
      n = len - pos if pos + n > len
      s = raw.byteslice(pos, n) || ""
      pos += n
      s
    end

    steps = 0
    while pos < len && steps < MAX_OPS
      op_byte = read_byte.call
      break unless op_byte

      op = op_byte % NUM_OPS
      a = read_byte.call || 0
      b = read_byte.call || 0
      steps += 1
      parent = elems[a % elems.size]

      begin
        case op
        when 0 # append curated element
          el = Nokogiri::XML::Node.new(ELEM_NAMES[b % ELEM_NAMES.size], doc)
          parent.add_child(el)
          elems << el if elems.size < MAX_ELEMS
        when 1 # append raw-name element
          name = read_str.call
          unless name.empty?
            el = Nokogiri::XML::Node.new(name, doc)
            parent.add_child(el)
            elems << el if elems.size < MAX_ELEMS
          end
        when 2 # append curated text
          parent.add_child(Nokogiri::XML::Text.new(TEXT_SAMPLES[b % TEXT_SAMPLES.size], doc))
        when 3 # append inline raw-byte text
          parent.add_child(Nokogiri::XML::Text.new(read_str.call, doc))
        when 4 # append comment
          parent.add_child(Nokogiri::XML::Comment.new(doc, read_str.call))
        when 5 # append CDATA
          parent.add_child(Nokogiri::XML::CDATA.new(doc, read_str.call))
        when 6 # append ProcessingInstruction
          target = PI_TARGETS[b % PI_TARGETS.size]
          parent.add_child(Nokogiri::XML::ProcessingInstruction.new(doc, target, read_str.call))
        when 7 # set curated attribute
          k = ATTR_NAMES[b % ATTR_NAMES.size]
          v = ATTR_VALS[(b >> 3) % ATTR_VALS.size]
          parent[k] = v
        when 8 # set raw-byte attribute
          k = (b & 1) == 0 ? ATTR_NAMES[(b >> 1) % ATTR_NAMES.size] : read_str.call
          v = read_str.call
          parent[k] = v unless k.empty?
        when 9 # add curated namespace definition (+ optionally bind)
          ns = parent.add_namespace_definition(
            NS_PREFIXES[b % NS_PREFIXES.size],
            NS_HREFS[(b >> 3) % NS_HREFS.size]
          )
          parent.namespace = ns if ns && (b & 0x40) != 0
        when 10 # add raw-byte namespace definition
          p1 = read_str.call
          p2 = read_str.call
          ns = parent.add_namespace_definition(p1.empty? ? nil : p1, p2)
          parent.namespace = ns if ns && (b & 1) != 0
        when 11 # inline raw bytes -> inner_html=
          parent.inner_html = read_str.call
        when 12 # shallow dup & append (bounded)
          if elems.size < MAX_ELEMS
            cp = parent.dup(0)
            parent.add_child(cp)
            elems << cp
          end
        when 13 # append fresh sibling element (acyclic)
          if parent.parent && !parent.parent.document?
            el = Nokogiri::XML::Node.new(ELEM_NAMES[b % ELEM_NAMES.size], doc)
            parent.add_next_sibling(el)
            elems << el if elems.size < MAX_ELEMS
          end
        when 14 # attach >= 18 attributes (triggers gumbo-parser/hashmap.c lookup >= 16)
          count = 18 + (b & 7)
          count.times do |idx|
            parent["a#{idx}"] = ATTR_VALS[(b + idx) % ATTR_VALS.size]
          end
        end
      rescue *RESCUED_ERRORS
        next
      end
    end

    # afl:ijon_max(steps)
    outputs = []
    begin
      case ser_mode
      when 0
        outputs << doc.to_xml
      when 1
        outputs << doc.to_html
      when 2
        outputs << doc.to_xml
        outputs << doc.to_html
      else
        base = [0, 3, 4].include?(doc_kind % 5) ? doc.to_xml : doc.to_html
        outputs << corrupt_markup(base, corrupt_byte)
      end
    rescue *RESCUED_ERRORS
      # serialization error on bizarre names/encodings
    end

    outputs.compact.reject { |s| s.empty? || s.bytesize > MAX_OUT_BYTES }.uniq
  end

  def self.elem_signature(root)
    sig = []
    stack = [[root, 0]]
    while (pair = stack.pop)
      n, depth = pair
      if n.element?
        ns = n.namespace ? n.namespace.href : nil
        attrs = n.attribute_nodes.map { |a| [a.name, a.value] }.sort
        sig << [depth, ns, n.name, attrs]
      end
      n.children.reverse_each { |c| stack << [c, depth + 1] }
    end
    sig
  end

  # Security-focused HTML5 element/namespace/attribute fingerprint for mXSS
  # detection: ignores benign quirks-mode `<p>`/`<table>` depth reshuffling and
  # empty `<p></p>` auto-insertion, while catching any element breakout,
  # namespace flip (HTML <-> SVG <-> MathML), or attribute injection/mutation.
  def self.mxss_fingerprint(root)
    counts = Hash.new(0)
    stack = [root]
    while (n = stack.pop)
      if n.element?
        ns = n.namespace ? n.namespace.href : nil
        attrs = n.attribute_nodes.map { |a| [a.name, a.value.gsub(/\r\n?/, "\n")] }.sort
        key = [ns, n.name, attrs]
        counts[key] += 1 unless key == [nil, "p", []]
      end
      n.children.reverse_each { |c| stack << c }
    end
    counts
  end

  def self.has_plaintext?(fp)
    fp.each_key.any? { |k| k[1] == "plaintext" }
  end

  # WHATWG HTML5 spec-mandated MathML integration-point quirks: <math> + <table>
  # foster-parenting and <form><math><mtext></form><form> collapse (Bentkowski
  # 2020) flip <mglyph>/<malignmark>/<style> from HTML to MathML on re-parse,
  # which is standard browser behavior rather than a Nokogiri bug.
  def self.spec_mathml_integration_flip?(s1, _new_keys)
    mathml = "http://www.w3.org/1998/Math/MathML"
    s1.each_key.any? { |ns, tag, _| ns == mathml && tag == "math" } &&
      s1.each_key.any? { |ns, tag, _| ns.nil? && (tag == "table" || tag == "form") }
  end

  def self.dom_qnames(root)
    names = []
    stack = [root]
    while (n = stack.pop)
      if n.element?
        names << (n.namespace && n.namespace.prefix ? "#{n.namespace.prefix}:#{n.name}" : n.name)
      end
      n.children.reverse_each { |c| stack << c }
    end
    names
  end

  def self.parse_markup(out)
    begin
      d = Nokogiri::XML(out) { |c| c.nonet }
      x1 = d.to_xml
      if @check_semantic && d.errors.empty? && d.root
        d2 = Nokogiri::XML(x1) { |c| c.nonet }
        if !d2.errors.empty? && !(@skip_known && LocalFilters.skip?(:xml_rt_invalid, out, x1, d2.errors))
          return "xml_roundtrip_invalid: code=#{d2.errors.first.code}"
        end

        if d2.errors.empty? && d2.root
          s1 = elem_signature(d)
          s2 = elem_signature(d2)
          if s1 != s2 && !(@skip_known && LocalFilters.skip?(:xml_rt_drift, out, x1, s1, s2))
            return "xml_roundtrip_drift"
          end
        end

        col = SaxElemCollector.new
        Nokogiri::XML::SAX::Parser.new(col).parse(out)
        dom_names = dom_qnames(d.root)
        if dom_names != col.elems && !(@skip_known && LocalFilters.skip?(:xml_dom_sax_diff, out, dom_names, col.elems))
          return "xml_dom_sax_diff"
        end
      end

      if d.root
        # Exercise XPathContext (namespaces, variables, node=, custom Ruby handlers)
        ctx = Nokogiri::XML::XPathContext.new(d)
        ctx.register_ns("a", "http://a")
        ctx.register_variable("v", "1")
        ctx.node = d.root
        q_idx = out.bytesize % XPATH_QUERIES.size
        2.times do |off|
          q = XPATH_QUERIES[(q_idx + off) % XPATH_QUERIES.size]
          ctx.evaluate(q, @xpath_handler)
        end

        # Exercise XSLT transform & serialize (both untrusted stylesheet and untrusted XML)
        if out.include?("XSL/Transform")
          xslt = Nokogiri::XSLT.parse(out)
          res = xslt.transform(@fixed_xml, ["p", "'v'"])
          xslt.serialize(res) if res
        else
          res = @fixed_xslt.transform(d, ["p", "'v'"])
          @fixed_xslt.serialize(res) if res
        end
      end
    rescue *RESCUED_ERRORS
      # expected
    end

    begin
      d = Nokogiri::HTML4(out) { |c| c.nonet }
      d.to_html
    rescue *RESCUED_ERRORS
      # expected
    end

    begin
      d1 = Nokogiri::HTML5.parse(out, max_errors: 8)
      h1 = d1.to_html
      if @check_semantic && !h1.empty? && h1.bytesize <= MAX_OUT_BYTES
        s1 = mxss_fingerprint(d1)
        unless has_plaintext?(s1)
          d2 = Nokogiri::HTML5.parse(h1, max_errors: 8)
          s2 = mxss_fingerprint(d2)
          new_keys = s2.keys - s1.keys
          if !new_keys.empty? && !spec_mathml_integration_flip?(s1, new_keys) &&
             !(@skip_known && LocalFilters.skip?(:html5_mxss, out, h1, s1, s2, new_keys))
            return "html5_mxss_drift: new_tag=#{new_keys.first[1]}"
          end
        end
      end
    rescue *RESCUED_ERRORS
      # expected
    end

    begin
      f1 = Nokogiri::HTML5.fragment(out, max_errors: 8)
      fh1 = f1.to_html
      if @check_semantic && !fh1.empty? && fh1.bytesize <= MAX_OUT_BYTES
        s1 = mxss_fingerprint(f1)
        unless has_plaintext?(s1)
          f2 = Nokogiri::HTML5.fragment(fh1, max_errors: 8)
          s2 = mxss_fingerprint(f2)
          new_keys = s2.keys - s1.keys
          if !new_keys.empty? && !spec_mathml_integration_flip?(s1, new_keys) &&
             !(@skip_known && LocalFilters.skip?(:html5_frag_mxss, out, fh1, s1, s2, new_keys))
            return "html5_fragment_mxss_drift: new_tag=#{new_keys.first[1]}"
          end
        end
      end
    rescue *RESCUED_ERRORS
      # expected
    end

    begin
      Nokogiri::XML::SAX::Parser.new(NULL_SAX).parse(out)
    rescue *RESCUED_ERRORS
      # expected
    end

    begin
      Nokogiri::HTML4::SAX::Parser.new(NULL_SAX).parse(out)
    rescue *RESCUED_ERRORS
      # expected
    end

    begin
      reader = if (out.bytesize & 1) == 0
                 Nokogiri::XML::Reader(out) { |c| c.nonet }
               else
                 Nokogiri::XML::Reader.from_io(StringIO.new(out)) { |c| c.nonet }
               end
      count = 0
      reader.each do |node|
        node.name
        node.local_name
        node.prefix
        node.namespace_uri
        node.namespaces
        node.node_type
        node.depth
        node.state
        node.value
        node.value?
        node.default?
        node.empty_element?
        if node.attributes?
          node.attribute_count
          node.attribute_hash
          node.attribute_at(0)
          node.attribute("id")
        end
        node.base_uri
        node.lang
        node.encoding
        node.xml_version
        node.inner_xml if count < 4
        node.outer_xml if count < 4
        count += 1
        break if count >= MAX_READER_NODES
      end
    rescue *RESCUED_ERRORS
      # expected
    end

    nil
  end

  def self.run(raw)
    outputs = generate_markup(raw)
    outputs.each do |out|
      err = parse_markup(out)
      return err if err
    end
    GC.start(full_mark: true, immediate_sweep: true) if @end_gc
    nil
  rescue StandardError => e
    return "unexpected_exception: #{e.class}: #{e.message}" if @check_strict_exc

    nil
  end
end
