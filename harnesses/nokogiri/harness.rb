# frozen_string_literal: true

# Nokogiri Security, Memory-Safety & Parser Fuzzing Harness (`:ruby_afl`).
#
# Targets Nokogiri's C binding layer (`ext/nokogiri/*.c`), vendored HTML5
# `gumbo-parser`, and Ruby layer (`lib/nokogiri/**/*.rb`, including
# `Nokogiri::CSS`) with AFL++ C+Ruby coverage, ASan/UBSan, CmpLog, and IJON.
#
# Input format:
#   Byte 0: flags (bits 0..2: mode 0..5; bit 3: strict_exc; bits 4..5: encoding)
#   Byte 1: sub-flags
#   Bytes 2..N: raw HTML5 / XML / HTML4 / CSS / XPath / XSLT / Schema payload

require "rubygems"
require "stringio"
require "strscan"
require "racc/parser"
require "nokogiri"

module RubyAflHarness
  ENCODINGS = [
    Encoding::UTF_8,
    Encoding::ASCII_8BIT,
    Encoding::US_ASCII,
    Encoding::ISO_8859_1
  ].freeze

  RESCUED_ERRORS = [
    Nokogiri::SyntaxError,
    Nokogiri::XML::XPath::SyntaxError,
    Nokogiri::CSS::SyntaxError,
    Racc::ParseError,
    ArgumentError,
    EncodingError,
    RangeError,
    RuntimeError,
    SystemStackError,
    NoMemoryError
  ].freeze

  class FuzzSaxDoc < Nokogiri::XML::SAX::Document
    attr_reader :events, :had_error

    def initialize(record: false)
      super()
      @record = record
      @events = []
      @had_error = false
    end

    def start_element(name, attrs = [])
      return unless @record && @events.size < 512

      @events << [:start, name.to_s.b, attrs.map { |k, v| [k.to_s.b, v.to_s.b] }]
    end

    def end_element(name)
      return unless @record && @events.size < 512

      @events << [:end, name.to_s.b]
    end

    def characters(str)
      return unless @record

      b = str.to_s.b
      return if b.empty?

      if @events.last && @events.last[0] == :text
        @events.last[1] << b if @events.last[1].bytesize < 8192
      elsif @events.size < 512
        @events << [:text, b.dup]
      end
    end

    def comment(str)
      return unless @record && @events.size < 512

      @events << [:comment, str.to_s.b]
    end

    def cdata_block(str)
      return unless @record

      b = str.to_s.b
      if @events.last && @events.last[0] == :cdata
        @events.last[1] << b if @events.last[1].bytesize < 8192
      elsif @events.size < 512
        @events << [:cdata, b.dup]
      end
    end

    def processing_instruction(name, content)
      return unless @record && @events.size < 512

      @events << [:pi, name.to_s.b, content.to_s.b]
    end

    def error(_str)
      @had_error = true
    end

    def warning(_str) = nil
  end

  class FuzzXPathHandler
    def fuzz_len(nodes)
      nodes.respond_to?(:length) ? nodes.length : nodes.to_s.length
    end

    def fuzz_echo(val)
      val.to_s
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
      File.expand_path("harnesses/nokogiri/local_filters.rb")
    ].compact.uniq.each do |path|
      if File.file?(path)
        load path
        break
      end
    end
  end

  def self.warmup
    load_local_filters
    @fixed_xml = Nokogiri::XML(<<~XML)
      <?xml version="1.0" encoding="UTF-8"?>
      <root xmlns:ns="http://example.com/ns" id="r1">
        <item class="a b" data-k="v1"><ns:child>hello</ns:child></item>
        <item class="b" data-k="v2"><!-- note --><![CDATA[raw]]></item>
      </root>
    XML
    @fixed_html = Nokogiri::HTML5.parse("<!doctype html><html><body><div id='a' class='x y'><p>hi</p><a href='/1'>link</a></div></body></html>")
    @sax_doc = FuzzSaxDoc.new
    @xpath_handler = FuzzXPathHandler.new
    @check_mxss = ENV.fetch("FUZZ_NOKO_CHECK_MXSS", "1") != "0"
    @check_sax_diff = ENV.fetch("FUZZ_NOKO_CHECK_SAX_DIFF", "1") != "0"
    @chunk_size = [ENV.fetch("FUZZ_NOKO_CHUNK_SIZE", "7").to_i, 1].max
    @skip_known = ENV.fetch("FUZZ_NOKO_SKIP_KNOWN", "1") != "0"
    @check_strict_exc = ENV.fetch("FUZZ_NOKO_CHECK_EXCEPTIONS", "0") == "1"
  end

  def self.run_html5(src, sub)
    max_depth = (sub & 0x04) != 0 ? 64 : 256
    doc = if (sub & 0x01) != 0
            Nokogiri::HTML5.fragment(src, max_errors: 16, max_tree_depth: max_depth)
          else
            Nokogiri::HTML5.parse(src, max_errors: 16, max_tree_depth: max_depth)
          end
    # afl:ijon_set(doc.errors.size)
    html = doc.to_html
    if @check_mxss && (sub & 0x02) != 0 && html.bytesize < 32_768
      # Skip WHATWG HTML5 spec-mandated <math> + (<table>|<form>) integration-point quirks (Bentkowski 2020)
      unless @skip_known && html.include?("<math") && (html.include?("<table") || html.include?("<form"))
        scripts_before = doc.xpath(".//script").length
        doc2 = (sub & 0x01) != 0 ? Nokogiri::HTML5.fragment(html, max_tree_depth: max_depth) : Nokogiri::HTML5.parse(html, max_tree_depth: max_depth)
        scripts_after = doc2.xpath(".//script").length
        if scripts_after > scripts_before && !(@skip_known && LocalFilters.skip?(:html5_mxss, src, html, scripts_before, scripts_after))
          return "nokogiri_html5_mxss_script_spawn: before=#{scripts_before} after=#{scripts_after}"
        end
      end
    end
    nil
  end

  def self.run_xml_html4_gc(src, sub)
    doc = case sub & 0x03
          when 0
            Nokogiri::XML(src) { |cfg| cfg.nonet.noent }
          when 1
            Nokogiri::HTML4(src) { |cfg| cfg.nonet }
          when 2
            Nokogiri::XML::DocumentFragment.parse(src)
          else
            Nokogiri::HTML4::DocumentFragment.parse(src)
          end

    nodes = []
    doc.traverse do |n|
      nodes << n
      break if nodes.size >= 16
    end
    nodes.each do |n|
      n.name
      n.text
      n.attributes if n.element?
      n.namespaces if n.respond_to?(:namespaces)
    end

    # Safe DOM mutations + periodic GC to stress xmlNode <-> Ruby VALUE cache
    if (sub & 0x04) != 0 && nodes.size >= 3
      target = nodes[1]
      if target.parent && !target.document?
        dup_node = target.dup
        target.unlink
        doc.root.add_child(dup_node) if dup_node && doc.respond_to?(:root) && doc.root && doc.root != dup_node && !dup_node.document?
      end
    end
    doc.to_xml
    GC.start(full_mark: false, immediate_sweep: true) if (sub & 0x08) != 0
    nil
  end

  def self.run_css(src, sub)
    return nil if src.bytesize > 512

    Nokogiri::CSS::SelectorCache.clear_cache
    xpaths = Nokogiri::CSS.xpath_for(src, cache: false)
    # afl:ijon_max(xpaths.size)
    if (sub & 0x01) != 0
      @fixed_html.css(src)
    else
      @fixed_xml.css(src)
    end
    Nokogiri::CSS::SelectorCache.clear_cache
    nil
  end

  def self.run_xpath(src, sub)
    return nil if src.bytesize > 512

    doc = (sub & 0x01) != 0 ? @fixed_html : @fixed_xml
    res = if (sub & 0x02) != 0
            doc.xpath(src, @xpath_handler)
          else
            doc.xpath(src)
          end
    res.length if res.respond_to?(:length)
    nil
  end

  def self.diff_sax_push(parser_cls, push_cls, label, src)
    doc1 = FuzzSaxDoc.new(record: true)
    ok1 = true
    begin
      parser_cls.new(doc1).parse(src)
    rescue *RESCUED_ERRORS
      ok1 = false
    end

    doc2 = FuzzSaxDoc.new(record: true)
    ok2 = true
    begin
      push = push_cls.new(doc2)
      off = 0
      len = src.bytesize
      while off < len
        push << src.byteslice(off, @chunk_size)
        off += @chunk_size
      end
      push.finish
    rescue *RESCUED_ERRORS
      ok2 = false
    end

    return nil unless ok1 && ok2 && !doc1.had_error && !doc2.had_error
    return nil if doc1.events == doc2.events

    "nokogiri_#{label}_sax_chunk_diff: 1shot=#{doc1.events.size} chunk#{@chunk_size}=#{doc2.events.size}"
  end

  def self.run_streaming(src, sub)
    case sub & 0x03
    when 0
      if @check_sax_diff && src.bytesize > @chunk_size
        return diff_sax_push(Nokogiri::XML::SAX::Parser, Nokogiri::XML::SAX::PushParser, "xml", src)
      end

      parser = Nokogiri::XML::SAX::PushParser.new(@sax_doc)
      step = [src.bytesize / 3, 1].max
      off = 0
      while off < src.bytesize
        parser << src.byteslice(off, step)
        off += step
      end
      parser.finish
    when 1
      if @check_sax_diff && src.bytesize > @chunk_size
        return diff_sax_push(Nokogiri::HTML4::SAX::Parser, Nokogiri::HTML4::SAX::PushParser, "html4", src)
      end

      parser = Nokogiri::HTML4::SAX::PushParser.new(@sax_doc)
      parser << src
      parser.finish
    else
      reader = Nokogiri::XML::Reader(src) { |cfg| cfg.nonet }
      steps = 0
      reader.each do |node|
        node.name
        node.value
        node.attributes
        node.outer_xml if (sub & 0x04) != 0
        steps += 1
        break if steps >= 64
      end
    end
    nil
  end

  def self.run_xslt_schema(src, sub)
    case sub & 0x03
    when 0
      xslt = Nokogiri::XSLT(src)
      xslt.transform(@fixed_xml).to_s
    when 1
      rng = Nokogiri::XML::RelaxNG(src)
      rng.validate(@fixed_xml)
    else
      xsd = Nokogiri::XML::Schema(src)
      xsd.validate(@fixed_xml)
    end
    nil
  end

  def self.run(raw)
    return nil if raw.bytesize < 3

    flags = raw.getbyte(0)
    sub = raw.getbyte(1)
    mode = (flags & 0x07) % 6
    strict_exc = (flags & 0x08) != 0 || @check_strict_exc
    enc = ENCODINGS[(flags >> 4) & 3]
    payload = raw.byteslice(2, raw.bytesize - 2)
    src = payload.dup.force_encoding(enc)

    begin
      case mode
      when 0 then return run_html5(src, sub)
      when 1 then return run_xml_html4_gc(src, sub)
      when 2 then return run_css(src, sub)
      when 3 then return run_xpath(src, sub)
      when 4 then return run_streaming(src, sub)
      when 5 then return run_xslt_schema(src, sub)
      end
    rescue *RESCUED_ERRORS
      return nil
    rescue StandardError => e
      return "unexpected_exception: #{e.class}: #{e.message}" if strict_exc
    end
    nil
  end
end
