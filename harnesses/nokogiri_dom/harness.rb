# frozen_string_literal: true

# Structure-Aware Bytecode DOM & GC Fuzzing Harness for Nokogiri (`:ruby_afl`).
#
# Interprets AFL++ fuzz bytes as a sequence of typed DOM/GC/cross-document
# opcodes (plus inline raw-byte string payloads) over pools of live Nokogiri
# Documents, Nodes, Namespaces, and Attrs to hunt UAFs, double-frees, and
# GC compaction/marking bugs in `ext/nokogiri/*.c` and `gumbo-parser`.

require "rubygems"
require "stringio"
require "strscan"
require "racc/parser"
require "nokogiri"

module RubyAflHarness
  MAX_OPS = 48
  MAX_NODES = 16
  MAX_NS = 8
  MAX_ATTRS = 8
  NUM_OPS = 26

  ELEM_NAMES = %w[div p span a script style svg math table tr td item ns:x].freeze
  ATTR_NAMES = %w[id class href style xmlns xmlns:a data-x a:k].freeze
  ATTR_VALS = ["1", "x", "http://example.com", "a b", "", "javascript:1"].freeze
  NS_PREFIXES = [nil, "a", "b", "xml", "ns", "xlink"].freeze
  NS_HREFS = ["http://a", "http://b", "http://www.w3.org/1999/xhtml", "urn:x", ""].freeze
  XPATHS = ["//*", "//@*", "//node()", "//namespace::*", ".//*[1]", "//comment() | //text()"].freeze
  QUIRKY_DOCS = [
    [:xml, ""],
    [:xml, "<r/>"],
    [:xml, "<!DOCTYPE r [<!ENTITY e 'val'>]><r>&e;</r>"],
    [:xml, "<r xmlns='http://d' xmlns:a='http://a'><a:c a:k='1'><b/></a:c></r>"],
    [:html4, "<table><tr><td><p>unclosed"],
    [:html5, "<!doctype html><math><mtext><table><mglyph><style></style>"],
    [:new_xml, nil],
    [:new_html4, nil]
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
    NotImplementedError,
    SystemStackError,
    NoMemoryError
  ].freeze

  module LocalFilters
    def self.skip?(_kind, *_args)
      false
    end
  end

  def self.load_local_filters
    [
      ENV["FUZZ_LOCAL_FILTERS"],
      File.join(__dir__, "local_filters.rb"),
      File.expand_path("harnesses/nokogiri_dom/local_filters.rb")
    ].compact.uniq.each do |path|
      if File.file?(path)
        load path
        break
      end
    end
  end

  def self.warmup
    load_local_filters
    Nokogiri::XML("<r/>").to_xml
    Nokogiri::HTML4("<p>a</p>").to_html
    Nokogiri::HTML5.parse("<p>a</p>").to_html
    @skip_known = ENV.fetch("FUZZ_NOKO_DOM_SKIP_KNOWN", "1") != "0"
    @end_gc = ENV.fetch("FUZZ_NOKO_DOM_END_GC", "1") != "0"
    @allow_compact = !ENV["ASAN_OPTIONS"].to_s.include?("handle_segv=2")
    @check_strict_exc = ENV.fetch("FUZZ_NOKO_DOM_CHECK_EXCEPTIONS", "0") == "1"
  end

  def self.push_bounded(pool, item, limit)
    return if item.nil?

    if pool.size < limit
      pool << item
    else
      pool[pool.size % limit] = item
    end
  end

  def self.make_quirky_doc(idx)
    kind, body = QUIRKY_DOCS[idx % QUIRKY_DOCS.size]
    case kind
    when :xml then Nokogiri::XML(body) { |c| c.nonet }
    when :html4 then Nokogiri::HTML4(body) { |c| c.nonet }
    when :html5 then Nokogiri::HTML5.parse(body, max_errors: 8)
    when :new_xml then Nokogiri::XML::Document.new
    else Nokogiri::HTML4::Document.new
    end
  end

  def self.run(raw)
    err = run_ops(raw)
    GC.start(full_mark: true, immediate_sweep: true) if @end_gc
    err
  end

  def self.run_ops(raw)
    len = raw.bytesize
    return nil if len < 2

    pos = 0
    read_byte = lambda do
      return nil if pos >= len

      b = raw.getbyte(pos)
      pos += 1
      b
    end
    read_str = lambda do
      n = read_byte.call
      return "" unless n

      slen = n & 0x1f
      s = raw.byteslice(pos, slen) || "".b
      pos += s.bytesize
      s.dup.force_encoding(Encoding::UTF_8)
    end

    docs = [
      Nokogiri::XML("<root xmlns:a='http://a'><x a:k='1'>hi</x><y><!--c--><![CDATA[z]]></y></root>"),
      Nokogiri::HTML4("<html><body><div id='d'><p>one</p><span>two</span></div></body></html>"),
      Nokogiri::HTML5.parse("<!doctype html><html><body><svg><g><text>hi</text></g></svg></body></html>")
    ]
    nodes = [
      docs[0].root,
      docs[0].at_xpath("//x"),
      docs[0].at_xpath("//y"),
      docs[1].at_xpath("//div"),
      docs[2].at_xpath("//svg")
    ].compact
    ns_pool = []
    attrs = []

    steps = 0
    while pos < len && steps < MAX_OPS
      op_byte = read_byte.call
      break unless op_byte

      op = op_byte % NUM_OPS
      a = read_byte.call || 0
      b = read_byte.call || 0
      steps += 1

      begin
        case op
        when 0 # create_element
          d = docs[a % docs.size]
          if d
            el = Nokogiri::XML::Node.new(ELEM_NAMES[b % ELEM_NAMES.size], d)
            push_bounded(nodes, el, MAX_NODES)
          end
        when 1 # create_special (Text / Comment / CDATA / PI / EntityRef)
          d = docs[a % docs.size]
          if d
            sp = case b % 5
                 when 0 then Nokogiri::XML::Text.new("txt", d)
                 when 1 then Nokogiri::XML::Comment.new(d, "cmt")
                 when 2 then Nokogiri::XML::CDATA.new(d, "cd")
                 when 3 then Nokogiri::XML::ProcessingInstruction.new(d, "pi", "data")
                 else Nokogiri::XML::EntityReference.new(d, "amp")
                 end
            push_bounded(nodes, sp, MAX_NODES)
          end
        when 2 # add_child
          dst = nodes[a % nodes.size] unless nodes.empty?
          src = nodes[b % nodes.size] unless nodes.empty?
          if dst && src && dst != src && !src.document?
            dst.add_child(src) unless @skip_known && LocalFilters.skip?(:link, dst, src)
          end
        when 3 # add_previous_sibling
          dst = nodes[a % nodes.size] unless nodes.empty?
          src = nodes[b % nodes.size] unless nodes.empty?
          if dst && src && dst != src && dst.parent && !src.document?
            dst.add_previous_sibling(src) unless @skip_known && LocalFilters.skip?(:link, dst, src)
          end
        when 4 # add_next_sibling
          dst = nodes[a % nodes.size] unless nodes.empty?
          src = nodes[b % nodes.size] unless nodes.empty?
          if dst && src && dst != src && dst.parent && !src.document?
            dst.add_next_sibling(src) unless @skip_known && LocalFilters.skip?(:link, dst, src)
          end
        when 5 # replace
          dst = nodes[a % nodes.size] unless nodes.empty?
          src = nodes[b % nodes.size] unless nodes.empty?
          if dst && src && dst != src && dst.parent && !src.document?
            dst.replace(src) unless @skip_known && LocalFilters.skip?(:replace, dst, src)
          end
        when 6 # swap
          dst = nodes[a % nodes.size] unless nodes.empty?
          src = nodes[b % nodes.size] unless nodes.empty?
          if dst && src && dst != src && dst.parent && !src.document?
            dst.swap(src) unless @skip_known && LocalFilters.skip?(:replace, dst, src)
          end
        when 7 # unlink (keep reference in pool!)
          n = nodes[a % nodes.size] unless nodes.empty?
          n.unlink if n && !n.document?
        when 8 # dup (shallow/deep)
          n = nodes[a % nodes.size] unless nodes.empty?
          if n
            cp = n.dup(b & 1)
            push_bounded(nodes, cp, MAX_NODES)
          end
        when 9 # add_namespace_definition
          n = nodes[a % nodes.size] unless nodes.empty?
          if n && n.element?
            ns = n.add_namespace_definition(NS_PREFIXES[b % NS_PREFIXES.size], NS_HREFS[(b >> 3) % NS_HREFS.size])
            push_bounded(ns_pool, ns, MAX_NS)
          end
        when 10 # set_namespace
          n = nodes[a % nodes.size] unless nodes.empty?
          ns = ns_pool[b % ns_pool.size] unless ns_pool.empty?
          n.namespace = ns if n && ns && n.element?
        when 11 # read_namespace
          ns = ns_pool[a % ns_pool.size] unless ns_pool.empty?
          if ns
            ns.prefix
            ns.href
            ns.document
          end
        when 12 # set_attr
          n = nodes[a % nodes.size] unless nodes.empty?
          if n && n.element?
            k = ATTR_NAMES[b % ATTR_NAMES.size]
            v = ATTR_VALS[(b >> 3) % ATTR_VALS.size]
            n[k] = v
            at = n.attribute_nodes.first
            push_bounded(attrs, at, MAX_ATTRS)
          end
        when 13 # remove_attr + touch attr pool
          n = nodes[a % nodes.size] unless nodes.empty?
          n.remove_attribute(ATTR_NAMES[b % ATTR_NAMES.size]) if n && n.element?
          at = attrs[b % attrs.size] unless attrs.empty?
          if at
            at.name
            at.value
            at.unlink if (a & 1) != 0
          end
        when 14 # inline raw bytes -> inner_html=
          n = nodes[a % nodes.size] unless nodes.empty?
          s = read_str.call
          n.inner_html = s if n && n.element?
        when 15 # inline raw bytes -> parse fragment
          d = docs[a % docs.size]
          s = read_str.call
          if d
            frag = d.fragment(s)
            push_bounded(nodes, frag, MAX_NODES)
            push_bounded(nodes, frag.children.first, MAX_NODES)
          end
        when 16 # inline raw bytes -> content=
          n = nodes[a % nodes.size] unless nodes.empty?
          s = read_str.call
          if n && !n.document?
            n.content = s unless @skip_known && LocalFilters.skip?(:content, n)
          end
        when 17 # inline raw bytes -> add_namespace_definition
          n = nodes[a % nodes.size] unless nodes.empty?
          p1 = read_str.call
          p2 = read_str.call
          if n && n.element?
            ns = n.add_namespace_definition(p1.empty? ? nil : p1, p2)
            push_bounded(ns_pool, ns, MAX_NS)
          end
        when 18 # replace doc slot with quirky doc (leaves old nodes in pools!)
          docs[a % docs.size] = make_quirky_doc(b)
          r = docs[a % docs.size].root
          push_bounded(nodes, r, MAX_NODES) if r
        when 19 # drop_doc (classic UAF trigger if nodes/ns/attrs outlive doc!)
          docs[a % docs.size] = nil
        when 20 # drop_node
          nodes[a % nodes.size] = nil unless nodes.empty?
        when 21 # xpath query -> push matches to pool
          d = docs[a % docs.size]
          if d
            res = d.xpath(XPATHS[b % XPATHS.size])
            if res.respond_to?(:each)
              cnt = 0
              res.each do |hit|
                push_bounded(nodes, hit, MAX_NODES)
                cnt += 1
                break if cnt >= 2
              end
            end
          end
        when 22 # serialize
          t = (a & 1) == 0 ? docs[(a >> 1) % docs.size] : (nodes.empty? ? nil : nodes[(a >> 1) % nodes.size])
          if t
            case b % 4
            when 0 then t.to_xml
            when 1 then t.to_html
            when 2 then t.canonicalize
            else t.text
            end
          end
        when 23 # walk pointers
          n = nodes[a % nodes.size] unless nodes.empty?
          if n
            n.parent
            n.children.length
            n.next_sibling
            n.previous_sibling
            n.document
            n.namespace if n.respond_to?(:namespace)
            n.namespaces if n.respond_to?(:namespaces)
          end
        when 24 # deterministic GC.start
          GC.start(full_mark: (a & 1) != 0, immediate_sweep: true)
        when 25 # deterministic GC.compact (skip under ASan handle_segv=2 read-barrier conflict)
          GC.compact if @allow_compact
        end
      rescue *RESCUED_ERRORS
        next
      rescue StandardError => e
        return "unexpected_exception: #{e.class}: #{e.message}" if @check_strict_exc
      end
    end
    # afl:ijon_max(steps)
    nil
  end
end
