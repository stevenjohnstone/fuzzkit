# frozen_string_literal: true

# Multi-Parser XML Differential & Memory-Safety Harness (`ox` + `nokogiri` + `rexml` vs `libexpat`).
#
# Uses a star-topology oracle centered on `libexpat` (`AflFuzz.expat_parse`):
#   1. Exercises all of `ohler55/ox`'s C parsers (generic DOM, SAX strict/smart,
#      :hash, :limited, Ox.dump) under ASan/UBSan.
#   2. When `libexpat` accepts the input as valid XML 1.0 (`e_orig[:ok]`), parses
#      and round-trip serializes through each Ruby XML parser (`ox`, `nokogiri`,
#      `rexml`), re-parses each serialized output with `libexpat`, and asserts
#      every parser matches `e_orig[:events]` with automatic per-parser blame.

require "stringio"
require "ox"
require "nokogiri"
require "rexml/document"
begin
  require "expat_oracle"
rescue LoadError
  nil
end

module RubyAflHarness
  NOKO_STRICT_OPTS = Nokogiri::XML::ParseOptions::STRICT | Nokogiri::XML::ParseOptions::NONET
  NOKO_SAVE_OPTS = Nokogiri::XML::Node::SaveOptions::AS_XML

  class RecordingSaxHandler < ::Ox::Sax
    attr_reader :events, :had_error

    def initialize
      @events = []
      @had_error = false
    end

    def start_element(name)
      @events << [:start, name.to_s.b] if @events.size < 512
    end

    def end_element(name)
      @events << [:end, name.to_s.b] if @events.size < 512
    end

    def attr(name, value)
      @events << [:attr, name.to_s.b, value.to_s.b] if @events.size < 512
    end

    def text(value)
      b = value.to_s.b
      return if b.empty?

      if @events.last && @events.last[0] == :text
        @events.last[1] << b if @events.last[1].bytesize < 8192
      elsif @events.size < 512
        @events << [:text, b.dup]
      end
    end

    def cdata(value)
      @events << [:cdata, value.to_s.b] if @events.size < 512
    end

    def comment(value)
      @events << [:comment, value.to_s.b] if @events.size < 512
    end

    def instruct(target)
      @events << [:instruct, target.to_s.b] if @events.size < 512
    end

    def end_instruct(target)
      @events << [:end_instruct, target.to_s.b] if @events.size < 512
    end

    def doctype(value)
      @events << [:doctype, value.to_s.b] if @events.size < 512
    end

    def error(_message, _line, _column)
      @had_error = true
    end
  end

  class FuzzSaxHandler < ::Ox::Sax
    attr_reader :events

    def initialize
      @events = 0
      @line = nil
      @column = nil
      @pos = nil
    end

    def start_element(_name) = @events += 1
    def end_element(_name) = @events += 1
    def attr(_name, _value) = @events += 1
    def attrs_done = @events += 1
    def text(_value) = @events += 1
    def cdata(_value) = @events += 1
    def comment(_value) = @events += 1
    def instruct(_target) = @events += 1
    def end_instruct(_target) = @events += 1
    def doctype(_value) = @events += 1
    def error(_message, _line, _column) = @events += 1
  end

  class FuzzSaxValueHandler < ::Ox::Sax
    attr_reader :events

    def initialize
      @events = 0
    end

    def start_element(_name) = @events += 1
    def end_element(_name) = @events += 1
    def attrs_done = @events += 1

    def attr_value(_name, val)
      @events += 1
      touch_value(val)
    end

    def value(val)
      @events += 1
      touch_value(val)
    end

    def error(_message, _line, _column) = @events += 1

    private

    def touch_value(val)
      return if val.empty?

      val.as_s
      val.as_sym
      val.as_i
      val.as_f
      val.as_bool
      val.as_time
    rescue Ox::Error, ArgumentError, EncodingError, RangeError, TypeError
      nil
    end
  end

  class ChunkedIO
    def initialize(str, chunk = 7)
      @str = str
      @pos = 0
      @chunk = chunk
    end

    def read(maxlen = nil)
      return nil if @pos >= @str.bytesize

      n = maxlen ? [maxlen, @chunk].min : @chunk
      slice = @str.byteslice(@pos, n)
      @pos += slice.bytesize
      slice
    end
  end

  class ChunkedPartialIO
    def initialize(str, chunk = 7)
      @str = str
      @pos = 0
      @chunk = chunk
    end

    def readpartial(maxlen, outbuf = nil)
      raise EOFError if @pos >= @str.bytesize

      n = [maxlen, @chunk].min
      slice = @str.byteslice(@pos, n)
      @pos += slice.bytesize
      if outbuf
        outbuf.replace(slice)
      else
        slice
      end
    end
  end

  module LocalFilters
    def self.skip?(_kind, _raw, _parser_res, _orig_res)
      false
    end
  end

  def self.load_local_filters
    candidates = [
      File.expand_path("local_filters.rb", __dir__),
      File.expand_path("harnesses/ox/local_filters.rb", Dir.pwd),
      "/ruby-fuzzer/harnesses/ox/local_filters.rb"
    ]
    candidates.each do |path|
      if File.file?(path)
        require path
        break
      end
    end
  end

  def self.warmup
    load_local_filters
    REXML::Security.entity_expansion_limit = 10
    REXML::Security.entity_expansion_text_limit = 4096
    @check_diff = ENV.fetch("FUZZ_OX_CHECK_DIFF", "1") != "0"
    @check_chunk_diff = ENV.fetch("FUZZ_OX_CHECK_CHUNK_DIFF", "1") != "0"
    @chunk_size = [ENV.fetch("FUZZ_OX_CHUNK_SIZE", "7").to_i, 1].max
    @skip_known = ENV.fetch("FUZZ_OX_SKIP_KNOWN", "1") != "0"
    @strict_exc = ENV["FUZZ_OX_CHECK_EXCEPTIONS"] == "1"

    sample = '<?xml version="1.0"?><root a="1">hello<![CDATA[world]]></root>'
    run(sample)
  end

  def self.diff_text_window(s1, s2, name)
    b1 = s1.to_s.b
    b2 = s2.to_s.b
    pos = 0
    lim = [b1.bytesize, b2.bytesize].min
    pos += 1 while pos < lim && b1.getbyte(pos) == b2.getbyte(pos)
    from = [pos - 12, 0].max
    "text@#{pos} #{name}=#{b1.byteslice(from, 36).inspect} orig=#{b2.byteslice(from, 36).inspect}"
  end

  def self.diff_against_orig(name, ev, orig_ev)
    max_n = [ev.size, orig_ev.size].max
    max_n.times do |i|
      a = ev[i]
      b = orig_ev[i]
      next if a == b

      detail = if a.is_a?(Array) && b.is_a?(Array) && a[0] == :text && b[0] == :text
                 diff_text_window(a[1], b[1], name)
               else
                 "#{name}=#{a.inspect[0, 80]} orig=#{b.inspect[0, 80]}"
               end
      return "expat_blame=#{name} (#{name}!=orig) ev##{i}: #{detail}"
    end
    nil
  end

  def self.check_parser_vs_orig(name, src, dumped_xml, e_orig)
    return nil unless dumped_xml.is_a?(String) && !dumped_xml.empty?

    e_res = AflFuzz.expat_parse(dumped_xml)
    return nil if e_res[:overflow]

    diff = if !e_res[:ok]
             "expat_#{name}_dump_invalid: #{e_res[:error]}"
           elsif e_res[:events] != e_orig[:events]
             diff_against_orig(name, e_res[:events], e_orig[:events])
           end
    return nil unless diff

    return nil if @skip_known && LocalFilters.skip?(name.to_sym, src, e_res, e_orig)

    diff
  end

  def self.build_ox_node(builder, node, state)
    return if state[:nodes] >= 128 || state[:depth] >= 32

    state[:nodes] += 1
    case node
    when Ox::Document
      state[:depth] += 1
      node.nodes.each { |child| build_ox_node(builder, child, state) }
      state[:depth] -= 1
    when Ox::Element
      builder.element(node.value.to_s, node.attributes)
      state[:depth] += 1
      node.nodes.each { |child| build_ox_node(builder, child, state) }
      state[:depth] -= 1
      builder.pop
    when Ox::Instruct
      builder.instruct(node.value.to_s, node.attributes)
    when Ox::DocType
      builder.doctype(node.value.to_s)
    when Ox::Comment
      builder.comment(node.value.to_s)
    when Ox::CData
      builder.cdata(node.value.to_s)
    when String
      builder.text(node)
    end
  end

  def self.exercise_ox_builder(doc)
    b = Ox::Builder.new(indent: 2)
    build_ox_node(b, doc, { nodes: 0, depth: 0 })
    b.close
    b.to_s
  rescue Ox::Error, ArgumentError, EncodingError, RangeError, TypeError
    nil
  end

  def self.diff_ox_sax_chunk(src)
    h1 = RecordingSaxHandler.new
    ok1 = true
    begin
      Ox.sax_parse(h1, StringIO.new(src), convert_special: true, smart: false)
    rescue Ox::Error, ArgumentError, EncodingError, RangeError
      ok1 = false
    end

    h2 = RecordingSaxHandler.new
    ok2 = true
    io2 = src.bytesize.even? ? ChunkedIO.new(src, @chunk_size) : ChunkedPartialIO.new(src, @chunk_size)
    begin
      Ox.sax_parse(h2, io2, convert_special: true, smart: false)
    rescue Ox::Error, ArgumentError, EncodingError, RangeError
      ok2 = false
    end

    clean1 = ok1 && !h1.had_error
    clean2 = ok2 && !h2.had_error
    if clean1 != clean2
      return "ox_sax_chunk_status_diff: 1shot=#{clean1}(#{h1.events.size}) chunk#{@chunk_size}=#{clean2}(#{h2.events.size})"
    end
    return nil unless clean1 && h1.events != h2.events

    "ox_sax_chunk_diff: 1shot=#{h1.events.size} chunk#{@chunk_size}=#{h2.events.size}"
  end

  def self.exercise_ox_modes(src)
    h1 = FuzzSaxHandler.new
    begin
      Ox.sax_parse(h1, StringIO.new(src), convert_special: true, smart: false)
    rescue Ox::Error, ArgumentError, EncodingError, RangeError
      nil
    end

    h2 = FuzzSaxValueHandler.new
    io2 = src.bytesize.even? ? ChunkedIO.new(src) : ChunkedPartialIO.new(src)
    begin
      Ox.sax_parse(h2, io2, convert_special: true, smart: true)
    rescue Ox::Error, ArgumentError, EncodingError, RangeError
      nil
    end

    begin
      Ox.load(src, mode: :hash, effort: :tolerant)
    rescue Ox::Error, ArgumentError, EncodingError, RangeError
      nil
    end

    begin
      Ox.load(src, mode: :hash_no_attrs, with_cdata: true, strip_namespace: true, symbolize_keys: true, effort: :tolerant)
    rescue Ox::Error, ArgumentError, EncodingError, RangeError
      nil
    end

    begin
      Ox.load(src, mode: :limited, effort: :strict)
    rescue Ox::Error, ArgumentError, EncodingError, RangeError
      nil
    end

    h1.events + h2.events
  end

  def self.roundtrip_noko(src)
    doc = Nokogiri::XML::Document.parse(src, nil, "UTF-8", NOKO_STRICT_OPTS)
    return nil unless doc && doc.errors.empty? && !doc.root.nil?

    doc.to_xml(save_with: NOKO_SAVE_OPTS)
  rescue Nokogiri::XML::SyntaxError, ArgumentError, EncodingError, RuntimeError
    nil
  end

  def self.roundtrip_rexml(src)
    doc = REXML::Document.new(src)
    return nil unless doc.root

    doc.root.text
    out = +""
    doc.write(out)
    out
  rescue REXML::ParseException, REXML::UndefinedNamespaceException, ArgumentError, EncodingError, RuntimeError
    nil
  end

  def self.run(raw)
    return nil if raw.empty?

    utf8 = raw.dup.force_encoding(Encoding::UTF_8)
    src = utf8.valid_encoding? ? utf8 : raw

    # Strict generic DOM parse in Ox (skip: :skip_off preserves all text nodes)
    ox_doc = nil
    ox_ok = false
    unexpected = nil
    begin
      ox_doc = Ox.load(src, mode: :generic, effort: :strict, skip: :skip_off)
      ox_ok = !ox_doc.nil?
    rescue Ox::Error, ArgumentError, EncodingError, RangeError
      ox_ok = false
    rescue StandardError => e
      unexpected = e
    end
    return "unexpected_ox_exception: #{unexpected.class}: #{unexpected.message}" if @strict_exc && unexpected

    # Round-trip Ox.dump + Ox::Builder on valid parsed docs (hits dump.c / builder.c / buf.h / special.c)
    ox_xml = nil
    if ox_ok
      begin
        ox_xml = Ox.dump(ox_doc, indent: -1)
        Ox.parse(ox_xml) if ox_xml.is_a?(String) && ox_xml.bytesize <= 65_536
      rescue Ox::Error, ArgumentError, EncodingError, RangeError
        ox_xml = nil
      end
      exercise_ox_builder(ox_doc)
    end

    # Exercise SAX, :hash, and :limited C paths
    sax_events = exercise_ox_modes(src)
    # afl:ijon_max(sax_events)

    if @check_chunk_diff && src.bytesize > @chunk_size && !src.b.include?("\x00")
      cdiff = diff_ox_sax_chunk(src)
      return cdiff if cdiff && !(@skip_known && LocalFilters.skip?(:sax_chunk, src, nil, nil))
    end

    return nil unless @check_diff && src.encoding == Encoding::UTF_8 &&
                      defined?(AflFuzz) && AflFuzz.respond_to?(:expat_parse)

    # Star-topology oracle: validate original XML 1.0 with libexpat first
    e_orig = AflFuzz.expat_parse(src)
    return nil unless e_orig[:ok]

    # Check each parser independently against libexpat(orig)
    if ox_ok && ox_xml
      diff = check_parser_vs_orig("ox", src, ox_xml, e_orig)
      return diff if diff
    end

    noko_xml = roundtrip_noko(src)
    if noko_xml
      diff = check_parser_vs_orig("noko", src, noko_xml, e_orig)
      return diff if diff
    end

    rexml_xml = roundtrip_rexml(src)
    if rexml_xml
      diff = check_parser_vs_orig("rexml", src, rexml_xml, e_orig)
      return diff if diff
    end

    nil
  end
end
