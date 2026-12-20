#!/usr/bin/env ruby
# frozen_string_literal: true

# Generates diverse seed corpus for `campaigns/nokogiri.rb` across all 6 modes:
#   0: HTML5 (gumbo) + mXSS round-trip
#   1: XML / HTML4 DOM + GC node-cache torture
#   2: CSS selectors
#   3: XPath (+ custom Ruby handler)
#   4: SAX PushParser & XML::Reader
#   5: XSLT / RelaxNG / XML Schema

require "digest"
require "fileutils"

out_dir = ARGV[0] || abort("usage: gen_seeds.rb OUT_DIR [MAX_INPUT_SIZE]")
max_size = (ARGV[1] || "4096").to_i
FileUtils.mkdir_p(out_dir)

seeds = [
  # Mode 0: HTML5 + mXSS round-trip
  [0, 2, "<!doctype html><html><head><title>t</title></head><body><div id='a'>hi</div></body></html>"],
  [0, 3, "<svg><style><img src=x onerror=1></style></svg>"],
  [0, 2, "<math><mtext><table><mglyph><style><!--</style><img title='--&gt;'>"],
  [0, 3, "<noscript><p title='</noscript><img src=x>'>hello</p></noscript>"],
  [0, 2, "<form><math><mtext></form><form><mglyph><style></math><img src=x>"],
  [0, 7, "<table><tr><td><p>nested</td></tr></table>"],

  # Mode 1: XML / HTML4 DOM + GC
  [1, 4, "<?xml version='1.0'?><root xmlns:a='http://a'><a:x k='1'>hi</a:x><!--c--><![CDATA[z]]></root>"],
  [1, 5, "<html><body><p class='a'>one</p><p class='b'>two</p></body></html>"],
  [1, 6, "<a id='1'><b/></a><c>text</c>"],
  [1, 7, "<div><span>a</span><span>b</span></div>"],
  [1, 4, "<!DOCTYPE r [<!ELEMENT r (#PCDATA)>]><r>ok</r>"],

  # Mode 2: CSS selectors
  [2, 0, "root > item.a[data-k^='v']:first-child"],
  [2, 1, "div#a > p:nth-child(2n+1), a[href*='/']:not(.foo)"],
  [2, 0, "ns|child:contains('hello')"],
  [2, 1, "* + p ~ a::text"],

  # Mode 3: XPath (+ custom handler)
  [3, 0, "//item[@class='b']/text()"],
  [3, 1, "count(//div[@id='a']//a[starts-with(@href, '/')])"],
  [3, 2, "fuzz_len(//item) + string-length(fuzz_echo(//item[1]))"],
  [3, 3, "//*[position() > 1 and not(@disabled)]"],

  # Mode 4: SAX PushParser & XML::Reader
  [4, 0, "<?xml version='1.0'?><root><a k='v'>hello</a><!-- c --><![CDATA[d]]></root>"],
  [4, 1, "<!doctype html><html><body><p a=1>text</p></body></html>"],
  [4, 2, "<root xmlns='urn:x'><child attr='1'>val</child></root>"],
  [4, 6, "<root><a/><b>text</b></root>"],

  # Mode 5: XSLT / RelaxNG / XML Schema
  [5, 0, "<xsl:stylesheet version='1.0' xmlns:xsl='http://www.w3.org/1999/XSL/Transform'><xsl:template match='/'><out><xsl:value-of select='//item[1]'/></out></xsl:template></xsl:stylesheet>"],
  [5, 1, "<element name='root' xmlns='http://relaxng.org/ns/structure/1.0'><zeroOrMore><element name='item'><text/></element></zeroOrMore></element>"],
  [5, 2, "<xs:schema xmlns:xs='http://www.w3.org/2001/XMLSchema'><xs:element name='root' type='xs:string'/></xs:schema>"]
]

count = 0
seeds.each do |flags, sub, body|
  raw = [flags, sub].pack("CC") + body.b
  next if raw.bytesize > max_size

  h = Digest::SHA256.hexdigest(raw)[0, 12]
  File.binwrite(File.join(out_dir, "seed_#{h}.bin"), raw)
  count += 1
end

puts "gen_seeds.rb: wrote #{count} Nokogiri seed(s) into #{out_dir}"
