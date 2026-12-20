#!/usr/bin/env ruby
# frozen_string_literal: true

require "fileutils"

out_dir = ARGV[0] || "tmp/fuzz-ox/seeds"
FileUtils.mkdir_p(out_dir)

module OxSeedGen
  SEEDS = [
    # 1. Minimal element
    "<root/>",
    # 2. XML declaration + attributes + text
    '<?xml version="1.0" encoding="UTF-8"?><root id="1" name="test">hello</root>',
    # 3. Nested elements + mixed text
    "<doc><a>1</a><b>two<c x='y'>3</c></b></doc>",
    # 4. CDATA section
    "<root><![CDATA[<not>a&tag;</not>]]></root>",
    # 5. Adjacent text + CDATA + entities
    "<root>a&amp;b<![CDATA[c&d]]>e&lt;f&gt;g&quot;h&apos;i</root>",
    # 6. Numeric & hex character references
    "<root>&#65;&#x42;&#x1F600;</root>",
    # 7. Comments & processing instructions
    '<?xml version="1.0"?><!-- top --><root><?pi data?>text<!-- mid -->more</root>',
    # 8. Namespaces
    '<ns:root xmlns:ns="http://example.com/ns" xmlns="http://example.com/def" ns:a="1"><ns:child/></ns:root>',
    # 9. DOCTYPE declaration
    '<!DOCTYPE root [<!ELEMENT root (#PCDATA)>]><root>ok</root>',
    # 10. Single-quoted & empty attributes
    "<root a='' b='1\"2' c=\"3'4\"/>",
    # 11. Whitespace & CRLF normalization
    "<root>\r\n  <item>line1\r\nline2</item>\r\n</root>",
    # 12. UTF-8 multibyte tag/attr/text
    "<café 名前=\"値\">こんにちは世界</café>",
    # 13. Ox :limited object-mode XML primitives
    "<a><i>42</i><f>3.14</f><s>hello</s><t>2026-12-13T00:00:00Z</t><m>sym</m><x>YWJj</x><z/><y/><n/></a>",
    # 14. Ox :limited hash
    "<h><k>key1</k><s>val1</s><k>key2</k><i>-99</i></h>",
    # 15. Deep nesting
    "<a><b><c><d><e><f>leaf</f></e></d></c></b></a>",
    # 16. Many attributes
    '<e a="1" b="2" c="3" d="4" e="5" f="6" g="7" h="8"/>',
    # 17. Self-closing + sibling text
    "<root>before<br/>after</root>",
    # 18. CDATA with ]]> boundary tricks
    "<root><![CDATA[]]]]>]]&gt;</root>",
    # 19. Duplicate attributes probe
    '<root a="1" a="2"/>',
    # 20. Comment with -- / > tricks
    "<root><!-- a - b -->ok</root>"
  ].freeze
end

OxSeedGen::SEEDS.each_with_index do |raw, idx|
  path = File.join(out_dir, format("xml_%02d", idx + 1))
  File.binwrite(path, raw)
end

puts "gen_seeds.rb: wrote #{OxSeedGen::SEEDS.size} XML seed(s) into #{out_dir}"
