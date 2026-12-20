#!/usr/bin/env ruby
# frozen_string_literal: true

# Seed generator for `campaigns/nokogiri_gen.rb` (structure-aware single-doc
# XML/HTML generator -> parser fuzzer).

require "fileutils"

out_dir = ARGV[0] || abort("usage: gen_seeds.rb <out_dir>")
FileUtils.mkdir_p(out_dir)

op = lambda do |code, a = 0, b = 0, *strs|
  buf = [code, a, b].pack("CCC")
  strs.each do |s|
    b_str = s.b[0, 63]
    buf << [b_str.bytesize].pack("C") << b_str
  end
  buf
end

seeds = {
  # 01: XML with nested elements, namespaces, CDATA, PI, comment -> to_xml
  "01_xml_rich" => [0x00, 0x00].pack("CC") +
                   op.call(0, 0, 0) +
                   op.call(9, 1, 0x41) +
                   op.call(7, 1, 12) +
                   op.call(5, 1, 0, "a]]>b") +
                   op.call(4, 1, 0, "x--y") +
                   op.call(6, 1, 0, "href='a' ?>"),

  # 02: HTML5 foreign content (svg + math + mtext + mglyph + style) -> to_html
  "02_html5_foreign" => [0x06, 0x00].pack("CC") +
                        op.call(0, 1, 6) +  # svg
                        op.call(0, 2, 7) +  # math
                        op.call(0, 3, 8) +  # mtext
                        op.call(0, 4, 9) +  # mglyph
                        op.call(0, 4, 5) +  # style
                        op.call(2, 5, 1) +  # <script>x</script>
                        op.call(7, 5, 5),

  # 03: HTML4 table/template/noscript/iframe with raw inner_html & attrs -> both XML+HTML
  "03_html4_mixed" => [0x09, 0x00].pack("CC") +
                      op.call(0, 1, 10) + # table
                      op.call(0, 2, 13) + # template
                      op.call(0, 3, 14) + # iframe
                      op.call(7, 3, 10) + # srcdoc
                      op.call(11, 2, 0, "<noscript><p title='</noscript><img src=x>'>"),

  # 04: DTD entity doc + raw-byte attrs, namespaces, and comments -> corrupted XML
  "04_dtd_corrupt" => [0x0f, 0x15].pack("CC") +
                      op.call(0, 0, 23) + # ns:x
                      op.call(10, 1, 1, "p", "urn:test") +
                      op.call(8, 1, 0, "<\"&>") +
                      op.call(3, 1, 0, "&e;&amp;&#x0;") +
                      op.call(4, 1, 0, "--><b>"),

  # 05: Deep nesting via shallow dup + sibling + raw-name elements
  "05_deep_nest" => [0x08, 0x00].pack("CC") +
                    op.call(0, 0, 0) +
                    op.call(12, 1, 0) +
                    op.call(12, 2, 0) +
                    op.call(13, 3, 4) +
                    op.call(1, 3, 0, "custom-tag") +
                    op.call(2, 4, 2),

  # 06: Script/style/xmp/textarea raw text edge cases -> HTML5 + truncation corruption
  "06_rawtext_corrupt" => [0x0e, 0x40].pack("CC") +
                          op.call(0, 1, 4) +  # script
                          op.call(3, 2, 0, "<!-- </script> <script>") +
                          op.call(0, 1, 34) + # xmp
                          op.call(3, 3, 0, "</xmp><svg/onload=1>") +
                          op.call(0, 1, 36) + # textarea
                          op.call(3, 4, 0, "</textarea>"),

  # 07: MathML annotation-xml encoding="text/html" integration point + SVG/style -> HTML5
  "07_mathml_annotation_xml" => [0x06, 0x00].pack("CC") +
                                op.call(0, 1, 7) +  # math
                                op.call(0, 2, 15) + # annotation-xml
                                op.call(7, 3, 13 | (3 << 3)) + # encoding="text/html"
                                op.call(0, 3, 5) +  # style
                                op.call(2, 4, 9) +  # </style><img src=x>
                                op.call(0, 3, 6) +  # svg
                                op.call(0, 5, 17) + # desc
                                op.call(2, 6, 10),  # </title><img src=x>

  # 08: Form/table/noembed/plaintext/noscript breakout -> both XML+HTML
  "08_rawtext_breakout" => [0x12, 0x00].pack("CC") +
                           op.call(0, 1, 24) + # form
                           op.call(0, 2, 18) + # table
                           op.call(0, 3, 31) + # noembed
                           op.call(2, 4, 12) + # </noembed><img src=x>
                           op.call(0, 3, 30) + # noscript
                           op.call(2, 5, 11) + # </noscript><img src=x>
                           op.call(0, 1, 33) + # plaintext
                           op.call(2, 6, 1),   # <script>x</script>

  # 09: XSLT stylesheet with xsl:for-each, xsl:value-of, xsl:sort, Ruby extension f:echo(.)
  "09_xslt_stylesheet" => [0x04, 0x00].pack("CC") +
                          op.call(0, 2, 47) + # xsl:for-each
                          op.call(7, 3, 23 | (17 << 3)) + # select="//*"
                          op.call(0, 3, 45) + # xsl:value-of
                          op.call(7, 4, 23 | (21 << 3)) + # select="f:echo(.)"
                          op.call(0, 3, 59) + # xsl:sort
                          op.call(0, 0, 60),  # xsl:output

  # 10: Element with >= 18 attributes (triggers gumbo-parser/hashmap.c)
  "10_many_attrs_hashmap" => [0x0a, 0x00].pack("CC") +
                             op.call(0, 1, 0) +  # div
                             op.call(14, 2, 4) + # 22 attrs on div
                             op.call(7, 2, 0) +  # id="1"
                             op.call(0, 2, 6) +  # svg
                             op.call(14, 3, 7)   # 25 attrs on svg
}

seeds.each do |name, data|
  File.binwrite(File.join(out_dir, name), data)
end

puts "gen_seeds.rb: wrote #{seeds.size} Nokogiri generator bytecode seed(s) into #{out_dir}"
