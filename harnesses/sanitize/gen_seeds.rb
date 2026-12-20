#!/usr/bin/env ruby
# frozen_string_literal: true

# Seed generator for rgrove/sanitize + crass fuzzing (`harnesses/sanitize`).

require "fileutils"

out_dir = ARGV[0] || "corpus-sanitize"
FileUtils.mkdir_p(out_dir)

payloads = [
  "<p>Hello <b>world</b></p>",
  "<script>alert(1)</script>",
  "<a href='javascript:alert(1)'>x</a>",
  "<a href='&#x6a;avascript:alert(1)'>x</a>",
  "<a href='  \t\njava\0script:alert(1)'>x</a>",
  "<a href='data:text/html,<script>alert(1)</script>'>x</a>",
  "<img src='x' onerror='alert(1)'>",
  "<img srcset='https://example.com/a.png 1x, javascript:alert(1) 2x'>",
  "<svg><desc><![CDATA[</desc><script>alert(1)</script>]]></svg>",
  "<math><mtext><table><mglyph><style><img src=x onerror=alert(1)></style></mglyph></table></mtext></math>",
  "<form><math><mtext></form><form><mglyph><style></math><img src onerror=alert(1)>",
  "<noscript><p title='</noscript><img src=x onerror=alert(1)>'>",
  "<style>p { color: red; background: url(https://example.com/a.png); }</style>",
  "<style>@import url('https://example.com/x.css'); p { color: blue; }</style>",
  "<style>p { content: '</style><script>alert(1)</script>'; }</style>",
  "<div style='background: attr(x, url(https://example.com/p.png))'>hi</div>",
  "<div style='background: u\\72 l(https://example.com/p.png)'>hi</div>",
  "<div style='background: image-set(url(https://example.com/p.png) 1x)'>hi</div>",
  "<div style='behavior: url(x.htc); -moz-binding: url(x.xml); width: expression(alert(1))'>hi</div>",
  "<!DOCTYPE html><html><head><title>t</title><style>body{color:red}</style></head><body><p>ok</p></body></html>",
  "background: url(javascript:alert(1)); color: red;",
  "background: u/*x*/rl(https://example.com/a.png); background: \\75\\72\\6c(https://example.com/b.png);",
  "@font-face { font-family: x; src: url(https://example.com/f.woff2); } @media screen { a { color: red; } }",
  "<!--><script>alert(1)</script>-->",
  "<template><script>alert(1)</script></template>"
]

idx = 0
payloads.each do |p|
  [0x00, 0x03, 0x0C, 0x10, 0x14, 0x01, 0x02, 0x0F].each do |flags|
    next if (flags & 0x03) == 3 && p.start_with?("<") && !p.include?("style")

    File.binwrite(File.join(out_dir, format("seed_%03d.bin", idx)), flags.chr(Encoding::BINARY) + p.b)
    idx += 1
  end
end

puts "Generated #{idx} sanitize seeds in #{out_dir}"
