#!/usr/bin/env ruby
# frozen_string_literal: true

# Generates diverse seed corpus for `campaigns/addressable.rb`.

require "digest"
require "fileutils"

out_dir = ARGV[0] || abort("usage: gen_seeds.rb OUT_DIR [MAX_INPUT_SIZE]")
max_size = (ARGV[1] || "4096").to_i
FileUtils.mkdir_p(out_dir)

seeds = [
  # Mode 0: Addressable::URI.parse / heuristic_parse / normalize / domain
  [0, 0, "https://example.com:443/a/b?k=v&x=1#frag"],
  [0, 1, "http://user:pass@[2001:db8::1]:8080/p/../q?a=%20"],
  [0, 5, "https://bücher.example/straße/./../index.html"],
  [0, 2, "example.com/path/to/page?a=1"],
  [0, 9, "HTTP://EXAMPLE.COM:80/a/../b/%7euser"],
  [0, 0, "mailto:user@example.com?subject=hi&body=ok"],
  [0, 0, "file:///etc/hosts"],
  [0, 0, "ftp://anon:pass@ftp.example.com/pub/file.bin"],
  [0, 0, "http://[v1.fe80::a+en1]/test"],

  # Mode 1: Addressable::Template (RFC 6570) & Addressable::IDNA
  [1, 0, "https://example.com/{+path}{?x,y}\x00https://example.com/a/b?x=1&y=2"],
  [1, 0, "https://{host}/{var:3}{;list*}{#frag}\x00https://a.example/abc;list=1;list=2#top"],
  [1, 0, "http://example.com/search{?q,lang}\x00http://example.com/search?q=ruby&lang=en"],
  [1, 1, "bücher.example"],
  [1, 1, "xn--bcher-kva.example"],
  [1, 1, "日本語.jp"],

  # Mode 2: join / + credential leak, variable-base join, route_from / route_to
  [2, 0, "//other.example/path"],
  [2, 1, "https://other.example/x"],
  [2, 0, "../sibling?k=v"],
  [2, 0, "///triple/slash"],
  [2, 2, "https://example.com/a/b/c\x00../../d/./e?q=1"],
  [2, 2, "https://EXAMPLE.COM/a/b/\x00../../../..//x"],
  [2, 3, "https://example.com/a/b/c\x00https://example.com/a/d/e"],
  [2, 3, "https://example.com/a/b/\x00https://other.example/x/y"],

  # Mode 3: form_unencode / encode_component / normalized_encode / query_values
  [3, 0, "a=1&b=hello+world&c=%E2%9C%93&empty="],
  [3, 1, "hello+world%20%2F%3F%23"],
  [3, 2, "https://bücher.example/a b?k=v"],
  [3, 3, "https://example.com/path?a=1&b=2&a=3"]
]

count = 0
seeds.each do |flags, sub, body|
  raw = [flags, sub].pack("CC") + body.b
  next if raw.bytesize > max_size

  h = Digest::SHA256.hexdigest(raw)[0, 12]
  File.binwrite(File.join(out_dir, "seed_#{h}.bin"), raw)
  count += 1
end

puts "gen_seeds.rb: wrote #{count} Addressable seed(s) into #{out_dir}"
