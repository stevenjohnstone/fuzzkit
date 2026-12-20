#!/usr/bin/env ruby
# frozen_string_literal: true

# Generates seed corpus for `campaigns/uri_addr_diff.rb` (URI vs Addressable::URI).

require "digest"
require "fileutils"

out_dir = ARGV[0] || abort("usage: gen_seeds.rb OUT_DIR [MAX_INPUT_SIZE]")
max_size = (ARGV[1] || "4096").to_i
FileUtils.mkdir_p(out_dir)

seeds = [
  # Mode 0: RFC 3986 URI.parse vs Addressable::URI.parse
  [0, 0, "https://example.com:443/a/b?k=v&x=1#frag"],
  [0, 0, "http://user:pass@example.com:8080/path?q=1"],
  [0, 0, "http://[2001:db8::1]:8080/p/../q"],
  [0, 0, "https://[::ffff:127.0.0.1]:8443/"],
  [0, 0, "//evil.example/path?a=1#b"],
  [0, 0, "ftp://anon:pass@ftp.example.com/pub/file.bin"],
  [0, 0, "wss://example.com/socket?token=abc"],
  [0, 0, "http://example.com\\@evil.com/path"],
  [0, 0, "http://user@evil.com:80@good.com/path"],
  [0, 0, "http://good.com:80:443/path"],

  # Mode 1: RFC 2396 URI.parse vs Addressable::URI.parse
  [1, 0, "http://user:pass@example.com:80/a/b"],
  [1, 0, "//other.example/x?y=1"],
  [1, 0, "https://example.com/a/b#frag"],

  # Mode 2: URI#merge vs Addressable::URI#join
  [2, 0, "https://good.example/a/b/c\x00../../d/./e?q=1"],
  [2, 0, "https://good.example/a/b/\x00//other.example/x"],
  [2, 0, "https://user:secret@good.example:8443/a/b\x00//evil.example/c"],
  [2, 0, "https://good.example/a/b\x00../sibling#frag"],
  [2, 0, "https://good.example/a/b\x00?newquery=1"],
  [2, 0, "https://good.example/a/b\x00/abs/path"],

  # Mode 3: normalize & query form decoding
  [3, 0, "HTTP://EXAMPLE.COM:80/a/../b"],
  [3, 0, "https://example.com:443/path"],
  [3, 1, "a=1&b=hello+world&c=%E2%9C%93&empty="]
]

count = 0
seeds.each do |flags, sub, body|
  raw = [flags, sub].pack("CC") + body.b
  next if raw.bytesize > max_size

  h = Digest::SHA256.hexdigest(raw)[0, 12]
  File.binwrite(File.join(out_dir, "seed_#{h}.bin"), raw)
  count += 1
end

puts "gen_seeds.rb: wrote #{count} URI-vs-Addressable seed(s) into #{out_dir}"
