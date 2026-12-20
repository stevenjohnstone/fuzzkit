#!/usr/bin/env ruby
# frozen_string_literal: true

# Generates diverse URI seed corpus for `campaigns/uri.rb`.

require "digest"
require "fileutils"

out_dir = ARGV[0] || abort("usage: gen_seeds.rb OUT_DIR [MAX_INPUT_SIZE]")
max_size = (ARGV[1] || "4096").to_i
FileUtils.mkdir_p(out_dir)

seeds = [
  # Mode 0: URI.parse + round-trip
  [0, 0, "https://example.com:443/a/b?k=v&x=1#frag"],
  [0, 1, "http://user:pass@[2001:db8::1]:8080/p/../q?a=%20"],
  [0, 0, "mailto:user@example.com?subject=hi&body=ok"],
  [0, 0, "ldap://ldap.example.com/cn=John,dc=example,dc=com??sub?(objectClass=*)"],
  [0, 0, "file:///etc/hosts"],
  [0, 0, "ftp://anon:pass@ftp.example.com/pub/file.bin;type=i"],
  [0, 0, "wss://example.com/socket?token=abc"],
  [0, 0, "http://[v1.fe80::a+en1]/test"],

  # Mode 1: RFC2396 vs RFC3986
  [1, 0, "http://user@evil.com:80@good.com/path"],
  [1, 0, "http://good.com\\@evil.com/path"],
  [1, 0, "//evil.example/path?a=1#b"],
  [1, 0, "https://[::ffff:127.0.0.1]:8080/"],

  # Mode 2: URI#merge / URI#+ credential-leak, variable-base merge, and route_from/route_to
  [2, 0, "//other.example/path"],
  [2, 1, "https://other.example/x"],
  [2, 0, "../sibling?k=v"],
  [2, 0, "///triple/slash"],
  [2, 0, "//user2@other.example/"],
  [2, 2, "https://example.com/a/b/c\x00../../d/./e?q=1"],
  [2, 2, "https://EXAMPLE.COM/a/b/\x00../../../..//x"],
  [2, 3, "https://example.com/a/b/c\x00https://example.com/a/d/e"],
  [2, 3, "https://example.com/a/b/\x00https://other.example/x/y"],

  # Mode 3: decode_www_form / extract / split
  [3, 0, "a=1&b=hello+world&c=%E2%9C%93&empty="],
  [3, 1, "hello+world%20%2F%3F%23"],
  [3, 2, "Visit https://example.com/a and http://foo.bar:8080/b?x=1."],
  [3, 3, "https://user:pw@host.example:8443/path?query#frag"]
]

count = 0
seeds.each do |flags, sub, body|
  raw = [flags, sub].pack("CC") + body.b
  next if raw.bytesize > max_size

  h = Digest::SHA256.hexdigest(raw)[0, 12]
  File.binwrite(File.join(out_dir, "seed_#{h}.bin"), raw)
  count += 1
end

puts "gen_seeds.rb: wrote #{count} URI seed(s) into #{out_dir}"
