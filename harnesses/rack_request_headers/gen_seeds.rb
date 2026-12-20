#!/usr/bin/env ruby
# frozen_string_literal: true

# Seed generator for campaigns/rack_request_headers.rb.

require "fileutils"

out_dir = ARGV[0] || raise("usage: gen_seeds.rb OUT_DIR")
FileUtils.mkdir_p(out_dir)

seeds = [
  # Mode 0/1: Forwarded / X-Forwarded-* / Host
  [0x00, 'for=192.0.2.60;proto=https;by=203.0.113.43;host="example.org:8443"'],
  [0x08, "for=\"[2001:db8:cafe::17]:4711\", for=192.0.2.43\x0010.0.0.1, 198.51.100.2\x00evil.com\x00https\x00example.com:8080"],
  [0x01, "for=1.2.3.4;host=a.example\x00127.0.0.1\x00a.example, b.example\x00http, https\x00[::1]:3000"],

  # Mode 2/3: Cookies + MediaType
  [0x02, "a=1; b=2; c=\"quoted;val\"\x00text/html; charset=utf-8; boundary=\"abc\""],
  [0x03, "a=1; a=2; $Version=1; foo=bar%20baz\x00application/vnd.api+json; profile=\"x=1\""],

  # Mode 4/5: Accept-Encoding / Accept-Language / Range
  [0x04, "gzip;q=1.0, deflate;q=0.5, *;q=0\x00en-US,en;q=0.9,ja;q=0.8\x00bytes=0-10,20-30"],
  [0x05, "br, gzip;q=0.8, identity;q=0.1\x00fr-CH, fr;q=0.9\x00bytes=-500"],

  # Mode 6: Auth::Basic + MethodOverride + ConditionalGet + Deflater
  [0x06, "Basic dXNlcjpwYXNz\x00DELETE\x00_method=PATCH"],
  [0x06, "W/\"abc123\", \"def456\"\x00Wed, 21 Oct 2015 07:28:00 GMT\x00gzip, deflate"],

  # Mode 7: clean_path_info / unescape_path / escape_path
  [0x07, "/a/b/../c/./%2e%2e/d"]
]

seeds.each_with_index do |(flags, body), idx|
  File.binwrite(File.join(out_dir, format("seed_%04d", idx + 1)), [flags].pack("C") + body.b)
end

puts "Generated #{seeds.size} rack_request_headers seeds in #{out_dir}"
