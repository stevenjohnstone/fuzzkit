#!/usr/bin/env ruby
# frozen_string_literal: true

# Generates HTTP/1.x response, chunked, gzip, header, and request seeds for `campaigns/net_http.rb`.

require "digest"
require "fileutils"
require "stringio"
require "zlib"

out_dir = ARGV[0] || abort("usage: gen_seeds.rb OUT_DIR [MAX_INPUT_SIZE]")
max_size = (ARGV[1] || "4096").to_i
FileUtils.mkdir_p(out_dir)

gzip_bytes = lambda do |str|
  io = StringIO.new("".b)
  gz = Zlib::GzipWriter.new(io)
  gz.write(str)
  gz.close
  io.string
end

deflate_bytes = lambda do |str|
  Zlib::Deflate.deflate(str)
end

gz_body = gzip_bytes.call("hello gzip body")
df_body = deflate_bytes.call("hello deflate body")

seeds = [
  # Mode 0: Net::HTTPResponse.read_new + chunked + gzip/deflate
  [0, 0, "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 5\r\n\r\nhello"],
  [0, 0, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\nX-Trailer: ok\r\n\r\n"],
  [0, 0, "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: #{gz_body.bytesize}\r\n\r\n#{gz_body}"],
  [0, 0, "HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Length: #{df_body.bytesize}\r\n\r\n#{df_body}"],
  [0, 0, "HTTP/1.1 302 Found\r\nLocation: https://example.com/new\r\nContent-Length: 0\r\n\r\n"],
  [0, 0, "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-4/10\r\nContent-Length: 5\r\n\r\n12345"],
  [0, 0, "HTTP/1.0 204 No Content\r\n\r\n"],
  [0, 0, "HTTP/1.1 100 Continue\r\n\r\n"],
  [0, 0, "HTTP/1.1 200 OK\r\nX-Folded: line1\r\n line2\r\nContent-Length: 2\r\n\r\nok"],

  # Mode 1: Net::HTTP request-splitting oracle
  [1, 0, "/index.html?a=1&b=2"],
  [1, 1, "/api/v1\x00X-Custom\x00value123"],
  [1, 1, "/search?q=test\x00Authorization\x00Basic dXNlcjpwYXNz"],

  # Mode 2: Net::HTTPHeader parsing
  [2, 0, "Content-Type: text/html; charset=\"utf-8\"\nContent-Range: bytes 0-99/200\nRange: bytes=0-49\nTransfer-Encoding: chunked\n"],
  [2, 0, "Content-Type: multipart/form-data; boundary=\"----WebKitFormBoundary\"\nContent-Length: 1024\n"]
]

count = 0
seeds.each do |flags, sub, body|
  raw = [flags, sub].pack("CC") + body.b
  next if raw.bytesize > max_size

  h = Digest::SHA256.hexdigest(raw)[0, 12]
  File.binwrite(File.join(out_dir, "seed_#{h}.bin"), raw)
  count += 1
end

puts "gen_seeds.rb: wrote #{count} Net::HTTP seed(s) into #{out_dir}"
