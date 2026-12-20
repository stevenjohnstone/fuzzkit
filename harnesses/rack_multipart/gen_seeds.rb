#!/usr/bin/env ruby
# frozen_string_literal: true

# Seed corpus generator for `rack_multipart` (`Rack::Multipart::Parser`).
# Harvests fixtures from `tmp/gems/rack/test/multipart/` plus crafted MIME
# boundary, RFC 5987 filename*, header-folding, and nested-param edge cases.

require "fileutils"

out_dir = ARGV[0] || abort("Usage: #{$PROGRAM_NAME} <output_dir> [max_size]")
max_size = Integer(ARGV[1] || "4096")
FileUtils.mkdir_p(out_dir)

seen = {}
idx = 0

write_seed = lambda do |flags, payload|
  raw = (+"").b
  raw << (flags & 0xff)
  raw << payload.b
  return if raw.bytesize < 2 || raw.bytesize > max_size
  return if seen[raw]

  seen[raw] = true
  idx += 1
  File.binwrite(File.join(out_dir, format("seed_%04d", idx)), raw)
end

# 1. Harvest Rack's own test/multipart fixtures
fixture_dir = [
  File.expand_path("../../tmp/gems/rack/test/multipart", __dir__),
  File.expand_path("tmp/gems/rack/test/multipart"),
  "/ruby-fuzzer/tmp/gems/rack/test/multipart"
].find { |d| File.directory?(d) }

if fixture_dir
  Dir.glob(File.join(fixture_dir, "*")).sort.each_with_index do |path, i|
    next unless File.file?(path)

    data = File.binread(path)
    next if data.empty?

    write_seed.call(0x02 | 0x04 | ((i & 1) << 4), data)
    write_seed.call(0x04 | 0x08, data)
  end
end

# 2. Hand-crafted multipart & Content-Type boundary edge cases
crafted = [
  [0x06, "--AaB03x\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhello\r\n--AaB03x--\r\n"],
  [0x06, "--AaB03x\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nbody\r\n--AaB03x--\r\n"],
  [0x06, "--AaB03x\r\nContent-Disposition: form-data; name=\"f\"; filename*=UTF-8''%e2%82%ac%20rates.pdf\r\n\r\ndata\r\n--AaB03x--\r\n"],
  [0x06, "--AaB03x\r\nContent-Disposition: form-data; name=\"a[b][][c]\"\r\n\r\n1\r\n--AaB03x\r\nContent-Disposition: form-data; name=\"a[b][][d]\"\r\n\r\n2\r\n--AaB03x--\r\n"],
  [0x06, "--AaB03x\r\nContent-Disposition: form-data;\r\n name=\"folded\";\r\n filename=\"a\\\"b\\\\c.txt\"\r\nContent-ID: <id1>\r\n\r\nval\r\n--AaB03x--\r\n"],
  [0x06, "--AaB03x\r\nContent-Disposition: form-data; name=\"f\"; filename=\"///\"\r\n\r\nx\r\n--AaB03x--\r\n"],
  [0x07, "multipart/form-data; boundary=\"a\\\"b\"\x00--a\"b\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\ny\r\n--a\"b--\r\n"],
  [0x07, "multipart/mixed; foo=bar; boundary=XYZ\x00--XYZ\r\nContent-Type: text/plain\r\n\r\nhello\r\n--XYZ--\r\n"],
  [0x07, "multipart/form-data; boundary*=utf-8''abc; boundary=def\x00--def\r\n\r\n1\r\n--def--\r\n"],
  [0x17, "multipart/form-data; boundary=B\x00preamble\r\n--B\r\nContent-Disposition: form-data; name=\"k\"\r\n\r\n--B\r\n--B--\r\nepilogue"]
]

crafted.each do |fl, payload|
  write_seed.call(fl, payload)
end

puts "Generated #{idx} rack_multipart seeds in #{out_dir}"
