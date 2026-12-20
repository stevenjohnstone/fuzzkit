#!/usr/bin/env ruby
# frozen_string_literal: true

# Seed corpus generator for `rack_query` (`Rack::QueryParser`).

require "fileutils"

out_dir = ARGV[0] || abort("Usage: #{$PROGRAM_NAME} <output_dir> [max_size]")
max_size = Integer(ARGV[1] || "4096")
FileUtils.mkdir_p(out_dir)

seen = {}
idx = 0

write_seed = lambda do |flags, qs|
  raw = (+"").b
  raw << (flags & 0xff)
  raw << qs.b
  return if raw.bytesize < 2 || raw.bytesize > max_size
  return if seen[raw]

  seen[raw] = true
  idx += 1
  File.binwrite(File.join(out_dir, format("seed_%04d", idx)), raw)
end

seeds = [
  "a=1&b=2",
  "a=1&a=2&a=3",
  "a[b]=1&a[c]=2",
  "a[]=1&a[]=2",
  "a[b][][c]=1&a[b][][d]=2",
  "a[b][][c]=1&a[b][][c]=2",
  "a=1&a[b]=2",
  "a[]=1&a[b]=2",
  "a[b]=1&a[]=2",
  "a[b][c][d][e][f]=1",
  "a[][][][][]=1",
  "a][b[=1&][=2",
  "=val&key=&=&===",
  "a=%20%2B%26%3D%00%FF",
  "a+b=c+d",
  "a=1;b=2;c=3",
  "a=1,b=2;c=3",
  "a[%00]=1&a[%FF]=2",
  "a[b][]\xA4d]=1",
  "x[y][z][]=1&x[y][z][]=2&x[y][w]=3",
  "foo[bar][0][baz]=qux",
  "[]"
]

seeds.each_with_index do |qs, i|
  write_seed.call(0x40 | (i & 0x03), qs)
  write_seed.call(0x10 | 0x20 | 0x40 | ((i & 0x03) << 2), qs)
end

puts "Generated #{idx} rack_query seeds in #{out_dir}"
