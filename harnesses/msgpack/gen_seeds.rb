#!/usr/bin/env ruby
# frozen_string_literal: true

# Seed corpus generator for raw `msgpack` binary fuzzers.
# Emits valid + edge-case binary MessagePack frames covering all wire types,
# Timestamp 32/64/96, Bigint, Symbol, RecursiveBox, unknown ext, and multi-object streams.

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

payloads = [
  "\xc0",                                                       # nil
  "\xc2\xc3",                                                   # false, true
  "\x00\x7f\xe0\xff",                                           # fixints
  "\xcc\xff\xcd\xff\xff\xce\xff\xff\xff\xff",                   # uint8/16/32
  "\xcf\xff\xff\xff\xff\xff\xff\xff\xff",                       # uint64 max
  "\xd3\x80\x00\x00\x00\x00\x00\x00\x00",                       # int64 min
  "\xca\x7f\x80\x00\x00",                                       # float32 +Inf
  "\xca\x7f\xc0\x00\x00",                                       # float32 NaN
  "\xcb\x80\x00\x00\x00\x00\x00\x00\x00",                       # float64 -0.0
  "\xcb\x7f\xf0\x00\x00\x00\x00\x00\x00",                       # float64 +Inf
  "\xa5hello",                                                  # fixstr
  "\xd9\x04\x00\xff\xfe\x01",                                   # str8 invalid UTF-8 + NUL
  "\xc4\x04\xde\xad\xbe\xef",                                   # bin8
  "\x93\x01\x02\x03",                                           # fixarray [1,2,3]
  "\x82\xa1a\x01\xa1b\x92\xc0\xc3",                             # fixmap {"a"=>1, "b"=>[nil, true]}
  "\x82\x01\xa1x\x01\xa1y",                                     # duplicate int keys
  "\xd6\xff\x00\x00\x00\x00",                                   # timestamp 32 (sec=0)
  "\xd7\xff\x00\x00\x00\x00\x00\x00\x00\x01",                   # timestamp 64
  "\xd7\xff\xee\x6b\x28\x00\x00\x00\x00\x01",                   # timestamp 64 (nsec=1_000_000_000!)
  "\xc7\x0c\xff\x3b\x9a\xc9\xff\x7f\xff\xff\xff\xff\xff\xff\xff", # timestamp 96 (max nsec, INT64_MAX)
  "\xc7\x0c\xff\xff\xff\xff\xff\x80\x00\x00\x00\x00\x00\x00\x00", # timestamp 96 (invalid nsec, INT64_MIN)
  "\xd4\x00\x61",                                               # fixext1 Symbol :a
  "\xc7\x04\x00\x61\x00\xff\x62",                               # ext8 Symbol with NUL + invalid UTF-8
  "\xc7\x09\x01\x00\xff\xff\xff\xff\xff\xff\xff\xff",           # ext8 Bigint positive
  "\xc7\x09\x01\x01\xff\xff\xff\xff\xff\xff\xff\xff",           # ext8 Bigint negative
  "\xc7\x00\x01",                                               # ext8 Bigint empty payload
  "\xd6\x02\x92\x01\xa1a",                                      # RecursiveBox wrapping [1, "a"]
  "\xd4\x7f\x42",                                               # unknown ext type 127
  "\x91" * 24 + "\xc0"                                          # nested arrays
]

payloads.each_with_index do |p, i|
  write_seed.call(0x08 | 0x10 | (i & 0x07), p)
  write_seed.call(0x08 | 0x10 | 0x20 | 0x40, p)
end

puts "Generated #{idx} msgpack seeds in #{out_dir}"
