#!/usr/bin/env ruby
# frozen_string_literal: true

# Seed generator for raw CBOR fuzzing (`harnesses/cbor`).

require "fileutils"

out_dir = ARGV[0] || "corpus-cbor-raw"
FileUtils.mkdir_p(out_dir)

hex_bytes = ->(hex) { [hex.delete(" ")].pack("H*") }

payloads = [
  "00",                                     # 0
  "18 ff",                                  # 255
  "19 ff ff",                               # 65535
  "1a ff ff ff ff",                         # 2^32 - 1
  "1b ff ff ff ff ff ff ff ff",             # 2^64 - 1
  "20",                                     # -1
  "3b ff ff ff ff ff ff ff ff",             # -2^64
  "40",                                     # b""
  "44 01 02 03 04",                         # b"\x01\x02\x03\x04"
  "5f 42 01 02 42 03 04 ff",                # (_ h'0102', h'0304')
  "60",                                     # ""
  "65 68 65 6c 6c 6f",                      # "hello"
  "7f 62 61 62 62 63 64 ff",                # (_ "ab", "cd")
  "80",                                     # []
  "83 01 02 03",                            # [1, 2, 3]
  "9f 01 82 02 03 9f 04 05 ff ff",          # [_ 1, [2, 3], [_ 4, 5]]
  "a0",                                     # {}
  "a2 61 61 01 61 62 02",                   # {"a": 1, "b": 2}
  "a2 61 61 01 61 61 02",                   # duplicate key {"a": 1, "a": 2}
  "bf 61 61 01 61 62 9f 02 03 ff ff",       # {_ "a": 1, "b": [_ 2, 3]}
  "c1 1a 51 4b 67 b0",                      # tag 1 (epoch time int)
  "c1 fb 41 d4 52 d9 ec 20 00 00",          # tag 1 (epoch time float)
  "c2 49 01 00 00 00 00 00 00 00 00",       # tag 2 (pos bignum 2^64)
  "c3 49 01 00 00 00 00 00 00 00 00",       # tag 3 (neg bignum)
  "d8 18 45 64 49 45 54 46",                # tag 24 (embedded CBOR)
  "d8 20 73 68 74 74 70 73 3a 2f 2f 65 78 61 6d 70 6c 65 2e 63 6f 6d", # tag 32 (URI)
  "d8 23 65 5e 61 2b 62 24",                # tag 35 (Regexp)
  "d9 d9 f7 81 01",                         # tag 55799 (self-described CBOR)
  "f4",                                     # false
  "f5",                                     # true
  "f6",                                     # null
  "f7",                                     # undefined
  "e0",                                     # simple(0)
  "f8 ff",                                  # simple(255)
  "f9 00 00",                               # float16 0.0
  "f9 80 00",                               # float16 -0.0
  "f9 7c 00",                               # float16 +Inf
  "f9 7e 00",                               # float16 NaN
  "f9 fc 00",                               # float16 -Inf
  "fa 47 c3 50 00",                         # float32 100000.0
  "fb 3f f1 99 99 99 99 99 9a",             # float64 1.1
  "d2 84 43 a1 01 26 a0 44 64 61 74 61 40"  # COSE_Sign1-like tag 18
].map(&hex_bytes)

idx = 0
payloads.each do |p|
  [0x00, 0x04, 0x0C, 0x1F, 0x06].each do |flags|
    File.binwrite(File.join(out_dir, format("seed_%03d.cbor", idx)), flags.chr(Encoding::BINARY) + p)
    idx += 1
  end
end

puts "Generated #{idx} raw CBOR seeds in #{out_dir}"
