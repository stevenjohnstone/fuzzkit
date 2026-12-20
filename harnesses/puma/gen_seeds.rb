#!/usr/bin/env ruby
# frozen_string_literal: true

# Seed generator for `campaigns/puma.rb` (Puma HTTP/1.1 vs llhttp differential).

require "fileutils"

out_dir = ARGV[0] || abort("usage: gen_seeds.rb <out_dir>")
FileUtils.mkdir_p(out_dir)

seeds = [
  # 1. Basic GET
  "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
  # 2. POST with Content-Length
  "POST /submit?a=1&b=2 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello",
  # 3. Pipelined two GETs
  "GET /one HTTP/1.1\r\nHost: example.com\r\n\r\nGET /two HTTP/1.1\r\nHost: example.com\r\n\r\n",
  # 4. Chunked POST
  "POST /chunk HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
  # 5. Chunked POST with chunk extension + trailer + pipelined second request
  "POST /c HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sum\r\n\r\n4;ext=val\r\ntest\r\n0\r\nX-Sum: 1\r\n\r\nGET /next HTTP/1.1\r\nHost: example.com\r\n\r\n",
  # 6. CL.TE smuggling probe
  "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nG",
  # 7. TE.CL smuggling probe
  "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n1\r\nA\r\n0\r\n\r\n",
  # 8. Duplicate Content-Length
  "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello",
  # 9. HTTP/1.0 request
  "GET /legacy HTTP/1.0\r\nHost: example.com\r\n\r\n",
  # 10. Absolute-form request target + multiple headers
  "GET http://example.com/path?q=1 HTTP/1.1\r\nHost: example.com\r\nX-A: 1\r\nX-A: 2\r\nConnection: keep-alive\r\n\r\n",
  # 11. OPTIONS * and HEAD
  "OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\nHEAD /h HTTP/1.1\r\nHost: example.com\r\n\r\n",
  # 12. Expect: 100-continue + body
  "PUT /up HTTP/1.1\r\nHost: example.com\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\ndata",
  # 13. Obfuscated Transfer-Encoding variants
  "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: gzip, chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n",
  # 14. Bare LF / obs-fold edge cases
  "GET /lf HTTP/1.1\nHost: example.com\nX-Fold: a\n b\n\n",
  # 15. Minimal TLS 1.2 ClientHello (handshake record 0x16, SNI=localhost)
  [
    "160301004d",                         # TLS record: Handshake, TLS 1.0, len=77
    "01000049",                           # ClientHello, len=73
    "0303",                               # TLS 1.2
    "00" * 32,                            # 32-byte random
    "00",                                 # session_id len=0
    "0004c02bc02f",                       # cipher suites: ECDHE_ECDSA/RSA_AES_128_GCM
    "0100",                               # compression: null
    "001a",                               # extensions len=26
    "0000000e000c0000096c6f63616c686f7374", # SNI: localhost
    "000a000400020017",                   # supported_groups: secp256r1
    "000d000400020403"                    # signature_algorithms: ecdsa_secp256r1_sha256
  ].join.scan(/../).map { |h| h.to_i(16) }.pack("C*"),
  # 16. Minimal TLS 1.3 ClientHello (supported_versions=0x0304)
  [
    "1603010045",
    "01000041",
    "0303",
    "11" * 32,
    "00",
    "000413011302",                       # TLS_AES_128/256_GCM_SHA256
    "0100",
    "0012",
    "002b0003020304",                     # supported_versions: TLS 1.3
    "000a00040002001d",                   # supported_groups: x25519
    "000d000400020403"                    # signature_algorithms
  ].join.scan(/../).map { |h| h.to_i(16) }.pack("C*"),
  # 17. TLS Alert (close_notify)
  "\x15\x03\x03\x00\x02\x01\x00".b,
  # 18. TLS ChangeCipherSpec + ApplicationData
  "\x14\x03\x03\x00\x01\x01\x17\x03\x03\x00\x05hello".b,
  # 19. SSLv2-compatible ClientHello
  "\x80\x1f\x01\x03\x01\x00\x06\x00\x00\x00\x10\x00\x00\x2f\x00\x00\x35".b + ("\x22".b * 16)
]

seeds.each_with_index do |raw, i|
  File.binwrite(File.join(out_dir, format("http_%02d", i + 1)), raw.b)
end

puts "gen_seeds.rb: wrote #{seeds.size} HTTP/1.1 seed(s) into #{out_dir}"
