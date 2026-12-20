#!/usr/bin/env ruby
# frozen_string_literal: true

# Seed generator for bytecode-VM JWT island in campaigns/jwt_hybrid.rb.

require "fileutils"

out_dir = ARGV[0] || raise("usage: gen_seeds.rb OUT_DIR")
FileUtils.mkdir_p(out_dir)

seeds = [
  "\x02\x00\x00\x00\x04\x00\x00\x03\x02\x04\x03\x05\x04\x00\x00\x00", # valid HS256 signed JWT
  "\x02\x01\x00\x00\x04\x00\x00\x03\x02\x04\x03\x05\x04\x03\x01\x00", # RS256 JWKS strict claims
  "\x02\x02\x01\x01\x01\x03\x00\x00\x01\x01\x02\x06\x00\x00\x04",     # ES256 + crit + padding mutation
  "\x02\x05\x02\x01\x02\x02\x00\x01\x08\x0a\x00\x00\x05",             # alg=none empty sig
  "\x07\x00\x00\x01\x00\x05\x00\x00\x03\x02\x04\x03\x05\x04\x06\x07", # signed claims pair
  "\x00\x00\x00\x00",                                                 # RSA JWKS
  "\x00\x01\x00\x01",                                                 # EC JWK
  "\x00\x02\x00\x00"                                                  # oct JWKS
]

seeds.each_with_index do |bytes, idx|
  File.binwrite(File.join(out_dir, format("seed_%04d", idx + 1)), bytes.b)
end

puts "Generated #{seeds.size} jwt_gen seeds in #{out_dir}"
