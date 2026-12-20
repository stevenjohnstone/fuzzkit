#!/usr/bin/env ruby
# frozen_string_literal: true

# Seed corpus generator for `jmespath_gen` (bytecode -> JsonGen JSON against
# trusted JMESPath expressions).

require "fileutils"
require_relative "../jmespath_data/trusted_expressions"

out_dir = ARGV[0] || abort("Usage: #{$PROGRAM_NAME} <output_dir> [max_size]")
max_size = Integer(ARGV[1] || "512")
FileUtils.mkdir_p(out_dir)

patterns = [
  [0x00, 0x03, 0x00, 0x02, 0x01, 0x01, 0x02, 0x03, 0x03], # object with a/b/c -> numbers/strings
  [0x01, 0x04, 0x02, 0x00, 0x02, 0x05, 0x03, 0x01, 0x04], # array of mixed numbers/strings/bools
  [0x00, 0x02, 0x00, 0x01, 0x03, 0x02, 0x00, 0x03, 0x02], # object of arrays
  [0x01, 0x03, 0x00, 0x02, 0x00, 0x02, 0x01, 0x02, 0x03], # array of objects
  [0x02, 0x07],                                            # edge number (1e999 / huge int)
  [0x03, 0x06],                                            # edge string (NUL / unicode)
  [0x01, 0x02, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01]         # deeply nested arrays
]

n_exprs = JmespathTrustedExpressions::EXPRS.length
idx = 0
n_exprs.times do |ei|
  pat = patterns[ei % patterns.length]
  [0x02 | 0x04, 0x01 | 0x02 | 0x08].each do |fl|
    raw = ([ei & 0xff, fl] + pat).pack("C*")
    next if raw.bytesize > max_size

    idx += 1
    File.binwrite(File.join(out_dir, format("seed_%04d", idx)), raw)
  end
end

puts "Generated #{idx} jmespath_gen bytecode seeds in #{out_dir}"
