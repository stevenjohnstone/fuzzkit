#!/usr/bin/env ruby
# frozen_string_literal: true

# Seed generator for bytecode-VM CBOR fuzzing (`harnesses/cbor_gen`).

require "fileutils"

out_dir = ARGV[0] || "corpus-cbor-gen"
FileUtils.mkdir_p(out_dir)

rng = Random.new(0xCB04_F022)
32.times do |i|
  len = 4 + (i % 24)
  bytes = rng.bytes(len)
  File.binwrite(File.join(out_dir, format("seed_%02d.bin", i)), bytes)
end

puts "Generated 32 CBOR generator seeds in #{out_dir}"
