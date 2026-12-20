#!/usr/bin/env ruby
# frozen_string_literal: true

# Seed generator for compositional BytecodeVM SAML island in campaigns/saml_hybrid.rb.

require "fileutils"

out_dir = ARGV[0] || raise("usage: gen_seeds.rb OUT_DIR")
FileUtils.mkdir_p(out_dir)

# Seed across all 10 base docs and all 12 compositional opcodes (multi-op chains)
24.times do |i|
  base = i % 10
  n_ops = (i % 4) + 1
  bytes = [base, n_ops]
  n_ops.times do |j|
    op = (i + j * 3) % 12
    bytes.push(op, (i + j) & 0xff, (i * 5 + j * 7) & 0xff, (i * 11 + j) & 0xff)
  end
  bytes << (i & 0xff)
  File.binwrite(File.join(out_dir, format("seed_%04d", i + 1)), bytes.pack("C*"))
end

puts "Generated 24 saml_gen seeds in #{out_dir}"
