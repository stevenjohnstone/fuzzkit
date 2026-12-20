#!/usr/bin/env ruby
# frozen_string_literal: true

# Seed generator for `harnesses/rubygems_tar_gen/harness.rb` (bytecode tar builder).

require "fileutils"

out_dir = ARGV[0] || abort("usage: gen_seeds.rb <out_dir>")
FileUtils.mkdir_p(out_dir)

op = lambda do |code, a, b|
  [code, a, b].pack("CCC")
end

seeds = [
  # 1. Basic file + dir + relative symlink inside dest
  [0x00, 0x00].pack("CC") + op.call(1, 3, 0) + op.call(0, 4, 0) + op.call(2, 0, 4),
  # 2. Symlink pointing to ../CANARY then file write through it (double-extract)
  [0x04, 0x00].pack("CC") + op.call(2, 0, 7) + op.call(0, 0, 0),
  # 3. Two-hop symlink chain: d1 -> .., d1/s -> CANARY
  [0x01, 0x00].pack("CC") + op.call(9, 0, 5) + op.call(9, 1, 7) + op.call(0, 14, 0),
  # 4. PAX extended header with path + linkpath traversal
  [0x00, 0x00].pack("CC") + op.call(7, 13, 0) + op.call(7, 4, 7) + op.call(7, 0, 4),
  # 5. PAX global header + regular entry
  [0x00, 0x00].pack("CC") + op.call(8, 13, 7) + op.call(0, 0, 0),
  # 6. GNU LongLink path ('L') + linkname ('K')
  [0x00, 0x00].pack("CC") + op.call(5, 13, 0) + op.call(6, 0, 7),
  # 7. USTAR prefix + name split (".." + "CANARY")
  [0x00, 0x00].pack("CC") + op.call(4, 19, 4) + op.call(4, 19, 5),
  # 8. Hardlink to ../CANARY
  [0x00, 0x00].pack("CC") + op.call(3, 0, 7) + op.call(3, 1, 8),
  # 9. Duplicate-name overwrite: file -> symlink -> dir -> file
  [0x05, 0x00].pack("CC") + op.call(0, 0, 0) + op.call(10, 0, 1) + op.call(10, 0, 2) + op.call(10, 0, 0),
  # 10. Joined path segments with //, /./, /../, \
  [0x02, 0x00].pack("CC") + op.call(11, 3, 13) + op.call(11, 0, 19) + op.call(12, 0, 3)
]

seeds.each_with_index do |raw, i|
  File.binwrite(File.join(out_dir, format("tar_gen_seed_%02d", i + 1)), raw)
end

puts "gen_seeds.rb: wrote #{seeds.size} rubygems_tar_gen seed(s) into #{out_dir}"
