# frozen_string_literal: true

# Seed generator for `liquid_gen` BytecodeVM corpus.

require "fileutils"

out_dir = ARGV[0] || "corpus-liquid-gen"
FileUtils.mkdir_p(out_dir)

rng = Random.new(2026_12_16)

# Targeted opcode-leading seeds covering all 18 statement opcodes + nested combos
18.times do |op|
  bytes = [op] + Array.new(24) { rng.rand(256) }
  File.binwrite(File.join(out_dir, format("op_%02d.bin", op)), bytes.pack("C*"))
end

# Longer multi-statement composite seeds
16.times do |i|
  len = 32 + (i * 8)
  bytes = Array.new(len) { rng.rand(256) }
  File.binwrite(File.join(out_dir, format("combo_%02d.bin", i)), bytes.pack("C*"))
end

puts "Generated 34 liquid_gen bytecode seeds in #{out_dir}"
