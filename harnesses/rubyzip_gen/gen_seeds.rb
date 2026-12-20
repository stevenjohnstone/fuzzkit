# frozen_string_literal: true

# Seed generator for `rubyzip_gen` BytecodeVM corpus.

require "fileutils"

out_dir = ARGV[0] || "corpus-rubyzip-gen"
FileUtils.mkdir_p(out_dir)

rng = Random.new(2026_12_17)

32.times do |i|
  bytes = Array.new(40) { rng.rand(256) }
  bytes[1] = (i % 5) # 0..4 entries
  File.binwrite(File.join(out_dir, format("zip_%02d.bin", i)), bytes.pack("C*"))
end

puts "Generated 32 rubyzip_gen bytecode seeds in #{out_dir}"
