# frozen_string_literal: true

# Seed generator for `puma_gen` BytecodeVM corpus.

require "fileutils"

out_dir = ARGV[0] || "corpus-puma-gen"
FileUtils.mkdir_p(out_dir)

rng = Random.new(2026_12_16)

# Targeted seeds covering 1..4 pipelined requests and all 7 framing modes
28.times do |i|
  n_reqs = i % 4
  bytes = [n_reqs] + Array.new(32) { rng.rand(256) }
  File.binwrite(File.join(out_dir, format("http_%02d.bin", i)), bytes.pack("C*"))
end

puts "Generated 28 puma_gen bytecode seeds in #{out_dir}"
