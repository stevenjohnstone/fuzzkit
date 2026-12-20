# frozen_string_literal: true

# Seed generator for `graphql_gen` BytecodeVM corpus.

require "fileutils"

out_dir = ARGV[0] || "corpus-graphql-gen"
FileUtils.mkdir_p(out_dir)

rng = Random.new(2026_12_17)

32.times do |i|
  bytes = Array.new(36) { rng.rand(256) }
  File.binwrite(File.join(out_dir, format("gql_%02d.bin", i)), bytes.pack("C*"))
end

puts "Generated 32 graphql_gen bytecode seeds in #{out_dir}"
