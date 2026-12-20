#!/usr/bin/env ruby
# frozen_string_literal: true

# Generates bytecode seed corpus for `campaigns/nokogiri_dom.rb`.
# Each instruction is `[op, a, b]` (plus inline `[len, bytes...]` for ops 14-17).

require "digest"
require "fileutils"

out_dir = ARGV[0] || abort("usage: gen_seeds.rb OUT_DIR [MAX_INPUT_SIZE]")
max_size = (ARGV[1] || "4096").to_i
FileUtils.mkdir_p(out_dir)

op = ->(code, a = 0, b = 0) { [code, a, b].pack("CCC") }
op_str = ->(code, a, b, str) { [code, a, b, str.bytesize & 0x1f].pack("CCCC") + str.b[0, 31] }

seeds = [
  # 1. Cross-doc reparent + drop source doc + GC.start + serialize
  op.call(0, 0, 0) + op.call(9, 5, 1) + op.call(2, 3, 5) + op.call(19, 0, 0) + op.call(24, 1, 0) + op.call(22, 3, 0) + op.call(11, 0, 0),
  # 2. Unlink + dup + replace + swap + GC.compact + walk
  op.call(8, 1, 1) + op.call(7, 1, 0) + op.call(5, 2, 4) + op.call(6, 3, 1) + op.call(25, 0, 0) + op.call(23, 1, 0) + op.call(23, 4, 0),
  # 3. Namespace across docs + drop doc + GC.compact + read namespace
  op.call(9, 1, 1) + op.call(10, 3, 0) + op.call(19, 0, 0) + op.call(25, 0, 0) + op.call(11, 0, 0) + op.call(22, 2, 1),
  # 4. Attr lifecycle: set_attr + remove_attr + drop doc + GC.start + touch attr
  op.call(12, 1, 0) + op.call(12, 3, 2) + op.call(13, 1, 0) + op.call(19, 0, 0) + op.call(24, 1, 0) + op.call(13, 3, 0),
  # 5. Inline raw bytes: fragment + inner_html= + content= + serialize
  op_str.call(15, 0, 0, "<a><b/></a>") + op_str.call(14, 3, 0, "<svg><g/></svg>") + op_str.call(16, 1, 0, "hello") + op.call(22, 1, 2),
  # 6. Special nodes (Text, Comment, CDATA, PI, EntityRef) + siblings + canonicalize
  op.call(1, 0, 0) + op.call(1, 0, 1) + op.call(1, 0, 2) + op.call(1, 0, 3) + op.call(1, 0, 4) + op.call(3, 1, 5) + op.call(4, 2, 6) + op.call(22, 0, 2),
  # 7. XPath pool population + quirky doc swap + GC.start + walk
  op.call(21, 0, 0) + op.call(21, 1, 3) + op.call(18, 0, 2) + op.call(18, 2, 5) + op.call(24, 1, 0) + op.call(23, 5, 0) + op.call(22, 0, 0),
  # 8. Inline namespace definition + cross-doc add_child + GC.compact
  [17, 1, 0, 2].pack("CCCC") + "ns" + [8].pack("C") + "http://x" + op.call(2, 4, 1) + op.call(19, 0, 0) + op.call(25, 0, 0) + op.call(11, 0, 0)
]

count = 0
seeds.each do |raw|
  next if raw.bytesize > max_size

  h = Digest::SHA256.hexdigest(raw)[0, 12]
  File.binwrite(File.join(out_dir, "seed_#{h}.bin"), raw)
  count += 1
end

puts "gen_seeds.rb: wrote #{count} Nokogiri DOM bytecode seed(s) into #{out_dir}"
