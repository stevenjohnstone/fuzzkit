#!/usr/bin/env ruby
# frozen_string_literal: true

# Minimal neutral seeds for `campaigns/ruby_afl_selftest.rb` — intentionally
# gives zero hints so AFL++ must genuinely solve each obstacle via guidance.

require "fileutils"

out_dir = ARGV[0] || abort("usage: gen_seeds.rb OUT_DIR [MAX_INPUT_SIZE]")
FileUtils.mkdir_p(out_dir)

[
  [0, "AAAAAAAA"],
  [1, "AAAAAAAA"],
  [2, "\x00" * 8],
  [3, "RRRRDDDD"],
  [4, "\x01\x08\x00\xf7\xffAAAAAAAA"],
  [5, "hello_world"]
].each_with_index do |(mode, body), idx|
  File.binwrite(File.join(out_dir, "seed_#{idx}.bin"), [mode].pack("C") + body.b)
end

puts "gen_seeds.rb: wrote 6 selftest seeds into #{out_dir}"
