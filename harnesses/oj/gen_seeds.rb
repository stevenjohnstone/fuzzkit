#!/usr/bin/env ruby
# frozen_string_literal: true

# Seed generator for `campaigns/oj.rb` (Oj C-extension + ext/json differential).

require "fileutils"

out_dir = ARGV[0] || abort("usage: gen_seeds.rb <out_dir>")
FileUtils.mkdir_p(out_dir)

payloads = [
  '{"a":1,"b":[true,false,null,"hello\u0000\u001f\u2028\u2029"]}',
  '{"dup":1,"dup":2,"nested":{"x":-0.0,"y":1e308,"z":1e-324}}',
  '["\ud83d\ude00","\ud800","\udfff","\\\/\"\\\\\b\f\n\r\t"]',
  '{"big":99999999999999999999999999999999999999999999999,"neg":-9223372036854775808}',
  '{"exp_min":1.0e-9223372036854775807,"exp_max":1.0e9223372036854775807}',
  '{"^o":"Object","^c":"String","json_class":"Range","a":[1,2]}',
  "[[[[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]]]]",
  '{"<script>":"</script>","&":"<>","utf8":"日本語🚀"}',
  '{"nan":NaN,"inf":Infinity,"ninf":-Infinity}',
  "1234567890.12345678901234567890e+10"
]

idx = 0
payloads.each_with_index do |body, pi|
  (0..6).each do |mode|
    sub = (pi + mode) & 0x3f
    raw = [mode, sub].pack("CC") + body.b
    idx += 1
    File.binwrite(File.join(out_dir, format("seed_%03d_m%d", idx, mode)), raw)
  end
end

# Also pull in nst/JSONTestSuite (test_parsing + test_transform) when checked out.
max_payload = Integer(ENV.fetch("FUZZ_RUBY_MAX_INPUT_SIZE", "4096")) - 2
repo_root = File.expand_path("../..", __dir__)
suite_dir = File.join(repo_root, "tmp/corpora/JSONTestSuite")
suite_count = 0
if File.directory?(suite_dir)
  files = Dir.glob(File.join(suite_dir, "{test_parsing,test_transform}", "*.json")).sort
  files.each_with_index do |path, fi|
    body = File.binread(path)
    next if body.empty? || body.bytesize > max_payload

    base = File.basename(path, ".json").gsub(/[^A-Za-z0-9_.-]/, "_")
    # Mode 0 (strict + ext/json diff) plus one rotating Oj mode (1..6).
    [0, (fi % 6) + 1].each do |mode|
      sub = (fi + mode) & 0x3f
      raw = [mode, sub].pack("CC") + body
      suite_count += 1
      File.binwrite(File.join(out_dir, format("jts_%03d_m%d_%s", suite_count, mode, base)), raw)
    end
  end
end

puts "gen_seeds.rb: wrote #{idx} curated + #{suite_count} JSONTestSuite seed(s) into #{out_dir}"
