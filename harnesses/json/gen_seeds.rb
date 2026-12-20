#!/usr/bin/env ruby
# frozen_string_literal: true

# Seed corpus generator for the JSON round-trip fuzzer (`campaigns/json.rb`).
# Writes 2-byte-prefixed JSON seeds into ARGV[0], combining curated JSON edge
# cases (SIMD boundary lengths, Unicode escapes, surrogates, float edge cases,
# nesting, NaN/Infinity, UTF-16) with fixtures harvested from CRuby's test/json/.

require "fileutils"
require "digest"

out_dir = ARGV[0] or abort("Usage: gen_seeds.rb <output_dir>")
max_size = (ENV["FUZZ_MAX_INPUT_SIZE"] || "4096").to_i
ruby_dir = ENV["CORPUS_RUBY_DIR"]

FileUtils.mkdir_p(out_dir)

curated = [
  # Basic JSON types
  [0x00, 0x00, '{"a":1,"b":true,"c":false,"d":null,"e":3.14,"f":"hello"}'],
  [0x01, 0x08, '{"foo":"bar","baz":[1,2,3,-4,0,1e10,-0.0]}'],
  [0x02, 0x00, '{"frozen":[1,2,{"nested":"value"}]}'],
  [0x04, 0x04, '[NaN, Infinity, -Infinity, 1.7976931348623157e+308, 5e-324]'],
  [0x08, 0x00, '{"a":1,"b":[1,2,],}'],
  [0x40, 0x20, '{"coder":true,"nums":[0,-0,1,-1,9007199254740993]}'],
  [0x80, 0x00, '{"parser_ext":true,"arr":[[[]],{}]}'],
  [0xC0, 0x10, '{"date":"2026-12-11","str":"not-a-date"}'],
  # SIMD boundary string lengths (4, 15, 16, 17, 31, 32, 33, 64 bytes) & escape positions
  [0x00, 0x01, "{\"s\":\"#{'a' * 15}\",\"t\":\"#{'b' * 16}\",\"u\":\"#{'c' * 17}\",\"v\":\"#{'d' * 32}\"}"],
  [0x00, 0x02, "{\"xss\":\"</script>\\u2028\\u2029<>&'\\\"\",\"long\":\"#{'x' * 31}\\n#{'y' * 32}\"}"],
  [0x00, 0x03, "{\"esc\":\"\\\"\\\\\\/\\b\\f\\n\\r\\t\\u0000\\u001f\\u007f\"}"],
  # Unicode, astral planes, surrogate pairs, lone surrogates
  [0x00, 0x00, '{"unicode":"café 日本語 🚀","pair":"\\uD83D\\uDE00","bmp":"\\u0041\\uFFFF"}'],
  [0x00, 0x01, '{"lone_hi":"\\uD800","lone_lo":"\\uDC00","rev":"\\uDC00\\uD800"}'],
  # Float & integer edge cases (fast_float_parser / fpconv / jeaiii-ltoa)
  [0x00, 0x00, '[0,-0,1e-400,1e400,2.2250738585072014e-308,2.2250738585072011e-308,99999999999999999999999999999999]'],
  [0x00, 0x00, '[9223372036854775807,-9223372036854775808,18446744073709551615,-18446744073709551616]'],
  # Deep nesting (near max_nesting: 10 and 100)
  [0x10, 0x00, ("[" * 12) + "1" + ("]" * 12)],
  [0x00, 0x00, ("{\"a\":" * 20) + "1" + ("}" * 20)],
  # Duplicate keys & whitespace
  [0x00, 0x00, " \t\r\n{\"a\":1,\"a\":2,\"\":3}\n"],
  # Empty & degenerate values
  [0x00, 0x00, "{}"],
  [0x00, 0x00, "[]"],
  [0x00, 0x00, "null"],
  [0x00, 0x00, '""'],
  [0x00, 0x00, "0"],
  # Encodings (ASCII-8BIT, UTF-16LE, UTF-16BE)
  [0x00, 0x40, '{"bin":"abc"}'],
  [0x00, 0x80, '{"u16le":"café"}'.encode("UTF-16LE").b],
  [0x00, 0xC0, '{"u16be":"café"}'.encode("UTF-16BE").b]
].freeze

count = 0
write_seed = lambda do |hdr0, hdr1, body|
  bytes = [hdr0, hdr1].pack("CC") + body.b
  return if bytes.bytesize > max_size

  digest = Digest::SHA256.hexdigest(bytes)[0, 12]
  path = File.join(out_dir, "seed_#{digest}.json")
  return if File.exist?(path)

  File.binwrite(path, bytes)
  count += 1
end

curated.each { |h0, h1, body| write_seed.call(h0, h1, body) }
[
  # ResumableParser chunked streaming + partial_value + minor GC + RFC 8785 / sort_keys / State
  [0x20, 0x00, '{"a":[1,2.5,"hello\\uD83D\\uDE00"],"b":{"c":true,"d":null}}'],
  [0x22, 0x01, '[{"k1":1,"k2":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},{"k1":2,"k2":"bbbb"}]'],
  [0x21, 0x0a, '{"z":1,"a":2,"m":[3.14,-0.0,1e20]}'],
  [0x00, 0x18, '{"z":1,"a":-0.0,"b":1e21,"c":"\\u0000\\u001f"}'],
  [0x00, 0x2a, '{"z":1,"a":2,"nested":[true,false,null,"</script>"]}']
].each { |h0, h1, body| write_seed.call(h0, h1, body) }

if ruby_dir && Dir.exist?(ruby_dir)
  json_test = File.join(ruby_dir, "test", "json")
  if Dir.exist?(json_test)
    Dir.glob(File.join(json_test, "**", "*.json")).sort.each do |f|
      next unless File.file?(f) && File.size(f) <= max_size - 2

      body = File.binread(f)
      next if body.empty?

      write_seed.call(0x00, 0x00, body)
      write_seed.call(0x03, 0x08, body) # symbolize_names + freeze + pretty_generate
    end
  end
end

puts "gen_seeds.rb: wrote #{count} JSON seeds into #{out_dir}"
