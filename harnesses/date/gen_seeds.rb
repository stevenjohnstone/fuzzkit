#!/usr/bin/env ruby
# frozen_string_literal: true

# Seed generator for `campaigns/date.rb` (`ruby_afl`).
#
# Writes curated 2-byte-header-prefixed Date/DateTime/strptime/strftime seeds
# covering ISO 8601, RFC 2822, RFC 3339, HTTP-date, XML Schema, JIS X 0301,
# natural-language dates, calendar reform boundaries, extreme years, packed
# integer constructors, and strptime/strftime format strings.
#
# Usage:
#   gen_seeds.rb OUT_DIR [MAX_INPUT_SIZE]

require "fileutils"
require "digest"

out_dir = ARGV[0] || abort("usage: gen_seeds.rb OUT_DIR [MAX_INPUT_SIZE]")
max_size = Integer(ARGV[1] || "4096")
FileUtils.mkdir_p(out_dir)

seen = {}
count = 0

write_seed = lambda do |hdr_hex, payload|
  raw = [hdr_hex].pack("H*") + payload.b
  return if raw.bytesize > max_size

  digest = Digest::SHA256.hexdigest(raw)[0, 12]
  return if seen[digest]

  seen[digest] = true
  File.binwrite(File.join(out_dir, "seed_#{digest}.dat"), raw)
  count += 1
end

# Curated seeds across all 16 harness modes (byte 0 = parse_flags, byte 1 = fmt_flags)
curated = [
  # Mode 0: Date.parse (comp/start variations)
  ["0000", "2026-12-11"],
  ["1000", "99-12-31"],
  ["0006", "3rd Feb 2001 04:05:06 PM"],
  ["4000", "1582-10-04"],
  ["8000", "1582-10-15"],
  ["c000", "1752-09-02"],
  ["0007", "Sunday, 06-Nov-94 08:49:37 GMT"],
  ["0000", "BC 4713-01-01"],
  ["0000", "-0001-02-28"],
  ["0000", "2024-W52-7"],
  ["0000", "2024-366"],
  ["0000", "20010203"],
  ["0000", "01.02.03"],
  ["0000", "2001/02/03 04:05:06.123456789 +09:00"],
  ["0000", "Fri Feb  3 04:05:06 JST 2001"],
  ["0000", "04:05:06pm +0530"],
  # Mode 1: DateTime.parse
  ["0102", "2026-12-11T23:59:59.999999999+14:00"],
  ["0102", "2026-12-11T00:00:00-12:00"],
  ["1100", "01-02-03T04:05:06Z"],
  # Mode 2: Date._parse
  ["0200", "Sat, 3 Feb 2001 04:05:06 +0900 (JST)"],
  ["1208", "2001-02-03T04:05:06,789+0900"],
  # Mode 3: iso8601 (Date & DateTime)
  ["0300", "2026-12-11"],
  ["2300", "2026-12-11T12:34:56+09:00"],
  ["0300", "2026W505"],
  ["0300", "2026345"],
  ["0300", "+012026-12-11"],
  ["0300", "-004712-01-01"],
  # Mode 4: rfc2822
  ["0401", "Sat, 3 Feb 2001 00:00:00 +0000"],
  ["2401", "Fri, 11 Dec 2026 18:30:00 -0500 (EST)"],
  ["0401", "3 Feb 2001 04:05:06 GMT"],
  # Mode 5: rfc3339
  ["0502", "2026-12-11T18:30:00Z"],
  ["2502", "2026-12-11t18:30:00.123456-07:00"],
  ["2502", "2026-12-11 18:30:00+00:00"],
  # Mode 6: httpdate
  ["0603", "Sat, 03 Feb 2001 00:00:00 GMT"],
  ["2603", "Saturday, 03-Feb-01 04:05:06 GMT"],
  ["0603", "Sat Feb  3 04:05:06 2001"],
  # Mode 7: xmlschema
  ["0704", "2026-12-11"],
  ["2704", "2026-12-11T12:34:56.789+09:00"],
  ["0704", "-0001-01-01Z"],
  # Mode 8: jisx0301
  ["0805", "H13.02.03"],
  ["0805", "R08.12.11"],
  ["0805", "S64.01.07"],
  ["0805", "T15.12.25"],
  ["0805", "M45.07.30"],
  ["2805", "R08.12.11T12:34:56+09:00"],
  # Modes 9, 10, 11: strptime / _strptime (fmt \0 data)
  ["0900", "%Y-%m-%d\x002026-12-11"],
  ["0a02", "%Y-%m-%dT%H:%M:%S.%N%z\x002026-12-11T12:34:56.123456789+0900"],
  ["0b00", "%a, %d %b %Y %H:%M:%S %Z\x00Fri, 11 Dec 2026 18:30:00 UTC"],
  ["0900", "%G-W%V-%u\x002026-W50-5"],
  ["0900", "%Y-%j\x002024-366"],
  ["0a00", "%s\x001797000000"],
  ["0a00", "%Q\x001797000000123"],
  ["0b00", "%C%y-%m-%d %I:%M:%S %p %:z\x002026-12-11 06:30:00 PM +09:00"],
  ["0940", "Fri, 11 Dec 2026 18:30:00 GMT"],
  # Mode 12: packed integer constructors (civil / jd / ordinal / commercial)
  ["0c00", [2026, 12, 11].pack("l<s<s<")],
  ["0c01", [2451944, 0, 0].pack("l<s<s<")],
  ["0c02", [2024, 366, 0].pack("l<s<s<")],
  ["0c03", [2020, 53, 7].pack("l<s<s<")],
  ["2c00", [-4712, 1, 1].pack("l<s<s<")],
  ["cc00", [1582, 10, 10].pack("l<s<s<")],
  ["0c00", [99_999_999, 12, 31].pack("l<s<s<")],
  ["0c00", [-99_999_999, 1, 1].pack("l<s<s<")],
  # Mode 13: strftime format fuzzing
  ["0d00", "%Y-%m-%d %H:%M:%S.%9N %:z %::z %:::z %Z"],
  ["2d00", "%+ %c %x %X %D %F %T %R %r %v"],
  ["0d00", "%-m/%_d/%0Y %^A %#p %EB %Oy %G-W%V-%u %U %W %s %Q"],
  # Mode 14: raw hash-returning C parsers
  ["0e00", "2026-12-11T12:34:56+09:00"],
  ["0e01", "Fri, 11 Dec 2026 18:30:00 +0000"],
  ["0e02", "2026-12-11T18:30:00Z"],
  ["0e03", "Fri, 11 Dec 2026 18:30:00 GMT"],
  ["0e04", "2026-12-11T12:34:56.789Z"],
  ["0e05", "R08.12.11"],
  # Mode 15: parse -> Marshal.dump/load + accessors + calendar conversions
  ["0f00", "2026-12-11"],
  ["2f02", "2026-12-11T12:34:56.789+09:00"],
  ["cf07", "1582-10-04"],
  # UTF-16LE / ASCII-8BIT encoding coverage
  ["0020", "2026-12-11".encode(Encoding::UTF_16LE)],
  ["0010", "2026-12-11\xFF".b]
]

curated.each { |hdr, payload| write_seed.call(hdr, payload) }

# Also harvest quoted date literals from CRuby's test/date/*.rb if available.
ruby_dir = ENV["CORPUS_RUBY_DIR"].to_s
if !ruby_dir.empty? && Dir.exist?(File.join(ruby_dir, "test", "date"))
  Dir.glob(File.join(ruby_dir, "test", "date", "test_date_{parse,strptime,strftime}.rb")).sort.each do |rb|
    src = File.binread(rb)
    src.scan(/'([^'\\\n]{3,96})'/) do |m|
      s = m[0]
      next unless s.match?(/\d|%[A-Za-z]|Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec|GMT|UTC/i)

      hdr = if rb.include?("strftime")
              "0d00"
            elsif rb.include?("strptime") && s.include?("%")
              "0900"
            else
              "0000"
            end
      write_seed.call(hdr, s)
    end
  end
end

puts "gen_seeds.rb: wrote #{count} Date seeds into #{out_dir}"
