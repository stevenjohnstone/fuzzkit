#!/usr/bin/env ruby
# frozen_string_literal: true

# Seed generator for `campaigns/rubygems_tar.rb` (`:ruby_afl`).
#
# Writes curated 2-byte-header-prefixed tar & gzipped-tar seeds covering:
#   - simple files, directories, symlinks, hardlinks
#   - ustar prefix (>100 char paths) and PAX extended headers (`x`)
#   - GNU LongLink (`L`), empty/zero-block tar, truncated headers
#   - path traversal probes (`../evil`, `/etc/passwd`, `a/../../b`)
#   - gzipped tar archives (mode 2, hitting `ext/zlib` + `TarReader`)

require "digest"
require "fileutils"
require "stringio"
require "zlib"
require "rubygems/package"

out_dir = ARGV[0] || abort("usage: gen_seeds.rb OUT_DIR [MAX_INPUT_SIZE]")
max_size = Integer(ARGV[1] || "4096")
FileUtils.mkdir_p(out_dir)

seen = {}
count = 0

write_seed = lambda do |hdr0, hdr1, body|
  raw = [hdr0, hdr1].pack("CC") + body.b
  return if raw.bytesize > max_size

  digest = Digest::SHA256.hexdigest(raw)[0, 12]
  return if seen[digest]

  seen[digest] = true
  File.binwrite(File.join(out_dir, "seed_#{digest}.tar"), raw)
  count += 1
end

build_tar = lambda do |&blk|
  io = StringIO.new("".b)
  Gem::Package::TarWriter.new(io) { |tar| blk.call(tar) }
  io.string
end

gzip_bytes = lambda do |data|
  io = StringIO.new("".b)
  gz = Zlib::GzipWriter.new(io)
  gz.write(data)
  gz.close
  io.string
end

# 1. Simple file + directory + symlink
tar_basic = build_tar.call do |t|
  t.mkdir("dir", 0o755)
  t.add_file_simple("dir/hello.txt", 0o644, 5) { |f| f.write("world") }
  t.add_symlink("dir/link.txt", "hello.txt", 0o777)
end
write_seed.call(0x00, 0x00, tar_basic)
write_seed.call(0x03, 0x00, tar_basic)
write_seed.call(0x02, 0x00, gzip_bytes.call(tar_basic))

# 2. Long path (>100 chars -> ustar prefix splitting)
tar_long = build_tar.call do |t|
  long_dir = "a" * 60 + "/" + "b" * 60
  t.add_file_simple("#{long_dir}/file.txt", 0o644, 4) { |f| f.write("data") }
end
write_seed.call(0x00, 0x00, tar_long)
write_seed.call(0x03, 0x00, tar_long)
write_seed.call(0x05, 0x00, tar_long[0, 512]) # Mode 1 + roundtrip header check

# 3. Single raw 512-byte ustar header (mode 1)
hdr = Gem::Package::TarHeader.new(
  name: "test.rb",
  mode: 0o644,
  size: 0,
  prefix: "lib",
  typeflag: "0"
)
write_seed.call(0x01, 0x00, hdr.to_s)
write_seed.call(0x05, 0x00, hdr.to_s)

# 4. PAX extended header (`x`) + file entry
pax_body = "20 path=pax/file.txt\n".b
pax_hdr = Gem::Package::TarHeader.new(name: "PaxHeader/file", prefix: "", mode: 0o644, size: pax_body.bytesize, typeflag: "x")
pax_pad = ("\x00".b * ((512 - (pax_body.bytesize % 512)) % 512))
file_hdr = Gem::Package::TarHeader.new(name: "ignored.txt", prefix: "", mode: 0o644, size: 3, typeflag: "0")
tar_pax = pax_hdr.to_s + pax_body + pax_pad + file_hdr.to_s + "abc".b + ("\x00".b * 509) + ("\x00".b * 1024)
write_seed.call(0x00, 0x00, tar_pax)
write_seed.call(0x03, 0x00, tar_pax)
write_seed.call(0x02, 0x00, gzip_bytes.call(tar_pax))

# 5. GNU LongLink (`L`) + path-traversal probe
ll_body = "../escaped/evil.txt\x00".b
ll_hdr = Gem::Package::TarHeader.new(name: "././@LongLink", prefix: "", mode: 0o644, size: ll_body.bytesize, typeflag: "L")
ll_pad = ("\x00".b * ((512 - (ll_body.bytesize % 512)) % 512))
tar_ll = ll_hdr.to_s + ll_body + ll_pad + file_hdr.to_s + "xyz".b + ("\x00".b * 509) + ("\x00".b * 1024)
write_seed.call(0x03, 0x00, tar_ll)
write_seed.call(0x02, 0x00, gzip_bytes.call(tar_ll))

# 6. Direct traversal header probes + empty/truncated
["../evil.txt", "/etc/passwd", "a/../../b", "foo\x00bar"].each do |bad|
  bh = Gem::Package::TarHeader.new(name: bad, prefix: "", mode: 0o644, size: 0, typeflag: "0")
  write_seed.call(0x03, 0x00, bh.to_s + ("\x00".b * 1024))
end
write_seed.call(0x00, 0x00, "\x00".b * 1024)
write_seed.call(0x01, 0x00, "\x00".b * 256)

puts "gen_seeds.rb: wrote #{count} Tar seeds into #{out_dir}"
