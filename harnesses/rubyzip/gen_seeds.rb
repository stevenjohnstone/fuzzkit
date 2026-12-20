# frozen_string_literal: true

# Seed generator for raw `rubyzip` fuzzing (`harnesses/rubyzip`).

require "fileutils"
require "zlib"

out_dir = ARGV[0] || "corpus-rubyzip-raw"
FileUtils.mkdir_p(out_dir)

make_zip = ->(entries, comment: "".b) do
  buf = +"".b
  cd = +"".b
  entries.each do |name, data, method|
    nb = name.b
    db = data.b
    crc = Zlib.crc32(db)
    comp = if method == 8
             z = Zlib::Deflate.new(Zlib::DEFAULT_COMPRESSION, -Zlib::MAX_WBITS)
             out = z.deflate(db, Zlib::FINISH)
             z.close
             out.b
           else
             db
           end
    off = buf.bytesize
    buf << ["PK\x03\x04", 20, 0, method, 0, 0x5421, crc, comp.bytesize, db.bytesize, nb.bytesize, 0].pack("a4vvvvvVVVvv")
    buf << nb << comp
    cd << ["PK\x01\x02", 20, 20, 0, method, 0, 0x5421, crc, comp.bytesize, db.bytesize, nb.bytesize, 0, 0, 0, 0, 0, off].pack("a4vvvvvvVVVvvvvvVV")
    cd << nb
  end
  cd_off = buf.bytesize
  buf << cd
  cb = comment.b
  buf << ["PK\x05\x06", 0, 0, entries.size, entries.size, cd.bytesize, cd_off, cb.bytesize].pack("a4vvvvVVv")
  buf << cb
  buf
end

seeds = [
  make_zip.call([]),
  make_zip.call([["hello.txt", "hello world\n", 0]]),
  make_zip.call([["hello.txt", "hello world\n" * 10, 8]]),
  make_zip.call([["dir/", "", 0], ["dir/a.txt", "aaa", 8], ["dir/b.txt", "bbb", 0]]),
  make_zip.call([["a.txt", "one", 0]], comment: "zip comment"),
  make_zip.call([["empty.txt", "", 0]])
]

seeds.each_with_index do |raw, i|
  File.binwrite(File.join(out_dir, format("seed_%02d.zip", i)), raw)
end

puts "Generated #{seeds.size} raw ZIP seeds in #{out_dir}"
