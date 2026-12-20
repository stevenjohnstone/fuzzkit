# frozen_string_literal: true

# Structure-Aware Bytecode ZIP Archive Generator (`ZipGen`).
#
# Deterministically decodes compact AFL++ bytecode into length- and CRC32-accurate
# ZIP archives (0..5 entries) targeting:
#   - Zip Slip / symlink extraction (`../canary.txt`, `..\\canary.txt`, symlinks,
#     `link/pwn`, duplicate filenames, NUL bytes, absolute paths)
#   - Compression & encryption (Stored 0, Deflated 8, AES 99 + 0x9901 extra field,
#     ZipCrypto flag bit 0, data descriptor bit 3, UTF-8 flag bit 11)
#   - Extra fields (ZIP64 0x0001, AES 0x9901, NTFS 0x000a, UT 0x5455, Ux 0x5855,
#     ux 0x7875, Unicode Path 0x7075)
#   - Archive smuggling & parser differentials (LFH vs CD filename/size/CRC/method
#     mismatch, spoofed smaller uncompressed size, garbage preamble, fake EOCD in
#     comment, duplicate entries)
#
# Exposes `.generate(raw)` for `bytecode_bridge.rb` and
# `harnesses/rubyzip_gen/harness.rb`.

require "zlib"

module ZipGen
  MAX_ENTRIES = 5
  MAX_OUT_BYTES = 3800

  NAMES = [
    "a.txt", "b.txt", "dir/", "dir/file.txt", "./a.txt", "sub/../a.txt",
    "../canary.txt", "a/../../canary.txt", "..\\canary.txt",
    "/tmp/rz_pwn", "link", "link/pwn", "link/canary.txt",
    "dup.txt", "dup.txt", "a\x00.txt", "café.txt", "日本語.txt",
    "A", "a/b/c/d.txt", ""
  ].map(&:b).freeze

  PAYLOADS = [
    "".b,
    "hello".b,
    "world".b,
    "PWNED".b,
    "../canary.txt".b,
    "..".b,
    "A".b * 64,
    "\x00".b * 256,
    "0123456789abcdef".b * 8
  ].freeze

  class VM
    def initialize(bytes)
      @bytes = bytes
      @len = bytes.bytesize
      @pos = 0
    end

    def next_byte
      return 0 if @pos >= @len

      b = @bytes.getbyte(@pos)
      @pos += 1
      b
    end

    def pick(arr)
      arr[next_byte % arr.length]
    end

    def deflate_raw(data)
      z = Zlib::Deflate.new(Zlib::DEFAULT_COMPRESSION, -Zlib::MAX_WBITS)
      out = z.deflate(data, Zlib::FINISH)
      z.close
      out.b
    end

    def build_extra(kind, uncomp_sz, comp_sz, offset)
      case kind % 8
      when 0
        "".b
      when 1
        # ZIP64 extra field (0x0001)
        body = [uncomp_sz, comp_sz, offset].pack("Q<Q<Q<")
        [0x0001, body.bytesize].pack("vv") + body
      when 2
        # AES extra field (0x9901): ver(2), vendor("AE"), strength(1=128,3=256), method(0/8)
        strength = (next_byte & 1) == 1 ? 3 : 1
        ver = (next_byte & 1) == 1 ? 2 : 1
        inner_meth = (next_byte & 1) == 1 ? 8 : 0
        body = [ver, "AE", strength, inner_meth].pack("va2Cv")
        [0x9901, body.bytesize].pack("vv") + body
      when 3
        # UniversalTime (0x5455): flags(1) + mtime(4)
        body = [1, 1_700_000_000].pack("CV")
        [0x5455, body.bytesize].pack("vv") + body
      when 4
        # New Unix (0x7875): ver=1, uid_len=4, uid=1000, gid_len=4, gid=1000
        body = [1, 4, 1000, 4, 1000].pack("CCVCV")
        [0x7875, body.bytesize].pack("vv") + body
      when 5
        # Old Unix (0x5855): atime(4), mtime(4), uid(2), gid(2)
        body = [1_700_000_000, 1_700_000_000, 1000, 1000].pack("VVvv")
        [0x5855, body.bytesize].pack("vv") + body
      when 6
        # NTFS (0x000a): reserved(4), tag1(2), size1(2), mtime/atime/ctime(24)
        t = 133_400_000_000_000_000
        body = [0, 1, 24, t, t, t].pack("VvvQ<Q<Q<")
        [0x000a, body.bytesize].pack("vv") + body
      else
        # Malformed/truncated extra field
        id = [0x0001, 0x9901, 0x5455, 0x7875, 0x7075, 0x000a][next_byte % 6]
        body = ("\x01".b * (next_byte % 6))
        [id, body.bytesize].pack("vv") + body
      end
    end

    def run
      buf = +"".b
      # Optional garbage preamble before first LFH
      if (next_byte % 8) == 0
        buf << ("JUNK".b * (1 + (next_byte % 4)))
      end

      cd = +"".b
      n_entries = next_byte % (MAX_ENTRIES + 1)

      n_entries.times do
        break if buf.bytesize >= MAX_OUT_BYTES

        lfh_name = pick(NAMES)
        cd_name = (next_byte % 6) == 0 ? pick(NAMES) : lfh_name
        data = pick(PAYLOADS)

        mode_bits = next_byte
        is_symlink = (mode_bits & 0x07) == 5 && !lfh_name.end_with?("/")
        is_dir = lfh_name.end_with?("/")
        data = "".b if is_dir
        data = pick(["..".b, "../canary.txt".b, "/tmp".b]) if is_symlink

        meth_sel = next_byte % 5
        method = case meth_sel
                 when 0, 1 then 0
                 when 2, 3 then 8
                 else 99 # AES
                 end
        flags = 0
        flags |= 0x0800 if (next_byte & 1) == 1 # UTF-8
        use_dd = (next_byte % 5) == 0 && method != 99
        flags |= 0x0008 if use_dd
        flags |= 0x0001 if method == 99 || (next_byte % 7) == 0 # encrypted bit

        crc = Zlib.crc32(data)
        comp = if method == 8
                 deflate_raw(data)
               elsif method == 99
                 # Fake salt(16) + pw_verify(2) + ciphertext + auth_code(10)
                 ("\x11".b * 18) + data + ("\x22".b * 10)
               else
                 data
               end

        off = buf.bytesize
        lfh_extra = method == 99 ? build_extra(2, data.bytesize, comp.bytesize, off) : build_extra(next_byte, data.bytesize, comp.bytesize, off)
        cd_extra = (next_byte % 4) == 0 ? build_extra(next_byte, data.bytesize, comp.bytesize, off) : lfh_extra

        # Optional spoofed smaller uncompressed size (zip-bomb / size-validation probe)
        adv_size = data.bytesize
        if (next_byte % 6) == 0 && adv_size > 2
          adv_size = 1 + (next_byte % (adv_size - 1))
        end

        lfh_crc = use_dd ? 0 : crc
        lfh_csz = use_dd ? 0 : comp.bytesize
        lfh_usz = use_dd ? 0 : adv_size

        # Optional LFH vs CD compression method mismatch
        cd_method = (next_byte % 10) == 0 ? 0 : method

        # Unix external attributes: symlink (0120777), dir (0040755), file (0100644)
        ext_attr = if is_symlink
                     0o120777 << 16
                   elsif is_dir
                     (0o040755 << 16) | 0x10
                   else
                     0o100644 << 16
                   end
        ver_made = (3 << 8) | 20 # UNIX | 2.0

        buf << [
          "PK\x03\x04", 20, flags, method, 0, 0x5421,
          lfh_crc, lfh_csz, lfh_usz, lfh_name.bytesize, lfh_extra.bytesize
        ].pack("a4vvvvvVVVvv")
        buf << lfh_name << lfh_extra << comp
        if use_dd
          buf << ["PK\x07\x08", crc, comp.bytesize, adv_size].pack("a4VVV")
        end

        cd << [
          "PK\x01\x02", ver_made, 20, flags, cd_method, 0, 0x5421,
          crc, comp.bytesize, adv_size, cd_name.bytesize, cd_extra.bytesize,
          0, 0, 0, ext_attr, off
        ].pack("a4vvvvvvVVVvvvvvVV")
        cd << cd_name << cd_extra
      end

      cd_off = buf.bytesize
      buf << cd

      comment = case next_byte % 6
                when 0 then "".b
                when 1 then "ok".b
                when 2 then "PK\x05\x06".b + ("\x00".b * 18) # fake EOCD in comment
                else ("c".b * (next_byte % 8))
                end

      eocd_count = n_entries
      buf << [
        "PK\x05\x06", 0, 0, eocd_count, eocd_count, cd.bytesize, cd_off, comment.bytesize
      ].pack("a4vvvvVVv")
      buf << comment
      buf
    end
  end

  module_function

  def generate(raw)
    VM.new(raw.to_s.b).run
  end
end
