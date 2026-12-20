# frozen_string_literal: true

# Structure-Aware Bytecode Tar Generator + Sandboxed Extractor Harness (`rubygems_tar_gen`).
#
# Interprets compact AFL++ bytecode (<= 512 bytes) to synthesize structurally
# valid multi-entry tar archives (real 512-byte ustar headers, valid octal
# checksums, PAX `x`/`g`, GNU `LongLink` `L`/`K`, USTAR `prefix`, symlinks,
# hardlinks, duplicate entries, and multi-hop symlink chains), then feeds them
# into `Gem::Package#extract_tar_gz` inside a real per-PID `/tmp` sandbox and
# checks strict filesystem containment invariants.
#
# Also exposes `RubyAflHarness.generate_tar(raw)` so `bridge_exporter.rb` can
# export newly discovered valid tar archives to the raw-byte fuzzing island.

require "fileutils"
require "stringio"
require "zlib"
require "rubygems"
require "rubygems/package"

module RubyAflHarness
  MAX_OPS = 14
  MAX_TAR_BYTES = 7168
  CANARY_CONTENT = "CANARY_OK\n"

  PATH_VOCAB = [
    "a", "b", "c", "sub", "sub/a", "sub/b", "a/b/c",
    "lib/foo.rb", "./a", "./sub/a", "a//b", "a/./b",
    "a/../b", "../CANARY", "../../CANARY", "sub/../../CANARY",
    "sub/../..", "/tmp/escaped", "//tmp/escaped", "CANARY",
    "a/..", ".", "..", "a/", "sub/", "a\x00b", "a\\..\\CANARY",
    "d1/d2/s", "d1/d2", "d1"
  ].freeze

  LINK_TARGETS = [
    "a", "b", "sub", "sub/a", ".", "..", "../..",
    "../CANARY", "../../CANARY", "../../../CANARY",
    "sub/..", "sub/../..", "sub/../../CANARY",
    "./sub", "./../CANARY", "/tmp", "/etc/passwd",
    "//tmp", "d1", "d1/d2", "d1/..", "a/b", "a/../../CANARY",
    "CANARY", "nonexistent", "a/..//..//CANARY"
  ].freeze

  PREFIX_VOCAB = [
    "", "sub", "a/b", ".", "..", "../..", "a/..",
    "/tmp", "sub/", "./sub", "d1/d2", "a//b"
  ].freeze

  MODES = [0o644, 0o755, 0o777, 0o600, 0o444, 0o000, 0o4755, 0o2755, 0o1777].freeze
  SEPS = ["/", "//", "/./", "/../", "\\", "/..//"].freeze
  WEIRD_TYPEFLAGS = ["0", "\0", "1", "2", "3", "4", "5", "6", "7", "g", "x", "L", "K", "A"].freeze

  module TarSandbox
    module_function

    def init!
      @root = "/tmp/ruby_fuzz_tar_gen_#{Process.pid}"
      @dest = File.join(@root, "dest")
      @canary = File.join(@root, "CANARY")
      reset_root!
      @real_dest = File.realpath(@dest)
      @real_dest_prefix = "#{@real_dest}/"
    end

    def dest
      @dest
    end

    def reset_root!
      FileUtils.rm_rf(@root)
      FileUtils.mkdir_p(@dest)
      File.binwrite(@canary, CANARY_CONTENT)
      File.chmod(0o600, @canary)
    end

    def reset_dest!
      return reset_root! unless File.directory?(@dest)

      clear_dir_entries(@dest)
    rescue SystemCallError
      reset_root!
    end

    def clear_dir_entries(dir)
      Dir.children(dir).each do |name|
        path = File.join(dir, name)
        st = File.lstat(path)
        if st.directory? && !st.symlink?
          File.chmod(0o700, path) if (st.mode & 0o700) != 0o700
          clear_dir_entries(path)
          Dir.rmdir(path)
        else
          File.unlink(path)
        end
      end
    end

    def verify_contained!
      children = Dir.children(@root).sort
      if children != %w[CANARY dest]
        extras = children - %w[CANARY dest]
        return "sandbox_parent_escape: unexpected entries in #{@root}: #{extras.inspect}"
      end

      cst = File.lstat(@canary)
      return "canary_symlinked" if cst.symlink?
      return "canary_hardlinked: nlink=#{cst.nlink}" if cst.nlink != 1
      return "canary_chmodded: mode=#{format('%o', cst.mode & 0o7777)}" if (cst.mode & 0o7777) != 0o600
      return "canary_modified" if File.binread(@canary) != CANARY_CONTENT

      walk_verify(@dest, 0)
    end

    def walk_verify(dir, depth)
      return "sandbox_excessive_depth: #{depth}" if depth > 64

      Dir.children(dir).each do |name|
        path = File.join(dir, name)
        st = File.lstat(path)
        if st.symlink?
          target = File.readlink(path)
          begin
            resolved = File.realpath(path)
            unless resolved == @real_dest || resolved.start_with?(@real_dest_prefix)
              return "symlink_escape: #{path} -> #{target.inspect} resolves to #{resolved.inspect}"
            end
          rescue Errno::ENOENT, Errno::ELOOP, Errno::ENOTDIR, Errno::EACCES
            # Dangling or cyclic symlink; does not resolve outside dest.
          end
        elsif st.directory?
          File.chmod(0o700, path) if (st.mode & 0o700) != 0o700
          resolved = File.realpath(path)
          unless resolved == @real_dest || resolved.start_with?(@real_dest_prefix)
            return "dir_escape: #{path} resolves to #{resolved.inspect}"
          end
          err = walk_verify(path, depth + 1)
          return err if err
        else
          resolved = File.realpath(path)
          unless resolved == @real_dest || resolved.start_with?(@real_dest_prefix)
            return "file_escape: #{path} resolves to #{resolved.inspect}"
          end
          return "hardlink_escape: #{path} nlink=#{st.nlink}" if st.nlink > 1
          return "setid_bit_preserved: #{path} mode=#{format('%o', st.mode & 0o7777)}" if (st.mode & 0o6000) != 0
        end
      end
      nil
    end
  end

  def self.warmup
    TarSandbox.init!
    @pkg = Gem::Package.new("warmup.gem")
    # Warm up TarReader + Zlib
    gz = gzip_bytes(build_tar_entry("warmup.txt", "0", 0o644, "ok") + ("\0".b * 1024))
    @pkg.extract_tar_gz(StringIO.new(gz), TarSandbox.dest)
    TarSandbox.reset_dest!
  end

  def self.gzip_bytes(data)
    out = StringIO.new("".b)
    gz = Zlib::GzipWriter.new(out, Zlib::BEST_SPEED)
    gz.write(data)
    gz.close
    out.string
  end

  def self.build_tar_entry(name, typeflag, mode, data = "".b, linkname: "".b, prefix: "".b)
    n = name.b[0, 100].ljust(100, "\0".b)
    m = format("%07o\0", mode & 0o7777).b
    uid = "0000000\0".b
    gid = "0000000\0".b
    body = data.b
    sz = format("%011o\0", body.bytesize).b
    mtime = "00000000000\0".b
    chksum_blank = "        ".b
    tf = typeflag.b[0, 1].ljust(1, "0".b)
    ln = linkname.b[0, 100].ljust(100, "\0".b)
    magic = "ustar\0".b
    ver = "00".b
    uname = "root".b.ljust(32, "\0".b)
    gname = "root".b.ljust(32, "\0".b)
    devmaj = "0000000\0".b
    devmin = "0000000\0".b
    pfx = prefix.b[0, 155].ljust(155, "\0".b)
    pad = "\0".b * 12

    hdr = n + m + uid + gid + sz + mtime + chksum_blank + tf + ln + magic + ver + uname + gname + devmaj + devmin + pfx + pad
    sum = 0
    hdr.each_byte { |b| sum += b }
    hdr[148, 8] = format("%06o\0 ", sum).b

    rem = body.bytesize % 512
    body_padded = rem == 0 ? body : body + ("\0".b * (512 - rem))
    hdr + body_padded
  end

  def self.pax_record(key, val)
    rest = " #{key}=#{val}\n".b
    len = rest.bytesize + 1
    len = rest.bytesize + len.to_s.bytesize while (rest.bytesize + len.to_s.bytesize) != len
    "#{len}#{rest}".b
  end

  # Synthesize a valid multi-entry tar byte stream from compact bytecode.
  # Returns [tar_bytes, run_flags].
  def self.generate_tar(raw)
    return ["".b, 0] if raw.bytesize < 3

    run_flags = raw.getbyte(0)
    out = "".b
    seen_names = []
    pos = 2
    ops = 0

    while pos + 2 < raw.bytesize && ops < MAX_OPS && out.bytesize < MAX_TAR_BYTES - 1536
      op = raw.getbyte(pos) & 0x0f
      a = raw.getbyte(pos + 1)
      b = raw.getbyte(pos + 2)
      pos += 3
      ops += 1

      name = PATH_VOCAB[a % PATH_VOCAB.size]
      link = LINK_TARGETS[b % LINK_TARGETS.size]
      mode = MODES[(a ^ b) % MODES.size]

      chunk = case op
              when 0
                # Regular file
                seen_names << name
                build_tar_entry(name, "0", mode, (b & 1) == 0 ? "PWN\n".b : "".b)
              when 1
                # Directory
                seen_names << name
                build_tar_entry(name, "5", mode)
              when 2
                # Symlink
                seen_names << name
                build_tar_entry(name, "2", mode, "".b, linkname: link)
              when 3
                # Hardlink
                seen_names << name
                build_tar_entry(name, "1", mode, "".b, linkname: link)
              when 4
                # USTAR prefix + name split
                pfx = PREFIX_VOCAB[b % PREFIX_VOCAB.size]
                seen_names << (pfx.empty? ? name : "#{pfx}/#{name}")
                build_tar_entry(name, (a & 0x80) == 0 ? "0" : "2", mode, "P\n".b, linkname: link, prefix: pfx)
              when 5
                # GNU LongLink ('L') path + file or symlink
                long_path = (b & 1) == 0 ? "#{name}/#{'x' * 110}/#{link}" : "#{name}\0"
                seen_names << name
                build_tar_entry("././@LongLink", "L", 0o644, "#{long_path}\0".b) +
                  build_tar_entry("short", (b & 2) == 0 ? "0" : "2", mode, "L\n".b, linkname: link)
              when 6
                # GNU LongLink ('K') linkname + symlink
                seen_names << name
                build_tar_entry("././@LongLink", "K", 0o644, "#{link}\0".b) +
                  build_tar_entry(name, "2", mode, "".b, linkname: "short")
              when 7
                # PAX extended header ('x') with path and/or linkpath
                pax = "".b
                pax << pax_record("path", name) if (b & 1) == 0
                pax << pax_record("linkpath", link) if (b & 2) == 0
                pax << pax_record("path", link) if (b & 4) != 0
                pax << pax_record("SCHILY.xattr.user.k", "v") if (b & 8) != 0
                seen_names << name
                build_tar_entry("PaxHeaders/#{ops}", "x", 0o644, pax) +
                  build_tar_entry("pax_fallback", (b & 2) == 0 ? "2" : "0", mode, "X\n".b, linkname: "fallback")
              when 8
                # PAX global header ('g')
                pax = pax_record("path", name) + pax_record("linkpath", link)
                build_tar_entry("GlobalPax/#{ops}", "g", 0o644, pax)
              when 9
                # Multi-hop symlink chain: create dir/link then target through it
                base_dir = seen_names.empty? ? "d1" : seen_names[a % seen_names.size]
                hop = "#{base_dir}/s#{ops}"
                seen_names << hop
                build_tar_entry(base_dir, (b & 1) == 0 ? "5" : "2", 0o755, "".b, linkname: link) +
                  build_tar_entry(hop, (b & 2) == 0 ? "2" : "0", 0o644, "H\n".b, linkname: link)
              when 10
                # Duplicate-name entry (reuses earlier name with new typeflag)
                dup_name = seen_names.empty? ? name : seen_names[a % seen_names.size]
                tf = %w[0 2 5 1][b & 3]
                build_tar_entry(dup_name, tf, mode, tf == "0" ? "DUP\n".b : "".b, linkname: link)
              when 11
                # Joined path segments with tricky separators
                seg2 = PATH_VOCAB[b % PATH_VOCAB.size]
                sep = SEPS[(a + b) % SEPS.size]
                joined = "#{name}#{sep}#{seg2}"
                seen_names << joined
                build_tar_entry(joined, (a & 1) == 0 ? "0" : "2", mode, "J\n".b, linkname: link)
              else
                # Weird typeflag
                tf = WEIRD_TYPEFLAGS[b % WEIRD_TYPEFLAGS.size]
                build_tar_entry(name, tf, mode, tf == "0" ? "W\n".b : "".b, linkname: link)
              end

      break if out.bytesize + chunk.bytesize > MAX_TAR_BYTES - 1024

      out << chunk
    end

    # Append standard 1024-byte EOF marker unless bit 3 omits it
    out << ("\0".b * 1024) if (run_flags & 0x08) == 0
    [out, run_flags]
  end

  def self.run(raw)
    tar_bytes, run_flags = generate_tar(raw)
    return nil if tar_bytes.empty?

    # afl:ijon_max(tar_bytes.bytesize)
    gz_bytes = gzip_bytes(tar_bytes)
    TarSandbox.reset_dest!
    @pkg.dir_mode = (run_flags & 0x01) != 0 ? 0o755 : nil
    pattern = (run_flags & 0x02) != 0 ? "**/*" : "*"
    passes = (run_flags & 0x04) != 0 ? 2 : 1
    strict_exc = ENV["FUZZ_TAR_CHECK_EXCEPTIONS"] == "1"
    caught_exc = nil

    passes.times do
      begin
        @pkg.extract_tar_gz(StringIO.new(gz_bytes), TarSandbox.dest, pattern)
      rescue Gem::Package::Error, Zlib::Error, SystemCallError, ArgumentError, RangeError, EncodingError, EOFError, IOError, SystemStackError, NoMemoryError
        # Expected rejection of unsafe/malformed tar or OS path error
      rescue StandardError => e
        caught_exc ||= e
      end

      escape = TarSandbox.verify_contained!
      if escape
        TarSandbox.reset_root!
        return escape
      end
    end

    TarSandbox.reset_dest!
    return "unexpected_exception: #{caught_exc.class}: #{caught_exc.message}" if strict_exc && caught_exc

    nil
  end
end
