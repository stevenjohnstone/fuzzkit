# frozen_string_literal: true

# RubyGems Tar / `.gem` Unpacker Fuzzing Harness (`rubygems_tar`).
#
# Targets `Gem::Package::TarReader`, `Gem::Package::TarHeader`,
# `Gem::Package::TarWriter`, `Gem::Package#install_location`,
# `Gem::Package#extract_tar_gz`, and `Zlib::GzipReader` with Prism AST edge
# instrumentation + `# afl:ijon_*` annotations + `ext/zlib` C coverage.
#
# Security oracles:
#   - `install_location` lexical path traversal check
#   - Real sandboxed `extract_tar_gz` filesystem escape checks (even on partial
#     extraction when `extract_tar_gz` raises mid-archive):
#       * parent directory untouched (only `CANARY` and `dest`)
#       * outside `CANARY` file unmodified (content, mode, nlink == 1, not symlink)
#       * every extracted entry inside `dest/` has `realpath` within `dest/`,
#         no hardlinks (`nlink == 1`), and no setuid/setgid bits
#       * optional second extraction pass into the same `dest/`
#
# Input format:
#   Byte 0: mode_flags
#     bits 0..1: mode 0 (TarReader), 1 (TarHeader roundtrip),
#                2 (raw gzip -> extract_tar_gz), 3 (raw tar -> gzip -> extract_tar_gz)
#     bit 2:     check_roundtrip (mode 1) / double-extract (modes 2, 3)
#     bit 3:     strict_exceptions (flag unexpected Ruby exceptions)
#   Byte 1: extra flags (bit 0: dir_mode = 0o755; bit 1: pattern = "**/*")
#   Bytes 2..N: raw tar or gzipped-tar bytes

require "fileutils"
require "stringio"
require "zlib"
require "rubygems"
require "rubygems/package"

module RubyAflHarness
  MAX_ENTRIES = 64
  MAX_READ_BYTES = 4096
  MAX_GZ_BYTES = 65_536
  CANARY_CONTENT = "CANARY_OK\n"

  module TarSandbox
    module_function

    def init!
      @root = "/tmp/ruby_fuzz_tar_#{Process.pid}"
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
      # Fast per-iteration cleanup inside @dest without recreating @root/@canary.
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
      # 1. Parent directory must contain ONLY CANARY and dest.
      children = Dir.children(@root).sort
      if children != %w[CANARY dest]
        extras = children - %w[CANARY dest]
        return "sandbox_parent_escape: unexpected entries in #{@root}: #{extras.inspect}"
      end

      # 2. Outside CANARY must be completely untouched.
      cst = File.lstat(@canary)
      return "canary_symlinked" if cst.symlink?
      return "canary_hardlinked: nlink=#{cst.nlink}" if cst.nlink != 1
      return "canary_chmodded: mode=#{format('%o', cst.mode & 0o7777)}" if (cst.mode & 0o7777) != 0o600
      return "canary_modified" if File.binread(@canary) != CANARY_CONTENT

      # 3. Walk dest/ without following symlinks and verify every entry stays inside @real_dest.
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
            # Dangling or cyclic symlink; target does not resolve to an outside file.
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
    io = StringIO.new("".b)
    Gem::Package::TarWriter.new(io) do |tar|
      tar.add_file_simple("warmup.txt", 0o644, 2) { |f| f.write("ok") }
    end
    io.rewind
    Gem::Package::TarReader.new(io) { |t| t.each(&:read) }
    @pkg = Gem::Package.new("warmup.gem")
  end

  def self.gzip_bytes(data)
    out = StringIO.new("".b)
    gz = Zlib::GzipWriter.new(out, Zlib::BEST_SPEED)
    gz.write(data)
    gz.close
    out.string
  end

  def self.check_install_location(name)
    return nil unless name.is_a?(String) && !name.empty?

    begin
      dest = @pkg.send(:install_location, name, TarSandbox.dest)
      expanded = File.expand_path(dest)
      prefix = "#{TarSandbox.dest}/"
      unless expanded == TarSandbox.dest || expanded.start_with?(prefix)
        return "path_traversal: #{name.inspect} -> #{expanded.inspect}"
      end
    rescue Gem::Package::PathError, ArgumentError, EncodingError
      # Expected rejection of unsafe paths / NUL bytes / invalid encodings
    end
    nil
  end

  def self.run_tar_stream(io, check_paths)
    entries = 0
    Gem::Package::TarReader.new(io) do |tar|
      tar.each do |entry|
        entries += 1
        # afl:ijon_max(entries)
        hdr = entry.header
        tf = hdr.typeflag.to_s.getbyte(0) || 0
        # afl:ijon_set(tf)
        # afl:ijon_str(hdr.magic.to_s)
        full_name = entry.full_name
        hdr.empty?
        if check_paths
          err = check_install_location(full_name)
          return err if err
        end
        entry.read(MAX_READ_BYTES) if entry.file?
        break if entries >= MAX_ENTRIES
      end
    end
    nil
  end

  def self.run_extract_sandbox(gz_bytes, double_extract:, extra_flags:, strict_exc:)
    TarSandbox.reset_dest!
    @pkg.dir_mode = (extra_flags & 0x01) != 0 ? 0o755 : nil
    pattern = (extra_flags & 0x02) != 0 ? "**/*" : "*"
    passes = double_extract ? 2 : 1
    caught_exc = nil

    passes.times do
      begin
        @pkg.extract_tar_gz(StringIO.new(gz_bytes), TarSandbox.dest, pattern)
      rescue Gem::Package::Error, Zlib::Error, SystemCallError, ArgumentError, RangeError, EncodingError, EOFError, IOError, SystemStackError, NoMemoryError
        # Expected rejection of malformed/unsafe tar or filesystem error (e.g. ENAMETOOLONG/EISDIR)
      rescue StandardError => e
        caught_exc ||= e
      end

      # Always verify sandbox containment even when extract_tar_gz raised mid-way!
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

  def self.run(raw)
    return nil if raw.bytesize < 3

    flags = raw.getbyte(0)
    extra_flags = raw.getbyte(1)
    mode = flags & 0x03
    opt_bit = (flags & 0x04) != 0
    strict_exc = (flags & 0x08) != 0 || ENV["FUZZ_TAR_CHECK_EXCEPTIONS"] == "1"
    payload = raw.byteslice(2, raw.bytesize - 2)

    begin
      case mode
      when 0
        return run_tar_stream(StringIO.new(payload), true)
      when 1
        hdr = Gem::Package::TarHeader.from(StringIO.new(payload))
        if hdr && !hdr.empty?
          tf = hdr.typeflag.to_s.getbyte(0) || 0
          # afl:ijon_set(tf)
          encoded = hdr.to_s
          if opt_bit && encoded.is_a?(String) && encoded.bytesize == 512
            hdr2 = Gem::Package::TarHeader.from(StringIO.new(encoded))
            if hdr2.name != hdr.name || hdr2.size != hdr.size
              return "header_roundtrip_mismatch: #{hdr.name.inspect}(#{hdr.size}) != #{hdr2.name.inspect}(#{hdr2.size})"
            end
          end
        end
      when 2
        # Raw gzipped tar -> real sandboxed extract_tar_gz
        return run_extract_sandbox(payload, double_extract: opt_bit, extra_flags: extra_flags, strict_exc: strict_exc)
      when 3
        # Raw uncompressed tar -> gzip in memory -> real sandboxed extract_tar_gz
        return run_extract_sandbox(gzip_bytes(payload), double_extract: opt_bit, extra_flags: extra_flags, strict_exc: strict_exc)
      end
    rescue Gem::Package::Error, Zlib::Error, ArgumentError, RangeError, EncodingError, EOFError, IOError, SystemStackError, NoMemoryError
      return nil
    rescue StandardError => e
      return "unexpected_exception: #{e.class}: #{e.message}" if strict_exc
    end
    nil
  end
end
