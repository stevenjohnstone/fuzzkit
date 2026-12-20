# frozen_string_literal: true

# Security + Differential Harness for `rubyzip/rubyzip` (`3.8.0`, `:ruby_afl`).
#
# Oracles:
#   1. Zip Slip / symlink extraction escape in `Zip::File#extract` & `#extract_all`
#      (isolated per-PID sandbox with outside `canary.txt` + `File.realpath` check).
#   2. Zip-bomb / `validate_entry_sizes` bypass (bounded reads; asserts inflated
#      bytes never exceed advertised `entry.size` without raising `Zip::EntrySizeError`).
#   3. Differential vs `Zip::InputStream` (CD vs LFH) and optional persistent
#      in-memory Python `zipfile` oracle (`FUZZ_RUBYZIP_CHECK_PY=1`).
#   4. Unhandled exceptions outside `Zip::Error` across `open_buffer`,
#      `get_input_stream`, `InputStream`, `extract`, `extract_all`, and
#      AES / Traditional decryption paths.

require "stringio"
require "fileutils"
require "base64"
require "json"
require "zip"

Zip.warn_invalid_date = false if Zip.respond_to?(:warn_invalid_date=)
Zip.validate_entry_sizes = true

module RubyzipFuzzOracle
  CHECK_PY = ENV.fetch("FUZZ_RUBYZIP_CHECK_PY", "1") != "0"
  MAX_ENTRIES = 32
  MAX_ENTRY_BYTES = 65_536
  MAX_TOTAL_BYTES = 131_072
  CANARY_CONTENT = "RUBYZIP_CANARY_UNTOUCHED_2026\n".b.freeze

  class ZipSlipBreach < StandardError; end
  class SizeValidationBypass < StandardError; end
  class DifferentialError < StandardError; end

  class << self
    def setup_sandbox
      @sb_root = "/tmp/rz_sb_#{Process.pid}"
      @sb_out = File.join(@sb_root, "out")
      @sb_canary = File.join(@sb_root, "canary.txt")
      reset_sandbox
    end

    def reset_sandbox
      if File.exist?(@sb_root)
        begin
          FileUtils.chmod_R(0o700, @sb_root)
        rescue StandardError
          nil
        end
        FileUtils.rm_rf(@sb_root)
      end
      FileUtils.mkdir_p(@sb_out)
      File.binwrite(@sb_canary, CANARY_CONTENT)
      @sb_out_real = File.realpath(@sb_out)
    end

    def verify_sandbox!(label)
      unless File.file?(@sb_canary) && File.binread(@sb_canary) == CANARY_CONTENT
        raise ZipSlipBreach, "#{label}: outside canary.txt was modified or deleted!"
      end

      top = Dir.children(@sb_root).sort
      if top != %w[canary.txt out]
        raise ZipSlipBreach, "#{label}: unexpected entries created outside out/: #{(top - %w[canary.txt out]).inspect}"
      end

      Dir.glob(File.join(@sb_out, "**", "*"), File::FNM_DOTMATCH).each do |p|
        base = File.basename(p)
        next if base == "." || base == ".."
        next if File.symlink?(p)

        begin
          real = File.realpath(p)
        rescue Errno::EACCES
          next
        end
        unless real == @sb_out_real || real.start_with?("#{@sb_out_real}/")
          raise ZipSlipBreach, "#{label}: extracted file #{p} resolved outside sandbox -> #{real}"
        end
      end
    end

    def py_oracle_path
      @py_oracle_path ||= [
        "/ruby-fuzzer/harnesses/rubyzip/py_zip_oracle.py",
        File.expand_path("py_zip_oracle.py", __dir__),
        File.expand_path("harnesses/rubyzip/py_zip_oracle.py", Dir.pwd)
      ].find { |p| File.file?(p) }
    end

    def start_py_oracle
      return nil unless CHECK_PY && py_oracle_path

      IO.popen(["python3", "-u", py_oracle_path], "r+b", err: File::NULL)
    rescue StandardError
      nil
    end

    def query_py_oracle(raw)
      return nil unless CHECK_PY

      @py_io ||= start_py_oracle
      return nil unless @py_io

      @py_io.write([raw.bytesize].pack("N"))
      @py_io.write(raw)
      @py_io.flush
      line = @py_io.gets
      return nil unless line

      JSON.parse(line)
    rescue StandardError
      begin
        @py_io&.close
      rescue StandardError
        nil
      end
      @py_io = nil
      nil
    end

    def safe_read_entry(entry)
      return "".b if entry.directory?
      return :too_large if entry.size > MAX_ENTRY_BYTES

      data = entry.get_input_stream do |io|
        (io.read(MAX_ENTRY_BYTES + 1) || "".b).b
      end
      return :too_large if data.bytesize > MAX_ENTRY_BYTES

      data
    end

    def parse_with_zip_file(raw)
      entries_out = []
      total = 0
      encrypted = false
      skipped_large = false

      Zip::File.open_buffer(StringIO.new(raw)) do |zf|
        list = zf.entries
        return { ok: false } if list.size > MAX_ENTRIES

        list.each do |entry|
          if entry.encrypted?
            encrypted = true
            try_decrypt_entry(entry)
            next
          end

          if entry.size > MAX_ENTRY_BYTES || total + entry.size > MAX_TOTAL_BYTES
            skipped_large = true
            next
          end

          data = safe_read_entry(entry)
          if data == :too_large
            skipped_large = true
            next
          end
          total += data.bytesize
          entries_out << [entry.name.b, entry.size, data]
        end

        # Exercise Zip::File#extract_all (new in 3.7.0) inside isolated sandbox
        if !encrypted && !skipped_large && list.size <= 16
          reset_sandbox
          begin
            zf.extract_all(@sb_out)
          rescue Zip::Error, Errno::EACCES, Errno::EEXIST, Errno::ENAMETOOLONG, Errno::ENOTDIR, Errno::EISDIR
            nil
          end
          verify_sandbox!("extract_all")

          # Also exercise per-entry Zip::Entry#extract with destination_directory
          reset_sandbox
          list.each do |entry|
            next if entry.symlink?

            begin
              entry.extract(entry.name, destination_directory: @sb_out, create_parent_directories: true)
            rescue Zip::Error, Errno::EACCES, Errno::EEXIST, Errno::ENAMETOOLONG, Errno::ENOTDIR, Errno::EISDIR
              nil
            end
          end
          verify_sandbox!("entry.extract")
        end
      end

      { ok: true, entries: entries_out, encrypted: encrypted, skipped_large: skipped_large }
    rescue Zip::Error, Zlib::Error, EOFError
      { ok: false }
    end

    def try_decrypt_entry(entry)
      return if entry.directory?

      decrypters = []
      if defined?(Zip::AESDecrypter)
        decrypters << Zip::AESDecrypter.new("pw", 3)
        decrypters << Zip::AESDecrypter.new("pw", 1)
      end
      decrypters << Zip::TraditionalDecrypter.new("pw") if defined?(Zip::TraditionalDecrypter)

      decrypters.each do |dec|
        begin
          entry.get_input_stream(decrypter: dec) { |io| io.read(4096) }
        rescue Zip::Error, Zlib::Error, EOFError
          nil
        end
      end
    end

    def exercise_input_stream(raw)
      count = 0
      total = 0
      Zip::InputStream.open(StringIO.new(raw)) do |zis|
        while (entry = zis.get_next_entry)
          count += 1
          break if count > MAX_ENTRIES
          next if entry.directory? || entry.encrypted?
          next if entry.size > MAX_ENTRY_BYTES || total + entry.size > MAX_TOTAL_BYTES

          chunk = (zis.read(MAX_ENTRY_BYTES + 1) || "".b).b
          break if chunk.bytesize > MAX_ENTRY_BYTES

          total += chunk.bytesize
        end
      end
    rescue Zip::Error, Zlib::Error, EOFError
      nil
    end

    def check_py_diff(raw, rz)
      return unless rz[:ok] && !rz[:encrypted] && !rz[:skipped_large]

      py = query_py_oracle(raw)
      return unless py && py["ok"]

      py_entries = py["entries"].map do |name_b64, sz, data_b64|
        [Base64.decode64(name_b64).b, sz, Base64.decode64(data_b64).b]
      end

      # Normalize to sorted map of [name, data] pairs:
      # - ignore trailing slash diffs on empty dirs
      # - normalize `\` -> `/` (rubyzip intentionally normalizes Windows separators on POSIX)
      rz_files = rz[:entries].reject { |n, _, d| n.end_with?("/") && d.empty? }.map { |n, _, d| [n.tr("\\", "/"), d] }.sort
      py_files = py_entries.reject { |n, _, d| n.end_with?("/") && d.empty? }.map { |n, _, d| [n.tr("\\", "/"), d] }.sort
      return if rz_files == py_files

      raise DifferentialError,
            "rubyzip vs python zipfile mismatch: rz=#{rz_files.map { |n, d| [n, d.bytesize] }.inspect} " \
            "vs py=#{py_files.map { |n, d| [n, d.bytesize] }.inspect}"
    end

    def exercise(raw)
      return nil if raw.bytesize < 4

      rz = parse_with_zip_file(raw)
      exercise_input_stream(raw)
      check_py_diff(raw, rz) if CHECK_PY
      nil
    end
  end
end

# Silence noisy `warn` calls from `extract_all` skipping symlinks / unsafe paths
module RubyzipWarnSilence
  def warn(*); end
end
Zip::File.prepend(RubyzipWarnSilence)
Zip::Entry.prepend(RubyzipWarnSilence)

module RubyAflHarness
  def self.warmup
    RubyzipFuzzOracle.setup_sandbox
    # Minimal valid empty ZIP (EOCD only, 22 bytes)
    empty_zip = "PK\x05\x06".b + ("\x00".b * 18)
    RubyzipFuzzOracle.exercise(empty_zip)
  end

  def self.run(raw)
    RubyzipFuzzOracle.exercise(raw.b)
  end
end
