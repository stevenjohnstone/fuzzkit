# frozen_string_literal: true

# mikel/mail Fuzzing Harness (`:ruby_afl`).
#
# Targets `mikel/mail` (RFC 5322 / MIME / RFC 2045-2047 / RFC 2231 parsers)
# with Prism AST edge instrumentation, CmpLog, IJON, unhandled-exception oracle,
# ReDoS time budget, and optional persistent Python `email.parser` differential
# oracle (`FUZZ_MAIL_CHECK_PY_DIFF=1`) for address spoofing & MIME part diffs.
#
# Input format:
#   Byte 0: flags
#     - bit 0: 1 = also exercise `mail.encoded` serialization
#   Bytes 1..N: raw RFC 5322 / MIME email bytes

require "date"
require "digest"
require "stringio"
require "strscan"
require "mail"

module RubyAflHarness
  PY_ORACLE_PATH = [
    ENV["FUZZ_MAIL_PY_ORACLE"],
    File.expand_path("py_oracle.py", __dir__),
    "/ruby-fuzzer/harnesses/mail/py_oracle.py"
  ].compact.find { |p| File.file?(p) } || "/ruby-fuzzer/harnesses/mail/py_oracle.py"

  def self.warmup
    @max_ms = ENV.fetch("FUZZ_MAIL_MAX_MS", "250").to_f
    @check_py_diff = ENV.fetch("FUZZ_MAIL_CHECK_PY_DIFF", "0") != "0"
    @py_io = nil
    @py_pid = nil

    sample = "From: a@example.com\r\nTo: b@example.com\r\nSubject: Hi\r\n\r\nHello\r\n"
    m = Mail.new(sample)
    m.from
    m.to
    m.subject
    m.body.decoded
    m.encoded
  end

  def self.ensure_py_oracle
    return @py_io if @py_io && !@py_io.closed? && @py_pid == Process.pid

    @py_io = IO.popen(["python3", "-u", PY_ORACLE_PATH], "r+b")
    @py_io.sync = true
    @py_pid = Process.pid
    @py_io
  rescue StandardError
    @py_io = nil
    nil
  end

  def self.query_py_oracle(raw_bytes)
    io = ensure_py_oracle
    return nil unless io

    b = raw_bytes.b
    io.write([b.bytesize].pack("N"))
    io.write(b)
    io.flush

    len_buf = io.read(4)
    return nil unless len_buf && len_buf.bytesize == 4

    resp_len = len_buf.unpack1("N")
    resp = io.read(resp_len)
    return nil unless resp && resp.bytesize == resp_len && resp.bytesize >= 10

    ok, defects, is_mp, _res, from_cnt, to_cnt, part_cnt = resp.unpack("CCCCnnn")
    pos = 10
    from_addrs = []
    from_cnt.times do
      break if pos + 2 > resp.bytesize

      n = resp.byteslice(pos, 2).unpack1("n")
      pos += 2
      from_addrs << resp.byteslice(pos, n)
      pos += n
    end
    to_addrs = []
    to_cnt.times do
      break if pos + 2 > resp.bytesize

      n = resp.byteslice(pos, 2).unpack1("n")
      pos += 2
      to_addrs << resp.byteslice(pos, n)
      pos += n
    end

    {
      ok: ok == 1,
      defects: defects,
      is_multipart: is_mp == 1,
      from: from_addrs,
      to: to_addrs,
      part_count: part_cnt
    }
  rescue StandardError
    begin
      @py_io&.close
    rescue StandardError
      nil
    end
    @py_io = nil
    nil
  end

  def self.normalize_mail_addrs(val)
    case val
    when Array
      val.map { |a| a.to_s.strip.b }.reject(&:empty?)
    when String
      s = val.strip.b
      s.empty? ? [] : [s]
    else
      []
    end
  end

  def self.field_clean?(mail, name)
    f = mail[name]
    return false unless f
    return false if f.respond_to?(:errors) && !f.errors.empty?
    return false if f.is_a?(Array) && f.any? { |x| x.respond_to?(:errors) && !x.errors.empty? }

    true
  end

  def self.check_python_diff(raw_bytes, mail)
    # Require standard CRLF header separator and no bare CR line endings.
    raw_b = raw_bytes.b
    return nil unless raw_b.include?("\r\n\r\n")
    return nil if raw_b.match?(/\r(?!\n)/)

    py = query_py_oracle(raw_bytes)
    return nil unless py && py[:ok] && py[:defects] == 0

    if field_clean?(mail, :from)
      mail_from = normalize_mail_addrs(mail.from)
      if !py[:from].empty? && !mail_from.empty? && mail_from != py[:from]
        return "py_from_diff: mail=#{mail_from.inspect} py=#{py[:from].inspect}"
      end
    end

    if field_clean?(mail, :to)
      mail_to = normalize_mail_addrs(mail.to)
      if !py[:to].empty? && !mail_to.empty? && mail_to != py[:to]
        return "py_to_diff: mail=#{mail_to.inspect} py=#{py[:to].inspect}"
      end
    end

    if py[:is_multipart] && mail.multipart? && mail.parts.size != py[:part_count]
      return "py_part_count_diff: mail=#{mail.parts.size} py=#{py[:part_count]}"
    end
    if py[:is_multipart] && py[:part_count] > 0 && !mail.multipart?
      return "py_multipart_but_mail_not: py_parts=#{py[:part_count]}"
    end

    nil
  rescue StandardError
    nil
  end

  def self.touch_mail(mail, do_encode)
    mail.from
    mail.to
    mail.cc
    mail.reply_to
    mail.sender
    mail.return_path
    mail.subject
    begin
      mail.date
    rescue ArgumentError, RangeError
      nil
    end
    mail.message_id
    mail.in_reply_to
    mail.references
    begin
      mail.received
    rescue ArgumentError, RangeError
      nil
    end
    mail.content_type
    mail.content_type_parameters
    mail.content_disposition
    mail.content_transfer_encoding
    mail.filename
    mail.boundary

    begin
      mail.body.decoded
    rescue Mail::UnknownEncodingType, EncodingError, ArgumentError
      nil
    end

    if mail.multipart?
      mail.text_part
      mail.html_part
      mail.parts.first(16).each do |part|
        part.content_type
        part.filename
        begin
          part.body.decoded
        rescue Mail::UnknownEncodingType, EncodingError, ArgumentError
          nil
        end
      end
    end

    mail.attachments.first(16).each do |att|
      att.filename
      att.mime_type
    end

    if do_encode
      begin
        mail.encoded
      rescue EncodingError, ArgumentError
        nil
      end
    end
  end

  def self.run(raw)
    return nil if raw.bytesize < 2

    flags = raw.getbyte(0)
    do_encode = (flags & 0x01) != 0
    payload = raw.byteslice(1, raw.bytesize - 1)

    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    mail = nil
    begin
      mail = Mail.new(payload)
      touch_mail(mail, do_encode)
    rescue Mail::Field::ParseError, Mail::Field::IncompleteParseError, Mail::Field::NilParseError,
           Mail::Field::SyntaxError, Mail::UnknownEncodingType, Encoding::CompatibilityError,
           Encoding::InvalidByteSequenceError, Encoding::UndefinedConversionError
      return nil
    rescue StandardError, SystemStackError => e
      return "unexpected_exception: #{e.class}: #{e.message} (#{e.backtrace&.first})"
    end
    elapsed_ms = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) * 1000.0

    if @max_ms > 0.0 && raw.bytesize <= 2048 && elapsed_ms > @max_ms
      return format("slow_parse_redos: %.1fms on %dB input", elapsed_ms, raw.bytesize)
    end

    if @check_py_diff && mail
      py_err = check_python_diff(payload, mail)
      return py_err if py_err
    end

    nil
  end
end
