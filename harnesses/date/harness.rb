# frozen_string_literal: true

# Date / DateTime Round-Trip Fuzzing Harness (`:ruby_afl`).
#
# Targets CRuby's `ext/date` C extension + `ext/date/lib/date.rb` with
# Prism AST edge instrumentation + `# afl:ijon_*` annotations.
#
# Input format:
#   Byte 0: parse_flags (bits 0..3: mode 0..15; bit 4: comp; bit 5: DateTime; bits 6..7: start calendar)
#   Byte 1: fmt_flags   (bits 0..2: fmt_mode; bit 3: limit 512/128; bits 4..5: encoding; bits 6..7: preset fmt)
#   Bytes 2..N: date/time string or packed integers

require "date"

module RubyAflHarness
  STARTS = [Date::ITALY, Date::ENGLAND, Date::JULIAN, Date::GREGORIAN].freeze
  ENCODINGS = [Encoding::UTF_8, Encoding::ASCII_8BIT, Encoding::UTF_16LE, Encoding::US_ASCII].freeze
  PRESET_FMTS = [
    "%Y-%m-%dT%H:%M:%S%z",
    "%a, %d %b %Y %H:%M:%S %Z",
    "%G-W%V-%u %I:%M:%S.%L %p",
    "%s %Q %N %j %U %W %C %y"
  ].freeze
  RAW_PARSERS = %i[_iso8601 _rfc2822 _rfc3339 _httpdate _xmlschema _jisx0301].freeze
  BASE_DATE = Date.new(2026, 12, 11).freeze
  BASE_DT = DateTime.new(2026, 12, 11, 12, 34, 56, "+02:00").freeze
  ASAN_POISON = "\xBE\xBE\xBE".b.freeze
  HUGE_WIDTH_RE = /%[-_^0#:]*\d{4,}/n

  def self.warmup
    Date.parse("2026-12-11").iso8601
    DateTime.parse("2026-12-11T12:34:56Z").rfc3339
    @check_fmt = ENV.fetch("FUZZ_DATE_CHECK_FMT_ERRORS", "1") != "0"
    @check_reparse = ENV.fetch("FUZZ_DATE_CHECK_REPARSE", "1") != "0"
    @check_eq = ENV.fetch("FUZZ_DATE_CHECK_ROUNDTRIP_EQ", "0") != "0"
  end

  def self.check_poison_obj(obj, check_poison, depth = 0)
    return nil if !check_poison || depth > 8

    case obj
    when String
      return "leak_oracle: asan_uninit_0xbe_in_string" if obj.b.include?(ASAN_POISON)
    when Hash
      obj.each do |k, v|
        r = check_poison_obj(k, check_poison, depth + 1)
        return r if r

        r = check_poison_obj(v, check_poison, depth + 1)
        return r if r
      end
    when Array
      obj.each do |v|
        r = check_poison_obj(v, check_poison, depth + 1)
        return r if r
      end
    end
    nil
  end

  def self.check_error_leak(err, _raw_len, check_poison)
    msg = err.message
    return nil unless msg.is_a?(String)
    return "leak_oracle: asan_uninit_0xbe_in_error (#{err.class})" if check_poison && msg.b.include?(ASAN_POISON)

    nil
  end

  def self.split_fmt_and_data(src, preset_idx)
    b = src.b
    sep = b.index("\x00".b) || b.index("\n".b)
    if sep && sep > 0 && sep < 128
      fmt = b.byteslice(0, sep).force_encoding(src.encoding)
      data = b.byteslice(sep + 1, b.bytesize - sep - 1).force_encoding(src.encoding)
      [fmt, data]
    else
      [PRESET_FMTS[preset_idx & 3], src]
    end
  end

  def self.build_from_ints(raw, klass, start, submode)
    bytes = raw.bytes
    return nil if bytes.size < 4

    a = raw.byteslice(0, 4).unpack1("l<")
    b = bytes.size >= 6 ? raw.byteslice(4, 2).unpack1("s<") : 1
    c = bytes.size >= 8 ? raw.byteslice(6, 2).unpack1("s<") : 1
    a = a.clamp(-100_000_000, 100_000_000)
    case submode & 3
    when 0 then klass.new(a, b, c, start)
    when 1 then klass.jd(a, start)
    when 2 then klass.ordinal(a, b, start)
    else        klass.commercial(a, b, c, start)
    end
  end

  def self.exercise_accessors(d)
    d.year
    d.mon
    d.mday
    d.yday
    d.wday
    d.cwyear
    d.cweek
    d.cwday
    d.jd
    d.ajd
    d.mjd
    d.ld
    d.gregorian?
    d.julian?
    d.leap?
    d.next_day
    d.prev_day
    d.next_month
    d.prev_year
    d.gregorian
    d.julian
    if d.is_a?(DateTime)
      d.hour
      d.min
      d.sec
      d.sec_fraction
      d.offset
      d.zone
    end
    m = Marshal.dump(d)
    d2 = Marshal.load(m)
    return "marshal_roundtrip_mismatch" unless d2 == d

    nil
  end

  def self.run(raw)
    if raw.bytesize >= 2
      parse_flags = raw.getbyte(0)
      fmt_flags = raw.getbyte(1)
      payload = raw.byteslice(2, raw.bytesize - 2)
    else
      parse_flags = 0
      fmt_flags = 0
      payload = raw
    end

    mode        = parse_flags & 0x0F
    comp        = (parse_flags & 0x10) != 0
    use_dt      = (parse_flags & 0x20) != 0
    start       = STARTS[(parse_flags >> 6) & 3]
    fmt_mode    = fmt_flags & 0x07
    limit       = (fmt_flags & 0x08) != 0 ? 512 : 128
    enc         = ENCODINGS[(fmt_flags >> 4) & 3]
    preset_idx  = (fmt_flags >> 6) & 3
    klass       = use_dt ? DateTime : Date

    src = payload.dup.force_encoding(enc)
    check_poison = !payload.include?(ASAN_POISON)

    if mode == 13
      return nil if src.bytesize > 256
      return nil if payload.match?(HUGE_WIDTH_RE)

      begin
        out = (use_dt ? BASE_DT : BASE_DATE).strftime(src)
        return check_poison_obj(out, check_poison)
      rescue Date::Error, ArgumentError, EncodingError, TypeError, RangeError, Errno::ERANGE, NoMemoryError => e
        return check_error_leak(e, payload.bytesize, check_poison)
      end
    end

    if mode == 14
      m = RAW_PARSERS[fmt_mode % RAW_PARSERS.size]
      begin
        h = Date.public_send(m, src, limit: limit)
        # afl:ijon_max(h.size)
        return check_poison_obj(h, check_poison)
      rescue Date::Error, ArgumentError, EncodingError, TypeError, RangeError => e
        return check_error_leak(e, payload.bytesize, check_poison)
      end
    end

    parsed = nil
    begin
      case mode
      when 0  then parsed = Date.parse(src, comp, start, limit: limit)
      when 1  then parsed = DateTime.parse(src, comp, start, limit: limit)
      when 2
        h = Date._parse(src, comp, limit: limit)
        # afl:ijon_max(h.size)
        return check_poison_obj(h, check_poison)
      when 3  then parsed = klass.iso8601(src, start, limit: limit)
      when 4  then parsed = klass.rfc2822(src, start, limit: limit)
      when 5  then parsed = klass.rfc3339(src, start, limit: limit)
      when 6  then parsed = klass.httpdate(src, start, limit: limit)
      when 7  then parsed = klass.xmlschema(src, start, limit: limit)
      when 8  then parsed = klass.jisx0301(src, start, limit: limit)
      when 9
        fmt, data = split_fmt_and_data(src, preset_idx)
        parsed = Date.strptime(data, fmt, start)
      when 10
        fmt, data = split_fmt_and_data(src, preset_idx)
        parsed = DateTime.strptime(data, fmt, start)
      when 11
        fmt, data = split_fmt_and_data(src, preset_idx)
        h = Date._strptime(data, fmt)
        return check_poison_obj(h, check_poison)
      when 12
        parsed = build_from_ints(payload, klass, start, fmt_mode)
      when 15
        parsed = klass.parse(src, comp, start, limit: limit)
        if parsed
          acc_err = exercise_accessors(parsed)
          return acc_err if acc_err
        end
      end
    rescue Date::Error, ArgumentError, EncodingError, TypeError, RangeError, SystemStackError, NoMemoryError => e
      return check_error_leak(e, payload.bytesize, check_poison)
    end

    return nil unless parsed.is_a?(Date)

    # afl:ijon_set(mode)
    formatted = nil
    reparse_method = nil
    begin
      case fmt_mode
      when 0 then formatted = parsed.iso8601;    reparse_method = :iso8601
      when 1 then formatted = parsed.rfc2822;    reparse_method = :rfc2822
      when 2 then formatted = parsed.rfc3339;    reparse_method = :rfc3339
      when 3 then formatted = parsed.httpdate;   reparse_method = :httpdate
      when 4 then formatted = parsed.xmlschema;  reparse_method = :xmlschema
      when 5 then formatted = parsed.jisx0301;   reparse_method = :jisx0301
      when 6 then formatted = parsed.to_s;       reparse_method = :parse
      else        formatted = parsed.strftime("%+ %Y-%m-%d %H:%M:%S.%N %z %Z %G-W%V-%u %j %s")
      end
    rescue Date::Error, ArgumentError, RangeError, EncodingError, NoMemoryError => e
      return check_error_leak(e, payload.bytesize, check_poison)
    rescue StandardError => e
      return "fmt_error: #{e.class}: #{e.message}" if @check_fmt

      return nil
    end

    leak = check_poison_obj(formatted, check_poison)
    return leak if leak

    if @check_reparse && reparse_method && formatted.is_a?(String) && parsed.year.between?(1, 9999)
      begin
        reloaded = parsed.class.public_send(reparse_method, formatted, parsed.start)
        if @check_eq && reparse_method == :iso8601 && !parsed.is_a?(DateTime)
          return "roundtrip_mismatch: #{parsed.iso8601} != #{reloaded.iso8601}" unless reloaded == parsed
        end
      rescue Date::Error, ArgumentError, RangeError => e
        if %i[iso8601 rfc3339 xmlschema].include?(reparse_method)
          return "reparse_error(#{reparse_method}): #{e.class}: #{e.message} (formatted=#{formatted.inspect})"
        end
      end
    end
    nil
  end
end
