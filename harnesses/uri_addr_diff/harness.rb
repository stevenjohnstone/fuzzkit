# frozen_string_literal: true

# Differential Fuzzing Harness: Ruby stdlib `URI` vs `Addressable::URI` (`:ruby_afl`).
#
# Instruments BOTH `lib/uri/**/*.rb` and `sporkmonger/addressable` with Prism AST
# edges, `# afl:ijon_*`, RedQueen/CmpLog, and Prism autodict to actively search
# for parser-confusion differentials (SSRF, open redirect, auth/port confusion).
#
# Input format:
#   Byte 0: flags (bits 0..1: mode 0..3; bits 4..5: encoding)
#   Byte 1: sub-flags
#   Bytes 2..N: raw URI or `base\0rel` payload

require "rubygems/deprecate"
require "uri"
require "addressable/uri"
begin
  require "uriparser_oracle"
rescue LoadError
  nil
end

module RubyAflHarness
  ENCODINGS = [
    Encoding::UTF_8,
    Encoding::ASCII_8BIT,
    Encoding::US_ASCII,
    Encoding::ISO_8859_1
  ].freeze

  RESCUED_ERRORS = [
    URI::Error,
    Addressable::URI::InvalidURIError,
    Addressable::IDNA::InvalidLabel,
    Addressable::IDNA::PunycodeBadInput,
    Addressable::IDNA::PunycodeBigOutput,
    Addressable::IDNA::PunycodeOverflow,
    PublicSuffix::Error,
    ArgumentError,
    EncodingError,
    RangeError,
    SystemStackError,
    NoMemoryError
  ].freeze

  module LocalFilters
    def self.skip?(_kind, *_args)
      false
    end
  end

  def self.load_local_filters
    [
      ENV["FUZZ_LOCAL_FILTERS"],
      File.join(__dir__, "local_filters.rb"),
      File.expand_path("harnesses/uri_addr_diff/local_filters.rb")
    ].compact.uniq.each do |path|
      if File.file?(path)
        load path
        break
      end
    end
  end

  RFC3986_BASE = "https://base.invalid/a/b/"
  DEFAULT_PORTS = {
    "http" => "80",
    "https" => "443",
    "ftp" => "21",
    "ws" => "80",
    "wss" => "443",
    "ldap" => "389"
  }.freeze

  def self.warmup
    load_local_filters
    URI.parse("https://example.com:443/a/b?k=v#f").to_s
    URI::RFC2396_PARSER.parse("http://example.com/a").to_s
    Addressable::URI.parse("https://example.com:443/a/b?k=v#f").normalize.to_s
    @use_uriparser = defined?(AflFuzz) && AflFuzz.respond_to?(:rfc3986_parse)
    AflFuzz.rfc3986_parse("https://example.com/", RFC3986_BASE) if @use_uriparser
    @skip_known = ENV.fetch("FUZZ_DIFF_SKIP_KNOWN", "1") != "0"
    @check_strict_exc = ENV.fetch("FUZZ_DIFF_CHECK_EXCEPTIONS", "0") == "1"
  end

  def self.norm_host(h)
    return nil if h.nil? || h.empty?

    h.b.downcase.sub(/\A\[(.*)\]\z/, '\1')
  end

  def self.compare_uris(tag, u_std, u_addr, src, check_userinfo: true)
    return nil unless u_std.is_a?(URI::Generic) && u_addr.is_a?(Addressable::URI)

    s_host = norm_host(u_std.host)
    a_host = norm_host(u_addr.host)

    # Known / intentional differences (opt-out via FUZZ_DIFF_SKIP_KNOWN=0)
    if @skip_known
      return nil if u_std.is_a?(URI::File) && s_host.nil? && a_host == "localhost"
      return nil if u_std.is_a?(URI::MailTo)
      return nil if LocalFilters.skip?(:compare, u_std, u_addr, s_host, a_host)
    end

    # When linked with in-process C RFC 3986 oracle (liburiparser), serialize
    # both A and B to strings and ask liburiparser whether they resolve to the
    # same normalized RFC 3986 URI.
    if @use_uriparser
      sa = u_std.to_s
      sb = u_addr.to_s
      wa = AflFuzz.rfc3986_parse(sa, RFC3986_BASE)
      wb = AflFuzz.rfc3986_parse(sb, RFC3986_BASE)
      if wa && wb
        # [scheme, userinfo, host, port]
        if wa[0] != wb[0]
          return "#{tag}_rfc3986_scheme_diff: uri=#{wa[0].inspect} addr=#{wb[0].inspect} sa=#{sa.inspect[0, 80]} sb=#{sb.inspect[0, 80]}"
        end
        ha = wa[2].to_s
        hb = wb[2].to_s
        if ha != hb
          return "#{tag}_rfc3986_host_diff: uri=#{wa[2].inspect} addr=#{wb[2].inspect} sa=#{sa.inspect[0, 80]} sb=#{sb.inspect[0, 80]}"
        end
        pa = wa[3].to_s
        pb = wb[3].to_s
        pa = DEFAULT_PORTS[wa[0]] || "" if pa.empty?
        pb = DEFAULT_PORTS[wb[0]] || "" if pb.empty?
        if pa != pb
          unless @skip_known && (u_std.is_a?(URI::File) || (wa[3] == "0" && wb[3].to_s.empty?))
            return "#{tag}_rfc3986_port_diff: uri=#{wa[3].inspect} addr=#{wb[3].inspect} sa=#{sa.inspect[0, 80]} sb=#{sb.inspect[0, 80]}"
          end
        end
        if check_userinfo && !(@skip_known && u_std.is_a?(URI::File))
          if wa[1].to_s != wb[1].to_s
            return "#{tag}_rfc3986_userinfo_diff: uri=#{wa[1].inspect} addr=#{wb[1].inspect} sa=#{sa.inspect[0, 80]} sb=#{sb.inspect[0, 80]}"
          end
        end
      end
      return nil
    end

    # Fallback pure-Ruby comparison when running outside ruby_afl_runner (e.g. coverage replay)
    # Skip if neither has a host (relative paths) unless schemes differ
    s_scheme = u_std.scheme&.b&.downcase
    a_scheme = u_addr.scheme&.b&.downcase
    if s_scheme != a_scheme
      return "#{tag}_scheme_diff: uri=#{s_scheme.inspect} addr=#{a_scheme.inspect} src=#{src.inspect[0, 120]}"
    end

    if s_host != a_host
      return "#{tag}_host_diff: uri=#{s_host.inspect} addr=#{a_host.inspect} src=#{src.inspect[0, 120]}"
    end

    return nil if s_host.nil?

    s_port = u_std.port
    a_port = u_addr.inferred_port
    if s_port && a_port && s_port != a_port
      # Known Addressable quirk: port :0 is hardcoded to nil -> inferred default port
      unless @skip_known && s_port == 0 && u_addr.port.nil?
        return "#{tag}_port_diff: uri=#{s_port.inspect} addr=#{a_port.inspect} src=#{src.inspect[0, 120]}"
      end
    end

    if check_userinfo
      # RFC 8089: URI::File intentionally ignores userinfo while Addressable parses generically
      unless @skip_known && u_std.is_a?(URI::File)
        s_ui = u_std.userinfo.to_s.b
        a_ui = u_addr.userinfo.to_s.b
        if s_ui != a_ui
          return "#{tag}_userinfo_diff: uri=#{s_ui.inspect} addr=#{a_ui.inspect} src=#{src.inspect[0, 120]}"
        end
      end
    end

    nil
  end

  def self.split_two(src)
    sep = src.include?("\x00") ? "\x00" : "\n"
    if src.include?(sep)
      a, b = src.split(sep, 2)
      return [a, b] unless a.empty?
    end
    ["https://good.example/a/b/c", src]
  end

  def self.safe_parse_std(parser, s)
    parser.parse(s)
  rescue URI::Error, ArgumentError, EncodingError
    nil
  end

  def self.safe_parse_addr(s)
    Addressable::URI.parse(s)
  rescue Addressable::URI::InvalidURIError, ArgumentError, EncodingError
    nil
  end

  def self.run(raw)
    return nil if raw.bytesize < 3

    flags = raw.getbyte(0)
    sub = raw.getbyte(1)
    mode = flags & 0x03
    strict_exc = (flags & 0x08) != 0 || @check_strict_exc
    enc = ENCODINGS[(flags >> 4) & 3]
    payload = raw.byteslice(2, raw.bytesize - 2)
    src = payload.dup.force_encoding(enc)

    begin
      case mode
      when 0
        # Mode 0: Direct RFC 3986 URI.parse vs Addressable::URI.parse
        u_std = safe_parse_std(URI::RFC3986_PARSER, src)
        u_addr = safe_parse_addr(src)
        # afl:ijon_set((u_std ? 1 : 0) | (u_addr ? 2 : 0))
        return compare_uris("diff3986", u_std, u_addr, src) if u_std && u_addr
      when 1
        # Mode 1: Legacy RFC 2396 URI.parse vs Addressable::URI.parse
        u_std = safe_parse_std(URI::RFC2396_PARSER, src)
        u_addr = safe_parse_addr(src)
        return compare_uris("diff2396", u_std, u_addr, src) if u_std && u_addr
      when 2
        # Mode 2: URI#merge vs Addressable::URI#join
        base_s, rel_s = split_two(src)
        b_std = safe_parse_std(URI::RFC3986_PARSER, base_s)
        b_addr = safe_parse_addr(base_s)
        if b_std.is_a?(URI::Generic) && b_addr.is_a?(Addressable::URI)
          return nil if @skip_known && (b_std.is_a?(URI::FTP) || b_std.opaque || LocalFilters.skip?(:merge, b_std, b_addr, rel_s))

          m_std = b_std.merge(rel_s)
          m_addr = b_addr.join(rel_s)
          return compare_uris("diff_merge", m_std, m_addr, src)
        end
      when 3
        if (sub & 0x01) == 0
          # Mode 3a: Normalized authority differential (skip feed: and IDNA/pct-encoded hosts)
          u_std = safe_parse_std(URI::RFC3986_PARSER, src)
          u_addr = safe_parse_addr(src)
          if u_std.is_a?(URI::Generic) && u_addr.is_a?(Addressable::URI)
            return nil if @skip_known && %w[feed ssh+svn].include?(u_std.scheme&.downcase)

            n_std = u_std.normalize
            n_addr = u_addr.normalize
            # Skip expected IDNA / pct-decoding host differences in Addressable#normalize
            return nil if @skip_known && (u_std.host.to_s.include?("%") || !u_std.host.to_s.ascii_only? || u_std.host.to_s.end_with?("."))

            # Addressable#normalize percent-encodes userinfo while URI#normalize does not
            return compare_uris("diff_norm", n_std, n_addr, src, check_userinfo: false)
          end
        else
          # Mode 3b: Query form decoding differential (crash/exception oracle)
          p_std = URI.decode_www_form(src)
          p_addr = Addressable::URI.form_unencode(src)
          # afl:ijon_max(p_std.size + p_addr.size)
        end
      end
    rescue *RESCUED_ERRORS
      return nil
    rescue StandardError => e
      return "unexpected_exception: #{e.class}: #{e.message}" if strict_exc
    end
    nil
  end
end
