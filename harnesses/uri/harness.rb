# frozen_string_literal: true

# URI Security & Differential Fuzzing Harness (`:ruby_afl`).
#
# Targets Ruby's `lib/uri/**/*.rb` (RFC 3986 + RFC 2396) with Prism AST edges,
# `# afl:ijon_*`, RedQueen/CmpLog, and Prism autodict (including synthesized
# regex examples).
#
# Input format:
#   Byte 0: flags (bits 0..1: mode 0..3; bit 3: strict_exc; bits 4..5: encoding)
#   Byte 1: sub-flags
#   Bytes 2..N: raw URI / query payload

require "uri"

module RubyAflHarness
  ENCODINGS = [
    Encoding::UTF_8,
    Encoding::ASCII_8BIT,
    Encoding::US_ASCII,
    Encoding::ISO_8859_1
  ].freeze
  BASE_CRED_URI = URI.parse("https://user:secret@good.example:8443/dir/page?q=1").freeze

  module LocalFilters
    def self.skip?(_kind, *_args)
      false
    end
  end

  def self.load_local_filters
    [
      ENV["FUZZ_LOCAL_FILTERS"],
      File.join(__dir__, "local_filters.rb"),
      File.expand_path("harnesses/uri/local_filters.rb")
    ].compact.uniq.each do |path|
      if File.file?(path)
        load path
        break
      end
    end
  end

  def self.warmup
    load_local_filters
    URI.parse("https://example.com:443/path?a=1#frag").to_s
    URI::RFC2396_PARSER.parse("http://example.com/a").to_s
    URI.decode_www_form("a=1&b=2")
    @diff_parsers = ENV.fetch("FUZZ_URI_DIFF_PARSERS", "0") == "1"
    @check_roundtrip = ENV.fetch("FUZZ_URI_CHECK_ROUNDTRIP", "1") != "0"
    @check_strict_exc = ENV.fetch("FUZZ_URI_CHECK_EXCEPTIONS", "0") == "1"
  end

  def self.check_uri_roundtrip(u)
    return nil unless @check_roundtrip && u.is_a?(URI::Generic)
    return nil if LocalFilters.skip?(:roundtrip, u)

    s = u.to_s
    return nil unless s.is_a?(String) && !s.empty?

    begin
      u2 = URI.parse(s)
    rescue URI::Error, ArgumentError
      return nil
    end
    return nil unless u2.is_a?(URI::Generic)

    if u.host.to_s != u2.host.to_s
      return "uri_roundtrip_host_drift: #{u.host.inspect} -> #{u2.host.inspect} (to_s=#{s.inspect})"
    end
    if u.port != u2.port && !u.host.nil?
      return "uri_roundtrip_port_drift: #{u.port.inspect} -> #{u2.port.inspect} (to_s=#{s.inspect})"
    end
    if u.userinfo != u2.userinfo
      return "uri_roundtrip_userinfo_drift: #{u.userinfo.inspect} -> #{u2.userinfo.inspect} (to_s=#{s.inspect})"
    end
    if u.scheme != u2.scheme
      return "uri_roundtrip_scheme_drift: #{u.scheme.inspect} -> #{u2.scheme.inspect} (to_s=#{s.inspect})"
    end
    nil
  end

  def self.split_two_uris(src)
    sep = src.include?("\x00") ? "\x00" : "\n"
    if src.include?(sep)
      base_s, rel_s = src.split(sep, 2)
      return [base_s, rel_s] unless base_s.empty?
    end
    ["https://example.com/a/b/c", src]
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
        u = URI.parse(src)
        # afl:ijon_set(u.scheme.to_s.bytesize)
        u = u.normalize if (sub & 0x01) != 0
        u.request_uri if u.respond_to?(:request_uri)
        return check_uri_roundtrip(u)
      when 1
        u2396 = begin
          URI::RFC2396_PARSER.parse(src)
        rescue URI::Error, ArgumentError, EncodingError
          nil
        end
        u3986 = begin
          URI::RFC3986_PARSER.parse(src)
        rescue URI::Error, ArgumentError, EncodingError
          nil
        end
        if u2396 && u3986
          if @diff_parsers
            if u2396.host.to_s != u3986.host.to_s
              return "uri_parser_diff_host: rfc2396=#{u2396.host.inspect} rfc3986=#{u3986.host.inspect}"
            end
            if u2396.userinfo != u3986.userinfo
              return "uri_parser_diff_userinfo: rfc2396=#{u2396.userinfo.inspect} rfc3986=#{u3986.userinfo.inspect}"
            end
            if u2396.port != u3986.port
              return "uri_parser_diff_port: rfc2396=#{u2396.port.inspect} rfc3986=#{u3986.port.inspect}"
            end
          end
          return check_uri_roundtrip(u3986)
        end
      when 2
        case sub & 0x03
        when 0, 1
          merged = (sub & 0x01) != 0 ? (BASE_CRED_URI + src) : BASE_CRED_URI.merge(src)
          if merged.is_a?(URI::Generic)
            if merged.host && merged.host.downcase != "good.example" && merged.userinfo && merged.userinfo.include?("secret") && !src.include?("secret")
              return "uri_credential_leak: host=#{merged.host.inspect} userinfo=#{merged.userinfo.inspect} src=#{src.inspect}"
            end
            return check_uri_roundtrip(merged)
          end
        when 2
          base_s, rel_s = split_two_uris(src)
          base = URI.parse(base_s)
          rel = URI.parse(rel_s)
          merged = base.merge(rel)
          if (err = check_uri_roundtrip(merged))
            return err
          end
          return check_uri_roundtrip(merged.normalize) if merged.is_a?(URI::Generic)
        else
          base_s, target_s = split_two_uris(src)
          base = URI.parse(base_s)
          target = URI.parse(target_s)
          rel = target.route_from(base)
          base.route_to(target)
          if (err = check_uri_roundtrip(rel))
            return err
          end
          if base.is_a?(URI::Generic) && target.is_a?(URI::Generic) && rel.is_a?(URI::Generic)
            rebuilt = base.merge(rel)
            if (err = check_uri_roundtrip(rebuilt))
              return err
            end
            if rebuilt.is_a?(URI::Generic) && target.scheme && target.host
              if rebuilt.host.to_s.downcase != target.host.to_s.downcase
                return "uri_route_from_host_drift: #{target.host.inspect} -> #{rebuilt.host.inspect} (base=#{base.to_s.inspect} rel=#{rel.to_s.inspect})"
              end
              if rebuilt.scheme.to_s.downcase != target.scheme.to_s.downcase
                return "uri_route_from_scheme_drift: #{target.scheme.inspect} -> #{rebuilt.scheme.inspect} (base=#{base.to_s.inspect} rel=#{rel.to_s.inspect})"
              end
            end
          end
        end
      when 3
        case sub & 3
        when 0
          pairs = URI.decode_www_form(src)
          # afl:ijon_max(pairs.size)
          URI.encode_www_form(pairs)
        when 1
          URI.decode_www_form_component(src)
        when 2
          URI::RFC2396_PARSER.extract(src)
        else
          URI.split(src)
        end
      end
    rescue URI::Error, ArgumentError, EncodingError, RangeError, SystemStackError, NoMemoryError
      return nil
    rescue StandardError => e
      return "unexpected_exception: #{e.class}: #{e.message}" if strict_exc
    end
    nil
  end
end
