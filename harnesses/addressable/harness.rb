# frozen_string_literal: true

# Addressable::URI Security & Normalization Fuzzing Harness (`:ruby_afl`).
#
# Targets `sporkmonger/addressable` (`Addressable::URI`, `Addressable::Template`,
# `Addressable::IDNA`) with Prism AST edges, `# afl:ijon_*`, RedQueen/CmpLog,
# and Prism autodict (including synthesized regex examples).
#
# Input format:
#   Byte 0: flags (bits 0..1: mode 0..3; bit 3: strict_exc; bits 4..5: encoding)
#   Byte 1: sub-flags
#   Bytes 2..N: raw URI / template / IDNA / query payload

require "rubygems/deprecate"
require "addressable/uri"
require "addressable/template"
require "addressable/idna"

module RubyAflHarness
  ENCODINGS = [
    Encoding::UTF_8,
    Encoding::ASCII_8BIT,
    Encoding::US_ASCII,
    Encoding::ISO_8859_1
  ].freeze
  BASE_CRED_URI = Addressable::URI.parse("https://user:secret@good.example:8443/dir/page?q=1").freeze
  RESCUED_ERRORS = [
    Addressable::URI::InvalidURIError,
    Addressable::Template::InvalidTemplateError,
    Addressable::Template::InvalidTemplateValueError,
    Addressable::Template::TemplateOperatorAbortedError,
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

  def self.warmup
    u = Addressable::URI.parse("https://example.com:443/path?a=1#frag")
    u.normalize.to_s
    u.domain
    Addressable::URI.heuristic_parse("example.com/path").to_s
    Addressable::Template.new("https://example.com/{a}{?b}").expand("a" => "x", "b" => "1").to_s
    Addressable::IDNA.to_ascii("bücher.example")
    Addressable::URI.form_unencode("a=1&b=2")
    @check_roundtrip = ENV.fetch("FUZZ_ADDR_CHECK_ROUNDTRIP", "1") != "0"
    @check_strict_exc = ENV.fetch("FUZZ_ADDR_CHECK_EXCEPTIONS", "0") == "1"
  end

  def self.check_uri_roundtrip(u)
    return nil unless @check_roundtrip && u.is_a?(Addressable::URI)

    s = u.to_s
    return nil unless s.is_a?(String) && !s.empty?

    begin
      u2 = Addressable::URI.parse(s)
    rescue Addressable::URI::InvalidURIError, ArgumentError
      return nil
    end
    return nil unless u2.is_a?(Addressable::URI)

    if u.host.to_s.b != u2.host.to_s.b
      return "addr_roundtrip_host_drift: #{u.host.inspect} -> #{u2.host.inspect} (to_s=#{s.inspect})"
    end
    if u.port != u2.port && !u.host.nil?
      return "addr_roundtrip_port_drift: #{u.port.inspect} -> #{u2.port.inspect} (to_s=#{s.inspect})"
    end
    if u.userinfo.nil? != u2.userinfo.nil? || (u.userinfo && u.userinfo.b != u2.userinfo.b)
      return "addr_roundtrip_userinfo_drift: #{u.userinfo.inspect} -> #{u2.userinfo.inspect} (to_s=#{s.inspect})"
    end
    if u.scheme != u2.scheme
      return "addr_roundtrip_scheme_drift: #{u.scheme.inspect} -> #{u2.scheme.inspect} (to_s=#{s.inspect})"
    end
    nil
  end

  def self.split_two(src, default_first)
    sep = src.include?("\x00") ? "\x00" : "\n"
    if src.include?(sep)
      a, b = src.split(sep, 2)
      return [a, b] unless a.empty?
    end
    [default_first, src]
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
        u = (sub & 0x02) != 0 ? Addressable::URI.heuristic_parse(src) : Addressable::URI.parse(src)
        return nil unless u

        # afl:ijon_set(u.scheme.to_s.bytesize)
        u = u.normalize if (sub & 0x01) != 0
        u.request_uri
        u.domain if (sub & 0x04) != 0
        u.normalized_host if (sub & 0x08) != 0
        return check_uri_roundtrip(u)
      when 1
        if (sub & 0x01) == 0
          tmpl_s, target_s = split_two(src, "https://example.com/{+path}{?x,y}")
          tmpl = Addressable::Template.new(tmpl_s)
          tmpl.extract(target_s)
          expanded = tmpl.expand("path" => "a/b", "x" => "1", "y" => "2")
          return check_uri_roundtrip(expanded)
        else
          ascii = Addressable::IDNA.to_ascii(src)
          Addressable::IDNA.to_unicode(ascii) if ascii
        end
      when 2
        case sub & 0x03
        when 0, 1
          merged = (sub & 0x01) != 0 ? (BASE_CRED_URI + src) : BASE_CRED_URI.join(src)
          if merged.is_a?(Addressable::URI)
            if merged.host && merged.host.downcase != "good.example" && merged.userinfo && merged.userinfo.include?("secret") && !src.include?("secret")
              return "addr_credential_leak: host=#{merged.host.inspect} userinfo=#{merged.userinfo.inspect} src=#{src.inspect}"
            end
            return check_uri_roundtrip(merged)
          end
        when 2
          base_s, rel_s = split_two(src, "https://example.com/a/b/c")
          base = Addressable::URI.parse(base_s)
          rel = Addressable::URI.parse(rel_s)
          merged = base.join(rel)
          if (err = check_uri_roundtrip(merged))
            return err
          end
          return check_uri_roundtrip(merged.normalize) if merged.is_a?(Addressable::URI)
        else
          base_s, target_s = split_two(src, "https://example.com/a/b/c")
          base = Addressable::URI.parse(base_s)
          target = Addressable::URI.parse(target_s)
          rel = target.route_from(base)
          base.route_to(target)
          if (err = check_uri_roundtrip(rel))
            return err
          end
          if base.is_a?(Addressable::URI) && target.is_a?(Addressable::URI) && rel.is_a?(Addressable::URI)
            rebuilt = base.join(rel)
            if (err = check_uri_roundtrip(rebuilt))
              return err
            end
            if rebuilt.is_a?(Addressable::URI) && target.scheme && target.host
              if rebuilt.normalized_host.to_s.b != target.normalized_host.to_s.b
                return "addr_route_from_host_drift: #{target.normalized_host.inspect} -> #{rebuilt.normalized_host.inspect} (base=#{base.to_s.inspect} rel=#{rel.to_s.inspect})"
              end
              if rebuilt.normalized_scheme.to_s.b != target.normalized_scheme.to_s.b
                return "addr_route_from_scheme_drift: #{target.normalized_scheme.inspect} -> #{rebuilt.normalized_scheme.inspect} (base=#{base.to_s.inspect} rel=#{rel.to_s.inspect})"
              end
            end
          end
        end
      when 3
        case sub & 0x03
        when 0
          pairs = Addressable::URI.form_unencode(src)
          # afl:ijon_max(pairs.size)
          Addressable::URI.form_encode(pairs)
        when 1
          dec = Addressable::URI.unencode_component(src)
          Addressable::URI.encode_component(dec, Addressable::URI::CharacterClasses::QUERY)
        when 2
          Addressable::URI.normalized_encode(src)
        else
          u = Addressable::URI.parse(src)
          if u
            u.query_values
            u.query_values(Array)
          end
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
