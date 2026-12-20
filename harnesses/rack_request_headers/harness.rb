# frozen_string_literal: true

# Rack Request & Header Parsing Fuzzing Harness (`:ruby_afl`).
#
# Targets `Rack::Request` (Forwarded, X-Forwarded-*, Host, IP, Scheme, Cookies,
# Accept*, MediaType, POST), `Rack::Utils` (`parse_cookies_header`, `q_values`,
# `best_q_match`, `get_byte_ranges`, `clean_path_info`, `select_best_encoding`),
# `Rack::MediaType`, `Rack::Auth::Basic::Request`, `Rack::MethodOverride`,
# `Rack::ConditionalGet`, and `Rack::Deflater`.
#
# Oracles:
#   - ReDoS / time budget (> 30ms on <= 2KB input)
#   - Host / scheme / IP / forwarded CRLF/NUL/scheme-injection invariants
#   - Unhandled exceptions (only Rack::BadRequest allowed on untrusted HTTP headers)
#   - Excessive output amplification on q_values / get_byte_ranges / cookies
#
# Input format:
#   Byte 0: flags (bits 0..2 = mode 0..7, bit 3 = trusted_proxy alt)
#   Bytes 1..N: `\x00`-separated header values

require "stringio"
require "strscan"
require "rack"

module RubyAflHarness
  OK_APP = ->(_env) { [200, { "content-type" => "text/plain", "etag" => '"abc123"', "last-modified" => "Wed, 21 Oct 2015 07:28:00 GMT" }, ["hello world " * 8]] }

  def self.warmup
    @max_ms = ENV.fetch("FUZZ_RACK_MAX_MS", "30").to_f
    @method_override = Rack::MethodOverride.new(OK_APP)
    @cond_get = Rack::ConditionalGet.new(OK_APP)
    @deflater = Rack::Deflater.new(OK_APP)

    # Warm up paths
    req = Rack::Request.new(base_env)
    req.host
    req.ip
    req.scheme
    req.cookies
    req.media_type
    req.accept_encoding
    req.accept_language
    Rack::Utils.q_values("text/html;q=0.9, */*;q=0.1")
    Rack::Utils.get_byte_ranges("bytes=0-10", 100)
    Rack::Auth::Basic::Request.new(base_env.merge("HTTP_AUTHORIZATION" => "Basic dXNlcjpwYXNz")).credentials
  end

  def self.base_env
    {
      "REQUEST_METHOD" => "GET",
      "SCRIPT_NAME" => +"",
      "PATH_INFO" => +"/test",
      "QUERY_STRING" => +"",
      "SERVER_NAME" => "example.com",
      "SERVER_PORT" => "80",
      "HTTP_HOST" => "example.com",
      "REMOTE_ADDR" => "127.0.0.1",
      "rack.url_scheme" => "http",
      "rack.input" => StringIO.new((+"").b),
      "rack.errors" => StringIO.new((+"").b)
    }
  end

  def self.check_ctrl(label, val)
    return nil if val.nil?

    if val.is_a?(Array)
      val.each do |v|
        hit = check_ctrl(label, v)
        return hit if hit
      end
      return nil
    end

    s = val.to_s.b
    return "#{label}_crlf_or_nul: #{val.inspect}" if s.match?(/[\r\n\x00]/)

    nil
  end

  def self.run_forwarded_and_host(parts, trusted_remote)
    env = base_env
    env["REMOTE_ADDR"] = trusted_remote ? "127.0.0.1" : "198.51.100.10"
    env["HTTP_FORWARDED"] = parts[0] if parts[0] && !parts[0].empty?
    env["HTTP_X_FORWARDED_FOR"] = parts[1] if parts[1] && !parts[1].empty?
    env["HTTP_X_FORWARDED_HOST"] = parts[2] if parts[2] && !parts[2].empty?
    env["HTTP_X_FORWARDED_PROTO"] = parts[3] if parts[3] && !parts[3].empty?
    env["HTTP_HOST"] = parts[4] if parts[4] && !parts[4].empty?

    req = Rack::Request.new(env)
    scheme = req.scheme
    host = req.host
    hostname = req.hostname
    hwp = req.host_with_port
    ip = req.ip
    ff = req.forwarded_for
    fa = req.forwarded_authority
    bu = req.base_url

    return "scheme_injection: #{scheme.inspect}" if scheme && scheme.b.match?(/[:\/\s\r\n\x00]/)

    [
      ["host", host],
      ["hostname", hostname],
      ["host_with_port", hwp],
      ["ip", ip],
      ["forwarded_for", ff],
      ["forwarded_authority", fa],
      ["base_url", bu]
    ].each do |lbl, v|
      hit = check_ctrl(lbl, v)
      return hit if hit
    end
    nil
  end

  def self.run_cookies_and_media(parts)
    env = base_env
    env["HTTP_COOKIE"] = parts[0] if parts[0]
    env["CONTENT_TYPE"] = parts[1] if parts[1]

    req = Rack::Request.new(env)
    cookies = req.cookies
    if cookies.is_a?(Hash) && cookies.size > 512
      return "cookies_excessive: #{cookies.size}"
    end

    mt = req.media_type
    req.media_type_params
    req.content_charset
    hit = check_ctrl("media_type", mt)
    return hit if hit

    Rack::Utils.parse_cookies_header(parts[0]) if parts[0]
    Rack::MediaType.type(parts[1]) if parts[1]
    Rack::MediaType.params(parts[1]) if parts[1]
    nil
  end

  def self.run_accept_and_ranges(parts)
    env = base_env
    env["HTTP_ACCEPT_ENCODING"] = parts[0] if parts[0]
    env["HTTP_ACCEPT_LANGUAGE"] = parts[1] if parts[1]
    env["HTTP_RANGE"] = parts[2] if parts[2]

    req = Rack::Request.new(env)
    req.accept_encoding
    req.accept_language
    if parts[0]
      qv = Rack::Utils.q_values(parts[0])
      return "q_values_excessive: #{qv.size}" if qv.is_a?(Array) && qv.size > 512

      Rack::Utils.best_q_match(parts[0], %w[text/html application/json */*])
      Rack::Utils.select_best_encoding(%w[gzip deflate br identity], req.accept_encoding)
    end
    if parts[2]
      ranges = Rack::Utils.get_byte_ranges(parts[2], 10_000)
      return "get_byte_ranges_excessive: #{ranges.size}" if ranges.is_a?(Array) && ranges.size > 256
    end
    nil
  end

  def self.run_auth_and_middleware(parts)
    env = base_env
    env["HTTP_AUTHORIZATION"] = parts[0] if parts[0]
    auth = Rack::Auth::Basic::Request.new(env)
    if auth.provided? && auth.basic?
      auth.credentials
      auth.username
    end

    env2 = base_env
    env2["REQUEST_METHOD"] = "POST"
    env2["CONTENT_TYPE"] = "application/x-www-form-urlencoded"
    env2["HTTP_X_HTTP_METHOD_OVERRIDE"] = parts[1] if parts[1]
    env2["rack.input"] = StringIO.new((parts[2] || "").b)
    @method_override.call(env2)

    env3 = base_env
    env3["HTTP_IF_NONE_MATCH"] = parts[0] if parts[0]
    env3["HTTP_IF_MODIFIED_SINCE"] = parts[1] if parts[1]
    env3["HTTP_ACCEPT_ENCODING"] = parts[2] if parts[2]
    _, hdrs, body = @deflater.call(env3)
    body.close if body.respond_to?(:close)
    _, _, body2 = @cond_get.call(env3)
    body2.close if body2.respond_to?(:close)

    if hdrs.is_a?(Hash)
      hdrs.each do |k, v|
        hit = check_ctrl("deflater_hdr_#{k}", v)
        return hit if hit
      end
    end
    nil
  end

  def self.run_clean_path_and_utils(parts)
    p0 = parts[0] || ""
    Rack::Utils.clean_path_info(p0)
    Rack::Utils.unescape_path(p0)
    Rack::Utils.escape_path(p0)
    nil
  end

  def self.run(raw)
    return nil if raw.bytesize < 2

    flags = raw.getbyte(0)
    mode = flags & 0x07
    alt = (flags & 0x08) != 0
    # HTTP/1.1 servers reject raw CR/LF in header values before Rack sees them.
    parts = raw.byteslice(1, raw.bytesize - 1).split("\x00".b, 5).map { |p| p.delete("\r\n") }

    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    res = begin
      case mode
      when 0, 1
        run_forwarded_and_host(parts, alt)
      when 2, 3
        run_cookies_and_media(parts)
      when 4, 5
        run_accept_and_ranges(parts)
      when 6
        run_auth_and_middleware(parts)
      else
        run_clean_path_and_utils(parts)
      end
    rescue Rack::BadRequest
      return nil
    rescue StandardError, SystemStackError => e
      return "mode#{mode}_unexpected_exception: #{e.class}: #{e.message}"
    end
    elapsed_ms = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) * 1000.0

    return res if res

    if @max_ms > 0.0 && raw.bytesize <= 2048 && elapsed_ms > @max_ms
      return format("mode%d_slow_redos: %.1fms on %dB input", mode, elapsed_ms, raw.bytesize)
    end

    nil
  end
end
