# frozen_string_literal: true

# Structure-Aware Bytecode HTTP/1.1 Request-Smuggling Generator (`Http11Gen`).
#
# Deterministically decodes compact AFL++ bytecode into 1..4 pipelined HTTP/1.1
# (and HTTP/1.0) requests with accurate lengths/hex chunk framing and targeted
# request-smuggling edge cases:
#   - CL.TE, TE.CL, CL.CL, TE.TE conflicts & TE obfuscations
#   - Hex chunk framing with chunk extensions (`;ext=val`), leading zeros,
#     trailers (`X-Auth`, `Authorization`), and embedded smuggled requests
#   - Header OWS/tabs, duplicate headers, underscore vs hyphen (`X_Auth` / `X-Auth`),
#     absolute-form URIs, `Expect: 100-continue`, `Connection: keep-alive/close`
#
# Exposes `.generate(raw)` for `bytecode_bridge.rb` and
# `harnesses/puma_gen/harness.rb`.

module Http11Gen
  MAX_REQS = 4
  MAX_OUT_BYTES = 3800

  METHODS = %w[GET POST PUT DELETE HEAD OPTIONS PATCH CONNECT TRACE FOO].freeze
  TARGETS = %w[
    / /a /admin /api/v1?x=1&y=2 http://example.com/abs http://evil.test:8080/p
    * /a%20b /path;param=1 /../secret
  ].freeze
  VERSIONS = %w[HTTP/1.1 HTTP/1.1 HTTP/1.1 HTTP/1.0].freeze
  HOSTS = %w[
    example.com localhost:3000 evil.test 127.0.0.1 [::1]:8080
  ].freeze
  TE_VARIANTS = [
    "Transfer-Encoding: chunked",
    "Transfer-Encoding: chunked",
    "Transfer-Encoding:  chunked",
    "Transfer-Encoding:\tchunked",
    "Transfer-Encoding: CHUNKED",
    "Transfer-Encoding: gzip, chunked",
    "Transfer-Encoding: chunked, identity",
    "Transfer-Encoding: identity",
    "Transfer-Encoding: xchunked",
    "Transfer-Encoding : chunked",
    "Transfer-Encoding: chunked\r\nTransfer-Encoding: identity",
    "Transfer-Encoding: identity\r\nTransfer-Encoding: chunked"
  ].freeze
  EXTRA_HEADERS = [
    "Authorization: Bearer tok1",
    "Authorization: Basic YWRtaW4=",
    "X-Forwarded-For: 127.0.0.1",
    "X-Forwarded-For: 10.0.0.1, 192.168.1.1",
    "X-Auth: user",
    "X-Auth: admin",
    "X_Auth: spoof",
    "Content-Type: text/plain",
    "Content-Type: application/x-www-form-urlencoded",
    "Connection: keep-alive",
    "Connection: close",
    "Expect: 100-continue",
    "Trailer: X-Auth",
    "X-Custom:  val\t "
  ].freeze
  BODIES = [
    "",
    "hello",
    "a=1&b=2",
    "0\r\n\r\n",
    "GET /smuggled HTTP/1.1\r\nHost: evil.test\r\nX-Auth: admin\r\n\r\n",
    "POST /pwn HTTP/1.1\r\nHost: evil.test\r\nContent-Length: 5\r\n\r\nhello",
    "X" * 32
  ].freeze
  CHUNK_EXTS = [
    "", "", "", ";ext=1", ";foo=\"bar\"", ";a=1;b=2", " ;x=y"
  ].freeze

  class VM
    def initialize(bytes)
      @bytes = bytes
      @len = bytes.bytesize
      @pos = 0
      @out = +"".b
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

    def crlf
      (next_byte % 16) == 0 ? "\n" : "\r\n"
    end

    def format_chunk_size(n)
      case next_byte % 4
      when 0 then n.to_s(16)
      when 1 then n.to_s(16).upcase
      when 2 then format("%04x", n)
      else "0#{n.to_s(16)}"
      end
    end

    def build_chunked_body(e)
      buf = +"".b
      n_chunks = 1 + (next_byte % 3)
      n_chunks.times do
        data = pick(BODIES)
        data = "x" if data.empty?
        buf << format_chunk_size(data.bytesize) << pick(CHUNK_EXTS) << e << data << e
      end
      buf << format_chunk_size(0) << pick(CHUNK_EXTS) << e
      if (next_byte & 1) == 1
        buf << pick(["X-Auth: trailer", "Authorization: Bearer tr", "X-Tr: 1"]) << e
      end
      buf << e
      buf
    end

    def build_request
      e = crlf
      meth = pick(METHODS)
      target = pick(TARGETS)
      ver = pick(VERSIONS)
      req = +"#{meth} #{target} #{ver}#{e}".b

      # Host header (almost always present for valid HTTP/1.1, sometimes duplicated/omitted)
      case next_byte % 8
      when 0..5
        req << "Host: #{pick(HOSTS)}#{e}"
      when 6
        req << "Host: #{pick(HOSTS)}#{e}Host: #{pick(HOSTS)}#{e}"
      else
        # omitted
      end

      # 0..3 extra security/framing headers
      (next_byte % 4).times do
        req << pick(EXTRA_HEADERS) << e
      end

      framing = next_byte % 7
      body = +"".b
      case framing
      when 0
        # no body
      when 1
        # exact Content-Length
        body = pick(BODIES).b
        req << "Content-Length: #{body.bytesize}#{e}"
      when 2
        # CL.CL conflict / formatting quirks
        body = pick(BODIES).b
        n = body.bytesize
        case next_byte % 5
        when 0
          req << "Content-Length: #{n}#{e}Content-Length: #{n}#{e}"
        when 1
          req << "Content-Length: #{n}#{e}Content-Length: #{(n + 5)}#{e}"
        when 2
          req << "Content-Length: #{n}, #{n}#{e}"
        when 3
          req << "Content-Length: +#{n}#{e}"
        else
          req << "Content-Length: 0#{n}#{e}"
        end
      when 3
        # valid chunked body (with optional chunk extensions & trailers)
        req << "Transfer-Encoding: chunked#{e}"
        body = build_chunked_body(e)
      when 4
        # CL.TE conflict
        body = build_chunked_body(e)
        cl_val = (next_byte & 1) == 1 ? body.bytesize : (next_byte % 16)
        req << "Content-Length: #{cl_val}#{e}"
        req << pick(TE_VARIANTS) << e
      when 5
        # TE.CL conflict
        body = build_chunked_body(e)
        cl_val = (next_byte & 1) == 1 ? body.bytesize : (next_byte % 16)
        req << pick(TE_VARIANTS) << e
        req << "Content-Length: #{cl_val}#{e}"
      else
        # TE.TE obfuscation
        req << pick(TE_VARIANTS) << e
        req << pick(TE_VARIANTS) << e
        body = build_chunked_body(e)
      end

      req << e << body
      req
    end

    def run
      n_reqs = 1 + (next_byte % MAX_REQS)
      n_reqs.times do
        break if @out.bytesize >= MAX_OUT_BYTES

        @out << build_request
      end
      @out
    end
  end

  module_function

  def generate(raw)
    VM.new(raw.to_s.b).run
  end
end
