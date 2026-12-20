# frozen_string_literal: true

# Net::HTTP Wire-Protocol & Header Fuzzing Harness (`:ruby_afl`).
#
# Targets Ruby's `lib/net/http/**/*.rb` + `lib/net/protocol.rb` + `ext/zlib`
# with Prism AST edges, `# afl:ijon_*`, RedQueen/CmpLog, and Prism autodict.
#
# Input format:
#   Byte 0: flags (bits 0..1: mode 0..2; bit 3: strict_exc)
#   Byte 1: sub-flags
#   Bytes 2..N: raw HTTP/1.x response, header block, or request path/header payload

require "stringio"
require "zlib"
require "net/http"

module RubyAflHarness
  MAX_BODY_BYTES = 65_536

  EXPECTED_ERRORS = [
    Net::ProtocolError,
    Net::HTTPExceptions,
    Net::HTTPBadResponse,
    Net::HTTPHeaderSyntaxError,
    Zlib::Error,
    ArgumentError,
    EncodingError,
    EOFError,
    IOError,
    RangeError,
    SystemStackError,
    NoMemoryError
  ].freeze

  class FuzzIO
    def initialize(str, max_chunk: nil)
      @io = StringIO.new(str.b)
      @max_chunk = max_chunk
    end

    def read_nonblock(len, buf = nil, exception: true)
      n = @max_chunk ? [len, @max_chunk].min : len
      res = @io.read(n, buf)
      return res if res

      exception ? raise(EOFError) : nil
    end

    def write(str)
      @io.write(str)
    end

    def closed?
      @io.closed?
    end

    def close
      @io.close
    end

    def wait_readable(_timeout = nil)
      false
    end
  end

  def self.warmup
    @check_strict_exc = ENV.fetch("FUZZ_HTTP_CHECK_EXCEPTIONS", "0") == "1"
    @check_chunk_diff = ENV.fetch("FUZZ_HTTP_CHECK_CHUNK_DIFF", "1") != "0"
    @chunk_size = [ENV.fetch("FUZZ_HTTP_CHUNK_SIZE", "7").to_i, 1].max

    raw = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    parse_http_response(raw)
    parse_http_response(raw, max_chunk: @chunk_size) if @check_chunk_diff
  end

  def self.check_http_request_splitting(wire, expected_extra_headers)
    head, tail = wire.split("\r\n\r\n", 2)
    return "http_req_split_trailing_body: #{tail.inspect[0, 120]}" if tail && !tail.empty?
    return nil unless head

    lines = head.split("\r\n", -1)
    return "http_req_empty_head" if lines.empty?

    req_line = lines.first
    return "http_req_bare_cr_or_lf_in_reqline: #{req_line.inspect}" if req_line.include?("\r") || req_line.include?("\n")

    hdr_lines = lines[1..] || []
    hdr_lines.each do |hl|
      return "http_req_bare_cr_or_lf_in_header: #{hl.inspect}" if hl.include?("\r") || hl.include?("\n")
      return "http_req_smuggled_header_line: #{hl.inspect}" unless hl.include?(":")
    end

    max_expected = 4 + expected_extra_headers
    if hdr_lines.size > max_expected
      return "http_req_injected_header_count: #{hdr_lines.size} > #{max_expected} (#{head.inspect[0, 160]})"
    end
    nil
  end

  def self.parse_http_response(payload, max_chunk: nil)
    buf = Net::BufferedIO.new(FuzzIO.new(payload, max_chunk: max_chunk))
    resp = Net::HTTPResponse.read_new(buf)
    # afl:ijon_set(resp.code.to_i)
    resp.content_length
    resp.content_type
    resp.chunked?
    resp.range
    resp.content_range
    body = "".b
    truncated = false
    resp.reading_body(buf, true) do
      resp.read_body do |chunk|
        if body.bytesize + chunk.bytesize >= MAX_BODY_BYTES
          remaining = MAX_BODY_BYTES - body.bytesize
          body << chunk.byteslice(0, remaining).b if remaining > 0
          truncated = true
          break
        end
        body << chunk.b
      end
    end
    # afl:ijon_max(body.bytesize)
    headers = resp.to_hash.transform_values { |vs| vs.map(&:b) }.sort.to_h
    [
      :ok,
      {
        code: resp.code.to_s.b,
        http_version: resp.http_version.to_s.b,
        headers: headers,
        body: body,
        truncated: truncated
      }
    ]
  rescue *EXPECTED_ERRORS => e
    [:err, e.class]
  rescue StandardError => e
    [:unexpected, e]
  end

  def self.run_http_response(payload)
    st1, res1 = parse_http_response(payload)
    raise res1 if st1 == :unexpected

    return nil unless @check_chunk_diff && payload.bytesize > @chunk_size

    st2, res2 = parse_http_response(payload, max_chunk: @chunk_size)
    raise res2 if st2 == :unexpected

    if st1 != st2
      d1 = st1 == :err ? res1 : res1[:code]
      d2 = st2 == :err ? res2 : res2[:code]
      return "http_chunk_status_diff: 1shot=#{st1}(#{d1}) chunk#{@chunk_size}=#{st2}(#{d2})"
    end
    return nil unless st1 == :ok

    if res1[:code] != res2[:code]
      return "http_chunk_code_diff: 1shot=#{res1[:code].inspect} chunk#{@chunk_size}=#{res2[:code].inspect}"
    end
    if res1[:http_version] != res2[:http_version]
      return "http_chunk_version_diff: 1shot=#{res1[:http_version].inspect} chunk#{@chunk_size}=#{res2[:http_version].inspect}"
    end
    if res1[:headers] != res2[:headers]
      return "http_chunk_headers_diff: 1shot=#{res1[:headers].keys.inspect} chunk#{@chunk_size}=#{res2[:headers].keys.inspect}"
    end
    if res1[:body] != res2[:body]
      return "http_chunk_body_diff: 1shot_len=#{res1[:body].bytesize} chunk#{@chunk_size}_len=#{res2[:body].bytesize}"
    end
    nil
  end

  def self.run_http_request_oracle(payload, sub)
    parts = payload.split("\x00".b, 3)
    path = parts[0] || "/"
    hname = parts[1] || "X-Fuzz"
    hval = parts[2] || path

    req = Net::HTTP::Get.new(path)
    extra = 0
    if (sub & 0x01) != 0 && !hname.empty?
      req[hname] = hval
      extra = 1
    end
    out = StringIO.new("".b)
    req.exec(out, "1.1", req.path)
    check_http_request_splitting(out.string, extra)
  end

  def self.run_http_headers(payload)
    req = Net::HTTP::Get.new("/")
    payload.split("\n", 16).each do |line|
      k, v = line.split(":", 2)
      next unless k && v && !k.strip.empty?

      req[k.strip] = v.strip
    end
    req.content_length
    req.content_type
    req.type_params
    req.range
    req.content_range
    req.chunked?
    nil
  end

  def self.run(raw)
    return nil if raw.bytesize < 3

    flags = raw.getbyte(0)
    sub = raw.getbyte(1)
    mode = flags % 3
    strict_exc = (flags & 0x08) != 0 || @check_strict_exc
    payload = raw.byteslice(2, raw.bytesize - 2)

    begin
      case mode
      when 0
        return run_http_response(payload)
      when 1
        return run_http_request_oracle(payload, sub)
      when 2
        return run_http_headers(payload)
      end
    rescue *EXPECTED_ERRORS
      return nil
    rescue StandardError => e
      return "unexpected_exception: #{e.class}: #{e.message}" if strict_exc
    end
    nil
  end
end
