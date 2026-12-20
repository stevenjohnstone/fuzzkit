# frozen_string_literal: true

# Puma HTTP/1.1 C-Extension & `llhttp` Request-Smuggling Differential Harness (`puma`).
#
# Targets `puma/puma` (`ext/puma_http11/*.c` Ragel parser + `lib/puma/client.rb`
# Content-Length / Transfer-Encoding / chunked-body / pipelined framing) and
# compares parsed requests against AFL++-instrumented `nodejs/llhttp` v9.5.0
# (`AflFuzz.llhttp_parse_requests`) to catch:
#   - C memory safety / UB in `ext/puma_http11` and `llhttp` (under ASan/UBSan)
#   - HTTP Request Smuggling differentials (request count, body bytes, method,
#     request-target URI, and Host header disagreements)
#
# Input format:
#   Raw HTTP/1.1 byte stream (single or pipelined requests — no framing header
#   so HTTP/1.1 dictionary tokens and CmpLog work directly from offset 0!).

require "stringio"
require "uri"
require "puma/puma_http11"
require "puma/const"
require "puma/client"
require "puma/minissl"
begin
  require "llhttp_oracle"
rescue LoadError
  nil
end

module RubyAflHarness
  MAX_REQS = 16
  MAX_BODY_BYTES = 65_536
  CHECKED_HEADERS = [
    ["authorization", "HTTP_AUTHORIZATION"],
    ["x-forwarded-for", "HTTP_X_FORWARDED_FOR"],
    ["x-auth", "HTTP_X_AUTH"],
    ["content-type", "CONTENT_TYPE"]
  ].freeze

  # Static ECDSA P-256 self-signed test key/cert for in-memory MiniSSL fuzzing
  TEST_KEY_PEM = <<~PEM.freeze
    -----BEGIN PRIVATE KEY-----
    MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg+6jfayFywHTcfwYl
    pihP9JOpcVOWTkJl90hkiIULvaChRANCAAQ8cQlsgIQ39h/6SIeFVWWiA4E0LJFs
    lvvUm75V4w8/t5gLFHZb68L+3zI8FmuE9l1y8QoYQkhB6a0+qKfSktEA
    -----END PRIVATE KEY-----
  PEM

  TEST_CERT_PEM = <<~PEM.freeze
    -----BEGIN CERTIFICATE-----
    MIIBfDCCASOgAwIBAgIUbtFYwTI3XDUMsaW44my29qaktIcwCgYIKoZIzj0EAwIw
    FDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIxNjIzNTA0OFoXDTM2MTIxMzIz
    NTA0OFowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0D
    AQcDQgAEPHEJbICEN/Yf+kiHhVVlogOBNCyRbJb71Ju+VeMPP7eYCxR2W+vC/t8y
    PBZrhPZdcvEKGEJIQemtPqin0pLRAKNTMFEwHQYDVR0OBBYEFAM0ocsVN6ggNubg
    WMV+fJWTKEWMMB8GA1UdIwQYMBaAFAM0ocsVN6ggNubgWMV+fJWTKEWMMA8GA1Ud
    EwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIgTycAUYxmEaDqO3Jw/++t4Wby
    AyY1DOwiM+D71Wu36Q4CIB2va3b2fEz4L/HRfh0iLQItkmGmGcrKGvS87VtAkhb7
    -----END CERTIFICATE-----
  PEM

  # In-memory socket adapter for Puma::Client (zero TCP syscalls in persistent mode).
  class FakeSocket
    def initialize(data, max_chunk: nil)
      @data = data.b
      @pos = 0
      @max_chunk = max_chunk
      @closed = false
    end

    def to_io
      self
    end

    def closed?
      @closed
    end

    def close
      @closed = true
    end

    def peeraddr
      ["AF_INET", 12_345, "127.0.0.1", "127.0.0.1"]
    end

    def read_nonblock(maxlen, buf = nil, exception: true)
      if @pos >= @data.bytesize
        return nil unless exception

        raise EOFError, "end of file reached"
      end

      n = @max_chunk ? [maxlen, @max_chunk].min : maxlen
      chunk = @data.byteslice(@pos, n)
      @pos += chunk.bytesize
      if buf
        buf.replace(chunk)
        buf
      else
        chunk
      end
    end

    def wait_readable(_timeout = nil)
      @pos < @data.bytesize
    end

    def write(_str)
      0
    end

    def write_nonblock(str, exception: true)
      str.bytesize
    end
  end

  module LocalFilters
    def self.skip?(_kind, _raw, _puma_reqs, _ll_reqs)
      false
    end
  end

  def self.load_local_filters
    candidates = [
      File.expand_path("local_filters.rb", __dir__),
      File.expand_path("harnesses/puma/local_filters.rb", Dir.pwd),
      "/ruby-fuzzer/harnesses/puma/local_filters.rb"
    ]
    candidates.each do |path|
      if File.file?(path)
        require path
        break
      end
    end
  end

  def self.warmup
    load_local_filters
    @check_diff = ENV.fetch("FUZZ_PUMA_CHECK_DIFF", "1") != "0"
    @check_chunk_diff = ENV.fetch("FUZZ_PUMA_CHECK_CHUNK_DIFF", "1") != "0"
    @chunk_size = [ENV.fetch("FUZZ_PUMA_CHUNK_SIZE", "7").to_i, 1].max
    @skip_known = ENV.fetch("FUZZ_PUMA_SKIP_KNOWN", "1") != "0"
    @strict_exc = ENV["FUZZ_PUMA_CHECK_EXCEPTIONS"] == "1"

    sample = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    parse_puma_requests(sample)
    parse_puma_requests(sample, max_chunk: @chunk_size) if @check_chunk_diff
    AflFuzz.llhttp_parse_requests(sample) if defined?(AflFuzz) && AflFuzz.respond_to?(:llhttp_parse_requests)

    @ssl_ctx_none = build_ssl_ctx(verify_mode: Puma::MiniSSL::VERIFY_NONE, reuse: "off")
    @ssl_ctx_peer = build_ssl_ctx(verify_mode: Puma::MiniSSL::VERIFY_PEER, reuse: "dflt")
    client_hello = generate_client_hello
    exercise_minissl(client_hello) if client_hello
  end

  def self.build_ssl_ctx(verify_mode:, reuse:)
    ctx = Puma::MiniSSL::Context.new
    ctx.key_pem = TEST_KEY_PEM
    ctx.cert_pem = TEST_CERT_PEM
    ctx.verify_mode = verify_mode
    ctx.reuse = reuse
    ctx.check
    Puma::MiniSSL::SSLContext.new(ctx)
  end

  def self.generate_client_hello
    eng = Puma::MiniSSL::Engine.client
    eng.read
    eng.extract
  rescue StandardError
    nil
  end

  def self.drive_ssl_engine(eng, raw)
    # Split into 2 slices to exercise fragmented TLS records & BIO reassembly
    mid = raw.bytesize / 2
    slices = mid > 0 ? [raw.byteslice(0, mid), raw.byteslice(mid, raw.bytesize - mid)] : [raw]
    slices.each do |chunk|
      eng.inject(chunk)
      4.times do
        out = eng.read
        eng.extract
        break if out.nil?
      end
    end
    eng.init?
    eng.peercert
    eng.ssl_vers_st
    eng.write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok") unless eng.init?
    eng.extract
    eng.shutdown
  rescue Puma::MiniSSL::SSLError, IOError, EOFError, ArgumentError
    nil
  end

  def self.exercise_minissl(raw)
    return if raw.empty?

    drive_ssl_engine(Puma::MiniSSL::Engine.server(@ssl_ctx_none), raw)
    drive_ssl_engine(Puma::MiniSSL::Engine.server(@ssl_ctx_peer), raw)
    drive_ssl_engine(Puma::MiniSSL::Engine.client, raw)

    # Also exercise Puma::MiniSSL::Socket Ruby wrapper (lib/puma/minissl.rb)
    sock = Puma::MiniSSL::Socket.new(FakeSocket.new(raw), Puma::MiniSSL::Engine.server(@ssl_ctx_none))
    begin
      sock.read_nonblock(1024, exception: false)
      sock.ssl_version_state
      sock.peercert
    rescue Puma::MiniSSL::SSLError, IOError, EOFError, SystemCallError
      nil
    ensure
      begin
        sock.close
      rescue StandardError
        nil
      end
    end
  end

  # Parse all pipelined HTTP/1.1 requests using Puma::Client + Puma::HttpParser.
  # Returns [ok_bool, requests_array, unexpected_exc_or_nil].
  def self.parse_puma_requests(raw, max_chunk: nil)
    io = FakeSocket.new(raw, max_chunk: max_chunk)
    client = Puma::Client.new(io, {}, http_parser: Puma::HttpParser)
    client.http_content_length_limit = MAX_BODY_BYTES
    client.supported_http_methods = :any
    reqs = []
    ok = true
    unexpected = nil
    max_reads = max_chunk ? [(raw.bytesize / max_chunk) + 32, 2048].min : 32

    begin
      MAX_REQS.times do
        finished = false
        if !reqs.empty?
          client.reset
          finished = true if client.process_back_to_back_requests
        end
        unless finished
          max_reads.times do
            if client.try_to_finish
              finished = true
              break
            end
          end
        end
        break unless finished

        env = client.env
        body_io = client.body
        body = "".b
        if body_io && body_io.respond_to?(:rewind) && body_io.respond_to?(:read)
          body_io.rewind
          body = (body_io.read(MAX_BODY_BYTES) || "".b).b
        end

        hdrs = {}
        CHECKED_HEADERS.each do |name, env_key|
          val = env[env_key]
          hdrs[name] = val.b if val
        end

        reqs << {
          method: env["REQUEST_METHOD"].to_s.b,
          uri: env["REQUEST_URI"].to_s.b,
          version: env["HTTP_VERSION"].to_s.b,
          host: env["HTTP_HOST"]&.b,
          headers: hdrs,
          body: body
        }

        break unless client.has_back_to_back_requests? || io.wait_readable
      end
    rescue Puma::HttpParserError, Puma::HttpParserError501, Puma::ConnectionError, EOFError, IOError, ArgumentError, RangeError, EncodingError
      ok = false
    rescue StandardError => e
      ok = false
      unexpected = e
    ensure
      begin
        client.close
      rescue StandardError
        nil
      end
    end

    [ok, reqs, unexpected]
  end

  # Also exercise raw Puma::HttpParser directly in chunked feeds to maximize C coverage.
  def self.exercise_raw_parser(raw)
    parser = Puma::HttpParser.new
    env = {}
    parser.execute(env, raw, 0)
  rescue Puma::HttpParserError, Puma::HttpParserError501, ArgumentError, TypeError, EncodingError
    nil
  end

  def self.llhttp_header(headers, name)
    vals = []
    headers.each do |k, v|
      vals << v.b.gsub(/\A[ \t]+|[ \t]+\z/, "") if k.casecmp?(name)
    end
    return nil if vals.empty?

    vals.join(", ").b
  end

  def self.llhttp_host(headers)
    llhttp_header(headers, "host")
  end

  def self.check_smuggling_diff(raw, puma_reqs, ll_reqs)
    # 1. Request count mismatch on pipelined stream (classic smuggling!)
    if puma_reqs.size != ll_reqs.size
      return "http_smuggle_req_count: puma=#{puma_reqs.size} llhttp=#{ll_reqs.size}"
    end

    puma_reqs.each_with_index do |pr, i|
      lr = ll_reqs[i]
      # 2. Body byte mismatch (CL.TE / TE.CL / CL.CL / chunk framing!)
      if pr[:body] != lr[:body].b
        return "http_smuggle_body_diff[#{i}]: puma_len=#{pr[:body].bytesize} llhttp_len=#{lr[:body].bytesize}"
      end

      # 3. Method mismatch
      if pr[:method] != lr[:method].b
        return "http_smuggle_method_diff[#{i}]: puma=#{pr[:method].inspect} llhttp=#{lr[:method].inspect}"
      end

      # 4. Request-target URI mismatch
      if pr[:uri] != lr[:url].b
        return "http_smuggle_uri_diff[#{i}]: puma=#{pr[:uri].inspect} llhttp=#{lr[:url].inspect}"
      end

      # 5. Host header mismatch (skip when request-target is absolute-form,
      #    where RFC 9112 §3.2.2 requires Puma to override HTTP_HOST from the URI)
      unless lr[:url].b.match?(/\Ahttps?:\/\//i)
        ll_h = llhttp_host(lr[:headers])
        if pr[:host] != ll_h
          return "http_smuggle_host_diff[#{i}]: puma=#{pr[:host].inspect} llhttp=#{ll_h.inspect}"
        end
      end

      # 6. Security-relevant header mismatch (Authorization, X-Forwarded-For, X-Auth, Content-Type).
      #    Skip if llhttp saw an underscore variant (e.g. X_Auth) which Puma intentionally drops.
      CHECKED_HEADERS.each do |name, _env_key|
        puma_v = pr[:headers][name]
        ll_v = llhttp_header(lr[:headers], name)
        next if puma_v == ll_v

        # Ignore known CGI/Rack underscore-vs-hyphen normalization (e.g. X_Auth -> HTTP_X_AUTH)
        under = name.tr("-", "_")
        next if lr[:headers].any? { |k, _| k.casecmp?(under) }

        return "http_smuggle_header_diff[#{i}][#{name}]: puma=#{puma_v.inspect} llhttp=#{ll_v.inspect}"
      end
    end

    nil
  end

  def self.check_chunk_diff(puma_ok, puma_reqs, chunk_ok, chunk_reqs)
    if puma_ok != chunk_ok
      return "puma_chunk_status_diff: 1shot=#{puma_ok}(#{puma_reqs.size}) chunk#{@chunk_size}=#{chunk_ok}(#{chunk_reqs.size})"
    end

    if puma_reqs.size != chunk_reqs.size
      return "puma_chunk_req_count: 1shot=#{puma_reqs.size} chunk#{@chunk_size}=#{chunk_reqs.size}"
    end

    puma_reqs.each_with_index do |r1, i|
      r2 = chunk_reqs[i]
      if r1[:body] != r2[:body]
        return "puma_chunk_body_diff[#{i}]: 1shot_len=#{r1[:body].bytesize} chunk#{@chunk_size}_len=#{r2[:body].bytesize}"
      end
      if r1[:method] != r2[:method]
        return "puma_chunk_method_diff[#{i}]: 1shot=#{r1[:method].inspect} chunk#{@chunk_size}=#{r2[:method].inspect}"
      end
      if r1[:uri] != r2[:uri]
        return "puma_chunk_uri_diff[#{i}]: 1shot=#{r1[:uri].inspect} chunk#{@chunk_size}=#{r2[:uri].inspect}"
      end
      if r1[:version] != r2[:version]
        return "puma_chunk_version_diff[#{i}]: 1shot=#{r1[:version].inspect} chunk#{@chunk_size}=#{r2[:version].inspect}"
      end
      if r1[:host] != r2[:host]
        return "puma_chunk_host_diff[#{i}]: 1shot=#{r1[:host].inspect} chunk#{@chunk_size}=#{r2[:host].inspect}"
      end
    end

    nil
  end

  def self.run(raw)
    return nil if raw.empty?

    b0 = raw.getbyte(0)
    if (b0 >= 0x14 && b0 <= 0x17) || b0 == 0x80
      exercise_minissl(raw)
      return nil
    end

    exercise_raw_parser(raw)
    puma_ok, puma_reqs, unexpected = parse_puma_requests(raw)
    return "unexpected_exception: #{unexpected.class}: #{unexpected.message}" if @strict_exc && unexpected

    if @check_chunk_diff && raw.bytesize > @chunk_size
      chunk_ok, chunk_reqs, chunk_unexp = parse_puma_requests(raw, max_chunk: @chunk_size)
      return "chunk_unexpected_exception: #{chunk_unexp.class}: #{chunk_unexp.message}" if @strict_exc && chunk_unexp

      cdiff = check_chunk_diff(puma_ok, puma_reqs, chunk_ok, chunk_reqs)
      if cdiff && !(@skip_known && LocalFilters.skip?(:chunk_diff, raw, puma_reqs, chunk_reqs))
        return cdiff
      end
    end

    if @check_chunk_diff && raw.bytesize > 1 && raw.bytesize <= 512
      c1_ok, c1_reqs, c1_unexp = parse_puma_requests(raw, max_chunk: 1)
      return "chunk1_unexpected_exception: #{c1_unexp.class}: #{c1_unexp.message}" if @strict_exc && c1_unexp

      c1diff = check_chunk_diff(puma_ok, puma_reqs, c1_ok, c1_reqs)
      if c1diff && !(@skip_known && LocalFilters.skip?(:chunk_diff, raw, puma_reqs, c1_reqs))
        return "chunk1_#{c1diff}"
      end
    end

    # afl:ijon_max(puma_reqs.size)

    return nil unless @check_diff && defined?(AflFuzz) && AflFuzz.respond_to?(:llhttp_parse_requests)

    ll = AflFuzz.llhttp_parse_requests(raw)
    ll_ok = ll[:ok]
    ll_reqs = ll[:requests]

    # High-signal differential: both parsers accepted the stream cleanly with >= 1 complete request,
    # yet disagreed on request count, body framing, method, URI, or Host!
    if puma_ok && ll_ok && !puma_reqs.empty? && !ll_reqs.empty?
      diff = check_smuggling_diff(raw, puma_reqs, ll_reqs)
      if diff && !(@skip_known && LocalFilters.skip?(:smuggle, raw, puma_reqs, ll_reqs))
        return diff
      end
    end

    nil
  end
end
