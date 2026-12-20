# frozen_string_literal: true

# Rack::Multipart::Parser Fuzzing Harness (`:ruby_afl`).
#
# Targets `rack/rack` (`lib/rack/multipart/parser.rb`, `multipart.rb`,
# `generator.rb`, `query_parser.rb`, `utils.rb`, `media_type.rb`) with Prism AST
# edge instrumentation, CmpLog, IJON, unhandled-exception oracle (only
# `Rack::BadRequest` allowed on untrusted HTTP input), streaming chunk-size
# invariance (`BUFSIZE` vs 13B / 7B), CRLF-in-metadata checks, ReDoS time
# budget, and optional persistent Python `email.parser` differential oracle
# (`FUZZ_RACK_CHECK_PY_DIFF=1`).
#
# Input format:
#   Byte 0: flags
#     - bit 0: 1 = split payload on `\x00` into `content_type\x00body`,
#              0 = use default `"multipart/form-data; boundary=AaB03x"`
#     - bit 1: 1 = pass `content_length = body.bytesize` (BoundedIO), 0 = nil
#     - bit 2: 1 = check streaming chunk-size differential (1MB vs 13B / 7B)
#     - bit 3: 1 = use Rack::Multipart::ParamList, 0 = default_query_parser
#     - bit 4: 1 = chunk size 7, 0 = chunk size 13 (when bit 2 is set)
#   Bytes 1..N: multipart body (or `content_type\x00body`)

require "stringio"
require "strscan"
require "rack/multipart"

module RubyAflHarness
  DEFAULT_CT = "multipart/form-data; boundary=AaB03x"
  MEM_TMPFILE = ->(_filename, _content_type) { StringIO.new((+"").b) }
  PY_ORACLE_PATH = [
    ENV["FUZZ_RACK_PY_ORACLE"],
    File.expand_path("py_oracle.py", __dir__),
    "/ruby-fuzzer/harnesses/rack_multipart/py_oracle.py"
  ].compact.find { |p| File.file?(p) } || "/ruby-fuzzer/harnesses/rack_multipart/py_oracle.py"

  def self.warmup
    @qp = Rack::Utils.default_query_parser
    @check_chunk_diff = ENV.fetch("FUZZ_RACK_CHECK_CHUNK_DIFF", "1") != "0"
    @check_py_diff = ENV.fetch("FUZZ_RACK_CHECK_PY_DIFF", "0") != "0"
    @max_ms = ENV.fetch("FUZZ_RACK_MAX_MS", "50").to_f
    @py_io = nil
    @py_pid = nil
    sample = "--AaB03x\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--AaB03x--\r\n"
    Rack::Multipart::Parser.parse(StringIO.new(sample), sample.bytesize, DEFAULT_CT, MEM_TMPFILE, 1_048_576, @qp)
  end

  def self.canon(obj, depth = 0)
    return :__deep__ if depth > 64

    case obj
    when StringIO
      obj.rewind
      [:__file__, obj.read.b]
    when Hash
      obj.each_with_object({}) { |(k, v), h| h[k] = canon(v, depth + 1) }
    when Array
      obj.map { |x| canon(x, depth + 1) }
    when String
      [obj.encoding.name, obj.b]
    else
      obj
    end
  end

  def self.check_crlf_metadata(obj, depth = 0)
    return nil if depth > 32

    case obj
    when Hash
      if obj.key?(:filename) && obj[:filename].is_a?(String) && obj[:filename].b.match?(/[\r\n]/)
        return "crlf_in_filename: #{obj[:filename].inspect}"
      end
      if obj.key?(:type) && obj[:type].is_a?(String) && obj[:type].b.match?(/[\r\n]/)
        return "crlf_in_type: #{obj[:type].inspect}"
      end
      if obj.key?(:name) && obj[:name].is_a?(String) && obj[:name].b.match?(/[\r\n]/)
        return "crlf_in_name: #{obj[:name].inspect}"
      end

      obj.each do |k, v|
        if k.is_a?(String) && k.b.match?(/[\r\n]/)
          return "crlf_in_param_key: #{k.inspect}"
        end

        hit = check_crlf_metadata(v, depth + 1)
        return hit if hit
      end
    when Array
      obj.each do |v|
        hit = check_crlf_metadata(v, depth + 1)
        return hit if hit
      end
    end
    nil
  end

  def self.ensure_py_oracle
    # Spawn lazily per PID so AFL++ forkserver children never share a pipe FD.
    if @py_io && !@py_io.closed? && @py_pid == Process.pid
      return @py_io
    end

    @py_io = IO.popen(["python3", "-u", PY_ORACLE_PATH], "r+b")
    @py_io.sync = true
    @py_pid = Process.pid
    @py_io
  rescue StandardError
    @py_io = nil
    nil
  end

  def self.query_py_oracle(content_type, body)
    io = ensure_py_oracle
    return nil unless io

    ct_b = content_type.b
    body_b = body.b
    io.write([ct_b.bytesize, body_b.bytesize].pack("NN"))
    io.write(ct_b)
    io.write(body_b)
    io.flush

    len_buf = io.read(4)
    return nil unless len_buf && len_buf.bytesize == 4

    resp_len = len_buf.unpack1("N")
    resp = io.read(resp_len)
    return nil unless resp && resp.bytesize == resp_len && resp.bytesize >= 8

    status, defects, has_cte, _res, part_count = resp.unpack("CCCCN")
    pos = 8
    parts = []
    part_count.times do
      break if pos + 14 > resp.bytesize

      has_name, has_fn, name_len, fn_len, body_len = resp.byteslice(pos, 14).unpack("CCNNN")
      pos += 14
      name = has_name == 1 ? resp.byteslice(pos, name_len) : nil
      pos += name_len
      fn = has_fn == 1 ? resp.byteslice(pos, fn_len) : nil
      pos += fn_len
      payload = resp.byteslice(pos, body_len)
      pos += body_len
      parts << [name, fn, payload]
    end

    { status: status, defects: defects, has_cte: has_cte, parts: parts }
  rescue StandardError
    begin
      @py_io&.close
    rescue StandardError
      nil
    end
    @py_io = nil
    nil
  end

  def self.extract_rack_parts(param_list)
    return nil unless param_list.is_a?(Array)

    param_list.map do |name, val|
      if val.is_a?(Hash) && val[:tempfile].is_a?(StringIO)
        val[:tempfile].rewind
        [name.to_s.b, val[:filename]&.b, val[:tempfile].read.b]
      else
        [name.to_s.b, nil, val.to_s.b]
      end
    end
  end

  def self.check_python_diff(content_type, body, content_length)
    return nil if content_type.b.include?("\x00") || content_type.b.match?(/[\r\n]/)

    # Parse with ParamList (flat list, avoids QueryParser bracket-nesting diffs)
    st_r, res_r = parse_once(body, content_length, content_type, Rack::Multipart::Parser::BUFSIZE, Rack::Multipart::ParamList)
    py = query_py_oracle(content_type, body)
    return nil unless py
    return nil if py[:has_cte] != 0

    rack_parts = st_r == :ok ? extract_rack_parts(res_r) : nil
    return nil if st_r == :ok && rack_parts.nil?

    # Only compare parts that have a non-empty Content-Disposition name (Rack skips nameless parts unless multipart/mixed)
    rack_named = rack_parts&.select { |name, _fn, _body| !name.empty? }
    py_named = py[:parts].select { |name, _fn, _body| !name.nil? && !name.empty? }

    if py[:status] == 1 && py[:defects] == 0 && st_r == :ok
      # Both parsers accepted cleanly with zero defects — their extracted (name, body) pairs should agree.
      if rack_named.size != py_named.size
        return "py_part_count_diff: rack=#{rack_named.size} py=#{py_named.size}"
      end

      rack_named.each_with_index do |(rn, _rfn, rb), idx|
        pn, _pfn, pb = py_named[idx]
        name_match = if rn.end_with?("[]") && pn.end_with?("[]")
                       rn.split(";", 2).first.strip == pn.split(";", 2).first.strip
                     else
                       rn == pn
                     end
        if !name_match || rb != pb
          return "py_part_value_diff(idx=#{idx}): rack=[#{rn.inspect},#{rb.bytesize}B] py=[#{pn.inspect},#{pb.bytesize}B]"
        end
      end
    elsif py[:status] == 1 && py[:defects] == 0 && !py_named.empty? && st_r != :ok
      return "py_ok_but_rack_rejected: py_parts=#{py_named.size} rack=#{st_r}(#{res_r})"
    elsif py[:status] == 0 && st_r == :ok && !rack_named.empty?
      # Rack extracted parts from a Content-Type/body Python doesn't even consider multipart!
      return "py_not_multipart_but_rack_ok: rack_parts=#{rack_named.size} ct=#{content_type.inspect}"
    end

    nil
  rescue Rack::BadRequest
    nil
  end

  def self.parse_once(body, content_length, content_type, bufsize, qp)
    io = StringIO.new(body)
    info = Rack::Multipart::Parser.parse(io, content_length, content_type, MEM_TMPFILE, bufsize, qp)
    [:ok, info.params]
  rescue Rack::BadRequest => e
    [:bad_request, e.class]
  end

  def self.run(raw)
    return nil if raw.bytesize < 2

    flags = raw.getbyte(0)
    payload = raw.byteslice(1, raw.bytesize - 1)

    if (flags & 0x01) != 0
      sep = payload.index("\x00")
      if sep
        content_type = payload.byteslice(0, sep)
        body = payload.byteslice(sep + 1, payload.bytesize - sep - 1)
      else
        content_type = payload
        body = "".b
      end
    else
      content_type = DEFAULT_CT
      body = payload
    end

    content_length = (flags & 0x02) != 0 ? body.bytesize : nil
    check_chunk = @check_chunk_diff && (flags & 0x04) != 0
    qp = (flags & 0x08) != 0 ? Rack::Multipart::ParamList : @qp
    small_buf = (flags & 0x10) != 0 ? 7 : 13

    st1 = nil
    res1 = nil
    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    begin
      st1, res1 = parse_once(body, content_length, content_type, Rack::Multipart::Parser::BUFSIZE, qp)
    rescue StandardError, SystemStackError => e
      return "unexpected_exception: #{e.class}: #{e.message}"
    end
    elapsed_ms = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) * 1000.0

    if @max_ms > 0.0 && raw.bytesize <= 2048 && elapsed_ms > @max_ms
      return format("slow_parse_redos: %.1fms on %dB input", elapsed_ms, raw.bytesize)
    end

    if st1 == :ok
      crlf_err = check_crlf_metadata(res1)
      return crlf_err if crlf_err
    end

    if check_chunk
      st2 = nil
      res2 = nil
      begin
        st2, res2 = parse_once(body, content_length, content_type, small_buf, qp)
      rescue StandardError, SystemStackError => e
        return "unexpected_chunk_exception(buf=#{small_buf}): #{e.class}: #{e.message}"
      end

      if st1 != st2
        return "chunk_status_diff(buf=#{small_buf}): full=#{st1}(#{res1.inspect}) small=#{st2}(#{res2.inspect})"
      elsif st1 == :ok && canon(res1) != canon(res2)
        return "chunk_value_diff(buf=#{small_buf}): full=#{res1.class} small=#{res2.class}"
      end
    end

    if @check_py_diff
      py_err = check_python_diff(content_type, body, content_length)
      return py_err if py_err
    end

    nil
  end
end
