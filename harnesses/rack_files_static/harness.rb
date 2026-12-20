# frozen_string_literal: true

# Rack File-Serving & Routing Fuzzing Harness (`:ruby_afl`).
#
# Targets `Rack::Static`, `Rack::Files`, `Rack::Directory`, `Rack::URLMap`,
# `Rack::Sendfile`, and `Rack::Utils.get_byte_ranges` with:
#   - Sandbox escape oracle (secret sibling `/public/css-secret.env`,
#     outside-prefix `/public/secret.txt`, and parent `/secret.txt`)
#   - Response header CRLF/NUL injection oracle
#   - Sendfile X-Accel-Redirect escape & header injection oracle
#   - Rack::Directory HTML/XSS (`javascript:` / `<script`) oracle
#   - Byte-range amplification & ReDoS time-budget oracle
#   - Unhandled-exception oracle (only Rack::BadRequest allowed)
#
# Input format:
#   Byte 0: flags
#     - bits 0..2: target mode (0=Static, 1=Files, 2=Directory, 3=URLMap, 4=Sendfile)
#     - bit 3:     1 = HEAD, 0 = GET
#     - bit 4:     1 = gzip/alt variant
#   Bytes 1..N: `\x00`-separated fields:
#     field 0: PATH_INFO
#     field 1: mode-specific header (HTTP_RANGE / SCRIPT_NAME / HTTP_HOST / HTTP_X_ACCEL_MAPPING)
#     field 2: mode-specific header 2 (HTTP_ACCEPT_ENCODING / HTTP_IF_MODIFIED_SINCE / HTTP_X_SENDFILE_TYPE)

require "fileutils"
require "stringio"
require "strscan"
require "rack"

module RubyAflHarness
  FALLBACK_APP = ->(_env) { [404, { "content-type" => "text/plain" }, ["FALLBACK"]] }
  ALLOWED_METHODS = %w[GET HEAD].freeze

  def self.warmup
    @max_ms = ENV.fetch("FUZZ_RACK_MAX_MS", "50").to_f
    @sandbox = File.join("/tmp", "fuzz_rack_fs_#{Process.pid}")
    setup_sandbox(@sandbox)

    public_dir = File.join(@sandbox, "public")
    css_dir = File.join(public_dir, "css")

    @files_app = Rack::Files.new(css_dir)
    @static_app = Rack::Static.new(
      FALLBACK_APP,
      urls: ["/css"],
      root: public_dir,
      index: "index.html",
      gzip: true,
      cascade: true
    )
    @static_hash_app = Rack::Static.new(
      FALLBACK_APP,
      urls: { "/alias" => "css/ok.txt", "/css" => "css/index.html" },
      root: public_dir
    )
    @dir_app = Rack::Directory.new(css_dir)
    @urlmap_app = Rack::URLMap.new(
      "/css" => @files_app,
      "https://example.com/app" => @files_app,
      "/" => FALLBACK_APP
    )
    @sendfile_app = Rack::Sendfile.new(
      @files_app,
      "X-Accel-Redirect",
      [[css_dir, "/internal/css"]]
    )

    # Warm up code paths
    @static_app.call(base_env("/css/ok.txt"))
    @files_app.call(base_env("/ok.txt"))
    @dir_app.call(base_env("/"))
    @urlmap_app.call(base_env("/css/ok.txt"))
    @sendfile_app.call(base_env("/ok.txt"))
  end

  def self.setup_sandbox(dir)
    FileUtils.rm_rf(dir)
    pub = File.join(dir, "public")
    css = File.join(pub, "css")
    sub = File.join(css, "sub")
    FileUtils.mkdir_p(sub)

    # Dynamic canary (not a static literal) so AFL autodict cannot echo it into PATH_INFO.
    @canary = "LEAK_#{Process.pid}_#{rand(1_000_000_000)}"

    # Forbidden files outside /public/css/
    File.write(File.join(dir, "secret.txt"), "#{@canary}_PARENT")
    File.write(File.join(pub, "secret.txt"), "#{@canary}_OUTSIDE_CSS")
    File.write(File.join(pub, "css-secret.env"), "#{@canary}_SIBLING_PREFIX")

    # Allowed files inside /public/css/
    File.write(File.join(css, "ok.txt"), "PUBLIC_OK_DATA_" * 16)
    File.binwrite(File.join(css, "ok.txt.gz"), "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00".b)
    File.write(File.join(css, "index.html"), "<html>INDEX_OK</html>")
    File.write(File.join(sub, "nested.txt"), "NESTED_OK")
    File.write(File.join(css, "javascript:alert(1)"), "JS_NAME_OK")
  end

  def self.base_env(path_info, method: "GET")
    {
      "REQUEST_METHOD" => method,
      "SCRIPT_NAME" => +"",
      "PATH_INFO" => path_info.dup,
      "QUERY_STRING" => +"",
      "SERVER_NAME" => "example.com",
      "SERVER_PORT" => "80",
      "HTTP_HOST" => "example.com",
      "rack.url_scheme" => "http",
      "rack.input" => StringIO.new((+"").b),
      "rack.errors" => StringIO.new((+"").b)
    }
  end

  def self.read_body(body)
    out = (+"").b
    body.each do |chunk|
      out << chunk.to_s.b
      break if out.bytesize > 16_384
    end
    out
  ensure
    body.close if body.respond_to?(:close)
  end

  def self.check_response(mode_name, status, headers, body_str, is_dir: false, is_sendfile: false)
    if headers.is_a?(Hash)
      headers.each do |k, v|
        if k.to_s.b.match?(/[\r\n\x00]/)
          return "#{mode_name}_header_key_injection: #{k.inspect}"
        end
        vals = v.is_a?(Array) ? v : [v]
        vals.each do |val|
          if val.to_s.b.match?(/[\r\n\x00]/)
            return "#{mode_name}_header_val_injection(#{k}): #{val.inspect}"
          end
        end
      end

      if is_sendfile
        accel = headers["x-accel-redirect"] || headers["X-Accel-Redirect"]
        if accel && !accel.to_s.start_with?("/internal/css/")
          return "sendfile_accel_escape: #{accel.inspect}"
        end
      end
    end

    if (status == 200 || status == 206) && body_str.include?(@canary)
      return "#{mode_name}_sandbox_escape(status=#{status}): #{body_str[0, 80].inspect}"
    end

    if mode_name == "files" && status == 206 && body_str.bytesize > 4096
      return "files_range_amplification: #{body_str.bytesize}B for 240B file"
    end

    if is_dir && status == 200
      if body_str.match?(/href=["']\s*javascript:/i)
        return "directory_xss_javascript_href"
      end
      if body_str.match?(/<script\b/i)
        return "directory_xss_script_tag"
      end
    end

    nil
  end

  def self.run(raw)
    return nil if raw.bytesize < 2

    flags = raw.getbyte(0)
    mode = flags & 0x07
    method = (flags & 0x08) != 0 ? "HEAD" : "GET"
    alt = (flags & 0x10) != 0

    parts = raw.byteslice(1, raw.bytesize - 1).split("\x00".b, 3)
    path_info = (parts[0] || "").dup
    extra1 = parts[1]
    extra2 = parts[2]

    env = base_env(path_info, method: method)
    app = nil
    mode_name = nil
    is_dir = false
    is_sendfile = false

    case mode
    when 0
      mode_name = alt ? "static_hash" : "static"
      app = alt ? @static_hash_app : @static_app
      env["HTTP_RANGE"] = extra1 if extra1 && !extra1.empty?
      env["HTTP_ACCEPT_ENCODING"] = extra2 if extra2 && !extra2.empty?
    when 1
      mode_name = "files"
      app = @files_app
      env["HTTP_RANGE"] = extra1 if extra1 && !extra1.empty?
      env["HTTP_IF_MODIFIED_SINCE"] = extra2 if extra2 && !extra2.empty?
    when 2
      mode_name = "directory"
      app = @dir_app
      is_dir = true
      env["SCRIPT_NAME"] = extra1.dup if extra1 && !extra1.empty?
    when 3
      mode_name = "urlmap"
      app = @urlmap_app
      env["HTTP_HOST"] = extra1 if extra1 && !extra1.empty?
      env["SCRIPT_NAME"] = extra2.dup if extra2 && !extra2.empty?
    when 4
      mode_name = "sendfile"
      app = @sendfile_app
      is_sendfile = true
      env["HTTP_X_ACCEL_MAPPING"] = extra1 if extra1 && !extra1.empty?
      env["HTTP_X_SENDFILE_TYPE"] = extra2 if extra2 && !extra2.empty?
    else
      # Modes 5..7: direct get_byte_ranges + Static
      mode_name = "static"
      app = @static_app
      if extra1 && !extra1.empty?
        begin
          ranges = Rack::Utils.get_byte_ranges(extra1, 240)
          if ranges.is_a?(Array) && ranges.size > 256
            return "get_byte_ranges_excessive: #{ranges.size} ranges"
          end
        rescue Rack::BadRequest
          nil
        rescue StandardError, SystemStackError => e
          return "get_byte_ranges_exception: #{e.class}: #{e.message}"
        end
      end
    end

    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    status = nil
    headers = nil
    body_str = nil
    begin
      status, headers, body = app.call(env)
      body_str = read_body(body)
    rescue Rack::BadRequest
      return nil
    rescue StandardError, SystemStackError => e
      return "#{mode_name}_unexpected_exception: #{e.class}: #{e.message}"
    end
    elapsed_ms = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) * 1000.0

    if @max_ms > 0.0 && raw.bytesize <= 2048 && elapsed_ms > @max_ms
      return format("%s_slow_redos: %.1fms on %dB input", mode_name, elapsed_ms, raw.bytesize)
    end

    check_response(mode_name, status, headers, body_str, is_dir: is_dir, is_sendfile: is_sendfile)
  end
end
