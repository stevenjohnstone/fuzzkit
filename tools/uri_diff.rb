#!/usr/bin/env ruby
# frozen_string_literal: true

# Offline 5-way cross-language URI differential analyzer:
#   - Ruby URI::RFC3986_PARSER (default URI.parse)
#   - Ruby URI::RFC2396_PARSER
#   - Ruby Addressable::URI (if available in tmp/gems/addressable or installed)
#   - Python urllib.parse.urlsplit (if `python3` is available)
#   - Go net/url.Parse (if `go` is available)
#
# Usage:
#   ./tools/uri_diff.rb [options] PATH [PATH ...]
#   ./tools/uri_diff.rb tmp/fuzz-uri/afl/*/queue/
#   ./tools/uri_diff.rb --raw urls.txt

require "digest"
require "json"
require "open3"
require "optparse"
require "set"
require "tmpdir"
require "uri"

%w[tmp/gems/addressable/lib tmp/gems/public_suffix/lib].each do |rel|
  p = File.expand_path("../#{rel}", __dir__)
  $LOAD_PATH.unshift(p) if File.directory?(p) && !$LOAD_PATH.include?(p)
end

has_addressable = begin
  require "addressable/uri"
  true
rescue LoadError
  false
end

opts = {
  strip_header: true,
  max_samples: 25,
  json_out: nil,
  only_host_diffs: false,
  whatwg_roundtrip: false
}

OptionParser.new do |o|
  o.banner = "Usage: tools/uri_diff.rb [options] PATH [PATH ...]"
  o.on("--raw", "Do not strip 2-byte harness header (treat files as raw URIs or line lists)") { opts[:strip_header] = false }
  o.on("--host-only", "Only report host/authority disagreements (skip port/scheme-only diffs)") { opts[:only_host_diffs] = true }
  o.on("--whatwg-roundtrip", "Use Node.js WHATWG URL (ada) as reference oracle on raw vs URI#to_s vs Addressable#to_s") { opts[:whatwg_roundtrip] = true }
  o.on("--max-samples N", Integer, "Max sample diffs to print per category (default: 25)") { |v| opts[:max_samples] = v }
  o.on("--json FILE", "Write full JSON differential report to FILE") { |v| opts[:json_out] = v }
end.parse!(ARGV)

abort "Usage: tools/uri_diff.rb [options] PATH [PATH ...]" if ARGV.empty?

# Collect deduplicated candidate URI strings
uris = []
seen = Set.new

add_uri = lambda do |s|
  return if s.nil? || s.empty? || s.bytesize > 2048

  u8 = s.dup.force_encoding(Encoding::UTF_8)
  return unless u8.valid_encoding?
  return if seen.include?(u8)

  seen << u8
  uris << u8
end

ARGV.each do |arg|
  files = if File.directory?(arg)
            Dir.glob(File.join(arg, "**", "*")).select { |p| File.file?(p) && !File.basename(p).start_with?("README") }
          elsif File.file?(arg)
            [arg]
          else
            Dir.glob(arg).select { |p| File.file?(p) }
          end

  files.sort.each do |f|
    raw = File.binread(f)
    if opts[:strip_header]
      next if raw.bytesize < 3

      add_uri.call(raw.byteslice(2, raw.bytesize - 2))
    else
      raw.split("\n").each { |line| add_uri.call(line.chomp) }
    end
  end
end

puts "Loaded #{uris.size} unique UTF-8 candidate URI(s)."
exit 0 if uris.empty?

module UriDiff
  module_function

  def normalize_host(h)
    return nil if h.nil? || h.empty?

    h.downcase.sub(/\A\[(.*)\]\z/, '\1')
  end

  def parse_addressable_uri(s)
    u = Addressable::URI.parse(s)
    return nil unless u.is_a?(Addressable::URI)

    {
      "scheme" => u.scheme&.downcase,
      "userinfo" => u.userinfo,
      "host" => normalize_host(u.host),
      "port" => u.port
    }
  rescue Addressable::URI::InvalidURIError, ArgumentError, EncodingError
    nil
  end

  def parse_ruby_uri(parser, s)
    u = parser.parse(s)
    return nil unless u.is_a?(URI::Generic)

    {
      "scheme" => u.scheme&.downcase,
      "userinfo" => u.userinfo,
      "host" => normalize_host(u.host),
      "port" => u.port&.to_i
    }
  rescue URI::Error, ArgumentError, EncodingError, StandardError
    nil
  end

  def run_python_batch(uris)
    py = ENV["PYTHON3"] || %w[python3 /AFLplusplus/.venv/bin/python3].find { |p| system("command -v #{p} >/dev/null 2>&1") }
    return nil unless py

    script = <<~'PYTHON'
      import json, sys, urllib.parse
      for line in sys.stdin:
          s = json.loads(line)
          try:
              u = urllib.parse.urlsplit(s)
              port = None
              try:
                  port = u.port
              except ValueError:
                  print("null")
                  continue
              userinfo = None
              if u.username is not None:
                  userinfo = u.username if u.password is None else f"{u.username}:{u.password}"
              host = u.hostname.lower() if u.hostname else None
              print(json.dumps({
                  "scheme": u.scheme.lower() if u.scheme else None,
                  "userinfo": userinfo,
                  "host": host,
                  "port": port
              }))
          except Exception:
              print("null")
    PYTHON

    stdin_data = uris.map { |u| JSON.generate(u) }.join("\n") + "\n"
    out, err, st = Open3.capture3(py, "-c", script, stdin_data: stdin_data)
    unless st.success?
      warn "uri_diff.rb: python3 failed: #{err.lines.first}"
      return nil
    end
    out.lines.map { |l| JSON.parse(l) }
  end

  def run_node_whatwg_batch(uris, base: nil)
    return nil unless system("which node >/dev/null 2>&1")

    js_script = <<~'JS'
      const readline = require("readline");
      const base = process.argv[1] || null;
      const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
      rl.on("line", (line) => {
        if (!line) return;
        let s;
        try { s = JSON.parse(line); } catch { process.stdout.write("null\n"); return; }
        if (s === null) { process.stdout.write("null\n"); return; }
        try {
          const u = base ? new URL(s, base) : new URL(s);
          const scheme = u.protocol ? u.protocol.replace(/:$/, "").toLowerCase() : null;
          let host = u.hostname ? u.hostname.toLowerCase() : null;
          if (host && host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
          const port = u.port ? parseInt(u.port, 10) : null;
          let userinfo = null;
          if (u.username || u.password) {
            userinfo = u.password ? `${u.username}:${u.password}` : u.username;
          }
          process.stdout.write(JSON.stringify({ scheme, userinfo, host, port, href: u.href }) + "\n");
        } catch {
          process.stdout.write("null\n");
        }
      });
    JS

    stdin_data = uris.map { |u| JSON.generate(u) }.join("\n") + "\n"
    cmd = ["node", "-e", js_script]
    cmd << base if base
    out, err, st = Open3.capture3(*cmd, stdin_data: stdin_data)
    unless st.success?
      warn "uri_diff.rb: node runner failed: #{err.lines.first}"
      return nil
    end
    out.lines.map { |l| JSON.parse(l) }
  end

  def whatwg_diff_fields(a, b, only_host: false)
    return nil unless a && b

    fields = []
    fields << "host" if a["host"] != b["host"]
    unless only_host
      fields << "scheme" if a["scheme"] != b["scheme"]
      fields << "port" if a["port"] != b["port"]
      fields << "userinfo" if a["userinfo"] != b["userinfo"]
    end
    fields.empty? ? nil : fields
  end

  def run_go_batch(uris)
    return nil unless system("command -v go >/dev/null 2>&1")

    go_src = <<~'GO'
      package main
      import (
        "bufio"
        "encoding/json"
        "net/url"
        "os"
        "strconv"
        "strings"
      )
      type Res struct {
        Scheme   *string `json:"scheme"`
        Userinfo *string `json:"userinfo"`
        Host     *string `json:"host"`
        Port     *int    `json:"port"`
      }
      func strPtr(s string) *string {
        if s == "" { return nil }
        return &s
      }
      func main() {
        sc := bufio.NewScanner(os.Stdin)
        sc.Buffer(make([]byte, 1024*1024), 4*1024*1024)
        enc := json.NewEncoder(os.Stdout)
        for sc.Scan() {
          var s string
          if err := json.Unmarshal(sc.Bytes(), &s); err != nil {
            os.Stdout.WriteString("null\n")
            continue
          }
          u, err := url.Parse(s)
          if err != nil {
            os.Stdout.WriteString("null\n")
            continue
          }
          var ui *string
          if u.User != nil {
            v := u.User.String()
            ui = &v
          }
          var port *int
          if ps := u.Port(); ps != "" {
            if p, err := strconv.Atoi(ps); err == nil {
              port = &p
            }
          }
          res := Res{
            Scheme:   strPtr(strings.ToLower(u.Scheme)),
            Userinfo: ui,
            Host:     strPtr(strings.ToLower(u.Hostname())),
            Port:     port,
          }
          _ = enc.Encode(res)
        }
      }
    GO

    Dir.mktmpdir("uri_diff_go") do |dir|
      src_path = File.join(dir, "main.go")
      bin_path = File.join(dir, "uri_diff_go")
      File.write(src_path, go_src)
      _o, err, st = Open3.capture3("go", "build", "-o", bin_path, src_path)
      unless st.success?
        warn "uri_diff.rb: go build failed: #{err.lines.first}"
        return nil
      end
      stdin_data = uris.map { |u| JSON.generate(u) }.join("\n") + "\n"
      out, err, st = Open3.capture3(bin_path, stdin_data: stdin_data)
      unless st.success?
        warn "uri_diff.rb: go runner failed: #{err.lines.first}"
        return nil
      end
      out.lines.map { |l| JSON.parse(l) }
    end
  end
end

if opts[:whatwg_roundtrip]
  base = "https://base.invalid/a/b/"
  std_strs = uris.map do |s|
    u = URI::RFC3986_PARSER.parse(s)
    u.is_a?(URI::Generic) ? u.to_s : nil
  rescue URI::Error, ArgumentError, EncodingError
    nil
  end
  addr_strs = if has_addressable
                uris.map do |s|
                  u = Addressable::URI.parse(s)
                  u.is_a?(Addressable::URI) ? u.to_s : nil
                rescue Addressable::URI::InvalidURIError, ArgumentError, EncodingError
                  nil
                end
              else
                Array.new(uris.size)
              end
  addr_norm_strs = if has_addressable
                     uris.map do |s|
                       u = Addressable::URI.parse(s)
                       u.is_a?(Addressable::URI) ? u.normalize.to_s : nil
                     rescue Addressable::URI::InvalidURIError, Addressable::IDNA::InvalidLabel,
                            Addressable::IDNA::PunycodeBadInput, Addressable::IDNA::PunycodeBigOutput,
                            Addressable::IDNA::PunycodeOverflow, ArgumentError, EncodingError
                       nil
                     end
                   else
                     Array.new(uris.size)
                   end

  puts "Running Node.js WHATWG URL (ada) oracle on #{uris.size} inputs (base=#{base})..."
  w_raw = UriDiff.run_node_whatwg_batch(uris, base: base) || abort("node is required for --whatwg-roundtrip")
  w_std = UriDiff.run_node_whatwg_batch(std_strs, base: base)
  w_addr = UriDiff.run_node_whatwg_batch(addr_strs, base: base)
  w_anorm = UriDiff.run_node_whatwg_batch(addr_norm_strs, base: base)

  by_kind = Hash.new(0)
  samples = Hash.new { |h, k| h[k] = [] }

  uris.each_with_index do |raw, i|
    [
      ["raw vs ruby_uri.to_s", w_raw[i], w_std[i], std_strs[i]],
      ["raw vs addressable.to_s", w_raw[i], w_addr[i], addr_strs[i]],
      ["raw vs addressable.normalize.to_s", w_raw[i], w_anorm[i], addr_norm_strs[i]],
      ["ruby_uri.to_s vs addressable.to_s", w_std[i], w_addr[i], [std_strs[i], addr_strs[i]]]
    ].each do |label, a, b, serialized|
      next unless (fields = UriDiff.whatwg_diff_fields(a, b, only_host: opts[:only_host_diffs]))

      key = "#{label} (#{fields.join('+')})"
      by_kind[key] += 1
      if samples[key].size < opts[:max_samples]
        samples[key] << { raw: raw, serialized: serialized, a: a, b: b }
      end
    end
  end

  puts "\n=== WHATWG Reference-Oracle Round-Trip Differentials (#{by_kind.values.sum} total) ==="
  by_kind.sort_by { |_, n| -n }.each do |k, n|
    puts format("  %-52s %d", k, n)
  end
  by_kind.sort_by { |_, n| -n }.each do |k, _n|
    puts "\n--- #{k} (showing up to #{opts[:max_samples]}) ---"
    samples[k].first(5).each_with_index do |item, idx|
      puts format("  %2d. raw=%s", idx + 1, item[:raw].inspect[0, 100])
      puts "      ser=#{item[:serialized].inspect[0, 100]}"
      puts "      A:  #{item[:a].slice('scheme', 'userinfo', 'host', 'port').inspect}"
      puts "      B:  #{item[:b].slice('scheme', 'userinfo', 'host', 'port').inspect}"
    end
  end
  exit 0
end

results = {
  "ruby_3986" => uris.map { |s| UriDiff.parse_ruby_uri(URI::RFC3986_PARSER, s) },
  "ruby_2396" => uris.map { |s| UriDiff.parse_ruby_uri(URI::RFC2396_PARSER, s) }
}
if has_addressable
  results["addressable"] = uris.map { |s| UriDiff.parse_addressable_uri(s) }
end
if (py_res = UriDiff.run_python_batch(uris))
  results["python"] = py_res
end
if (go_res = UriDiff.run_go_batch(uris))
  results["go"] = go_res
end

puts "Active parsers: #{results.keys.join(', ')}"
results.each do |pname, arr|
  ok = arr.count { |x| !x.nil? }
  with_h = arr.count { |x| x && x["host"] }
  puts format("  %-12s parsed=%d (with_host=%d)", pname, ok, with_h)
end

diffs = []
by_kind = Hash.new(0)

uris.each_with_index do |uri, idx|
  r3986 = results["ruby_3986"][idx]
  next unless r3986

  results.each do |pname, arr|
    next if pname == "ruby_3986"

    other = arr[idx]
    next unless other

    r_host = r3986["host"]
    o_host = other["host"]
    next if r_host.nil? && o_host.nil?

    mismatches = []
    if r_host.nil? != o_host.nil?
      mismatches << (r_host.nil? ? "ruby_nil_host" : "other_nil_host")
    elsif r_host != o_host
      mismatches << "host"
    end

    if !opts[:only_host_diffs] && r_host && o_host
      mismatches << "userinfo" if r3986["userinfo"] != other["userinfo"]
      mismatches << "scheme" if r3986["scheme"] != other["scheme"]
      # Only compare explicit ports (Ruby fills default 80/443; Python/Go return nil for default)
      if r3986["port"] && other["port"] && r3986["port"] != other["port"]
        mismatches << "port"
      end
    end
    next if mismatches.empty?

    key = "ruby_3986 vs #{pname} (#{mismatches.join('+')})"
    by_kind[key] += 1
    diffs << {
      "uri" => uri,
      "pair" => "ruby_3986_vs_#{pname}",
      "fields" => mismatches,
      "ruby_3986" => r3986,
      pname => other
    }
  end
end

puts "\n=== Cross-Language URI Differentials (#{diffs.size} total) ==="
by_kind.sort_by { |_, c| -c }.each do |k, c|
  puts format("  %-45s %d", k, c)
end

unless diffs.empty?
  puts "\nSample differentials (up to #{opts[:max_samples]}):"
  diffs.first(opts[:max_samples]).each_with_index do |d, i|
    pname = d["pair"].sub("ruby_3986_vs_", "")
    puts format("  %2d. [%s] %s", i + 1, d["fields"].join("+"), d["uri"].inspect)
    puts "      ruby_3986: #{d['ruby_3986'].inspect}"
    puts "      #{pname}:     #{d[pname].inspect}"
  end
end

if opts[:json_out]
  File.write(opts[:json_out], JSON.pretty_generate({
    "total_uris" => uris.size,
    "parsers" => results.keys,
    "summary" => by_kind,
    "diffs" => diffs
  }) + "\n")
  puts "\nWrote JSON report -> #{opts[:json_out]}"
end
