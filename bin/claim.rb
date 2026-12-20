#!/usr/bin/env ruby
# frozen_string_literal: true

require "digest"
require "fileutils"
require "json"
require "optparse"
require "securerandom"
require "time"

module FuzzClaim
  ROOT = File.expand_path("..", __dir__)
  DEFAULT_CLAIMS = File.join(ROOT, "bugs", "CLAIMS.jsonl")
  DEFAULT_SEALED_DIR = File.join(ROOT, "bugs", "claims")
  ID_WIDTH = 4

  module_function

  def load_claims(path)
    return [] unless File.file?(path)

    File.readlines(path, chomp: true).reject(&:empty?).map { |line| JSON.parse(line) }
  end

  def next_id(claims)
    max_num = claims.filter_map do |row|
      m = /\Aclaim-(\d+)\z/.match(row["id"].to_s)
      m[1].to_i if m
    end.max || 0
    format("claim-%0#{ID_WIDTH}d", max_num + 1)
  end

  def create!(input_path, claims_path:, sealed_dir:, label: nil, author: nil)
    statement = input_path == "-" ? $stdin.read : File.read(input_path)
    abort "Error: statement is empty." if statement.strip.empty?

    claims = load_claims(claims_path)
    id = next_id(claims)
    now = Time.now.utc.iso8601

    sealed = {
      "schema_version" => 1,
      "id" => id,
      "committed_at" => now,
      "nonce" => SecureRandom.hex(32),
      "statement" => statement
    }
    sealed["label"] = label unless label.to_s.empty?
    sealed["author"] = author unless author.to_s.empty?

    FileUtils.mkdir_p(sealed_dir)
    sealed_path = File.join(sealed_dir, "#{id}.sealed.json")
    File.write(sealed_path, "#{JSON.pretty_generate(sealed)}\n", perm: 0o600)

    digest = Digest::SHA256.file(sealed_path).hexdigest
    record = { "id" => id, "committed_at" => now, "sha256" => digest }

    FileUtils.mkdir_p(File.dirname(claims_path))
    File.open(claims_path, "a") { |f| f.puts(JSON.generate(record)) }

    puts "Created #{id}"
    puts "  Public commitment : #{claims_path} (sha256=#{digest})"
    puts "  Private preimage  : #{sealed_path} (KEEP PRIVATE & BACKED UP until disclosure)"
    0
  end

  def verify(sealed_path, claims_path:)
    abort "Error: file not found: #{sealed_path}" unless File.file?(sealed_path)

    digest = Digest::SHA256.file(sealed_path).hexdigest
    claims = load_claims(claims_path)
    match = claims.find { |row| row["sha256"] == digest }

    if match
      puts "VERIFIED: #{sealed_path}"
      puts "  id           : #{match["id"]}"
      puts "  committed_at : #{match["committed_at"]}"
      puts "  sha256       : #{digest}"
      0
    else
      warn "MISMATCH: no commitment in #{claims_path} matches sha256=#{digest}"
      1
    end
  end

  def list(claims_path:)
    claims = load_claims(claims_path)
    if claims.empty?
      puts "No claims recorded in #{claims_path}."
      return 0
    end
    claims.each { |row| puts "#{row["id"]}  #{row["committed_at"]}  #{row["sha256"]}" }
    0
  end

  def run(argv)
    opts = { claims: DEFAULT_CLAIMS, sealed_dir: DEFAULT_SEALED_DIR, label: nil, author: nil }
    parser = OptionParser.new do |o|
      o.banner = "Usage: #{$PROGRAM_NAME} <create FILE|- | verify FILE | list> [options]"
      o.on("--claims PATH", "Path to public CLAIMS.jsonl (default: bugs/CLAIMS.jsonl)") { |v| opts[:claims] = v }
      o.on("--sealed-dir DIR", "Directory for private *.sealed.json preimages") { |v| opts[:sealed_dir] = v }
      o.on("--label TEXT", "Private label stored ONLY inside the sealed preimage") { |v| opts[:label] = v }
      o.on("--author TEXT", "Optional author stored inside the sealed preimage") { |v| opts[:author] = v }
      o.on("-h", "--help", "Show help") { puts o; return 0 }
    end
    parser.order!(argv)
    cmd = argv.shift

    case cmd
    when "create"
      parser.parse!(argv)
      input = argv.shift || abort("Usage: #{$PROGRAM_NAME} create <FILE|-> [--label TEXT]")
      create!(input, claims_path: opts[:claims], sealed_dir: opts[:sealed_dir], label: opts[:label], author: opts[:author])
    when "verify"
      parser.parse!(argv)
      target = argv.shift || abort("Usage: #{$PROGRAM_NAME} verify <SEALED_FILE>")
      verify(target, claims_path: opts[:claims])
    when "list"
      parser.parse!(argv)
      list(claims_path: opts[:claims])
    else
      warn parser
      2
    end
  end
end

exit(FuzzClaim.run(ARGV)) if $PROGRAM_NAME == __FILE__
