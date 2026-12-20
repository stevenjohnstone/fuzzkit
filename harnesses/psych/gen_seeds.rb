#!/usr/bin/env ruby
# frozen_string_literal: true

# Seed corpus generator for the Psych YAML round-trip fuzzer (`campaigns/psych.rb`).
# Writes 2-byte-prefixed YAML seeds into ARGV[0], combining curated YAML 1.1/1.2
# edge cases with fixtures harvested from CRuby's test/psych/ directory.

require "fileutils"
require "digest"

out_dir = ARGV[0] or abort("Usage: gen_seeds.rb <output_dir>")
max_size = (ENV["FUZZ_MAX_INPUT_SIZE"] || "4096").to_i
ruby_dir = ENV["CORPUS_RUBY_DIR"]

FileUtils.mkdir_p(out_dir)

curated = [
  # Basic scalars, collections, and types
  [0x00, 0x00, "---\na: 1\nb: true\nc: null\nd: 3.14\n"],
  [0x01, 0x00, "---\nfoo: bar\nbaz:\n  - 1\n  - 2\n  - 3\n"],
  [0x02, 0x00, "---\ndefaults: &def\n  adapter: postgres\n  host: localhost\ndev:\n  <<: *def\n  database: dev\n"],
  [0x03, 0x00, "---\n&a\nk1: &v1 [1, 2]\nk2: *v1\n"],
  [0x04, 0x00, "---\nfrozen: [a, b, {c: d}]\n"],
  [0x08, 0x00, "---\nsym: :hello\nre: !ruby/regexp /abc/i\nrange: !ruby/range 1..10\ndate: 2026-12-10\ntime: 2026-12-10 12:34:56Z\n"],
  # Binary tag (safe default YAML 1.1) — both values and mapping keys (valid ASCII base64 "YQ==" = "a")
  [0x00, 0x00, "---\nbin: !binary |\n  R0lGODlhDAAMAIQAAP//9/X17unp5WZmZgAAAOfn515eXvPz7Y6OjuDg4J+fn5\n  OTk6enp56enmlpaWNjY6Ojo4SEhP/++f/++f/++f/++f/++f/++f/++f/++f/+\n  +f/++f/++f/++f/++f/++SH+Dk1hZGUgd2l0aCBHSU1QACwAAAAADAAMAAAFLC\n  AgjoEwnuNAFOhpEMTRiggcz4BNJHrv/zCFcLiwMWYNG84BwwEeECcgggoBADs=\n"],
  [0x00, 0x00, "--- !binary /w==\n"],
  [0x01, 0x00, "---\n!binary YQ==: 1\n"],
  [0x01, 0x00, "---\na: 1\n!binary YQ==: 2\n"],
  [0x03, 0x00, "---\n? !binary YQ==\n: &v [1, 2]\nb: *v\n"],
  [0x11, 0x00, "---\n!binary YQ==: 1\n---\nb: 2\n"],
  [0x31, 0x00, "---\n!binary YQ==: 1\n---\na: 2\n"],
  # Multiline block scalars & chomping
  [0x00, 0x04, "---\nlit: |\n  line 1\n  line 2\nfold: >-\n  folded\n  text\nkeep: |+\n  trailing\n\n"],
  # Complex keys & flow collections
  [0x00, 0x08, "---\n? [a, b]\n: {c: [1, 2, {d: e}]}\n? {x: 1}\n: y\n"],
  # YAML 1.1/1.2 directives & tags
  [0x20, 0x10, "%YAML 1.1\n%TAG !e! tag:example.com,2000:app/\n---\n!e!foo \"bar\"\n...\n"],
  [0x20, 0x00, "%YAML 1.2\n---\n- !!str 123\n- !!int \"42\"\n- !!float .inf\n- !!float -.inf\n- !!float .nan\n- !!bool yes\n- !!null ~\n"],
  # Multi-document stream & CI-style merge (modes 1 and 3)
  [0x10, 0x00, "---\na: 1\n---\nb: 2\n---\n- 3\n- 4\n...\n"],
  [0x31, 0x00, "---\njob:\n  script:\n    - echo 1\n  variables:\n    A: \"1\"\n---\njob:\n  variables:\n    B: \"2\"\n  stage: test\n"],
  [0x33, 0x00, "---\n.base: &b\n  image: ruby:4.1\n  tags: [linux]\n---\ntest:\n  <<: *b\n  script: [rake]\n"],
  # Canonical & emitter option variations
  [0x80, 0x15, "---\n\"quoted\\n\\t\\0\": 'single''quote'\nplain: 0x1a\noctal: 077\n"],
  [0x00, 0x2f, "---\nunicode: \"café 日本語 🚀\"\nescapes: \"\\u0041\\U0001F600\\x20\"\n"],
  # Edge cases: empty docs, comments, omap, set, pairs
  [0x00, 0x00, ""],
  [0x00, 0x00, "---\n"],
  [0x00, 0x00, "# comment only\n"],
  [0x00, 0x00, "--- !!set\n? a\n? b\n"],
  [0x00, 0x00, "--- !!omap\n- a: 1\n- b: 2\n"],
  [0x00, 0x00, "--- !!pairs\n- a: 1\n- a: 2\n"],
  # UTF-16 & binary encoding header flags
  [0x00, 0x40, "---\nkey: value\n"],
  [0x00, 0x80, "\xFF\xFE".b + "---\na: 1\n".encode("UTF-16LE").b],
  [0x00, 0xC0, "\xFE\xFF".b + "---\na: 1\n".encode("UTF-16BE").b]
].freeze

count = 0
write_seed = lambda do |hdr0, hdr1, body|
  bytes = [hdr0, hdr1].pack("CC") + body.b
  return if bytes.bytesize > max_size

  digest = Digest::SHA256.hexdigest(bytes)[0, 12]
  path = File.join(out_dir, "seed_#{digest}.yaml")
  return if File.exist?(path)

  File.binwrite(path, bytes)
  count += 1
end

curated.each { |h0, h1, body| write_seed.call(h0, h1, body) }

# Harvest real YAML fixtures from libfyaml/libyaml test suites (if present in build dir)
# and heredoc YAML snippets from CRuby's test/psych/ tree.
build_dir = File.expand_path("../build", out_dir)
yaml_test_dirs = [
  File.join(build_dir, "libfyaml-src", "test"),
  File.join(build_dir, "libyaml-src", "tests")
]
yaml_test_dirs.each do |ydir|
  next unless Dir.exist?(ydir)

  Dir.glob(File.join(ydir, "**", "*.{yml,yaml}")).sort.each do |f|
    next unless File.file?(f) && File.size(f) <= max_size - 2

    body = File.binread(f)
    next if body.empty?

    write_seed.call(0x00, 0x00, body)
    write_seed.call(0x03, 0x00, body)
  end
end

if ruby_dir && Dir.exist?(ruby_dir)
  psych_test = File.join(ruby_dir, "test", "psych")
  if Dir.exist?(psych_test)
    Dir.glob(File.join(psych_test, "**", "*.{yml,yaml}")).sort.each do |f|
      next unless File.file?(f) && File.size(f) <= max_size - 2

      body = File.binread(f)
      write_seed.call(0x00, 0x00, body)
      write_seed.call(0x20, 0x00, body)
    end

    # Extract YAML heredocs (<<~?['"]?(?:YAML|EOYML|eoyml|eoyaml)['"]?) from test_*.rb
    heredoc_re = /<<[-~]?['"]?(eoyml|eoyaml|YAML|EOYML|EOYAML)['"]?[^\n]*\n(.*?)^\s*\1\b/m
    Dir.glob(File.join(psych_test, "**", "*.rb")).sort.each do |rb|
      next unless File.file?(rb)

      src = File.binread(rb)
      src.scan(heredoc_re) do |_tag, body|
        next if body.empty? || body.bytesize > max_size - 2
        next if body.include?("\#{") # skip interpolated Ruby heredocs

        write_seed.call(0x00, 0x00, body)
        write_seed.call(0x0b, 0x00, body) # symbolize_names + aliases + Rails permitted_classes
      end
    end
  end
end

puts "[psych-seeds] Wrote #{count} seeds to #{out_dir}"
