#!/usr/bin/env ruby
# frozen_string_literal: true

# Seed corpus generator for `jmespath` (`jmespath/jmespath.rb`).
# Harvests expressions from `tmp/gems/jmespath/spec/compliance/*.json` plus
# edge-case JMESPath expressions targeting lexer, parser, optimizer, functions,
# slicing, projections, and hardening paths.

require "fileutils"
require "json"

out_dir = ARGV[0] || abort("Usage: #{$PROGRAM_NAME} <output_dir> [max_size]")
max_size = Integer(ARGV[1] || "4096")
FileUtils.mkdir_p(out_dir)

seen = {}
idx = 0

write_seed = lambda do |flags, payload|
  raw = (+"").b
  raw << (flags & 0xff)
  raw << payload.b
  return if raw.bytesize < 2 || raw.bytesize > max_size
  return if seen[raw]

  seen[raw] = true
  idx += 1
  File.binwrite(File.join(out_dir, format("seed_%05d", idx)), raw)
end

# 1. Harvest official JMESPath compliance test expressions
compliance_dir = [
  File.expand_path("../../tmp/gems/jmespath/spec/compliance", __dir__),
  File.expand_path("tmp/gems/jmespath/spec/compliance"),
  "/ruby-fuzzer/tmp/gems/jmespath/spec/compliance"
].find { |d| File.directory?(d) }
if compliance_dir
  Dir.glob(File.join(compliance_dir, "*.json")).sort.each do |path|
    suites = begin
      JSON.parse(File.read(path))
    rescue JSON::ParserError
      next
    end
    suites.each do |suite|
      given_json = begin
        JSON.generate(suite["given"])
      rescue JSON::GeneratorError
        "{}"
      end
      (suite["cases"] || []).each_with_index do |tc, ci|
        expr = tc["expression"]
        next unless expr.is_a?(String) && !expr.empty?

        # Mode with compliance given JSON embedded after NUL (ds_idx = 7)
        flags_embedded = 7 | ((ci & 1) << 3) | (1 << 4)
        write_seed.call(flags_embedded, "#{expr}\x00#{given_json}")

        # Mode against built-in fixture datasets (0..6) with opt + cache diff
        flags_fixture = (ci % 7) | ((ci & 1) << 3) | (1 << 4) | (1 << 5)
        write_seed.call(flags_fixture, expr)
      end
    end
  end
end

# 2. Hand-crafted edge cases (functions, slices, pipes, literals, projections, comparators)
edge_exprs = [
  "a.b.c",
  "foo[*].bar",
  "foo[?bar > `1`].name",
  "foo[?bar == `null`].tags[]",
  "nested[][]",
  "nums[::-1]",
  "nums[0:10:2]",
  "nums[::0]",
  "nums[99999999999999999999]",
  "nums[-99999999999999999999:99999999999999999999:1]",
  "sort_by(foo, &name)",
  "sort_by(foo, &bar)",
  "max_by(foo, &bar)",
  "min_by(foo, &bar)",
  "map(&bar, foo)",
  "merge(`{\"a\":1}`, `{\"b\":2}`, a)",
  "join(',', strs)",
  "to_string(`1e999`)",
  "to_number('1e999')",
  "to_number('-0.0')",
  "to_array(@)",
  "ceil(`1e308`)",
  "floor(`-1e308`)",
  "abs(`-99999999999999999999`)",
  "avg(nums)",
  "sum(nums)",
  "keys(@)",
  "values(@)",
  "length(@)",
  "reverse(nums)",
  "reverse('abcdef')",
  "contains(strs, 'alpha')",
  "starts_with('hello', 'he')",
  "ends_with('hello', 'lo')",
  "not_null(null, a.missing, `[]`)",
  "type(@)",
  "{x: a.b.c, y: nums[0], z: [foo[*].name]}",
  "[a.b.c, foo[0].bar, !flag, a || b, a && b]",
  "`{\"a\": [1, 2, 3]}` | @ == @",
  "[@,@] | [@,@] | [@,@] | length(@)",
  "'raw\\'string\\\\'",
  "\"quoted\\\"string\\u0041\"",
  "\"\\uD83D\\uDE80\"",
  "a.b | @ | [0]",
  "*.*"
].freeze

edge_exprs.each_with_index do |expr, i|
  write_seed.call((i % 7) | (1 << 4) | (1 << 5), expr)
  write_seed.call((i % 7) | (1 << 3) | (1 << 4) | (1 << 5), expr)
end

puts "Generated #{idx} JMESPath seeds in #{out_dir}"
