#!/usr/bin/env ruby
# frozen_string_literal: true

# Seed corpus generator for `jmespath_data` (raw untrusted JSON against
# trusted JMESPath expressions).

require "fileutils"
require "json"
require_relative "trusted_expressions"

out_dir = ARGV[0] || abort("Usage: #{$PROGRAM_NAME} <output_dir> [max_size]")
max_size = Integer(ARGV[1] || "4096")
FileUtils.mkdir_p(out_dir)

seen = {}
idx = 0

write_seed = lambda do |expr_idx, flags, json_str|
  raw = (+"").b
  raw << (expr_idx & 0xff)
  raw << (flags & 0xff)
  raw << json_str.b
  return if raw.bytesize < 3 || raw.bytesize > max_size
  return if seen[raw]

  seen[raw] = true
  idx += 1
  File.binwrite(File.join(out_dir, format("seed_%05d", idx)), raw)
end

samples = [
  '{"a":[1,2,3],"b":[4,5],"c":"hello","d":"world"}',
  '{"a":1e999,"b":-1e999,"c":0,"d":-0.0}',
  '{"a":{"b":{"c":1}},"services":[{"deployments":[1],"running_count":1,"desired_count":1}]}',
  '{"reservations":[{"instances":[{"state":{"name":"running"}}]}]}',
  '{"kinesis_data_stream_destinations":[{"destination_status":"DISABLED"}]}',
  '[1,"a",null,true,false,{"a":1,"b":2},[3,4]]',
  '[{"a":1,"b":"z"},{"a":2,"b":"a"},{"a":null,"b":null}]',
  '[[1,[2,3]],[],[4]]',
  '{"a":"123456789012345678901234567890","b":"-0.0","c":"1e999"}',
  '{"a":"alpha","b":"al","c":"ha","":null}',
  '{}',
  '[]',
  'null',
  '1e999',
  '-1e999',
  '"hello\\u0000world"'
]

n_exprs = JmespathTrustedExpressions::EXPRS.length
n_exprs.times do |ei|
  json = samples[ei % samples.length]
  write_seed.call(ei, 0x02 | 0x04, json)
  write_seed.call(ei, 0x01 | 0x02 | 0x08, json)
end

puts "Generated #{idx} jmespath_data seeds in #{out_dir}"
