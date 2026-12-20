#!/usr/bin/env ruby
# frozen_string_literal: true

# Seed generator for campaigns/rack_files_static.rb.

require "fileutils"

out_dir = ARGV[0] || raise("usage: gen_seeds.rb OUT_DIR")
FileUtils.mkdir_p(out_dir)

seeds = [
  # Mode 0: Rack::Static (normal, prefix boundary, traversal, gzip, range)
  [0x00, "/css/ok.txt"],
  [0x00, "/css/"],
  [0x00, "/css/sub/nested.txt"],
  [0x00, "/css-secret.env"],
  [0x00, "/css/../secret.txt"],
  [0x00, "/css/%2e%2e/secret.txt"],
  [0x00, "/css/..%2fsecret.txt"],
  [0x00, "/css/ok.txt\x00bytes=0-10\x00gzip"],
  [0x10, "/alias"],
  [0x08, "/css/ok.txt"],

  # Mode 1: Rack::Files (normal, traversal, range, If-Modified-Since)
  [0x01, "/ok.txt"],
  [0x01, "/../secret.txt"],
  [0x01, "/%2e%2e/%2e%2e/secret.txt"],
  [0x01, "/ok.txt\x00bytes=0-10,20-30"],
  [0x01, "/ok.txt\x00bytes=-10\x00Wed, 21 Oct 2015 07:28:00 GMT"],
  [0x09, "/ok.txt"],

  # Mode 2: Rack::Directory (listing, subdir, SCRIPT_NAME XSS/injection)
  [0x02, "/"],
  [0x02, "/sub"],
  [0x02, "/\x00/prefix"],
  [0x02, "/../"],

  # Mode 3: Rack::URLMap (path + host + SCRIPT_NAME)
  [0x03, "/css/ok.txt\x00example.com"],
  [0x03, "/app/ok.txt\x00example.com"],
  [0x03, "/css-secret.env\x00example.com"],

  # Mode 4: Rack::Sendfile (X-Accel-Redirect + X-Accel-Mapping)
  [0x04, "/ok.txt"],
  [0x04, "/ok.txt\x00/tmp=/internal\x00X-Accel-Redirect"],
  [0x04, "/../secret.txt\x00/tmp=/internal\x00X-Accel-Redirect"],

  # Mode 5: get_byte_ranges
  [0x05, "/css/ok.txt\x00bytes=0-0,0-0,0-0,0-0"]
]

seeds.each_with_index do |(flags, body), idx|
  File.binwrite(File.join(out_dir, format("seed_%04d", idx + 1)), [flags].pack("C") + body.b)
end

puts "Generated #{seeds.size} rack_files_static seeds in #{out_dir}"
