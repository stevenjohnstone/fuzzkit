# frozen_string_literal: true

# AES-128 T-Table Cache-Timing Oracle (`FuzzKit.ijon_max` Demo)
#
# Inspired by Daniel J. Bernstein's 2005 cache-timing attack on T-table AES
# ("Cache-timing attacks on AES") and Osvik–Shamir–Tromer Prime+Probe.
#
# Unlike a password oracle (where the fuzzer guesses the secret directly), here
# the secret 128-bit AES key is FIXED inside the target and the fuzzer controls
# only the 16-byte chosen PLAINTEXT. With ZERO code-coverage instrumentation on
# the cipher, `FuzzKit.ijon_max` maximizes a simulated 64-byte L1 cache-line
# probe signal until AFL++ discovers a plaintext that hits cache line 0 on all
# 16 Round-1 T-table lookups — leaking the upper 4 bits of every key byte
# (64 bits of the 128-bit AES key, a 2^64 brute-force search) in milliseconds.
#
#   - Default (vulnerable): T-table lookup `Te[idx]` touches cache line `idx >> 4`
#     (64-byte line = 16 × 4-byte entries). Secret-dependent memory access leaks
#     `(p_i ^ k_i) >> 4 == 0` => `k_i & 0xF0 == p_i & 0xF0`.
#   - Constant-time (`SECURE=1`): scans all 16 cache lines unconditionally per
#     lookup (constant memory access pattern). The probe signal flattens to 0
#     and AFL++ stalls.

require "fuzzkit"

module AesCacheOracle
  # Standard FIPS-197 AES S-box (256 bytes).
  SBOX = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
  ].freeze

  # GF(2^8) multiply by 2 (xtime) for AES MixColumns T-table construction.
  def self.xtime(x)
    ((x << 1) ^ ((x & 0x80) != 0 ? 0x1b : 0)) & 0xff
  end

  # Standard 1 KiB AES T-table Te0 (256 × 4-byte entries = 16 × 64-byte cache lines).
  TE0 = Array.new(256) do |i|
    s = SBOX[i]
    s2 = xtime(s)
    s3 = s2 ^ s
    (s2 << 24) | (s << 16) | (s << 8) | s3
  end.freeze

  # Fixed secret 128-bit AES key (never exposed to the fuzzer).
  SECRET_KEY = [ENV.fetch("AES_KEY_HEX", "2b7e151628aed2a6abf7158809cf4f3c")].pack("H*").b.freeze
  BLOCK_LEN = 16
  USE_SECURE = ENV["SECURE"] == "1"

  class KeyNibblesLeaked < StandardError; end

  # Minimal 64-byte-line L1 cache probe (Prime+Probe on cache line 0 of Te0).
  # Each 4-byte T-table entry maps to cache line `index >> 4` (16 entries/line).
  module_function

  def vulnerable_round1_probe(plaintext, key)
    line0_hits = 0
    acc = 0
    i = 0
    while i < BLOCK_LEN
      idx = plaintext.getbyte(i) ^ key.getbyte(i)
      acc ^= TE0[idx]
      # Secret-dependent memory access: only touches cache line `idx >> 4`.
      line0_hits += 1 if (idx >> 4) == 0
      i += 1
    end
    [line0_hits, acc]
  end

  def constant_time_round1_probe(plaintext, key)
    acc = 0
    i = 0
    while i < BLOCK_LEN
      idx = plaintext.getbyte(i) ^ key.getbyte(i)
      # Constant-time scan touches ALL 16 cache lines unconditionally, masking
      # the target entry without secret-dependent indexing.
      entry = 0
      line = 0
      while line < 16
        base = line << 4
        j = 0
        while j < 16
          pos = base + j
          mask = ((pos ^ idx) == 0) ? 0xffff_ffff : 0
          entry |= TE0[pos] & mask
          j += 1
        end
        line += 1
      end
      acc ^= entry
      i += 1
    end
    # Every cache line is touched on every lookup => zero key-dependent delta.
    [0, acc]
  end

  def format_upper_nibbles(bytes)
    bytes.each_byte.map { |b| format("%x?", b >> 4) }.join
  end
end

FuzzKit.fuzz do |raw|
  pt = raw.b.chomp
  next unless pt.bytesize == AesCacheOracle::BLOCK_LEN

  hits, _acc = if AesCacheOracle::USE_SECURE
                 AesCacheOracle.constant_time_round1_probe(pt, AesCacheOracle::SECRET_KEY)
               else
                 AesCacheOracle.vulnerable_round1_probe(pt, AesCacheOracle::SECRET_KEY)
               end

  # Feed ONLY the scalar cache-line hit count (0..16) into AFL++ via ijon_max.
  # Zero Prism coverage instrumentation is attached to the AES cipher.
  FuzzKit.ijon_max(1, hits)

  if hits == AesCacheOracle::BLOCK_LEN
    leaked = AesCacheOracle.format_upper_nibbles(pt)
    actual = AesCacheOracle::SECRET_KEY.unpack1("H*")
    raise AesCacheOracle::KeyNibblesLeaked,
          "LEAKED 64 key bits from cache hits! upper_nibbles=#{leaked} (actual_key=#{actual})"
  end
end
