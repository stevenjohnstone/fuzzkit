# frozen_string_literal: true

# Timing Side-Channel Oracle (`FuzzKit.ijon_max` Demo)
#
# Demonstrates recovering an 8-byte secret purely from execution timing, with
# ZERO code-coverage instrumentation on the comparison function.
#
#   - Default (vulnerable): early-exit byte-by-byte compare. Each matching byte
#     adds a small, repeatable time increment; `FuzzKit.ijon_max` turns the
#     minimum-of-trials latency bucket into an AFL++ hill-climbing signal.
#   - Constant-time (`SECURE=1`): `OpenSSL.fixed_length_secure_compare`. The
#     timing hill disappears and AFL++ stalls.

require "fuzzkit"
require "openssl"

# Zero-allocation early-exit comparator (NOT instrumented by FuzzKit).
module TimingTarget
  SECRET = ENV.fetch("TIMING_SECRET", "TIMING!!").b.freeze
  SECRET_LEN = SECRET.bytesize
  USE_SECURE = ENV["SECURE"] == "1"
  TRIALS = Integer(ENV.fetch("TIMING_TRIALS", "3"))
  CONFIRM_TRIALS = Integer(ENV.fetch("TIMING_CONFIRM_TRIALS", "15"))
  REPS = Integer(ENV.fetch("TIMING_REPS", "15"))
  BUCKET_NS = Integer(ENV.fetch("TIMING_BUCKET_NS", "20000")) # 20 us buckets (~1 bucket per matched byte)

  class SecretCracked < StandardError; end

  module_function

  def insecure_compare(a, b)
    i = 0
    n = a.bytesize < b.bytesize ? a.bytesize : b.bytesize
    while i < n
      return false unless a.getbyte(i) == b.getbyte(i)

      # Tiny per-byte mixing work (models per-byte decode/MAC step; makes the
      # per-byte timing step cleanly observable even inside a Linux VM).
      x = 0
      j = 0
      while j < 64
        x = (x + j) & 0xff
        j += 1
      end
      i += 1
    end
    a.bytesize == b.bytesize
  end

  def secure_compare(a, b)
    return false unless a.bytesize == b.bytesize

    OpenSSL.fixed_length_secure_compare(a, b)
  end

  def measure_min_ns(secret, data, trials, reps, secure)
    best_ns = nil
    matched = false
    t = 0
    while t < trials
      t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)
      r = 0
      while r < reps
        matched = secure ? secure_compare(secret, data) : insecure_compare(secret, data)
        r += 1
      end
      dt = Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond) - t0
      best_ns = dt if best_ns.nil? || dt < best_ns
      t += 1
    end
    [best_ns, matched]
  end
end

best_bucket = 0

FuzzKit.fuzz do |raw|
  data = raw.b.chomp
  next unless data.bytesize == TimingTarget::SECRET_LEN

  # Minimum across trials rejects one-sided OS/VM scheduling spikes (jitter can
  # only add latency, never subtract it). Re-verify any candidate new record so
  # a transient VM pause never registers a bogus timing bucket.
  best_ns, matched = TimingTarget.measure_min_ns(
    TimingTarget::SECRET, data, TimingTarget::TRIALS, TimingTarget::REPS, TimingTarget::USE_SECURE
  )
  bucket = best_ns / TimingTarget::BUCKET_NS
  if bucket > best_bucket
    confirm_ns, matched = TimingTarget.measure_min_ns(
      TimingTarget::SECRET, data, TimingTarget::CONFIRM_TRIALS, TimingTarget::REPS, TimingTarget::USE_SECURE
    )
    best_ns = confirm_ns if confirm_ns < best_ns
    bucket = best_ns / TimingTarget::BUCKET_NS
    best_bucket = bucket if bucket > best_bucket
  end

  # Feed quantized wall-clock latency as a hill-climbing signal into AFL++.
  FuzzKit.ijon_max(1, bucket)

  raise TimingTarget::SecretCracked, "CRACKED secret=#{data.inspect} (min=#{best_ns}ns)" if matched
end
