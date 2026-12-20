# `fuzzkit` Timing Side-Channel Oracle (`FuzzKit.ijon_max`)

Demonstrates the core principle of greybox fuzzing — **any informative signal turns an exponential search into a linear one** — by cracking an 8-byte secret (`2^64` brute force) using **wall-clock execution timing alone**, with **zero** code-coverage instrumentation on the comparison function.

## How It Works

1. `TimingTarget.insecure_compare` is **never** passed to `FuzzKit.instrument` — AFL++ is completely blind to its branches.
2. Each input is timed over `TRIALS` (default `3`) batches of `REPS` (`15`) calls, taking the **minimum** latency across trials. Because OS/VM scheduling jitter is one-sided (it can only add latency, never subtract it), the minimum tightly tracks the true noiseless runtime. Any candidate new record is re-verified over `CONFIRM_TRIALS` (`15`) trials so a transient VM pause never registers a bogus bucket.
3. The quantized latency (`best_ns / BUCKET_NS`) is fed straight to **`FuzzKit.ijon_max(1, bucket)`**. AFL++ keeps inputs that reach a new latency high-water mark and mutates them forward one byte at a time until `SecretCracked` fires.
4. Set `SECURE=1` to swap in `OpenSSL.fixed_length_secure_compare`: the timing signal flattens and AFL++ stalls.

## Real Run Output

Starting from `"AAAAAAAA"` inside a Linux VM (`Apple container`), AFL++ recovers `"TIMING!!"` in **9.52 seconds** (`187,902` execs):

```text
id:000000  t=0.00s  execs=0        => "AAAAAAAA"
id:000001  t=0.05s  execs=3,912    => "TJAAA2AA"
id:000002  t=0.06s  execs=4,159    => "TIAAA2BA"
id:000003  t=0.57s  execs=19,906   => "TIMAA2BA"
id:000004  t=3.43s  execs=111,885  => "TIMIA2BA"
id:000005  t=3.98s  execs=123,348  => "TIMIN2BA"
id:000006  t=6.89s  execs=162,698  => "TIMINGBA"
id:000008  t=7.87s  execs=173,393  => "TIMING!A"
CRASH      t=9.52s  execs=187,902  => "TIMING!!"
```

With `SECURE=1` (`OpenSSL.fixed_length_secure_compare`): `484,000` execs at `61,196 exec/s`, **`corpus_count: 1`**, **`saved_crashes: 0`**.

## Run

```bash
cd gems/fuzzkit/examples/timing_oracle

# 1. Vulnerable early-exit compare — recovers "TIMING!!" from timing alone
fuzzkit fuzz harness.rb -i seeds -o .fuzzkit/out -V 15

# Inspect the recovered secret
fuzzkit triage harness.rb .fuzzkit/out/default/crashes

# 2. Constant-time compare — timing hill disappears, fuzzer stalls
SECURE=1 fuzzkit fuzz harness.rb -i seeds -o .fuzzkit/out-secure -V 15 --native
```
