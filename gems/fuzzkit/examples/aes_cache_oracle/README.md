# `fuzzkit` AES-128 T-Table Cache-Timing Oracle (`FuzzKit.ijon_max`)

Inspired by Daniel J. Bernstein's 2005 [*Cache-timing attacks on AES*](https://cr.yp.to/antiforgery/cachetiming-20050414.pdf) and Osvik–Shamir–Tromer Prime+Probe.

Unlike [`timing_oracle`](../timing_oracle/) (where the fuzzer guesses the secret directly), here the **128-bit AES key is fixed inside the target** and the fuzzer controls only the **16-byte chosen plaintext**. With **zero** code-coverage instrumentation on the cipher, `FuzzKit.ijon_max` turns a scalar cache-line probe into a chosen-plaintext key-recovery oracle — recovering **64 bits of the 128-bit AES key** (a `2^64` brute-force search) in **2.50 seconds**.

## How It Works

1. `AesCacheOracle.vulnerable_round1_probe` computes standard AES-128 Round-1 T-table lookups `TE0[p_i ^ k_i]` across a 1 KiB table (`256 × 4` bytes = **16 cache lines** of 64 bytes each, 16 entries per line).
2. A Prime+Probe attacker watching cache line `0` observes a hit whenever `(p_i ^ k_i) >> 4 == 0` — i.e., when the upper 4 bits of plaintext byte `p_i` match the upper 4 bits of key byte `k_i`.
3. Only the scalar hit count (`0..16`) is fed to **`FuzzKit.ijon_max(1, hits)`** — AFL++ is completely blind to all branches inside the cipher.
4. AFL++ hill-climbs `hits` from `1/16` to `16/16`, automatically synthesizing a plaintext whose upper nibbles equal the secret key's upper nibbles (`k_i & 0xF0 == p_i & 0xF0` for all 16 bytes).
5. Set `SECURE=1` to swap in a constant-time scan that touches all 16 cache lines unconditionally per lookup: the probe delta flattens to `0` and AFL++ stalls at `corpus_count: 1`.

## Real Run Output

Against the FIPS-197 AES-128 test key `2b7e151628aed2a6abf7158809cf4f3c`, starting from `"AAAAAAAAAAAAAAAA"` (`4141...`):

```text
execs_done    : 163,449 (65,067 exec/s)
corpus_count  : 15      (stability: 100.00%)
saved_crashes : 1

id:000000  t=0.00s  execs=      0  hits= 1/16  upper=4?4?4?4?4?4?4?4?4?4?4?4?4?4?4?4?
id:000001  t=0.00s  execs=     35  hits= 2/16  upper=4?4?4?4?4?4?4?4?4?4?4?4?0?4?4?4?
id:000002  t=0.00s  execs=    266  hits= 3/16  upper=7?f?0?0?4?4?4?4?4?4?4?0?0?0?4?3?
id:000003  t=0.02s  execs=  1,200  hits= 4/16  upper=f?0?1?0?e?e?4?3?b?4?4?0?0?8?4?3?
...
id:000010  t=0.08s  execs=  6,219  hits=11/16  upper=f?7?1?1?2?a?f?7?f?f?1?0?0?c?4?3?
id:000012  t=0.41s  execs= 34,373  hits=13/16  upper=f?7?1?1?2?a?a?a?a?f?1?0?0?c?4?3?
id:000014  t=1.65s  execs=130,967  hits=15/16  upper=7?7?1?1?2?a?d?a?a?f?1?8?0?c?4?3?
CRASH      t=2.50s  execs=162,714  hits=16/16  upper=2?7?1?1?2?a?d?a?a?f?1?8?0?c?4?3?
ACTUAL KEY:                                          2b7e151628aed2a6abf7158809cf4f3c
```

With `SECURE=1` (constant-time scan): `47,246` execs, `stability: 100.00%`, **`corpus_count: 1`**, **`saved_crashes: 0`**.

## Run

```bash
cd gems/fuzzkit/examples/aes_cache_oracle

# 1. Vulnerable T-table AES — leaks all 16 upper key nibbles (64 bits) in ~2.5s
fuzzkit fuzz harness.rb -i seeds -o .fuzzkit/out -V 15

# Inspect the leaked key nibbles
fuzzkit triage harness.rb .fuzzkit/out/default/crashes

# 2. Constant-time scan — cache signal flattens, fuzzer stalls
SECURE=1 fuzzkit fuzz harness.rb -i seeds -o .fuzzkit/out-secure -V 10 --native
```
