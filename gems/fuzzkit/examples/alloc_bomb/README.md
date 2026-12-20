# `fuzzkit` Allocation-Amplification Oracle (`alloc_oracle: true`)

Emulates AFL++'s memory/allocation oracles in pure Ruby by tracking `GC.stat(:total_allocated_objects)` delta per fuzz iteration and feeding both **allocation amplification** (`allocs / input_bytes`) and quantized allocation count (`allocs >> 6`) into `FuzzKit.ijon_max`.

Because `GC.stat(:total_allocated_objects)` is an O(1) monotonic counter, it adds almost no overhead and stays deterministic — steering AFL++ straight toward **quadratic parsers, decompression bombs, and "Billion Laughs" expansion DoS bugs** even with **zero** Prism code coverage on the target.

## Real Run Output

Starting from `"a=xx;b=a;"` against an uninstrumented recursive macro expander (input capped at 48 bytes, `alloc_limit: 5000`):

- **With `alloc_oracle: true`**: **4.08 seconds** (`60,888` execs, `corpus_count: 38`) — AFL++ synthesized a 32-byte 3-level recursive macro bomb allocating **6,823 Ruby objects** (`FuzzKit::AllocLimitError`).
- **Without `alloc_oracle` (`NO_ORACLE=1`)**: `601,235` execs (10s), **`corpus_count: 1`**, **`saved_crashes: 0`**.

## Run

```bash
cd gems/fuzzkit/examples/alloc_bomb

# 1. With GC allocation-amplification oracle — finds the bomb in ~4s
fuzzkit fuzz harness.rb -i seeds -o .fuzzkit/out -V 15

# Replay the bomb to see the allocation count
fuzzkit triage harness.rb .fuzzkit/out/default/crashes

# 2. Control without oracle — stalls at corpus_count=1
NO_ORACLE=1 fuzzkit fuzz harness.rb -i seeds -o .fuzzkit/out-off -V 10 --native
```
