# `mruby-repro` Docker Image

Standalone Ubuntu 24.04 image for reproducing and verifying `mruby` bugs across **native 64-bit**, **32-bit ARM (`arm-linux-gnueabihf`)**, and **32-bit big-endian PowerPC (`powerpc-linux-gnu`)** — with an optional env-controlled limited-memory / OOM fault-injection allocator built into every binary.

## Build

```bash
docker build -t mruby-repro bugs/pocs/mruby-repro

# Pin a specific mruby commit:
docker build -t mruby-repro --build-arg MRUBY_GIT_REF=24161213664fa09bd3f9d213aa0528b09145d279 bugs/pocs/mruby-repro
```

## Included Binaries (on `PATH`)

| Command | Target | Flags |
| --- | --- | --- |
| `mruby-native` | Native 64-bit | `-O2 -g` (stock, no sanitizers) |
| `mruby-native-san` | Native 64-bit | `-O1 -g -fsanitize=address,undefined` |
| `mruby-native-nanbox` | Native 64-bit (`MRB_NAN_BOXING` / `MRB_INT32`) | `-O1 -g -fsanitize=address,undefined` |
| `mruby-arm32` | 32-bit LE ARM (`qemu-arm`) | `-O1 -g -DMRB_32BIT` |
| `mruby-arm32-san` | 32-bit LE ARM (`qemu-arm`) | `-O1 -g -DMRB_32BIT -fsanitize=address,undefined` |
| `mruby-ppc` | 32-bit BE PowerPC (`qemu-ppc`) | `-O1 -g -DMRB_32BIT -DMRB_ENDIAN_BIG` |
| `mruby-ppc-san` | 32-bit BE PowerPC (`qemu-ppc`) | `-O1 -g -DMRB_32BIT -DMRB_ENDIAN_BIG -fsanitize=address,undefined` (`-latomic`) |

## Limited-Memory / OOM Allocator Controls

Every binary overrides `mrb_basic_alloc_func()` via [`mruby_oom.c`](mruby_oom.c). With no environment variables set, memory is unlimited. All limits arm **after** `mrb_open()` and disarm before `mrb_close()` (unless `MRUBY_OOM_IN_CLOSE=1`).

| Env Var | Effect |
| --- | --- |
| `MRUBY_ALLOC_LIMIT_KB=<N>` | Cumulative allocation budget in KiB (overrides `_MB`) |
| `MRUBY_ALLOC_LIMIT_MB=<N>` | Cumulative allocation budget in MiB |
| `MRUBY_MAX_SINGLE_ALLOC=<N>` | Reject any single allocation larger than `N` bytes |
| `MRUBY_FAIL_AFTER=<N>` | Fail the `N`-th and subsequent allocations after `mrb_open()` |
| `MRUBY_FAIL_SWEEP=<MAX>` | Run the script repeatedly for `MRUBY_FAIL_AFTER=1..MAX` |
| `MRUBY_OOM_IN_CLOSE=1` | Keep limits armed during `mrb_close()` |
| `MRUBY_PRINT_EXC=1` | Print uncaught Ruby exceptions to stderr |

## Resolved Issues & Examples

All four example bugs reproduced by this image are resolved upstream in `mruby/mruby`:

- [mruby/mruby#7901](https://github.com/mruby/mruby/issues/7901) (`CLOSED`) — 32-bit `SIGSEGV` in `mrb_unboxed_type()`
- [mruby/mruby#7902](https://github.com/mruby/mruby/issues/7902) (`CLOSED`) — 32-bit UBSan signed negation of `INT32_MIN` in `bigint`
- [mruby/mruby#7905](https://github.com/mruby/mruby/issues/7905) (`CLOSED`) — `mrb_protect_atexit()` infinite loop on OOM during `mrb_close()`
- [mruby/mruby#7908](https://github.com/mruby/mruby/issues/7908) (`CLOSED`) — `NULL` `mrb->c->ci` dereference in `fiber_terminate()` on OOM

```bash
# mruby/mruby#7901 — 32-bit SIGSEGV in mrb_unboxed_type() (ARM32 and PowerPC):
docker run --rm mruby-repro mruby-arm32 -e 'true.instance_eval { @a }'
docker run --rm mruby-repro mruby-ppc   -e 'true.instance_eval { @a }'

# mruby/mruby#7902 — 32-bit UBSan (signed negation of INT32_MIN in bigint):
docker run --rm mruby-repro mruby-arm32-san -e '(2**40) + (-2147483648)'

# mruby/mruby#7908 — OOM fault-injection sweep (fiber_terminate NULL c->ci):
docker run --rm -e MRUBY_FAIL_SWEEP=150 mruby-repro mruby-native-san -e \
  'begin; Fiber.new { x = 1; p = proc { x }; raise "e" }.resume; rescue Exception; end'

# mruby/mruby#7905 — OOM cap during mrb_close (mrb_protect_atexit infinite loop):
docker run --rm -e MRUBY_ALLOC_LIMIT_KB=1024 -e MRUBY_OOM_IN_CLOSE=1 mruby-repro \
  timeout 3 mruby-native -e '[] until GC.disable == ""'
```
