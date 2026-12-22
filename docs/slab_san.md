# `RUBY_FUZZ_SLAB_SAN` — CRuby-Native Slab, Allocator & Type Sanitizer

`harnesses/cruby/patch_slab_san.rb` injects a lightweight, CRuby-native memory and type sanitizer (`-DRUBY_FUZZ_SLAB_SAN`) directly into CRuby's GC (`gc/default/default.c`) and core object headers (`include/ruby/internal/core/{rstring,rarray,rtypeddata}.h`).

It is designed for **arm64**, **Ractors**, **Fibers**, **GC compaction**, **YJIT**, and **ZJIT** — environments where AddressSanitizer's FakeStack, shadow-memory stack-switching hooks, and conservative-GC interactions either cannot run or blind ASan to intra-slab bugs.

---

## Why ASan Alone Isn't Enough for CRuby

1. **ASan is blind to intra-slab `RVALUE` overflows**: CRuby allocates Ruby objects out of its own Variable Width Allocation (VWA) slab pages (`40B / 80B / 160B / 320B / 640B` size pools). To ASan, an entire 16 KiB slab page is one valid allocation — an embedded `RString` or `RArray` overflowing into the neighboring `RVALUE` slot never touches an ASan redzone.
2. **ASan conflicts with CRuby's runtime on arm64 & Ractors**: ASan's `detect_stack_use_after_return` (FakeStack) and coroutine stack switching conflict with CRuby's conservative C-stack scanner and Fiber/Ractor M:N stacks.
3. **Silent type confusion doesn't always fault**: Passing a `T_ARRAY` to `RSTRING_LEN()` or `RSTRING_PTR()` reads `RArray` fields as `RString` fields — valid heap memory, so neither the OS nor ASan flags it unless a pointer happens to be invalid.

`RUBY_FUZZ_SLAB_SAN` works both standalone (paired with UBSan + `-DVM_CHECK_MODE=1` in `fuzz.cruby.slabsan`) and **stacked with AddressSanitizer** (in `fuzz.cruby.sand`), where it conditionally poisons both the 16-byte `RVALUE_OVERHEAD` slab redzones and the 16-byte `ruby_xmalloc` head/tail redzones via ASan's `asan_poison_memory_region()` / `asan_unpoison_memory_region()`. This closes ASan's intra-slab blind spot for **reads as well as writes**.

---

## Implemented Checks

### 1. VWA Intra-Slab `RVALUE` Trailing Redzones (`gc/default/default.c`)

CRuby's VWA allocator already supports a compile-time `RVALUE_OVERHEAD` suffix on every slot in every size pool (`gc/default/default.c`). Under `RUBY_FUZZ_SLAB_SAN`, `RVALUE_OVERHEAD` is set to 16 bytes (`struct rvalue_overhead`), placing a 128-bit canary at the tail of every `RVALUE` slot:

```text
VWA Heap Page (e.g. 80B size pool -> 80B payload + 16B redzone = 96B stride)
+-----------------------------------+-------------------+-----------------------------------+-------------------+
| Slot N: RBasic + RString/RArray/  |  rvalue_overhead  | Slot N+1: RBasic + payload        |  rvalue_overhead  |
|         RTypedData payload (80B)  |  (16B redzone)    |                                   |  (16B redzone)    |
+-----------------------------------+-------------------+-----------------------------------+-------------------+
                                     ^                 ^
                                     | canary_lo (8B)  | 0xD1E51AB0F00DCAFE
                                     | canary_hi (8B)  | 0xBADF00D5C0FFEE99
```

**Lifecycle hooks:**
- **Stamp**:
  - `heap_add_page()` — stamps every slot on a newly allocated page up front (so inline JIT allocations, e.g. ZJIT, start with valid canaries).
  - `newobj_init()` — re-stamps on every `newobj` allocation.
  - `gc_move()` — clears only `src_slot_size - RVALUE_OVERHEAD` and re-stamps the vacated source slot during compaction.
- **Verify**:
  - `gc_obj_free()` — checks the canary before freeing any object.
  - `gc_move()` — checks `src`'s canary, copies only `MIN(src_slot_size, slot_size) - RVALUE_OVERHEAD`, and clears only `src_slot_size - RVALUE_OVERHEAD`.
  - `verify_internal_consistency_i()` — checks the canary on every live object during `GC.verify_internal_consistency` (run after every fuzz input when `FUZZ_CRUBY_GC_VERIFY=1`).
- **Conditional ASan poisoning** (active automatically when built with `-fsanitize=address`):
  - `heap_add_page()` and `slab_san_stamp_rvalue()` poison every slot's 16-byte `RVALUE_OVERHEAD` via `asan_poison_memory_region(ov, RVALUE_OVERHEAD)`, giving every VWA slab page a `00 00 00 00 00 f7 f7` ASan shadow pattern so even a 1-byte intra-slab **OOB read** faults immediately with `AddressSanitizer: use-after-poison`.
  - `slab_san_check_rvalue()` temporarily unpoisons `ov`, checks the canary, and re-poisons `ov`.
  - `heap_page_free()` unpoisons the full `HEAP_PAGE_SIZE` before returning the page to the page pool / OS.

Any intra-slab overwrite past the end of an embedded `RString`, `RArray`, `RStruct`, or embedded `RTypedData` immediately aborts with:
```text
[slab-san] RVALUE intra-slab OOB write detected (<where>) on <ptr> (type=<t>, slot=<sz>): lo=0x... hi=0x...
```

---

### 2. `ruby_xmalloc` / `xcalloc` / `xrealloc` / `xfree` Canaries & Poisoning (`gc/default/default.c`)

`RUBY_FUZZ_SLAB_SAN` forces `CALC_EXACT_MALLOC_SIZE=1` and wraps every `ruby_xmalloc` / `xcalloc` / `xrealloc` allocation with a pointer-bound head magic and an exact 16-byte tail redzone (catching even 1-byte overflows that glibc's rounding would otherwise hide):

```text
                       user_ptr (returned to caller)
                       v
+----------+-----------+-------------------------------------+------------------+
| size (8B)| magic (8B)|         user payload (N B)          | 0xCD * 16 (16B)  |
+----------+-----------+-------------------------------------+------------------+
^                      ^                                     ^
struct malloc_obj_info |                                     exact tail redzone
(16B aligned)          |
                       magic = LIVE_MAGIC  ^ (uintptr_t)user_ptr   (when live)
                             = FREED_MAGIC ^ (uintptr_t)user_ptr   (after xfree)
```

| Event | Action |
| :--- | :--- |
| `objspace_malloc_prepare()` / `fixup()` | Adds `sizeof(struct malloc_obj_info) + 16`, stamps `size`, `LIVE_MAGIC ^ user_ptr`, and 16 bytes of `0xCD` at `user_ptr + user_size`. |
| `rb_gc_impl_realloc()` | Runs `xmalloc_san_check()` before resizing, adds tail redzone to `new_size`, and re-stamps head + tail after `realloc`. |
| `rb_gc_impl_free()` | Runs `xmalloc_san_check()`, flips magic to `FREED_MAGIC ^ user_ptr`, and poisons the entire `user_size` payload with `0xDF` before `free()`. |

**Catches:**
- **Exact heap OOB writes** (even 1 byte past `user_size`, regardless of allocator size-class rounding) — and **exact 1-byte head/tail OOB reads** when built with `-fsanitize=address` (both `struct malloc_obj_info` and the 16-byte `0xCD` tail are ASan-poisoned on stamp and unpoisoned on check).
- **Double-free** (`magic == FREED_MAGIC ^ user_ptr`).
- **Head underflow / invalid free** (`magic != LIVE_MAGIC ^ user_ptr` or corrupted `size`).
- **Use-after-free reads** (dereferencing poisoned `0xDFDFDFDFDFDFDFDF` pointers).

---

### 3. Strict `RSTRING` / `RARRAY` / `RTYPEDDATA` Macro Type Assertions

`patch_slab_san.rb` patches `include/ruby/internal/core/{rstring,rarray,rtypeddata}.h` to route `RSTRING(obj)`, `RARRAY(obj)`, and `RTYPEDDATA(obj)` (which also covers `RDATA(obj)` and `DATA_PTR(obj)`) through tiny `static inline` validators:

```text
Caller: RSTRING_PTR(v) / RSTRING_LEN(v) / RARRAY_LEN(v) / RARRAY_AREF(v, i) / RTYPEDDATA(v)
   |
   v
rbimpl_slab_san_{rstring,rarray,rtypeddata}(obj, __FILE__, __LINE__)
   |
   +-- RB_SPECIAL_CONST_P(obj)?  (Qnil, Qfalse, Qtrue, Fixnum, Flonum, Symbol)
   |        `-- YES --> rb_slab_san_type_fail() -> rb_bug("[slab-san] ... special const ...")
   |
   +-- RB_BUILTIN_TYPE(obj) != RUBY_T_{STRING,ARRAY,DATA}?  (wrong type, T_NONE, T_ZOMBIE)
   |        `-- YES --> rb_slab_san_type_fail() -> rb_bug("[slab-san] ... builtin_type=...")
   |
   `-- OK --> return (struct RString|RArray|RTypedData *)(obj)
```

Key implementation details:
- **Pre-`RB_FL_*` validation**: `RSTRING_PTR()`, `RSTRING_END()`, `RARRAY_EMBED_LEN()`, `rb_array_len()`, and `rb_array_const_ptr()` normally read `RB_FL_TEST_RAW` / `RB_FL_ANY_RAW` *before* calling `RSTRING()` / `RARRAY()`. The patch validates the object first so special constants (`0x05`, `0x4ad0b3`, `Qnil`) produce a clean `[slab-san]` diagnostic instead of a raw `SIGSEGV`.
- **Works across C extensions**: `rb_slab_san_type_fail()` is exported via `RBIMPL_SYMBOL_EXPORT_BEGIN()` from `gc/default/default.c`, so both core CRuby and C extensions (`ext/date`, `ext/coverage`, etc.) link against it automatically.
- **Catches silent memory corruption**: For example, when `Integer#to_s` is overridden to return `[]` inside `Date.parse("Jan 2026")`, stock CRuby silently reads `RArray` fields as `RString` fields without crashing; `RUBY_FUZZ_SLAB_SAN` immediately aborts with:
  ```text
  [BUG] [slab-san] RSTRING type assertion failed at .../rstring.h:406: obj=0x... (builtin_type=7, flags=...)
  ```

---

### 4. `RVALUE` Slot Quarantine (`gc/default/default.c`)

Instead of returning swept slots directly to `free_region` on the same GC cycle, `RUBY_FUZZ_SLAB_SAN` adds a per-page `quarantine_bits[HEAP_PAGE_BITMAP_LIMIT]` bitmap to `struct heap_page` (alongside `mark_bits` / `pinned_bits`):

```text
gc_sweep_plane() (cycle N):
  dead slot --> flags = T_NONE (0), body [8..slot_size-16) poisoned with 0xDB,
                set quarantine_bits[slot], rb_asan_poison_object(slot)
                (NOT added to free_region yet -> no immediate reuse, no free_region clobber)

verify_internal_consistency_i() / gc_sweep_plane() (cycle N+1):
  quarantined slot --> verify flags == 0 and all 0xDB payload bytes + trailing canary intact
                       (catches WRITE-after-free!)
                   --> clear quarantine_bits[slot], zero body, register in free_region
```

Combined with Check #3 and ASan poisoning:
- **Use-after-free reads**: immediately fault on `0xDBDBDBDBDBDBDBDB` pointers, trip `[slab-san]` on `builtin_type=0` (`T_NONE`), or fire `AddressSanitizer: use-after-poison` under `fuzz.cruby.sand`.
- **Write-after-free**: immediately aborts with `[slab-san] RVALUE WRITE-AFTER-FREE detected` on `verify_internal_consistency` or on the next sweep's `quarantine_release`.

---

### 5. Ractor Ownership Checks (`gc/default/default.c`)

CRuby 4.1's per-Ractor GC assigns each `struct heap_page` to an owning `rb_objspace_t` (`GET_HEAP_OBJSPACE(obj)`). Under `RUBY_FUZZ_SLAB_SAN` (gated off during single-objspace mode and `global_objspace->during_absorb`), five hot GC boundaries enforce ownership invariants unconditionally (even without `RGENGC_CHECK_MODE`):

| Hook | Invariant enforced |
| :--- | :--- |
| `rb_gc_impl_writebarrier()` | `s -> u` child must belong to current objspace; non-`s -> u` parent/child must not be foreign unshareable (exempting `rb_gc_vm_top_self()` and recorded `shref_bits`). |
| `rb_gc_impl_writebarrier_unprotect()` | Target must be unshareable and owned by current objspace (prevents lock-free cross-Ractor bitmap corruption). |
| `rb_gc_impl_writebarrier_remember()` | Target must not be a foreign unshareable object. |
| `rb_gc_impl_obj_became_shareable()` | Page update must occur on the object's owning objspace. |
| `gc_mark()` (local GC) | Unshareable parent must never reference a foreign unshareable child lacking `shref_bits` (live runtime enforcement of `check_children_i()`'s containment check). |

Any violation aborts immediately with:
```text
[slab-san] Ractor ownership violation (<where>): ... (owner=0x..., current=0x...)
```

---

## Usage, Toggles & Verification

### Applying and Building
`harnesses/cruby/build_cruby.sh` applies `patch_slab_san.rb` automatically when preparing the CRuby source tree and enables it when `--slab-san` (or `--cflag -DRUBY_FUZZ_SLAB_SAN`) is passed:

```sh
# Standalone patch on a CRuby checkout
ruby harnesses/cruby/patch_slab_san.rb /path/to/ruby

# Configure & build CRuby with RUBY_FUZZ_SLAB_SAN + VM_CHECK_MODE=1
./configure --disable-install-doc CPPFLAGS="-DRUBY_FUZZ_SLAB_SAN -DVM_CHECK_MODE=1"
make -j miniruby ruby
make -j btest BTEST_OPTS="-j8"
```

### Compile-Time Toggles
| Flag | Default (with `RUBY_FUZZ_SLAB_SAN`) | Effect |
| :--- | :--- | :--- |
| `-DRUBY_FUZZ_SLAB_SAN` | — | Enables all implemented slab-san checks. |
| `-DSLAB_SAN_TYPE_CHECK=0` | `1` | Disables `RSTRING`/`RARRAY`/`RTYPEDDATA` macro assertions while keeping VWA + `xmalloc` canaries. |
| `-DSLAB_SAN_QUARANTINE=0` | `1` | Disables 1-cycle `RVALUE` slot quarantine while keeping redzones and type assertions. |
| `-DSLAB_SAN_RACTOR_CHECK=0` | `1` | Disables Ractor ownership checks across write barriers and local GC marking. |
| `#define SLAB_SAN_NO_TYPE_CHECK` | unset | Per-translation-unit opt-out for internal files that intentionally cast raw slots. |

### Tests
- **Unit tests**: `ruby test/targets/cruby_exec_test.rb` (`PatchSlabSanTest` verifies idempotent patching of `default.c` and all three headers).
- **CRuby `bootstraptest`**: `make btest BTEST_OPTS="-j8"` — passes all 2,161 tests with zero false positives.

---

## Converting `[slab-san]` Findings to Upstream Reproducers

Because `[slab-san]` catches memory errors before they corrupt unrelated state, a minimized fuzz input may not crash an unpatched release build of `ruby/ruby` directly. Each check maps to a straightforward upstream reproduction recipe:

| `[slab-san]` check | Upstream `ruby/ruby` reproduction recipe |
| :--- | :--- |
| **Macro type assertion** (`RSTRING` / `RARRAY` / `RTYPEDDATA`) | 1. **Swap to a special constant**: If the input passed a heap object (e.g. `[]` → `RSTRING`, which silently reads `RArray` fields as `RString`), replace the bad value with a `Fixnum` (e.g. `2451545`), `nil`, `true`, or `:sym`. Dereferencing the tagged immediate turns silent type confusion into a deterministic release `SIGSEGV`.<br>2. **Try `CPPFLAGS="-DRUBY_DEBUG=1"`**: Upstream already enables `RBIMPL_ASSERT_TYPE` (`RARRAY`) and `RBIMPL_TYPEDDATA_PRECONDITION` (`RTYPEDDATA`) under `RUBY_DEBUG`. |
| **`xmalloc` OOB / double-free / UAF** | Build upstream with `-fsanitize=address` and run with `ASAN_OPTIONS=detect_leaks=0:detect_stack_use_after_return=0` (disabling FakeStack avoids conservative-GC false positives). Because `ruby_xmalloc` delegates to `malloc`/`free`, ASan reproduces exact 1-byte OOBs, double-frees, and UAFs directly. |
| **VWA intra-slab `RVALUE` OOB** | ASan is blind to intra-slab writes, so spray neighboring objects in the **same VWA size pool** around the triggering object (e.g. `1000.times { ... }`), then run `GC.start` / `GC.verify_internal_consistency` or inspect the neighbors. Overwriting the adjacent slot's `RBasic::flags`/`klass` turns the overflow into a deterministic `SIGSEGV` or `[BUG]` on stock Ruby. |
| **`RVALUE` quarantine (UAF / WAF)** | Insert `GC.start` (or `GC.compact` / `GC.stress = true`) plus same-pool allocation churn (`1000.times { "A" * 40 }`) between the free and the stale use so the freed slot is overwritten with a different type or payload before dereference. |
| **Ractor ownership** | Build upstream with `-DVM_CHECK_MODE=1` (or `-DRUBY_DEBUG=1`) and run concurrent mutation + `GC.start` from both Ractors in a loop to turn the cross-Ractor leak into a deterministic `SIGSEGV` or `VM_ASSERT`. |

In all cases, the `[slab-san]` diagnostic provides the exact `file:line`, `builtin_type`/`flags`, or `user_size` and corrupted byte offset to include alongside the upstream reproducer.
