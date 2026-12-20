/*
 * Reusable `AflFuzz` C module for Prism-instrumented Ruby fuzzing targets.
 *
 * Exposes to Ruby:
 *   - AflFuzz.e(id)                  LTO-style collision-free edge hit
 *                                    (`area[ruby_base + id]++`, where
 *                                    `ruby_base = __afl_final_loc + 1`) or
 *                                    XOR transition mode (`FUZZ_RUBY_COV_MODE=xor`).
 *   - AflFuzz.ijon_max(loc, val)     AFL++ IJON maximize
 *   - AflFuzz.ijon_min(loc, val)     AFL++ IJON minimize
 *   - AflFuzz.ijon_set(loc, val)     AFL++ IJON discrete state set
 *   - AflFuzz.ijon_str(loc, str)     AFL++ IJON deterministic string-byte hash
 *   - AflFuzz.cmp_eq(loc, a, b)      RedQueen/CmpLog + exact Ruby `a == b`
 *   - AflFuzz.cmp_ne(loc, a, b)      RedQueen/CmpLog + exact Ruby `a != b`
 *   - AflFuzz.cmp_case(loc, a, b)    RedQueen/CmpLog + exact Ruby `a === b`
 *   - AflFuzz.cmp_start_with(loc, a, b)  RedQueen/CmpLog + `a.start_with?(b)`
 *   - AflFuzz.cmp_end_with(loc, a, b)    RedQueen/CmpLog + `a.end_with?(b)`
 *   - AflFuzz.cmp_include(loc, a, b)     RedQueen/CmpLog + `a.include?(b)`
 *   - AflFuzz.abort_invariant(msg)   Clean SIG_DFL abort with INVARIANT headline
 *
 * Compile with afl-clang-fast / afl-clang-lto (and optionally AFL_LLVM_CMPLOG=1
 * and/or AFL_LLVM_IJON=1). Compiles cleanly without AFL++ for standalone repro.
 */

#ifndef RUBY_FUZZ_AFL_FUZZ_EXT_H
#define RUBY_FUZZ_AFL_FUZZ_EXT_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ruby.h"
#include "ruby_afl_cov.h"

#ifdef __AFL_FUZZ_TESTCASE_LEN
extern uint8_t *__afl_area_ptr;
extern uint32_t __afl_map_size;
extern uint32_t __afl_final_loc __attribute__((weak));
extern uint32_t __afl_ijon_enabled __attribute__((weak));

extern void ijon_max(uint32_t addr, uint64_t val) __attribute__((weak));
extern void ijon_min(uint32_t addr, uint64_t val) __attribute__((weak));
extern void ijon_set(uint32_t addr, uint32_t val) __attribute__((weak));
extern uint32_t ijon_hashmem(uint32_t old, const char *val, size_t len) __attribute__((weak));

extern void __cmplog_ins_hook8(uint64_t arg1, uint64_t arg2, uint8_t attr) __attribute__((weak));
extern void __cmplog_rtn_hook_n(const uint8_t *ptr1, const uint8_t *ptr2, uint64_t size) __attribute__((weak));
extern void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *stop) __attribute__((weak));
#endif

static uint32_t g_afl_ruby_base = 1;
static uint32_t g_afl_ruby_prev_loc = 0;
static int g_afl_ruby_xor_mode = 0;
static int g_afl_ruby_guards_registered = 0;
#if defined(__AFL_FUZZ_TESTCASE_LEN) && defined(FUZZ_RUBY_NUM_EDGES) && (FUZZ_RUBY_NUM_EDGES > 0)
static uint32_t g_afl_ruby_guards[FUZZ_RUBY_NUM_EDGES];

__attribute__((constructor))
static void
afl_fuzz_reserve_ruby_edges(void)
{
  if (__sanitizer_cov_trace_pc_guard_init) {
    __sanitizer_cov_trace_pc_guard_init(g_afl_ruby_guards,
                                        g_afl_ruby_guards + FUZZ_RUBY_NUM_EDGES);
    g_afl_ruby_base = g_afl_ruby_guards[0];
    g_afl_ruby_guards_registered = 1;
  }
}
#endif
static ID g_afl_id_eq = 0;
static ID g_afl_id_ne = 0;
static ID g_afl_id_eqq = 0;
static ID g_afl_id_start_with = 0;
static ID g_afl_id_end_with = 0;
static ID g_afl_id_include = 0;

static inline void
afl_fuzz_begin_iter(void)
{
  g_afl_ruby_prev_loc = 0;
}

static inline uint32_t
afl_fuzz_mix32(uint32_t h)
{
  h ^= h >> 16;
  h *= 0x85ebca6bu;
  h ^= h >> 13;
  h *= 0xc2b2ae35u;
  h ^= h >> 16;
  return h;
}

static inline uint32_t
afl_fuzz_fnv32(const uint8_t *p, size_t n)
{
  uint32_t h = 2166136261u;
  for (size_t i = 0; i < n; i++) {
    h ^= (uint32_t)p[i];
    h *= 16777619u;
  }
  return h;
}

static VALUE
rb_afl_e(VALUE self, VALUE vid)
{
  (void)self;
#ifdef __AFL_FUZZ_TESTCASE_LEN
  uint8_t *area = __afl_area_ptr;
  uint32_t map_size = __afl_map_size;
  if (RB_LIKELY(area != NULL && map_size > 16 && FIXNUM_P(vid))) {
    uint32_t id = (uint32_t)FIX2ULONG(vid);
    uint32_t idx;
    if (RB_UNLIKELY(g_afl_ruby_xor_mode)) {
      uint32_t h = afl_fuzz_mix32(id) % (map_size - 1u);
      idx = 1u + ((g_afl_ruby_prev_loc ^ h) % (map_size - 1u));
      g_afl_ruby_prev_loc = h >> 1;
    } else {
#if defined(FUZZ_RUBY_NUM_EDGES) && (FUZZ_RUBY_NUM_EDGES > 0)
      if (RB_LIKELY(g_afl_ruby_guards_registered && id < (uint32_t)FUZZ_RUBY_NUM_EDGES)) {
        uint32_t g = g_afl_ruby_guards[id];
        idx = (g < map_size) ? g : (1u + (g % (map_size - 1u)));
      } else {
        uint32_t pos = g_afl_ruby_base + id;
        idx = (pos < map_size) ? pos : (1u + (pos % (map_size - 1u)));
      }
#else
      uint32_t pos = g_afl_ruby_base + id;
      idx = (pos < map_size) ? pos : (1u + (pos % (map_size - 1u)));
#endif
    }
    uint8_t c = area[idx];
    area[idx] = (uint8_t)(c == 255u ? 255u : (c + 1u));
  }
#else
  (void)vid;
#endif
  return Qnil;
}

static inline uint32_t
afl_ijon_addr(VALUE vloc, uint32_t salt)
{
  uint32_t loc = FIXNUM_P(vloc) ? (uint32_t)FIX2ULONG(vloc) : 0u;
  return afl_fuzz_mix32(loc ^ salt);
}

static inline uint64_t
afl_val_to_u64(VALUE v)
{
  if (FIXNUM_P(v)) {
    long x = FIX2LONG(v);
    return x < 0 ? 0u : (uint64_t)x;
  }
  if (RB_FLOAT_TYPE_P(v)) {
    double d = RFLOAT_VALUE(v);
    if (d <= 0.0) return 0u;
    if (d >= 18446744073709551615.0) return UINT64_MAX;
    return (uint64_t)d;
  }
  if (RB_TYPE_P(v, T_STRING)) {
    return (uint64_t)RSTRING_LEN(v);
  }
  if (RB_TYPE_P(v, T_ARRAY)) {
    return (uint64_t)RARRAY_LEN(v);
  }
  if (RB_TYPE_P(v, T_HASH)) {
    return (uint64_t)RHASH_SIZE(v);
  }
  return RTEST(v) ? 1u : 0u;
}

static VALUE
rb_afl_ijon_max(VALUE self, VALUE vloc, VALUE vval)
{
  (void)self;
#ifdef __AFL_FUZZ_TESTCASE_LEN
  if (ijon_max != NULL) {
    ijon_max(afl_ijon_addr(vloc, 0x10a10001u), afl_val_to_u64(vval));
  }
#else
  (void)vloc;
  (void)vval;
#endif
  return Qnil;
}

static VALUE
rb_afl_ijon_min(VALUE self, VALUE vloc, VALUE vval)
{
  (void)self;
#ifdef __AFL_FUZZ_TESTCASE_LEN
  if (ijon_min != NULL) {
    ijon_min(afl_ijon_addr(vloc, 0x10a20002u), afl_val_to_u64(vval));
  }
#else
  (void)vloc;
  (void)vval;
#endif
  return Qnil;
}

static VALUE
rb_afl_ijon_set(VALUE self, VALUE vloc, VALUE vval)
{
  (void)self;
#ifdef __AFL_FUZZ_TESTCASE_LEN
  if (ijon_set != NULL) {
    uint32_t addr = afl_ijon_addr(vloc, 0x10a30003u);
    uint32_t val = (uint32_t)(afl_val_to_u64(vval) & 0xfffu);
    ijon_set(addr, val);
  }
#else
  (void)vloc;
  (void)vval;
#endif
  return Qnil;
}

static VALUE
rb_afl_ijon_str(VALUE self, VALUE vloc, VALUE vstr)
{
  (void)self;
#ifdef __AFL_FUZZ_TESTCASE_LEN
  if (ijon_set != NULL) {
    uint32_t addr = afl_ijon_addr(vloc, 0x10a40004u);
    uint32_t h = 0;
    if (RB_TYPE_P(vstr, T_STRING)) {
      const char *p = RSTRING_PTR(vstr);
      size_t n = (size_t)RSTRING_LEN(vstr);
      if (n > 256) n = 256;
      h = (ijon_hashmem != NULL) ? ijon_hashmem(addr, p, n) : afl_fuzz_fnv32((const uint8_t *)p, n);
    } else if (SYMBOL_P(vstr)) {
      VALUE s = rb_sym2str(vstr);
      const char *p = RSTRING_PTR(s);
      size_t n = (size_t)RSTRING_LEN(s);
      if (n > 256) n = 256;
      h = (ijon_hashmem != NULL) ? ijon_hashmem(addr, p, n) : afl_fuzz_fnv32((const uint8_t *)p, n);
    } else {
      h = (uint32_t)afl_val_to_u64(vstr);
    }
    ijon_set(addr, h & 0xfffu);
  }
#else
  (void)vloc;
  (void)vstr;
#endif
  return Qnil;
}

#ifdef __AFL_FUZZ_TESTCASE_LEN
/*
 * AFL++ CmpLog hashes entries by the caller's return address. Spread Ruby
 * comparison sites across 16 distinct call sites (noinline trampolines) so
 * different Ruby `==` / `start_with?` lines don't collide on one CmpLog slot.
 */
#define DEFINE_CMPLOG_STR_SLOT(N) \
  static __attribute__((noinline)) void afl_cmplog_str_##N(const uint8_t *a, const uint8_t *b, uint64_t n) { \
    if (__cmplog_rtn_hook_n != NULL) __cmplog_rtn_hook_n(a, b, n); \
  }
#define DEFINE_CMPLOG_U64_SLOT(N) \
  static __attribute__((noinline)) void afl_cmplog_u64_##N(uint64_t a, uint64_t b, uint8_t attr) { \
    if (__cmplog_ins_hook8 != NULL) __cmplog_ins_hook8(a, b, attr); \
  }

DEFINE_CMPLOG_STR_SLOT(0)  DEFINE_CMPLOG_STR_SLOT(1)  DEFINE_CMPLOG_STR_SLOT(2)  DEFINE_CMPLOG_STR_SLOT(3)
DEFINE_CMPLOG_STR_SLOT(4)  DEFINE_CMPLOG_STR_SLOT(5)  DEFINE_CMPLOG_STR_SLOT(6)  DEFINE_CMPLOG_STR_SLOT(7)
DEFINE_CMPLOG_STR_SLOT(8)  DEFINE_CMPLOG_STR_SLOT(9)  DEFINE_CMPLOG_STR_SLOT(10) DEFINE_CMPLOG_STR_SLOT(11)
DEFINE_CMPLOG_STR_SLOT(12) DEFINE_CMPLOG_STR_SLOT(13) DEFINE_CMPLOG_STR_SLOT(14) DEFINE_CMPLOG_STR_SLOT(15)

DEFINE_CMPLOG_U64_SLOT(0)  DEFINE_CMPLOG_U64_SLOT(1)  DEFINE_CMPLOG_U64_SLOT(2)  DEFINE_CMPLOG_U64_SLOT(3)
DEFINE_CMPLOG_U64_SLOT(4)  DEFINE_CMPLOG_U64_SLOT(5)  DEFINE_CMPLOG_U64_SLOT(6)  DEFINE_CMPLOG_U64_SLOT(7)
DEFINE_CMPLOG_U64_SLOT(8)  DEFINE_CMPLOG_U64_SLOT(9)  DEFINE_CMPLOG_U64_SLOT(10) DEFINE_CMPLOG_U64_SLOT(11)
DEFINE_CMPLOG_U64_SLOT(12) DEFINE_CMPLOG_U64_SLOT(13) DEFINE_CMPLOG_U64_SLOT(14) DEFINE_CMPLOG_U64_SLOT(15)

typedef void (*afl_cmplog_str_fn)(const uint8_t *, const uint8_t *, uint64_t);
typedef void (*afl_cmplog_u64_fn)(uint64_t, uint64_t, uint8_t);

static const afl_cmplog_str_fn k_cmplog_str_slots[16] = {
  afl_cmplog_str_0,  afl_cmplog_str_1,  afl_cmplog_str_2,  afl_cmplog_str_3,
  afl_cmplog_str_4,  afl_cmplog_str_5,  afl_cmplog_str_6,  afl_cmplog_str_7,
  afl_cmplog_str_8,  afl_cmplog_str_9,  afl_cmplog_str_10, afl_cmplog_str_11,
  afl_cmplog_str_12, afl_cmplog_str_13, afl_cmplog_str_14, afl_cmplog_str_15
};
static const afl_cmplog_u64_fn k_cmplog_u64_slots[16] = {
  afl_cmplog_u64_0,  afl_cmplog_u64_1,  afl_cmplog_u64_2,  afl_cmplog_u64_3,
  afl_cmplog_u64_4,  afl_cmplog_u64_5,  afl_cmplog_u64_6,  afl_cmplog_u64_7,
  afl_cmplog_u64_8,  afl_cmplog_u64_9,  afl_cmplog_u64_10, afl_cmplog_u64_11,
  afl_cmplog_u64_12, afl_cmplog_u64_13, afl_cmplog_u64_14, afl_cmplog_u64_15
};

static inline void
afl_log_str_cmp(uint32_t loc, const uint8_t *pa, size_t na, const uint8_t *pb, size_t nb)
{
  size_t n = na < nb ? na : nb;
  if (n == 0) return;
  if (n > 32) n = 32;
  k_cmplog_str_slots[loc & 15u](pa, pb, (uint64_t)n);

  if (ijon_max != NULL) {
    size_t matched = 0;
    while (matched < n && pa[matched] == pb[matched]) matched++;
    if (matched > 0) {
      ijon_max(afl_fuzz_mix32(loc ^ 0x10c00000u), (uint64_t)matched);
    }
  }
}

static inline void
afl_log_ruby_cmp(VALUE vloc, VALUE a, VALUE b)
{
  uint32_t loc = FIXNUM_P(vloc) ? (uint32_t)FIX2ULONG(vloc) : 0u;
  if (RB_TYPE_P(a, T_STRING) && RB_TYPE_P(b, T_STRING)) {
    afl_log_str_cmp(loc,
                    (const uint8_t *)RSTRING_PTR(a), (size_t)RSTRING_LEN(a),
                    (const uint8_t *)RSTRING_PTR(b), (size_t)RSTRING_LEN(b));
  } else if (FIXNUM_P(a) && FIXNUM_P(b)) {
    k_cmplog_u64_slots[loc & 15u]((uint64_t)FIX2LONG(a), (uint64_t)FIX2LONG(b), 1u);
  }
}
#endif

static VALUE
rb_afl_cmp_eq(VALUE self, VALUE vloc, VALUE a, VALUE b)
{
  (void)self;
#ifdef __AFL_FUZZ_TESTCASE_LEN
  afl_log_ruby_cmp(vloc, a, b);
#else
  (void)vloc;
#endif
  return rb_funcallv(a, g_afl_id_eq, 1, &b);
}

static VALUE
rb_afl_cmp_ne(VALUE self, VALUE vloc, VALUE a, VALUE b)
{
  (void)self;
#ifdef __AFL_FUZZ_TESTCASE_LEN
  afl_log_ruby_cmp(vloc, a, b);
#else
  (void)vloc;
#endif
  return rb_funcallv(a, g_afl_id_ne, 1, &b);
}

static VALUE
rb_afl_cmp_case(VALUE self, VALUE vloc, VALUE a, VALUE b)
{
  (void)self;
#ifdef __AFL_FUZZ_TESTCASE_LEN
  afl_log_ruby_cmp(vloc, a, b);
#else
  (void)vloc;
#endif
  return rb_funcallv(a, g_afl_id_eqq, 1, &b);
}

static VALUE
rb_afl_cmp_start_with(VALUE self, VALUE vloc, VALUE a, VALUE b)
{
  (void)self;
#ifdef __AFL_FUZZ_TESTCASE_LEN
  afl_log_ruby_cmp(vloc, a, b);
#else
  (void)vloc;
#endif
  return rb_funcallv(a, g_afl_id_start_with, 1, &b);
}

static VALUE
rb_afl_cmp_end_with(VALUE self, VALUE vloc, VALUE a, VALUE b)
{
  (void)self;
#ifdef __AFL_FUZZ_TESTCASE_LEN
  uint32_t loc = FIXNUM_P(vloc) ? (uint32_t)FIX2ULONG(vloc) : 0u;
  if (RB_TYPE_P(a, T_STRING) && RB_TYPE_P(b, T_STRING)) {
    size_t na = (size_t)RSTRING_LEN(a);
    size_t nb = (size_t)RSTRING_LEN(b);
    if (na >= nb && nb > 0) {
      afl_log_str_cmp(loc, (const uint8_t *)RSTRING_PTR(a) + (na - nb), nb,
                      (const uint8_t *)RSTRING_PTR(b), nb);
    }
  }
#else
  (void)vloc;
#endif
  return rb_funcallv(a, g_afl_id_end_with, 1, &b);
}

static VALUE
rb_afl_cmp_include(VALUE self, VALUE vloc, VALUE a, VALUE b)
{
  (void)self;
#ifdef __AFL_FUZZ_TESTCASE_LEN
  afl_log_ruby_cmp(vloc, a, b);
#else
  (void)vloc;
#endif
  return rb_funcallv(a, g_afl_id_include, 1, &b);
}

static VALUE
rb_afl_abort_invariant(VALUE self, VALUE vmsg)
{
  (void)self;
  VALUE s = rb_obj_as_string(vmsg);
  fprintf(stderr, "INVARIANT[ruby_afl]: %.*s\n", (int)RSTRING_LEN(s), RSTRING_PTR(s));
  fflush(stderr);
  fuzz_abort_invariant();
  return Qnil;
}

static inline void
Init_afl_fuzz(void)
{
  const char *mode = getenv("FUZZ_RUBY_COV_MODE");
  if (mode && strcmp(mode, "xor") == 0) {
    g_afl_ruby_xor_mode = 1;
  }

#ifdef __AFL_FUZZ_TESTCASE_LEN
  if (!g_afl_ruby_guards_registered) {
    if (&__afl_final_loc != NULL && __afl_final_loc > 0) {
      g_afl_ruby_base = __afl_final_loc + 1u;
    } else {
      g_afl_ruby_base = 1u;
    }
  }
  const char *env_base = getenv("FUZZ_RUBY_EDGE_BASE");
  if (env_base && atoi(env_base) > 0) {
    g_afl_ruby_base = (uint32_t)atoi(env_base);
    g_afl_ruby_guards_registered = 0;
  }
#endif

  const char *dump_base = getenv("FUZZ_RUBY_DUMP_EDGE_BASE");
  if (dump_base && atoi(dump_base) != 0) {
    printf("%u\n", g_afl_ruby_base);
    fflush(stdout);
    _exit(0);
  }

  g_afl_id_eq = rb_intern("==");
  g_afl_id_ne = rb_intern("!=");
  g_afl_id_eqq = rb_intern("===");
  g_afl_id_start_with = rb_intern("start_with?");
  g_afl_id_end_with = rb_intern("end_with?");
  g_afl_id_include = rb_intern("include?");

  VALUE mAfl = rb_define_module("AflFuzz");
  rb_define_singleton_method(mAfl, "e", rb_afl_e, 1);
  rb_define_singleton_method(mAfl, "ijon_max", rb_afl_ijon_max, 2);
  rb_define_singleton_method(mAfl, "ijon_min", rb_afl_ijon_min, 2);
  rb_define_singleton_method(mAfl, "ijon_set", rb_afl_ijon_set, 2);
  rb_define_singleton_method(mAfl, "ijon_str", rb_afl_ijon_str, 2);
  rb_define_singleton_method(mAfl, "cmp_eq", rb_afl_cmp_eq, 3);
  rb_define_singleton_method(mAfl, "cmp_ne", rb_afl_cmp_ne, 3);
  rb_define_singleton_method(mAfl, "cmp_case", rb_afl_cmp_case, 3);
  rb_define_singleton_method(mAfl, "cmp_start_with", rb_afl_cmp_start_with, 3);
  rb_define_singleton_method(mAfl, "cmp_end_with", rb_afl_cmp_end_with, 3);
  rb_define_singleton_method(mAfl, "cmp_include", rb_afl_cmp_include, 3);
  rb_define_singleton_method(mAfl, "abort_invariant", rb_afl_abort_invariant, 1);
}

#endif /* RUBY_FUZZ_AFL_FUZZ_EXT_H */
