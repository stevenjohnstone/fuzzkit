/*
 * CRuby execution fuzzer harness (`cruby_exec`).
 *
 * Uses AFL++ deferred forkserver (`__AFL_INIT()` after `ruby_init()`) so every
 * fuzz input executes in a clean copy-on-write child with fresh heap, classes,
 * globals, and JIT code cache, guarded by a child-side seccomp-bpf sandbox
 * (zero Ruby-level stdlib stubbing).
 *
 * Environment variables:
 *   FUZZ_CRUBY_ENGINE=interp|yjit|zjit   Engine mode (default: interp)
 *   FUZZ_CRUBY_JIT_DIFF=yjit|zjit|peephole|compile_opts|tailcall
 *                                        Fork-snapshot behavioral differential oracle
 *   FUZZ_CRUBY_MAX_OPS=<N>               Call/back-edge budget (default: 5000)
 *   FUZZ_CRUBY_TIMEOUT_MS=<N>            ITIMER_VIRTUAL budget in ms (default: 200)
 *   FUZZ_CRUBY_GC_VERIFY=1|2             1: GC.auto_compact + compact + verify_internal_consistency; 2: + verify_compaction_references
 *   FUZZ_CRUBY_ALLOW_RACTOR=1            Allow Ractor.new (disabled by default for determinism/ASan)
 *   FUZZ_CRUBY_MAX_RACTORS=<N>           Max Ractor.new calls per input when allowed (default: 4, 0=unlimited)
 *   FUZZ_CRUBY_MAX_ALLOC_MB=<N>          Non-ASan RLIMIT_AS cap in MiB (default: 512)
 *   FUZZ_CRUBY_NO_SECCOMP=1              Disable seccomp-bpf (debugging only)
 *   FUZZ_CRUBY_VERBOSE=1                 Print Ruby exceptions in verify mode
 *   FUZZ_CRUBY_TRACE=1                   Emit TRACE TSV lines (for queue_health.rb / mutator_health.rb)
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif

#include "ruby.h"
#include "seccomp_sandbox.h"

#ifndef FUZZ_MAX_INPUT_SIZE
#  define FUZZ_MAX_INPUT_SIZE 4096
#endif

#if defined(FUZZ_CRUBY_CROSS_AFL) && !defined(__AFL_HAVE_MANUAL_CONTROL)
extern void __afl_manual_init(void);
#  define __AFL_HAVE_MANUAL_CONTROL 1
#  define __AFL_INIT() __afl_manual_init()
#endif

#ifdef RUBY_FUZZ_OP_BUDGET
extern void rb_fuzz_set_op_budget(int64_t ops);
extern void rb_fuzz_trip_budget(void);
extern void rb_fuzz_set_ractor_budget(long limit);
extern void rb_fuzz_set_box_budget(long limit);
extern void rb_fuzz_set_thread_budget(long limit);
extern void rb_fuzz_set_fiber_budget(long limit);
extern void rb_thread_atfork(void);
extern volatile sig_atomic_t rb_fuzz_budget_hit;
extern volatile sig_atomic_t rb_fuzz_budget_trips;
#else
static void rb_fuzz_set_op_budget(int64_t ops) { (void)ops; }
static void rb_fuzz_trip_budget(void) {}
static void rb_fuzz_set_ractor_budget(long limit) { (void)limit; }
static void rb_fuzz_set_box_budget(long limit) { (void)limit; }
static void rb_fuzz_set_thread_budget(long limit) { (void)limit; }
static void rb_fuzz_set_fiber_budget(long limit) { (void)limit; }
static volatile sig_atomic_t rb_fuzz_budget_hit = 0;
static volatile sig_atomic_t rb_fuzz_budget_trips = 0;
#endif

#ifdef FUZZ_COVERAGE
extern int __llvm_profile_write_file(void);
extern void __llvm_profile_reset_counters(void);
static inline void
cruby_cov_flush(void)
{
  (void)__llvm_profile_write_file();
}
#else
static inline void
cruby_cov_flush(void)
{
}
#endif

#if defined(__SANITIZE_ADDRESS__)
#  define FUZZ_HAS_ASAN 1
#elif defined(__has_feature)
#  if __has_feature(address_sanitizer)
#    define FUZZ_HAS_ASAN 1
#  endif
#endif

#ifdef FUZZ_HAS_ASAN
/* Disable ASan FakeStack (detect_stack_use_after_return=0) so deep Ruby
 * recursion raises SystemStackError instead of crashing inside __asan_memset
 * / __asan_memcpy on ASan's smaller FakeStack. */
const char *__asan_default_options(void) {
  return "detect_leaks=0:detect_stack_use_after_return=0:allocator_may_return_null=1";
}
#endif

#ifdef PRISM_FUZZ_IJON
#ifndef _USE_IJON
extern void ijon_set(uint32_t addr, uint32_t val);
extern void ijon_max(uint32_t addr, uint64_t val);
extern uint32_t ijon_hashstr(uint32_t old, const char *val);
#endif

static inline uint32_t
cruby_ijon_mix32(uint32_t h)
{
  h ^= h >> 16;
  h *= 0x85ebca6bu;
  h ^= h >> 13;
  h *= 0xc2b2ae35u;
  h ^= h >> 16;
  return h;
}

static inline uint32_t
cruby_ijon_hash_cstr(const char *s)
{
  uint32_t h = 2166136261u;
  if (!s) return 0u;
  for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
    h ^= (uint32_t)*p;
    h *= 16777619u;
  }
  return h;
}

#define CRUBY_IJON_SET_DYN(salt, x) \
  do { \
    static uint32_t base_hash = 0; \
    if (base_hash == 0) { \
      base_hash = ijon_hashstr((uint32_t)__LINE__, (char *)(uintptr_t)__FILE__); \
      if (base_hash == 0) base_hash = 1u; \
    } \
    uint32_t loc_hash = base_hash ^ (uint32_t)(salt); \
    if (loc_hash == 0) loc_hash = 1u; \
    ijon_set(loc_hash, cruby_ijon_mix32(loc_hash ^ (uint32_t)(x)) & 0xfffu); \
  } while (0)

#define CRUBY_IJON_SET(salt, x) CRUBY_IJON_SET_DYN((salt), (x))

#define CRUBY_IJON_MAX(salt, x) \
  do { \
    static uint32_t loc_hash = 0; \
    if (loc_hash == 0) { \
      loc_hash = ijon_hashstr((uint32_t)__LINE__, (char *)(uintptr_t)__FILE__) ^ (uint32_t)(salt); \
      if (loc_hash == 0) loc_hash = 1u; \
    } \
    ijon_max(loc_hash, (uint64_t)(x)); \
  } while (0)

struct cruby_iseq_ijon_stats {
  uint32_t iseq_count;
  uint32_t max_depth;
  uint32_t max_stack;
  uint32_t total_locals;
  uint32_t total_catch;
  uint32_t insn_budget;
};

static int
is_iseq_ary(VALUE v)
{
  if (!RB_TYPE_P(v, T_ARRAY) || RARRAY_LEN(v) < 14) return 0;
  VALUE magic = rb_ary_entry(v, 0);
  if (!RB_TYPE_P(magic, T_STRING)) return 0;
  return RSTRING_LEN(magic) >= 4 && memcmp(RSTRING_PTR(magic), "YARV", 4) == 0;
}

static void
walk_iseq_array(VALUE ary, uint32_t depth, struct cruby_iseq_ijon_stats *st)
{
  if (!is_iseq_ary(ary) || depth > 16 || st->iseq_count >= 64 || st->insn_budget == 0) {
    return;
  }
  st->iseq_count++;
  if (depth > st->max_depth) st->max_depth = depth;

  VALUE misc = rb_ary_entry(ary, 4);
  if (RB_TYPE_P(misc, T_HASH)) {
    VALUE sm = rb_hash_aref(misc, ID2SYM(rb_intern("stack_max")));
    if (RB_FIXNUM_P(sm)) {
      long v = FIX2LONG(sm);
      if (v > 0 && (uint32_t)v > st->max_stack) st->max_stack = (uint32_t)v;
    }
  }

  VALUE locals = rb_ary_entry(ary, 10);
  if (RB_TYPE_P(locals, T_ARRAY)) {
    st->total_locals += (uint32_t)RARRAY_LEN(locals);
  }

  VALUE catches = rb_ary_entry(ary, 11);
  if (RB_TYPE_P(catches, T_ARRAY)) {
    long clen = RARRAY_LEN(catches);
    st->total_catch += (uint32_t)clen;
    for (long i = 0; i < clen && i < 32; i++) {
      VALUE ce = rb_ary_entry(catches, i);
      if (!RB_TYPE_P(ce, T_ARRAY) || RARRAY_LEN(ce) < 2) continue;
      VALUE ctype = rb_ary_entry(ce, 0);
      if (SYMBOL_P(ctype)) {
        CRUBY_IJON_SET(0x208u, cruby_ijon_hash_cstr(rb_id2name(SYM2ID(ctype))));
      }
      VALUE ciseq = rb_ary_entry(ce, 1);
      if (is_iseq_ary(ciseq)) {
        walk_iseq_array(ciseq, depth + 1, st);
      }
    }
  }

  VALUE body = rb_ary_entry(ary, 13);
  if (!RB_TYPE_P(body, T_ARRAY)) return;
  long blen = RARRAY_LEN(body);
  uint32_t prev_op = 0;
  for (long i = 0; i < blen && st->insn_budget > 0; i++) {
    VALUE elem = rb_ary_entry(body, i);
    if (!RB_TYPE_P(elem, T_ARRAY) || RARRAY_LEN(elem) < 1) continue;
    VALUE op = rb_ary_entry(elem, 0);
    if (!SYMBOL_P(op)) continue;
    st->insn_budget--;
    uint32_t op_h = cruby_ijon_hash_cstr(rb_id2name(SYM2ID(op)));
    CRUBY_IJON_SET(0x206u, op_h);
    if (prev_op != 0) {
      CRUBY_IJON_SET(0x207u, (prev_op * 31u) ^ op_h);
    }
    prev_op = op_h;

    long elen = RARRAY_LEN(elem);
    for (long j = 1; j < elen; j++) {
      VALUE arg = rb_ary_entry(elem, j);
      if (is_iseq_ary(arg)) {
        walk_iseq_array(arg, depth + 1, st);
      }
    }
  }
}

static VALUE g_iseq_cls = Qundef;
static VALUE g_iseq_to_a_um = Qundef;
static VALUE g_vm_stat_m = Qundef;
static VALUE g_gc_stat_m = Qundef;
static VALUE g_jit_stats_m = Qundef;
static VALUE g_jit_reset_m = Qundef;

static long g_base_cc_inval = 0;
static long g_base_shape_id = 0;
static long g_base_cvar_state = 0;
static long g_base_major_gc = 0;
static long g_base_compact_gc = 0;
static long g_base_total_allocs = 0;
static long g_base_malloc_bytes = 0;

static VALUE
ijon_compile_body(VALUE iseq)
{
  VALUE ary = RB_UNDEF_P(g_iseq_to_a_um)
                  ? rb_funcall(iseq, rb_intern("to_a"), 0)
                  : rb_funcall(g_iseq_to_a_um, rb_intern("bind_call"), 1, iseq);
  struct cruby_iseq_ijon_stats st;
  memset(&st, 0, sizeof(st));
  st.insn_budget = 512;
  walk_iseq_array(ary, 1, &st);

  if (st.iseq_count > 0) CRUBY_IJON_MAX(0x201u, st.iseq_count);
  if (st.max_depth > 0) CRUBY_IJON_MAX(0x202u, st.max_depth);
  if (st.max_stack > 0) CRUBY_IJON_MAX(0x203u, st.max_stack);
  if (st.total_locals > 0) CRUBY_IJON_MAX(0x204u, st.total_locals);
  if (st.total_catch > 0) CRUBY_IJON_MAX(0x205u, st.total_catch);
  return Qnil;
}

static int
cstr_ends_with(const char *s, size_t slen, const char *suffix)
{
  size_t suflen = strlen(suffix);
  return slen >= suflen && memcmp(s + slen - suflen, suffix, suflen) == 0;
}

static int
jit_stat_foreach_cb(VALUE key, VALUE val, VALUE arg)
{
  uint32_t set_salt = (uint32_t)arg;
  if (!SYMBOL_P(key) || !RB_FIXNUM_P(val)) return ST_CONTINUE;
  long n = FIX2LONG(val);
  if (n <= 0) return ST_CONTINUE;

  const char *name = rb_id2name(SYM2ID(key));
  if (!name) return ST_CONTINUE;
  /* Skip wall-clock timings and memory/gauge counters that are non-resettable or
   * non-deterministic across calibration runs. */
  size_t nlen = strlen(name);
  if (cstr_ends_with(name, nlen, "_ms") ||
      cstr_ends_with(name, nlen, "_ns") ||
      cstr_ends_with(name, nlen, "_bytes") ||
      cstr_ends_with(name, nlen, "_size") ||
      cstr_ends_with(name, nlen, "_ratio") ||
      cstr_ends_with(name, nlen, "_page_count") ||
      strstr(name, "_time") != NULL ||
      strcmp(name, "live_iseq_count") == 0 ||
      strcmp(name, "iseq_alloc_count") == 0 ||
      strcmp(name, "object_shape_count") == 0 ||
      strcmp(name, "num_gc_obj_refs") == 0) {
    return ST_CONTINUE;
  }
  CRUBY_IJON_SET_DYN(set_salt, cruby_ijon_hash_cstr(name));

  if (strcmp(name, "compiled_iseq_count") == 0) {
    CRUBY_IJON_MAX(0x222u, (uint64_t)n);
  } else if (strcmp(name, "compiled_block_count") == 0 || strcmp(name, "compiled_side_exit_count") == 0) {
    CRUBY_IJON_MAX(0x223u, (uint64_t)n);
  } else if (strcmp(name, "invalidation_count") == 0) {
    CRUBY_IJON_MAX(0x224u, (uint64_t)n);
  } else if (strcmp(name, "side_exit_count") == 0) {
    CRUBY_IJON_MAX(0x225u, (uint64_t)n);
  } else if (strcmp(name, "yjit_insns_count") == 0 || strcmp(name, "zjit_insn_count") == 0) {
    CRUBY_IJON_MAX(0x226u, (uint64_t)n);
  } else if (strcmp(name, "failed_iseq_count") == 0) {
    CRUBY_IJON_MAX(0x227u, (uint64_t)n);
  } else if (strcmp(name, "inline_method_count") == 0 || strcmp(name, "inline_block_count") == 0) {
    CRUBY_IJON_MAX(0x228u, (uint64_t)n);
  } else if (strcmp(name, "guard_type_count") == 0 || strcmp(name, "guard_shape_count") == 0) {
    CRUBY_IJON_MAX(0x229u, (uint64_t)n);
  } else if (strcmp(name, "throw_count") == 0 || strcmp(name, "num_throw") == 0) {
    CRUBY_IJON_MAX(0x22au, (uint64_t)n);
  } else if (strcmp(name, "code_gc_count") == 0) {
    CRUBY_IJON_MAX(0x22bu, (uint64_t)n);
  }
  return ST_CONTINUE;
}

static long
read_stat_long(VALUE stat_m, const char *sym_name)
{
  if (RB_UNDEF_P(stat_m)) return 0;
  VALUE v = rb_funcall(stat_m, rb_intern("call"), 1, ID2SYM(rb_intern(sym_name)));
  return RB_FIXNUM_P(v) ? FIX2LONG(v) : 0;
}

static VALUE
ijon_snapshot_baselines_body(VALUE arg)
{
  (void)arg;
  if (!RB_UNDEF_P(g_jit_reset_m)) {
    rb_funcall(g_jit_reset_m, rb_intern("call"), 0);
  }
  g_base_cc_inval = read_stat_long(g_vm_stat_m, "constant_cache_invalidations");
  g_base_shape_id = read_stat_long(g_vm_stat_m, "next_shape_id");
  g_base_cvar_state = read_stat_long(g_vm_stat_m, "global_cvar_state");
  g_base_major_gc = read_stat_long(g_gc_stat_m, "major_gc_count");
  g_base_compact_gc = read_stat_long(g_gc_stat_m, "compact_count");
  g_base_total_allocs = read_stat_long(g_gc_stat_m, "total_allocated_objects");
  g_base_malloc_bytes = read_stat_long(g_gc_stat_m, "malloc_increase_bytes");
  return Qnil;
}

static VALUE
ijon_vm_gc_stats_body(VALUE arg)
{
  size_t code_len = (size_t)(uintptr_t)arg;
  if (code_len == 0) code_len = 1;
  long d_cc = read_stat_long(g_vm_stat_m, "constant_cache_invalidations") - g_base_cc_inval;
  long d_shape = read_stat_long(g_vm_stat_m, "next_shape_id") - g_base_shape_id;
  long d_cvar = read_stat_long(g_vm_stat_m, "global_cvar_state") - g_base_cvar_state;
  long d_major = read_stat_long(g_gc_stat_m, "major_gc_count") - g_base_major_gc;
  long d_compact = read_stat_long(g_gc_stat_m, "compact_count") - g_base_compact_gc;
  long d_allocs = read_stat_long(g_gc_stat_m, "total_allocated_objects") - g_base_total_allocs;
  long d_malloc = read_stat_long(g_gc_stat_m, "malloc_increase_bytes") - g_base_malloc_bytes;

  if (d_cc > 0) CRUBY_IJON_MAX(0x230u, (uint64_t)d_cc);
  if (d_shape > 0) CRUBY_IJON_MAX(0x231u, (uint64_t)d_shape);
  if (d_cvar > 0) CRUBY_IJON_MAX(0x232u, (uint64_t)d_cvar);
  if (d_major > 0) CRUBY_IJON_MAX(0x233u, (uint64_t)d_major);
  if (d_compact > 0) CRUBY_IJON_MAX(0x234u, (uint64_t)d_compact);
  /* Quantized GC allocation-bomb / off-heap xmalloc growth signals */
  if (d_allocs >= 64) CRUBY_IJON_MAX(0x235u, (uint64_t)(d_allocs >> 6));
  if (d_allocs > 0) {
    long alloc_ratio = d_allocs / (long)code_len;
    if (alloc_ratio > 0) CRUBY_IJON_MAX(0x236u, (uint64_t)alloc_ratio);
  }
  if (d_malloc >= 1024) CRUBY_IJON_MAX(0x237u, (uint64_t)(d_malloc >> 10));
  return Qnil;
}

static VALUE
ijon_jit_stats_body(VALUE arg)
{
  const char *engine = (const char *)arg;
  if (RB_UNDEF_P(g_jit_stats_m)) return Qnil;
  VALUE stats = rb_funcall(g_jit_stats_m, rb_intern("call"), 0);
  if (RB_TYPE_P(stats, T_HASH)) {
    uint32_t salt = (strcmp(engine, "yjit") == 0) ? 0x220u : 0x221u;
    rb_hash_foreach(stats, jit_stat_foreach_cb, (VALUE)salt);
  }
  return Qnil;
}
#endif /* PRISM_FUZZ_IJON */

static VALUE g_gc_mod = Qundef;

static VALUE
reset_gc_stress_body(VALUE arg)
{
  (void)arg;
  if (!RB_UNDEF_P(g_gc_mod)) {
    rb_funcall(g_gc_mod, rb_intern("stress="), 1, Qfalse);
  }
  return Qnil;
}

static void
on_vtalrm(int sig)
{
  (void)sig;
  rb_fuzz_trip_budget();
}

static int g_trace_fd = -1;
static char g_trace_timeout_line[640];
static size_t g_trace_timeout_len = 0;

static void
cruby_trace_write(const char *outcome, const char *exc_class, size_t code_len, const char *path)
{
  if (g_trace_fd < 0) return;
  char buf[768];
  int n = snprintf(buf, sizeof(buf), "TRACE\t%s\t%s\t0\t0\t0\t%zu\t%s\n",
                   outcome,
                   (exc_class && *exc_class) ? exc_class : "-",
                   code_len,
                   path ? path : "-");
  if (n > 0) {
    size_t to_write = (size_t)n < sizeof(buf) ? (size_t)n : sizeof(buf) - 1;
    ssize_t unused = write(g_trace_fd, buf, to_write);
    (void)unused;
  }
}

static void
on_alrm(int sig)
{
  (void)sig;
  if (g_trace_fd >= 0 && g_trace_timeout_len > 0) {
    ssize_t unused = write(g_trace_fd, g_trace_timeout_line, g_trace_timeout_len);
    (void)unused;
  }
  _exit(0);
}

static long
env_long(const char *name, long defval)
{
  const char *v = getenv(name);
  if (!v || !*v) return defval;
  char *end = NULL;
  long n = strtol(v, &end, 10);
  if (end == v) return defval;
  return n;
}

static int
env_flag(const char *name)
{
  const char *v = getenv(name);
  return v && v[0] == '1' && v[1] == '\0';
}

static char *
read_input_file(const char *path, size_t *out_len)
{
  FILE *fp = (strcmp(path, "-") == 0) ? stdin : fopen(path, "rb");
  if (!fp) return NULL;

  size_t cap = FUZZ_MAX_INPUT_SIZE + 1;
  char *buf = (char *)malloc(cap);
  if (!buf) {
    if (fp != stdin) fclose(fp);
    return NULL;
  }

  size_t len = fread(buf, 1, FUZZ_MAX_INPUT_SIZE, fp);
  if (fp != stdin) fclose(fp);
  buf[len] = '\0';
  *out_len = len;
  return buf;
}

/* Optional per-input compile/runtime feature flags encoded in header byte 2
 * (bits 0x04..0x80; standard `00 00 03 01` seeds have `flags == 0` = all defaults). */
#define CRUBY_FLAG_TAILCALL_OPT       0x04u /* tailcall_optimization: true */
#define CRUBY_FLAG_FROZEN_STR         0x08u /* frozen_string_literal: true */
#define CRUBY_FLAG_NO_SPECIALIZED     0x10u /* specialized_instruction: false */
#define CRUBY_FLAG_NO_PEEPHOLE        0x20u /* peephole_optimization: false */
#define CRUBY_FLAG_INSN_UNIFICATION   0x40u /* instructions_unification: true */
#define CRUBY_FLAG_GC_AUTO_COMPACT    0x80u /* GC.auto_compact = true */

struct eval_ctx {
  const char *code;
  size_t len;
  uint8_t flags;
};

#ifndef PRISM_FUZZ_IJON
static VALUE g_iseq_cls = Qundef;
#endif

static VALUE
compile_body(VALUE arg)
{
  struct eval_ctx *ctx = (struct eval_ctx *)arg;
  if ((ctx->flags & CRUBY_FLAG_GC_AUTO_COMPACT) && !RB_UNDEF_P(g_gc_mod)) {
    rb_funcall(g_gc_mod, rb_intern("auto_compact="), 1, Qtrue);
  }
  VALUE str = rb_utf8_str_new(ctx->code, (long)ctx->len);
  VALUE fname = rb_str_new_cstr("fuzz.rb");
  uint8_t cflags = ctx->flags & (uint8_t)(CRUBY_FLAG_TAILCALL_OPT |
                                          CRUBY_FLAG_FROZEN_STR |
                                          CRUBY_FLAG_NO_SPECIALIZED |
                                          CRUBY_FLAG_NO_PEEPHOLE |
                                          CRUBY_FLAG_INSN_UNIFICATION);
  if (cflags == 0) {
    VALUE argv[4] = { str, fname, fname, INT2FIX(1) };
    return rb_funcallv(g_iseq_cls, rb_intern("compile"), 4, argv);
  }
  VALUE opts = rb_hash_new();
  if (cflags & CRUBY_FLAG_TAILCALL_OPT) {
    rb_hash_aset(opts, ID2SYM(rb_intern("tailcall_optimization")), Qtrue);
  }
  if (cflags & CRUBY_FLAG_FROZEN_STR) {
    rb_hash_aset(opts, ID2SYM(rb_intern("frozen_string_literal")), Qtrue);
  }
  if (cflags & CRUBY_FLAG_NO_SPECIALIZED) {
    rb_hash_aset(opts, ID2SYM(rb_intern("specialized_instruction")), Qfalse);
  }
  if (cflags & CRUBY_FLAG_NO_PEEPHOLE) {
    rb_hash_aset(opts, ID2SYM(rb_intern("peephole_optimization")), Qfalse);
  }
  if (cflags & CRUBY_FLAG_INSN_UNIFICATION) {
    rb_hash_aset(opts, ID2SYM(rb_intern("instructions_unification")), Qtrue);
  }
  VALUE argv[5] = { str, fname, fname, INT2FIX(1), opts };
  return rb_funcallv_kw(g_iseq_cls, rb_intern("compile"), 5, argv, RB_PASS_KEYWORDS);
}

static VALUE
eval_iseq_body(VALUE iseq)
{
  return rb_funcall(iseq, rb_intern("eval"), 0);
}

static VALUE
gc_verify_body(VALUE mode)
{
  if (RB_UNDEF_P(g_gc_mod)) return Qnil;
  if ((long)mode >= 2) {
    rb_funcall(g_gc_mod, rb_intern("verify_internal_consistency"), 0);
    VALUE kw = rb_hash_new();
    rb_hash_aset(kw, ID2SYM(rb_intern("toward")), ID2SYM(rb_intern("empty")));
    rb_hash_aset(kw, ID2SYM(rb_intern("expand_heap")), Qfalse);
    rb_funcallv_kw(g_gc_mod, rb_intern("verify_compaction_references"), 1, &kw, RB_PASS_KEYWORDS);
  } else {
    rb_funcall(g_gc_mod, rb_intern("compact"), 0);
    rb_funcall(g_gc_mod, rb_intern("verify_internal_consistency"), 0);
  }
  return Qnil;
}

static void
redirect_stdio_devnull(void)
{
  int dn = open("/dev/null", O_RDWR);
  if (dn < 0) return;
  (void)dup2(dn, STDIN_FILENO);
#ifdef __AFL_COMPILER
  if (!env_flag("FUZZ_CRUBY_VERBOSE")) {
    (void)dup2(dn, STDOUT_FILENO);
  }
#endif
  if (dn > STDERR_FILENO) close(dn);
}

static VALUE g_jit_diff_mod = Qnil;
static ID g_jit_diff_run_id = 0;
static ID g_jit_diff_opt_diff_id = 0;

static int
cruby_ident_char(unsigned char c)
{
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
         (c >= '0' && c <= '9') || c == '_';
}

/* Fast source-level pre-filter for FUZZ_CRUBY_JIT_DIFF: skip inputs containing
 * NUL bytes or known nondeterministic / introspection / threading APIs. */
static int
cruby_jit_diff_source_noisy(const char *code, size_t len)
{
  static const char *const noisy_words[] = {
    "Time", "Process", "GC", "ObjectSpace", "YJIT", "ZJIT",
    "Thread", "Ractor", "Fiber", "Random", "SecureRandom",
    "srand", "rand", "object_id", "__id__", "fork", "spawn",
    "system", "exec", "sleep", "IO", "File", "Dir", "Socket",
    "STDIN", "STDOUT", "STDERR", "ENV", "caller", "backtrace",
    "TracePoint", "Signal", "at_exit", "exit", "abort", "Binding",
    "PID", "PROCESS_ID", "hash", "timeout",
    NULL
  };
  if (len == 0 || memchr(code, '\0', len) != NULL) return 1;
  /* Skip $$ (current process PID, which differs across forked children). */
  for (size_t pos = 0; pos + 1 < len; pos++) {
    if (code[pos] == '$' && code[pos + 1] == '$') return 1;
  }
  for (size_t i = 0; noisy_words[i] != NULL; i++) {
    const char *w = noisy_words[i];
    size_t wlen = strlen(w);
    if (wlen > len) continue;
    for (size_t pos = 0; pos + wlen <= len; pos++) {
      if (memcmp(code + pos, w, wlen) == 0) {
        int left_ok = (pos == 0) || !cruby_ident_char((unsigned char)code[pos - 1]);
        int right_ok = (pos + wlen == len) || !cruby_ident_char((unsigned char)code[pos + wlen]);
        if (left_ok && right_ok) return 1;
      }
    }
  }
  return 0;
}

struct jit_diff_call_ctx {
  const char *code;
  size_t code_len;
  int jit_mode; /* 0 = interp, 1 = yjit, 2 = zjit, 3 = peephole_off, 4 = compile_opts_off, 5 = tailcall_on */
};

static VALUE
jit_diff_call_body(VALUE arg)
{
  struct jit_diff_call_ctx *c = (struct jit_diff_call_ctx *)arg;
  VALUE code_str = rb_utf8_str_new(c->code, (long)c->code_len);
  VALUE mode_sym = Qnil;
  if (c->jit_mode == 1) mode_sym = ID2SYM(rb_intern("yjit"));
  else if (c->jit_mode == 2) mode_sym = ID2SYM(rb_intern("zjit"));
  else if (c->jit_mode == 3) mode_sym = ID2SYM(rb_intern("peephole_off"));
  else if (c->jit_mode == 4) mode_sym = ID2SYM(rb_intern("compile_opts_off"));
  else if (c->jit_mode == 5) mode_sym = ID2SYM(rb_intern("tailcall_on"));
  return rb_funcall(g_jit_diff_mod, g_jit_diff_run_id, 2, code_str, mode_sym);
}

static VALUE
jit_diff_opt_diff_body(VALUE arg)
{
  struct jit_diff_call_ctx *c = (struct jit_diff_call_ctx *)arg;
  VALUE code_str = rb_utf8_str_new(c->code, (long)c->code_len);
  VALUE mode_sym = Qnil;
  if (c->jit_mode == 3) mode_sym = ID2SYM(rb_intern("peephole_off"));
  else if (c->jit_mode == 4) mode_sym = ID2SYM(rb_intern("compile_opts_off"));
  else if (c->jit_mode == 5) mode_sym = ID2SYM(rb_intern("tailcall_on"));
  return rb_funcall(g_jit_diff_mod, g_jit_diff_opt_diff_id, 2, code_str, mode_sym);
}

/* Fork a clean child from the pre-eval COW snapshot, optionally enable YJIT/ZJIT,
 * evaluate `code`, and return the canonical summary via pipe.
 * Returns: 0 = got summary in out_buf, 1 = skip (timeout/budget/syntax/threaded/nomem),
 *         -1 = child crashed with fatal signal (out_sig set). */
static int
run_jit_diff_child(const char *code, size_t code_len, int jit_mode,
                   long max_ops, long timeout_ms, long max_nofile, int no_seccomp,
                   char *out_buf, size_t out_cap, int *out_sig)
{
  int pfd[2];
  if (pipe(pfd) != 0) return 1;
  pid_t parent_pid = getpid();
  pid_t cpid = fork();
  if (cpid < 0) {
    close(pfd[0]);
    close(pfd[1]);
    return 1;
  }
  if (cpid == 0) {
#ifdef __linux__
    (void)prctl(PR_SET_PDEATHSIG, SIGKILL);
    if (getppid() != parent_pid) _exit(1);
#endif
    close(pfd[0]);
#ifdef RUBY_FUZZ_OP_BUDGET
    rb_thread_atfork();
#endif
    redirect_stdio_devnull();
#ifndef FUZZ_HAS_ASAN
    long max_mb = env_long("FUZZ_CRUBY_MAX_ALLOC_MB", 512);
    if (max_mb > 0) {
      struct rlimit rl;
      rl.rlim_cur = (rlim_t)max_mb * 1024u * 1024u;
      rl.rlim_max = rl.rlim_cur;
      (void)setrlimit(RLIMIT_AS, &rl);
    }
#endif
    if (max_nofile > 0) {
      struct rlimit rl_nofile;
      rl_nofile.rlim_cur = (rlim_t)max_nofile;
      rl_nofile.rlim_max = rl_nofile.rlim_cur;
      (void)setrlimit(RLIMIT_NOFILE, &rl_nofile);
    }
    if (!no_seccomp) {
      if (cruby_fuzz_install_seccomp() != 0) _exit(2);
    } else {
      (void)chdir("/tmp");
    }
    if (max_ops > 0) {
      rb_fuzz_set_op_budget((int64_t)max_ops);
    }
    if (timeout_ms > 0) {
      struct itimerval it;
      memset(&it, 0, sizeof(it));
      it.it_value.tv_sec = timeout_ms / 1000;
      it.it_value.tv_usec = (timeout_ms % 1000) * 1000;
      it.it_interval.tv_usec = 10000;
      (void)setitimer(ITIMER_VIRTUAL, &it, NULL);
      struct itimerval wall_it;
      memset(&wall_it, 0, sizeof(wall_it));
      /* Give wall-clock ITIMER_REAL generous headroom over CPU-time ITIMER_VIRTUAL
       * so multi-worker CPU preemption doesn't kill a calibration run mid-exec
       * and poison AFL++ var_byte_count; ITIMER_VIRTUAL bounds CPU work cleanly. */
      long wms = timeout_ms * 4 + 1000;
      wall_it.it_value.tv_sec = wms / 1000;
      wall_it.it_value.tv_usec = (wms % 1000) * 1000;
      (void)setitimer(ITIMER_REAL, &wall_it, NULL);
    }

    int heap_bump = (jit_mode < 0);
    int actual_mode = heap_bump ? -(jit_mode + 1) : jit_mode;
    if (heap_bump) {
      /* Shift Ruby VWA size pools (40B/80B/160B/320B) by an odd number of slots
       * before running the confirmation fork so any address-smuggling gadget
       * (Object#to_s -> crc32/adler32/pack('m0')/regex/reverse) produces a
       * different output and is rejected as non-deterministic. */
      volatile VALUE bump_ary = rb_ary_new_capa(37);
      for (int bi = 0; bi < 17; bi++) {
        rb_ary_push(bump_ary, rb_obj_alloc(rb_cObject));
        rb_ary_push(bump_ary, rb_str_new_cstr("heap_bump_shift_0123456789abcdef"));
      }
      (void)bump_ary;
    }

    struct jit_diff_call_ctx ctx = { code, code_len, actual_mode };
    int state = 0;
    VALUE res = rb_protect(jit_diff_call_body, (VALUE)&ctx, &state);
    int budget_hit = (rb_fuzz_budget_hit != 0 || rb_fuzz_budget_trips > 0);
    rb_fuzz_set_op_budget(0);

    const char *msg = "SKIP";
    size_t mlen = 4;
    if (budget_hit) {
      msg = "BUDGET";
      mlen = 6;
    } else if (state != 0) {
      VALUE err = rb_errinfo();
      if (!NIL_P(err) && rb_obj_is_kind_of(err, rb_eNoMemError)) {
        msg = "NOMEM";
        mlen = 5;
      } else {
        msg = "SKIP";
        mlen = 4;
      }
    } else if (RB_TYPE_P(res, T_STRING)) {
      msg = RSTRING_PTR(res);
      mlen = (size_t)RSTRING_LEN(res);
      if (mlen > 500) mlen = 500;
    }
    (void)!write(pfd[1], msg, mlen);
    close(pfd[1]);
    _exit(0);
  }

  close(pfd[1]);
  size_t total = 0;
  while (total + 1 < out_cap) {
    ssize_t n = read(pfd[0], out_buf + total, out_cap - 1 - total);
    if (n <= 0) break;
    total += (size_t)n;
  }
  out_buf[total] = '\0';
  close(pfd[0]);

  int wst = 0;
  (void)waitpid(cpid, &wst, 0);
  if (WIFSIGNALED(wst)) {
    int sig = WTERMSIG(wst);
    if (sig == SIGALRM || sig == SIGVTALRM || sig == SIGKILL) return 1;
    if (out_sig) *out_sig = sig;
    return -1;
  }
  if (total == 0 ||
      strcmp(out_buf, "SYNTAX") == 0 ||
      strcmp(out_buf, "BUDGET") == 0 ||
      strcmp(out_buf, "THREADED") == 0 ||
      strcmp(out_buf, "NOMEM") == 0 ||
      strcmp(out_buf, "SKIP") == 0) {
    return 1;
  }
  return 0;
}

int
main(int argc, char **argv)
{
  const char *input_path = NULL;
  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
      fprintf(stderr, "Usage: %s <input.rb | ->\n", argv[0]);
      return 0;
    }
    input_path = argv[i];
  }
  if (!input_path) {
    input_path = "-";
  }

  const char *engine = getenv("FUZZ_CRUBY_ENGINE");
  if (!engine || !*engine) engine = "interp";
  const char *jit_diff = getenv("FUZZ_CRUBY_JIT_DIFF");
  int jit_diff_mode = 0;
  if (jit_diff && strcmp(jit_diff, "yjit") == 0) jit_diff_mode = 1;
  else if (jit_diff && strcmp(jit_diff, "zjit") == 0) jit_diff_mode = 2;
  else if (jit_diff && strcmp(jit_diff, "peephole") == 0) jit_diff_mode = 3;
  else if (jit_diff && strcmp(jit_diff, "compile_opts") == 0) jit_diff_mode = 4;
  else if (jit_diff && strcmp(jit_diff, "tailcall") == 0) jit_diff_mode = 5;
  long max_ops = env_long("FUZZ_CRUBY_MAX_OPS", 5000);
  long timeout_ms = env_long("FUZZ_CRUBY_TIMEOUT_MS", 200);
  long gc_verify = env_long("FUZZ_CRUBY_GC_VERIFY", 0);
  int allow_ractor = env_flag("FUZZ_CRUBY_ALLOW_RACTOR");
  long max_ractors = env_long("FUZZ_CRUBY_MAX_RACTORS", 4);
  long max_boxes = env_long("FUZZ_CRUBY_MAX_BOXES", 8);
  long max_threads = env_long("FUZZ_CRUBY_MAX_THREADS", 8);
  long max_fibers = env_long("FUZZ_CRUBY_MAX_FIBERS", 64);
  long max_nofile = env_long("FUZZ_CRUBY_MAX_NOFILE", 64);
#ifdef FUZZ_COVERAGE
  int no_seccomp = env_long("FUZZ_CRUBY_NO_SECCOMP", 1) != 0;
#else
  int no_seccomp = env_flag("FUZZ_CRUBY_NO_SECCOMP");
#endif
  int verbose = env_flag("FUZZ_CRUBY_VERBOSE");

#ifdef FUZZ_HAS_ASAN
  /* CRuby's M:N Ractor scheduler reuses coroutine stacks without unpoisoning
   * ASan stack redzones (coroutine_initialize memset false positive). Default
   * to 1:1 threads under ASan unless the caller explicitly sets RUBY_MN_THREADS.
   * Tighten VM and C machine stack limits so deep Ruby/C recursion raises
   * SystemStackError well before ASan's 2-4x larger C frames hit the OS guard page. */
  (void)setenv("RUBY_MN_THREADS", "0", 0);
  (void)setenv("RUBY_THREAD_VM_STACK_SIZE", "65536", 0);
  (void)setenv("RUBY_THREAD_MACHINE_STACK_SIZE", "262144", 0);
  (void)setenv("RUBY_FIBER_VM_STACK_SIZE", "32768", 0);
  (void)setenv("RUBY_FIBER_MACHINE_STACK_SIZE", "131072", 0);
#else
  /* AFL++ / UBSan instrumentation also inflates C stack frames vs vanilla CRuby;
   * cap VM and C machine stacks so deep C<->Ruby recursion raises SystemStackError
   * instead of hitting the OS guard page. */
  (void)setenv("RUBY_THREAD_VM_STACK_SIZE", "131072", 0);
  (void)setenv("RUBY_THREAD_MACHINE_STACK_SIZE", "524288", 0);
  (void)setenv("RUBY_FIBER_VM_STACK_SIZE", "65536", 0);
  (void)setenv("RUBY_FIBER_MACHINE_STACK_SIZE", "262144", 0);
#endif

  /* Use a deterministic SipHash/object hash salt across workers and triage unless
   * overridden by the caller (FUZZ_CRUBY_HASH_SEED="" restores random seeding). */
  (void)setenv("FUZZ_CRUBY_HASH_SEED", "1", 0);

  /* Initialize CRuby once in the parent BEFORE __AFL_INIT(). */
  ruby_sysinit(&argc, &argv);
  RUBY_INIT_STACK;
  ruby_init();

  char *ruby_argv[12];
  int ruby_argc = 0;
  /* Pass the writable OS argv[0] (not a .rodata literal) so `$0 = ...` / setproctitle
   * does not SIGSEGV writing to read-only memory. */
  ruby_argv[ruby_argc++] = (argc > 0 && argv[0]) ? argv[0] : (char *)"cruby_exec";
  ruby_argv[ruby_argc++] = (char *)"--disable-gems";
  if (!verbose) {
    ruby_argv[ruby_argc++] = (char *)"-W0";
  }
  if (jit_diff_mode == 1) {
    ruby_argv[ruby_argc++] = (char *)"--yjit-disable";
    ruby_argv[ruby_argc++] = (char *)"--yjit-call-threshold=1";
    ruby_argv[ruby_argc++] = (char *)"--yjit-verify-ctx";
  } else if (jit_diff_mode == 2) {
    ruby_argv[ruby_argc++] = (char *)"--zjit-disable";
    ruby_argv[ruby_argc++] = (char *)"--zjit-call-threshold=2";
    ruby_argv[ruby_argc++] = (char *)"--zjit-num-profiles=1";
  } else if (strcmp(engine, "yjit") == 0) {
    ruby_argv[ruby_argc++] = (char *)"--yjit";
    ruby_argv[ruby_argc++] = (char *)"--yjit-call-threshold=1";
    ruby_argv[ruby_argc++] = (char *)"--yjit-verify-ctx";
#ifdef PRISM_FUZZ_IJON
    ruby_argv[ruby_argc++] = (char *)"--yjit-stats";
#endif
  } else if (strcmp(engine, "zjit") == 0) {
    ruby_argv[ruby_argc++] = (char *)"--zjit";
    ruby_argv[ruby_argc++] = (char *)"--zjit-call-threshold=1";
#ifdef PRISM_FUZZ_IJON
    ruby_argv[ruby_argc++] = (char *)"--zjit-stats";
#endif
  }
  ruby_argv[ruby_argc++] = (char *)"-e";
  ruby_argv[ruby_argc++] = (char *)"";

  void *node = ruby_options(ruby_argc, ruby_argv);
  int state = 0;
  if (!ruby_executable_node(node, &state)) {
    fprintf(stderr, "cruby_exec: ruby_options failed (state=%d)\n", state);
    return 1;
  }

  /* Cache RubyVM::InstructionSequence / GC / YJIT / ZJIT before fuzzed code can redefine them. */
  VALUE rubyvm_mod = rb_const_get(rb_cObject, rb_intern("RubyVM"));
  g_iseq_cls = rb_const_get(rubyvm_mod, rb_intern("InstructionSequence"));
  rb_gc_register_mark_object(g_iseq_cls);
  g_gc_mod = rb_const_get(rb_cObject, rb_intern("GC"));
  rb_gc_register_mark_object(g_gc_mod);
#ifdef PRISM_FUZZ_IJON
  g_iseq_to_a_um = rb_funcall(g_iseq_cls, rb_intern("instance_method"), 1, ID2SYM(rb_intern("to_a")));
  rb_gc_register_mark_object(g_iseq_to_a_um);
  g_vm_stat_m = rb_funcall(rubyvm_mod, rb_intern("method"), 1, ID2SYM(rb_intern("stat")));
  rb_gc_register_mark_object(g_vm_stat_m);
  g_gc_stat_m = rb_funcall(g_gc_mod, rb_intern("method"), 1, ID2SYM(rb_intern("stat")));
  rb_gc_register_mark_object(g_gc_stat_m);
  if (jit_diff_mode == 1) {
    ruby_argv[ruby_argc++] = (char *)"--yjit-disable";
    ruby_argv[ruby_argc++] = (char *)"--yjit-call-threshold=1";
    ruby_argv[ruby_argc++] = (char *)"--yjit-verify-ctx";
  } else if (jit_diff_mode == 2) {
    ruby_argv[ruby_argc++] = (char *)"--zjit-disable";
    ruby_argv[ruby_argc++] = (char *)"--zjit-call-threshold=2";
    ruby_argv[ruby_argc++] = (char *)"--zjit-num-profiles=1";
  } else if (strcmp(engine, "yjit") == 0) {
    VALUE yjit_mod = rb_const_get(rubyvm_mod, rb_intern("YJIT"));
    g_jit_stats_m = rb_funcall(yjit_mod, rb_intern("method"), 1, ID2SYM(rb_intern("runtime_stats")));
    rb_gc_register_mark_object(g_jit_stats_m);
    if (rb_respond_to(yjit_mod, rb_intern("reset_stats!"))) {
      g_jit_reset_m = rb_funcall(yjit_mod, rb_intern("method"), 1, ID2SYM(rb_intern("reset_stats!")));
      rb_gc_register_mark_object(g_jit_reset_m);
    }
  } else if (strcmp(engine, "zjit") == 0) {
    VALUE zjit_mod = rb_const_get(rubyvm_mod, rb_intern("ZJIT"));
    g_jit_stats_m = rb_funcall(zjit_mod, rb_intern("method"), 1, ID2SYM(rb_intern("stats")));
    rb_gc_register_mark_object(g_jit_stats_m);
    if (rb_respond_to(zjit_mod, rb_intern("reset_stats!"))) {
      g_jit_reset_m = rb_funcall(zjit_mod, rb_intern("method"), 1, ID2SYM(rb_intern("reset_stats!")));
      rb_gc_register_mark_object(g_jit_reset_m);
    }
  }
#endif

  /* Deterministic PRNG seed and optional GC compaction.
   * Do NOT set Regexp.timeout here: a wall-clock Regexp.timeout (e.g. 50ms) raises Regexp::TimeoutError
   * nondeterministically across runs/forks, causing thousands of differing edges in AFL++ var_byte_count
   * and false-positive jit_diff mismatches; let AFL++'s fixed -t + AFL_IGNORE_TIMEOUTS=1 drop backtracking.
   * Drop arch-specific .so directories from $LOAD_PATH BEFORE preloading encodings and stdlib extensions:
   * CRuby's search_required() checks $LOAD_PATH for .so files BEFORE vm->static_ext_inits, so keeping
   * /usr/local/lib/ruby/<ver>/<arch> on $LOAD_PATH would dlopen() the container's uninstrumented .so files
   * instead of using our AFL++/sanitizer-instrumented statically linked ext and enc archives (and would
   * cause RUBY_BOX=1 to copy .so files into /tmp). Keep the arch-independent rubylibdir so .rb wrappers
   * (json.rb, ripper.rb, date.rb, objspace.rb) still resolve cleanly. */
  {
    int preload_state = 0;
    rb_eval_string_protect(
        verbose
            ? "srand(0); "
              "$LOAD_PATH.reject! { |p| File.exist?(File.join(p, 'stringio.so')) || File.exist?(File.join(p, 'enc')) }; "
              "Encoding.name_list.each { |n| begin; Encoding.find(n); rescue Exception; end }; "
              "%w[stringio strscan objspace ripper json zlib date coverage psych openssl digest digest/sha2 digest/md5 digest/rmd160 digest/blake3 digest/bubblebabble digest/crc32 cgi/escape erb/escape continuation pathname].each { |l| begin; require l; rescue Exception; end }"
            : "srand(0); Thread.report_on_exception = false; "
              "$LOAD_PATH.reject! { |p| File.exist?(File.join(p, 'stringio.so')) || File.exist?(File.join(p, 'enc')) }; "
              "Encoding.name_list.each { |n| begin; Encoding.find(n); rescue Exception; end }; "
              "%w[stringio strscan objspace ripper json zlib date coverage psych openssl digest digest/sha2 digest/md5 digest/rmd160 digest/blake3 digest/bubblebabble digest/crc32 cgi/escape erb/escape continuation pathname].each { |l| begin; require l; rescue Exception; end }",
        &preload_state);
    if (preload_state) {
      rb_set_errinfo(Qnil);
    }
  }
  if (gc_verify) {
    rb_eval_string("GC.auto_compact = true");
  }
  /* Enforce global C-level Ractor, Ruby::Box, Thread, and Fiber budgets
   * (cannot be bypassed by Ruby monkeypatching, remove_method, bind_call, or nested boxes). */
  rb_fuzz_set_ractor_budget(allow_ractor ? max_ractors : 0);
  rb_fuzz_set_box_budget(max_boxes);
  rb_fuzz_set_thread_budget(max_threads);
  rb_fuzz_set_fiber_budget(max_fibers);
  if (strcmp(engine, "zjit") == 0 || strcmp(engine, "yjit") == 0) {
    /* Trigger one JIT compilation before __AFL_INIT() so Rust's thread-local
     * RandomState (HashMap/HashSet SipHash KEYS) is seeded once in the parent
     * and inherited identically by every forked child. */
    int jit_warm_state = 0;
    rb_eval_string_protect(
        "Module.new { def self.w(x); x + 1; end; 4.times { |i| w(i) } }",
        &jit_warm_state);
    if (jit_warm_state) {
      rb_set_errinfo(Qnil);
    }
  }
  /* When seccomp-bpf is unavailable (e.g. 32-bit ARM under qemu-arm), install a
   * Ruby-level fallback sandbox before __AFL_INIT() so process spawning and
   * destructive filesystem writes fail deterministically with Errno::EPERM
   * (matching seccomp-bpf on 64-bit, preventing both shell-exec exposure and
   * backtick/waitpid stability drops). */
  if (no_seccomp &&
      (
#if !defined(__aarch64__) && !defined(__x86_64__)
        1
#else
        env_flag("FUZZ_CRUBY_SANDBOX_FALLBACK")
#endif
      )) {
    int sb_state = 0;
    rb_eval_string_protect(
        "module Kernel\n"
        "  %i[` system exec spawn fork].each do |m|\n"
        "    define_method(m) { |*| raise Errno::EPERM }\n"
        "    module_function m\n"
        "  end\n"
        "  alias _fuzz_orig_open open\n"
        "  def open(name, *a, **kw, &b)\n"
        "    raise Errno::EPERM if name.is_a?(String) && name.start_with?('|')\n"
        "    _fuzz_orig_open(name, *a, **kw, &b)\n"
        "  end\n"
        "  module_function :open\n"
        "end\n"
        "class << Process\n"
        "  %i[spawn exec fork kill].each { |m| define_method(m) { |*| raise Errno::EPERM } }\n"
        "end\n"
        "class << IO\n"
        "  %i[popen write binwrite].each { |m| define_method(m) { |*| raise Errno::EPERM } }\n"
        "  alias _fuzz_orig_sysopen sysopen\n"
        "  def sysopen(path, mode = 'r', *a)\n"
        "    if (mode.is_a?(String) && mode.match?(/[wa+]/)) ||\n"
        "       (mode.is_a?(Integer) && (mode & (File::WRONLY | File::RDWR | File::CREAT | File::TRUNC | File::APPEND)) != 0)\n"
        "      raise Errno::EPERM\n"
        "    end\n"
        "    _fuzz_orig_sysopen(path, mode, *a)\n"
        "  end\n"
        "end\n"
        "class << File\n"
        "  %i[unlink delete rename chmod chown lchmod lchown truncate link symlink write binwrite].each do |m|\n"
        "    define_method(m) { |*| raise Errno::EPERM }\n"
        "  end\n"
        "  alias _fuzz_orig_open open\n"
        "  def open(path, mode = 'r', *a, **kw, &b)\n"
        "    if (mode.is_a?(String) && mode.match?(/[wa+]/)) ||\n"
        "       (mode.is_a?(Integer) && (mode & (File::WRONLY | File::RDWR | File::CREAT | File::TRUNC | File::APPEND)) != 0)\n"
        "      raise Errno::EPERM\n"
        "    end\n"
        "    _fuzz_orig_open(path, mode, *a, **kw, &b)\n"
        "  end\n"
        "  alias new open\n"
        "end\n"
        "class << Dir\n"
        "  %i[mkdir rmdir delete unlink chdir].each { |m| define_method(m) { |*| raise Errno::EPERM } }\n"
        "end\n",
        &sb_state);
    if (sb_state) {
      rb_set_errinfo(Qnil);
    }
  }
  /* Stabilize pre-fork heap state so forked children start from a consistent GC baseline. */
  if (jit_diff_mode != 0) {
    int jd_state = 0;
    rb_eval_string_protect(
        "module FuzzJitDiff\n"
        "  ADDR_RE = /0[xX][0-9a-fA-F]{6,16}/\n"
        "  CLS_M = Kernel.instance_method(:class)\n"
        "  class Out\n"
        "    attr_reader :s\n"
        "    def initialize; @s = +''.b; end\n"
        "    def write(x); str = x.to_s.b; @s << str if @s.bytesize < 4096; str.bytesize; end\n"
        "    def puts(*a); a.empty? ? write(\"\\n\") : a.each { |x| write(x); write(\"\\n\") }; nil; end\n"
        "    def print(*a); a.each { |x| write(x) }; nil; end\n"
        "    def flush; self; end\n"
        "    def sync=(_); end\n"
        "    def sync; true; end\n"
        "    def isatty; false; end\n"
        "    def tty?; false; end\n"
        "  end\n"
        "  def self.canon(val, depth = 0)\n"
        "    return '<d>' if depth > 3\n"
        "    cls = CLS_M.bind_call(val)\n"
        "    if cls == NilClass || cls == TrueClass || cls == FalseClass\n"
        "      \"#{cls}:#{val.inspect}\"\n"
        "    elsif cls == Integer\n"
        "      bl = val.bit_length\n"
        "      bl > 10000 ? \"Integer:big(#{val < 0 ? '-' : '+'}#{bl},#{(val & 0xffffffff).to_s(16)})\" : \"Integer:#{val.inspect}\"\n"
        "    elsif cls == Symbol\n"
        "      \"Symbol:#{val.inspect.b.gsub(ADDR_RE, '0xA')}\"\n"
        "    elsif cls == Float\n"
        "      val.nan? ? 'Float:NaN' : \"Float:#{val.inspect}\"\n"
        "    elsif cls == String\n"
        "      s = val.b.gsub(ADDR_RE, '0xA')\n"
        "      \"Str(#{val.encoding.name},#{s.bytesize}):#{s.byteslice(0, 48).inspect}\"\n"
        "    elsif cls == Array\n"
        "      \"Ary(#{val.size})[#{val.first(8).map { |x| canon(x, depth + 1) }.join(',')}]\"\n"
        "    elsif cls == Hash\n"
        "      \"Hsh(#{val.size}){#{val.first(8).map { |k, v| \"#{canon(k, depth + 1)}=>#{canon(v, depth + 1)}\" }.join(',')}}\"\n"
        "    else\n"
        "      s = (val.inspect.b rescue cls.name.to_s.b).gsub(ADDR_RE, '0xA')\n"
        "      \"#{cls}:#{s.byteslice(0, 48).inspect}\"\n"
        "    end\n"
        "  rescue NoMemoryError\n"
        "    raise\n"
        "  rescue Exception => e\n"
        "    \"CERR:#{e.class}\"\n"
        "  end\n"
        "  def self.run(code, jit_sym)\n"
        "    return 'SYNTAX' unless code.valid_encoding?\n"
        "    out = Out.new\n"
        "    $stdout = out\n"
        "    $stderr = Out.new\n"
        "    RubyVM::YJIT.enable if jit_sym == :yjit\n"
        "    RubyVM::ZJIT.enable if jit_sym == :zjit\n"
        "    if jit_sym == :peephole_off\n"
        "      RubyVM::InstructionSequence.compile_option = { peephole_optimization: false }\n"
        "    elsif jit_sym == :compile_opts_off\n"
        "      RubyVM::InstructionSequence.compile_option = { peephole_optimization: false, specialized_instruction: false, inline_const_cache: false, operands_unification: false }\n"
        "    elsif jit_sym == :tailcall_on\n"
        "      RubyVM::InstructionSequence.compile_option = { tailcall_optimization: true }\n"
        "    end\n"
        "    res = begin\n"
        "      fn = Object.new\n"
        "      fn.instance_eval(\"def __fuzz_run\\n#{code}\\nend\", 'fuzz.rb', 1)\n"
        "      r1 = fn.__fuzz_run\n"
        "      r2 = fn.__fuzz_run\n"
        "      \"OK|#{canon(r1)}|#{canon(r2)}\"\n"
        "    rescue SyntaxError\n"
        "      return 'SYNTAX'\n"
        "    rescue Interrupt\n"
        "      return 'BUDGET'\n"
        "    rescue NoMemoryError\n"
        "      return 'NOMEM'\n"
        "    rescue Exception => e\n"
        "      \"EXC|#{e.class}\"\n"
        "    end\n"
        "    return 'THREADED' if Thread.list.size > 1\n"
        "    so = out.s.gsub(ADDR_RE, '0xA')\n"
        "    \"#{res}|OUT(#{so.bytesize}):#{so.byteslice(0, 48).inspect}\".b.gsub(ADDR_RE, '0xA')\n"
        "  end\n"
        "  def self.collect_ops(ary, ops, catches, depth = 0)\n"
        "    return if depth > 8 || ops.size > 256 || !ary.is_a?(Array) || ary.size < 14\n"
        "    catches[0] += ary[11].size if ary[11].is_a?(Array)\n"
        "    body = ary[13]\n"
        "    return unless body.is_a?(Array)\n"
        "    body.each do |ins|\n"
        "      next unless ins.is_a?(Array)\n"
        "      op = ins[0]\n"
        "      ops << op if op.is_a?(Symbol)\n"
        "      ins.each { |arg| collect_ops(arg, ops, catches, depth + 1) if arg.is_a?(Array) && arg[0].is_a?(String) && arg[0].start_with?('YARV') }\n"
        "    end\n"
        "  end\n"
        "  def self.opt_diff(code, mode_sym)\n"
        "    return nil unless code.valid_encoding?\n"
        "    src = \"def __fuzz_run\\n#{code}\\nend\"\n"
        "    opt_b = case mode_sym\n"
        "            when :peephole_off then { peephole_optimization: false }\n"
        "            when :compile_opts_off then { peephole_optimization: false, specialized_instruction: false, inline_const_cache: false, operands_unification: false }\n"
        "            when :tailcall_on then { tailcall_optimization: true }\n"
        "            else return nil\n"
        "            end\n"
        "    ia = RubyVM::InstructionSequence.compile(src, 'fuzz.rb', 'fuzz.rb', 1).to_a\n"
        "    ib = RubyVM::InstructionSequence.compile(src, 'fuzz.rb', 'fuzz.rb', 1, opt_b).to_a\n"
        "    oa = []; ob = []; ca = [0]; cb = [0]\n"
        "    collect_ops(ia, oa, ca)\n"
        "    collect_ops(ib, ob, cb)\n"
        "    return nil if oa == ob\n"
        "    delta = (ob.size - oa.size).abs\n"
        "    m = oa.size < ob.size ? oa.size : ob.size\n"
        "    i = 0\n"
        "    while i < m\n"
        "      delta += 1 if oa[i] != ob[i]\n"
        "      i += 1\n"
        "    end\n"
        "    h = 2166136261\n"
        "    (ob - oa).each { |s| s.name.each_byte { |b| h = ((h ^ b) * 16777619) & 0xffffffff } }\n"
        "    h = ((h ^ 0xff) * 16777619) & 0xffffffff\n"
        "    (oa - ob).each { |s| s.name.each_byte { |b| h = ((h ^ b) * 16777619) & 0xffffffff } }\n"
        "    [delta, h, ca[0] + cb[0]]\n"
        "  rescue Exception\n"
        "    nil\n"
        "  end\n"
        "end\n",
        &jd_state);
    if (jd_state == 0) {
      g_jit_diff_mod = rb_const_get(rb_cObject, rb_intern("FuzzJitDiff"));
      g_jit_diff_run_id = rb_intern("run");
      g_jit_diff_opt_diff_id = rb_intern("opt_diff");
    } else {
      fprintf(stderr, "cruby_exec: failed to initialize FuzzJitDiff (state=%d)\n", jd_state);
      return 1;
    }
  }
  rb_gc_start();
#ifdef PRISM_FUZZ_IJON
  /* Reset JIT stats and snapshot VM/GC stat baselines right before forking so every
   * child measures only the delta caused by the fuzzed input itself. */
  {
    int ij_base_state = 0;
    (void)rb_protect(ijon_snapshot_baselines_body, Qnil, &ij_base_state);
    rb_set_errinfo(Qnil);
  }
#endif

  /* Install virtual & wall-clock timer signal handlers before forking. */
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = on_vtalrm;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_RESTART;
  (void)sigaction(SIGVTALRM, &sa, NULL);

  struct sigaction sa_alrm;
  memset(&sa_alrm, 0, sizeof(sa_alrm));
  sa_alrm.sa_handler = on_alrm;
  sigemptyset(&sa_alrm.sa_mask);
  sa_alrm.sa_flags = 0;
  (void)sigaction(SIGALRM, &sa_alrm, NULL);

  /* Under AFL++ (forkserver/showmap), restore default fatal signal handling for
   * signals CRuby never recovers from (SIGABRT/SIGBUS/SIGILL/SIGFPE) so fatal
   * faults terminate immediately instead of spending >500ms in addr2line.c.
   * Keep SIGSEGV intact so CRuby's sigaltstack handler still converts C stack
   * overflow into SystemStackError (real SIGSEGV bugreports are short-circuited
   * in vm_dump.c:rb_vm_bugreport when __AFL_SHM_ID is set). */
  if (getenv("__AFL_SHM_ID") != NULL && !verbose) {
    struct sigaction sa_dfl;
    memset(&sa_dfl, 0, sizeof(sa_dfl));
    sa_dfl.sa_handler = SIG_DFL;
    sigemptyset(&sa_dfl.sa_mask);
    (void)sigaction(SIGABRT, &sa_dfl, NULL);
    (void)sigaction(SIGBUS, &sa_dfl, NULL);
    (void)sigaction(SIGILL, &sa_dfl, NULL);
    (void)sigaction(SIGFPE, &sa_dfl, NULL);
  }

#ifdef __AFL_HAVE_MANUAL_CONTROL
  pid_t parent_pid = getpid();
  __AFL_INIT();
  if (getpid() != parent_pid) {
    /* Reset CRuby's timer thread and thread-table state after raw fork(). */
    rb_thread_atfork();
  }
#endif

  int trace_mode = env_flag("FUZZ_CRUBY_TRACE");
  if (trace_mode) {
    g_trace_fd = dup(STDOUT_FILENO);
  }
  if (strcmp(input_path, "--stdin-list") == 0) {
    char line[4096];
    while (fgets(line, (int)sizeof(line), stdin) != NULL) {
      size_t l = strlen(line);
      while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) {
        line[--l] = '\0';
      }
      if (l == 0) continue;
      pid_t cpid = fork();
      if (cpid == 0) {
#ifdef RUBY_FUZZ_OP_BUDGET
        rb_thread_atfork();
#endif
#ifdef FUZZ_COVERAGE
        __llvm_profile_reset_counters();
#endif
        input_path = line;
        goto run_single_input;
      } else if (cpid > 0) {
        int wst = 0;
        (void)waitpid(cpid, &wst, 0);
        if (trace_mode && (WIFSIGNALED(wst) || (WIFEXITED(wst) && WEXITSTATUS(wst) != 0))) {
          char sigbuf[32];
          if (WIFSIGNALED(wst)) {
            snprintf(sigbuf, sizeof(sigbuf), "SIG%d", WTERMSIG(wst));
          } else {
            snprintf(sigbuf, sizeof(sigbuf), "EXIT%d", WEXITSTATUS(wst));
          }
          cruby_trace_write("runtime_error", sigbuf, 0, line);
        }
      }
    }
    _exit(0);
  }

#ifdef FUZZ_COVERAGE
  /* Reset LLVM coverage counters after CRuby startup/preloading so only code
   * executed by the fuzz inputs themselves is counted. When given multiple
   * input files (argc > 2), fork a clean child per file from this warm parent
   * so coverage replay avoids repeated Ruby startup cost. */
  __llvm_profile_reset_counters();
  if (argc > 2) {
    for (int fi = 1; fi < argc; fi++) {
      pid_t cpid = fork();
      if (cpid == 0) {
        rb_thread_atfork();
        __llvm_profile_reset_counters();
        input_path = argv[fi];
        goto run_single_input;
      } else if (cpid > 0) {
        int wst = 0;
        (void)waitpid(cpid, &wst, 0);
      }
    }
    _exit(0);
  }
#endif
run_single_input:;

  /* --- Child executes from here --- */
  size_t raw_len = 0;
  char *raw = read_input_file(input_path, &raw_len);
  if (!raw) {
    if (trace_mode) cruby_trace_write("skip", "-", 0, input_path);
    cruby_cov_flush();
    _exit(0);
  }

  /* Parse optional 4-byte fuzzer option header if present (consistent with other harnesses).
   * Byte 2 bits 0x04..0x80 toggle per-input CRuby compile/GC options (`00 00 03 01` = all defaults). */
  const char *code = raw;
  size_t code_len = raw_len;
  uint8_t exec_flags = 0;
  if (raw_len >= 4 && (unsigned char)raw[0] == 0x00 &&
      ((unsigned char)raw[1] == 0x00 || (unsigned char)raw[1] == 0x20)) {
    exec_flags = (uint8_t)((unsigned char)raw[2] & 0xFCu);
    code = raw + 4;
    code_len = raw_len - 4;
  }

  if (trace_mode && g_trace_fd >= 0) {
    int tn = snprintf(g_trace_timeout_line, sizeof(g_trace_timeout_line),
                      "TRACE\tbudget_hit\tTimeout\t0\t0\t0\t%zu\t%s\n",
                      code_len, input_path ? input_path : "-");
    if (tn > 0) {
      g_trace_timeout_len = (size_t)tn < sizeof(g_trace_timeout_line) ? (size_t)tn : sizeof(g_trace_timeout_line) - 1;
    }
  }

  if (jit_diff_mode != 0) {
    if (cruby_jit_diff_source_noisy(code, code_len)) {
      cruby_cov_flush();
      _exit(0);
    }
    /* For bytecode-compiler optimization modes (peephole / compile_opts / tailcall),
     * inspect the compiled ISeqs first: skip inputs where the optimization made zero
     * bytecode changes, and feed rewrite delta + opcode-diff hash into IJON! */
    if (jit_diff_mode >= 3) {
      struct jit_diff_call_ctx octx = { code, code_len, jit_diff_mode };
      int od_state = 0;
      VALUE od = rb_protect(jit_diff_opt_diff_body, (VALUE)&octx, &od_state);
      if (od_state != 0) rb_set_errinfo(Qnil);
      if (od_state != 0 || NIL_P(od) || !RB_TYPE_P(od, T_ARRAY) || RARRAY_LEN(od) < 3) {
        cruby_cov_flush();
        _exit(0);
      }
#ifdef PRISM_FUZZ_IJON
      long delta = FIX2LONG(rb_ary_entry(od, 0));
      long dhash = FIX2LONG(rb_ary_entry(od, 1));
      long ncatch = FIX2LONG(rb_ary_entry(od, 2));
      if (delta > 0) {
        CRUBY_IJON_MAX(0x240u, (uint64_t)delta);
        CRUBY_IJON_SET(0x241u, (uint32_t)dhash);
        if (ncatch > 0) {
          CRUBY_IJON_MAX(0x242u, (uint64_t)delta);
        }
      }
#endif
    }
    char res_a[512], res_b[512];
    int sig_a = 0, sig_b = 0;
    /* Run interpreter first; skip JIT fork if interp times out, hits op budget,
     * fails syntax, spawns threads, or hits OOM. */
    int rc_a = run_jit_diff_child(code, code_len, 0, max_ops, timeout_ms, max_nofile,
                                  no_seccomp, res_a, sizeof(res_a), &sig_a);
    if (rc_a < 0) {
      fprintf(stderr, "[BUG] [jit-diff] interp child crashed with signal %d\n", sig_a);
      fflush(stderr);
      abort();
    }
    if (rc_a != 0) {
      cruby_cov_flush();
      _exit(0);
    }
    int rc_b = run_jit_diff_child(code, code_len, jit_diff_mode, max_ops > 0 ? max_ops * 2 : 0,
                                  timeout_ms, max_nofile, no_seccomp, res_b, sizeof(res_b), &sig_b);
    if (rc_b < 0) {
      fprintf(stderr, "[BUG] [jit-diff] %s child crashed with signal %d (interp succeeded: %s)\n",
              jit_diff, sig_b, res_a);
      fflush(stderr);
      abort();
    }
    if (rc_b != 0) {
      cruby_cov_flush();
      _exit(0);
    }
    if (strcmp(res_a, res_b) != 0) {
      /* Mismatch-only confirmation forks A2 (interp) and B2 (mode B) with
       * shifted Ruby heaps: zero cost on passing inputs; eliminates
       * address-smuggling (including single-hex-digit collisions) and timing FPs. */
      char res_a2[512], res_b2[512];
      int sig_a2 = 0, sig_b2 = 0;
      int rc_a2 = run_jit_diff_child(code, code_len, -1, max_ops, timeout_ms, max_nofile,
                                     no_seccomp, res_a2, sizeof(res_a2), &sig_a2);
      if (rc_a2 != 0 || strcmp(res_a, res_a2) != 0) {
        cruby_cov_flush();
        _exit(0);
      }
      int rc_b2 = run_jit_diff_child(code, code_len, -(jit_diff_mode + 1),
                                     max_ops > 0 ? max_ops * 2 : 0,
                                     timeout_ms, max_nofile, no_seccomp,
                                     res_b2, sizeof(res_b2), &sig_b2);
      if (rc_b2 != 0 || strcmp(res_b, res_b2) != 0) {
        cruby_cov_flush();
        _exit(0);
      }
      fprintf(stderr, "[BUG] [jit-diff] interp vs %s mismatch:\n  interp: %s\n  %s:   %s\n",
              jit_diff, res_a, jit_diff, res_b);
      fflush(stderr);
      abort();
    }
    cruby_cov_flush();
    _exit(0);
  }

  redirect_stdio_devnull();

#ifndef FUZZ_HAS_ASAN
#ifdef FUZZ_COVERAGE
  long max_mb = env_long("FUZZ_CRUBY_MAX_ALLOC_MB", 1024);
#else
  long max_mb = env_long("FUZZ_CRUBY_MAX_ALLOC_MB", 512);
#endif
  if (max_mb > 0) {
    struct rlimit rl;
    rl.rlim_cur = (rlim_t)max_mb * 1024u * 1024u;
    rl.rlim_max = rl.rlim_cur;
    (void)setrlimit(RLIMIT_AS, &rl);
  }
#endif
  if (max_nofile > 0) {
    struct rlimit rl_nofile;
    rl_nofile.rlim_cur = (rlim_t)max_nofile;
    rl_nofile.rlim_max = rl_nofile.rlim_cur;
    (void)setrlimit(RLIMIT_NOFILE, &rl_nofile);
  }

  if (!no_seccomp) {
    if (cruby_fuzz_install_seccomp() != 0) {
      fprintf(stderr, "cruby_exec: failed to install seccomp-bpf: %s\n", strerror(errno));
      _exit(2);
    }
  } else {
    /* Without seccomp-bpf (e.g. qemu-arm), move the child out of the repo working directory. */
    (void)chdir("/tmp");
  }

  if (max_ops > 0) {
    rb_fuzz_set_op_budget((int64_t)max_ops);
  }

  if (timeout_ms > 0) {
    struct itimerval it;
    memset(&it, 0, sizeof(it));
    it.it_value.tv_sec = timeout_ms / 1000;
    it.it_value.tv_usec = (timeout_ms % 1000) * 1000;
    it.it_interval.tv_sec = 0;
    it.it_interval.tv_usec = 10000; /* re-fire every 10ms if caught */
    (void)setitimer(ITIMER_VIRTUAL, &it, NULL);

    /* Wall-clock backstop for syscall-blocked inputs (e.g. Ractor.receive, Queue#pop).
     * Enabled by default only under AFL++ (__AFL_SHM_ID set, where rb_vm_bugreport is
     * short-circuited and SIGABRT uses SIG_DFL). In standalone / self_pass / triage
     * replays without __AFL_SHM_ID, default to 0 so SIGALRM never fires _exit(0) while
     * ASan/UBSan/CRuby is symbolizing a crash backtrace (callers use external `timeout`).
     * Always overridable via FUZZ_CRUBY_WALL_TIMEOUT_MS. */
    long default_wall_ms = 0;
    if (getenv("__AFL_SHM_ID") != NULL) {
      default_wall_ms = timeout_ms + 250;
      if (default_wall_ms < 150) default_wall_ms = 150;
    }
    long wall_ms = env_long("FUZZ_CRUBY_WALL_TIMEOUT_MS", default_wall_ms);
    if (wall_ms > 0) {
      struct itimerval wall_it;
      memset(&wall_it, 0, sizeof(wall_it));
      wall_it.it_value.tv_sec = wall_ms / 1000;
      wall_it.it_value.tv_usec = (wall_ms % 1000) * 1000;
      (void)setitimer(ITIMER_REAL, &wall_it, NULL);
    }
  }

  struct eval_ctx ctx = { code, code_len, exec_flags };
  int compile_state = 0;
  VALUE iseq = rb_protect(compile_body, (VALUE)&ctx, &compile_state);

  int eval_state = 0;
  if (compile_state == 0 && !NIL_P(iseq)) {
    (void)rb_protect(eval_iseq_body, iseq, &eval_state);
  }

  /* Disarm op/CPU budgets before post-run IJON and GC invariants, but keep
   * ITIMER_REAL armed until _exit(0) and clear GC.stress so post-run stats or
   * GC verification cannot stall past AFL++'s -t timeout. */
  rb_fuzz_set_op_budget(0);
  struct itimerval zero_it;
  memset(&zero_it, 0, sizeof(zero_it));
  (void)setitimer(ITIMER_VIRTUAL, &zero_it, NULL);
  {
    VALUE saved_err = rb_errinfo();
    /* If the script exited with an uncaught NoMemoryError under RLIMIT_AS, exit
     * immediately before post-run Ruby/JIT calls (GC.stress=, YJIT/ZJIT stats,
     * GC.verify_*) can trigger Rust's std::alloc::rust_oom abort on an exhausted
     * address space. */
    if (eval_state != 0 && !NIL_P(saved_err) && rb_obj_is_kind_of(saved_err, rb_eNoMemError)) {
      if (trace_mode) cruby_trace_write("alloc_cap", "NoMemoryError", code_len, input_path);
      cruby_cov_flush();
      _exit(0);
    }
    int gc_stress_state = 0;
    (void)rb_protect(reset_gc_stress_body, Qnil, &gc_stress_state);
    rb_set_errinfo(saved_err);
  }

  VALUE final_err = rb_errinfo();
#ifdef PRISM_FUZZ_IJON
  if (compile_state != 0) {
    CRUBY_IJON_SET(0x210u, 3u);
  } else if (eval_state != 0) {
    if (!NIL_P(final_err)) {
      const char *cname = rb_obj_classname(final_err);
      CRUBY_IJON_SET(0x210u, cruby_ijon_hash_cstr(cname));
    } else {
      CRUBY_IJON_SET(0x210u, 2u);
    }
  } else {
    CRUBY_IJON_SET(0x210u, 1u);
  }
  rb_set_errinfo(Qnil);
  if (compile_state == 0) {
    int ij_state = 0;
    (void)rb_protect(ijon_vm_gc_stats_body, (VALUE)(uintptr_t)code_len, &ij_state);
    rb_set_errinfo(Qnil);
    if (strcmp(engine, "yjit") == 0 || strcmp(engine, "zjit") == 0) {
      (void)rb_protect(ijon_jit_stats_body, (VALUE)engine, &ij_state);
      rb_set_errinfo(Qnil);
    }
    /* Walk iseq.to_a AFTER eval and VM/GC/JIT stat sampling so its Ruby object
     * allocations never perturb pre-eval GC state or post-eval stat deltas. */
    if (!NIL_P(iseq)) {
      (void)rb_protect(ijon_compile_body, iseq, &ij_state);
      rb_set_errinfo(Qnil);
    }
  }
#endif

  if (trace_mode) {
    if (compile_state != 0) {
      const char *cname = !NIL_P(final_err) ? rb_obj_classname(final_err) : "SyntaxError";
      cruby_trace_write("syntax_error", cname, code_len, input_path);
    } else if (eval_state != 0) {
      if (!NIL_P(final_err) && rb_obj_is_kind_of(final_err, rb_eInterrupt)) {
        cruby_trace_write("budget_hit", "Interrupt", code_len, input_path);
      } else {
        const char *cname = !NIL_P(final_err) ? rb_obj_classname(final_err) : "Exception";
        cruby_trace_write("runtime_error", cname, code_len, input_path);
      }
    } else {
      cruby_trace_write("ok", "-", code_len, input_path);
    }
  }

  if ((compile_state != 0 || eval_state != 0) && verbose) {
    if (!NIL_P(final_err)) {
      VALUE msg = rb_inspect(final_err);
      fprintf(stderr, "cruby_exec: exception: %s\n", StringValueCStr(msg));
    }
  }
  rb_set_errinfo(Qnil);

  if (gc_verify > 0 && compile_state == 0) {
    int gc_state = 0;
    (void)rb_protect(gc_verify_body, (VALUE)gc_verify, &gc_state);
  }

  free(raw);
  cruby_cov_flush();
  _exit(0);
}
