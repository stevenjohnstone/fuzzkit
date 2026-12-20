/*
 * Shared Ruby Coverage -> AFL++ bitmap feedback & runtime helpers for
 * embedded CRuby fuzzing harnesses (`ruby_afl`).
 *
 * Usage:
 *   1. Before requiring the target Ruby library:
 *        ruby_afl_cov_setup(&g_cov, g_ruby_cov, 1);
 *   2. After requiring & warming up the target Ruby library:
 *        static const char *const k_filters[] = { "/json/" };
 *        ruby_afl_cov_register_files(&g_cov, k_filters, 1);
 *   3. After each fuzzing iteration:
 *        ruby_afl_cov_flush(&g_cov);
 */

#ifndef RUBY_FUZZ_RUBY_AFL_COV_H
#define RUBY_FUZZ_RUBY_AFL_COV_H

#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ruby.h"

#ifdef __AFL_FUZZ_TESTCASE_LEN
extern uint8_t *__afl_area_ptr;
extern uint32_t __afl_map_size;
#endif

typedef struct {
  int enabled;
  int track_branches;
  VALUE coverage_mod;
  VALUE cov_files;
  VALUE result_kw;
  VALUE sym_lines;
  VALUE sym_branches;
  ID id_result;
} ruby_afl_cov_t;

static inline void
fuzz_abort_invariant(void)
{
  /* Bypass CRuby's sigabrt -> rb_print_backtrace() handler so ASan's aarch64
   * unwinder cannot turn our own INVARIANT abort() into a secondary SEGV. */
  signal(SIGABRT, SIG_DFL);
  abort();
}

static inline void
fuzz_install_afl_fast_abort(int debug)
{
  /* Under AFL++ (forkserver/showmap), restore default fatal signal handling for
   * signals CRuby never recovers from (SIGABRT/SIGBUS/SIGILL/SIGFPE) so fatal
   * faults terminate immediately instead of spending 180-370ms in addr2line.c
   * and tripping AFL++'s exec_timeout. Keep SIGSEGV intact so CRuby's
   * sigaltstack handler still converts C stack overflow into SystemStackError. */
  if (getenv("__AFL_SHM_ID") != NULL && !debug) {
    struct sigaction sa_dfl;
    memset(&sa_dfl, 0, sizeof(sa_dfl));
    sa_dfl.sa_handler = SIG_DFL;
    sigemptyset(&sa_dfl.sa_mask);
    (void)sigaction(SIGABRT, &sa_dfl, NULL);
    (void)sigaction(SIGBUS, &sa_dfl, NULL);
    (void)sigaction(SIGILL, &sa_dfl, NULL);
    (void)sigaction(SIGFPE, &sa_dfl, NULL);
  }
}

static inline uint8_t *
fuzz_read_all_file(FILE *fp, size_t *out_len)
{
  size_t cap = 4096;
  size_t len = 0;
  uint8_t *buf = (uint8_t *)malloc(cap);
  if (!buf) return NULL;
  for (;;) {
    if (len == cap) {
      size_t ncap = cap * 2;
      uint8_t *nbuf = (uint8_t *)realloc(buf, ncap);
      if (!nbuf) {
        free(buf);
        return NULL;
      }
      buf = nbuf;
      cap = ncap;
    }
    size_t n = fread(buf + len, 1, cap - len, fp);
    len += n;
    if (n == 0) break;
  }
  *out_len = len;
  return buf;
}

static inline void
ruby_afl_cov_bump(uint8_t *area, uint32_t map_size, uint32_t slot, long count)
{
  if (count <= 0) return;
  uint32_t h = (slot * 2654435761u) ^ (slot >> 16);
  uint32_t idx = 1u + (h % (map_size - 1u));
  uint32_t cur = (uint32_t)area[idx] + (uint32_t)(count > 255 ? 255 : count);
  area[idx] = (uint8_t)(cur > 255u ? 255u : cur);
}

static inline void
ruby_afl_cov_setup(ruby_afl_cov_t *cov, int enabled, int track_branches)
{
  extern void Init_coverage(void);

  memset(cov, 0, sizeof(*cov));
  cov->enabled = enabled ? 1 : 0;
  cov->track_branches = track_branches ? 1 : 0;
  cov->coverage_mod = Qnil;
  cov->cov_files = Qnil;
  cov->result_kw = Qnil;
  cov->sym_lines = Qnil;
  cov->sym_branches = Qnil;

  if (!cov->enabled) return;

  Init_coverage();
  if (!rb_const_defined(rb_cObject, rb_intern("Coverage"))) {
    cov->enabled = 0;
    return;
  }

  cov->coverage_mod = rb_const_get(rb_cObject, rb_intern("Coverage"));
  cov->id_result = rb_intern("result");
  cov->sym_lines = ID2SYM(rb_intern("lines"));
  cov->sym_branches = ID2SYM(rb_intern("branches"));

  VALUE setup_kw = rb_hash_new();
  rb_hash_aset(setup_kw, cov->sym_lines, Qtrue);
  if (cov->track_branches) {
    rb_hash_aset(setup_kw, cov->sym_branches, Qtrue);
  }
  rb_funcallv_kw(cov->coverage_mod, rb_intern("setup"), 1, &setup_kw, RB_PASS_KEYWORDS);
  rb_funcallv(cov->coverage_mod, rb_intern("resume"), 0, NULL);

  cov->result_kw = rb_hash_new();
  rb_hash_aset(cov->result_kw, ID2SYM(rb_intern("clear")), Qtrue);
  rb_hash_aset(cov->result_kw, ID2SYM(rb_intern("stop")), Qfalse);
  rb_gc_register_mark_object(cov->result_kw);
}

struct ruby_afl_cov_filter_ctx {
  VALUE files;
  const char *const *substrings;
  size_t n_substrings;
};

static int
ruby_afl_cov_collect_file_cb(VALUE key, VALUE val, VALUE arg)
{
  (void)val;
  struct ruby_afl_cov_filter_ctx *ctx = (struct ruby_afl_cov_filter_ctx *)arg;
  if (!RB_TYPE_P(key, T_STRING)) return ST_CONTINUE;
  const char *path = RSTRING_PTR(key);
  long plen = RSTRING_LEN(key);
  if (!path || plen <= 0) return ST_CONTINUE;

  for (size_t i = 0; i < ctx->n_substrings; i++) {
    const char *sub = ctx->substrings[i];
    if (sub && *sub && strstr(path, sub) != NULL) {
      rb_ary_push(ctx->files, key);
      break;
    }
  }
  return ST_CONTINUE;
}

static inline void
ruby_afl_cov_register_files(ruby_afl_cov_t *cov, const char *const *substrings, size_t n_substrings)
{
  if (!cov->enabled || NIL_P(cov->coverage_mod)) return;

  VALUE res = rb_funcallv_kw(cov->coverage_mod, cov->id_result, 1, &cov->result_kw, RB_PASS_KEYWORDS);
  if (!RB_TYPE_P(res, T_HASH)) return;

  VALUE files = rb_ary_new();
  struct ruby_afl_cov_filter_ctx ctx = { files, substrings, n_substrings };
  rb_hash_foreach(res, ruby_afl_cov_collect_file_cb, (VALUE)&ctx);
  rb_ary_sort_bang(files);
  rb_obj_freeze(files);

  cov->cov_files = files;
  rb_gc_register_mark_object(cov->cov_files);
}

#ifdef __AFL_FUZZ_TESTCASE_LEN
struct ruby_afl_cov_branch_ctx {
  uint8_t *area;
  uint32_t map_size;
  uint32_t slot;
};

static int
ruby_afl_cov_branch_target_cb(VALUE key, VALUE val, VALUE arg)
{
  (void)key;
  struct ruby_afl_cov_branch_ctx *ctx = (struct ruby_afl_cov_branch_ctx *)arg;
  ctx->slot++;
  if (FIXNUM_P(val)) {
    ruby_afl_cov_bump(ctx->area, ctx->map_size, 0x80000000u ^ ctx->slot, FIX2LONG(val));
  }
  return ST_CONTINUE;
}

static int
ruby_afl_cov_branch_base_cb(VALUE key, VALUE val, VALUE arg)
{
  (void)key;
  if (RB_TYPE_P(val, T_HASH)) {
    rb_hash_foreach(val, ruby_afl_cov_branch_target_cb, arg);
  }
  return ST_CONTINUE;
}
#endif

static inline void
ruby_afl_cov_flush(ruby_afl_cov_t *cov)
{
#ifdef __AFL_FUZZ_TESTCASE_LEN
  if (!cov->enabled || NIL_P(cov->coverage_mod) || NIL_P(cov->cov_files)) return;
  uint8_t *area = __afl_area_ptr;
  uint32_t map_size = __afl_map_size;
  if (!area || map_size <= 16) return;

  VALUE res = rb_funcallv_kw(cov->coverage_mod, cov->id_result, 1, &cov->result_kw, RB_PASS_KEYWORDS);
  if (!RB_TYPE_P(res, T_HASH)) return;

  long nfiles = RARRAY_LEN(cov->cov_files);
  const VALUE *fkeys = RARRAY_CONST_PTR(cov->cov_files);
  uint32_t line_slot = 0;
  struct ruby_afl_cov_branch_ctx bctx = { area, map_size, 0 };

  for (long fi = 0; fi < nfiles; fi++) {
    VALUE entry = rb_hash_aref(res, fkeys[fi]);
    if (!RB_TYPE_P(entry, T_HASH)) continue;

    VALUE lines = rb_hash_aref(entry, cov->sym_lines);
    if (RB_TYPE_P(lines, T_ARRAY)) {
      long nlines = RARRAY_LEN(lines);
      const VALUE *lptr = RARRAY_CONST_PTR(lines);
      for (long li = 0; li < nlines; li++) {
        VALUE cnt = lptr[li];
        line_slot++;
        if (FIXNUM_P(cnt)) {
          ruby_afl_cov_bump(area, map_size, line_slot, FIX2LONG(cnt));
        }
      }
    }

    if (cov->track_branches) {
      VALUE branches = rb_hash_aref(entry, cov->sym_branches);
      if (RB_TYPE_P(branches, T_HASH)) {
        rb_hash_foreach(branches, ruby_afl_cov_branch_base_cb, (VALUE)&bctx);
      }
    }
  }
#else
  (void)cov;
#endif
}

#endif /* RUBY_FUZZ_RUBY_AFL_COV_H */
