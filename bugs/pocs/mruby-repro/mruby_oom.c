/*
 * Standalone mruby CLI with an optional env-controlled limited-memory allocator.
 *
 * Links against stock libmruby.a and overrides mrb_basic_alloc_func().
 * With no environment variables set, behaves like normal mruby (unlimited).
 *
 * Usage:
 *   mruby-repro -e 'code'
 *   mruby-repro script.rb
 *   mruby-repro < script.rb
 *
 * Environment variables (all optional; armed after mrb_open()):
 *   MRUBY_ALLOC_LIMIT_KB=<N>    Cumulative/budget cap in KiB (overrides MB)
 *   MRUBY_ALLOC_LIMIT_MB=<N>    Cumulative/budget cap in MiB
 *   MRUBY_MAX_SINGLE_ALLOC=<N>  Reject any single allocation > N bytes
 *   MRUBY_FAIL_AFTER=<N>        Fail the N-th (and subsequent) allocs after mrb_open()
 *   MRUBY_FAIL_SWEEP=<MAX>      Run script repeatedly with MRUBY_FAIL_AFTER=1..MAX
 *   MRUBY_OOM_IN_CLOSE=1        Keep allocator limits armed during mrb_close()
 *   MRUBY_PRINT_EXC=1           Print uncaught Ruby exceptions to stderr
 */

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mruby.h"
#include "mruby/compile.h"

static int g_armed = 0;
static size_t g_used = 0;
static size_t g_limit_bytes = 0;
static size_t g_max_single = 0;
static size_t g_alloc_calls = 0;
static size_t g_fail_after = 0;

void *
mrb_basic_alloc_func(void *p, size_t size)
{
  if (size == 0) {
    free(p);
    return NULL;
  }
  if (g_armed) {
    g_alloc_calls++;
    if (g_fail_after > 0 && g_alloc_calls >= g_fail_after) {
      return NULL;
    }
    if (g_max_single > 0 && size > g_max_single) {
      return NULL;
    }
    if (g_limit_bytes > 0) {
      if (size > g_limit_bytes || g_used > g_limit_bytes - size) {
        return NULL;
      }
      g_used += size;
    }
  }
  return realloc(p, size);
}

static size_t
env_size(const char *name)
{
  const char *v = getenv(name);
  if (!v || !*v) return 0;
  char *end = NULL;
  unsigned long long n = strtoull(v, &end, 10);
  if (end == v) return 0;
  return (size_t)n;
}

static char *
read_all_file(FILE *fp, size_t *out_len)
{
  size_t cap = 4096, len = 0;
  char *buf = (char *)malloc(cap);
  if (!buf) return NULL;
  for (;;) {
    if (len + 1 >= cap) {
      cap *= 2;
      char *nb = (char *)realloc(buf, cap);
      if (!nb) {
        free(buf);
        return NULL;
      }
      buf = nb;
    }
    size_t n = fread(buf + len, 1, cap - len - 1, fp);
    len += n;
    if (n == 0) break;
  }
  buf[len] = '\0';
  *out_len = len;
  return buf;
}

static int
run_once(const char *code, size_t code_len, const char *filename,
         size_t fail_after, int oom_in_close, int print_exc)
{
  g_armed = 0;
  g_used = 0;
  g_alloc_calls = 0;
  g_fail_after = fail_after;

  mrb_state *mrb = mrb_open();
  if (!mrb) {
    fprintf(stderr, "mruby-repro: mrb_open() failed\n");
    return 1;
  }

  mrbc_context *cxt = mrbc_context_new(mrb);
  if (filename) mrbc_filename(mrb, cxt, filename);

  g_armed = 1;
  mrb_load_nstring_cxt(mrb, code, code_len, cxt);
  if (!oom_in_close) {
    g_armed = 0;
  }

  int rc = 0;
  if (mrb->exc) {
    if (print_exc) {
      int was_armed = g_armed;
      g_armed = 0;
      mrb_print_error(mrb);
      g_armed = was_armed;
    }
    rc = 1;
  }

  mrbc_context_free(mrb, cxt);
  mrb_close(mrb);
  g_armed = 0;
  return rc;
}

static void
usage(const char *prog)
{
  fprintf(stderr,
          "Usage: %s [-e 'code' | file.rb]\n"
          "Env: MRUBY_ALLOC_LIMIT_KB, MRUBY_ALLOC_LIMIT_MB, MRUBY_MAX_SINGLE_ALLOC,\n"
          "     MRUBY_FAIL_AFTER, MRUBY_FAIL_SWEEP, MRUBY_OOM_IN_CLOSE, MRUBY_PRINT_EXC\n",
          prog);
}

int
main(int argc, char **argv)
{
  const char *code = NULL;
  char *owned_code = NULL;
  size_t code_len = 0;
  const char *filename = "-e";

  if (argc >= 2 && (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0)) {
    usage(argv[0]);
    return 0;
  }

  if (argc >= 3 && strcmp(argv[1], "-e") == 0) {
    code = argv[2];
    code_len = strlen(code);
  } else if (argc >= 2 && strcmp(argv[1], "-") != 0) {
    filename = argv[1];
    FILE *fp = fopen(filename, "rb");
    if (!fp) {
      fprintf(stderr, "mruby-repro: cannot open '%s': %s\n", filename, strerror(errno));
      return 1;
    }
    owned_code = read_all_file(fp, &code_len);
    fclose(fp);
    if (!owned_code) return 1;
    code = owned_code;
  } else {
    filename = "-";
    owned_code = read_all_file(stdin, &code_len);
    if (!owned_code) return 1;
    code = owned_code;
  }

  size_t lim_kb = env_size("MRUBY_ALLOC_LIMIT_KB");
  size_t lim_mb = env_size("MRUBY_ALLOC_LIMIT_MB");
  if (lim_kb > 0) {
    g_limit_bytes = lim_kb * 1024u;
  } else if (lim_mb > 0) {
    g_limit_bytes = lim_mb * 1024u * 1024u;
  }
  g_max_single = env_size("MRUBY_MAX_SINGLE_ALLOC");

  size_t fail_after = env_size("MRUBY_FAIL_AFTER");
  size_t fail_sweep = env_size("MRUBY_FAIL_SWEEP");
  int oom_in_close = env_size("MRUBY_OOM_IN_CLOSE") != 0;
  int print_exc = env_size("MRUBY_PRINT_EXC") != 0;

  int rc = 0;
  if (fail_sweep > 0) {
    for (size_t n = 1; n <= fail_sweep; n++) {
      (void)run_once(code, code_len, filename, n, oom_in_close, print_exc);
    }
  } else {
    rc = run_once(code, code_len, filename, fail_after, oom_in_close, print_exc);
  }

  free(owned_code);
  return rc;
}
