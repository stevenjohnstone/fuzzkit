/*
 * Generic embedded-CRuby AFL++ persistent-mode runner (`ruby_afl_runner`).
 *
 * Works with Prism-instrumented Ruby libraries (`tools/ruby_afl_instrument.rb`),
 * statically linked CRuby `ext/` extensions, and dynamically loaded
 * AFL++-instrumented C-extension gems — all sharing the same AFL++ bitmap,
 * IJON map, and CmpLog/RedQueen map.
 *
 * Contract for the Ruby harness (`harness.rb`, loaded via `require`):
 *   module RubyAflHarness
 *     def self.warmup; end          # optional, runs before __AFL_INIT()
 *     def self.run(raw_bin_str)     # called per fuzz input; return String to abort invariant, or nil
 *   end
 *
 * Environment variables:
 *   FUZZ_RUBY_HARNESS=...           override path to harness.rb
 *   FUZZ_RUBY_INST_LIB=...          override path to instrumented_lib/
 *   FUZZ_RUBY_EXTRA_LOAD_PATH=...   colon-separated extra $LOAD_PATH entries
 *   FUZZ_RUBY_LOOP=1000             __AFL_LOOP iteration count (default 1000)
 *   FUZZ_RUBY_MAX_INPUT_SIZE=4096   maximum input bytes processed
 *   FUZZ_RUBY_CHECK_EXCEPTIONS=1    abort on uncaught Ruby exceptions (default 1)
 *   FUZZ_RUBY_COV_MODE=lto|xor      LTO collision-free IDs (default) or XOR transitions
 *   FUZZ_RUBY_EDGE_BASE=N           override Ruby edge base offset in __afl_area_ptr
 *   FUZZ_RUBY_DEBUG=1               print diagnostics and keep default crash signals
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "ruby.h"
#include "ruby/encoding.h"
#include "../common/afl_fuzz_ext.h"

#ifndef FUZZ_MAX_INPUT_SIZE
#define FUZZ_MAX_INPUT_SIZE 4096
#endif

#ifndef FUZZ_RUBY_HARNESS_DEFAULT
#define FUZZ_RUBY_HARNESS_DEFAULT ""
#endif

#ifndef FUZZ_RUBY_INST_LIB_DEFAULT
#define FUZZ_RUBY_INST_LIB_DEFAULT ""
#endif

#ifndef FUZZ_RUBY_EXTRA_LOAD_PATH_DEFAULT
#define FUZZ_RUBY_EXTRA_LOAD_PATH_DEFAULT ""
#endif

#ifdef __AFL_FUZZ_TESTCASE_LEN
__AFL_FUZZ_INIT();
extern const uint8_t *__afl_dictionary;
extern uint32_t __afl_dictionary_len;
#endif

#ifdef FUZZ_RUBY_AUTODICT_INC
#include FUZZ_RUBY_AUTODICT_INC
#else
static const uint8_t g_afl_ruby_autodict[1] = {0};
static const uint32_t g_afl_ruby_autodict_len = 0;
#endif

#ifdef __AFL_FUZZ_TESTCASE_LEN
static void
install_ruby_autodict(void)
{
  const char *no_ad = getenv("FUZZ_RUBY_NO_AUTODICT");
  if (no_ad && atoi(no_ad) != 0) return;
  if (g_afl_ruby_autodict_len == 0) return;

  if (__afl_dictionary != NULL && __afl_dictionary_len > 0) {
    /* Merge with any existing LTO C autodictionary tokens. */
    uint32_t total = __afl_dictionary_len + g_afl_ruby_autodict_len;
    uint8_t *merged = (uint8_t *)malloc(total);
    if (merged) {
      memcpy(merged, __afl_dictionary, __afl_dictionary_len);
      memcpy(merged + __afl_dictionary_len, g_afl_ruby_autodict, g_afl_ruby_autodict_len);
      __afl_dictionary = merged;
      __afl_dictionary_len = total;
    }
  } else {
    __afl_dictionary = g_afl_ruby_autodict;
    __afl_dictionary_len = g_afl_ruby_autodict_len;
  }
}
#endif

static int g_debug = 0;
static int g_check_exceptions = 1;
static size_t g_max_input_size = FUZZ_MAX_INPUT_SIZE;

static VALUE g_harness_mod = Qnil;
static ID g_id_run = 0;
static int g_bin_encidx = 0;

struct run_args {
  const uint8_t *data;
  size_t len;
};

static void
prepend_load_path_list(const char *colon_list)
{
  if (!colon_list || !*colon_list) return;
  VALUE lp = rb_gv_get("$LOAD_PATH");
  if (!RB_TYPE_P(lp, T_ARRAY)) return;

  const char *p = colon_list;
  while (*p) {
    const char *sep = strchr(p, ':');
    size_t n = sep ? (size_t)(sep - p) : strlen(p);
    if (n > 0) {
      VALUE dir = rb_str_new(p, (long)n);
      rb_ary_unshift(lp, dir);
    }
    if (!sep) break;
    p = sep + 1;
  }
}

static VALUE
require_harness_body(VALUE arg)
{
  const char *path = (const char *)arg;
  return rb_require(path);
}

static VALUE
warmup_body(VALUE mod)
{
  ID id_warmup = rb_intern("warmup");
  if (rb_respond_to(mod, id_warmup)) {
    return rb_funcallv(mod, id_warmup, 0, NULL);
  }
  return Qnil;
}

static VALUE
run_one_body(VALUE opaque)
{
  const struct run_args *a = (const struct run_args *)opaque;
  VALUE raw = rb_enc_str_new((const char *)a->data, (long)a->len,
                             rb_enc_from_index(g_bin_encidx));
  afl_fuzz_begin_iter();
  return rb_funcallv(g_harness_mod, g_id_run, 1, &raw);
}

static void
execute_input(const uint8_t *buf, size_t len)
{
  if (len > g_max_input_size) len = g_max_input_size;
  struct run_args a = { buf, len };
  int state = 0;
  VALUE res = rb_protect(run_one_body, (VALUE)&a, &state);
  if (state != 0) {
    VALUE err = rb_errinfo();
    rb_set_errinfo(Qnil);
    if (g_check_exceptions) {
      VALUE msg = NIL_P(err) ? Qnil : rb_inspect(err);
      fprintf(stderr, "INVARIANT[ruby_afl]: unexpected_exception: %s\n",
              NIL_P(msg) ? "(unknown)" : StringValueCStr(msg));
      fflush(stderr);
      fuzz_abort_invariant();
    }
    if (g_debug && !NIL_P(err)) {
      VALUE msg = rb_inspect(err);
      fprintf(stderr, "ruby_afl_runner: top-level exception: %s\n", StringValueCStr(msg));
    }
    return;
  }
  if (!NIL_P(res) && RB_TYPE_P(res, T_STRING)) {
    fprintf(stderr, "INVARIANT[ruby_afl]: %.*s\n",
            (int)RSTRING_LEN(res), RSTRING_PTR(res));
    fflush(stderr);
    fuzz_abort_invariant();
  }
}

static int
init_embedded_ruby(int argc, char **argv)
{
  ruby_sysinit(&argc, &argv);
  RUBY_INIT_STACK;
  ruby_init();

  char *ruby_argv[] = { (char *)"ruby_afl_runner", (char *)"--disable=gems", (char *)"-e", (char *)"" };
  int state = 0;
  void *node = ruby_options(4, ruby_argv);
  if (!ruby_executable_node(node, &state)) {
    fprintf(stderr, "ruby_afl_runner: ruby_options failed (state=%d)\n", state);
    return -1;
  }
  ruby_init_loadpath();

  /* Pre-initialize all statically linked CRuby extensions so `require` never
   * dlopens uninstrumented `.so` files from `/usr/local/lib/ruby/...`. */
#ifdef FUZZ_STATIC_EXT_PRELOAD_INC
#include FUZZ_STATIC_EXT_PRELOAD_INC
#endif

  Init_afl_fuzz();

  const char *extra_lp = getenv("FUZZ_RUBY_EXTRA_LOAD_PATH");
  if (!extra_lp || !*extra_lp) extra_lp = FUZZ_RUBY_EXTRA_LOAD_PATH_DEFAULT;
  prepend_load_path_list(extra_lp);
  if (extra_lp && *extra_lp) {
    int rg_state = 0;
    rb_protect(require_harness_body, (VALUE)"rubygems", &rg_state);
    if (rg_state != 0) rb_set_errinfo(Qnil);
  }

  const char *inst_lib = getenv("FUZZ_RUBY_INST_LIB");
  if (!inst_lib || !*inst_lib) inst_lib = FUZZ_RUBY_INST_LIB_DEFAULT;
  prepend_load_path_list(inst_lib);

  const char *harness_path = getenv("FUZZ_RUBY_HARNESS");
  if (!harness_path || !*harness_path) harness_path = FUZZ_RUBY_HARNESS_DEFAULT;
  if (!harness_path || !*harness_path) {
    fprintf(stderr, "ruby_afl_runner: FUZZ_RUBY_HARNESS not set\n");
    return -1;
  }

  rb_protect(require_harness_body, (VALUE)harness_path, &state);
  if (state != 0) {
    VALUE err = rb_errinfo();
    VALUE msg = NIL_P(err) ? Qnil : rb_inspect(err);
    fprintf(stderr, "ruby_afl_runner: failed loading harness '%s': %s\n",
            harness_path, NIL_P(msg) ? "(unknown)" : StringValueCStr(msg));
    return -1;
  }

  if (!rb_const_defined(rb_cObject, rb_intern("RubyAflHarness"))) {
    fprintf(stderr, "ruby_afl_runner: harness '%s' did not define RubyAflHarness\n", harness_path);
    return -1;
  }

  g_harness_mod = rb_const_get(rb_cObject, rb_intern("RubyAflHarness"));
  g_id_run = rb_intern("run");
  g_bin_encidx = rb_ascii8bit_encindex();

  rb_protect(warmup_body, g_harness_mod, &state);
  if (state != 0) {
    VALUE err = rb_errinfo();
    VALUE msg = NIL_P(err) ? Qnil : rb_inspect(err);
    fprintf(stderr, "ruby_afl_runner: warmup failed: %s\n",
            NIL_P(msg) ? "(unknown)" : StringValueCStr(msg));
    return -1;
  }
  return 0;
}

static int
run_ruby_script_mode(int argc, char **argv)
{
  /* argv[0] = binary, argv[1] = "--ruby-script", argv[2] = script, argv[3..] = script args */
  int script_argc = argc; /* replaces "--ruby-script" with "--disable=gems" */
  char **script_argv = (char **)malloc((size_t)(script_argc + 1) * sizeof(char *));
  if (!script_argv) return 2;
  script_argv[0] = argv[0];
  script_argv[1] = (char *)"--disable=gems";
  for (int i = 2; i < argc; i++) script_argv[i] = argv[i];
  script_argv[script_argc] = NULL;

  ruby_sysinit(&script_argc, &script_argv);
  RUBY_INIT_STACK;
  ruby_init();

  int state = 0;
  void *node = ruby_options(script_argc, script_argv);
  if (!ruby_executable_node(node, &state)) {
    free(script_argv);
    return ruby_cleanup(state);
  }
  ruby_init_loadpath();

#ifdef FUZZ_STATIC_EXT_PRELOAD_INC
#include FUZZ_STATIC_EXT_PRELOAD_INC
#endif

  Init_afl_fuzz();

  const char *extra_lp = getenv("FUZZ_RUBY_EXTRA_LOAD_PATH");
  if (!extra_lp || !*extra_lp) extra_lp = FUZZ_RUBY_EXTRA_LOAD_PATH_DEFAULT;
  prepend_load_path_list(extra_lp);
  if (extra_lp && *extra_lp) {
    int rg_state = 0;
    rb_protect(require_harness_body, (VALUE)"rubygems", &rg_state);
    if (rg_state != 0) rb_set_errinfo(Qnil);
  }

  state = ruby_exec_node(node);
  int rc = ruby_cleanup(state);
  free(script_argv);
  return rc;
}

int
main(int argc, char **argv)
{
  if (argc >= 3 && strcmp(argv[1], "--ruby-script") == 0) {
    return run_ruby_script_mode(argc, argv);
  }

  const char *env_debug = getenv("FUZZ_RUBY_DEBUG");
  if (env_debug && atoi(env_debug) != 0) g_debug = 1;

  const char *env_exc = getenv("FUZZ_RUBY_CHECK_EXCEPTIONS");
  if (env_exc && *env_exc) g_check_exceptions = atoi(env_exc) != 0;

  const char *env_max = getenv("FUZZ_RUBY_MAX_INPUT_SIZE");
  if (env_max && atoi(env_max) > 0) g_max_input_size = (size_t)atoi(env_max);

  if (init_embedded_ruby(argc, argv) != 0) return 2;

  fuzz_install_afl_fast_abort(g_debug);

  /* Standalone file mode (used by triage / verify_bucket.sh / manual repro). */
  if (argc >= 2 && strcmp(argv[1], "-") != 0) {
    for (int i = 1; i < argc; i++) {
      FILE *fp = fopen(argv[i], "rb");
      if (!fp) {
        fprintf(stderr, "ruby_afl_runner: cannot open %s: %s\n", argv[i], strerror(errno));
        return 2;
      }
      size_t len = 0;
      uint8_t *buf = fuzz_read_all_file(fp, &len);
      fclose(fp);
      if (!buf) return 2;
      execute_input(buf, len);
      free(buf);
    }
    return 0;
  }

#ifdef __AFL_FUZZ_TESTCASE_LEN
  unsigned int loop_iters = 1000;
  const char *env_loop = getenv("FUZZ_RUBY_LOOP");
  if (env_loop && atoi(env_loop) > 0) loop_iters = (unsigned int)atoi(env_loop);

  install_ruby_autodict();
  __AFL_INIT();
  uint8_t *afl_buf = __AFL_FUZZ_TESTCASE_BUF;
  while (__AFL_LOOP(loop_iters)) {
    size_t afl_len = (size_t)__AFL_FUZZ_TESTCASE_LEN;
    execute_input(afl_buf, afl_len);
  }
#else
  size_t len = 0;
  uint8_t *buf = fuzz_read_all_file(stdin, &len);
  if (!buf) return 2;
  execute_input(buf, len);
  free(buf);
#endif
  return 0;
}
