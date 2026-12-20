/*
 * mruby_exec.c — AFL++ persistent-mode & standalone execution fuzzer for mruby.
 *
 * Parses, compiles (codegen.c), executes (vm.c), and garbage-collects raw Ruby
 * inputs in an isolated mrb_state per iteration. Uses mrb->code_fetch_hook
 * (MRB_USE_DEBUG_HOOK) to enforce a strict VM instruction budget so infinite
 * loops bail out cleanly in <1ms instead of hanging AFL++.
 *
 * Environment variables:
 *   FUZZ_MRUBY_MAX_OPS       Max VM instructions per input (default: 50000)
 *   FUZZ_MRUBY_GC_STRESS     If "1", trigger full GC after every execution
 *   FUZZ_MRUBY_COMPILE_ONLY  If "1", run parser + codegen only (skip VM exec)
 *   FUZZ_MRUBY_TRACE         If "1", emit one TSV outcome line per input to stdout
 *   FUZZ_MAX_INPUT_SIZE      Drop inputs larger than N bytes (default: 4096)
 */

#include <mruby.h>
#include <mruby/compile.h>
#include <mruby/debug.h>
#include <mruby/error.h>
#include <mruby/irep.h>
#include <mruby/proc.h>

#include <errno.h>
#include <fcntl.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "seccomp_sandbox.h"

#if defined(__SANITIZE_ADDRESS__)
#  define MRUBY_FUZZ_HAS_ASAN 1
#elif defined(__has_feature)
#  if __has_feature(address_sanitizer)
#    define MRUBY_FUZZ_HAS_ASAN 1
#  endif
#endif

#ifdef MRUBY_FUZZ_HAS_ASAN
/* LeakSanitizer uses ptrace/clone at process exit, which seccomp-bpf blocks. */
const char *__asan_default_options(void) {
    return "detect_leaks=0";
}
#endif

#ifdef __AFL_FUZZ_TESTCASE_LEN
__AFL_FUZZ_INIT();
#endif

#ifdef PRISM_FUZZ_IJON
#ifndef _USE_IJON
extern void ijon_set(uint32_t addr, uint32_t val);
extern void ijon_max(uint32_t addr, uint64_t val);
extern uint32_t ijon_hashstr(uint32_t old, const char *val);
#endif

static uint32_t mruby_ijon_hash_cstr(const char *s) {
    uint32_t h = 2166136261u;
    if (!s) return 0u;
    for (const unsigned char *p = (const unsigned char *) s; *p != '\0'; p++) {
        h ^= (uint32_t) *p;
        h *= 16777619u;
    }
    return h;
}

#define MRUBY_IJON_MAX(salt, val) \
    do { \
        static uint32_t loc_hash = 0; \
        if (loc_hash == 0) { \
            loc_hash = ijon_hashstr((uint32_t) __LINE__, (char *) (uintptr_t) __FILE__) ^ (uint32_t) (salt); \
            if (loc_hash == 0) loc_hash = 1u; \
        } \
        ijon_max(loc_hash, (uint64_t) (val)); \
    } while (0)

#define MRUBY_IJON_SET(salt, val) \
    do { \
        static uint32_t loc_hash = 0; \
        if (loc_hash == 0) { \
            loc_hash = ijon_hashstr((uint32_t) __LINE__, (char *) (uintptr_t) __FILE__) ^ (uint32_t) (salt); \
            if (loc_hash == 0) loc_hash = 1u; \
        } \
        ijon_set(loc_hash, (uint32_t) (val) & 0xfffu); \
    } while (0)
#endif

static uint64_t g_max_ops = 5000;
static uint64_t g_ops_remaining = 0;
static uint64_t g_ops_executed = 0;
static uint64_t g_max_ci_depth = 0;
static uint64_t g_max_nregs = 0;
static uint64_t g_max_ilen = 0;
static uint64_t g_max_dynamic_sym_count = 0;
static int g_budget_hit = 0;
static int g_budget_raises = 0;
static int g_jmp_armed = 0;
static jmp_buf g_abort_jmp;
static int g_gc_stress = 0;
static int g_compile_only = 0;
static int g_raw_input = 0;
static int g_prelude = 0;
static int g_trace = 0;
static int g_verbose = 0;
static int g_no_seccomp = 0;
static const char *g_trace_path = NULL;
static size_t g_max_input_size = 4096;
static size_t g_max_alloc_bytes = 1u * 1024u * 1024u;
static size_t g_max_single_alloc_bytes = 64u * 1024u;
static size_t g_alloc_used = 0;
static int g_alloc_cap_armed = 0;
static int g_alloc_hit = 0;

/* Documented mruby 4.x allocator hook (overrides src/allocf.c): enforces a
 * per-input single-allocation and cumulative cap (armed after mrb_open and
 * prelude) so huge BigInt/Complex/Rational/String requests return NULL and
 * trigger NoMemoryError cleanly instead of OOMing or timing out in C loops. */
void *mrb_basic_alloc_func(void *p, size_t size) {
    if (size == 0) {
        free(p);
        return NULL;
    }
    if (g_alloc_cap_armed) {
        if (g_max_single_alloc_bytes > 0 && size > g_max_single_alloc_bytes) {
            g_alloc_hit = 1;
            return NULL;
        }
        if (g_max_alloc_bytes > 0) {
            if (size > g_max_alloc_bytes || g_alloc_used > g_max_alloc_bytes - size) {
                g_alloc_hit = 1;
                return NULL;
            }
            g_alloc_used += size;
        }
    }
    return realloc(p, size);
}

static void fuzz_code_fetch_hook(
    struct mrb_state *mrb,
    const struct mrb_irep *irep,
    const mrb_code *pc,
    mrb_value *regs
) {
    (void) pc;
    (void) regs;
#ifdef PRISM_FUZZ_IJON
    g_ops_executed++;
    if (mrb->c && mrb->c->ci && mrb->c->cibase && mrb->c->ci >= mrb->c->cibase) {
        uint64_t depth = (uint64_t) (mrb->c->ci - mrb->c->cibase);
        if (depth > g_max_ci_depth) g_max_ci_depth = depth;
    }
    if (irep) {
        if ((uint64_t) irep->nregs > g_max_nregs) g_max_nregs = (uint64_t) irep->nregs;
        if ((uint64_t) irep->ilen > g_max_ilen) g_max_ilen = (uint64_t) irep->ilen;
    }
    if ((uint64_t) mrb->dynamic_sym_count > g_max_dynamic_sym_count) {
        g_max_dynamic_sym_count = (uint64_t) mrb->dynamic_sym_count;
    }
#else
    (void) irep;
    if (g_trace) {
        g_ops_executed++;
        if (mrb->c && mrb->c->ci && mrb->c->cibase && mrb->c->ci >= mrb->c->cibase) {
            uint64_t depth = (uint64_t) (mrb->c->ci - mrb->c->cibase);
            if (depth > g_max_ci_depth) g_max_ci_depth = depth;
        }
    }
#endif
    if (g_ops_remaining == 0) {
        /* First raise base Exception so normal unwinding is exercised; if the
         * program swallows it (e.g. `ensure; redo` or `rescue Exception`),
         * longjmp cleanly back to fuzz_one() after 4 attempts. */
        g_budget_hit = 1;
        g_budget_raises++;
        if (g_budget_raises >= 4) {
            if (g_jmp_armed) {
                mrb->code_fetch_hook = NULL;
                longjmp(g_abort_jmp, 1);
            }
            /* During teardown (mrb_close / fin_atexit), keep g_ops_remaining = 0
             * so self-re-registering finalizers abort on op 0 before they can
             * call ObjectSpace.define_finalizer again. */
            mrb_raise(mrb, mrb->eException_class, "fuzz opcode budget exceeded");
        }
        g_ops_remaining = 64;
        mrb_raise(mrb, mrb->eException_class, "fuzz opcode budget exceeded");
    }
    g_ops_remaining--;
}

static void fuzz_init_env(void) {
    const char *v = getenv("FUZZ_MRUBY_MAX_OPS");
    if (v && v[0] != '\0') {
        unsigned long long n = strtoull(v, NULL, 10);
        if (n > 0) g_max_ops = (uint64_t) n;
    }
    v = getenv("FUZZ_MRUBY_GC_STRESS");
    if (v && v[0] != '\0' && strcmp(v, "0") != 0) g_gc_stress = 1;

    v = getenv("FUZZ_MRUBY_COMPILE_ONLY");
    if (v && v[0] != '\0' && strcmp(v, "0") != 0) g_compile_only = 1;

    v = getenv("FUZZ_MRUBY_RAW");
    if (v && v[0] != '\0' && strcmp(v, "0") != 0) g_raw_input = 1;

    v = getenv("FUZZ_MRUBY_PRELUDE");
    if (v && v[0] != '\0' && strcmp(v, "0") != 0) g_prelude = 1;

    v = getenv("FUZZ_MRUBY_TRACE");
    if (v && v[0] != '\0' && strcmp(v, "0") != 0) g_trace = 1;

    v = getenv("FUZZ_MRUBY_VERBOSE");
    if (v && v[0] != '\0' && strcmp(v, "0") != 0) g_verbose = 1;

    v = getenv("FUZZ_MRUBY_NO_SECCOMP");
    if (v && v[0] != '\0' && strcmp(v, "0") != 0) g_no_seccomp = 1;

    v = getenv("FUZZ_MAX_INPUT_SIZE");
    if (v && v[0] != '\0') {
        unsigned long long n = strtoull(v, NULL, 10);
        if (n > 0) g_max_input_size = (size_t) n;
    }

    v = getenv("FUZZ_MRUBY_MAX_ALLOC_MB");
    if (v && v[0] != '\0') {
        unsigned long long n = strtoull(v, NULL, 10);
        if (n > 0 && n <= 1024) g_max_alloc_bytes = (size_t) n * 1024u * 1024u;
    }

    v = getenv("FUZZ_MRUBY_MAX_SINGLE_ALLOC_KB");
    if (v && v[0] != '\0') {
        unsigned long long n = strtoull(v, NULL, 10);
        if (n > 0 && n <= 1024u * 1024u) g_max_single_alloc_bytes = (size_t) n * 1024u;
    }
}

/* Undefine only process-terminating exit methods (seccomp-bpf safely guards
 * mruby-io, mruby-dir, mruby-socket, mruby-process, mruby-signal, mruby-sleep). */
static void fuzz_sandbox_mrb(mrb_state *mrb) {
    struct RClass *krn = mrb->kernel_module;
    if (!krn) return;
    static const char *const blocked[] = {
        "exit", "exit!", "abort"
    };
    for (size_t i = 0; i < sizeof(blocked) / sizeof(blocked[0]); i++) {
        mrb_undef_method(mrb, krn, blocked[i]);
    }
}

static void fuzz_install_sandbox(int keep_stdin) {
    static int installed = 0;
    if (installed) return;
    installed = 1;

    int dn = open("/dev/null", O_RDWR);
    if (dn >= 0) {
        if (!keep_stdin) {
            (void) dup2(dn, STDIN_FILENO);
        }
        if (!g_trace && !g_verbose) {
            (void) dup2(dn, STDOUT_FILENO);
        }
        if (dn > STDERR_FILENO) close(dn);
    }

    if (!g_no_seccomp) {
        int allow_writes = 0;
#ifdef FUZZ_MRUBY_COVERAGE
        allow_writes = 1;
#endif
        if (getenv("LLVM_PROFILE_FILE") != NULL) {
            allow_writes = 1;
        }
        if (mruby_fuzz_install_seccomp(allow_writes) != 0) {
            fprintf(stderr, "mruby_exec: failed to install seccomp-bpf: %s\n", strerror(errno));
            _exit(2);
        }
    }
}

static const char FUZZ_MRUBY_PRELUDE_SRC[] =
    "module Kernel\n"
    "  $__fi = 0\n"
    "  $__fv = [1, 0, -1, 1.5, \"a\", :a, [1, 2], {a: 1}, true, false, nil]\n"
    "  def method_missing(m, *a, &b)\n"
    "    i = ($__fi += 1)\n"
    "    v = $__fv[i % 11]\n"
    "    return b.call(v) if b && (i & 1) == 0\n"
    "    v\n"
    "  end\n"
    "end\n"
    "class Object\n"
    "  def self.const_missing(c); Object; end\n"
    "end\n";

static void fuzz_install_prelude(mrb_state *mrb) {
    mrbc_context *pcxt = mrbc_context_new(mrb);
    if (!pcxt) return;
    pcxt->capture_errors = TRUE;
    (void) mrb_load_nstring_cxt(mrb, FUZZ_MRUBY_PRELUDE_SRC, sizeof(FUZZ_MRUBY_PRELUDE_SRC) - 1, pcxt);
    mrb->exc = NULL;
    mrbc_context_free(mrb, pcxt);
}

static void fuzz_one(const uint8_t *data, size_t len) {
    int gc_stress = g_gc_stress;
    if (!g_raw_input) {
        if (len <= 4) {
            if (g_trace) {
                printf("TRACE\tskip\t-\t0\t0\t0\t%zu\t%s\n", len, g_trace_path ? g_trace_path : "-");
            }
            return;
        }
        if (data[0] & 0x01u) gc_stress = 1;
        data += 4;
        len -= 4;
    }
    if (len == 0 || len > g_max_input_size) {
        if (g_trace) {
            printf("TRACE\tskip\t-\t0\t0\t0\t%zu\t%s\n", len, g_trace_path ? g_trace_path : "-");
        }
        return;
    }

    g_alloc_cap_armed = 0;
    g_alloc_used = 0;
    g_alloc_hit = 0;
    mrb_state *mrb = mrb_open();
    if (!mrb) return;

    fuzz_sandbox_mrb(mrb);
    if (g_prelude && !g_compile_only) {
        fuzz_install_prelude(mrb);
    }

    mrbc_context *cxt = mrbc_context_new(mrb);
    if (!cxt) {
        mrb_close(mrb);
        return;
    }
    cxt->capture_errors = TRUE;
    cxt->no_exec = g_compile_only ? TRUE : FALSE;
    mrbc_filename(mrb, cxt, "fuzz.rb");

    g_ops_remaining = g_max_ops;
    g_ops_executed = 0;
    g_max_ci_depth = 0;
    g_max_nregs = 0;
    g_max_ilen = 0;
    g_max_dynamic_sym_count = 0;
    g_budget_hit = 0;
    g_budget_raises = 0;
    if (!g_compile_only) {
        mrb->code_fetch_hook = fuzz_code_fetch_hook;
    }

    g_alloc_used = 0;
    g_alloc_cap_armed = 1;
    if (setjmp(g_abort_jmp) == 0) {
        g_jmp_armed = 1;
        (void) mrb_load_nstring_cxt(mrb, (const char *) data, len, cxt);
    }
    g_jmp_armed = 0;
    g_alloc_cap_armed = 0;

    mrb->code_fetch_hook = NULL;

#ifdef PRISM_FUZZ_IJON
    /* Reward deep terminating executions (don't let infinite-loop budget hits dominate). */
    if (!g_budget_hit && g_ops_executed > 0) {
        MRUBY_IJON_MAX(0x101u, g_ops_executed);
    }
    if (g_max_ci_depth > 0) MRUBY_IJON_MAX(0x102u, g_max_ci_depth);
    if (g_max_nregs > 0) MRUBY_IJON_MAX(0x103u, g_max_nregs);
    if (g_max_ilen > 0) MRUBY_IJON_MAX(0x104u, g_max_ilen);
    MRUBY_IJON_MAX(0x105u, (uint64_t) mrb->gc.live);
    if ((uint64_t) mrb->dynamic_sym_count > g_max_dynamic_sym_count) {
        g_max_dynamic_sym_count = (uint64_t) mrb->dynamic_sym_count;
    }
    if (g_max_dynamic_sym_count > 0) MRUBY_IJON_MAX(0x107u, g_max_dynamic_sym_count);
    if (mrb->exc) {
        const char *exc_name = mrb_obj_classname(mrb, mrb_obj_value(mrb->exc));
        /* Anonymous exception classes (e.g. Class.new(Exception) or StopIteration.clone)
         * format as "#<Class:0x...>" containing a heap pointer address; hashing that
         * into ijon_set saturates all 4,096 slots with non-deterministic pointer noise. */
        if (exc_name && exc_name[0] != '#') {
            MRUBY_IJON_SET(0x106u, mruby_ijon_hash_cstr(exc_name));
        } else {
            MRUBY_IJON_SET(0x106u, 2u);
        }
    } else if (g_ops_executed > 0) {
        MRUBY_IJON_SET(0x106u, 1u);
    }
#endif

    if (g_trace) {
        const char *exc_name = "-";
        const char *outcome = "ok";
        if (mrb->exc) {
            const char *raw_name = mrb_obj_classname(mrb, mrb_obj_value(mrb->exc));
            if (raw_name && raw_name[0] == '#') {
                exc_name = "<anon>";
            } else if (raw_name && raw_name[0] != '\0') {
                exc_name = raw_name;
            } else {
                exc_name = "<unknown>";
            }
        }
        if (g_budget_hit) {
            outcome = "budget_hit";
        } else if (g_alloc_hit) {
            outcome = "alloc_cap";
        } else if (mrb->exc) {
            if (strcmp(exc_name, "SyntaxError") == 0 || g_ops_executed == 0) {
                outcome = "syntax_error";
            } else {
                outcome = "runtime_error";
            }
        }
        printf(
            "TRACE\t%s\t%s\t%llu\t%llu\t%zu\t%zu\t%s\n",
            outcome,
            exc_name,
            (unsigned long long) g_ops_executed,
            (unsigned long long) g_max_ci_depth,
            (size_t) mrb->gc.live,
            len,
            g_trace_path ? g_trace_path : "-"
        );
    }

    mrb->exc = NULL;

    /* Re-arm a bounded op budget during teardown so ObjectSpace finalizers
     * (fin_atexit -> fin_call inside mrb_full_gc / mrb_close) cannot loop
     * unboundedly. Keep g_jmp_armed = 0 so fin_call's mrb_protect_error
     * catches the budget Exception cleanly without leaking mrb, and keep
     * g_alloc_cap_armed = 0 so mrb_close() never trips mruby's non-volatile
     * `i` setjmp/longjmp infinite loop in mrb_protect_atexit() on OOM. */
    if (!g_compile_only) {
        g_ops_remaining = 512;
        g_budget_raises = 0;
        g_jmp_armed = 0;
        mrb->code_fetch_hook = fuzz_code_fetch_hook;
    }

    if (gc_stress) {
        mrb_full_gc(mrb);
    }

    mrbc_context_free(mrb, cxt);
    mrb_close(mrb);
}

static int run_file(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        perror(path);
        return 1;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return 1;
    }
    long sz = ftell(f);
    if (sz < 0 || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return 1;
    }
    uint8_t *buf = (uint8_t *) malloc((size_t) (sz > 0 ? sz : 1));
    if (!buf) {
        fclose(f);
        return 1;
    }
    if (sz > 0 && fread(buf, 1, (size_t) sz, f) != (size_t) sz) {
        free(buf);
        fclose(f);
        return 1;
    }
    fclose(f);
    g_trace_path = path;
    fuzz_one(buf, (size_t) sz);
    g_trace_path = NULL;
    free(buf);
    return 0;
}

#ifdef MRUBY_FUZZ_LIBFUZZER_DRIVER
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int inited = 0;
    if (!inited) {
        fuzz_init_env();
        fuzz_install_sandbox(0);
        inited = 1;
    }
    fuzz_one(data, size);
    return 0;
}
#else
int main(int argc, char **argv) {
    fuzz_init_env();

#ifdef __AFL_FUZZ_TESTCASE_LEN
    if (getenv("__AFL_SHM_ID") != NULL) {
        __AFL_INIT();
        fuzz_install_sandbox(0);
        if (argc > 1 && strcmp(argv[1], "@@") != 0) {
            /* File-argument mode (e.g. afl-cmin / afl-showmap passing @@). */
            while (__AFL_LOOP(1000)) {
                run_file(argv[1]);
            }
        } else {
            /* Shared-memory persistent mode (afl-fuzz). */
            uint8_t *buf = __AFL_FUZZ_TESTCASE_BUF;
            while (__AFL_LOOP(1000)) {
                size_t len = (size_t) __AFL_FUZZ_TESTCASE_LEN;
                fuzz_one(buf, len);
            }
        }
        return 0;
    }
#endif

    if (argc == 2 && strcmp(argv[1], "--stdin-list") == 0) {
        fuzz_install_sandbox(1);
        char line[4096];
        int rc = 0;
        while (fgets(line, sizeof(line), stdin) != NULL) {
            size_t n = strlen(line);
            while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) {
                line[--n] = '\0';
            }
            if (n > 0) {
                rc |= run_file(line);
            }
        }
        fflush(stdout);
        return rc;
    }

    if (argc > 1) {
        fuzz_install_sandbox(0);
        int rc = 0;
        for (int i = 1; i < argc; i++) {
            rc |= run_file(argv[i]);
        }
        return rc;
    }

    uint8_t *buf = (uint8_t *) malloc(g_max_input_size + 1);
    if (!buf) return 1;
    size_t len = fread(buf, 1, g_max_input_size, stdin);
    fuzz_install_sandbox(0);
    fuzz_one(buf, len);
    free(buf);
    return 0;
}
#endif
