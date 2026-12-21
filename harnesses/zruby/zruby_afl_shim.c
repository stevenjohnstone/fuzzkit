/*
 * AFL++ persistent-mode C shim for ZRuby (libzruby_fuzz.a).
 *
 * Boots ZRuby once before __AFL_INIT() (deferred forkserver), installs
 * seccomp-bpf sandboxing if available, and runs zruby_fuzz_one() inside
 * __AFL_LOOP(1) (fresh CoW child per input for 100% VM/GC edge stability).
 *
 * Environment variables:
 *   FUZZ_ZRUBY_COMPILE_ONLY=1   Only run compileMainString (Prism->HIR->LIR->lifter)
 *   FUZZ_ZRUBY_HEADER_BYTES=4   Skip N leading header bytes (e.g. 4 for CRuby ensemble)
 *   FUZZ_ZRUBY_NO_SANDBOX=1     Disable seccomp-bpf sandbox (for debugging)
 */

#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../cruby/seccomp_sandbox.h"

extern int zruby_fuzz_init(void);
extern void zruby_fuzz_before_fork(void) __attribute__((weak));
extern void zruby_fuzz_after_fork(void) __attribute__((weak));
extern void zruby_fuzz_one(const uint8_t *ptr, size_t len, int compile_only);

/* Override glibc getrandom() with a deterministic SplitMix64 stream so ZRuby's
 * SipHash13 hash_salt (src/object.zig:seedHashSalt) and Random seeds are
 * identical across runs instead of randomizing hash-table probe paths. */
static uint64_t g_det_rng_state = UINT64_C(0x9e3779b97f4a7c15);

ssize_t getrandom(void *buf, size_t buflen, unsigned int flags) {
  (void)flags;
  uint8_t *out = (uint8_t *)buf;
  size_t i = 0;
  while (i < buflen) {
    g_det_rng_state += UINT64_C(0x9e3779b97f4a7c15);
    uint64_t z = g_det_rng_state;
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    z ^= (z >> 31);
    for (int b = 0; b < 8 && i < buflen; b++, i++) {
      out[i] = (uint8_t)(z >> (b * 8));
    }
  }
  return (ssize_t)buflen;
}

/* Zig's `.fuzz = true` emits LLVM SanitizerCoverage inline-8bit-counters,
 * stack-depth, and indirect-call hooks. We bridge the 8-bit counters directly
 * into AFL++'s shared-memory coverage map (__afl_area_ptr) after each exec:
 * zero per-edge call overhead during Zig/Prism/Onigmo execution! */
__thread uintptr_t __sancov_lowest_stack = 0;
void __sanitizer_cov_trace_pc_indir(uintptr_t callee) { (void)callee; }
void __sanitizer_cov_pcs_init(const uintptr_t *pcs_beg, const uintptr_t *pcs_end) {
  (void)pcs_beg;
  (void)pcs_end;
}

typedef struct {
  uint8_t *start;
  size_t len;
  uint32_t offset;
} sancov_region_t;

#define MAX_SANCOV_REGIONS 2048
static sancov_region_t g_sancov_regions[MAX_SANCOV_REGIONS];
static size_t g_sancov_region_count = 0;
static uint32_t g_sancov_total_edges = 0;

#ifdef __AFL_FUZZ_TESTCASE_LEN
extern uint8_t *__afl_area_ptr;
extern uint32_t __afl_map_size;
extern uint32_t __afl_cov_map_size;
extern uint32_t __afl_set_map_size;
extern uint32_t __afl_final_loc;
#endif

void __sanitizer_cov_8bit_counters_init(uint8_t *start, uint8_t *stop) {
  if (!start || stop <= start) return;
  if (g_sancov_region_count >= MAX_SANCOV_REGIONS) return;
  size_t len = (size_t)(stop - start);
  g_sancov_regions[g_sancov_region_count].start = start;
  g_sancov_regions[g_sancov_region_count].len = len;
  g_sancov_regions[g_sancov_region_count].offset = g_sancov_total_edges;
  g_sancov_region_count++;
  g_sancov_total_edges += (uint32_t)len;
#ifdef __AFL_FUZZ_TESTCASE_LEN
  /* Update AFL++ map size globals right in .init_array so AFL_DUMP_MAP_SIZE=1
   * (which exits before main()) sees the full Zig+Prism+Onigmo+RBS edge count! */
  if (g_sancov_total_edges > __afl_final_loc) {
    __afl_final_loc = g_sancov_total_edges;
    __afl_map_size = g_sancov_total_edges;
    __afl_cov_map_size = g_sancov_total_edges;
    __afl_set_map_size = g_sancov_total_edges;
  }
#endif
}

#ifdef __AFL_FUZZ_TESTCASE_LEN

static void sancov_reset_counters(void) {
  for (size_t r = 0; r < g_sancov_region_count; r++) {
    memset(g_sancov_regions[r].start, 0, g_sancov_regions[r].len);
  }
}

static void sancov_flush_to_afl(void) {
  uint8_t *map = __afl_area_ptr;
  uint32_t map_size = __afl_map_size ? __afl_map_size : 65536u;
  if (!map) return;
  for (size_t r = 0; r < g_sancov_region_count; r++) {
    uint8_t *p = g_sancov_regions[r].start;
    size_t len = g_sancov_regions[r].len;
    uint32_t base = g_sancov_regions[r].offset;
    for (size_t i = 0; i < len; i++) {
      uint8_t c = p[i];
      if (c) {
        uint32_t idx = (base + (uint32_t)i) % map_size;
        uint16_t sum = (uint16_t)map[idx] + (uint16_t)c;
        map[idx] = (sum > 255u) ? 255u : (uint8_t)sum;
        p[i] = 0;
      }
    }
  }
}

/* Flush 8-bit sancov counters into __afl_area_ptr on fatal signals so AFL++
 * receives the full ZRuby edge bitmap for crash deduplication (otherwise every
 * crash after #1 on a worker sees an empty map and gets dropped as a dup!).
 * Also maintains a 16-slot async-signal-safe ring buffer of recent inputs so
 * stateful persistent-mode crashes automatically dump their preceding sequence
 * into ZRUBY_CRASH_RING_DIR (when set). */
#define ZRUBY_RING_SLOTS 16u
#define ZRUBY_RING_MAX_LEN 4096u
#define ZRUBY_RING_LOG_MAX_BYTES (50 * 1024 * 1024)

static uint8_t g_ring_buf[ZRUBY_RING_SLOTS][ZRUBY_RING_MAX_LEN];
static size_t g_ring_len[ZRUBY_RING_SLOTS];
static uint64_t g_ring_seq = 0;
static int g_crash_ring_fd = -1;
static uint8_t g_crash_altstack[65536];

static void ring_record(const uint8_t *buf, size_t len) {
  size_t slot = (size_t)(g_ring_seq % ZRUBY_RING_SLOTS);
  size_t n = len > ZRUBY_RING_MAX_LEN ? ZRUBY_RING_MAX_LEN : len;
  if (n > 0) memcpy(g_ring_buf[slot], buf, n);
  g_ring_len[slot] = n;
  g_ring_seq++;
}

static size_t fmt_u64(char *out, uint64_t v) {
  char tmp[24];
  size_t i = 0;
  do {
    tmp[i++] = (char)('0' + (v % 10u));
    v /= 10u;
  } while (v > 0);
  for (size_t j = 0; j < i; j++) out[j] = tmp[i - 1u - j];
  return i;
}

static void write_all_raw(int fd, const void *buf, size_t len) {
  const uint8_t *p = (const uint8_t *)buf;
  while (len > 0) {
    ssize_t w = write(fd, p, len);
    if (w <= 0) break;
    p += (size_t)w;
    len -= (size_t)w;
  }
}

static void dump_crash_ring(int sig) {
  if (g_crash_ring_fd < 0 || g_ring_seq == 0) return;
  off_t cur_size = lseek(g_crash_ring_fd, 0, SEEK_END);
  if (cur_size >= ZRUBY_RING_LOG_MAX_BYTES) return;

  uint64_t count = g_ring_seq < ZRUBY_RING_SLOTS ? g_ring_seq : ZRUBY_RING_SLOTS;
  uint64_t start = g_ring_seq - count;

  char banner[160];
  size_t pos = 0;
  const char *b1 = "\n# ========== CRASH pid=";
  for (size_t i = 0; b1[i] != '\0'; i++) banner[pos++] = b1[i];
  pos += fmt_u64(banner + pos, (uint64_t)getpid());
  const char *b2 = " sig=";
  for (size_t i = 0; b2[i] != '\0'; i++) banner[pos++] = b2[i];
  pos += fmt_u64(banner + pos, (uint64_t)sig);
  const char *b3 = " seq=";
  for (size_t i = 0; b3[i] != '\0'; i++) banner[pos++] = b3[i];
  pos += fmt_u64(banner + pos, g_ring_seq);
  const char *b4 = " count=";
  for (size_t i = 0; b4[i] != '\0'; i++) banner[pos++] = b4[i];
  pos += fmt_u64(banner + pos, count);
  const char *b5 = " ==========\n";
  for (size_t i = 0; b5[i] != '\0'; i++) banner[pos++] = b5[i];
  write_all_raw(g_crash_ring_fd, banner, pos);

  for (uint64_t k = 0; k < count; k++) {
    uint64_t idx = (start + k) % ZRUBY_RING_SLOTS;
    char hdr[96];
    size_t hpos = 0;
    const char *h1 = "\n# --- RING_INPUT ";
    for (size_t i = 0; h1[i] != '\0'; i++) hdr[hpos++] = h1[i];
    hpos += fmt_u64(hdr + hpos, k);
    const char *h2 = " len=";
    for (size_t i = 0; h2[i] != '\0'; i++) hdr[hpos++] = h2[i];
    hpos += fmt_u64(hdr + hpos, (uint64_t)g_ring_len[idx]);
    const char *h3 = " ---\n";
    for (size_t i = 0; h3[i] != '\0'; i++) hdr[hpos++] = h3[i];
    write_all_raw(g_crash_ring_fd, hdr, hpos);
    if (g_ring_len[idx] > 0) {
      write_all_raw(g_crash_ring_fd, g_ring_buf[idx], g_ring_len[idx]);
    }
  }
}

static void zruby_crash_flush_handler(int sig) {
  sancov_flush_to_afl();
  dump_crash_ring(sig);
  /* Unblock `sig` and re-raise with SIG_DFL (set by SA_RESETHAND) so the
   * process terminates via signal (WIFSIGNALED), not _exit()! */
  sigset_t set;
  sigemptyset(&set);
  sigaddset(&set, sig);
  sigprocmask(SIG_UNBLOCK, &set, NULL);
  raise(sig);
  _exit(128 + sig);
}

static void install_crash_flush_handlers(void) {
  stack_t ss;
  ss.ss_sp = g_crash_altstack;
  ss.ss_size = sizeof(g_crash_altstack);
  ss.ss_flags = 0;
  (void)sigaltstack(&ss, NULL);

  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = zruby_crash_flush_handler;
  sa.sa_flags = SA_ONSTACK | SA_RESETHAND | SA_NODEFER;
  sigemptyset(&sa.sa_mask);

  const int sigs[] = { SIGABRT, SIGSEGV, SIGILL, SIGBUS, SIGFPE, SIGTRAP };
  for (size_t i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++) {
    (void)sigaction(sigs[i], &sa, NULL);
  }
}
#endif

#ifdef __AFL_FUZZ_TESTCASE_LEN
__AFL_FUZZ_INIT();
#endif

static int env_flag(const char *name) {
  const char *v = getenv(name);
  return v != NULL && v[0] != '\0' && strcmp(v, "0") != 0;
}

static size_t env_size(const char *name, size_t def) {
  const char *v = getenv(name);
  if (v == NULL || v[0] == '\0') return def;
  char *end = NULL;
  unsigned long long n = strtoull(v, &end, 10);
  return (end && *end == '\0') ? (size_t)n : def;
}

static void run_buf(const uint8_t *buf, size_t len, size_t hdr_bytes, int compile_only) {
  if (len <= hdr_bytes) return;
  zruby_fuzz_one(buf + hdr_bytes, len - hdr_bytes, compile_only);
}

int main(int argc, char **argv) {
  int compile_only = env_flag("FUZZ_ZRUBY_COMPILE_ONLY");
  size_t hdr_bytes = env_size("FUZZ_ZRUBY_HEADER_BYTES", 0);

  if (zruby_fuzz_init() != 0) {
    fprintf(stderr, "zruby_fuzz_init failed\n");
    return 1;
  }

  /* Standalone reproducer mode when a file path argument is passed (skip when
   * invoked under AFL++ forkserver/afl-cmin/afl-showmap, which may pass "@@"). */
  if (argc > 1 && strcmp(argv[1], "-") != 0 && strcmp(argv[1], "@@") != 0 &&
      getenv("__AFL_SHM_ID") == NULL) {
    for (int i = 1; i < argc; i++) {
      FILE *fp = fopen(argv[i], "rb");
      if (!fp) {
        perror(argv[i]);
        return 1;
      }
      fseek(fp, 0, SEEK_END);
      long sz = ftell(fp);
      fseek(fp, 0, SEEK_SET);
      if (sz > 0 && sz <= 1024 * 1024) {
        uint8_t *buf = (uint8_t *)malloc((size_t)sz);
        if (buf) {
          size_t n = fread(buf, 1, (size_t)sz, fp);
          run_buf(buf, n, hdr_bytes, compile_only);
          free(buf);
        }
      }
      fclose(fp);
    }
    return 0;
  }

#ifdef __AFL_HAVE_MANUAL_CONTROL
#ifdef __AFL_FUZZ_TESTCASE_LEN
  /* Advertise the full Zig+Prism+Onigmo+RBS 8-bit counter edge count to afl-fuzz
   * before forkserver handshake so every ZRuby edge gets a dedicated map slot. */
  if (g_sancov_total_edges > __afl_final_loc) {
    __afl_final_loc = g_sancov_total_edges;
    __afl_map_size = g_sancov_total_edges;
    __afl_cov_map_size = g_sancov_total_edges;
    __afl_set_map_size = g_sancov_total_edges;
  }
#endif
#ifdef __AFL_FUZZ_TESTCASE_LEN
  /* Pre-open the append-only crash ring log BEFORE __AFL_INIT() and seccomp
   * so forked children inherit the writable FD without calling openat(). */
  const char *ring_log = getenv("ZRUBY_CRASH_RING_LOG");
  if (ring_log != NULL && ring_log[0] != '\0') {
    g_crash_ring_fd = open(ring_log, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
  }
#endif
  if (zruby_fuzz_before_fork) zruby_fuzz_before_fork();
  __AFL_INIT();
  if (zruby_fuzz_after_fork) zruby_fuzz_after_fork();
#endif

#ifdef __AFL_FUZZ_TESTCASE_LEN
  install_crash_flush_handlers();
#endif

  if (!env_flag("FUZZ_ZRUBY_NO_SANDBOX")) {
    cruby_fuzz_install_seccomp();
  }

#ifdef __AFL_FUZZ_TESTCASE_LEN
  unsigned char *buf = __AFL_FUZZ_TESTCASE_BUF;
  sancov_reset_counters();
  while (__AFL_LOOP(1)) {
    int len = __AFL_FUZZ_TESTCASE_LEN;
    if (len > 0) {
      ring_record(buf, (size_t)len);
      run_buf(buf, (size_t)len, hdr_bytes, compile_only);
      sancov_flush_to_afl();
    }
  }
#else
  uint8_t buf[65536];
  ssize_t n = read(STDIN_FILENO, buf, sizeof(buf));
  if (n > 0) {
    run_buf(buf, (size_t)n, hdr_bytes, compile_only);
  }
#endif
  return 0;
}
