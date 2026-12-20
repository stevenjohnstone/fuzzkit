/*
 * fuzzkit.so: Standalone AFL++ forkserver, persistent-mode loop, shared-memory
 * coverage bitmap, CmpLog, and IJON bridge for stock Ruby 3.3+ / 4.x.
 *
 * Works with any standard Ruby installation (no custom CRuby build required):
 *   - Attaches to AFL++ SHM (`__AFL_SHM_ID`, `__AFL_MAP_SIZE`) and optional
 *     shared-memory fuzzing buffer (`__AFL_SHM_FUZZ_ID`).
 *   - Speaks the AFL++ forkserver protocol on FDs 198/199 with persistent-mode
 *     handshake (`FS_OPT_ENABLED | FS_OPT_SHDMEM_FUZZ | FS_OPT_MAPSIZE`).
 *   - Exposes `FuzzKit::Native` for Prism-instrumented Ruby edges, XOR transitions,
 *     CmpLog string/int comparisons, IJON max/set feedback, and `fuzz_loop`.
 *   - Gracefully degrades to no-op instrumentation outside `afl-fuzz` so the
 *     exact same harness runs directly under `ruby` / `fuzzkit run` / `triage`.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif

#include "ruby.h"
#include "ruby/encoding.h"

#include <dlfcn.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define FORKSRV_FD        198
#define DEFAULT_MAP_SIZE  65536u
#define MAX_FUZZ_INPUT    (1024u * 1024u)

/* AFL++ v5.03c CmpLog shared-memory layout (from AFL++ include/cmplog.h) */
#define CMP_MAP_W         65536u
#define CMP_MAP_H         32u
#define CMP_MAP_RTN_H     (CMP_MAP_H / 2u)
#define CMP_MAP_A         4u
#define CMP_MAP_S         (CMP_MAP_W / CMP_MAP_A)
#define CMP_TYPE_INS      0u
#define CMP_TYPE_RTN      1u
#define CMP_RTN_MAX_LEN   32u

struct afl_cmp_header {
  unsigned hits : 6;
  unsigned shape : 5;
  unsigned type : 1;
  unsigned attribute : 4;
} __attribute__((packed));

struct afl_cmp_operands {
  uint64_t v0;
  uint64_t v0_128;
  uint64_t v0_256_0;
  uint64_t v0_256_1;
  uint64_t v1;
  uint64_t v1_128;
  uint64_t v1_256_0;
  uint64_t v1_256_1;
  uint32_t occurrence;
  uint32_t unused;
} __attribute__((packed));

struct afl_cmpfn_operands {
  uint8_t  v0[CMP_RTN_MAX_LEN];
  uint8_t  v1[CMP_RTN_MAX_LEN];
  uint8_t  v0_len;
  uint8_t  v1_len;
  uint8_t  addr_attr;
  uint32_t occurrence;
  uint8_t  unused;
} __attribute__((packed));

struct afl_cmp_map {
  struct afl_cmp_header   headers[CMP_MAP_W];
  struct afl_cmp_operands log[CMP_MAP_W][CMP_MAP_H];
  uint32_t                site_ids[CMP_MAP_W];
  uint16_t                attributes[CMP_MAP_W];
};

static struct afl_cmp_map *g_cmp_map = NULL;
static uint32_t            g_cmp_cursors[CMP_MAP_W];

/* AFL++ forkserver option flags (from AFL++ include/config.h) */
#define FS_OPT_ENABLED     0x80000001u
#define FS_OPT_MAPSIZE     0x40000000u
#define FS_OPT_SHDMEM_FUZZ 0x01000000u
#define FS_OPT_SET_MAPSIZE(x) (((x) - 1u) << 1)

/* Persistent-mode magic signatures scanned by afl-fuzz in the binary/ext */
static const char PERSIST_SIG[] = "##SIG_AFL_PERSISTENT##";
static const char DEFER_SIG[]   = "##SIG_AFL_DEFER_FORKSRV##";

/* Shared across forkserver children (MAP_SHARED|MAP_ANONYMOUS) for exact
   64-bit ijon_max / ijon_min hill-climbing without log2 collisions. */
#define IJON_MAX_SLOTS 128u
struct fuzzkit_ijon_state {
  uint64_t max_val[IJON_MAX_SLOTS];
  uint32_t step[IJON_MAX_SLOTS];
  uint8_t  seen[IJON_MAX_SLOTS];
};

static uint8_t  g_dummy_map[DEFAULT_MAP_SIZE];
static uint8_t *g_area_ptr = g_dummy_map;
static uint32_t g_map_size = DEFAULT_MAP_SIZE;
static uint32_t g_prev_loc = 0;
static uint32_t g_edge_base = 0;
static struct fuzzkit_ijon_state *g_ijon_state = NULL;

static uint8_t *g_fuzz_shm = NULL;
static int      g_shm_attached = 0;
static int      g_fsrv_active = 0;
static int      g_bin_encidx = 0;
static uint32_t g_c_guard_next = 32768u; /* C-ext SanitizerCoverage edges start at 32768 */

/*
 * SanitizerCoverage PCGUARD hooks exported by fuzzkit.so so any Ruby C
 * extension compiled with `-fsanitize-coverage=trace-pc-guard` feeds its C
 * basic-block edges directly into the same AFL++ shared-memory bitmap — with
 * zero `afl-clang` runtime conflicts on dlopen!
 */
__attribute__((visibility("default"))) void
__sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *stop)
{
  if (start == stop || *start) return;
  for (uint32_t *x = start; x < stop; x++) {
    *x = g_c_guard_next++;
    if (g_c_guard_next >= g_map_size) g_c_guard_next = 32768u;
  }
}

__attribute__((visibility("default"))) void
__sanitizer_cov_trace_pc_guard(uint32_t *guard)
{
  if (!*guard) return;
  g_area_ptr[*guard % g_map_size]++;
}

/*
 * AFL++ CmpLog hooks exported alongside __sanitizer_cov_trace_pc_guard
 * (RTLD_GLOBAL) so C extensions and Ruby-level comparison feedback can log
 * into __AFL_CMPLOG_SHM_ID without linking afl-compiler-rt.o.
 */
static inline uint64_t
cmplog_hash(uint64_t value)
{
  value ^= value >> 30;
  value *= 0xbf58476d1ce4e5b9ULL;
  value ^= value >> 27;
  value *= 0x94d049bb133111ebULL;
  return value ^ (value >> 31);
}

static inline uint32_t
cmplog_select(uint64_t site)
{
  uint64_t hash = cmplog_hash(site);
  uint32_t base = (uint32_t)(hash & (CMP_MAP_S - 1u)) * CMP_MAP_A;
  uint32_t id = (uint32_t)(hash >> 32);
  uint32_t first = (uint32_t)(hash >> 16) & (CMP_MAP_A - 1u);
  if (!id) id = 1u;

  for (uint32_t i = 0; i < CMP_MAP_A; i++) {
    uint32_t key = base + ((first + i) & (CMP_MAP_A - 1u));
    if (g_cmp_map->site_ids[key] == id) return key;
  }
  for (uint32_t i = 0; i < CMP_MAP_A; i++) {
    uint32_t key = base + ((first + i) & (CMP_MAP_A - 1u));
    if (!g_cmp_map->site_ids[key]) {
      g_cmp_map->site_ids[key] = id;
      return key;
    }
  }
  return CMP_MAP_W;
}

static inline uint32_t
cmplog_reserve(uint64_t site, uint8_t type, uint8_t shape, uint8_t attr,
               uint32_t capacity, uint32_t *slot, uint32_t *occurrence)
{
  uint32_t key = cmplog_select(site);
  if (key == CMP_MAP_W) return key;

  struct afl_cmp_header *header = &g_cmp_map->headers[key];
  if (header->hits && (header->type != type || g_cmp_map->attributes[key] != attr)) {
    return CMP_MAP_W;
  }
  if (!header->hits) {
    header->type = type;
    header->shape = shape;
    header->attribute = (unsigned)(attr & 0x0fu);
    g_cmp_map->attributes[key] = attr;
    g_cmp_cursors[key] = 0;
  }
  *slot = g_cmp_cursors[key] & (capacity - 1u);
  *occurrence = g_cmp_cursors[key]++;
  if (header->hits < capacity) header->hits++;
  return key;
}

static inline void
cmplog_record_ins(uint64_t site, uint8_t shape, uint64_t arg1, uint64_t arg2, uint8_t attr)
{
  if (!g_cmp_map || arg1 == arg2) return;
  uint32_t slot = 0, occurrence = 0;
  uint32_t key = cmplog_reserve(site, CMP_TYPE_INS, shape, attr, CMP_MAP_H, &slot, &occurrence);
  if (key == CMP_MAP_W) return;
  g_cmp_map->log[key][slot].v0 = arg1;
  g_cmp_map->log[key][slot].v1 = arg2;
  g_cmp_map->log[key][slot].occurrence = occurrence;
}

static inline void
cmplog_record_rtn(uint64_t site, const uint8_t *ptr1, size_t len1,
                  const uint8_t *ptr2, size_t len2, uint8_t is_str)
{
  if (!g_cmp_map || !ptr1 || !ptr2) return;
  if (len1 > CMP_RTN_MAX_LEN) len1 = CMP_RTN_MAX_LEN;
  if (len2 > CMP_RTN_MAX_LEN) len2 = CMP_RTN_MAX_LEN;
  size_t shape = len1 > len2 ? len1 : len2;
  if (!shape) return;

  uint32_t slot = 0, occurrence = 0;
  uint32_t key = cmplog_reserve(site, CMP_TYPE_RTN, (uint8_t)(shape - 1u), 0u,
                                CMP_MAP_RTN_H, &slot, &occurrence);
  if (key == CMP_MAP_W) return;

  struct afl_cmpfn_operands *cmpfn = (struct afl_cmpfn_operands *)g_cmp_map->log[key];
  memset(&cmpfn[slot], 0, sizeof(cmpfn[slot]));
  cmpfn[slot].v0_len = (uint8_t)(len1 + (is_str ? 0x80u : 0u));
  cmpfn[slot].v1_len = (uint8_t)(len2 + (is_str ? 0x80u : 0u));
  cmpfn[slot].occurrence = occurrence;
  cmpfn[slot].unused = (uint8_t)shape;
  memcpy(cmpfn[slot].v0, ptr1, len1);
  memcpy(cmpfn[slot].v1, ptr2, len2);
}

__attribute__((visibility("default"))) void
__cmplog_ins_hook1(uint8_t arg1, uint8_t arg2, uint8_t attr)
{
  cmplog_record_ins((uint64_t)(uintptr_t)__builtin_return_address(0), 0u, arg1, arg2, attr);
}

__attribute__((visibility("default"))) void
__cmplog_ins_hook2(uint16_t arg1, uint16_t arg2, uint8_t attr)
{
  cmplog_record_ins((uint64_t)(uintptr_t)__builtin_return_address(0), 1u, arg1, arg2, attr);
}

__attribute__((visibility("default"))) void
__cmplog_ins_hook4(uint32_t arg1, uint32_t arg2, uint8_t attr)
{
  cmplog_record_ins((uint64_t)(uintptr_t)__builtin_return_address(0), 3u, arg1, arg2, attr);
}

__attribute__((visibility("default"))) void
__cmplog_ins_hook8(uint64_t arg1, uint64_t arg2, uint8_t attr)
{
  cmplog_record_ins((uint64_t)(uintptr_t)__builtin_return_address(0), 7u, arg1, arg2, attr);
}

__attribute__((visibility("default"))) void
__cmplog_rtn_hook_n(const uint8_t *ptr1, const uint8_t *ptr2, uint64_t len)
{
  cmplog_record_rtn((uint64_t)(uintptr_t)__builtin_return_address(0), ptr1, (size_t)len,
                    ptr2, (size_t)len, 0u);
}

__attribute__((visibility("default"))) void
__cmplog_rtn_hook_strn(const uint8_t *ptr1, const uint8_t *ptr2, uint64_t len)
{
  if (!g_cmp_map || !ptr1 || !ptr2 || !len) return;
  size_t cap = len > CMP_RTN_MAX_LEN ? CMP_RTN_MAX_LEN : (size_t)len;
  cmplog_record_rtn((uint64_t)(uintptr_t)__builtin_return_address(0),
                    ptr1, strnlen((const char *)ptr1, cap),
                    ptr2, strnlen((const char *)ptr2, cap), 1u);
}

__attribute__((visibility("default"))) void
__cmplog_rtn_hook_str(const uint8_t *ptr1, const uint8_t *ptr2)
{
  if (!g_cmp_map || !ptr1 || !ptr2) return;
  cmplog_record_rtn((uint64_t)(uintptr_t)__builtin_return_address(0),
                    ptr1, strnlen((const char *)ptr1, CMP_RTN_MAX_LEN),
                    ptr2, strnlen((const char *)ptr2, CMP_RTN_MAX_LEN), 1u);
}

__attribute__((visibility("default"))) void
__cmplog_rtn_hook(const uint8_t *ptr1, const uint8_t *ptr2)
{
  cmplog_record_rtn((uint64_t)(uintptr_t)__builtin_return_address(0),
                    ptr1, CMP_RTN_MAX_LEN, ptr2, CMP_RTN_MAX_LEN, 0u);
}

static void
promote_self_rtld_global(void)
{
  Dl_info info;
  if (dladdr((void *)__sanitizer_cov_trace_pc_guard, &info) && info.dli_fname) {
    dlopen(info.dli_fname, RTLD_NOW | RTLD_GLOBAL | RTLD_NOLOAD);
  }
}

static void
attach_afl_shm(void)
{
  if (g_shm_attached) return;
  g_shm_attached = 1;

  const char *map_sz_env = getenv("AFL_MAP_SIZE");
  if (!map_sz_env || !*map_sz_env) map_sz_env = getenv("__AFL_MAP_SIZE");
  if (map_sz_env && *map_sz_env) {
    unsigned long v = strtoul(map_sz_env, NULL, 10);
    if (v >= 256 && v <= (1UL << 24)) g_map_size = (uint32_t)v;
  }

  const char *shm_str = getenv("__AFL_SHM_ID");
  if (shm_str && *shm_str) {
    int shm_id = atoi(shm_str);
    void *ptr = shmat(shm_id, NULL, 0);
    if (ptr != (void *)-1) {
      g_area_ptr = (uint8_t *)ptr;
      g_area_ptr[0] = 1;
    }
  }

  const char *fuzz_shm_str = getenv("__AFL_SHM_FUZZ_ID");
  if (fuzz_shm_str && *fuzz_shm_str) {
    int fshm_id = atoi(fuzz_shm_str);
    void *fptr = shmat(fshm_id, NULL, 0);
    if (fptr != (void *)-1) {
      g_fuzz_shm = (uint8_t *)fptr;
    }
  }

  const char *cmp_shm_str = getenv("__AFL_CMPLOG_SHM_ID");
  if (cmp_shm_str && *cmp_shm_str) {
    int cshm_id = atoi(cmp_shm_str);
    void *cptr = shmat(cshm_id, NULL, 0);
    if (cptr != (void *)-1) {
      g_cmp_map = (struct afl_cmp_map *)cptr;
    }
  }
}

static ssize_t
read_exact(int fd, void *buf, size_t len)
{
  uint8_t *p = (uint8_t *)buf;
  size_t off = 0;
  while (off < len) {
    ssize_t n = read(fd, p + off, len - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (n == 0) return (ssize_t)off;
    off += (size_t)n;
  }
  return (ssize_t)off;
}

static ssize_t
write_exact(int fd, const void *buf, size_t len)
{
  const uint8_t *p = (const uint8_t *)buf;
  size_t off = 0;
  while (off < len) {
    ssize_t n = write(fd, p + off, len - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    off += (size_t)n;
  }
  return (ssize_t)off;
}

static pid_t
waitpid_retry(pid_t pid, int *status, int options)
{
  pid_t r;
  do {
    r = waitpid(pid, status, options);
  } while (r < 0 && errno == EINTR);
  return r;
}

static int
start_forkserver(void)
{
  attach_afl_shm();

  /* Keep signature symbols live in binary */
  volatile const char *s1 = PERSIST_SIG;
  volatile const char *s2 = DEFER_SIG;
  (void)s1;
  (void)s2;

  uint32_t status = FS_OPT_ENABLED;
  if (g_fuzz_shm) status |= FS_OPT_SHDMEM_FUZZ;
  if (g_map_size != DEFAULT_MAP_SIZE) {
    status |= FS_OPT_MAPSIZE | FS_OPT_SET_MAPSIZE(g_map_size);
  }

  if (write_exact(FORKSRV_FD + 1, &status, 4) != 4) {
    /* Not running under afl-fuzz */
    return 0;
  }

  if (g_fuzz_shm) {
    uint32_t reply = 0;
    if (read_exact(FORKSRV_FD, &reply, 4) != 4 || reply != (FS_OPT_ENABLED | FS_OPT_SHDMEM_FUZZ)) {
      g_fuzz_shm = NULL;
    }
  }

  if (!g_ijon_state) {
    void *m = mmap(NULL, sizeof(*g_ijon_state), PROT_READ | PROT_WRITE,
                   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (m != MAP_FAILED) g_ijon_state = (struct fuzzkit_ijon_state *)m;
  }

  g_fsrv_active = 1;
  pid_t child_pid = -1;
  int child_stopped = 0;

  for (;;) {
    uint32_t was_killed = 0;
    if (read_exact(FORKSRV_FD, &was_killed, 4) != 4) _exit(1);

    if (child_stopped && was_killed) {
      child_stopped = 0;
      if (waitpid_retry(child_pid, NULL, 0) < 0) _exit(1);
    }

    if (!child_stopped) {
      child_pid = fork();
      if (child_pid < 0) _exit(1);
      if (child_pid == 0) {
        /* Child: close forkserver FDs and return to Ruby fuzz loop */
        close(FORKSRV_FD);
        close(FORKSRV_FD + 1);
        return 1;
      }
    } else {
      kill(child_pid, SIGCONT);
      child_stopped = 0;
    }

    if (write_exact(FORKSRV_FD + 1, &child_pid, 4) != 4) _exit(1);

    int wstatus = 0;
    if (waitpid_retry(child_pid, &wstatus, WUNTRACED) < 0) _exit(1);
    if (WIFSTOPPED(wstatus)) child_stopped = 1;

    if (write_exact(FORKSRV_FD + 1, &wstatus, 4) != 4) _exit(1);
  }
}

static VALUE
read_testcase_from_shm_or_stdin(void)
{
  if (g_fuzz_shm) {
    uint32_t len = 0;
    memcpy(&len, g_fuzz_shm, 4);
    if (len > MAX_FUZZ_INPUT) len = MAX_FUZZ_INPUT;
    VALUE str = rb_str_new((const char *)(g_fuzz_shm + 4), (long)len);
    rb_enc_associate_index(str, g_bin_encidx);
    return str;
  }

  /* Fallback: read stdin from offset 0 */
  lseek(STDIN_FILENO, 0, SEEK_SET);
  VALUE str = rb_str_buf_new(4096);
  char buf[4096];
  ssize_t n;
  while ((n = read(STDIN_FILENO, buf, sizeof(buf))) > 0) {
    if (RSTRING_LEN(str) + n > (long)MAX_FUZZ_INPUT) {
      n = (ssize_t)((long)MAX_FUZZ_INPUT - RSTRING_LEN(str));
      if (n <= 0) break;
    }
    rb_str_cat(str, buf, (long)n);
  }
  rb_enc_associate_index(str, g_bin_encidx);
  return str;
}

static VALUE
rb_afl_edge(VALUE self, VALUE v_id)
{
  (void)self;
  uint32_t idx = (g_edge_base + (uint32_t)NUM2ULONG(v_id)) % g_map_size;
  g_area_ptr[idx]++;
  return Qnil;
}

static VALUE
rb_afl_edge_xor(VALUE self, VALUE v_id)
{
  (void)self;
  uint32_t cur = (uint32_t)NUM2ULONG(v_id);
  uint32_t idx = (g_edge_base + (cur ^ g_prev_loc)) % g_map_size;
  g_area_ptr[idx]++;
  g_prev_loc = cur >> 1;
  return Qnil;
}

static VALUE
rb_afl_reset_prev(VALUE self)
{
  (void)self;
  g_prev_loc = 0;
  return Qnil;
}

static VALUE
rb_afl_set_edge_base(VALUE self, VALUE v_base)
{
  (void)self;
  g_edge_base = (uint32_t)NUM2ULONG(v_base);
  return Qnil;
}

static VALUE
rb_afl_cmp_str(VALUE self, VALUE v_id, VALUE v_a, VALUE v_b)
{
  (void)self;
  if (!RB_TYPE_P(v_a, T_STRING) || !RB_TYPE_P(v_b, T_STRING)) return Qnil;
  const uint8_t *a = (const uint8_t *)RSTRING_PTR(v_a);
  const uint8_t *b = (const uint8_t *)RSTRING_PTR(v_b);
  long la = RSTRING_LEN(v_a);
  long lb = RSTRING_LEN(v_b);
  uint32_t base = (uint32_t)NUM2ULONG(v_id);
  if (g_cmp_map && la > 0 && lb > 0) {
    cmplog_record_rtn((uint64_t)(g_edge_base + base) | 0x8000000000000000ULL,
                      a, (size_t)la, b, (size_t)lb, 0u);
  }
  long lim = la < lb ? la : lb;
  if (lim > 64) lim = 64;
  long matched = 0;
  while (matched < lim && a[matched] == b[matched]) matched++;
  if (matched > 0) {
    uint32_t idx = (g_edge_base + base + (uint32_t)matched) % g_map_size;
    g_area_ptr[idx]++;
  }
  return Qnil;
}

static VALUE
rb_afl_cmp_int(VALUE self, VALUE v_id, VALUE v_a, VALUE v_b)
{
  (void)self;
  if (!FIXNUM_P(v_a) || !FIXNUM_P(v_b)) return Qnil;
  uint64_t ua = (uint64_t)FIX2LONG(v_a);
  uint64_t ub = (uint64_t)FIX2LONG(v_b);
  uint32_t base = (uint32_t)NUM2ULONG(v_id);
  if (g_cmp_map && ua != ub) {
    cmplog_record_ins((uint64_t)(g_edge_base + base) | 0x4000000000000000ULL, 7u, ua, ub, 1u);
  }
  uint64_t diff = ua ^ ub;
  unsigned int lz = diff == 0 ? 64u : (unsigned int)__builtin_clzll(diff);
  uint32_t idx = (g_edge_base + base + (lz >> 2)) % g_map_size;
  g_area_ptr[idx]++;
  return Qnil;
}

static VALUE
rb_afl_ijon_max(VALUE self, VALUE v_id, VALUE v_val)
{
  (void)self;
  uint64_t id = (uint64_t)NUM2ULL(v_id);
  uint64_t val = (uint64_t)NUM2ULL(v_val);
  if (g_ijon_state) {
    uint32_t slot = (uint32_t)(cmplog_hash(id) % IJON_MAX_SLOTS);
    if (!g_ijon_state->seen[slot] || val > g_ijon_state->max_val[slot]) {
      g_ijon_state->seen[slot] = 1;
      g_ijon_state->max_val[slot] = val;
      g_ijon_state->step[slot]++;
    }
    if (val >= g_ijon_state->max_val[slot]) {
      uint32_t h = (uint32_t)cmplog_hash((id << 16) ^ (uint64_t)g_ijon_state->step[slot]);
      g_area_ptr[(g_edge_base + h) % g_map_size] = 1;
    }
    return Qnil;
  }
  unsigned int bucket = val == 0 ? 0u : (unsigned int)(64 - __builtin_clzll(val));
  uint32_t idx = (g_edge_base + (uint32_t)id + bucket) % g_map_size;
  g_area_ptr[idx] = 1;
  return Qnil;
}

static VALUE
rb_afl_ijon_set(VALUE self, VALUE v_id, VALUE v_val)
{
  (void)self;
  uint32_t h = (uint32_t)NUM2ULONG(v_id) ^ (uint32_t)(NUM2ULONG(v_val) * 2654435761u);
  g_area_ptr[(g_edge_base + h) % g_map_size] = 1;
  return Qnil;
}

static VALUE
rb_afl_active_p(VALUE self)
{
  (void)self;
  attach_afl_shm();
  return g_area_ptr != g_dummy_map ? Qtrue : Qfalse;
}

static VALUE
rb_afl_map_size(VALUE self)
{
  (void)self;
  attach_afl_shm();
  return ULONG2NUM(g_map_size);
}

static VALUE
rb_afl_abort_now(VALUE self)
{
  (void)self;
  raise(SIGABRT);
  _exit(134);
  return Qnil;
}

static VALUE
rb_fuzzkit_loop(VALUE self, VALUE v_max_iters)
{
  (void)self;
  rb_need_block();
  unsigned int max_iters = (unsigned int)NUM2ULONG(v_max_iters);
  if (max_iters == 0) max_iters = 1000;

  if (!start_forkserver()) {
    /* Standalone mode (not under afl-fuzz): run once on stdin */
    VALUE data = read_testcase_from_shm_or_stdin();
    rb_yield(data);
    return Qfalse;
  }

  const char *persist_env = getenv("AFL_PERSISTENT");
  int persistent = (persist_env && atoi(persist_env) != 0);
  if (!persistent) max_iters = 1;

  for (unsigned int i = 0; i < max_iters; i++) {
    if (i > 0) {
      raise(SIGSTOP);
    }
    g_area_ptr[0] = 1;
    g_prev_loc = 0;
    VALUE data = read_testcase_from_shm_or_stdin();
    rb_yield(data);
  }
  _exit(0);
  return Qtrue;
}

void
Init_fuzzkit(void)
{
  promote_self_rtld_global();
  g_bin_encidx = rb_ascii8bit_encindex();
  VALUE mFuzzKit = rb_define_module("FuzzKit");
  VALUE mNative  = rb_define_module_under(mFuzzKit, "Native");

  rb_define_module_function(mNative, "edge", rb_afl_edge, 1);
  rb_define_module_function(mNative, "edge_xor", rb_afl_edge_xor, 1);
  rb_define_module_function(mNative, "reset_prev", rb_afl_reset_prev, 0);
  rb_define_module_function(mNative, "set_edge_base", rb_afl_set_edge_base, 1);
  rb_define_module_function(mNative, "cmp_str", rb_afl_cmp_str, 3);
  rb_define_module_function(mNative, "cmp_int", rb_afl_cmp_int, 3);
  rb_define_module_function(mNative, "ijon_max", rb_afl_ijon_max, 2);
  rb_define_module_function(mNative, "ijon_set", rb_afl_ijon_set, 2);
  rb_define_module_function(mNative, "active?", rb_afl_active_p, 0);
  rb_define_module_function(mNative, "map_size", rb_afl_map_size, 0);
  rb_define_module_function(mNative, "abort!", rb_afl_abort_now, 0);
  rb_define_module_function(mNative, "fuzz_loop", rb_fuzzkit_loop, 1);
}
