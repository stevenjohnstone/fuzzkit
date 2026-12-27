/*
 * Standalone C smoke/unit test driver for `libprismmutator.so`.
 *
 * Loads `libprismmutator.so` via dlopen and exercises AFL++'s custom mutator
 * ABI (`afl_custom_init`, `afl_custom_fuzz`, `afl_custom_deinit`) across
 * standard Ruby inputs, syntax-error inputs, empty inputs, and fixed-header
 * mode (`PRISM_MUTATOR_HEADER_BYTES=4`).
 */

#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef void *(*init_fn_t)(void *afl, unsigned int seed);
typedef size_t (*fuzz_fn_t)(void *data, uint8_t *buf, size_t buf_size,
                            uint8_t **out_buf, uint8_t *add_buf,
                            size_t add_buf_size, size_t max_size);
typedef void (*deinit_fn_t)(void *data);
typedef const char *(*describe_fn_t)(void *data, size_t max_description_len);
typedef uint8_t (*queue_get_fn_t)(void *data, const uint8_t *filename);
typedef uint8_t (*queue_new_fn_t)(void *data, const uint8_t *filename_new, const uint8_t *filename_orig);

static int
run_suite(init_fn_t fn_init, fuzz_fn_t fn_fuzz, deinit_fn_t fn_deinit,
          const char *label, size_t header_bytes)
{
  void *state = fn_init(NULL, 0x12345678u);
  if (!state) {
    fprintf(stderr, "[%s] afl_custom_init returned NULL\n", label);
    return 1;
  }

  const char *seeds[] = {
    "def foo(x); x + 1; end\n",
    "class C; def bar(&b); [1, 2, 3].map { |n| n * 2 }; end; end\n",
    "case x; in [a, *b] if a > 0; a; else; nil; end\n",
    "def broken(x; end\n",
    ""
  };
  const char *donor = "1.times { |i| puts \"hi #{i}\" }\n";
  size_t nseeds = sizeof(seeds) / sizeof(seeds[0]);
  size_t produced = 0;

  for (size_t s = 0; s < nseeds; s++) {
    size_t slen = strlen(seeds[s]);
    size_t in_len = header_bytes + slen;
    uint8_t *in_buf = (uint8_t *)malloc(in_len + 1);
    if (!in_buf) return 1;
    for (size_t h = 0; h < header_bytes; h++) in_buf[h] = (uint8_t)(0xA0 + h);
    memcpy(in_buf + header_bytes, seeds[s], slen);

    for (int iter = 0; iter < 40; iter++) {
      uint8_t *out_buf = NULL;
      size_t max_size = 4096;
      size_t out_len = fn_fuzz(state, in_buf, in_len, &out_buf,
                               (uint8_t *)donor, strlen(donor), max_size);
      if (out_len > max_size) {
        fprintf(stderr, "[%s] out_len (%zu) > max_size (%zu)\n", label, out_len, max_size);
        free(in_buf);
        fn_deinit(state);
        return 1;
      }
      if (out_len > 0 && !out_buf) {
        fprintf(stderr, "[%s] out_len=%zu but out_buf=NULL\n", label, out_len);
        free(in_buf);
        fn_deinit(state);
        return 1;
      }
      if (header_bytes > 0 && out_len < header_bytes) {
        fprintf(stderr, "[%s] header truncated: out_len=%zu < %zu\n", label, out_len, header_bytes);
        free(in_buf);
        fn_deinit(state);
        return 1;
      }
      produced++;
    }
    free(in_buf);
  }

  fn_deinit(state);
  printf("[%s] OK (%zu mutations verified)\n", label, produced);
  return 0;
}

int
main(int argc, char **argv)
{
  const char *so_path = argc > 1 ? argv[1] : "./build/libprismmutator.so";
  void *handle = dlopen(so_path, RTLD_NOW);
  if (!handle) {
    fprintf(stderr, "dlopen(%s) failed: %s\n", so_path, dlerror());
    return 1;
  }

  init_fn_t fn_init = (init_fn_t)dlsym(handle, "afl_custom_init");
  fuzz_fn_t fn_fuzz = (fuzz_fn_t)dlsym(handle, "afl_custom_fuzz");
  deinit_fn_t fn_deinit = (deinit_fn_t)dlsym(handle, "afl_custom_deinit");
  describe_fn_t fn_describe = (describe_fn_t)dlsym(handle, "afl_custom_describe");
  queue_get_fn_t fn_qget = (queue_get_fn_t)dlsym(handle, "afl_custom_queue_get");
  queue_new_fn_t fn_qnew = (queue_new_fn_t)dlsym(handle, "afl_custom_queue_new_entry");
  if (!fn_init || !fn_fuzz || !fn_deinit || !fn_describe || !fn_qget || !fn_qnew) {
    fprintf(stderr, "Missing AFL++ custom mutator symbols in %s\n", so_path);
    dlclose(handle);
    return 1;
  }

  unsetenv("PRISM_MUTATOR_HEADER_BYTES");
  if (run_suite(fn_init, fn_fuzz, fn_deinit, "raw_ruby", 0) != 0) {
    dlclose(handle);
    return 1;
  }

  setenv("PRISM_MUTATOR_HEADER_BYTES", "4", 1);
  if (run_suite(fn_init, fn_fuzz, fn_deinit, "header_4b", 4) != 0) {
    dlclose(handle);
    return 1;
  }

  /* Verify bandit modes + afl_custom_describe + afl_custom_queue_get + afl_custom_queue_new_entry */
  const char *bandit_modes[] = { "ucb1", "thompson", "exp3" };
  for (size_t i = 0; i < 3; i++) {
    setenv("PRISM_MUTATOR_BANDIT", bandit_modes[i], 1);
    setenv("PRISM_MUTATOR_HEADER_BYTES", "0", 1);
    void *st = fn_init(NULL, 0xCAFE0000u + (unsigned)i);
    if (!st) {
      fprintf(stderr, "[bandit:%s] init failed\n", bandit_modes[i]);
      dlclose(handle);
      return 1;
    }
    if (fn_qget(st, (const uint8_t *)"id:000001,op:pm_a4_n45_i1,+cov") != 1) {
      fprintf(stderr, "[bandit:%s] afl_custom_queue_get returned != 1\n", bandit_modes[i]);
      fn_deinit(st);
      dlclose(handle);
      return 1;
    }
    const char *seed = "def foo(x); x + 1; end\n";
    const char *donor = "class A; def bar; [1, 2]; end; end\n";
    uint8_t *out_buf = NULL;
    size_t out_len = fn_fuzz(st, (uint8_t *)seed, strlen(seed), &out_buf,
                             (uint8_t *)donor, strlen(donor), 4096);
    const char *desc = fn_describe(st, 32);
    if (!desc || strncmp(desc, "pm", 2) != 0) {
      fprintf(stderr, "[bandit:%s] unexpected describe=%s\n", bandit_modes[i], desc ? desc : "(null)");
      fn_deinit(st);
      dlclose(handle);
      return 1;
    }
    char tmp_path[128];
    snprintf(tmp_path, sizeof(tmp_path), "/tmp/test_pm_bandit_%s.rb", bandit_modes[i]);
    FILE *fp = fopen(tmp_path, "wb");
    if (fp && out_buf && out_len > 0) {
      fwrite(out_buf, 1, out_len, fp);
      fclose(fp);
      fn_qnew(st, (const uint8_t *)tmp_path, (const uint8_t *)"orig");
      remove(tmp_path);
    } else if (fp) {
      fclose(fp);
    }
    fn_deinit(st);
    printf("[bandit:%s] OK (describe=%s)\n", bandit_modes[i], desc);
  }
  unsetenv("PRISM_MUTATOR_BANDIT");

  /* Verify PRISM_MUTATOR_RBS=1 synthesizes and mutates RBS inline comments */
  setenv("PRISM_MUTATOR_HEADER_BYTES", "0", 1);
  setenv("PRISM_MUTATOR_PROFILE", "semantic", 1);
  setenv("PRISM_MUTATOR_VALIDATE_PARSE", "4", 1);
  setenv("PRISM_MUTATOR_RBS", "1", 1);
  {
    void *st = fn_init(NULL, 0x52425331u);
    if (!st) {
      fprintf(stderr, "[rbs] init failed\n");
      dlclose(handle);
      return 1;
    }
    const char *rbs_seeds[] = {
      "class C\n  def initialize(x)\n    @x = x\n  end\n  def add(a, b = 1)\n    a + b\n  end\nend\n",
      "#: (Integer) -> Integer\ndef f(x)\n  x + 1\nend\n",
      "1 + 2\n"
    };
    size_t rbs_hits = 0;
    for (size_t s = 0; s < 3; s++) {
      for (int it = 0; it < 40; it++) {
        uint8_t *out_buf = NULL;
        size_t out_len = fn_fuzz(st, (uint8_t *)rbs_seeds[s], strlen(rbs_seeds[s]),
                                 &out_buf, NULL, 0, 4096);
        if (out_len > 4096 || (out_len > 0 && !out_buf)) {
          fprintf(stderr, "[rbs] invalid output len=%zu\n", out_len);
          fn_deinit(st);
          dlclose(handle);
          return 1;
        }
        if (out_buf && out_len >= 2) {
          for (size_t k = 0; k + 2 <= out_len; k++) {
            if (out_buf[k] == '#' && (out_buf[k + 1] == ':' || out_buf[k + 1] == ' ')) {
              if ((out_buf[k + 1] == ':') ||
                  (k + 8 <= out_len && memcmp(out_buf + k, "# @final", 8) == 0) ||
                  (k + 9 <= out_len && memcmp(out_buf + k, "# @frozen", 9) == 0)) {
                rbs_hits++;
                break;
              }
            }
          }
        }
      }
    }
    fn_deinit(st);
    if (rbs_hits == 0) {
      fprintf(stderr, "[rbs] expected RBS annotations to be emitted\n");
      dlclose(handle);
      return 1;
    }
    printf("[rbs] OK (%zu/120 mutations contained RBS annotations)\n", rbs_hits);
  }
  unsetenv("PRISM_MUTATOR_RBS");
  unsetenv("PRISM_MUTATOR_PROFILE");
  unsetenv("PRISM_MUTATOR_VALIDATE_PARSE");

  /* Verify PRISM_MUTATOR_GADGETS=all emits all stdlib/core coverage packs with valid syntax */
  setenv("PRISM_MUTATOR_HEADER_BYTES", "0", 1);
  setenv("PRISM_MUTATOR_PROFILE", "semantic", 1);
  setenv("PRISM_MUTATOR_VALIDATE_PARSE", "4", 1);
  setenv("PRISM_MUTATOR_GADGETS", "all", 1);
  {
    void *st = fn_init(NULL, 0x47414447u);
    if (!st) {
      fprintf(stderr, "[gadgets] init failed\n");
      dlclose(handle);
      return 1;
    }
    const char *gseed = "x = 1 + 2\n";
    const char *needles[] = {
      "Time.", "IO::Buffer", "ObjectSpace.", "Encoding::Converter", "Ractor", "StringScanner", "Zlib"
    };
    size_t counts[7] = {0};
    for (int it = 0; it < 400; it++) {
      uint8_t *out_buf = NULL;
      size_t out_len = fn_fuzz(st, (uint8_t *)gseed, strlen(gseed), &out_buf, NULL, 0, 4096);
      if (out_len > 4096 || (out_len > 0 && !out_buf)) {
        fprintf(stderr, "[gadgets] invalid output len=%zu\n", out_len);
        fn_deinit(st);
        dlclose(handle);
        return 1;
      }
      if (out_buf && out_len > 0) {
        char *tmp = (char *)malloc(out_len + 1);
        memcpy(tmp, out_buf, out_len);
        tmp[out_len] = '\0';
        for (size_t k = 0; k < 7; k++) {
          if (strstr(tmp, needles[k]) != NULL) counts[k]++;
        }
        free(tmp);
      }
    }
    fn_deinit(st);
    for (size_t k = 0; k < 7; k++) {
      if (counts[k] == 0) {
        fprintf(stderr, "[gadgets] expected pack '%s' to be emitted\n", needles[k]);
        dlclose(handle);
        return 1;
      }
    }
    printf("[gadgets] OK (time=%zu iobuf=%zu objspace=%zu trans=%zu ractor=%zu strscan=%zu zlib=%zu)\n",
           counts[0], counts[1], counts[2], counts[3], counts[4], counts[5], counts[6]);
  }
  unsetenv("PRISM_MUTATOR_GADGETS");
  unsetenv("PRISM_MUTATOR_PROFILE");
  unsetenv("PRISM_MUTATOR_VALIDATE_PARSE");

  /* Verify structured metadata ABI (pm_mut_get_last_meta / pm_mut_set_focus / pm_mut_reward) */
  {
    typedef struct {
      uint8_t valid;
      uint8_t has_node_type;
      uint8_t arm;
      uint8_t _pad;
      uint16_t node_type;
      uint16_t _pad2;
      uint32_t node_idx;
    } pm_meta_t;
    void (*fn_get_meta)(void *, pm_meta_t *) = (void (*)(void *, pm_meta_t *))dlsym(handle, "pm_mut_get_last_meta");
    void (*fn_set_focus)(void *, const pm_meta_t *) = (void (*)(void *, const pm_meta_t *))dlsym(handle, "pm_mut_set_focus");
    void (*fn_reward)(void *, const pm_meta_t *) = (void (*)(void *, const pm_meta_t *))dlsym(handle, "pm_mut_reward");
    if (!fn_get_meta || !fn_set_focus || !fn_reward) {
      fprintf(stderr, "[meta_abi] missing structured metadata symbols\n");
      dlclose(handle);
      return 1;
    }
    void *st = fn_init(NULL, 0x1337u);
    const char *mseed = "def foo(x); x + 1; end\n";
    uint8_t *out_buf = NULL;
    size_t saw_valid = 0;
    for (int it = 0; it < 20; it++) {
      fn_fuzz(st, (uint8_t *)mseed, strlen(mseed), &out_buf, NULL, 0, 4096);
      pm_meta_t meta;
      fn_get_meta(st, &meta);
      if (meta.valid) {
        saw_valid++;
        fn_set_focus(st, &meta);
        fn_reward(st, &meta);
      }
    }
    fn_deinit(st);
    if (saw_valid == 0) {
      fprintf(stderr, "[meta_abi] never saw valid pm_meta_t\n");
      dlclose(handle);
      return 1;
    }
    printf("[meta_abi] OK (valid=%zu/20)\n", saw_valid);
  }

  dlclose(handle);
  return 0;
}
