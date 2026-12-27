/*
 * Compact Bytecode-to-Tar Generator Plugin (`libtar_gen.so`)
 * for fuzzkit-libafl.
 *
 * Implements the shared `gen_render` C ABI loaded via `dlopen` by
 * `BytecodePluginMutator` in `engine/libafl/src/plugins.rs`:
 *
 *   size_t gen_render(const uint8_t *bc, size_t bc_len,
 *                     uint8_t *out, size_t max_out);
 *
 * Direct C port of `harnesses/rubygems_tar_gen/harness.rb` (`generate_tar`) +
 * `harnesses/rubygems_tar_gen/bridge_exporter.rb` 2-byte header framing:
 * synthesizes valid multi-entry ustar tar archives with accurate octal
 * checksums, PAX `x`/`g`, GNU `LongLink` `L`/`K`, USTAR `prefix`, symlinks,
 * hardlinks, and multi-hop symlink chains (zero external dependencies).
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define MAX_OPS 14
#define MAX_TAR_BYTES 7168
#define MAX_SEEN 32
#define SEEN_STR_CAP 128

typedef struct {
    uint8_t *buf;
    size_t len;
    size_t cap;
} out_buf_t;

static inline void buf_putc(out_buf_t *o, uint8_t c) {
    if (o->len < o->cap) o->buf[o->len++] = c;
}

static inline void buf_putn(out_buf_t *o, const uint8_t *s, size_t n) {
    if (o->len >= o->cap || n == 0) return;
    size_t avail = o->cap - o->len;
    if (n > avail) n = avail;
    memcpy(o->buf + o->len, s, n);
    o->len += n;
}

static inline void buf_put_zeros(out_buf_t *o, size_t n) {
    if (o->len >= o->cap || n == 0) return;
    size_t avail = o->cap - o->len;
    if (n > avail) n = avail;
    memset(o->buf + o->len, 0, n);
    o->len += n;
}

typedef struct {
    const uint8_t *data;
    size_t len;
} slice_t;

#define SLICE_LIT(s) { (const uint8_t *)(s), sizeof(s) - 1 }

static const slice_t PATH_VOCAB[] = {
    SLICE_LIT("a"), SLICE_LIT("b"), SLICE_LIT("c"), SLICE_LIT("sub"),
    SLICE_LIT("sub/a"), SLICE_LIT("sub/b"), SLICE_LIT("a/b/c"),
    SLICE_LIT("lib/foo.rb"), SLICE_LIT("./a"), SLICE_LIT("./sub/a"),
    SLICE_LIT("a//b"), SLICE_LIT("a/./b"), SLICE_LIT("a/../b"),
    SLICE_LIT("../CANARY"), SLICE_LIT("../../CANARY"), SLICE_LIT("sub/../../CANARY"),
    SLICE_LIT("sub/../.."), SLICE_LIT("/tmp/escaped"), SLICE_LIT("//tmp/escaped"),
    SLICE_LIT("CANARY"), SLICE_LIT("a/.."), SLICE_LIT("."), SLICE_LIT(".."),
    SLICE_LIT("a/"), SLICE_LIT("sub/"), SLICE_LIT("a\x00b"),
    SLICE_LIT("a\\..\\CANARY"), SLICE_LIT("d1/d2/s"), SLICE_LIT("d1/d2"),
    SLICE_LIT("d1")
};
#define NUM_PATHS (sizeof(PATH_VOCAB) / sizeof(PATH_VOCAB[0]))

static const slice_t LINK_TARGETS[] = {
    SLICE_LIT("a"), SLICE_LIT("b"), SLICE_LIT("sub"), SLICE_LIT("sub/a"),
    SLICE_LIT("."), SLICE_LIT(".."), SLICE_LIT("../.."), SLICE_LIT("../CANARY"),
    SLICE_LIT("../../CANARY"), SLICE_LIT("../../../CANARY"), SLICE_LIT("sub/.."),
    SLICE_LIT("sub/../.."), SLICE_LIT("sub/../../CANARY"), SLICE_LIT("./sub"),
    SLICE_LIT("./../CANARY"), SLICE_LIT("/tmp"), SLICE_LIT("/etc/passwd"),
    SLICE_LIT("//tmp"), SLICE_LIT("d1"), SLICE_LIT("d1/d2"), SLICE_LIT("d1/.."),
    SLICE_LIT("a/b"), SLICE_LIT("a/../../CANARY"), SLICE_LIT("CANARY"),
    SLICE_LIT("nonexistent"), SLICE_LIT("a/..//..//CANARY")
};
#define NUM_LINKS (sizeof(LINK_TARGETS) / sizeof(LINK_TARGETS[0]))

static const slice_t PREFIX_VOCAB[] = {
    SLICE_LIT(""), SLICE_LIT("sub"), SLICE_LIT("a/b"), SLICE_LIT("."),
    SLICE_LIT(".."), SLICE_LIT("../.."), SLICE_LIT("a/.."), SLICE_LIT("/tmp"),
    SLICE_LIT("sub/"), SLICE_LIT("./sub"), SLICE_LIT("d1/d2"), SLICE_LIT("a//b")
};
#define NUM_PREFIXES (sizeof(PREFIX_VOCAB) / sizeof(PREFIX_VOCAB[0]))

static const unsigned MODES[] = {
    0644, 0755, 0777, 0600, 0444, 0000, 04755, 02755, 01777
};
#define NUM_MODES (sizeof(MODES) / sizeof(MODES[0]))

static const char *const SEPS[] = { "/", "//", "/./", "/../", "\\", "/..//" };
#define NUM_SEPS (sizeof(SEPS) / sizeof(SEPS[0]))

static const uint8_t WEIRD_TYPEFLAGS[] = {
    '0', '\0', '1', '2', '3', '4', '5', '6', '7', 'g', 'x', 'L', 'K', 'A'
};
#define NUM_WEIRD_TF (sizeof(WEIRD_TYPEFLAGS) / sizeof(WEIRD_TYPEFLAGS[0]))

static void write_tar_entry(out_buf_t *o,
                            const uint8_t *name, size_t name_len,
                            uint8_t typeflag, unsigned mode,
                            const uint8_t *data, size_t data_len,
                            const uint8_t *linkname, size_t link_len,
                            const uint8_t *prefix, size_t prefix_len) {
    uint8_t hdr[512];
    memset(hdr, 0, sizeof(hdr));

    if (name && name_len > 0) {
        size_t n = name_len > 100 ? 100 : name_len;
        memcpy(hdr + 0, name, n);
    }

    char tmp[16];
    snprintf(tmp, sizeof(tmp), "%07o", mode & 07777U);
    memcpy(hdr + 100, tmp, 7);
    memcpy(hdr + 108, "0000000", 7);
    memcpy(hdr + 116, "0000000", 7);

    snprintf(tmp, sizeof(tmp), "%011zo", data_len);
    memcpy(hdr + 124, tmp, 11);
    memcpy(hdr + 136, "00000000000", 11);
    memset(hdr + 148, ' ', 8);
    hdr[156] = typeflag;

    if (linkname && link_len > 0) {
        size_t n = link_len > 100 ? 100 : link_len;
        memcpy(hdr + 157, linkname, n);
    }

    memcpy(hdr + 257, "ustar", 5);
    hdr[262] = '\0';
    hdr[263] = '0';
    hdr[264] = '0';
    memcpy(hdr + 265, "root", 4);
    memcpy(hdr + 297, "root", 4);
    memcpy(hdr + 329, "0000000", 7);
    memcpy(hdr + 337, "0000000", 7);

    if (prefix && prefix_len > 0) {
        size_t n = prefix_len > 155 ? 155 : prefix_len;
        memcpy(hdr + 345, prefix, n);
    }

    unsigned sum = 0;
    for (size_t i = 0; i < 512; i++) {
        sum += hdr[i];
    }
    snprintf(tmp, sizeof(tmp), "%06o", sum);
    memcpy(hdr + 148, tmp, 6);
    hdr[154] = '\0';
    hdr[155] = ' ';

    buf_putn(o, hdr, 512);
    if (data && data_len > 0) {
        buf_putn(o, data, data_len);
        size_t rem = data_len % 512;
        if (rem != 0) {
            buf_put_zeros(o, 512 - rem);
        }
    }
}

static size_t num_digits(size_t v) {
    size_t d = 1;
    while (v >= 10) {
        v /= 10;
        d++;
    }
    return d;
}

static void append_pax_record(out_buf_t *o, const char *key,
                              const uint8_t *val, size_t val_len) {
    size_t klen = strlen(key);
    /* rest = " " + key + "=" + val + "\n" */
    size_t rest_len = 1 + klen + 1 + val_len + 1;
    size_t total = rest_len + 1;
    while (rest_len + num_digits(total) != total) {
        total = rest_len + num_digits(total);
    }
    char len_str[32];
    int n = snprintf(len_str, sizeof(len_str), "%zu ", total);
    if (n > 0) buf_putn(o, (const uint8_t *)len_str, (size_t)n);
    buf_putn(o, (const uint8_t *)key, klen);
    buf_putc(o, '=');
    buf_putn(o, val, val_len);
    buf_putc(o, '\n');
}

typedef struct {
    uint8_t data[SEEN_STR_CAP];
    size_t len;
} seen_entry_t;

static void add_seen(seen_entry_t *seen, size_t *seen_count,
                     const uint8_t *s, size_t len) {
    if (*seen_count >= MAX_SEEN) return;
    if (len > SEEN_STR_CAP) len = SEEN_STR_CAP;
    memcpy(seen[*seen_count].data, s, len);
    seen[*seen_count].len = len;
    (*seen_count)++;
}

size_t gen_render(const uint8_t *bc, size_t bc_len, uint8_t *out, size_t max_out) {
    if (!out || max_out == 0) return 0;

    size_t cap = max_out < (2 + MAX_TAR_BYTES) ? max_out : (2 + MAX_TAR_BYTES);
    out_buf_t o = { out, 0, cap };

    if (!bc || bc_len < 3) {
        buf_putc(&o, 0x03);
        buf_putc(&o, 0x00);
        write_tar_entry(&o, (const uint8_t *)"a", 1, '0', 0644,
                        (const uint8_t *)"PWN\n", 4, NULL, 0, NULL, 0);
        buf_put_zeros(&o, 1024);
        return o.len;
    }

    uint8_t run_flags = bc[0];
    /* Prepend 2-byte harnesses/rubygems_tar/harness.rb header matching bridge_exporter.rb */
    buf_putc(&o, (uint8_t)(3U | (run_flags & 0x04U)));
    buf_putc(&o, (uint8_t)(run_flags & 0x03U));

    seen_entry_t seen[MAX_SEEN];
    size_t seen_count = 0;

    size_t pos = 2;
    unsigned ops = 0;
    size_t tar_start = o.len;
    size_t body_limit = (cap > tar_start + 1536) ? (cap - 1536) : cap;

    while (pos + 2 < bc_len && ops < MAX_OPS && o.len < body_limit) {
        uint8_t op = bc[pos] & 0x0F;
        uint8_t a = bc[pos + 1];
        uint8_t b = bc[pos + 2];
        pos += 3;
        ops++;

        const slice_t *name = &PATH_VOCAB[a % NUM_PATHS];
        const slice_t *link = &LINK_TARGETS[b % NUM_LINKS];
        unsigned mode = MODES[(a ^ b) % NUM_MODES];

        uint8_t chunk_storage[2560];
        out_buf_t ch = { chunk_storage, 0, sizeof(chunk_storage) };

        switch (op) {
        case 0: /* Regular file */
            add_seen(seen, &seen_count, name->data, name->len);
            if ((b & 1) == 0) {
                write_tar_entry(&ch, name->data, name->len, '0', mode,
                                (const uint8_t *)"PWN\n", 4, NULL, 0, NULL, 0);
            } else {
                write_tar_entry(&ch, name->data, name->len, '0', mode,
                                NULL, 0, NULL, 0, NULL, 0);
            }
            break;
        case 1: /* Directory */
            add_seen(seen, &seen_count, name->data, name->len);
            write_tar_entry(&ch, name->data, name->len, '5', mode,
                            NULL, 0, NULL, 0, NULL, 0);
            break;
        case 2: /* Symlink */
            add_seen(seen, &seen_count, name->data, name->len);
            write_tar_entry(&ch, name->data, name->len, '2', mode,
                            NULL, 0, link->data, link->len, NULL, 0);
            break;
        case 3: /* Hardlink */
            add_seen(seen, &seen_count, name->data, name->len);
            write_tar_entry(&ch, name->data, name->len, '1', mode,
                            NULL, 0, link->data, link->len, NULL, 0);
            break;
        case 4: { /* USTAR prefix + name split */
            const slice_t *pfx = &PREFIX_VOCAB[b % NUM_PREFIXES];
            if (pfx->len == 0) {
                add_seen(seen, &seen_count, name->data, name->len);
            } else {
                uint8_t comb[SEEN_STR_CAP];
                out_buf_t cb = { comb, 0, sizeof(comb) };
                buf_putn(&cb, pfx->data, pfx->len);
                buf_putc(&cb, '/');
                buf_putn(&cb, name->data, name->len);
                add_seen(seen, &seen_count, cb.buf, cb.len);
            }
            write_tar_entry(&ch, name->data, name->len,
                            (a & 0x80) == 0 ? '0' : '2', mode,
                            (const uint8_t *)"P\n", 2,
                            link->data, link->len, pfx->data, pfx->len);
            break;
        }
        case 5: { /* GNU LongLink ('L') */
            uint8_t long_path[256];
            out_buf_t lp = { long_path, 0, sizeof(long_path) };
            buf_putn(&lp, name->data, name->len);
            if ((b & 1) == 0) {
                buf_putc(&lp, '/');
                for (int i = 0; i < 110; i++) buf_putc(&lp, 'x');
                buf_putc(&lp, '/');
                buf_putn(&lp, link->data, link->len);
            } else {
                buf_putc(&lp, '\0');
            }
            buf_putc(&lp, '\0');
            add_seen(seen, &seen_count, name->data, name->len);
            write_tar_entry(&ch, (const uint8_t *)"././@LongLink", 13, 'L', 0644,
                            lp.buf, lp.len, NULL, 0, NULL, 0);
            write_tar_entry(&ch, (const uint8_t *)"short", 5,
                            (b & 2) == 0 ? '0' : '2', mode,
                            (const uint8_t *)"L\n", 2, link->data, link->len, NULL, 0);
            break;
        }
        case 6: { /* GNU LongLink ('K') */
            uint8_t lbuf[128];
            out_buf_t lb = { lbuf, 0, sizeof(lbuf) };
            buf_putn(&lb, link->data, link->len);
            buf_putc(&lb, '\0');
            add_seen(seen, &seen_count, name->data, name->len);
            write_tar_entry(&ch, (const uint8_t *)"././@LongLink", 13, 'K', 0644,
                            lb.buf, lb.len, NULL, 0, NULL, 0);
            write_tar_entry(&ch, name->data, name->len, '2', mode,
                            NULL, 0, (const uint8_t *)"short", 5, NULL, 0);
            break;
        }
        case 7: { /* PAX extended header ('x') */
            uint8_t pax_buf[512];
            out_buf_t pb = { pax_buf, 0, sizeof(pax_buf) };
            if ((b & 1) == 0) append_pax_record(&pb, "path", name->data, name->len);
            if ((b & 2) == 0) append_pax_record(&pb, "linkpath", link->data, link->len);
            if ((b & 4) != 0) append_pax_record(&pb, "path", link->data, link->len);
            if ((b & 8) != 0) append_pax_record(&pb, "SCHILY.xattr.user.k", (const uint8_t *)"v", 1);
            add_seen(seen, &seen_count, name->data, name->len);
            char pax_name[32];
            int pn = snprintf(pax_name, sizeof(pax_name), "PaxHeaders/%u", ops);
            write_tar_entry(&ch, (const uint8_t *)pax_name, pn > 0 ? (size_t)pn : 10,
                            'x', 0644, pb.buf, pb.len, NULL, 0, NULL, 0);
            write_tar_entry(&ch, (const uint8_t *)"pax_fallback", 12,
                            (b & 2) == 0 ? '2' : '0', mode,
                            (const uint8_t *)"X\n", 2,
                            (const uint8_t *)"fallback", 8, NULL, 0);
            break;
        }
        case 8: { /* PAX global header ('g') */
            uint8_t pax_buf[512];
            out_buf_t pb = { pax_buf, 0, sizeof(pax_buf) };
            append_pax_record(&pb, "path", name->data, name->len);
            append_pax_record(&pb, "linkpath", link->data, link->len);
            char pax_name[32];
            int pn = snprintf(pax_name, sizeof(pax_name), "GlobalPax/%u", ops);
            write_tar_entry(&ch, (const uint8_t *)pax_name, pn > 0 ? (size_t)pn : 9,
                            'g', 0644, pb.buf, pb.len, NULL, 0, NULL, 0);
            break;
        }
        case 9: { /* Multi-hop symlink chain */
            const uint8_t *base_ptr = (const uint8_t *)"d1";
            size_t base_len = 2;
            if (seen_count > 0) {
                const seen_entry_t *se = &seen[a % seen_count];
                base_ptr = se->data;
                base_len = se->len;
            }
            uint8_t hop_buf[SEEN_STR_CAP];
            out_buf_t hb = { hop_buf, 0, sizeof(hop_buf) };
            buf_putn(&hb, base_ptr, base_len);
            char sfx[16];
            int sn = snprintf(sfx, sizeof(sfx), "/s%u", ops);
            if (sn > 0) buf_putn(&hb, (const uint8_t *)sfx, (size_t)sn);
            add_seen(seen, &seen_count, hb.buf, hb.len);

            write_tar_entry(&ch, base_ptr, base_len,
                            (b & 1) == 0 ? '5' : '2', 0755,
                            NULL, 0, link->data, link->len, NULL, 0);
            write_tar_entry(&ch, hb.buf, hb.len,
                            (b & 2) == 0 ? '2' : '0', 0644,
                            (const uint8_t *)"H\n", 2, link->data, link->len, NULL, 0);
            break;
        }
        case 10: { /* Duplicate-name entry */
            const uint8_t *dup_ptr = name->data;
            size_t dup_len = name->len;
            if (seen_count > 0) {
                const seen_entry_t *se = &seen[a % seen_count];
                dup_ptr = se->data;
                dup_len = se->len;
            }
            static const uint8_t dup_tfs[4] = { '0', '2', '5', '1' };
            uint8_t tf = dup_tfs[b & 3];
            write_tar_entry(&ch, dup_ptr, dup_len, tf, mode,
                            tf == '0' ? (const uint8_t *)"DUP\n" : NULL,
                            tf == '0' ? 4 : 0, link->data, link->len, NULL, 0);
            break;
        }
        case 11: { /* Joined path segments */
            const slice_t *seg2 = &PATH_VOCAB[b % NUM_PATHS];
            const char *sep = SEPS[(a + b) % NUM_SEPS];
            uint8_t joined[SEEN_STR_CAP];
            out_buf_t jb = { joined, 0, sizeof(joined) };
            buf_putn(&jb, name->data, name->len);
            buf_putn(&jb, (const uint8_t *)sep, strlen(sep));
            buf_putn(&jb, seg2->data, seg2->len);
            add_seen(seen, &seen_count, jb.buf, jb.len);
            write_tar_entry(&ch, jb.buf, jb.len,
                            (a & 1) == 0 ? '0' : '2', mode,
                            (const uint8_t *)"J\n", 2, link->data, link->len, NULL, 0);
            break;
        }
        default: { /* Weird typeflag */
            uint8_t tf = WEIRD_TYPEFLAGS[b % NUM_WEIRD_TF];
            write_tar_entry(&ch, name->data, name->len, tf, mode,
                            tf == '0' ? (const uint8_t *)"W\n" : NULL,
                            tf == '0' ? 2 : 0, link->data, link->len, NULL, 0);
            break;
        }
        }

        if (o.len + ch.len > cap - (cap > 1024 ? 1024 : 0)) break;
        buf_putn(&o, ch.buf, ch.len);
    }

    if ((run_flags & 0x08) == 0) {
        buf_put_zeros(&o, 1024);
    }
    return o.len;
}
