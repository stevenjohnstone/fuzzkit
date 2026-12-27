/*
 * Compact Bytecode-to-ZIP Generator Plugin (`libzip_gen.so`)
 * for fuzzkit-libafl.
 *
 * Implements the shared `gen_render` C ABI loaded via `dlopen` by
 * `BytecodePluginMutator` in `engine/libafl/src/plugins.rs`:
 *
 *   size_t gen_render(const uint8_t *bc, size_t bc_len,
 *                     uint8_t *out, size_t max_out);
 *
 * Direct C port of `harnesses/rubyzip_gen/zip_gen.rb`: decodes compact
 * bytecode into length- and CRC32-accurate ZIP archives (0..5 entries)
 * with inline IEEE CRC32 and precomputed raw-deflate streams (zero external
 * library dependencies).
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define MAX_ENTRIES 5
#define MAX_OUT_BYTES 3800

typedef struct {
    uint8_t *buf;
    size_t len;
    size_t cap;
} out_buf_t;

static inline void buf_putc(out_buf_t *o, uint8_t c) {
    if (o->len < o->cap) {
        o->buf[o->len++] = c;
    }
}

static inline void buf_putn(out_buf_t *o, const uint8_t *s, size_t n) {
    if (o->len >= o->cap || n == 0) return;
    size_t avail = o->cap - o->len;
    if (n > avail) n = avail;
    memcpy(o->buf + o->len, s, n);
    o->len += n;
}

static inline void buf_put_rep(out_buf_t *o, uint8_t c, size_t n) {
    if (o->len >= o->cap || n == 0) return;
    size_t avail = o->cap - o->len;
    if (n > avail) n = avail;
    memset(o->buf + o->len, c, n);
    o->len += n;
}

static inline void buf_put_le16(out_buf_t *o, uint16_t v) {
    uint8_t tmp[2] = { (uint8_t)(v & 0xFF), (uint8_t)(v >> 8) };
    buf_putn(o, tmp, 2);
}

static inline void buf_put_le32(out_buf_t *o, uint32_t v) {
    uint8_t tmp[4] = {
        (uint8_t)(v & 0xFF),         (uint8_t)((v >> 8) & 0xFF),
        (uint8_t)((v >> 16) & 0xFF), (uint8_t)((v >> 24) & 0xFF)
    };
    buf_putn(o, tmp, 4);
}

static inline void buf_put_le64(out_buf_t *o, uint64_t v) {
    buf_put_le32(o, (uint32_t)(v & 0xFFFFFFFFULL));
    buf_put_le32(o, (uint32_t)(v >> 32));
}

/* Inline IEEE 802.3 CRC32 (zero external dependencies). */
static uint32_t crc32_ieee(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++) {
            crc = (crc >> 1) ^ (0xEDB88320U & (0U - (crc & 1U)));
        }
    }
    return ~crc;
}

typedef struct {
    const uint8_t *data;
    size_t len;
} slice_t;

#define SLICE_LIT(s) { (const uint8_t *)(s), sizeof(s) - 1 }

static const slice_t NAMES[] = {
    SLICE_LIT("a.txt"),
    SLICE_LIT("b.txt"),
    SLICE_LIT("dir/"),
    SLICE_LIT("dir/file.txt"),
    SLICE_LIT("./a.txt"),
    SLICE_LIT("sub/../a.txt"),
    SLICE_LIT("../canary.txt"),
    SLICE_LIT("a/../../canary.txt"),
    SLICE_LIT("..\\canary.txt"),
    SLICE_LIT("/tmp/rz_pwn"),
    SLICE_LIT("link"),
    SLICE_LIT("link/pwn"),
    SLICE_LIT("link/canary.txt"),
    SLICE_LIT("dup.txt"),
    SLICE_LIT("dup.txt"),
    SLICE_LIT("a\x00.txt"),
    SLICE_LIT("caf\xc3\xa9.txt"),
    SLICE_LIT("\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e.txt"),
    SLICE_LIT("A"),
    SLICE_LIT("a/b/c/d.txt"),
    SLICE_LIT("")
};
#define NUM_NAMES (sizeof(NAMES) / sizeof(NAMES[0]))

/* Precomputed raw-deflate streams matching Zlib::Deflate(-MAX_WBITS) for each payload. */
static const uint8_t DEFL_0[] = { 0x03, 0x00 };
static const uint8_t DEFL_1[] = { 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00 };
static const uint8_t DEFL_2[] = { 0x2b, 0xcf, 0x2f, 0xca, 0x49, 0x01, 0x00 };
static const uint8_t DEFL_3[] = { 0x0b, 0x08, 0xf7, 0x73, 0x75, 0x01, 0x00 };
static const uint8_t DEFL_4[] = {
    0xd3, 0xd3, 0xd3, 0x4f, 0x4e, 0xcc, 0x4b, 0x2c, 0xaa, 0xd4, 0x2b, 0xa9, 0x28, 0x01, 0x00
};
static const uint8_t DEFL_5[] = { 0xd3, 0xd3, 0x03, 0x00 };
static const uint8_t DEFL_6[] = { 0x73, 0x74, 0xa4, 0x0c, 0x00, 0x00 };
static const uint8_t DEFL_7[] = { 0x63, 0x60, 0x18, 0xd9, 0x00, 0x00 };
static const uint8_t DEFL_8[] = {
    0x33, 0x30, 0x34, 0x32, 0x36, 0x31, 0x35, 0x33, 0xb7, 0xb0, 0x4c,
    0x4c, 0x4a, 0x4e, 0x49, 0x4d, 0x33, 0xa0, 0x33, 0x1f, 0x00
};
static const uint8_t DEFL_9[] = { 0xd3, 0x2f, 0xc9, 0x2d, 0x00, 0x00 };

static const uint8_t PAYLOAD_A64[64] = {
    'A','A','A','A','A','A','A','A','A','A','A','A','A','A','A','A',
    'A','A','A','A','A','A','A','A','A','A','A','A','A','A','A','A',
    'A','A','A','A','A','A','A','A','A','A','A','A','A','A','A','A',
    'A','A','A','A','A','A','A','A','A','A','A','A','A','A','A','A'
};
static const uint8_t PAYLOAD_Z256[256] = { 0 };
static const char PAYLOAD_HEX128[] =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

typedef struct {
    const uint8_t *raw;
    size_t raw_len;
    const uint8_t *defl;
    size_t defl_len;
} payload_t;

static const payload_t PAYLOADS[] = {
    { (const uint8_t *)"", 0, DEFL_0, sizeof(DEFL_0) },
    { (const uint8_t *)"hello", 5, DEFL_1, sizeof(DEFL_1) },
    { (const uint8_t *)"world", 5, DEFL_2, sizeof(DEFL_2) },
    { (const uint8_t *)"PWNED", 5, DEFL_3, sizeof(DEFL_3) },
    { (const uint8_t *)"../canary.txt", 13, DEFL_4, sizeof(DEFL_4) },
    { (const uint8_t *)"..", 2, DEFL_5, sizeof(DEFL_5) },
    { PAYLOAD_A64, sizeof(PAYLOAD_A64), DEFL_6, sizeof(DEFL_6) },
    { PAYLOAD_Z256, sizeof(PAYLOAD_Z256), DEFL_7, sizeof(DEFL_7) },
    { (const uint8_t *)PAYLOAD_HEX128, 128, DEFL_8, sizeof(DEFL_8) },
    /* Index 9: symlink target "/tmp" */
    { (const uint8_t *)"/tmp", 4, DEFL_9, sizeof(DEFL_9) }
};
#define NUM_BASE_PAYLOADS 9

typedef struct {
    const uint8_t *bc;
    size_t bc_len;
    size_t pos;
} reader_t;

static inline uint8_t next_byte(reader_t *r) {
    if (r->pos >= r->bc_len) return 0;
    return r->bc[r->pos++];
}

static size_t build_extra(reader_t *r, uint8_t kind, uint64_t uncomp_sz,
                          uint64_t comp_sz, uint64_t offset,
                          uint8_t *dst, size_t dst_cap) {
    out_buf_t o = { dst, 0, dst_cap };
    switch (kind % 8) {
    case 0:
        break;
    case 1: /* ZIP64 (0x0001) */
        buf_put_le16(&o, 0x0001);
        buf_put_le16(&o, 24);
        buf_put_le64(&o, uncomp_sz);
        buf_put_le64(&o, comp_sz);
        buf_put_le64(&o, offset);
        break;
    case 2: { /* AES (0x9901) */
        uint8_t strength = (next_byte(r) & 1) ? 3 : 1;
        uint16_t ver = (next_byte(r) & 1) ? 2 : 1;
        uint16_t inner_meth = (next_byte(r) & 1) ? 8 : 0;
        buf_put_le16(&o, 0x9901);
        buf_put_le16(&o, 7);
        buf_put_le16(&o, ver);
        buf_putc(&o, 'A');
        buf_putc(&o, 'E');
        buf_putc(&o, strength);
        buf_put_le16(&o, inner_meth);
        break;
    }
    case 3: /* UniversalTime (0x5455) */
        buf_put_le16(&o, 0x5455);
        buf_put_le16(&o, 5);
        buf_putc(&o, 1);
        buf_put_le32(&o, 1700000000U);
        break;
    case 4: /* New Unix (0x7875) */
        buf_put_le16(&o, 0x7875);
        buf_put_le16(&o, 11);
        buf_putc(&o, 1);
        buf_putc(&o, 4);
        buf_put_le32(&o, 1000U);
        buf_putc(&o, 4);
        buf_put_le32(&o, 1000U);
        break;
    case 5: /* Old Unix (0x5855) */
        buf_put_le16(&o, 0x5855);
        buf_put_le16(&o, 12);
        buf_put_le32(&o, 1700000000U);
        buf_put_le32(&o, 1700000000U);
        buf_put_le16(&o, 1000);
        buf_put_le16(&o, 1000);
        break;
    case 6: { /* NTFS (0x000a) */
        uint64_t t = 133400000000000000ULL;
        buf_put_le16(&o, 0x000A);
        buf_put_le16(&o, 32);
        buf_put_le32(&o, 0);
        buf_put_le16(&o, 1);
        buf_put_le16(&o, 24);
        buf_put_le64(&o, t);
        buf_put_le64(&o, t);
        buf_put_le64(&o, t);
        break;
    }
    default: { /* Malformed/truncated extra field */
        static const uint16_t ids[6] = { 0x0001, 0x9901, 0x5455, 0x7875, 0x7075, 0x000A };
        uint16_t id = ids[next_byte(r) % 6];
        uint16_t blen = (uint16_t)(next_byte(r) % 6);
        buf_put_le16(&o, id);
        buf_put_le16(&o, blen);
        buf_put_rep(&o, 0x01, blen);
        break;
    }
    }
    return o.len;
}

size_t gen_render(const uint8_t *bc, size_t bc_len, uint8_t *out, size_t max_out) {
    if (!out || max_out == 0) return 0;

    size_t cap = max_out < MAX_OUT_BYTES ? max_out : MAX_OUT_BYTES;
    out_buf_t o = { out, 0, cap };
    reader_t r = { bc, bc ? bc_len : 0, 0 };

    if ((next_byte(&r) % 8) == 0) {
        unsigned reps = 1 + (next_byte(&r) % 4);
        for (unsigned i = 0; i < reps; i++) {
            buf_putn(&o, (const uint8_t *)"JUNK", 4);
        }
    }

    uint8_t cd_storage[1536];
    out_buf_t cd = { cd_storage, 0, sizeof(cd_storage) };

    unsigned n_entries = next_byte(&r) % (MAX_ENTRIES + 1);
    unsigned written_entries = 0;
    size_t body_limit = cap > 512 ? cap - 512 : cap / 2;

    for (unsigned i = 0; i < n_entries; i++) {
        if (o.len >= body_limit) break;

        const slice_t *lfh_name = &NAMES[next_byte(&r) % NUM_NAMES];
        const slice_t *cd_name = (next_byte(&r) % 6) == 0
            ? &NAMES[next_byte(&r) % NUM_NAMES]
            : lfh_name;
        size_t payload_idx = next_byte(&r) % NUM_BASE_PAYLOADS;

        uint8_t mode_bits = next_byte(&r);
        int is_dir = (lfh_name->len > 0 && lfh_name->data[lfh_name->len - 1] == '/');
        int is_symlink = ((mode_bits & 0x07) == 5 && !is_dir);

        if (is_dir) {
            payload_idx = 0;
        } else if (is_symlink) {
            static const size_t sym_idxs[3] = { 5, 4, 9 }; /* "..", "../canary.txt", "/tmp" */
            payload_idx = sym_idxs[next_byte(&r) % 3];
        }

        const payload_t *pl = &PAYLOADS[payload_idx];

        unsigned meth_sel = next_byte(&r) % 5;
        uint16_t method = (meth_sel <= 1) ? 0 : (meth_sel <= 3 ? 8 : 99);

        uint16_t flags = 0;
        if ((next_byte(&r) & 1) == 1) flags |= 0x0800;
        int use_dd = ((next_byte(&r) % 5) == 0 && method != 99);
        if (use_dd) flags |= 0x0008;
        if (method == 99 || (next_byte(&r) % 7) == 0) flags |= 0x0001;

        uint32_t crc = crc32_ieee(pl->raw, pl->raw_len);
        size_t comp_len;
        if (method == 8) {
            comp_len = pl->defl_len;
        } else if (method == 99) {
            comp_len = 18 + pl->raw_len + 10;
        } else {
            comp_len = pl->raw_len;
        }

        uint32_t off = (uint32_t)o.len;
        uint8_t lfh_extra[48];
        size_t lfh_extra_len = (method == 99)
            ? build_extra(&r, 2, pl->raw_len, comp_len, off, lfh_extra, sizeof(lfh_extra))
            : build_extra(&r, next_byte(&r), pl->raw_len, comp_len, off, lfh_extra, sizeof(lfh_extra));

        uint8_t cd_extra_buf[48];
        const uint8_t *cd_extra = lfh_extra;
        size_t cd_extra_len = lfh_extra_len;
        if ((next_byte(&r) % 4) == 0) {
            cd_extra_len = build_extra(&r, next_byte(&r), pl->raw_len, comp_len, off,
                                       cd_extra_buf, sizeof(cd_extra_buf));
            cd_extra = cd_extra_buf;
        }

        uint32_t adv_size = (uint32_t)pl->raw_len;
        if ((next_byte(&r) % 6) == 0 && adv_size > 2) {
            adv_size = 1U + (next_byte(&r) % (adv_size - 1U));
        }

        uint32_t lfh_crc = use_dd ? 0U : crc;
        uint32_t lfh_csz = use_dd ? 0U : (uint32_t)comp_len;
        uint32_t lfh_usz = use_dd ? 0U : adv_size;
        uint16_t cd_method = (next_byte(&r) % 10) == 0 ? 0 : method;

        uint32_t ext_attr;
        if (is_symlink) {
            ext_attr = 0120777U << 16;
        } else if (is_dir) {
            ext_attr = (0040755U << 16) | 0x10U;
        } else {
            ext_attr = 0100644U << 16;
        }
        uint16_t ver_made = (3U << 8) | 20U;

        /* Local File Header */
        buf_putn(&o, (const uint8_t *)"PK\x03\x04", 4);
        buf_put_le16(&o, 20);
        buf_put_le16(&o, flags);
        buf_put_le16(&o, method);
        buf_put_le16(&o, 0);
        buf_put_le16(&o, 0x5421);
        buf_put_le32(&o, lfh_crc);
        buf_put_le32(&o, lfh_csz);
        buf_put_le32(&o, lfh_usz);
        buf_put_le16(&o, (uint16_t)lfh_name->len);
        buf_put_le16(&o, (uint16_t)lfh_extra_len);
        buf_putn(&o, lfh_name->data, lfh_name->len);
        buf_putn(&o, lfh_extra, lfh_extra_len);

        if (method == 8) {
            buf_putn(&o, pl->defl, pl->defl_len);
        } else if (method == 99) {
            buf_put_rep(&o, 0x11, 18);
            buf_putn(&o, pl->raw, pl->raw_len);
            buf_put_rep(&o, 0x22, 10);
        } else {
            buf_putn(&o, pl->raw, pl->raw_len);
        }

        if (use_dd) {
            buf_putn(&o, (const uint8_t *)"PK\x07\x08", 4);
            buf_put_le32(&o, crc);
            buf_put_le32(&o, (uint32_t)comp_len);
            buf_put_le32(&o, adv_size);
        }

        /* Central Directory Header */
        buf_putn(&cd, (const uint8_t *)"PK\x01\x02", 4);
        buf_put_le16(&cd, ver_made);
        buf_put_le16(&cd, 20);
        buf_put_le16(&cd, flags);
        buf_put_le16(&cd, cd_method);
        buf_put_le16(&cd, 0);
        buf_put_le16(&cd, 0x5421);
        buf_put_le32(&cd, crc);
        buf_put_le32(&cd, (uint32_t)comp_len);
        buf_put_le32(&cd, adv_size);
        buf_put_le16(&cd, (uint16_t)cd_name->len);
        buf_put_le16(&cd, (uint16_t)cd_extra_len);
        buf_put_le16(&cd, 0);
        buf_put_le16(&cd, 0);
        buf_put_le16(&cd, 0);
        buf_put_le32(&cd, ext_attr);
        buf_put_le32(&cd, off);
        buf_putn(&cd, cd_name->data, cd_name->len);
        buf_putn(&cd, cd_extra, cd_extra_len);

        written_entries++;
    }

    uint32_t cd_off = (uint32_t)o.len;
    buf_putn(&o, cd.buf, cd.len);

    uint8_t comment_buf[32];
    size_t comment_len = 0;
    switch (next_byte(&r) % 6) {
    case 0:
        comment_len = 0;
        break;
    case 1:
        memcpy(comment_buf, "ok", 2);
        comment_len = 2;
        break;
    case 2:
        memcpy(comment_buf, "PK\x05\x06", 4);
        memset(comment_buf + 4, 0, 18);
        comment_len = 22;
        break;
    default:
        comment_len = next_byte(&r) % 8;
        memset(comment_buf, 'c', comment_len);
        break;
    }

    /* End of Central Directory */
    buf_putn(&o, (const uint8_t *)"PK\x05\x06", 4);
    buf_put_le16(&o, 0);
    buf_put_le16(&o, 0);
    buf_put_le16(&o, (uint16_t)written_entries);
    buf_put_le16(&o, (uint16_t)written_entries);
    buf_put_le32(&o, (uint32_t)cd.len);
    buf_put_le32(&o, cd_off);
    buf_put_le16(&o, (uint16_t)comment_len);
    buf_putn(&o, comment_buf, comment_len);

    return o.len;
}
