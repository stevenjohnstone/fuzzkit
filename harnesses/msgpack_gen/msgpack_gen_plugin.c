/*
 * Compact Bytecode-to-MessagePack Generator Plugin (`libmsgpack_gen.so`)
 * for fuzzkit-libafl.
 *
 * Implements the shared `gen_render` C ABI loaded via `dlopen` by
 * `BytecodePluginMutator` in `engine/libafl/src/plugins.rs`:
 *
 *   size_t gen_render(const uint8_t *bc, size_t bc_len,
 *                     uint8_t *out, size_t max_out);
 *
 * Direct C port of `harnesses/msgpack_gen/msgpack_gen.rb`: byte 0 is forwarded
 * verbatim as `harnesses/msgpack/harness.rb` flags; remaining bytes drive a
 * recursive binary MessagePack frame VM emitting length-accurate valid and
 * edge-case MessagePack streams.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define MAX_DEPTH 14
#define MAX_STEPS 48
#define MAX_OUT_BYTES 3800
#define MAX_EXT_REC_DEPTH 2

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

static inline void buf_put_be16(out_buf_t *o, uint16_t v) {
    uint8_t tmp[2] = { (uint8_t)(v >> 8), (uint8_t)(v & 0xFF) };
    buf_putn(o, tmp, 2);
}

static inline void buf_put_be32(out_buf_t *o, uint32_t v) {
    uint8_t tmp[4] = {
        (uint8_t)(v >> 24), (uint8_t)(v >> 16),
        (uint8_t)(v >> 8),  (uint8_t)(v & 0xFF)
    };
    buf_putn(o, tmp, 4);
}

static inline void buf_put_be64(out_buf_t *o, uint64_t v) {
    uint8_t tmp[8] = {
        (uint8_t)(v >> 56), (uint8_t)(v >> 48),
        (uint8_t)(v >> 40), (uint8_t)(v >> 32),
        (uint8_t)(v >> 24), (uint8_t)(v >> 16),
        (uint8_t)(v >> 8),  (uint8_t)(v & 0xFF)
    };
    buf_putn(o, tmp, 8);
}

typedef struct {
    const uint8_t *data;
    size_t len;
} slice_t;

#define SLICE_LIT(s) { (const uint8_t *)(s), sizeof(s) - 1 }

static const slice_t STRINGS[] = {
    SLICE_LIT(""),
    SLICE_LIT("a"),
    SLICE_LIT("key"),
    SLICE_LIT("hello"),
    SLICE_LIT("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
    SLICE_LIT("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
    SLICE_LIT("\x00"),
    SLICE_LIT("a\x00b"),
    SLICE_LIT("\xff\xfe"),
    SLICE_LIT("\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e\xf0\x9f\x9a\x80"),
    SLICE_LIT("to_s"),
    SLICE_LIT("class"),
    SLICE_LIT("__id__")
};
#define NUM_STRINGS (sizeof(STRINGS) / sizeof(STRINGS[0]))

typedef struct {
    const uint8_t *bc;
    size_t bc_len;
    size_t pos;
    unsigned steps;
    unsigned ext_depth;
    out_buf_t *out;
} vm_t;

static inline uint8_t next_byte(vm_t *vm, uint8_t def) {
    if (vm->pos >= vm->bc_len) return def;
    return vm->bc[vm->pos++];
}

static void emit_value(vm_t *vm, unsigned depth);
static void vm_build(vm_t *vm);

static void emit_int(vm_t *vm) {
    unsigned kind = next_byte(vm, 0) % 9;
    switch (kind) {
    case 0:
        buf_putc(vm->out, next_byte(vm, 0) & 0x7F);
        break;
    case 1:
        buf_putc(vm->out, (uint8_t)(0xE0 | (next_byte(vm, 0) & 0x1F)));
        break;
    case 2:
        buf_putc(vm->out, 0xCC);
        buf_putc(vm->out, next_byte(vm, 0xFF));
        break;
    case 3: {
        uint16_t v = (uint16_t)((unsigned)next_byte(vm, 0) * 257U);
        buf_putc(vm->out, 0xCD);
        buf_put_be16(vm->out, v);
        break;
    }
    case 4:
        buf_putc(vm->out, 0xCE);
        buf_put_be32(vm->out, 0xFFFFFFFFU);
        break;
    case 5:
        buf_putc(vm->out, 0xCF);
        buf_put_be64(vm->out, 0xFFFFFFFFFFFFFFFFULL);
        break;
    case 6:
        buf_putc(vm->out, 0xD0);
        buf_putc(vm->out, 0x80);
        break;
    case 7:
        buf_putc(vm->out, 0xD2);
        buf_put_be32(vm->out, 0x80000000U);
        break;
    default:
        buf_putc(vm->out, 0xD3);
        buf_put_be64(vm->out, 0x8000000000000000ULL);
        break;
    }
}

static void emit_float(vm_t *vm) {
    unsigned kind = next_byte(vm, 0) % 7;
    switch (kind) {
    case 0: /* +0.0f */
        buf_putc(vm->out, 0xCA);
        buf_put_be32(vm->out, 0x00000000U);
        break;
    case 1: /* -0.0f */
        buf_putc(vm->out, 0xCA);
        buf_put_be32(vm->out, 0x80000000U);
        break;
    case 2: /* +Inf f32 */
        buf_putc(vm->out, 0xCA);
        buf_put_be32(vm->out, 0x7F800000U);
        break;
    case 3: /* NaN f32 */
        buf_putc(vm->out, 0xCA);
        buf_put_be32(vm->out, 0x7FC00000U);
        break;
    case 4: /* -Inf f64 */
        buf_putc(vm->out, 0xCB);
        buf_put_be64(vm->out, 0xFFF0000000000000ULL);
        break;
    case 5: /* NaN f64 */
        buf_putc(vm->out, 0xCB);
        buf_put_be64(vm->out, 0x7FF8000000000000ULL);
        break;
    default: /* DBL_MAX */
        buf_putc(vm->out, 0xCB);
        buf_put_be64(vm->out, 0x7FEFFFFFFFFFFFFFULL);
        break;
    }
}

static void emit_str(vm_t *vm) {
    const slice_t *s = &STRINGS[next_byte(vm, 0) % NUM_STRINGS];
    unsigned form = next_byte(vm, 0) % 3;
    if (form == 0 && s->len < 32) {
        buf_putc(vm->out, (uint8_t)(0xA0 | s->len));
        buf_putn(vm->out, s->data, s->len);
    } else if (form == 1 && s->len < 256) {
        buf_putc(vm->out, 0xD9);
        buf_putc(vm->out, (uint8_t)s->len);
        buf_putn(vm->out, s->data, s->len);
    } else {
        buf_putc(vm->out, 0xDA);
        buf_put_be16(vm->out, (uint16_t)s->len);
        buf_putn(vm->out, s->data, s->len);
    }
}

static void emit_bin(vm_t *vm) {
    const slice_t *s = &STRINGS[next_byte(vm, 0) % NUM_STRINGS];
    if ((next_byte(vm, 0) & 1) == 0) {
        buf_putc(vm->out, 0xC4);
        buf_putc(vm->out, (uint8_t)s->len);
        buf_putn(vm->out, s->data, s->len);
    } else {
        buf_putc(vm->out, 0xC5);
        buf_put_be16(vm->out, (uint16_t)s->len);
        buf_putn(vm->out, s->data, s->len);
    }
}

static void emit_array(vm_t *vm, unsigned depth) {
    unsigned n = next_byte(vm, 0) % 6;
    if ((next_byte(vm, 0) & 1) == 0) {
        buf_putc(vm->out, (uint8_t)(0x90 | n));
    } else {
        buf_putc(vm->out, 0xDC);
        buf_put_be16(vm->out, (uint16_t)n);
    }
    for (unsigned i = 0; i < n; i++) {
        emit_value(vm, depth);
    }
}

static void emit_map(vm_t *vm, unsigned depth) {
    unsigned n = next_byte(vm, 0) % 5;
    if ((next_byte(vm, 0) & 1) == 0) {
        buf_putc(vm->out, (uint8_t)(0x80 | n));
    } else {
        buf_putc(vm->out, 0xDE);
        buf_put_be16(vm->out, (uint16_t)n);
    }
    for (unsigned i = 0; i < n; i++) {
        if ((next_byte(vm, 0) % 4) == 0) {
            emit_value(vm, depth);
        } else {
            emit_str(vm);
        }
        emit_value(vm, depth);
    }
}

static void emit_timestamp(vm_t *vm) {
    unsigned kind = next_byte(vm, 0) % 6;
    switch (kind) {
    case 0: /* ts32 (fixext4, type -1) */
        buf_putc(vm->out, 0xD6);
        buf_putc(vm->out, 0xFF);
        buf_put_be32(vm->out, (uint32_t)next_byte(vm, 0) * 1000U);
        break;
    case 1: /* ts64 valid */
        buf_putc(vm->out, 0xD7);
        buf_putc(vm->out, 0xFF);
        buf_put_be64(vm->out, (123456ULL << 34) | 1700000000ULL);
        break;
    case 2: /* ts64 invalid nsec (>= 1_000_000_000) */
        buf_putc(vm->out, 0xD7);
        buf_putc(vm->out, 0xFF);
        buf_put_be64(vm->out, (1000000000ULL << 34) | 1ULL);
        break;
    case 3: /* ts96 valid negative sec */
        buf_putc(vm->out, 0xC7);
        buf_putc(vm->out, 0x0C);
        buf_putc(vm->out, 0xFF);
        buf_put_be32(vm->out, 999999999U);
        buf_put_be64(vm->out, (uint64_t)-1);
        break;
    case 4: /* ts96 extreme sec + invalid nsec */
        buf_putc(vm->out, 0xC7);
        buf_putc(vm->out, 0x0C);
        buf_putc(vm->out, 0xFF);
        buf_put_be32(vm->out, 0xFFFFFFFFU);
        buf_put_be64(vm->out, 0x8000000000000000ULL);
        break;
    default: { /* ts malformed length */
        static const uint8_t bad_ts[8] = { 0xC7, 0x05, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x01 };
        buf_putn(vm->out, bad_ts, sizeof(bad_ts));
        break;
    }
    }
}

static void emit_bigint(vm_t *vm) {
    static const uint8_t p1[1] = { 0x00 };
    static const uint8_t p2[9] = { 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
    static const uint8_t p3[9] = { 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
    static const uint8_t p4[4] = { 0x02, 0x01, 0x02, 0x03 };
    unsigned kind = next_byte(vm, 0) % 5;
    const uint8_t *payload = NULL;
    size_t plen = 0;
    switch (kind) {
    case 0: payload = NULL; plen = 0; break;
    case 1: payload = p1; plen = sizeof(p1); break;
    case 2: payload = p2; plen = sizeof(p2); break;
    case 3: payload = p3; plen = sizeof(p3); break;
    default: payload = p4; plen = sizeof(p4); break;
    }
    buf_putc(vm->out, 0xC7);
    buf_putc(vm->out, (uint8_t)plen);
    buf_putc(vm->out, 0x01);
    if (plen > 0) buf_putn(vm->out, payload, plen);
}

static void emit_symbol_ext(vm_t *vm) {
    const slice_t *s = &STRINGS[next_byte(vm, 0) % NUM_STRINGS];
    buf_putc(vm->out, 0xC7);
    buf_putc(vm->out, (uint8_t)s->len);
    buf_putc(vm->out, 0x00);
    buf_putn(vm->out, s->data, s->len);
}

static void emit_recursive_ext(vm_t *vm) {
    if (vm->ext_depth >= MAX_EXT_REC_DEPTH) {
        buf_putc(vm->out, 0xC7);
        buf_putc(vm->out, 0x01);
        buf_putc(vm->out, 0x02);
        buf_putc(vm->out, 0xC0);
        return;
    }
    uint8_t inner_storage[512];
    out_buf_t inner_out = { inner_storage, 0, sizeof(inner_storage) };
    size_t avail = vm->pos < vm->bc_len ? vm->bc_len - vm->pos : 0;
    size_t slice_len = avail > 16 ? 16 : avail;
    vm_t inner_vm = {
        vm->bc ? vm->bc + vm->pos : NULL,
        slice_len,
        0,
        0,
        vm->ext_depth + 1,
        &inner_out
    };
    vm_build(&inner_vm);

    size_t adv = avail > 4 ? 4 : avail;
    vm->pos += adv;

    if (inner_out.len < 256) {
        buf_putc(vm->out, 0xC7);
        buf_putc(vm->out, (uint8_t)inner_out.len);
        buf_putc(vm->out, 0x02);
        buf_putn(vm->out, inner_out.buf, inner_out.len);
    } else {
        buf_putc(vm->out, 0xC8);
        buf_put_be16(vm->out, (uint16_t)inner_out.len);
        buf_putc(vm->out, 0x02);
        buf_putn(vm->out, inner_out.buf, inner_out.len);
    }
}

static void emit_unknown_ext(vm_t *vm) {
    uint8_t t = next_byte(vm, 0x42);
    const slice_t *s = &STRINGS[next_byte(vm, 0) % NUM_STRINGS];
    buf_putc(vm->out, 0xC7);
    buf_putc(vm->out, (uint8_t)s->len);
    buf_putc(vm->out, t);
    buf_putn(vm->out, s->data, s->len);
}

static void emit_raw_ext(vm_t *vm) {
    unsigned len = next_byte(vm, 0) % 8;
    uint8_t t = next_byte(vm, 0);
    buf_putc(vm->out, 0xC7);
    buf_putc(vm->out, (uint8_t)len);
    buf_putc(vm->out, t);
    for (unsigned i = 0; i < len; i++) {
        buf_putc(vm->out, next_byte(vm, 0));
    }
}

static void emit_value(vm_t *vm, unsigned depth) {
    if (vm->out->len >= vm->out->cap) return;

    vm->steps++;
    if (vm->steps > MAX_STEPS || depth >= MAX_DEPTH) {
        buf_putc(vm->out, 0xC0);
        return;
    }

    unsigned op = next_byte(vm, 0) % 14;
    switch (op) {
    case 0:  buf_putc(vm->out, 0xC0); break;
    case 1:  buf_putc(vm->out, (next_byte(vm, 0) & 1) == 0 ? 0xC2 : 0xC3); break;
    case 2:  emit_int(vm); break;
    case 3:  emit_float(vm); break;
    case 4:  emit_str(vm); break;
    case 5:  emit_bin(vm); break;
    case 6:  emit_array(vm, depth + 1); break;
    case 7:  emit_map(vm, depth + 1); break;
    case 8:  emit_timestamp(vm); break;
    case 9:  emit_bigint(vm); break;
    case 10: emit_symbol_ext(vm); break;
    case 11: emit_recursive_ext(vm); break;
    case 12: emit_unknown_ext(vm); break;
    default: emit_raw_ext(vm); break;
    }
}

static void vm_build(vm_t *vm) {
    size_t start_len = vm->out->len;
    unsigned n_objs = 1 + (next_byte(vm, 0) % 3);
    for (unsigned i = 0; i < n_objs; i++) {
        if (vm->out->len >= vm->out->cap || vm->steps >= MAX_STEPS) break;
        emit_value(vm, 0);
    }
    if (vm->out->len == start_len) {
        buf_putc(vm->out, 0xC0);
    }
}

size_t gen_render(const uint8_t *bc, size_t bc_len, uint8_t *out, size_t max_out) {
    if (!out || max_out == 0) return 0;

    size_t cap = max_out < (1 + MAX_OUT_BYTES) ? max_out : (1 + MAX_OUT_BYTES);
    out_buf_t o = { out, 0, cap };

    uint8_t hdr = (bc && bc_len >= 1) ? bc[0] : 0x00;
    buf_putc(&o, hdr);

    const uint8_t *body = (bc && bc_len > 1) ? bc + 1 : NULL;
    size_t body_len = (bc && bc_len > 1) ? bc_len - 1 : 0;

    vm_t vm = { body, body_len, 0, 0, 0, &o };
    vm_build(&vm);
    return o.len;
}
