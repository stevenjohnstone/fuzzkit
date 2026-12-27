/*
 * Compact Bytecode-to-CBOR Generator Plugin (`libcbor_gen.so`) for fuzzkit-libafl.
 *
 * Implements the shared `gen_render` C ABI loaded via `dlopen` by
 * `BytecodePluginMutator` in `engine/libafl/src/plugins.rs`:
 *
 *   size_t gen_render(const uint8_t *bc, size_t bc_len,
 *                     uint8_t *out, size_t max_out);
 *
 * Direct C port of `harnesses/cbor_gen/cbor_gen.rb`: deterministically decodes
 * compact bytecode into a 1-byte harness flags prefix followed by length-accurate
 * binary CBOR frames (RFC 8949) covering all 8 major types, definite & indefinite
 * lengths, semantic tags, simple values, and float16/32/64.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define MAX_DEPTH 6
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

static inline void buf_puts(out_buf_t *o, const char *s) {
    buf_putn(o, (const uint8_t *)s, strlen(s));
}

static const uint64_t TAGS[] = {
    0ULL, 1ULL, 2ULL, 3ULL, 24ULL, 32ULL, 35ULL, 18ULL, 96ULL, 55799ULL,
    0xFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL
};
#define NUM_TAGS (sizeof(TAGS) / sizeof(TAGS[0]))

static const uint16_t F16_SPECIALS[] = {
    0x0000, 0x8000, 0x3c00, 0xbc00, 0x7bff, 0x0001, 0x7c00, 0xfc00, 0x7e00
};
#define NUM_F16_SPECIALS (sizeof(F16_SPECIALS) / sizeof(F16_SPECIALS[0]))

typedef struct {
    const uint8_t *bc;
    size_t bc_len;
    size_t pos;
    out_buf_t out;
    size_t limit;
} cbor_vm_t;

static inline uint8_t next_byte(cbor_vm_t *vm) {
    if (vm->pos >= vm->bc_len) return 0;
    return vm->bc[vm->pos++];
}

static void next_bytes(cbor_vm_t *vm, uint8_t *dst, size_t n) {
    if (n == 0) return;
    size_t avail = vm->pos < vm->bc_len ? vm->bc_len - vm->pos : 0;
    if (avail >= n) {
        memcpy(dst, vm->bc + vm->pos, n);
        vm->pos += n;
    } else {
        if (avail > 0) {
            memcpy(dst, vm->bc + vm->pos, avail);
            vm->pos = vm->bc_len;
        }
        memset(dst + avail, 0, n - avail);
    }
}

static void emit_head(cbor_vm_t *vm, uint8_t major, uint64_t val) {
    uint8_t m = (uint8_t)(major << 5);
    if (val < 24) {
        buf_putc(&vm->out, (uint8_t)(m | (uint8_t)val));
    } else if (val <= 0xFFULL) {
        uint8_t tmp[2] = { (uint8_t)(m | 24), (uint8_t)val };
        buf_putn(&vm->out, tmp, 2);
    } else if (val <= 0xFFFFULL) {
        uint8_t tmp[3] = {
            (uint8_t)(m | 25),
            (uint8_t)(val >> 8),
            (uint8_t)(val & 0xFF)
        };
        buf_putn(&vm->out, tmp, 3);
    } else if (val <= 0xFFFFFFFFULL) {
        uint8_t tmp[5] = {
            (uint8_t)(m | 26),
            (uint8_t)(val >> 24),
            (uint8_t)(val >> 16),
            (uint8_t)(val >> 8),
            (uint8_t)(val & 0xFF)
        };
        buf_putn(&vm->out, tmp, 5);
    } else {
        uint8_t tmp[9] = {
            (uint8_t)(m | 27),
            (uint8_t)(val >> 56),
            (uint8_t)(val >> 48),
            (uint8_t)(val >> 40),
            (uint8_t)(val >> 32),
            (uint8_t)(val >> 24),
            (uint8_t)(val >> 16),
            (uint8_t)(val >> 8),
            (uint8_t)(val & 0xFF)
        };
        buf_putn(&vm->out, tmp, 9);
    }
}

static void emit_int(cbor_vm_t *vm, uint8_t major) {
    uint8_t b[8];
    switch (next_byte(vm) % 6) {
    case 0:
        emit_head(vm, major, next_byte(vm) % 24);
        break;
    case 1:
        emit_head(vm, major, next_byte(vm));
        break;
    case 2:
        next_bytes(vm, b, 2);
        emit_head(vm, major, ((uint64_t)b[0] << 8) | b[1]);
        break;
    case 3:
        next_bytes(vm, b, 4);
        emit_head(vm, major,
                  ((uint64_t)b[0] << 24) | ((uint64_t)b[1] << 16) |
                  ((uint64_t)b[2] << 8)  | (uint64_t)b[3]);
        break;
    case 4:
        next_bytes(vm, b, 8);
        emit_head(vm, major,
                  ((uint64_t)b[0] << 56) | ((uint64_t)b[1] << 48) |
                  ((uint64_t)b[2] << 40) | ((uint64_t)b[3] << 32) |
                  ((uint64_t)b[4] << 24) | ((uint64_t)b[5] << 16) |
                  ((uint64_t)b[6] << 8)  | (uint64_t)b[7]);
        break;
    default:
        emit_head(vm, major, 0xFFFFFFFFFFFFFFFFULL);
        break;
    }
}

static void emit_str_payload(cbor_vm_t *vm, uint8_t major, size_t n) {
    if (n == 0) return;
    if (major == 3) {
        for (size_t i = 0; i < n; i++) {
            buf_putc(&vm->out, 'a');
        }
    } else {
        uint8_t tmp[16];
        size_t rem = n;
        while (rem > 0) {
            size_t chunk = rem > sizeof(tmp) ? sizeof(tmp) : rem;
            next_bytes(vm, tmp, chunk);
            buf_putn(&vm->out, tmp, chunk);
            rem -= chunk;
        }
    }
}

static void emit_str(cbor_vm_t *vm, uint8_t major, unsigned depth) {
    if ((next_byte(vm) & 3) == 0 && depth < MAX_DEPTH) {
        buf_putc(&vm->out, (uint8_t)((major << 5) | 31));
        unsigned chunks = next_byte(vm) % 4;
        for (unsigned i = 0; i < chunks; i++) {
            if (vm->out.len >= vm->limit) break;
            size_t n = next_byte(vm) % 8;
            emit_head(vm, major, n);
            emit_str_payload(vm, major, n);
        }
        buf_putc(&vm->out, 0xFF);
    } else {
        size_t n = next_byte(vm) % 16;
        emit_head(vm, major, n);
        emit_str_payload(vm, major, n);
    }
}

static void emit_item(cbor_vm_t *vm, unsigned depth) {
    if (vm->out.len >= vm->limit) return;

    unsigned op = next_byte(vm) % 10;
    if (depth >= MAX_DEPTH) op %= 4;

    switch (op) {
    case 0:
        emit_int(vm, 0);
        break;
    case 1:
        emit_int(vm, 1);
        break;
    case 2:
        emit_str(vm, 2, depth);
        break;
    case 3:
        emit_str(vm, 3, depth);
        break;
    case 4: {
        if ((next_byte(vm) & 3) == 0) {
            buf_putc(&vm->out, 0x9F);
            unsigned n = next_byte(vm) % 5;
            for (unsigned i = 0; i < n; i++) emit_item(vm, depth + 1);
            buf_putc(&vm->out, 0xFF);
        } else {
            unsigned n = next_byte(vm) % 5;
            emit_head(vm, 4, n);
            for (unsigned i = 0; i < n; i++) emit_item(vm, depth + 1);
        }
        break;
    }
    case 5: {
        if ((next_byte(vm) & 3) == 0) {
            buf_putc(&vm->out, 0xBF);
            unsigned n = next_byte(vm) % 4;
            for (unsigned i = 0; i < n; i++) {
                emit_item(vm, depth + 1);
                emit_item(vm, depth + 1);
            }
            buf_putc(&vm->out, 0xFF);
        } else {
            unsigned n = next_byte(vm) % 4;
            emit_head(vm, 5, n);
            for (unsigned i = 0; i < n; i++) {
                emit_item(vm, depth + 1);
                emit_item(vm, depth + 1);
            }
        }
        break;
    }
    case 6: {
        uint64_t tag = TAGS[next_byte(vm) % NUM_TAGS];
        emit_head(vm, 6, tag);
        if (tag == 2 || tag == 3) {
            size_t n = next_byte(vm) % 16;
            emit_head(vm, 2, n);
            emit_str_payload(vm, 2, n);
        } else if (tag == 32) {
            char url[40];
            int ulen = snprintf(url, sizeof(url), "https://example.com/%u",
                                (unsigned)next_byte(vm));
            if (ulen > 0) {
                emit_head(vm, 3, (uint64_t)ulen);
                buf_putn(&vm->out, (const uint8_t *)url, (size_t)ulen);
            }
        } else if (tag == 35) {
            char re[24];
            int rlen = snprintf(re, sizeof(re), "^a{1,%u}$",
                                1U + (unsigned)(next_byte(vm) % 3));
            if (rlen > 0) {
                emit_head(vm, 3, (uint64_t)rlen);
                buf_putn(&vm->out, (const uint8_t *)re, (size_t)rlen);
            }
        } else {
            emit_item(vm, depth + 1);
        }
        break;
    }
    case 7: {
        uint8_t b1 = next_byte(vm);
        uint8_t b2 = next_byte(vm);
        uint8_t b3 = next_byte(vm);
        uint8_t opts[6] = { 20, 21, 22, 23, (uint8_t)(b1 % 24), b2 };
        emit_head(vm, 7, opts[b3 % 6]);
        break;
    }
    case 8: {
        uint16_t f = F16_SPECIALS[next_byte(vm) % NUM_F16_SPECIALS];
        uint8_t tmp[3] = { 0xF9, (uint8_t)(f >> 8), (uint8_t)(f & 0xFF) };
        buf_putn(&vm->out, tmp, 3);
        break;
    }
    default: {
        if ((next_byte(vm) & 1) == 0) {
            uint8_t f32[4];
            next_bytes(vm, f32, 4);
            buf_putc(&vm->out, 0xFA);
            buf_putn(&vm->out, f32, 4);
        } else {
            uint8_t f64[8];
            next_bytes(vm, f64, 8);
            buf_putc(&vm->out, 0xFB);
            buf_putn(&vm->out, f64, 8);
        }
        break;
    }
    }
}

size_t gen_render(const uint8_t *bc, size_t bc_len, uint8_t *out, size_t max_out) {
    if (!out || max_out == 0) return 0;

    cbor_vm_t vm;
    vm.bc = bc;
    vm.bc_len = bc ? bc_len : 0;
    vm.pos = vm.bc_len >= 1 ? 1 : 0;
    vm.out.buf = out;
    vm.out.len = 0;
    vm.out.cap = max_out;
    vm.limit = max_out < MAX_OUT_BYTES ? max_out : MAX_OUT_BYTES;

    uint8_t flags = (vm.bc && vm.bc_len >= 1) ? vm.bc[0] : 0;
    buf_putc(&vm.out, flags);

    unsigned count = 1 + (next_byte(&vm) % 3);
    for (unsigned i = 0; i < count; i++) {
        emit_item(&vm, 0);
    }

    return vm.out.len;
}
