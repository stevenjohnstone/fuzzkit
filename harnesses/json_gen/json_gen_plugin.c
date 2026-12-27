/*
 * Compact Bytecode-to-JSON Generator Plugin (`libjson_gen.so`) for fuzzkit-libafl.
 *
 * Implements the shared `gen_render` C ABI loaded via `dlopen` by
 * `BytecodePluginMutator` in `engine/libafl/src/plugins.rs`:
 *
 *   size_t gen_render(const uint8_t *bc, size_t bc_len,
 *                     uint8_t *out, size_t max_out);
 *
 * Direct C port of `harnesses/json_gen/json_gen.rb`: forwards the first 2
 * bytecode bytes verbatim as `harnesses/json/harness.rb` parse_flags + gen_flags,
 * then decodes remaining bytes into structurally valid and edge-case JSON
 * documents (SIMD boundary strings, unicode/surrogate escapes, edge numbers,
 * optional NaN/Infinity and trailing commas, deep nesting).
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define MAX_DEPTH 12
#define MAX_STEPS 64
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

static const char *const KEYS[] = {
    "a", "b", "c", "", "key", "2026-12-14",
    "aaaaaaaaaaaaaaaa",
    "kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk",
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "\\u0000", "\\u2028", "\\\"\\\\/", "\xF0\x9F\x9A\x80key"
};
#define NUM_KEYS (sizeof(KEYS) / sizeof(KEYS[0]))

static const char *const STRINGS[] = {
    "", "a", "hello", "2026-12-14", "1970-01-01",
    "aaaaaaaaaaaaaaa",
    "aaaaaaaaaaaaaaaa",
    "aaaaaaaaaaaaaaaaa",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "line1\\nline2\\t\\r\\b\\f\\/\\\\\\\"",
    "\\u0000\\u0001\\u001f",
    "\\u2028\\u2029</script><script>",
    "\\uD83D\\uDE80",
    "\\u0041\\u0041\\u0041\\u0041\\u0041\\u0041\\u0041\\u0041",
    "\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E\xE3\x83\x86\xE3\x82\xB9\xE3\x83\x88\xF0\x9F\x9A\x80\xF0\x9F\x94\xA5",
    "xxxxxxxxxxxxxxx\\nyyyyyyyyyyyyyyyy",
    "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz\\\"wwwwwwwwwwwwwwww"
};
#define NUM_STRINGS (sizeof(STRINGS) / sizeof(STRINGS[0]))

static const char *const NUMBERS[] = {
    "0", "-0", "1", "-1", "42", "9007199254740993",
    "9223372036854775807", "-9223372036854775808",
    "18446744073709551616", "1234567890123456789012345678901234567890",
    "0.0", "-0.0", "1.5", "1e10", "1E-10", "1.7976931348623157e308",
    "5e-324", "2.2250738585072014e-308", "1e309", "-1e309",
    "0.0e100", "1.00e-300", "1e+000005",
    "NaN", "Infinity", "-Infinity"
};
#define NUM_NUMBERS (sizeof(NUMBERS) / sizeof(NUMBERS[0]))
#define FIRST_NAN_IDX 23

static const char *const WS[] = { "", " ", "  ", "\t", "\n", "\r\n" };
#define NUM_WS (sizeof(WS) / sizeof(WS[0]))

typedef struct {
    const uint8_t *bc;
    size_t bc_len;
    size_t pos;
    int allow_nan;
    int allow_trailing_comma;
    unsigned steps;
    out_buf_t out;
    size_t limit;
} json_vm_t;

static inline int next_byte_opt(json_vm_t *vm, uint8_t *b) {
    if (vm->pos >= vm->bc_len) return 0;
    *b = vm->bc[vm->pos++];
    return 1;
}

static inline uint8_t next_byte_or0(json_vm_t *vm) {
    uint8_t b = 0;
    next_byte_opt(vm, &b);
    return b;
}

static inline const char *pick(json_vm_t *vm, const char *const *arr, size_t n) {
    uint8_t b;
    if (!next_byte_opt(vm, &b)) return arr[0];
    return arr[b % n];
}

static void emit_string(json_vm_t *vm) {
    buf_putc(&vm->out, '"');
    buf_puts(&vm->out, pick(vm, STRINGS, NUM_STRINGS));
    buf_putc(&vm->out, '"');
}

static void emit_number(json_vm_t *vm) {
    uint8_t b;
    size_t idx = next_byte_opt(vm, &b) ? (b % NUM_NUMBERS) : 0;
    if (!vm->allow_nan && idx >= FIRST_NAN_IDX) {
        buf_putc(&vm->out, '0');
    } else {
        buf_puts(&vm->out, NUMBERS[idx]);
    }
}

static void emit_literal(json_vm_t *vm) {
    switch (next_byte_or0(vm) % 3) {
    case 0: buf_puts(&vm->out, "true"); break;
    case 1: buf_puts(&vm->out, "false"); break;
    default: buf_puts(&vm->out, "null"); break;
    }
}

static void emit_primitive(json_vm_t *vm) {
    switch (next_byte_or0(vm) % 3) {
    case 0: emit_string(vm); break;
    case 1: emit_number(vm); break;
    default: emit_literal(vm); break;
    }
}

static void emit_value(json_vm_t *vm, unsigned depth);

static void emit_object(json_vm_t *vm, unsigned depth) {
    unsigned count = next_byte_or0(vm) % 5;
    buf_putc(&vm->out, '{');
    for (unsigned i = 0; i < count; i++) {
        if (vm->out.len >= vm->limit || vm->steps >= MAX_STEPS) break;
        if (i > 0) buf_putc(&vm->out, ',');
        buf_puts(&vm->out, pick(vm, WS, NUM_WS));
        buf_putc(&vm->out, '"');
        buf_puts(&vm->out, pick(vm, KEYS, NUM_KEYS));
        buf_putc(&vm->out, '"');
        buf_puts(&vm->out, pick(vm, WS, NUM_WS));
        buf_putc(&vm->out, ':');
        buf_puts(&vm->out, pick(vm, WS, NUM_WS));
        emit_value(vm, depth + 1);
    }
    if (vm->allow_trailing_comma && count > 0 && (next_byte_or0(vm) & 3) == 0) {
        buf_putc(&vm->out, ',');
    }
    buf_putc(&vm->out, '}');
}

static void emit_array(json_vm_t *vm, unsigned depth) {
    unsigned count = next_byte_or0(vm) % 6;
    buf_putc(&vm->out, '[');
    for (unsigned i = 0; i < count; i++) {
        if (vm->out.len >= vm->limit || vm->steps >= MAX_STEPS) break;
        if (i > 0) buf_putc(&vm->out, ',');
        buf_puts(&vm->out, pick(vm, WS, NUM_WS));
        emit_value(vm, depth + 1);
    }
    if (vm->allow_trailing_comma && count > 0 && (next_byte_or0(vm) & 3) == 0) {
        buf_putc(&vm->out, ',');
    }
    buf_putc(&vm->out, ']');
}

static void emit_value(json_vm_t *vm, unsigned depth) {
    if (vm->out.len >= vm->limit) return;
    vm->steps++;
    if (depth >= MAX_DEPTH || vm->steps >= MAX_STEPS || vm->pos >= vm->bc_len) {
        emit_primitive(vm);
        return;
    }
    switch (next_byte_or0(vm) % 7) {
    case 0: case 1: emit_object(vm, depth); break;
    case 2: case 3: emit_array(vm, depth); break;
    case 4: emit_string(vm); break;
    case 5: emit_number(vm); break;
    default: emit_literal(vm); break;
    }
}

size_t gen_render(const uint8_t *bc, size_t bc_len, uint8_t *out, size_t max_out) {
    if (!out || max_out == 0) return 0;

    out_buf_t o = { out, 0, max_out };
    uint8_t h0 = (bc && bc_len >= 2) ? bc[0] : 0;
    uint8_t h1 = (bc && bc_len >= 2) ? bc[1] : 0;
    buf_putc(&o, h0);
    buf_putc(&o, h1);

    if (!bc || bc_len <= 2) {
        buf_puts(&o, "{}");
        return o.len;
    }

    size_t cap_lim = max_out < MAX_OUT_BYTES ? max_out : MAX_OUT_BYTES;
    size_t body_lim = cap_lim > 32 ? cap_lim - 32 : cap_lim / 2;

    json_vm_t vm;
    vm.bc = bc + 2;
    vm.bc_len = bc_len - 2;
    vm.pos = 0;
    vm.allow_nan = (bc[0] & 4) != 0;
    vm.allow_trailing_comma = (bc[0] & 8) != 0;
    vm.steps = 0;
    vm.out = o;
    vm.limit = body_lim;

    buf_puts(&vm.out, pick(&vm, WS, NUM_WS));
    emit_value(&vm, 0);
    buf_puts(&vm.out, pick(&vm, WS, NUM_WS));

    if (vm.out.len <= 2) {
        buf_puts(&vm.out, "{}");
    }

    return vm.out.len;
}
