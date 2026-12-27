/*
 * Compact Bytecode-to-Liquid Generator Plugin (`libliquid_gen.so`) for fuzzkit-libafl.
 *
 * Implements the shared `gen_render` C ABI loaded via `dlopen` by
 * `BytecodePluginMutator` in `engine/libafl/src/plugins.rs`:
 *
 *   size_t gen_render(const uint8_t *bc, size_t bc_len,
 *                     uint8_t *out, size_t max_out);
 *
 * Direct C port of `harnesses/liquid_gen/liquid_gen.rb`: deterministically
 * decodes compact bytecode into syntactically rich (and boundary/near-valid)
 * Liquid templates covering output expressions, chained lookups, ranges,
 * StandardFilters, control flow tags, loops, liquid multiline blocks,
 * render/include partials, and whitespace-trimming edge cases.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define MAX_DEPTH 4
#define MAX_STMTS 16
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

static const char *const VARS[] = {
    "str", "empty_str", "num", "neg", "flt", "zero", "big", "flag", "nope",
    "nil_val", "arr", "items", "h", "date", "drop", "self", "v0", "v1", "v2",
    "x", "i", "c", "forloop", "tablerowloop"
};
#define NUM_VARS (sizeof(VARS) / sizeof(VARS[0]))

static const char *const FIELDS[] = {
    "a", "b", "c", "arr", "name", "price", "tag", "title", "count", "items",
    "nested", "fallback", "secret_trap", "first", "last", "size", "index",
    "index0", "rindex", "col", "row", "length"
};
#define NUM_FIELDS (sizeof(FIELDS) / sizeof(FIELDS[0]))

static const char *const STR_LITS[] = {
    "", "a", "hello", " ", "<b>x</b>", "%Y-%m-%d", "o", "l", ",", "-",
    "p1", "p2", "rec", "empty", "x", "y", "price", "name", "tag",
    "a\\nb", "a\"b", "a'b", "{{x}}", "{%if%}"
};
#define NUM_STR_LITS (sizeof(STR_LITS) / sizeof(STR_LITS[0]))

static const char *const NUM_LITS[] = {
    "0", "1", "-1", "2", "3", "5", "10", "42", "-7", "100",
    "0.0", "1.5", "-3.14", "999999999", "-999999999"
};
#define NUM_NUM_LITS (sizeof(NUM_LITS) / sizeof(NUM_LITS[0]))

static const char *const CONST_LITS[] = {
    "true", "false", "nil", "null", "empty", "blank"
};
#define NUM_CONST_LITS (sizeof(CONST_LITS) / sizeof(CONST_LITS[0]))

static const char *const OPS[] = {
    "==", "!=", "<>", "<", ">", "<=", ">=", "contains"
};
#define NUM_OPS (sizeof(OPS) / sizeof(OPS[0]))

static const char *const UNARY_FILTERS[] = {
    "size", "downcase", "upcase", "capitalize", "escape", "escape_once",
    "url_encode", "url_decode", "base64_encode", "base64_decode",
    "base64_url_safe_encode", "base64_url_safe_decode", "squish", "strip",
    "lstrip", "rstrip", "strip_html", "strip_newlines", "reverse", "compact",
    "uniq", "sort", "sort_natural", "first", "last", "abs", "ceil", "floor",
    "newline_to_br"
};
#define NUM_UNARY_FILTERS (sizeof(UNARY_FILTERS) / sizeof(UNARY_FILTERS[0]))

static const char *const BINARY_FILTERS[] = {
    "split", "join", "append", "prepend", "concat", "plus", "minus", "times",
    "divided_by", "modulo", "round", "at_least", "at_most", "truncate",
    "truncatewords", "date", "default", "map", "sort", "sort_natural", "uniq",
    "compact", "where", "reject", "has", "find", "find_index", "remove",
    "remove_first", "remove_last", "replace", "replace_first", "replace_last",
    "slice"
};
#define NUM_BINARY_FILTERS (sizeof(BINARY_FILTERS) / sizeof(BINARY_FILTERS[0]))

static const char *const RAW_TEXTS[] = {
    " ", "\n", "\t", "  \n  ", "hello", "<div>", "</div>", "a|b", ":",
    "---", "123", "\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E"
};
#define NUM_RAW_TEXTS (sizeof(RAW_TEXTS) / sizeof(RAW_TEXTS[0]))

static const char *const PARTIALS[] = {
    "p1", "p2", "rec", "empty", "missing_partial"
};
#define NUM_PARTIALS (sizeof(PARTIALS) / sizeof(PARTIALS[0]))

static const char *const ITER_VARS[] = {
    "arr", "items", "drop.items", "empty_str"
};
#define NUM_ITER_VARS (sizeof(ITER_VARS) / sizeof(ITER_VARS[0]))

typedef struct {
    const uint8_t *bc;
    size_t bc_len;
    size_t pos;
    unsigned stmts;
    out_buf_t out;
    size_t limit;
} liq_vm_t;

static inline uint8_t next_byte(liq_vm_t *vm) {
    if (vm->pos >= vm->bc_len) return 0;
    return vm->bc[vm->pos++];
}

static inline int more(const liq_vm_t *vm) {
    return vm->pos < vm->bc_len && vm->stmts < MAX_STMTS && vm->out.len < vm->limit;
}

static inline const char *pick(liq_vm_t *vm, const char *const *arr, size_t n) {
    return arr[next_byte(vm) % n];
}

static inline void emit_tag_open(liq_vm_t *vm) {
    buf_puts(&vm->out, (next_byte(vm) & 1) ? "{%- " : "{% ");
}

static inline void emit_tag_close(liq_vm_t *vm) {
    buf_puts(&vm->out, (next_byte(vm) & 1) ? " -%}" : " %}");
}

static inline void emit_var_open(liq_vm_t *vm) {
    buf_puts(&vm->out, (next_byte(vm) & 1) ? "{{- " : "{{ ");
}

static inline void emit_var_close(liq_vm_t *vm) {
    buf_puts(&vm->out, (next_byte(vm) & 1) ? " -}}" : " }}");
}

static void emit_tag_simple(liq_vm_t *vm, const char *body) {
    emit_tag_open(vm);
    buf_puts(&vm->out, body);
    emit_tag_close(vm);
}

static void emit_no_newline(liq_vm_t *vm, const char *s) {
    for (const char *p = s; *p; p++) {
        buf_putc(&vm->out, *p == '\n' ? ' ' : (uint8_t)*p);
    }
}

static void gen_string_lit(liq_vm_t *vm) {
    const char *s = pick(vm, STR_LITS, NUM_STR_LITS);
    char q = (next_byte(vm) & 1) ? '\'' : '"';
    buf_putc(&vm->out, (uint8_t)q);
    for (const char *p = s; *p; p++) {
        if (*p != q) buf_putc(&vm->out, (uint8_t)*p);
    }
    buf_putc(&vm->out, (uint8_t)q);
}

static void gen_atom(liq_vm_t *vm, unsigned depth);

static void gen_var_lookup(liq_vm_t *vm, unsigned depth) {
    buf_puts(&vm->out, pick(vm, VARS, NUM_VARS));
    unsigned steps = next_byte(vm) % 3;
    for (unsigned i = 0; i < steps; i++) {
        switch (next_byte(vm) % 3) {
        case 0:
            buf_putc(&vm->out, '.');
            buf_puts(&vm->out, pick(vm, FIELDS, NUM_FIELDS));
            break;
        case 1:
            buf_putc(&vm->out, '[');
            gen_string_lit(vm);
            buf_putc(&vm->out, ']');
            break;
        default:
            buf_putc(&vm->out, '[');
            if (depth < 2) {
                gen_atom(vm, depth + 1);
            } else {
                buf_putc(&vm->out, (uint8_t)('0' + (next_byte(vm) % 5)));
            }
            buf_putc(&vm->out, ']');
            break;
        }
    }
}

static void gen_atom(liq_vm_t *vm, unsigned depth) {
    switch (next_byte(vm) % 8) {
    case 0: case 1:
        gen_var_lookup(vm, depth);
        break;
    case 2:
        buf_puts(&vm->out, pick(vm, NUM_LITS, NUM_NUM_LITS));
        break;
    case 3:
        gen_string_lit(vm);
        break;
    case 4:
        buf_puts(&vm->out, pick(vm, CONST_LITS, NUM_CONST_LITS));
        break;
    case 5:
        buf_putc(&vm->out, '(');
        if (depth < 2) gen_atom(vm, depth + 1);
        else buf_puts(&vm->out, pick(vm, NUM_LITS, NUM_NUM_LITS));
        buf_puts(&vm->out, "..");
        if (depth < 2) gen_atom(vm, depth + 1);
        else buf_puts(&vm->out, pick(vm, NUM_LITS, NUM_NUM_LITS));
        buf_putc(&vm->out, ')');
        break;
    case 6:
        buf_puts(&vm->out, pick(vm, VARS, NUM_VARS));
        buf_putc(&vm->out, '[');
        if (depth < 2) gen_atom(vm, depth + 1);
        else buf_putc(&vm->out, '0');
        buf_putc(&vm->out, ']');
        break;
    default:
        buf_puts(&vm->out, pick(vm, VARS, NUM_VARS));
        buf_putc(&vm->out, '.');
        buf_puts(&vm->out, pick(vm, FIELDS, NUM_FIELDS));
        break;
    }
}

static void gen_filtered_atom(liq_vm_t *vm, unsigned depth) {
    gen_atom(vm, depth);
    unsigned count = next_byte(vm) % 4;
    for (unsigned i = 0; i < count; i++) {
        switch (next_byte(vm) % 4) {
        case 0:
            buf_puts(&vm->out, " | ");
            buf_puts(&vm->out, pick(vm, UNARY_FILTERS, NUM_UNARY_FILTERS));
            break;
        case 1:
            buf_puts(&vm->out, " | ");
            buf_puts(&vm->out, pick(vm, BINARY_FILTERS, NUM_BINARY_FILTERS));
            buf_puts(&vm->out, ": ");
            gen_atom(vm, 1);
            break;
        case 2:
            buf_puts(&vm->out, " | ");
            buf_puts(&vm->out, pick(vm, BINARY_FILTERS, NUM_BINARY_FILTERS));
            buf_puts(&vm->out, ": ");
            gen_atom(vm, 1);
            buf_puts(&vm->out, ", ");
            gen_atom(vm, 1);
            break;
        default:
            buf_puts(&vm->out, " | default: ");
            gen_atom(vm, 1);
            buf_puts(&vm->out, ", allow_false: ");
            buf_puts(&vm->out, (next_byte(vm) & 1) ? "true" : "false");
            break;
        }
    }
}

static void gen_condition(liq_vm_t *vm, unsigned depth) {
    gen_atom(vm, depth);
    unsigned mode = next_byte(vm) % 3;
    if (mode == 1) {
        buf_putc(&vm->out, ' ');
        buf_puts(&vm->out, pick(vm, OPS, NUM_OPS));
        buf_putc(&vm->out, ' ');
        gen_atom(vm, depth);
    } else if (mode == 2) {
        buf_putc(&vm->out, ' ');
        buf_puts(&vm->out, pick(vm, OPS, NUM_OPS));
        buf_putc(&vm->out, ' ');
        gen_atom(vm, depth);
        buf_puts(&vm->out, (next_byte(vm) & 1) ? " and " : " or ");
        gen_atom(vm, depth);
    }
}

static void gen_stmt(liq_vm_t *vm, unsigned depth, int in_loop);

static void gen_block(liq_vm_t *vm, unsigned depth, unsigned max_stmts, int in_loop) {
    if (depth >= MAX_DEPTH || !more(vm)) return;
    unsigned n = 1 + (next_byte(vm) % max_stmts);
    for (unsigned i = 0; i < n && more(vm); i++) {
        gen_stmt(vm, depth, in_loop);
    }
}

static void gen_liquid_multiline(liq_vm_t *vm, unsigned depth) {
    emit_tag_open(vm);
    buf_puts(&vm->out, "liquid\n");
    unsigned n = 1 + (next_byte(vm) % 4);
    for (unsigned i = 0; i < n && more(vm); i++) {
        switch (next_byte(vm) % 6) {
        case 0:
            buf_puts(&vm->out, "assign v");
            buf_putc(&vm->out, (uint8_t)('0' + (next_byte(vm) % 3)));
            buf_puts(&vm->out, " = ");
            gen_filtered_atom(vm, depth);
            buf_putc(&vm->out, '\n');
            break;
        case 1:
            buf_puts(&vm->out, "echo ");
            gen_filtered_atom(vm, depth);
            buf_putc(&vm->out, '\n');
            break;
        case 2:
            buf_puts(&vm->out, "# inline comment ");
            emit_no_newline(vm, pick(vm, RAW_TEXTS, NUM_RAW_TEXTS));
            buf_putc(&vm->out, '\n');
            break;
        case 3:
            buf_puts(&vm->out, "if ");
            gen_condition(vm, depth);
            buf_puts(&vm->out, "\n  echo ");
            gen_atom(vm, depth);
            buf_puts(&vm->out, "\nendif\n");
            break;
        case 4:
            buf_puts(&vm->out, "for x in (1..3)\n  echo x\nendfor\n");
            break;
        default:
            buf_puts(&vm->out, "increment c\n");
            break;
        }
    }
    emit_tag_close(vm);
}

static void gen_edge_case(liq_vm_t *vm) {
    char num[96];
    switch (next_byte(vm) % 10) {
    case 0:
        buf_puts(&vm->out, "{{}} {%%} {{- -}} {%- -%}");
        break;
    case 1:
        buf_puts(&vm->out, "{{- ");
        gen_atom(vm, 1);
        buf_puts(&vm->out, " -}}{%- assign v0 = ");
        gen_atom(vm, 1);
        buf_puts(&vm->out, " -%}{{ v0 }}");
        break;
    case 2: {
        unsigned hi = next_byte(vm);
        unsigned off = next_byte(vm) % 4;
        int n = snprintf(num, sizeof(num), "{%% for i in (1..%u) limit:2 offset:%u %%}{{ i }}{%% endfor %%}", hi, off);
        if (n > 0) buf_putn(&vm->out, (const uint8_t *)num, (size_t)n);
        break;
    }
    case 3: {
        buf_puts(&vm->out, "{{ ");
        gen_atom(vm, 1);
        int a = (int)(next_byte(vm) % 9) - 4;
        int b = (int)(next_byte(vm) % 9) - 2;
        int n = snprintf(num, sizeof(num), " | slice: %d, %d }}", a, b);
        if (n > 0) buf_putn(&vm->out, (const uint8_t *)num, (size_t)n);
        break;
    }
    case 4:
        buf_puts(&vm->out, "{{ ");
        gen_atom(vm, 1);
        buf_puts(&vm->out, " | replace: ");
        gen_string_lit(vm);
        buf_puts(&vm->out, ", ");
        gen_string_lit(vm);
        buf_puts(&vm->out, " }}");
        break;
    case 5:
        buf_puts(&vm->out, "{% assign v0 = ");
        gen_atom(vm, 1);
        buf_puts(&vm->out, " %}{{ h[v0][");
        gen_atom(vm, 1);
        buf_puts(&vm->out, "] }}");
        break;
    case 6:
        buf_puts(&vm->out, "{% raw %}{{ ");
        gen_atom(vm, 1);
        buf_puts(&vm->out, " }} {% if x %}{% endraw %}");
        break;
    case 7:
        buf_puts(&vm->out, "{% # comment {{ }} {% if %} %}");
        break;
    case 8:
        buf_puts(&vm->out, "{% capture v0 %}{{ str | append: str }}{% endcapture %}{{ v0 | size }}");
        break;
    default:
        buf_puts(&vm->out, "{{ ");
        gen_atom(vm, 1);
        buf_puts(&vm->out, " | divided_by: ");
        buf_puts(&vm->out, pick(vm, NUM_LITS, NUM_NUM_LITS));
        buf_puts(&vm->out, " | modulo: ");
        buf_puts(&vm->out, pick(vm, NUM_LITS, NUM_NUM_LITS));
        buf_puts(&vm->out, " }}");
        break;
    }
}

static void gen_stmt(liq_vm_t *vm, unsigned depth, int in_loop) {
    vm->stmts++;
    unsigned op = next_byte(vm) % 18;
    char tmp[32];

    switch (op) {
    case 0:
        buf_puts(&vm->out, pick(vm, RAW_TEXTS, NUM_RAW_TEXTS));
        break;
    case 1: case 2:
        emit_var_open(vm);
        gen_filtered_atom(vm, depth);
        emit_var_close(vm);
        break;
    case 3:
        emit_tag_open(vm);
        buf_puts(&vm->out, "assign v");
        buf_putc(&vm->out, (uint8_t)('0' + (next_byte(vm) % 3)));
        buf_puts(&vm->out, " = ");
        gen_filtered_atom(vm, depth);
        emit_tag_close(vm);
        break;
    case 4:
        emit_tag_open(vm);
        buf_puts(&vm->out, "capture v");
        buf_putc(&vm->out, (uint8_t)('0' + (next_byte(vm) % 3)));
        emit_tag_close(vm);
        gen_block(vm, depth + 1, 3, in_loop);
        emit_tag_simple(vm, "endcapture");
        break;
    case 5:
        emit_tag_open(vm);
        buf_puts(&vm->out, "if ");
        gen_condition(vm, depth);
        emit_tag_close(vm);
        gen_block(vm, depth + 1, 3, in_loop);
        if ((next_byte(vm) & 1) && depth < MAX_DEPTH) {
            emit_tag_open(vm);
            buf_puts(&vm->out, "elsif ");
            gen_condition(vm, depth);
            emit_tag_close(vm);
            gen_block(vm, depth + 1, 3, in_loop);
        }
        if ((next_byte(vm) & 1) && depth < MAX_DEPTH) {
            emit_tag_simple(vm, "else");
            gen_block(vm, depth + 1, 3, in_loop);
        }
        emit_tag_simple(vm, "endif");
        break;
    case 6:
        emit_tag_open(vm);
        buf_puts(&vm->out, "unless ");
        gen_condition(vm, depth);
        emit_tag_close(vm);
        gen_block(vm, depth + 1, 3, in_loop);
        emit_tag_simple(vm, "endunless");
        break;
    case 7: {
        emit_tag_open(vm);
        buf_puts(&vm->out, "case ");
        gen_atom(vm, depth);
        emit_tag_close(vm);
        unsigned branches = 1 + (next_byte(vm) % 2);
        for (unsigned i = 0; i < branches; i++) {
            emit_tag_open(vm);
            buf_puts(&vm->out, "when ");
            gen_atom(vm, depth);
            buf_puts(&vm->out, ", ");
            gen_atom(vm, depth);
            emit_tag_close(vm);
            gen_block(vm, depth + 1, 3, in_loop);
        }
        if (next_byte(vm) & 1) {
            emit_tag_simple(vm, "else");
            gen_block(vm, depth + 1, 3, in_loop);
        }
        emit_tag_simple(vm, "endcase");
        break;
    }
    case 8: {
        emit_tag_open(vm);
        buf_puts(&vm->out, "for x in ");
        if (next_byte(vm) & 1) {
            int n = snprintf(tmp, sizeof(tmp), "(1..%u)", 1U + (unsigned)(next_byte(vm) % 5));
            if (n > 0) buf_putn(&vm->out, (const uint8_t *)tmp, (size_t)n);
        } else {
            buf_puts(&vm->out, pick(vm, ITER_VARS, NUM_ITER_VARS));
        }
        if (next_byte(vm) & 1) {
            int n = snprintf(tmp, sizeof(tmp), " limit:%u", (unsigned)(next_byte(vm) % 4));
            if (n > 0) buf_putn(&vm->out, (const uint8_t *)tmp, (size_t)n);
        }
        if (next_byte(vm) & 1) {
            int n = snprintf(tmp, sizeof(tmp), " offset:%u", (unsigned)(next_byte(vm) % 3));
            if (n > 0) buf_putn(&vm->out, (const uint8_t *)tmp, (size_t)n);
        }
        if (next_byte(vm) & 1) {
            buf_puts(&vm->out, " reversed");
        }
        emit_tag_close(vm);
        gen_block(vm, depth + 1, 3, 1);
        if (next_byte(vm) & 1) {
            emit_tag_simple(vm, "else");
            gen_block(vm, depth + 1, 3, in_loop);
        }
        emit_tag_simple(vm, "endfor");
        break;
    }
    case 9: {
        emit_tag_open(vm);
        buf_puts(&vm->out, "tablerow x in ");
        buf_puts(&vm->out, (next_byte(vm) & 1) ? "(1..4)" : "arr");
        int n = snprintf(tmp, sizeof(tmp), " cols:%u limit:4", 1U + (unsigned)(next_byte(vm) % 3));
        if (n > 0) buf_putn(&vm->out, (const uint8_t *)tmp, (size_t)n);
        emit_tag_close(vm);
        gen_block(vm, depth + 1, 3, 1);
        emit_tag_simple(vm, "endtablerow");
        break;
    }
    case 10:
        if (in_loop) {
            switch (next_byte(vm) % 3) {
            case 0: emit_tag_simple(vm, "break"); break;
            case 1: emit_tag_simple(vm, "continue"); break;
            default:
                emit_tag_simple(vm, "ifchanged");
                gen_block(vm, depth + 1, 3, 1);
                emit_tag_simple(vm, "endifchanged");
                break;
            }
        } else {
            emit_tag_simple(vm, (next_byte(vm) & 1) ? "increment c" : "decrement c");
        }
        break;
    case 11:
        emit_tag_open(vm);
        buf_puts(&vm->out, "cycle ");
        if (next_byte(vm) & 1) buf_puts(&vm->out, "'g': ");
        gen_string_lit(vm);
        buf_puts(&vm->out, ", ");
        gen_string_lit(vm);
        buf_puts(&vm->out, ", ");
        gen_string_lit(vm);
        emit_tag_close(vm);
        break;
    case 12:
        emit_tag_simple(vm, "raw");
        buf_puts(&vm->out, pick(vm, RAW_TEXTS, NUM_RAW_TEXTS));
        buf_puts(&vm->out, "{{ raw_var }}{% if %}{% endraw %}");
        break;
    case 13:
        switch (next_byte(vm) % 3) {
        case 0:
            emit_tag_simple(vm, "comment");
            buf_puts(&vm->out, pick(vm, RAW_TEXTS, NUM_RAW_TEXTS));
            buf_puts(&vm->out, "{{ x }}");
            emit_tag_simple(vm, "endcomment");
            break;
        case 1:
            emit_tag_open(vm);
            buf_puts(&vm->out, "# ");
            emit_no_newline(vm, pick(vm, RAW_TEXTS, NUM_RAW_TEXTS));
            emit_tag_close(vm);
            break;
        default:
            emit_tag_simple(vm, "doc");
            buf_puts(&vm->out, "doc text");
            emit_tag_simple(vm, "enddoc");
            break;
        }
        break;
    case 14:
        gen_liquid_multiline(vm, depth);
        break;
    case 15:
        emit_tag_open(vm);
        buf_puts(&vm->out, "echo ");
        gen_filtered_atom(vm, depth);
        emit_tag_close(vm);
        break;
    case 16: {
        const char *p_name = pick(vm, PARTIALS, NUM_PARTIALS);
        emit_tag_open(vm);
        switch (next_byte(vm) % 4) {
        case 0:
            buf_puts(&vm->out, "render '");
            buf_puts(&vm->out, p_name);
            buf_puts(&vm->out, "', v: ");
            gen_atom(vm, depth);
            break;
        case 1:
            buf_puts(&vm->out, "render '");
            buf_puts(&vm->out, p_name);
            buf_puts(&vm->out, "' with ");
            gen_atom(vm, depth);
            buf_puts(&vm->out, " as v");
            break;
        case 2:
            buf_puts(&vm->out, "render '");
            buf_puts(&vm->out, p_name);
            buf_puts(&vm->out, "' for arr as v");
            break;
        default:
            buf_puts(&vm->out, "include '");
            buf_puts(&vm->out, p_name);
            buf_putc(&vm->out, '\'');
            break;
        }
        emit_tag_close(vm);
        break;
    }
    default:
        gen_edge_case(vm);
        break;
    }
}

size_t gen_render(const uint8_t *bc, size_t bc_len, uint8_t *out, size_t max_out) {
    if (!out || max_out == 0) return 0;

    out_buf_t o = { out, 0, max_out };
    if (!bc || bc_len == 0) {
        buf_puts(&o, "{{ str }}");
        return o.len;
    }

    liq_vm_t vm;
    vm.bc = bc;
    vm.bc_len = bc_len;
    vm.pos = 0;
    vm.stmts = 0;
    vm.out = o;
    vm.limit = max_out < MAX_OUT_BYTES ? max_out : MAX_OUT_BYTES;

    while (more(&vm)) {
        gen_stmt(&vm, 0, 0);
    }

    if (vm.out.len == 0) {
        buf_puts(&vm.out, "{{ str }}");
    }

    return vm.out.len;
}
