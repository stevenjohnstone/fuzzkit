/*
 * Compact Bytecode-to-YAML Generator Plugin (`libyaml_gen.so`)
 * for fuzzkit-libafl.
 *
 * Implements the shared `gen_render` C ABI loaded via `dlopen` by
 * `BytecodePluginMutator` in `engine/libafl/src/plugins.rs`:
 *
 *   size_t gen_render(const uint8_t *bc, size_t bc_len,
 *                     uint8_t *out, size_t max_out);
 *
 * Direct C port of `harnesses/psych_gen/yaml_gen.rb`: first 2 bytes are
 * forwarded verbatim as `harnesses/psych/harness.rb` load_flags + emit_flags;
 * remaining bytes drive a recursive YAML 1.1/1.2 AST/emitter VM.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define MAX_DEPTH 5
#define MAX_STEPS 48
#define MAX_OUT_BYTES 3800
#define MAX_ANCHORS 6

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

static inline void buf_puts(out_buf_t *o, const char *s) {
    size_t n = strlen(s);
    if (o->len >= o->cap || n == 0) return;
    size_t avail = o->cap - o->len;
    if (n > avail) n = avail;
    memcpy(o->buf + o->len, s, n);
    o->len += n;
}

static inline void buf_puts_rstrip(out_buf_t *o, const char *s) {
    size_t n = strlen(s);
    while (n > 0 && s[n - 1] == ' ') n--;
    if (o->len >= o->cap || n == 0) return;
    size_t avail = o->cap - o->len;
    if (n > avail) n = avail;
    memcpy(o->buf + o->len, s, n);
    o->len += n;
}

static inline void buf_put_indent(out_buf_t *o, unsigned depth) {
    for (unsigned i = 0; i < depth; i++) {
        buf_puts(o, "  ");
    }
}

static inline void buf_ensure_nl(out_buf_t *o, size_t body_start) {
    if (o->len <= body_start || o->buf[o->len - 1] != '\n') {
        buf_putc(o, '\n');
    }
}

static const char *const KEYS[] = {
    "a", "b", "key", "str", "members", "ivars", "<<", "yes", "no", "null", "~",
    "2026-12-14", ":sym", "@ivar", "foo-bar"
};
#define NUM_KEYS (sizeof(KEYS) / sizeof(KEYS[0]))

static const char *const TAGS[] = {
    "", "", "", "",
    "!!str", "!!int", "!!float", "!!bool", "!!null", "!!seq", "!!map",
    "!!merge", "!binary", "!!binary", "!omap", "!set",
    "!ruby/sym", "!ruby/regexp", "!ruby/range",
    "!ruby/object:Object", "!ruby/object:Time", "!ruby/struct:Struct",
    "!ruby/hash-with-ivars", "!ruby/data-with-ivars", "!ruby/data",
    "!e!custom", "!local"
};
#define NUM_TAGS (sizeof(TAGS) / sizeof(TAGS[0]))

static const char *const SCALARS[] = {
    "hello", "", "123", "-0x1f", "0o77", "1.5e+10", ".inf", "-.inf", ".nan",
    "true", "false", "null", "~", "yes", "no", "on", "off",
    "2026-12-14", "2026-12-14 12:34:56.789 Z", "3000-01-01 01:02:03",
    "YQ==", "/w==", "PDw=", "/abc/i", "1..10", ":foo", "a: b", "<<",
    "\"quoted\\n\\t\\u0041\\x42\"", "'single''quote'",
    "\"\\u0000\"", "\"\\ud83d\\ude80\"", "line1\n  line2"
};
#define NUM_SCALARS (sizeof(SCALARS) / sizeof(SCALARS[0]))

static const char *const BLOCK_STYLES[] = {
    "|", "|-", "|+", "|2", "|2+", ">", ">-", ">+", ">2"
};
#define NUM_BLOCK_STYLES (sizeof(BLOCK_STYLES) / sizeof(BLOCK_STYLES[0]))

static const char *const TAG_DIRECTIVES[] = {
    "%TAG !e! tag:example.com,2000:app/\n",
    "%TAG ! tag:yaml.org,2002:\n",
    "%TAG !! tag:yaml.org,2002:\n",
    "%TAG !r! tag:ruby.yaml.org,2002:\n"
};
#define NUM_TAG_DIRECTIVES (sizeof(TAG_DIRECTIVES) / sizeof(TAG_DIRECTIVES[0]))

typedef struct {
    const uint8_t *bc;
    size_t bc_len;
    size_t pos;
    size_t body_start;
    unsigned steps;
    unsigned num_anchors;
    out_buf_t *out;
} vm_t;

static inline int next_byte_opt(vm_t *vm) {
    if (vm->pos >= vm->bc_len) return -1;
    return (int)vm->bc[vm->pos++];
}

static inline uint8_t next_byte(vm_t *vm) {
    if (vm->pos >= vm->bc_len) return 0;
    return vm->bc[vm->pos++];
}

static inline const char *pick_str(vm_t *vm, const char *const *arr, size_t n) {
    int b = next_byte_opt(vm);
    if (b < 0) return arr[0];
    return arr[(size_t)b % n];
}

static void put_anchor_name(out_buf_t *o, unsigned idx) {
    char tmp[8];
    int n = snprintf(tmp, sizeof(tmp), "a%u", idx);
    if (n > 0) buf_puts(o, tmp);
}

static void pick_anchor_alias(vm_t *vm) {
    unsigned idx = next_byte(vm) % vm->num_anchors;
    buf_putc(vm->out, '*');
    put_anchor_name(vm->out, idx);
}

static void maybe_anchor_and_tag(vm_t *vm, char *buf, size_t buf_sz) {
    uint8_t b = next_byte(vm);
    buf[0] = '\0';
    size_t off = 0;

    if ((b & 0x07) == 1 && vm->num_anchors < MAX_ANCHORS) {
        unsigned idx = vm->num_anchors++;
        int n = snprintf(buf + off, buf_sz - off, "&a%u", idx);
        if (n > 0 && (size_t)n < buf_sz - off) off += (size_t)n;
    }

    const char *tag = TAGS[(b >> 3) % NUM_TAGS];
    if (tag[0]) {
        if (off > 0 && off + 1 < buf_sz) buf[off++] = ' ';
        int n = snprintf(buf + off, buf_sz - off, "%s", tag);
        if (n > 0 && (size_t)n < buf_sz - off) off += (size_t)n;
    }

    if (off > 0 && off + 1 < buf_sz) {
        buf[off++] = ' ';
        buf[off] = '\0';
    }
}

static void emit_node(vm_t *vm, unsigned depth, int is_inline);
static void emit_flow_mapping(vm_t *vm, unsigned depth);
static void emit_flow_sequence(vm_t *vm, unsigned depth);

static void emit_scalar(vm_t *vm, int is_inline) {
    char prefix[64];
    maybe_anchor_and_tag(vm, prefix, sizeof(prefix));
    const char *s = pick_str(vm, SCALARS, NUM_SCALARS);
    buf_puts(vm->out, prefix);
    buf_puts(vm->out, s);
    if (!is_inline) buf_putc(vm->out, '\n');
}

static void emit_alias_or_scalar(vm_t *vm, int is_inline) {
    if (vm->num_anchors > 0) {
        pick_anchor_alias(vm);
        if (!is_inline) buf_putc(vm->out, '\n');
    } else {
        emit_scalar(vm, is_inline);
    }
}

static void emit_block_scalar(vm_t *vm, unsigned depth) {
    char prefix[64];
    maybe_anchor_and_tag(vm, prefix, sizeof(prefix));
    const char *style = pick_str(vm, BLOCK_STYLES, NUM_BLOCK_STYLES);
    unsigned lines = (next_byte(vm) % 3) + 1;

    buf_puts(vm->out, prefix);
    buf_puts(vm->out, style);
    buf_putc(vm->out, '\n');

    for (unsigned i = 0; i < lines; i++) {
        if (vm->out->len >= vm->out->cap) break;
        buf_put_indent(vm->out, depth + 1);
        const char *s = pick_str(vm, SCALARS, NUM_SCALARS);
        for (const char *p = s; *p; p++) {
            buf_putc(vm->out, *p == '\n' ? ' ' : (uint8_t)*p);
        }
        buf_putc(vm->out, '\n');
    }
}

static void emit_flow_value(vm_t *vm, unsigned depth) {
    vm->steps++;
    switch (next_byte(vm) % 5) {
    case 0:
    case 1:
        buf_puts(vm->out, pick_str(vm, SCALARS, NUM_SCALARS));
        break;
    case 2:
        emit_flow_sequence(vm, depth);
        break;
    case 3:
        emit_flow_mapping(vm, depth);
        break;
    default:
        if (vm->num_anchors > 0) {
            pick_anchor_alias(vm);
        } else {
            char prefix[64];
            maybe_anchor_and_tag(vm, prefix, sizeof(prefix));
            buf_puts(vm->out, prefix);
            buf_puts(vm->out, pick_str(vm, SCALARS, NUM_SCALARS));
        }
        break;
    }
}

static void emit_flow_mapping(vm_t *vm, unsigned depth) {
    char prefix[64];
    maybe_anchor_and_tag(vm, prefix, sizeof(prefix));
    unsigned count = (next_byte(vm) % 3) + 1;
    buf_puts(vm->out, prefix);
    buf_putc(vm->out, '{');
    for (unsigned i = 0; i < count; i++) {
        if (vm->out->len >= vm->out->cap || vm->steps >= MAX_STEPS) break;
        if (i > 0) buf_puts(vm->out, ", ");
        buf_puts(vm->out, pick_str(vm, KEYS, NUM_KEYS));
        buf_puts(vm->out, ": ");
        if (depth + 1 >= MAX_DEPTH) {
            buf_puts(vm->out, pick_str(vm, SCALARS, NUM_SCALARS));
        } else {
            emit_flow_value(vm, depth + 1);
        }
    }
    buf_putc(vm->out, '}');
}

static void emit_flow_sequence(vm_t *vm, unsigned depth) {
    char prefix[64];
    maybe_anchor_and_tag(vm, prefix, sizeof(prefix));
    unsigned count = (next_byte(vm) % 4) + 1;
    buf_puts(vm->out, prefix);
    buf_putc(vm->out, '[');
    for (unsigned i = 0; i < count; i++) {
        if (vm->out->len >= vm->out->cap || vm->steps >= MAX_STEPS) break;
        if (i > 0) buf_puts(vm->out, ", ");
        if (depth + 1 >= MAX_DEPTH) {
            buf_puts(vm->out, pick_str(vm, SCALARS, NUM_SCALARS));
        } else {
            emit_flow_value(vm, depth + 1);
        }
    }
    buf_putc(vm->out, ']');
}

static void emit_block_mapping(vm_t *vm, unsigned depth, int is_inline) {
    char prefix[64];
    maybe_anchor_and_tag(vm, prefix, sizeof(prefix));
    unsigned count = (next_byte(vm) % 4) + 1;
    unsigned indent_depth = depth;

    if (is_inline) {
        if (prefix[0]) buf_puts_rstrip(vm->out, prefix);
        buf_putc(vm->out, '\n');
        indent_depth = depth + 1;
        depth++;
    } else if (prefix[0]) {
        buf_puts_rstrip(vm->out, prefix);
        buf_putc(vm->out, '\n');
    }

    for (unsigned i = 0; i < count; i++) {
        if (vm->out->len >= vm->out->cap || vm->steps >= MAX_STEPS) break;
        unsigned kmode = next_byte(vm) % 6;
        buf_put_indent(vm->out, indent_depth);
        switch (kmode) {
        case 0:
        case 1:
        case 2:
            buf_puts(vm->out, pick_str(vm, KEYS, NUM_KEYS));
            buf_puts(vm->out, ": ");
            emit_node(vm, depth + 1, 1);
            buf_ensure_nl(vm->out, vm->body_start);
            break;
        case 3:
            buf_puts(vm->out, "<<: ");
            if (vm->num_anchors > 0 && (next_byte(vm) & 1) == 0) {
                pick_anchor_alias(vm);
                buf_putc(vm->out, '\n');
            } else if (vm->num_anchors > 0) {
                buf_putc(vm->out, '[');
                pick_anchor_alias(vm);
                buf_puts(vm->out, ", ");
                pick_anchor_alias(vm);
                buf_puts(vm->out, "]\n");
            } else {
                emit_flow_mapping(vm, depth + 1);
                buf_putc(vm->out, '\n');
            }
            break;
        case 4:
            buf_puts(vm->out, "? ");
            emit_flow_sequence(vm, depth + 1);
            buf_putc(vm->out, '\n');
            buf_put_indent(vm->out, indent_depth);
            buf_puts(vm->out, ": ");
            emit_node(vm, depth + 1, 1);
            buf_ensure_nl(vm->out, vm->body_start);
            break;
        default: {
            const char *tag = pick_str(vm, TAGS, NUM_TAGS);
            if (tag[0]) {
                buf_puts(vm->out, tag);
                buf_putc(vm->out, ' ');
            }
            buf_puts(vm->out, pick_str(vm, KEYS, NUM_KEYS));
            buf_puts(vm->out, ": ");
            emit_node(vm, depth + 1, 1);
            buf_ensure_nl(vm->out, vm->body_start);
            break;
        }
        }
    }
}

static void emit_block_sequence(vm_t *vm, unsigned depth, int is_inline) {
    char prefix[64];
    maybe_anchor_and_tag(vm, prefix, sizeof(prefix));
    unsigned count = (next_byte(vm) % 4) + 1;
    unsigned indent_depth = depth;

    if (is_inline) {
        if (prefix[0]) buf_puts_rstrip(vm->out, prefix);
        buf_putc(vm->out, '\n');
        indent_depth = depth + 1;
        depth++;
    } else if (prefix[0]) {
        buf_puts_rstrip(vm->out, prefix);
        buf_putc(vm->out, '\n');
    }

    for (unsigned i = 0; i < count; i++) {
        if (vm->out->len >= vm->out->cap || vm->steps >= MAX_STEPS) break;
        buf_put_indent(vm->out, indent_depth);
        buf_puts(vm->out, "- ");
        emit_node(vm, depth + 1, 1);
        buf_ensure_nl(vm->out, vm->body_start);
    }
}

static void emit_tagged_special(vm_t *vm, int is_inline) {
    switch (next_byte(vm) % 6) {
    case 0:
        buf_puts(vm->out, "!ruby/range {begin: 1, end: 5, excl: false}");
        break;
    case 1:
        buf_puts(vm->out, "!ruby/regexp /foo[a-z]+/i");
        break;
    case 2:
        buf_puts(vm->out, "!binary |\n  SGVsbG8gd29ybGQ=\n");
        return;
    case 3:
        buf_puts(vm->out, "!omap [a: 1, b: 2]");
        break;
    case 4:
        buf_puts(vm->out, "!set {a: null, b: null}");
        break;
    default:
        buf_puts(vm->out, "!ruby/hash-with-ivars {elements: {a: 1}, ivars: {'@x': 2}}");
        break;
    }
    if (!is_inline) buf_putc(vm->out, '\n');
}

static void emit_json_hybrid(vm_t *vm, unsigned depth, int is_inline) {
    unsigned mode = next_byte(vm) % 4;
    char prefix[64];
    maybe_anchor_and_tag(vm, prefix, sizeof(prefix));
    const char *sep = (mode == 1) ? "\t" : "";
    unsigned count = (next_byte(vm) % 4) + 1;

    buf_puts(vm->out, prefix);
    buf_putc(vm->out, '{');
    for (unsigned i = 0; i < count; i++) {
        if (vm->out->len >= vm->out->cap || vm->steps >= MAX_STEPS) break;
        if (i > 0) {
            buf_putc(vm->out, ',');
            buf_puts(vm->out, sep);
        }
        const char *key = pick_str(vm, KEYS, NUM_KEYS);
        if (mode == 2 && i == 0) {
            buf_puts(vm->out, key);
            buf_puts(vm->out, ":1");
            continue;
        }
        buf_putc(vm->out, '"');
        buf_puts(vm->out, key);
        buf_puts(vm->out, "\":");
        buf_puts(vm->out, sep);

        unsigned vkind = next_byte(vm) % 6;
        switch (vkind) {
        case 0:
            buf_puts(vm->out, pick_str(vm, SCALARS, NUM_SCALARS));
            break;
        case 1:
            buf_puts(vm->out, "\"\\u0041\\/\\x41\\N\\_\\L\\P\"");
            break;
        case 2:
            if (vm->num_anchors > 0) {
                pick_anchor_alias(vm);
            } else {
                buf_puts(vm->out, "[1,2,true,null]");
            }
            break;
        case 3:
            if (vm->num_anchors < MAX_ANCHORS) {
                unsigned idx = vm->num_anchors++;
                buf_putc(vm->out, '&');
                put_anchor_name(vm->out, idx);
                buf_puts(vm->out, " [1,2]");
            } else {
                buf_puts(vm->out, "{\"nested\":true}");
            }
            break;
        case 4: {
            const char *tag = pick_str(vm, TAGS, NUM_TAGS);
            if (tag[0]) {
                buf_puts(vm->out, tag);
                buf_puts(vm->out, " 123");
            } else {
                buf_puts(vm->out, "123");
            }
            break;
        }
        default:
            if (depth + 1 < MAX_DEPTH) {
                emit_flow_value(vm, depth + 1);
            } else {
                buf_puts(vm->out, "null");
            }
            break;
        }
    }
    buf_putc(vm->out, '}');
    if (!is_inline) buf_putc(vm->out, '\n');
}

static void emit_node(vm_t *vm, unsigned depth, int is_inline) {
    if (vm->out->len >= vm->out->cap) return;

    vm->steps++;
    if (depth >= MAX_DEPTH || vm->steps >= MAX_STEPS || vm->pos >= vm->bc_len) {
        emit_scalar(vm, is_inline);
        return;
    }

    unsigned op = next_byte(vm) % 10;
    switch (op) {
    case 0:
    case 1: emit_scalar(vm, is_inline); break;
    case 2: emit_block_mapping(vm, depth, is_inline); break;
    case 3: emit_flow_mapping(vm, depth); break;
    case 4: emit_block_sequence(vm, depth, is_inline); break;
    case 5: emit_flow_sequence(vm, depth); break;
    case 6: emit_block_scalar(vm, depth); break;
    case 7: emit_alias_or_scalar(vm, is_inline); break;
    case 8: emit_tagged_special(vm, is_inline); break;
    default: emit_json_hybrid(vm, depth, is_inline); break;
    }
}

size_t gen_render(const uint8_t *bc, size_t bc_len, uint8_t *out, size_t max_out) {
    if (!out || max_out == 0) return 0;

    size_t cap = max_out < (2 + MAX_OUT_BYTES) ? max_out : (2 + MAX_OUT_BYTES);
    out_buf_t o = { out, 0, cap };

    if (bc && bc_len >= 2) {
        buf_putc(&o, bc[0]);
        buf_putc(&o, bc[1]);
    } else {
        buf_putc(&o, 0x00);
        buf_putc(&o, 0x00);
    }

    size_t body_start = o.len;
    if (!bc || bc_len <= 2) {
        buf_puts(&o, "---\na: 1\n");
        return o.len;
    }

    vm_t vm = { bc + 2, bc_len - 2, 0, body_start, 0, 0, &o };
    uint8_t hdr = next_byte(&vm);
    int has_dir = 0;

    if ((hdr & 0x03) == 1) {
        buf_puts(&o, "%YAML 1.1\n");
        has_dir = 1;
    } else if ((hdr & 0x03) == 2) {
        buf_puts(&o, "%YAML 1.2\n");
        has_dir = 1;
    }
    if ((hdr & 0x04) != 0) {
        buf_puts(&o, pick_str(&vm, TAG_DIRECTIVES, NUM_TAG_DIRECTIVES));
        has_dir = 1;
    }

    unsigned doc_count = ((hdr >> 3) & 0x03) + 1;
    if (doc_count > 2) doc_count = 2;

    for (unsigned di = 0; di < doc_count; di++) {
        if (o.len >= o.cap) break;
        if (di > 0 || has_dir || (hdr & 0x20) != 0) {
            buf_puts(&o, "---\n");
        }
        emit_node(&vm, 0, 0);
        buf_ensure_nl(&o, body_start);
        if ((hdr & 0x40) != 0) {
            buf_puts(&o, "...\n");
        }
    }

    if (o.len == body_start) {
        buf_puts(&o, "---\n");
    }
    return o.len;
}
