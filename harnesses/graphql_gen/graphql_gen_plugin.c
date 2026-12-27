/*
 * Compact Bytecode-to-GraphQL Generator Plugin (`libgraphql_gen.so`) for fuzzkit-libafl.
 *
 * Implements the shared `gen_render` C ABI loaded via `dlopen` by
 * `BytecodePluginMutator` in `engine/libafl/src/plugins.rs`:
 *
 *   size_t gen_render(const uint8_t *bc, size_t bc_len,
 *                     uint8_t *out, size_t max_out);
 *
 * Direct C port of `harnesses/graphql_gen/graphql_gen.rb`: deterministically
 * decodes compact bytecode into valid & borderline GraphQL documents covering
 * operations, variables, aliases, arguments, directives, fragments, all value
 * kinds (including block strings and unicode escapes), and SDL definitions.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define MAX_DEPTH 4
#define MAX_DEFS 4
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

static const char *const FIELDS[] = {
    "ping", "user", "users", "search", "node", "echo", "lookup", "id",
    "name", "role", "friend", "friends", "bio", "title", "author", "score",
    "rating", "updateName", "postAdded", "__typename", "__schema", "__type"
};
#define NUM_FIELDS (sizeof(FIELDS) / sizeof(FIELDS[0]))

static const char *const ALIASES[] = { "a", "b", "c", "a0", "f1", "x_y" };
#define NUM_ALIASES (sizeof(ALIASES) / sizeof(ALIASES[0]))

static const char *const TYPES[] = {
    "User", "Post", "Node", "Query", "Mutation", "SearchResult",
    "FilterInput", "OneOfInput", "RoleEnum", "String", "Int", "Float",
    "Boolean", "ID", "BigInt", "JSON", "ISO8601DateTime"
};
#define NUM_TYPES (sizeof(TYPES) / sizeof(TYPES[0]))

static const char *const FRAGS[] = { "F0", "F1", "F2", "U" };
#define NUM_FRAGS (sizeof(FRAGS) / sizeof(FRAGS[0]))

static const char *const VARS[] = {
    "id", "s", "n", "f", "b", "role", "filter", "big", "meta", "at", "one"
};
#define NUM_VARS (sizeof(VARS) / sizeof(VARS[0]))

static const char *const ENUMS[] = { "ADMIN", "USER", "GUEST", "A", "B" };
#define NUM_ENUMS (sizeof(ENUMS) / sizeof(ENUMS[0]))

static const char *const INTS[] = {
    "0", "1", "-1", "2", "42", "2147483647", "-2147483648", "9999999999999999999"
};
#define NUM_INTS (sizeof(INTS) / sizeof(INTS[0]))

static const char *const FLOATS[] = {
    "0.0", "1.5", "-3.14", "1e10", "1.5e-3", "1E+308", "1e309"
};
#define NUM_FLOATS (sizeof(FLOATS) / sizeof(FLOATS[0]))

static const char *const STRINGS[] = {
    "", "a", "hi", "hello\\nworld", "a\\tb\\\\c\\\"d",
    "\\u0041", "\\u{1F600}", "\\u{0}", "\\uD83D\\uDE00",
    "\\uD800", "\\u{110000}", "\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E"
};
#define NUM_STRINGS (sizeof(STRINGS) / sizeof(STRINGS[0]))

static const char *const ARG_NAMES[] = {
    "id", "q", "s", "n", "f", "b", "role", "limit", "short", "tags",
    "filter", "nested", "name", "if", "reason", "x", "input", "big",
    "meta", "at", "byId", "byName", "byNum"
};
#define NUM_ARG_NAMES (sizeof(ARG_NAMES) / sizeof(ARG_NAMES[0]))

static const char *const OP_NAMES[] = { "Q", "M", "S", "Op0", "Op1" };
#define NUM_OP_NAMES (sizeof(OP_NAMES) / sizeof(OP_NAMES[0]))

static const char *const OP_KINDS[] = { "query", "query", "mutation", "subscription" };
#define NUM_OP_KINDS (sizeof(OP_KINDS) / sizeof(OP_KINDS[0]))

typedef struct {
    const uint8_t *bc;
    size_t bc_len;
    size_t pos;
    out_buf_t out;
    size_t limit;
} gql_vm_t;

static inline uint8_t next_byte(gql_vm_t *vm) {
    if (vm->pos >= vm->bc_len) return 0;
    return vm->bc[vm->pos++];
}

static inline const char *pick(gql_vm_t *vm, const char *const *arr, size_t n) {
    return arr[next_byte(vm) % n];
}

static void gen_value(gql_vm_t *vm, unsigned depth) {
    switch (next_byte(vm) % 10) {
    case 0:
        buf_puts(&vm->out, pick(vm, INTS, NUM_INTS));
        break;
    case 1:
        buf_puts(&vm->out, pick(vm, FLOATS, NUM_FLOATS));
        break;
    case 2:
        buf_putc(&vm->out, '"');
        buf_puts(&vm->out, pick(vm, STRINGS, NUM_STRINGS));
        buf_putc(&vm->out, '"');
        break;
    case 3: {
        const char *s = pick(vm, STRINGS, NUM_STRINGS);
        buf_puts(&vm->out, "\"\"\"\n  ");
        for (const char *p = s; *p; p++) {
            if (*p == '\\') {
                buf_puts(&vm->out, "\\\\");
            } else {
                buf_putc(&vm->out, (uint8_t)*p);
            }
        }
        buf_puts(&vm->out, "\n  \\\"\"\" inside\n\"\"\"");
        break;
    }
    case 4:
        buf_puts(&vm->out, (next_byte(vm) & 1) ? "true" : "false");
        break;
    case 5:
        buf_puts(&vm->out, "null");
        break;
    case 6:
        buf_puts(&vm->out, pick(vm, ENUMS, NUM_ENUMS));
        break;
    case 7:
        buf_putc(&vm->out, '$');
        buf_puts(&vm->out, pick(vm, VARS, NUM_VARS));
        break;
    case 8: {
        if (depth >= 2) {
            buf_puts(&vm->out, "[]");
            break;
        }
        unsigned n = next_byte(vm) % 4;
        buf_putc(&vm->out, '[');
        for (unsigned i = 0; i < n; i++) {
            if (i > 0) buf_puts(&vm->out, ", ");
            gen_value(vm, depth + 1);
        }
        buf_putc(&vm->out, ']');
        break;
    }
    default: {
        if (depth >= 2) {
            buf_puts(&vm->out, "{}");
            break;
        }
        unsigned n = next_byte(vm) % 3;
        buf_puts(&vm->out, "{ ");
        for (unsigned i = 0; i < n; i++) {
            if (i > 0) buf_puts(&vm->out, ", ");
            buf_puts(&vm->out, pick(vm, ARG_NAMES, NUM_ARG_NAMES));
            buf_puts(&vm->out, ": ");
            gen_value(vm, depth + 1);
        }
        buf_puts(&vm->out, " }");
        break;
    }
    }
}

static void gen_directives(gql_vm_t *vm) {
    unsigned n = next_byte(vm) % 3;
    for (unsigned i = 0; i < n; i++) {
        switch (next_byte(vm) % 3) {
        case 0:
            buf_puts(&vm->out, " @include(if: ");
            buf_puts(&vm->out, (next_byte(vm) & 1) ? "true" : "$b");
            buf_putc(&vm->out, ')');
            break;
        case 1:
            buf_puts(&vm->out, " @skip(if: ");
            buf_puts(&vm->out, (next_byte(vm) & 1) ? "false" : "$b");
            buf_putc(&vm->out, ')');
            break;
        default:
            buf_puts(&vm->out, " @custom(x: ");
            gen_value(vm, 2);
            buf_putc(&vm->out, ')');
            break;
        }
    }
}

static void gen_args(gql_vm_t *vm, unsigned depth) {
    unsigned n = next_byte(vm) % 3;
    if (n == 0) return;
    buf_putc(&vm->out, '(');
    for (unsigned i = 0; i < n; i++) {
        if (i > 0) buf_puts(&vm->out, ", ");
        buf_puts(&vm->out, pick(vm, ARG_NAMES, NUM_ARG_NAMES));
        buf_puts(&vm->out, ": ");
        gen_value(vm, depth);
    }
    buf_putc(&vm->out, ')');
}

static void gen_selection_set(gql_vm_t *vm, unsigned depth) {
    if (depth >= MAX_DEPTH) return;
    unsigned n = 1 + (next_byte(vm) % 4);
    buf_puts(&vm->out, "{ ");
    for (unsigned i = 0; i < n; i++) {
        if (i > 0) buf_putc(&vm->out, ' ');
        switch (next_byte(vm) % 6) {
        case 0: case 1: case 2:
            if ((next_byte(vm) % 4) == 0) {
                buf_puts(&vm->out, pick(vm, ALIASES, NUM_ALIASES));
                buf_puts(&vm->out, ": ");
            }
            buf_puts(&vm->out, pick(vm, FIELDS, NUM_FIELDS));
            gen_args(vm, depth + 1);
            gen_directives(vm);
            if ((next_byte(vm) % 3) == 0 && depth + 1 < MAX_DEPTH) {
                buf_putc(&vm->out, ' ');
                gen_selection_set(vm, depth + 1);
            }
            break;
        case 3:
            buf_puts(&vm->out, "...");
            buf_puts(&vm->out, pick(vm, FRAGS, NUM_FRAGS));
            gen_directives(vm);
            break;
        case 4:
            buf_puts(&vm->out, "... on ");
            buf_puts(&vm->out, pick(vm, TYPES, NUM_TYPES));
            gen_directives(vm);
            buf_putc(&vm->out, ' ');
            gen_selection_set(vm, depth + 1);
            break;
        default:
            buf_puts(&vm->out, "...");
            gen_directives(vm);
            buf_putc(&vm->out, ' ');
            gen_selection_set(vm, depth + 1);
            break;
        }
    }
    buf_puts(&vm->out, " }");
}

static void gen_type_ref(gql_vm_t *vm, unsigned depth) {
    const char *base = pick(vm, TYPES, NUM_TYPES);
    if ((next_byte(vm) % 4) == 0 && depth < 2) {
        buf_putc(&vm->out, '[');
        gen_type_ref(vm, depth + 1);
        buf_putc(&vm->out, ']');
    } else {
        buf_puts(&vm->out, base);
    }
    if (next_byte(vm) & 1) {
        buf_putc(&vm->out, '!');
    }
}

static void gen_var_defs(gql_vm_t *vm) {
    unsigned n = next_byte(vm) % 4;
    if (n == 0) return;
    buf_putc(&vm->out, '(');
    for (unsigned i = 0; i < n; i++) {
        if (i > 0) buf_puts(&vm->out, ", ");
        buf_putc(&vm->out, '$');
        buf_puts(&vm->out, pick(vm, VARS, NUM_VARS));
        buf_puts(&vm->out, ": ");
        gen_type_ref(vm, 0);
        if ((next_byte(vm) % 3) == 0) {
            buf_puts(&vm->out, " = ");
            gen_value(vm, 2);
        }
    }
    buf_putc(&vm->out, ')');
}

static void gen_sdl(gql_vm_t *vm) {
    int has_desc = (next_byte(vm) % 3) == 0;
    int has_ext = (next_byte(vm) % 4) == 0;
    unsigned kind = next_byte(vm) % 8;

    if (has_desc) buf_puts(&vm->out, "\"desc\" ");
    if (has_ext && kind != 7) buf_puts(&vm->out, "extend ");

    char id[8];
    switch (kind) {
    case 0: {
        unsigned impl_k = next_byte(vm) % 3;
        snprintf(id, sizeof(id), "T%u", (unsigned)(next_byte(vm) % 3));
        buf_puts(&vm->out, "type ");
        buf_puts(&vm->out, id);
        if (impl_k == 1) buf_puts(&vm->out, " implements Node");
        else if (impl_k == 2) buf_puts(&vm->out, " implements Node & I0");
        gen_directives(vm);
        buf_puts(&vm->out, " { a: ");
        gen_type_ref(vm, 0);
        buf_puts(&vm->out, " b(x: Int = 1): String }");
        break;
    }
    case 1:
        snprintf(id, sizeof(id), "I%u", (unsigned)(next_byte(vm) % 3));
        buf_puts(&vm->out, "interface ");
        buf_puts(&vm->out, id);
        buf_puts(&vm->out, " { id: ID! }");
        break;
    case 2:
        snprintf(id, sizeof(id), "U%u", (unsigned)(next_byte(vm) % 3));
        buf_puts(&vm->out, "union ");
        buf_puts(&vm->out, id);
        buf_puts(&vm->out, " = User | Post");
        break;
    case 3:
        snprintf(id, sizeof(id), "E%u", (unsigned)(next_byte(vm) % 3));
        buf_puts(&vm->out, "enum ");
        buf_puts(&vm->out, id);
        buf_puts(&vm->out, " { A B C }");
        break;
    case 4: {
        int one_of = (next_byte(vm) % 3) == 0;
        snprintf(id, sizeof(id), "In%u", (unsigned)(next_byte(vm) % 3));
        buf_puts(&vm->out, "input ");
        buf_puts(&vm->out, id);
        if (one_of) buf_puts(&vm->out, " @oneOf");
        buf_puts(&vm->out, " { a: Int = 0 b: ");
        gen_type_ref(vm, 0);
        buf_puts(&vm->out, " }");
        break;
    }
    case 5:
        snprintf(id, sizeof(id), "S%u", (unsigned)(next_byte(vm) % 3));
        buf_puts(&vm->out, "scalar ");
        buf_puts(&vm->out, id);
        gen_directives(vm);
        break;
    case 6:
        buf_puts(&vm->out, "schema");
        gen_directives(vm);
        buf_puts(&vm->out, " { query: Query mutation: Mutation subscription: Subscription }");
        break;
    default: {
        int rep = (next_byte(vm) & 1) != 0;
        snprintf(id, sizeof(id), "d%u", (unsigned)(next_byte(vm) % 3));
        buf_puts(&vm->out, "directive @");
        buf_puts(&vm->out, id);
        buf_puts(&vm->out, "(x: Int = 1) ");
        if (rep) buf_puts(&vm->out, "repeatable ");
        buf_puts(&vm->out, "on FIELD | FRAGMENT_SPREAD | QUERY");
        break;
    }
    }
}

static void gen_def(gql_vm_t *vm) {
    if ((next_byte(vm) % 5) == 0) {
        buf_puts(&vm->out, "# comment\n");
    }
    switch (next_byte(vm) % 6) {
    case 0:
        gen_selection_set(vm, 0);
        break;
    case 1: case 2:
        buf_puts(&vm->out, pick(vm, OP_KINDS, NUM_OP_KINDS));
        if (next_byte(vm) & 1) {
            buf_putc(&vm->out, ' ');
            buf_puts(&vm->out, pick(vm, OP_NAMES, NUM_OP_NAMES));
        }
        gen_var_defs(vm);
        gen_directives(vm);
        buf_putc(&vm->out, ' ');
        gen_selection_set(vm, 0);
        break;
    case 3: case 4:
        buf_puts(&vm->out, "fragment ");
        buf_puts(&vm->out, pick(vm, FRAGS, NUM_FRAGS));
        buf_puts(&vm->out, " on ");
        buf_puts(&vm->out, pick(vm, TYPES, NUM_TYPES));
        gen_directives(vm);
        buf_putc(&vm->out, ' ');
        gen_selection_set(vm, 0);
        break;
    default:
        gen_sdl(vm);
        break;
    }
}

size_t gen_render(const uint8_t *bc, size_t bc_len, uint8_t *out, size_t max_out) {
    if (!out || max_out == 0) return 0;

    gql_vm_t vm;
    vm.bc = bc;
    vm.bc_len = bc ? bc_len : 0;
    vm.pos = 0;
    vm.out.buf = out;
    vm.out.len = 0;
    vm.out.cap = max_out;
    vm.limit = max_out < MAX_OUT_BYTES ? max_out : MAX_OUT_BYTES;

    unsigned n = 1 + (next_byte(&vm) % MAX_DEFS);
    for (unsigned i = 0; i < n && vm.out.len < vm.limit; i++) {
        gen_def(&vm);
        buf_putc(&vm.out, '\n');
    }

    return vm.out.len;
}
