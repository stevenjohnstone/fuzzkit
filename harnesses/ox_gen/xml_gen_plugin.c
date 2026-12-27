/*
 * Compact Bytecode-to-XML Generator Plugin (`libxmlgen.so`) for fuzzkit-libafl.
 *
 * Implements the shared `gen_render` C ABI loaded via `dlopen` by
 * `BytecodePluginMutator` in `engine/libafl/src/plugins.rs`:
 *
 *   size_t gen_render(const uint8_t *bc, size_t bc_len,
 *                     uint8_t *out, size_t max_out);
 *
 * Direct C port of `harnesses/ox_gen/xml_gen.rb`: interprets a short bytecode
 * stream as an instruction sequence emitting well-formed (and occasionally
 * subtly malformed) XML documents with balanced tags, namespaces, DOCTYPEs,
 * attributes, CDATA, comments, PIs, character references, and Ox `:limited`
 * object-XML tags.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define MAX_STEPS 96
#define MAX_DEPTH 12
#define MAX_ATTRS_TRACK 16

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
    if (o->len >= o->cap) return;
    size_t avail = o->cap - o->len;
    if (n > avail) n = avail;
    memcpy(o->buf + o->len, s, n);
    o->len += n;
}

static inline void buf_putn(out_buf_t *o, const uint8_t *s, size_t n) {
    if (o->len >= o->cap || n == 0) return;
    size_t avail = o->cap - o->len;
    if (n > avail) n = avail;
    memcpy(o->buf + o->len, s, n);
    o->len += n;
}

static const char *const TAGS[] = {
    "root", "item", "node", "doc", "ns:el", "a:b", "caf\xC3\xA9",
    "a", "h", "i", "f", "s", "t", "m", "x", "k", "z", "y", "n", "o"
};
#define NUM_TAGS (sizeof(TAGS) / sizeof(TAGS[0]))

static const char *const ATTR_NAMES[] = {
    "id", "name", "type", "ns:attr", "a:x", "xmlns", "xmlns:ns", "xmlns:a",
    "xml:space", "xml:lang", "c", "v", "\xE5\x90\x8D\xE5\x89\x8D", "k",
    "data-x", "empty"
};
#define NUM_ATTR_NAMES (sizeof(ATTR_NAMES) / sizeof(ATTR_NAMES[0]))

static const char *const ATTR_VALS[] = {
    "1", "", "test", "http://example.com/ns", "http://example.com/a",
    "preserve", "en", "a&amp;b", "&#65;&#x42;", "x&#x09;y",
    "a'b", "a\"b", "  spaced  ", "line1\r\nline2", "\xE5\x80\xA4", "Object"
};
#define NUM_ATTR_VALS (sizeof(ATTR_VALS) / sizeof(ATTR_VALS[0]))

static const char *const TEXT_CHUNKS[] = {
    "hello", "42", "-99", "3.14", "1e-5", "2026-12-13T00:00:00Z",
    "YWJj", "sym", "key1", "a&amp;b&lt;c&gt;d&quot;e&apos;f",
    "&#65;&#x42;&#x1F600;", "\xE3\x81\x93\xE3\x82\x93\xE3\x81\xAB\xE3\x81\xA1\xE3\x81\xAF",
    "line1\r\nline2", "  leading and trailing  ", "]]&gt;", "a &amp; b"
};
#define NUM_TEXT_CHUNKS (sizeof(TEXT_CHUNKS) / sizeof(TEXT_CHUNKS[0]))

static const char *const CDATA_CHUNKS[] = {
    "<not>a&tag;</not>", "plain cdata", "a&amp;b&#65;", "]]", "line1\r\nline2",
    "<!-- not a comment -->", "<?not pi?>", "\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E"
};
#define NUM_CDATA_CHUNKS (sizeof(CDATA_CHUNKS) / sizeof(CDATA_CHUNKS[0]))

static const char *const PI_TARGETS[] = { "pi", "xml-stylesheet", "target", "proc" };
#define NUM_PI_TARGETS (sizeof(PI_TARGETS) / sizeof(PI_TARGETS[0]))

static const char *const PI_DATA[] = {
    "", "data", "type=\"text/xsl\" href=\"a.xsl\"", "a?b", "x = 1"
};
#define NUM_PI_DATA (sizeof(PI_DATA) / sizeof(PI_DATA[0]))

static const char *const COMMENTS[] = {
    " comment ", " a - b ", " <tag> &amp; ", "", "line1\r\nline2"
};
#define NUM_COMMENTS (sizeof(COMMENTS) / sizeof(COMMENTS[0]))

static const char *const DOCTYPES[] = {
    "<!DOCTYPE root [<!ELEMENT root ANY>]>",
    "<!DOCTYPE root [<!ELEMENT root (#PCDATA)><!ATTLIST root id CDATA #IMPLIED>]>",
    "<!DOCTYPE doc [<!ENTITY x \"val\">]>",
    "<!DOCTYPE a>"
};
#define NUM_DOCTYPES (sizeof(DOCTYPES) / sizeof(DOCTYPES[0]))

static const char *const PROLOGS[] = {
    "",
    "<?xml version=\"1.0\"?>",
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>",
    "\xEF\xBB\xBF<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
};
#define NUM_PROLOGS (sizeof(PROLOGS) / sizeof(PROLOGS[0]))

static size_t format_attrs(out_buf_t *o, const uint8_t *bc, size_t bc_len,
                           size_t pos, unsigned count) {
    uint32_t used_mask = 0;
    unsigned used_count = 0;
    for (unsigned i = 0; i < count; i++) {
        if (pos + 1 >= bc_len) break;
        size_t an_idx = bc[pos] % NUM_ATTR_NAMES;
        uint8_t av_b = bc[pos + 1];
        pos += 2;

        const char *an = ATTR_NAMES[an_idx];
        int dup = (used_mask & (1U << an_idx)) != 0;
        used_mask |= (1U << an_idx);
        used_count++;

        buf_putc(o, ' ');
        buf_puts(o, an);
        if (dup && (av_b & 0x80) == 0) {
            char suffix[8];
            int sn = snprintf(suffix, sizeof(suffix), "%u", used_count);
            if (sn > 0) buf_putn(o, (const uint8_t *)suffix, (size_t)sn);
        }
        buf_putc(o, '=');

        char quote = (av_b & 0x40) == 0 ? '"' : '\'';
        buf_putc(o, (uint8_t)quote);
        const char *val = ATTR_VALS[av_b % NUM_ATTR_VALS];
        for (const char *p = val; *p; p++) {
            if (*p == quote) {
                buf_puts(o, quote == '"' ? "&quot;" : "&apos;");
            } else {
                buf_putc(o, (uint8_t)*p);
            }
        }
        buf_putc(o, (uint8_t)quote);
    }
    return pos;
}

static void emit_sanitized(out_buf_t *o, const uint8_t *src, size_t len) {
    for (size_t i = 0; i < len; i++) {
        uint8_t c = src[i];
        if (c < 0x20 || c >= 0x7F || c == '<' || c == '>' || c == '&' || c == '"' || c == '\'') {
            buf_putc(o, 'x');
        } else {
            buf_putc(o, c);
        }
    }
}

size_t gen_render(const uint8_t *bc, size_t bc_len, uint8_t *out, size_t max_out) {
    if (!out || max_out == 0) return 0;
    out_buf_t o = { out, 0, max_out };

    if (!bc || bc_len == 0) {
        buf_puts(&o, "<root/>");
        return o.len;
    }

    /* Reserve tail space so closing tags always fit inside max_out. */
    size_t body_limit = max_out > 160 ? max_out - 160 : max_out / 2;

    size_t pos = 0;
    uint8_t hdr = bc[pos++];
    const char *prolog = PROLOGS[hdr % NUM_PROLOGS];
    if (prolog[0]) buf_puts(&o, prolog);
    if (hdr & 0x20) {
        buf_puts(&o, DOCTYPES[(hdr >> 3) % NUM_DOCTYPES]);
    }
    if (hdr & 0x40) {
        buf_puts(&o, "<!--");
        buf_puts(&o, COMMENTS[hdr % NUM_COMMENTS]);
        buf_puts(&o, "-->");
    }

    uint8_t root_b = pos < bc_len ? bc[pos++] : 0;
    const char *root_tag = TAGS[root_b % NUM_TAGS];
    unsigned root_nattrs = (root_b >> 5) & 0x03;

    buf_putc(&o, '<');
    buf_puts(&o, root_tag);
    int ns_declared = (strncmp(root_tag, "ns:", 3) == 0);
    int a_declared  = (strncmp(root_tag, "a:", 2) == 0);
    if (ns_declared) buf_puts(&o, " xmlns:ns=\"http://example.com/ns\"");
    if (a_declared)  buf_puts(&o, " xmlns:a=\"http://example.com/a\"");
    pos = format_attrs(&o, bc, bc_len, pos, root_nattrs);
    buf_putc(&o, '>');

    const char *stack[MAX_DEPTH];
    size_t depth = 0;
    stack[depth++] = root_tag;

    for (unsigned step = 0; step < MAX_STEPS && pos < bc_len && o.len < body_limit; step++) {
        uint8_t op = bc[pos++];
        unsigned kind = op & 0x0F;
        unsigned arg  = (op >> 4) & 0x0F;

        switch (kind) {
        case 0: case 1: case 2: {
            if (depth >= MAX_DEPTH) break;
            uint8_t tag_b = pos < bc_len ? bc[pos++] : (uint8_t)arg;
            const char *tag = TAGS[tag_b % NUM_TAGS];
            buf_putc(&o, '<');
            buf_puts(&o, tag);
            if (strncmp(tag, "ns:", 3) == 0 && !ns_declared) {
                buf_puts(&o, " xmlns:ns=\"http://example.com/ns\"");
            } else if (strncmp(tag, "a:", 2) == 0 && !a_declared) {
                buf_puts(&o, " xmlns:a=\"http://example.com/a\"");
            }
            pos = format_attrs(&o, bc, bc_len, pos, arg & 0x03);
            buf_putc(&o, '>');
            stack[depth++] = tag;
            break;
        }
        case 3: case 4: {
            uint8_t tag_b = pos < bc_len ? bc[pos++] : (uint8_t)arg;
            const char *tag = TAGS[tag_b % NUM_TAGS];
            buf_putc(&o, '<');
            buf_puts(&o, tag);
            if (strncmp(tag, "ns:", 3) == 0 && !ns_declared) {
                buf_puts(&o, " xmlns:ns=\"http://example.com/ns\"");
            } else if (strncmp(tag, "a:", 2) == 0 && !a_declared) {
                buf_puts(&o, " xmlns:a=\"http://example.com/a\"");
            }
            pos = format_attrs(&o, bc, bc_len, pos, arg & 0x03);
            buf_puts(&o, "/>");
            break;
        }
        case 5: case 6: {
            if (depth > 1) {
                buf_puts(&o, "</");
                buf_puts(&o, stack[--depth]);
                buf_putc(&o, '>');
            }
            break;
        }
        case 7: case 8:
            buf_puts(&o, TEXT_CHUNKS[arg % NUM_TEXT_CHUNKS]);
            break;
        case 9: {
            size_t len = arg + 1;
            if (len > bc_len - pos) len = bc_len - pos;
            if (len > 0) {
                emit_sanitized(&o, bc + pos, len);
                pos += len;
            }
            break;
        }
        case 10:
            buf_puts(&o, "<![CDATA[");
            buf_puts(&o, CDATA_CHUNKS[arg % NUM_CDATA_CHUNKS]);
            buf_puts(&o, "]]>");
            break;
        case 11:
            buf_puts(&o, "<!--");
            buf_puts(&o, COMMENTS[arg % NUM_COMMENTS]);
            buf_puts(&o, "-->");
            break;
        case 12: {
            const char *tgt = PI_TARGETS[arg % NUM_PI_TARGETS];
            const char *dat = PI_DATA[(arg >> 1) % NUM_PI_DATA];
            buf_puts(&o, "<?");
            buf_puts(&o, tgt);
            if (dat[0]) {
                buf_putc(&o, ' ');
                buf_puts(&o, dat);
            }
            buf_puts(&o, "?>");
            break;
        }
        case 13: {
            unsigned cp;
            if (pos < bc_len) {
                uint8_t b = bc[pos++];
                cp = (arg << 4) | (b & 0x0F);
            } else {
                cp = 65 + arg;
            }
            if (cp < 0x20 && cp != 0x09 && cp != 0x0A && cp != 0x0D) {
                cp = 0x20;
            }
            char ref[16];
            int rn = (arg & 1) == 0
                ? snprintf(ref, sizeof(ref), "&#%u;", cp)
                : snprintf(ref, sizeof(ref), "&#x%x;", cp);
            if (rn > 0) buf_putn(&o, (const uint8_t *)ref, (size_t)rn);
            break;
        }
        case 14: {
            static const char *const WS[] = { "\n", "\r\n", "  \t  ", "\r\n  " };
            buf_puts(&o, WS[arg & 3]);
            break;
        }
        case 15:
        default:
            if (arg == 15 && pos < bc_len) {
                size_t len = bc[pos++] & 0x07;
                if (len > bc_len - pos) len = bc_len - pos;
                if (len > 0) {
                    buf_putn(&o, bc + pos, len);
                    pos += len;
                }
            } else {
                buf_puts(&o, TEXT_CHUNKS[arg % NUM_TEXT_CHUNKS]);
            }
            break;
        }
    }

    while (depth > 0) {
        buf_puts(&o, "</");
        buf_puts(&o, stack[--depth]);
        buf_putc(&o, '>');
    }

    return o.len;
}
