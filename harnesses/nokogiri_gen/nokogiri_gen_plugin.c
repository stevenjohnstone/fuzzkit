/*
 * Compact Bytecode-to-XML/HTML/XSLT Generator Plugin (`libnokogiri_gen.so`)
 * for fuzzkit-libafl.
 *
 * Implements the shared `gen_render` C ABI loaded via `dlopen` by
 * `BytecodePluginMutator` in `engine/libafl/src/plugins.rs`:
 *
 *   size_t gen_render(const uint8_t *bc, size_t bc_len,
 *                     uint8_t *out, size_t max_out);
 *
 * Direct C port of `harnesses/nokogiri_gen/harness.rb` (`generate_markup`) +
 * `harnesses/nokogiri_gen/bridge_exporter.rb` 2-byte header framing: builds a
 * single acyclic DOM tree from bytecode opcodes, serializes to XML/HTML,
 * optionally applies post-serialization corruption, and prepends the 2-byte
 * `harnesses/nokogiri/harness.rb` mode header.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define MAX_OPS 48
#define MAX_ELEMS 24
#define NUM_OPS 15
#define MAX_NODES 160
#define MAX_ATTRS 512
#define MAX_NS_DEFS 96
#define POOL_CAP 8192
#define MARKUP_CAP 8192
#define MAX_SER_DEPTH 32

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

static inline void buf_puts(out_buf_t *o, const char *s) {
    buf_putn(o, (const uint8_t *)s, strlen(s));
}

static const char *const ELEM_NAMES[] = {
    "div", "p", "span", "a", "script", "style", "svg", "math", "mtext", "mglyph", "malignmark",
    "mi", "mo", "mn", "ms", "annotation-xml", "foreignObject", "desc",
    "table", "tr", "td", "tbody", "caption", "colgroup", "form", "option", "optgroup",
    "template", "iframe", "noscript", "noembed", "noframes", "plaintext", "xmp", "title",
    "textarea", "select", "img", "input", "br", "meta", "link", "b", "nobr", "marquee", "object", "ns:x",
    "xsl:template", "xsl:value-of", "xsl:apply-templates", "xsl:for-each",
    "xsl:if", "xsl:choose", "xsl:when", "xsl:otherwise", "xsl:copy-of",
    "xsl:variable", "xsl:param", "xsl:with-param", "xsl:call-template",
    "xsl:element", "xsl:attribute", "xsl:sort", "xsl:output", "xsl:key"
};
#define NUM_ELEM_NAMES (sizeof(ELEM_NAMES) / sizeof(ELEM_NAMES[0]))

static const char *const ATTR_NAMES[] = {
    "id", "class", "href", "style", "xmlns", "xmlns:a", "xmlns:xlink", "xmlns:svg", "xmlns:math",
    "xml:base", "xml:lang", "xml:space", "srcdoc", "encoding", "type", "name", "is", "slot",
    "xlink:href", "onerror", "onload", "a:k", "match", "select", "test", "mode", "method", "version"
};
#define NUM_ATTR_NAMES (sizeof(ATTR_NAMES) / sizeof(ATTR_NAMES[0]))

static const char *const ATTR_VALS[] = {
    "1", "", "a b", "text/html", "application/xhtml+xml",
    "http://example.com", "javascript:1", "utf-8",
    "<script>alert(1)</script>", "&amp;&#x0;", "]]>--",
    "</style><img src=x>", "</noscript><img src=x>",
    "</title><img src=x>", "</textarea><img src=x>",
    "--><img src=x>", "/", "//*", "@*", "node()", "$p",
    "f:echo(.)", "f:cnt(//*)", "string(.)", "xml", "html", "text"
};
#define NUM_ATTR_VALS (sizeof(ATTR_VALS) / sizeof(ATTR_VALS[0]))

typedef struct {
    const uint8_t *data;
    size_t len;
} slice_t;

#define SLICE_LIT(s) { (const uint8_t *)(s), sizeof(s) - 1 }

static const slice_t TEXT_SAMPLES[] = {
    SLICE_LIT("hi"),
    SLICE_LIT("<script>x</script>"),
    SLICE_LIT("&amp;&lt;&#x0;&#65;"),
    SLICE_LIT("]]>"),
    SLICE_LIT("<!--"),
    SLICE_LIT("-->"),
    SLICE_LIT("<?pi?>"),
    SLICE_LIT("a\x00b"),
    SLICE_LIT("  \n\t  "),
    SLICE_LIT("</style><img src=x>"),
    SLICE_LIT("</title><img src=x>"),
    SLICE_LIT("</noscript><img src=x>"),
    SLICE_LIT("</noembed><img src=x>"),
    SLICE_LIT("</xmp><img src=x>"),
    SLICE_LIT("</textarea><img src=x>"),
    SLICE_LIT("</select><img src=x>"),
    SLICE_LIT("--><img src=x>"),
    SLICE_LIT("]]><img src=x>"),
    SLICE_LIT("<!----><script>1</script>"),
    SLICE_LIT("<mglyph><style>"),
    SLICE_LIT("<math><mtext>")
};
#define NUM_TEXT_SAMPLES (sizeof(TEXT_SAMPLES) / sizeof(TEXT_SAMPLES[0]))

static const char *const NS_PREFIXES[] = { NULL, "a", "b", "xml", "xlink", "svg", "math" };
#define NUM_NS_PREFIXES (sizeof(NS_PREFIXES) / sizeof(NS_PREFIXES[0]))

static const char *const NS_HREFS[] = {
    "http://a",
    "http://www.w3.org/1999/xhtml",
    "http://www.w3.org/2000/svg",
    "http://www.w3.org/1998/Math/MathML",
    "http://www.w3.org/1999/xlink",
    "urn:x",
    ""
};
#define NUM_NS_HREFS (sizeof(NS_HREFS) / sizeof(NS_HREFS[0]))

static const char *const PI_TARGETS[] = { "xml-stylesheet", "pi", "php", "target", "x" };
#define NUM_PI_TARGETS (sizeof(PI_TARGETS) / sizeof(PI_TARGETS[0]))

static const slice_t CORRUPT_TOKENS[] = {
    SLICE_LIT("<"), SLICE_LIT(">"), SLICE_LIT("</"), SLICE_LIT("<!--"),
    SLICE_LIT("-->"), SLICE_LIT("<![CDATA["), SLICE_LIT("]]>"), SLICE_LIT("<?"),
    SLICE_LIT("?>"), SLICE_LIT("&"), SLICE_LIT("\x00"), SLICE_LIT("\"")
};
#define NUM_CORRUPT_TOKENS (sizeof(CORRUPT_TOKENS) / sizeof(CORRUPT_TOKENS[0]))

typedef enum {
    NK_ELEM = 0,
    NK_TEXT,
    NK_COMMENT,
    NK_CDATA,
    NK_PI,
    NK_RAW
} node_kind_t;

typedef struct {
    uint16_t off;
    uint16_t len;
} str_ref_t;

typedef struct {
    str_ref_t name;
    str_ref_t val;
    int16_t next;
} attr_t;

typedef struct {
    str_ref_t prefix;
    str_ref_t href;
    int16_t next;
} ns_def_t;

typedef struct {
    node_kind_t kind;
    str_ref_t name;   /* elem name or PI target */
    str_ref_t text;   /* text/comment/cdata/pi data/raw html */
    str_ref_t bound_prefix;
    int16_t parent;
    int16_t first_child;
    int16_t last_child;
    int16_t next_sibling;
    int16_t first_attr;
    int16_t last_attr;
    int16_t first_ns;
    int16_t last_ns;
} node_t;

typedef struct {
    node_t nodes[MAX_NODES];
    int16_t node_count;
    attr_t attrs[MAX_ATTRS];
    int16_t attr_count;
    ns_def_t ns_defs[MAX_NS_DEFS];
    int16_t ns_count;
    uint8_t pool[POOL_CAP];
    size_t pool_len;
    int16_t root;
    const char *prolog;
} dom_t;

static str_ref_t pool_add(dom_t *d, const uint8_t *s, size_t len) {
    str_ref_t r = { 0, 0 };
    if (!s || len == 0) return r;
    if (d->pool_len >= POOL_CAP) return r;
    size_t avail = POOL_CAP - d->pool_len;
    if (len > avail) len = avail;
    if (len > 0xFFFF) len = 0xFFFF;
    r.off = (uint16_t)d->pool_len;
    r.len = (uint16_t)len;
    memcpy(d->pool + d->pool_len, s, len);
    d->pool_len += len;
    return r;
}

static str_ref_t pool_adds(dom_t *d, const char *s) {
    if (!s) {
        str_ref_t r = { 0, 0 };
        return r;
    }
    return pool_add(d, (const uint8_t *)s, strlen(s));
}

static int16_t dom_new_node(dom_t *d, node_kind_t kind, str_ref_t name, str_ref_t text) {
    if (d->node_count >= MAX_NODES) return -1;
    int16_t id = d->node_count++;
    node_t *n = &d->nodes[id];
    n->kind = kind;
    n->name = name;
    n->text = text;
    n->bound_prefix.off = 0;
    n->bound_prefix.len = 0;
    n->parent = -1;
    n->first_child = -1;
    n->last_child = -1;
    n->next_sibling = -1;
    n->first_attr = -1;
    n->last_attr = -1;
    n->first_ns = -1;
    n->last_ns = -1;
    return id;
}

static void dom_add_child(dom_t *d, int16_t parent_id, int16_t child_id) {
    if (parent_id < 0 || child_id < 0) return;
    node_t *p = &d->nodes[parent_id];
    node_t *c = &d->nodes[child_id];
    c->parent = parent_id;
    c->next_sibling = -1;
    if (p->last_child < 0) {
        p->first_child = child_id;
        p->last_child = child_id;
    } else {
        d->nodes[p->last_child].next_sibling = child_id;
        p->last_child = child_id;
    }
}

static void dom_add_next_sibling(dom_t *d, int16_t node_id, int16_t sib_id) {
    if (node_id < 0 || sib_id < 0) return;
    node_t *n = &d->nodes[node_id];
    if (n->parent < 0) return;
    node_t *p = &d->nodes[n->parent];
    node_t *s = &d->nodes[sib_id];
    s->parent = n->parent;
    s->next_sibling = n->next_sibling;
    n->next_sibling = sib_id;
    if (p->last_child == node_id) {
        p->last_child = sib_id;
    }
}

static void dom_set_attr(dom_t *d, int16_t elem_id, str_ref_t name, str_ref_t val) {
    if (elem_id < 0 || name.len == 0) return;
    node_t *e = &d->nodes[elem_id];
    for (int16_t ai = e->first_attr; ai >= 0; ai = d->attrs[ai].next) {
        attr_t *a = &d->attrs[ai];
        if (a->name.len == name.len &&
            memcmp(d->pool + a->name.off, d->pool + name.off, name.len) == 0) {
            a->val = val;
            return;
        }
    }
    if (d->attr_count >= MAX_ATTRS) return;
    int16_t ai = d->attr_count++;
    d->attrs[ai].name = name;
    d->attrs[ai].val = val;
    d->attrs[ai].next = -1;
    if (e->last_attr < 0) {
        e->first_attr = ai;
        e->last_attr = ai;
    } else {
        d->attrs[e->last_attr].next = ai;
        e->last_attr = ai;
    }
}

static void dom_add_ns(dom_t *d, int16_t elem_id, str_ref_t prefix, str_ref_t href, int bind) {
    if (elem_id < 0 || d->ns_count >= MAX_NS_DEFS) return;
    node_t *e = &d->nodes[elem_id];
    int16_t ni = d->ns_count++;
    d->ns_defs[ni].prefix = prefix;
    d->ns_defs[ni].href = href;
    d->ns_defs[ni].next = -1;
    if (e->last_ns < 0) {
        e->first_ns = ni;
        e->last_ns = ni;
    } else {
        d->ns_defs[e->last_ns].next = ni;
        e->last_ns = ni;
    }
    if (bind && prefix.len > 0) {
        e->bound_prefix = prefix;
    }
}

static void emit_escaped_text(out_buf_t *o, const uint8_t *s, size_t len) {
    for (size_t i = 0; i < len; i++) {
        uint8_t c = s[i];
        if (c == '<') buf_puts(o, "&lt;");
        else if (c == '>') buf_puts(o, "&gt;");
        else if (c == '&') buf_puts(o, "&amp;");
        else buf_putc(o, c);
    }
}

static void emit_escaped_attr(out_buf_t *o, const uint8_t *s, size_t len) {
    for (size_t i = 0; i < len; i++) {
        uint8_t c = s[i];
        if (c == '"') buf_puts(o, "&quot;");
        else if (c == '&') buf_puts(o, "&amp;");
        else if (c == '<') buf_puts(o, "&lt;");
        else if (c == '>') buf_puts(o, "&gt;");
        else buf_putc(o, c);
    }
}

static void emit_safe_name(out_buf_t *o, const uint8_t *s, size_t len) {
    if (len == 0) {
        buf_putc(o, 'x');
        return;
    }
    for (size_t i = 0; i < len; i++) {
        uint8_t c = s[i];
        if (c <= 0x20 || c >= 0x7F || c == '<' || c == '>' || c == '/' ||
            c == '=' || c == '"' || c == '\'') {
            buf_putc(o, 'x');
        } else {
            buf_putc(o, c);
        }
    }
}

static void dom_serialize_node(const dom_t *d, int16_t id, out_buf_t *o,
                               int html_mode, unsigned depth) {
    if (id < 0 || depth >= MAX_SER_DEPTH || o->len >= o->cap) return;
    const node_t *n = &d->nodes[id];

    switch (n->kind) {
    case NK_TEXT:
        emit_escaped_text(o, d->pool + n->text.off, n->text.len);
        return;
    case NK_RAW:
        buf_putn(o, d->pool + n->text.off, n->text.len);
        return;
    case NK_COMMENT:
        buf_puts(o, "<!--");
        buf_putn(o, d->pool + n->text.off, n->text.len);
        buf_puts(o, "-->");
        return;
    case NK_CDATA:
        buf_puts(o, "<![CDATA[");
        buf_putn(o, d->pool + n->text.off, n->text.len);
        buf_puts(o, "]]>");
        return;
    case NK_PI:
        buf_puts(o, "<?");
        emit_safe_name(o, d->pool + n->name.off, n->name.len);
        if (n->text.len > 0) {
            buf_putc(o, ' ');
            buf_putn(o, d->pool + n->text.off, n->text.len);
        }
        buf_puts(o, "?>");
        return;
    case NK_ELEM:
        break;
    }

    int has_colon = (memchr(d->pool + n->name.off, ':', n->name.len) != NULL);
    buf_putc(o, '<');
    if (n->bound_prefix.len > 0 && !has_colon) {
        emit_safe_name(o, d->pool + n->bound_prefix.off, n->bound_prefix.len);
        buf_putc(o, ':');
    }
    emit_safe_name(o, d->pool + n->name.off, n->name.len);

    for (int16_t ni = n->first_ns; ni >= 0; ni = d->ns_defs[ni].next) {
        const ns_def_t *ns = &d->ns_defs[ni];
        buf_puts(o, " xmlns");
        if (ns->prefix.len > 0) {
            buf_putc(o, ':');
            emit_safe_name(o, d->pool + ns->prefix.off, ns->prefix.len);
        }
        buf_puts(o, "=\"");
        emit_escaped_attr(o, d->pool + ns->href.off, ns->href.len);
        buf_putc(o, '"');
    }

    for (int16_t ai = n->first_attr; ai >= 0; ai = d->attrs[ai].next) {
        const attr_t *a = &d->attrs[ai];
        buf_putc(o, ' ');
        emit_safe_name(o, d->pool + a->name.off, a->name.len);
        buf_puts(o, "=\"");
        emit_escaped_attr(o, d->pool + a->val.off, a->val.len);
        buf_putc(o, '"');
    }

    if (n->first_child < 0 && !html_mode) {
        buf_puts(o, "/>");
        return;
    }

    buf_putc(o, '>');
    for (int16_t ci = n->first_child; ci >= 0; ci = d->nodes[ci].next_sibling) {
        dom_serialize_node(d, ci, o, html_mode, depth + 1);
    }
    buf_puts(o, "</");
    if (n->bound_prefix.len > 0 && !has_colon) {
        emit_safe_name(o, d->pool + n->bound_prefix.off, n->bound_prefix.len);
        buf_putc(o, ':');
    }
    emit_safe_name(o, d->pool + n->name.off, n->name.len);
    buf_putc(o, '>');
}

static size_t corrupt_markup(const uint8_t *src, size_t src_len, uint8_t byte,
                             uint8_t *dst, size_t dst_cap) {
    if (src_len == 0 || dst_cap == 0) return 0;
    size_t copy_len = src_len < dst_cap ? src_len : dst_cap;

    switch (byte & 3) {
    case 0: { /* truncate */
        size_t cut = ((size_t)(byte >> 2) * copy_len) / 64;
        if (cut < 1) cut = 1;
        if (cut > copy_len) cut = copy_len;
        memcpy(dst, src, cut);
        return cut;
    }
    case 1: { /* splice a tricky token */
        const slice_t *tok = &CORRUPT_TOKENS[(byte >> 2) % NUM_CORRUPT_TOKENS];
        size_t idx = ((size_t)(byte >> 4) * src_len) / 16;
        if (idx > src_len) idx = src_len;
        out_buf_t o = { dst, 0, dst_cap };
        buf_putn(&o, src, idx);
        buf_putn(&o, tok->data, tok->len);
        buf_putn(&o, src + idx, src_len - idx);
        return o.len;
    }
    case 2: { /* flip a byte */
        memcpy(dst, src, copy_len);
        size_t idx = ((size_t)(byte >> 2) * copy_len) / 64;
        if (idx >= copy_len) idx = copy_len - 1;
        dst[idx] ^= 0x20;
        return copy_len;
    }
    default: { /* prepend token */
        const slice_t *tok = &CORRUPT_TOKENS[(byte >> 2) % NUM_CORRUPT_TOKENS];
        out_buf_t o = { dst, 0, dst_cap };
        buf_putn(&o, tok->data, tok->len);
        buf_putn(&o, src, src_len);
        return o.len;
    }
    }
}

typedef struct {
    const uint8_t *bc;
    size_t bc_len;
    size_t pos;
} reader_t;

static inline int read_byte_opt(reader_t *r) {
    if (r->pos >= r->bc_len) return -1;
    return (int)r->bc[r->pos++];
}

static inline uint8_t read_byte_def(reader_t *r) {
    if (r->pos >= r->bc_len) return 0;
    return r->bc[r->pos++];
}

static str_ref_t read_str(reader_t *r, dom_t *d) {
    str_ref_t empty = { 0, 0 };
    int n = read_byte_opt(r);
    if (n < 0) return empty;
    size_t len = (size_t)(n & 0x3F);
    if (r->pos + len > r->bc_len) len = r->bc_len - r->pos;
    str_ref_t res = pool_add(d, r->bc + r->pos, len);
    r->pos += len;
    return res;
}

size_t gen_render(const uint8_t *bc, size_t bc_len, uint8_t *out, size_t max_out) {
    if (!out || max_out == 0) return 0;

    if (!bc || bc_len < 2) {
        out_buf_t o = { out, 0, max_out };
        buf_putc(&o, 0x01);
        buf_putc(&o, 0x00);
        buf_puts(&o, "<root/>");
        return o.len;
    }

    uint8_t mode = bc[0];
    uint8_t corrupt_byte = bc[1];
    unsigned doc_kind = mode & 7;
    unsigned ser_mode = (mode >> 3) & 3;

    dom_t dom;
    dom.node_count = 0;
    dom.attr_count = 0;
    dom.ns_count = 0;
    dom.pool_len = 0;
    dom.root = -1;
    dom.prolog = "";

    int16_t elems[MAX_ELEMS];
    size_t elem_count = 0;
    str_ref_t empty = { 0, 0 };

    switch (doc_kind % 5) {
    case 0: {
        int16_t r = dom_new_node(&dom, NK_ELEM, pool_adds(&dom, "root"), empty);
        dom.root = r;
        elems[elem_count++] = r;
        break;
    }
    case 1:
    case 2: {
        dom.prolog = (doc_kind % 5) == 2 ? "<!doctype html>" : "";
        int16_t html = dom_new_node(&dom, NK_ELEM, pool_adds(&dom, "html"), empty);
        int16_t body = dom_new_node(&dom, NK_ELEM, pool_adds(&dom, "body"), empty);
        int16_t div  = dom_new_node(&dom, NK_ELEM, pool_adds(&dom, "div"), empty);
        dom_add_child(&dom, html, body);
        dom_add_child(&dom, body, div);
        dom.root = html;
        elems[elem_count++] = body;
        elems[elem_count++] = div;
        break;
    }
    case 3: {
        dom.prolog = "<!DOCTYPE r [<!ENTITY e 'val'>]>";
        int16_t r = dom_new_node(&dom, NK_ELEM, pool_adds(&dom, "r"), empty);
        dom.root = r;
        elems[elem_count++] = r;
        break;
    }
    default: {
        int16_t xsl = dom_new_node(&dom, NK_ELEM, pool_adds(&dom, "xsl:stylesheet"), empty);
        dom_set_attr(&dom, xsl, pool_adds(&dom, "version"), pool_adds(&dom, "1.0"));
        dom_add_ns(&dom, xsl, pool_adds(&dom, "xsl"),
                   pool_adds(&dom, "http://www.w3.org/1999/XSL/Transform"), 0);
        dom_add_ns(&dom, xsl, pool_adds(&dom, "f"), pool_adds(&dom, "urn:fuzz"), 0);
        int16_t param = dom_new_node(&dom, NK_ELEM, pool_adds(&dom, "xsl:param"), empty);
        dom_set_attr(&dom, param, pool_adds(&dom, "name"), pool_adds(&dom, "p"));
        int16_t tmpl = dom_new_node(&dom, NK_ELEM, pool_adds(&dom, "xsl:template"), empty);
        dom_set_attr(&dom, tmpl, pool_adds(&dom, "match"), pool_adds(&dom, "/"));
        int16_t out_el = dom_new_node(&dom, NK_ELEM, pool_adds(&dom, "out"), empty);
        int16_t apply = dom_new_node(&dom, NK_ELEM, pool_adds(&dom, "xsl:apply-templates"), empty);
        dom_add_child(&dom, xsl, param);
        dom_add_child(&dom, xsl, tmpl);
        dom_add_child(&dom, tmpl, out_el);
        dom_add_child(&dom, out_el, apply);
        dom.root = xsl;
        elems[elem_count++] = xsl;
        elems[elem_count++] = tmpl;
        elems[elem_count++] = out_el;
        break;
    }
    }

    reader_t r = { bc, bc_len, 2 };
    for (unsigned step = 0; step < MAX_OPS && r.pos < r.bc_len; step++) {
        int op_byte = read_byte_opt(&r);
        if (op_byte < 0) break;
        unsigned op = (unsigned)op_byte % NUM_OPS;
        uint8_t a = read_byte_def(&r);
        uint8_t b = read_byte_def(&r);
        int16_t parent = elems[a % elem_count];

        switch (op) {
        case 0: {
            int16_t el = dom_new_node(&dom, NK_ELEM,
                                      pool_adds(&dom, ELEM_NAMES[b % NUM_ELEM_NAMES]), empty);
            if (el >= 0) {
                dom_add_child(&dom, parent, el);
                if (elem_count < MAX_ELEMS) elems[elem_count++] = el;
            }
            break;
        }
        case 1: {
            str_ref_t name = read_str(&r, &dom);
            if (name.len > 0) {
                int16_t el = dom_new_node(&dom, NK_ELEM, name, empty);
                if (el >= 0) {
                    dom_add_child(&dom, parent, el);
                    if (elem_count < MAX_ELEMS) elems[elem_count++] = el;
                }
            }
            break;
        }
        case 2: {
            const slice_t *ts = &TEXT_SAMPLES[b % NUM_TEXT_SAMPLES];
            int16_t tn = dom_new_node(&dom, NK_TEXT, empty, pool_add(&dom, ts->data, ts->len));
            if (tn >= 0) dom_add_child(&dom, parent, tn);
            break;
        }
        case 3: {
            int16_t tn = dom_new_node(&dom, NK_TEXT, empty, read_str(&r, &dom));
            if (tn >= 0) dom_add_child(&dom, parent, tn);
            break;
        }
        case 4: {
            int16_t cn = dom_new_node(&dom, NK_COMMENT, empty, read_str(&r, &dom));
            if (cn >= 0) dom_add_child(&dom, parent, cn);
            break;
        }
        case 5: {
            int16_t cd = dom_new_node(&dom, NK_CDATA, empty, read_str(&r, &dom));
            if (cd >= 0) dom_add_child(&dom, parent, cd);
            break;
        }
        case 6: {
            str_ref_t tgt = pool_adds(&dom, PI_TARGETS[b % NUM_PI_TARGETS]);
            int16_t pi = dom_new_node(&dom, NK_PI, tgt, read_str(&r, &dom));
            if (pi >= 0) dom_add_child(&dom, parent, pi);
            break;
        }
        case 7: {
            str_ref_t k = pool_adds(&dom, ATTR_NAMES[b % NUM_ATTR_NAMES]);
            str_ref_t v = pool_adds(&dom, ATTR_VALS[(b >> 3) % NUM_ATTR_VALS]);
            dom_set_attr(&dom, parent, k, v);
            break;
        }
        case 8: {
            str_ref_t k = (b & 1) == 0
                ? pool_adds(&dom, ATTR_NAMES[(b >> 1) % NUM_ATTR_NAMES])
                : read_str(&r, &dom);
            str_ref_t v = read_str(&r, &dom);
            if (k.len > 0) dom_set_attr(&dom, parent, k, v);
            break;
        }
        case 9: {
            const char *pfx = NS_PREFIXES[b % NUM_NS_PREFIXES];
            const char *href = NS_HREFS[(b >> 3) % NUM_NS_HREFS];
            dom_add_ns(&dom, parent, pool_adds(&dom, pfx), pool_adds(&dom, href),
                       (b & 0x40) != 0);
            break;
        }
        case 10: {
            str_ref_t p1 = read_str(&r, &dom);
            str_ref_t p2 = read_str(&r, &dom);
            dom_add_ns(&dom, parent, p1, p2, (b & 1) != 0);
            break;
        }
        case 11: {
            int16_t rn = dom_new_node(&dom, NK_RAW, empty, read_str(&r, &dom));
            if (rn >= 0) dom_add_child(&dom, parent, rn);
            break;
        }
        case 12: {
            if (elem_count < MAX_ELEMS) {
                int16_t cp = dom_new_node(&dom, NK_ELEM, dom.nodes[parent].name, empty);
                if (cp >= 0) {
                    dom_add_child(&dom, parent, cp);
                    elems[elem_count++] = cp;
                }
            }
            break;
        }
        case 13: {
            if (dom.nodes[parent].parent >= 0) {
                int16_t el = dom_new_node(&dom, NK_ELEM,
                                          pool_adds(&dom, ELEM_NAMES[b % NUM_ELEM_NAMES]), empty);
                if (el >= 0) {
                    dom_add_next_sibling(&dom, parent, el);
                    if (elem_count < MAX_ELEMS) elems[elem_count++] = el;
                }
            }
            break;
        }
        default: { /* op 14: >= 18 attributes */
            unsigned count = 18U + (b & 7U);
            for (unsigned idx = 0; idx < count; idx++) {
                char aname[16];
                int an = snprintf(aname, sizeof(aname), "a%u", idx);
                if (an > 0) {
                    dom_set_attr(&dom, parent,
                                 pool_add(&dom, (const uint8_t *)aname, (size_t)an),
                                 pool_adds(&dom, ATTR_VALS[(b + idx) % NUM_ATTR_VALS]));
                }
            }
            break;
        }
        }
    }

    int html_mode = (ser_mode == 1) ||
                    (ser_mode == 3 && ((doc_kind % 5) == 1 || (doc_kind % 5) == 2));

    uint8_t ser_buf[MARKUP_CAP];
    out_buf_t ser_out = { ser_buf, 0, sizeof(ser_buf) };
    if (dom.prolog[0]) buf_puts(&ser_out, dom.prolog);
    dom_serialize_node(&dom, dom.root, &ser_out, html_mode, 0);

    uint8_t final_buf[MARKUP_CAP];
    const uint8_t *markup = ser_buf;
    size_t markup_len = ser_out.len;
    if (ser_mode == 3 && markup_len > 0) {
        markup_len = corrupt_markup(ser_buf, markup_len, corrupt_byte,
                                    final_buf, sizeof(final_buf));
        markup = final_buf;
    }

    /* Prepend 2-byte harnesses/nokogiri/harness.rb header matching bridge_exporter.rb */
    int is_html = (markup_len >= 5 && memcmp(markup, "<html", 5) == 0) ||
                  (markup_len >= 14 && (memcmp(markup, "<!doctype html", 14) == 0 ||
                                        memcmp(markup, "<!DOCTYPE html", 14) == 0));
    uint8_t b0, b1;
    if (is_html) {
        b0 = 0x00;
        b1 = (mode & 0x20) ? 0x02 : 0x03;
    } else {
        b0 = (mode & 0x20) ? 0x00 : 0x01;
        b1 = (b0 == 0x00) ? 0x02 : 0x00;
    }

    out_buf_t o = { out, 0, max_out };
    buf_putc(&o, b0);
    buf_putc(&o, b1);
    buf_putn(&o, markup, markup_len);
    return o.len;
}
