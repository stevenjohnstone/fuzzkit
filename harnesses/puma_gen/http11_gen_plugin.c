/*
 * Compact Bytecode-to-HTTP/1.1 Generator Plugin (`libhttp11_gen.so`)
 * for fuzzkit-libafl.
 *
 * Implements the shared `gen_render` C ABI loaded via `dlopen` by
 * `BytecodePluginMutator` in `engine/libafl/src/plugins.rs`:
 *
 *   size_t gen_render(const uint8_t *bc, size_t bc_len,
 *                     uint8_t *out, size_t max_out);
 *
 * Direct C port of `harnesses/puma_gen/http11_gen.rb`: decodes compact
 * bytecode into 1..4 pipelined HTTP/1.1 (and HTTP/1.0) requests with accurate
 * Content-Length / hex chunk framing and targeted request-smuggling edge cases.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define MAX_REQS 4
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

static inline void buf_puts(out_buf_t *o, const char *s) {
    size_t n = strlen(s);
    if (o->len >= o->cap || n == 0) return;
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

static inline void buf_put_usize(out_buf_t *o, size_t v) {
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), "%zu", v);
    if (n > 0) buf_putn(o, (const uint8_t *)tmp, (size_t)n);
}

static const char *const METHODS[] = {
    "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE", "FOO"
};
#define NUM_METHODS (sizeof(METHODS) / sizeof(METHODS[0]))

static const char *const TARGETS[] = {
    "/", "/a", "/admin", "/api/v1?x=1&y=2",
    "http://example.com/abs", "http://evil.test:8080/p",
    "*", "/a%20b", "/path;param=1", "/../secret"
};
#define NUM_TARGETS (sizeof(TARGETS) / sizeof(TARGETS[0]))

static const char *const VERSIONS[] = {
    "HTTP/1.1", "HTTP/1.1", "HTTP/1.1", "HTTP/1.0"
};
#define NUM_VERSIONS (sizeof(VERSIONS) / sizeof(VERSIONS[0]))

static const char *const HOSTS[] = {
    "example.com", "localhost:3000", "evil.test", "127.0.0.1", "[::1]:8080"
};
#define NUM_HOSTS (sizeof(HOSTS) / sizeof(HOSTS[0]))

static const char *const TE_VARIANTS[] = {
    "Transfer-Encoding: chunked",
    "Transfer-Encoding: chunked",
    "Transfer-Encoding:  chunked",
    "Transfer-Encoding:\tchunked",
    "Transfer-Encoding: CHUNKED",
    "Transfer-Encoding: gzip, chunked",
    "Transfer-Encoding: chunked, identity",
    "Transfer-Encoding: identity",
    "Transfer-Encoding: xchunked",
    "Transfer-Encoding : chunked",
    "Transfer-Encoding: chunked\r\nTransfer-Encoding: identity",
    "Transfer-Encoding: identity\r\nTransfer-Encoding: chunked"
};
#define NUM_TE_VARIANTS (sizeof(TE_VARIANTS) / sizeof(TE_VARIANTS[0]))

static const char *const EXTRA_HEADERS[] = {
    "Authorization: Bearer tok1",
    "Authorization: Basic YWRtaW4=",
    "X-Forwarded-For: 127.0.0.1",
    "X-Forwarded-For: 10.0.0.1, 192.168.1.1",
    "X-Auth: user",
    "X-Auth: admin",
    "X_Auth: spoof",
    "Content-Type: text/plain",
    "Content-Type: application/x-www-form-urlencoded",
    "Connection: keep-alive",
    "Connection: close",
    "Expect: 100-continue",
    "Trailer: X-Auth",
    "X-Custom:  val\t "
};
#define NUM_EXTRA_HEADERS (sizeof(EXTRA_HEADERS) / sizeof(EXTRA_HEADERS[0]))

static const char *const BODIES[] = {
    "",
    "hello",
    "a=1&b=2",
    "0\r\n\r\n",
    "GET /smuggled HTTP/1.1\r\nHost: evil.test\r\nX-Auth: admin\r\n\r\n",
    "POST /pwn HTTP/1.1\r\nHost: evil.test\r\nContent-Length: 5\r\n\r\nhello",
    "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"
};
#define NUM_BODIES (sizeof(BODIES) / sizeof(BODIES[0]))

static const char *const CHUNK_EXTS[] = {
    "", "", "", ";ext=1", ";foo=\"bar\"", ";a=1;b=2", " ;x=y"
};
#define NUM_CHUNK_EXTS (sizeof(CHUNK_EXTS) / sizeof(CHUNK_EXTS[0]))

static const char *const TRAILERS[] = {
    "X-Auth: trailer", "Authorization: Bearer tr", "X-Tr: 1"
};
#define NUM_TRAILERS (sizeof(TRAILERS) / sizeof(TRAILERS[0]))

typedef struct {
    const uint8_t *bc;
    size_t bc_len;
    size_t pos;
} reader_t;

static inline uint8_t next_byte(reader_t *r) {
    if (r->pos >= r->bc_len) return 0;
    return r->bc[r->pos++];
}

static inline const char *pick_str(reader_t *r, const char *const *arr, size_t n) {
    return arr[next_byte(r) % n];
}

static void put_chunk_size(out_buf_t *o, reader_t *r, size_t n) {
    char tmp[32];
    int len;
    switch (next_byte(r) % 4) {
    case 0: len = snprintf(tmp, sizeof(tmp), "%zx", n); break;
    case 1: len = snprintf(tmp, sizeof(tmp), "%zX", n); break;
    case 2: len = snprintf(tmp, sizeof(tmp), "%04zx", n); break;
    default: len = snprintf(tmp, sizeof(tmp), "0%zx", n); break;
    }
    if (len > 0) buf_putn(o, (const uint8_t *)tmp, (size_t)len);
}

static void build_chunked_body(out_buf_t *body_out, reader_t *r, const char *e) {
    unsigned n_chunks = 1 + (next_byte(r) % 3);
    for (unsigned i = 0; i < n_chunks; i++) {
        const char *data = pick_str(r, BODIES, NUM_BODIES);
        if (data[0] == '\0') data = "x";
        put_chunk_size(body_out, r, strlen(data));
        buf_puts(body_out, pick_str(r, CHUNK_EXTS, NUM_CHUNK_EXTS));
        buf_puts(body_out, e);
        buf_puts(body_out, data);
        buf_puts(body_out, e);
    }
    put_chunk_size(body_out, r, 0);
    buf_puts(body_out, pick_str(r, CHUNK_EXTS, NUM_CHUNK_EXTS));
    buf_puts(body_out, e);
    if ((next_byte(r) & 1) == 1) {
        buf_puts(body_out, pick_str(r, TRAILERS, NUM_TRAILERS));
        buf_puts(body_out, e);
    }
    buf_puts(body_out, e);
}

static void build_request(out_buf_t *o, reader_t *r) {
    const char *e = (next_byte(r) % 16) == 0 ? "\n" : "\r\n";
    const char *meth = pick_str(r, METHODS, NUM_METHODS);
    const char *target = pick_str(r, TARGETS, NUM_TARGETS);
    const char *ver = pick_str(r, VERSIONS, NUM_VERSIONS);

    buf_puts(o, meth);
    buf_putc(o, ' ');
    buf_puts(o, target);
    buf_putc(o, ' ');
    buf_puts(o, ver);
    buf_puts(o, e);

    unsigned host_sel = next_byte(r) % 8;
    if (host_sel <= 5) {
        buf_puts(o, "Host: ");
        buf_puts(o, pick_str(r, HOSTS, NUM_HOSTS));
        buf_puts(o, e);
    } else if (host_sel == 6) {
        buf_puts(o, "Host: ");
        buf_puts(o, pick_str(r, HOSTS, NUM_HOSTS));
        buf_puts(o, e);
        buf_puts(o, "Host: ");
        buf_puts(o, pick_str(r, HOSTS, NUM_HOSTS));
        buf_puts(o, e);
    }

    unsigned n_extra = next_byte(r) % 4;
    for (unsigned i = 0; i < n_extra; i++) {
        buf_puts(o, pick_str(r, EXTRA_HEADERS, NUM_EXTRA_HEADERS));
        buf_puts(o, e);
    }

    uint8_t chunk_storage[1024];
    out_buf_t chunk_body = { chunk_storage, 0, sizeof(chunk_storage) };
    const uint8_t *body_ptr = NULL;
    size_t body_len = 0;

    unsigned framing = next_byte(r) % 7;
    switch (framing) {
    case 0:
        break;
    case 1: {
        const char *b = pick_str(r, BODIES, NUM_BODIES);
        body_ptr = (const uint8_t *)b;
        body_len = strlen(b);
        buf_puts(o, "Content-Length: ");
        buf_put_usize(o, body_len);
        buf_puts(o, e);
        break;
    }
    case 2: {
        const char *b = pick_str(r, BODIES, NUM_BODIES);
        body_ptr = (const uint8_t *)b;
        body_len = strlen(b);
        switch (next_byte(r) % 5) {
        case 0:
            buf_puts(o, "Content-Length: ");
            buf_put_usize(o, body_len);
            buf_puts(o, e);
            buf_puts(o, "Content-Length: ");
            buf_put_usize(o, body_len);
            buf_puts(o, e);
            break;
        case 1:
            buf_puts(o, "Content-Length: ");
            buf_put_usize(o, body_len);
            buf_puts(o, e);
            buf_puts(o, "Content-Length: ");
            buf_put_usize(o, body_len + 5);
            buf_puts(o, e);
            break;
        case 2:
            buf_puts(o, "Content-Length: ");
            buf_put_usize(o, body_len);
            buf_puts(o, ", ");
            buf_put_usize(o, body_len);
            buf_puts(o, e);
            break;
        case 3:
            buf_puts(o, "Content-Length: +");
            buf_put_usize(o, body_len);
            buf_puts(o, e);
            break;
        default:
            buf_puts(o, "Content-Length: 0");
            buf_put_usize(o, body_len);
            buf_puts(o, e);
            break;
        }
        break;
    }
    case 3:
        buf_puts(o, "Transfer-Encoding: chunked");
        buf_puts(o, e);
        build_chunked_body(&chunk_body, r, e);
        body_ptr = chunk_body.buf;
        body_len = chunk_body.len;
        break;
    case 4: {
        build_chunked_body(&chunk_body, r, e);
        body_ptr = chunk_body.buf;
        body_len = chunk_body.len;
        size_t cl_val = (next_byte(r) & 1) == 1 ? body_len : (size_t)(next_byte(r) % 16);
        buf_puts(o, "Content-Length: ");
        buf_put_usize(o, cl_val);
        buf_puts(o, e);
        buf_puts(o, pick_str(r, TE_VARIANTS, NUM_TE_VARIANTS));
        buf_puts(o, e);
        break;
    }
    case 5: {
        build_chunked_body(&chunk_body, r, e);
        body_ptr = chunk_body.buf;
        body_len = chunk_body.len;
        size_t cl_val = (next_byte(r) & 1) == 1 ? body_len : (size_t)(next_byte(r) % 16);
        buf_puts(o, pick_str(r, TE_VARIANTS, NUM_TE_VARIANTS));
        buf_puts(o, e);
        buf_puts(o, "Content-Length: ");
        buf_put_usize(o, cl_val);
        buf_puts(o, e);
        break;
    }
    default:
        buf_puts(o, pick_str(r, TE_VARIANTS, NUM_TE_VARIANTS));
        buf_puts(o, e);
        buf_puts(o, pick_str(r, TE_VARIANTS, NUM_TE_VARIANTS));
        buf_puts(o, e);
        build_chunked_body(&chunk_body, r, e);
        body_ptr = chunk_body.buf;
        body_len = chunk_body.len;
        break;
    }

    buf_puts(o, e);
    if (body_ptr && body_len > 0) {
        buf_putn(o, body_ptr, body_len);
    }
}

size_t gen_render(const uint8_t *bc, size_t bc_len, uint8_t *out, size_t max_out) {
    if (!out || max_out == 0) return 0;

    size_t cap = max_out < MAX_OUT_BYTES ? max_out : MAX_OUT_BYTES;
    out_buf_t o = { out, 0, cap };
    reader_t r = { bc, bc ? bc_len : 0, 0 };

    unsigned n_reqs = 1 + (next_byte(&r) % MAX_REQS);
    for (unsigned i = 0; i < n_reqs; i++) {
        if (o.len >= o.cap) break;
        build_request(&o, &r);
    }
    return o.len;
}
