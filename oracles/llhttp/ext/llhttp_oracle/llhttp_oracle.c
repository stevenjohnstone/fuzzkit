/*
 * Standalone llhttp HTTP/1.1 oracle Ruby C extension (`llhttp_oracle.so`).
 * Defines `AflFuzz.llhttp_parse_requests(raw)` -> {ok:, error:, reason:, requests:}.
 */

#include "ruby.h"
#include "llhttp.h"
#include <stdio.h>

#define LLHTTP_MAX_REQS 16
#define LLHTTP_MAX_BODY 65536

typedef struct {
  VALUE root; /* [reqs, cur_url, cur_headers, cur_field, cur_val, cur_body] */
  int in_val;
  int headers_done;
  int req_count;
} llhttp_rb_ctx_t;

static inline VALUE ll_reqs(llhttp_rb_ctx_t *c)    { return RARRAY_AREF(c->root, 0); }
static inline VALUE ll_url(llhttp_rb_ctx_t *c)     { return RARRAY_AREF(c->root, 1); }
static inline VALUE ll_headers(llhttp_rb_ctx_t *c) { return RARRAY_AREF(c->root, 2); }
static inline VALUE ll_field(llhttp_rb_ctx_t *c)   { return RARRAY_AREF(c->root, 3); }
static inline VALUE ll_val(llhttp_rb_ctx_t *c)     { return RARRAY_AREF(c->root, 4); }
static inline VALUE ll_body(llhttp_rb_ctx_t *c)    { return RARRAY_AREF(c->root, 5); }

static void
ll_flush_header(llhttp_rb_ctx_t *c)
{
  if (RSTRING_LEN(ll_field(c)) > 0 || c->in_val) {
    VALUE pair = rb_ary_new_from_args(2, rb_str_dup(ll_field(c)), rb_str_dup(ll_val(c)));
    rb_ary_push(ll_headers(c), pair);
    rb_str_resize(ll_field(c), 0);
    rb_str_resize(ll_val(c), 0);
    c->in_val = 0;
  }
}

static int
ll_on_msg_begin(llhttp_t *p)
{
  llhttp_rb_ctx_t *c = (llhttp_rb_ctx_t *)p->data;
  if (c->req_count >= LLHTTP_MAX_REQS) return HPE_USER;
  rb_ary_store(c->root, 1, rb_str_buf_new(0));
  rb_ary_store(c->root, 2, rb_ary_new());
  rb_ary_store(c->root, 3, rb_str_buf_new(0));
  rb_ary_store(c->root, 4, rb_str_buf_new(0));
  rb_ary_store(c->root, 5, rb_str_buf_new(0));
  c->in_val = 0;
  c->headers_done = 0;
  return 0;
}

static int
ll_on_url(llhttp_t *p, const char *at, size_t len)
{
  llhttp_rb_ctx_t *c = (llhttp_rb_ctx_t *)p->data;
  if (RSTRING_LEN(ll_url(c)) + (long)len <= LLHTTP_MAX_BODY) {
    rb_str_cat(ll_url(c), at, (long)len);
  }
  return 0;
}

static int
ll_on_header_field(llhttp_t *p, const char *at, size_t len)
{
  llhttp_rb_ctx_t *c = (llhttp_rb_ctx_t *)p->data;
  if (c->headers_done) return 0; /* ignore chunked trailers */
  if (c->in_val) ll_flush_header(c);
  if (RSTRING_LEN(ll_field(c)) + (long)len <= LLHTTP_MAX_BODY) {
    rb_str_cat(ll_field(c), at, (long)len);
  }
  return 0;
}

static int
ll_on_header_value(llhttp_t *p, const char *at, size_t len)
{
  llhttp_rb_ctx_t *c = (llhttp_rb_ctx_t *)p->data;
  if (c->headers_done) return 0; /* ignore chunked trailers */
  c->in_val = 1;
  if (RSTRING_LEN(ll_val(c)) + (long)len <= LLHTTP_MAX_BODY) {
    rb_str_cat(ll_val(c), at, (long)len);
  }
  return 0;
}

static int
ll_on_headers_complete(llhttp_t *p)
{
  llhttp_rb_ctx_t *c = (llhttp_rb_ctx_t *)p->data;
  ll_flush_header(c);
  c->headers_done = 1;
  return 0;
}

static int
ll_on_body(llhttp_t *p, const char *at, size_t len)
{
  llhttp_rb_ctx_t *c = (llhttp_rb_ctx_t *)p->data;
  if (RSTRING_LEN(ll_body(c)) + (long)len <= LLHTTP_MAX_BODY) {
    rb_str_cat(ll_body(c), at, (long)len);
  }
  return 0;
}

static int
ll_on_msg_complete(llhttp_t *p)
{
  llhttp_rb_ctx_t *c = (llhttp_rb_ctx_t *)p->data;
  ll_flush_header(c);
  VALUE h = rb_hash_new();
  const char *mname = llhttp_method_name((llhttp_method_t)p->method);
  rb_hash_aset(h, ID2SYM(rb_intern("method")), rb_str_new_cstr(mname ? mname : ""));
  rb_hash_aset(h, ID2SYM(rb_intern("url")), ll_url(c));
  char ver[16];
  snprintf(ver, sizeof(ver), "HTTP/%u.%u", p->http_major, p->http_minor);
  rb_hash_aset(h, ID2SYM(rb_intern("version")), rb_str_new_cstr(ver));
  rb_hash_aset(h, ID2SYM(rb_intern("headers")), ll_headers(c));
  rb_hash_aset(h, ID2SYM(rb_intern("body")), ll_body(c));
  rb_ary_push(ll_reqs(c), h);
  c->req_count++;
  return 0;
}

static VALUE
rb_afl_llhttp_parse_requests(VALUE self, VALUE str)
{
  (void)self;
  StringValue(str);
  const char *ptr = RSTRING_PTR(str);
  size_t len = (size_t)RSTRING_LEN(str);

  llhttp_rb_ctx_t ctx;
  ctx.root = rb_ary_new_capa(6);
  rb_ary_store(ctx.root, 0, rb_ary_new());
  rb_ary_store(ctx.root, 1, rb_str_buf_new(0));
  rb_ary_store(ctx.root, 2, rb_ary_new());
  rb_ary_store(ctx.root, 3, rb_str_buf_new(0));
  rb_ary_store(ctx.root, 4, rb_str_buf_new(0));
  rb_ary_store(ctx.root, 5, rb_str_buf_new(0));
  ctx.in_val = 0;
  ctx.headers_done = 0;
  ctx.req_count = 0;

  llhttp_settings_t settings;
  llhttp_settings_init(&settings);
  settings.on_message_begin = ll_on_msg_begin;
  settings.on_url = ll_on_url;
  settings.on_header_field = ll_on_header_field;
  settings.on_header_value = ll_on_header_value;
  settings.on_headers_complete = ll_on_headers_complete;
  settings.on_body = ll_on_body;
  settings.on_message_complete = ll_on_msg_complete;

  llhttp_t parser;
  llhttp_init(&parser, HTTP_REQUEST, &settings);
  parser.data = &ctx;

  llhttp_errno_t err = llhttp_execute(&parser, ptr, len);
  if (err == HPE_OK) {
    err = llhttp_finish(&parser);
  }

  VALUE res = rb_hash_new();
  rb_hash_aset(res, ID2SYM(rb_intern("ok")), err == HPE_OK ? Qtrue : Qfalse);
  rb_hash_aset(res, ID2SYM(rb_intern("error")), rb_str_new_cstr(llhttp_errno_name(err)));
  const char *reason = llhttp_get_error_reason(&parser);
  rb_hash_aset(res, ID2SYM(rb_intern("reason")), rb_str_new_cstr(reason ? reason : ""));
  rb_hash_aset(res, ID2SYM(rb_intern("requests")), ll_reqs(&ctx));
  RB_GC_GUARD(ctx.root);
  RB_GC_GUARD(str);
  return res;
}

void
Init_llhttp_oracle(void)
{
  VALUE mAfl = rb_define_module("AflFuzz");
  rb_define_module_function(mAfl, "llhttp_parse_requests", rb_afl_llhttp_parse_requests, 1);
}
