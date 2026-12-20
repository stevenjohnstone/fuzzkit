/*
 * Standalone libexpat XML 1.0 oracle Ruby C extension (`expat_oracle.so`).
 * Defines `AflFuzz.expat_parse(xml)` -> {ok:, overflow:, skipped_entity:, error:, events:}.
 */

#include "ruby.h"
#include <expat.h>

#define EXPAT_MAX_EVENTS 4096
#define EXPAT_MAX_TEXT   65536

typedef struct {
  VALUE root; /* [events_ary, cur_text_str] */
  XML_Parser parser;
  int event_count;
  int overflow;
  int skipped_entity;
} expat_rb_ctx_t;

static inline VALUE exp_events(expat_rb_ctx_t *c) { return RARRAY_AREF(c->root, 0); }
static inline VALUE exp_text(expat_rb_ctx_t *c)   { return RARRAY_AREF(c->root, 1); }

static void
exp_flush_text(expat_rb_ctx_t *c)
{
  VALUE t = exp_text(c);
  if (RSTRING_LEN(t) > 0) {
    if (c->event_count < EXPAT_MAX_EVENTS) {
      VALUE ev = rb_ary_new_from_args(2, ID2SYM(rb_intern("text")), rb_str_dup(t));
      rb_ary_push(exp_events(c), ev);
      c->event_count++;
    } else {
      c->overflow = 1;
    }
    rb_str_resize(t, 0);
  }
}

static void XMLCALL
exp_on_start(void *ud, const XML_Char *name, const XML_Char **atts)
{
  expat_rb_ctx_t *c = (expat_rb_ctx_t *)ud;
  exp_flush_text(c);
  if (c->event_count >= EXPAT_MAX_EVENTS) {
    c->overflow = 1;
    XML_StopParser(c->parser, XML_FALSE);
    return;
  }
  VALUE attrs = rb_ary_new();
  if (atts) {
    for (size_t i = 0; atts[i] && atts[i + 1]; i += 2) {
      VALUE pair = rb_ary_new_from_args(2, rb_str_new_cstr(atts[i]), rb_str_new_cstr(atts[i + 1]));
      rb_ary_push(attrs, pair);
    }
  }
  rb_funcall(attrs, rb_intern("sort!"), 0);
  VALUE ev = rb_ary_new_from_args(3, ID2SYM(rb_intern("start")), rb_str_new_cstr(name ? name : ""), attrs);
  rb_ary_push(exp_events(c), ev);
  c->event_count++;
}

static void XMLCALL
exp_on_end(void *ud, const XML_Char *name)
{
  expat_rb_ctx_t *c = (expat_rb_ctx_t *)ud;
  exp_flush_text(c);
  if (c->event_count >= EXPAT_MAX_EVENTS) {
    c->overflow = 1;
    XML_StopParser(c->parser, XML_FALSE);
    return;
  }
  VALUE ev = rb_ary_new_from_args(2, ID2SYM(rb_intern("end")), rb_str_new_cstr(name ? name : ""));
  rb_ary_push(exp_events(c), ev);
  c->event_count++;
}

static void XMLCALL
exp_on_cdata(void *ud, const XML_Char *s, int len)
{
  expat_rb_ctx_t *c = (expat_rb_ctx_t *)ud;
  if (len <= 0) return;
  VALUE t = exp_text(c);
  if (RSTRING_LEN(t) + (long)len <= EXPAT_MAX_TEXT) {
    rb_str_cat(t, s, (long)len);
  }
}

static void XMLCALL
exp_on_skipped_entity(void *ud, const XML_Char *entity_name, int is_parameter_entity)
{
  (void)entity_name;
  (void)is_parameter_entity;
  expat_rb_ctx_t *c = (expat_rb_ctx_t *)ud;
  c->skipped_entity = 1;
}

static VALUE
rb_afl_expat_parse(VALUE self, VALUE str)
{
  (void)self;
  StringValue(str);
  const char *ptr = RSTRING_PTR(str);
  long len = RSTRING_LEN(str);

  XML_Parser parser = XML_ParserCreate("UTF-8");
  if (!parser) rb_raise(rb_eRuntimeError, "XML_ParserCreate failed");
  XML_SetParamEntityParsing(parser, XML_PARAM_ENTITY_PARSING_NEVER);

  expat_rb_ctx_t ctx;
  ctx.root = rb_ary_new_capa(2);
  rb_ary_store(ctx.root, 0, rb_ary_new());
  rb_ary_store(ctx.root, 1, rb_str_buf_new(0));
  ctx.parser = parser;
  ctx.event_count = 0;
  ctx.overflow = 0;
  ctx.skipped_entity = 0;

  XML_SetUserData(parser, &ctx);
  XML_SetElementHandler(parser, exp_on_start, exp_on_end);
  XML_SetCharacterDataHandler(parser, exp_on_cdata);
  XML_SetSkippedEntityHandler(parser, exp_on_skipped_entity);

  enum XML_Status st = XML_Parse(parser, ptr, (int)len, 1);
  exp_flush_text(&ctx);
  enum XML_Error err = XML_GetErrorCode(parser);
  const char *err_str = XML_ErrorString(err);
  if (err == XML_ERROR_NONE && ctx.skipped_entity) {
    err_str = "skipped entity";
  }
  XML_ParserFree(parser);

  VALUE res = rb_hash_new();
  rb_hash_aset(res, ID2SYM(rb_intern("ok")), (st == XML_STATUS_OK && !ctx.overflow && !ctx.skipped_entity) ? Qtrue : Qfalse);
  rb_hash_aset(res, ID2SYM(rb_intern("overflow")), ctx.overflow ? Qtrue : Qfalse);
  rb_hash_aset(res, ID2SYM(rb_intern("skipped_entity")), ctx.skipped_entity ? Qtrue : Qfalse);
  rb_hash_aset(res, ID2SYM(rb_intern("error")), rb_str_new_cstr(err_str ? err_str : ""));
  rb_hash_aset(res, ID2SYM(rb_intern("events")), exp_events(&ctx));
  RB_GC_GUARD(ctx.root);
  RB_GC_GUARD(str);
  return res;
}

void
Init_expat_oracle(void)
{
  VALUE mAfl = rb_define_module("AflFuzz");
  rb_define_module_function(mAfl, "expat_parse", rb_afl_expat_parse, 1);
}
