/*
 * Standalone liburiparser RFC 3986 oracle Ruby C extension (`uriparser_oracle.so`).
 * Defines `AflFuzz.rfc3986_parse(url, base = nil)` -> [scheme, userinfo, host, port] or nil.
 */

#include "ruby.h"
#include <stddef.h>
#include <string.h>

#define URI_NO_UNICODE 1
#define URI_STATIC_BUILD 1
#include "uriparser/Uri.h"

static VALUE
uri_range_to_rb_str(UriTextRangeA r)
{
  if (!r.first) return Qnil;
  ptrdiff_t len = r.afterLast - r.first;
  if (len < 0) len = 0;
  return rb_utf8_str_new(r.first, (long)len);
}

static VALUE
rb_afl_rfc3986_parse(int argc, VALUE *argv, VALUE self)
{
  (void)self;
  VALUE v_url = Qnil;
  VALUE v_base = Qnil;
  rb_scan_args(argc, argv, "11", &v_url, &v_base);
  StringValue(v_url);
  const char *u_ptr = RSTRING_PTR(v_url);
  size_t u_len = (size_t)RSTRING_LEN(v_url);
  if (memchr(u_ptr, '\0', u_len) != NULL) return Qnil;

  UriUriA uri;
  if (uriParseSingleUriExA(&uri, u_ptr, u_ptr + u_len, NULL) != URI_SUCCESS) {
    uriFreeUriMembersA(&uri);
    return Qnil;
  }

  UriUriA target;
  int use_resolved = 0;
  if (!NIL_P(v_base)) {
    StringValue(v_base);
    const char *b_ptr = RSTRING_PTR(v_base);
    size_t b_len = (size_t)RSTRING_LEN(v_base);
    UriUriA base_uri;
    if (uriParseSingleUriExA(&base_uri, b_ptr, b_ptr + b_len, NULL) != URI_SUCCESS) {
      uriFreeUriMembersA(&base_uri);
      uriFreeUriMembersA(&uri);
      return Qnil;
    }
    if (uriAddBaseUriA(&target, &uri, &base_uri) != URI_SUCCESS) {
      uriFreeUriMembersA(&target);
      uriFreeUriMembersA(&base_uri);
      uriFreeUriMembersA(&uri);
      return Qnil;
    }
    uriFreeUriMembersA(&base_uri);
    uriFreeUriMembersA(&uri);
    use_resolved = 1;
  }

  UriUriA *res = use_resolved ? &target : &uri;
  if (uriNormalizeSyntaxA(res) != URI_SUCCESS) {
    uriFreeUriMembersA(res);
    return Qnil;
  }

  VALUE ary = rb_ary_new_capa(4);
  rb_ary_push(ary, uri_range_to_rb_str(res->scheme));
  rb_ary_push(ary, uri_range_to_rb_str(res->userInfo));
  rb_ary_push(ary, uri_range_to_rb_str(res->hostText));
  rb_ary_push(ary, uri_range_to_rb_str(res->portText));
  uriFreeUriMembersA(res);
  return ary;
}

void
Init_uriparser_oracle(void)
{
  VALUE mAfl = rb_define_module("AflFuzz");
  rb_define_module_function(mAfl, "rfc3986_parse", rb_afl_rfc3986_parse, -1);
}
