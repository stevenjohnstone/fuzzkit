/*
 * C-extension obstacle for `fuzzkit` obstacle course.
 *
 * Compiled with `-fsanitize-coverage=trace-pc-guard` so every nested `if`
 * branch feeds C edge coverage directly into `fuzzkit.so`'s AFL++ bitmap.
 */

#include "ruby.h"
#include <stdint.h>

static VALUE
rb_c_edge_ladder(VALUE self, VALUE str)
{
  (void)self;
  StringValue(str);
  const volatile uint8_t *p = (const volatile uint8_t *)RSTRING_PTR(str);
  long n = RSTRING_LEN(str);
  if (n < 6) return Qnil;

  /* 6-byte nested C branch ladder ("C_EXT!"): unsolvable by blind random fuzzing,
   * solved in milliseconds when C SanitizerCoverage edges feed AFL++! */
  if (p[0] == 'C') {
    if (p[1] == '_') {
      if (p[2] == 'E') {
        if (p[3] == 'X') {
          if (p[4] == 'T') {
            if (p[5] == '!') {
              rb_raise(rb_eRuntimeError, "solved:c_ext_edge_ladder");
            }
          }
        }
      }
    }
  }
  return Qnil;
}

void
Init_obstacle_ext(void)
{
  VALUE m = rb_define_module("ObstacleExt");
  rb_define_module_function(m, "check_ladder", rb_c_edge_ladder, 1);
}
