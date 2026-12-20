/*
 * Adversarial VM, JIT (YJIT/ZJIT), Object Shape, Constant Cache, and GC
 * compaction torture mutation emitters for libprismmutator.
 *
 * Designed for deferred-forkserver execution harnesses (`cruby_exec`) where
 * each input runs in an isolated child process, so core-class reopening,
 * refinements, undef_method, GC.compact, TracePoint, and mid-loop invalidation
 * are deterministic and never pollute subsequent inputs.
 */

#include "internal.h"

/* Find offset immediately after any leading comment/magic-comment lines (`#...\n`)
 * so prepended class reopenings / `using` statements don't break encoding headers. */
static size_t skip_leading_comments(const uint8_t *src, size_t src_len) {
    size_t pos = 0;
    while (pos < src_len && src[pos] == '#') {
        while (pos < src_len && src[pos] != '\n') {
            pos++;
        }
        if (pos < src_len && src[pos] == '\n') {
            pos++;
        }
    }
    return pos;
}

static void pick_reopen_target(
    prism_mutator_t *m,
    sem_kind_t hint,
    const char **out_class,
    const char **out_method
) {
    static const char *const int_methods[] = {
        "+", "-", "*", "/", "%", "<", "==", "<=>", "<<", "[]", "times", "to_s", "to_f", "hash"
    };
    static const char *const str_methods[] = {
        "+", "<<", "[]", "==", "<=>", "size", "empty?", "freeze", "to_s", "to_str", "to_i", "hash", "eql?", "=~"
    };
    static const char *const ary_methods[] = {
        "[]", "[]=", "<<", "+", "size", "empty?", "each", "map", "to_ary", "to_a", "hash", "eql?"
    };
    static const char *const hash_methods[] = {
        "[]", "[]=", "size", "empty?", "each", "to_hash", "to_h", "hash", "eql?"
    };
    static const char *const flt_methods[] = {
        "+", "-", "*", "/", "<", "==", "to_i", "to_s"
    };
    static const char *const rng_methods[] = {
        "each", "include?", "cover?", "=="
    };
    static const char *const core_classes[] = {
        "Integer", "String", "Array", "Hash", "Float", "Symbol", "Range", "Regexp",
        "Object", "BasicObject", "Kernel", "Module", "Class", "Proc", "Fiber",
        "NilClass", "TrueClass", "FalseClass", "Enumerator", "Struct", "Encoding"
    };
    static const char *const univ_methods[] = {
        "==", "===", "!=", "!", "hash", "eql?", "to_s", "to_str", "to_int",
        "to_ary", "to_hash", "to_proc", "method_missing", "respond_to_missing?",
        "respond_to?", "coerce", "deconstruct", "deconstruct_keys", "call",
        "initialize", "_dump"
    };

    /* 70% of the time when hint is a typed literal, target the matching core class + BOP method
     * so the reopened/refined method is likely to be exercised by the input. */
    if (pm_mut_is_typed_literal(hint) && rng_below(m, 10) < 7) {
        switch (hint) {
            case SEM_INT:
                *out_class = "Integer";
                *out_method = int_methods[rng_below(m, sizeof(int_methods) / sizeof(int_methods[0]))];
                return;
            case SEM_STRING:
                *out_class = "String";
                *out_method = str_methods[rng_below(m, sizeof(str_methods) / sizeof(str_methods[0]))];
                return;
            case SEM_ARRAY:
                *out_class = "Array";
                *out_method = ary_methods[rng_below(m, sizeof(ary_methods) / sizeof(ary_methods[0]))];
                return;
            case SEM_HASH:
                *out_class = "Hash";
                *out_method = hash_methods[rng_below(m, sizeof(hash_methods) / sizeof(hash_methods[0]))];
                return;
            case SEM_FLOAT:
                *out_class = "Float";
                *out_method = flt_methods[rng_below(m, sizeof(flt_methods) / sizeof(flt_methods[0]))];
                return;
            case SEM_RANGE:
                *out_class = "Range";
                *out_method = rng_methods[rng_below(m, sizeof(rng_methods) / sizeof(rng_methods[0]))];
                return;
            default:
                break;
        }
    }

    *out_class = core_classes[rng_below(m, sizeof(core_classes) / sizeof(core_classes[0]))];
    *out_method = univ_methods[rng_below(m, sizeof(univ_methods) / sizeof(univ_methods[0]))];
}

/* Family 1: Core-class reopening, `refine` + `using`, `undef_method` / `remove_method`,
 * `prepend`, `alias`, singleton-class reopen, and visibility flipping. */
static size_t emit_class_reopen(
    prism_mutator_t *m,
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    mut_span_t x
) {
    const uint8_t *x_ptr = src + x.start;
    size_t x_len = x.length;

    const char *cls = NULL;
    const char *meth = NULL;
    pick_reopen_target(m, x.sem_kind, &cls, &meth);

    bool is_module = (strcmp(cls, "Kernel") == 0);
    const char *kw = is_module ? "module " : "class ";
    size_t insert_at = skip_leading_comments(src, src_len);

    if (insert_at > 0) {
        ow_put(w, src, insert_at);
    }

    switch (rng_below(m, 9)) {
        case 0:
            /* Direct core-class reopen with method override */
            ow_puts(w, kw); ow_puts(w, cls); ow_puts(w, "; def "); ow_puts(w, meth);
            ow_puts(w, "(*a, &b); "); ow_put(w, x_ptr, x_len); ow_puts(w, "; end; end\n");
            break;
        case 1:
            /* Lexically-scoped refinement (`refine` + `using`) */
            ow_puts(w, "module R_; refine "); ow_puts(w, cls); ow_puts(w, " do; def "); ow_puts(w, meth);
            ow_puts(w, "(*a, &b); "); ow_put(w, x_ptr, x_len); ow_puts(w, "; end; end; end; using R_\n");
            break;
        case 2:
            /* Refinement delegating via `super` (exercises refined `invokesuper` + vm_cref) */
            ow_puts(w, "module R_; refine "); ow_puts(w, cls); ow_puts(w, " do; def "); ow_puts(w, meth);
            ow_puts(w, "(*a, &b); "); ow_put(w, x_ptr, x_len); ow_puts(w, "; super; end; end; end; using R_\n");
            break;
        case 3:
            /* Core-class reopen with `prepend Module.new` (iclass chain + BOP invalidation) */
            ow_puts(w, kw); ow_puts(w, cls); ow_puts(w, "; prepend Module.new { def "); ow_puts(w, meth);
            ow_puts(w, "(*a, &b); "); ow_put(w, x_ptr, x_len); ow_puts(w, "; end }; end\n");
            break;
        case 4:
            /* Core-class reopen with `alias` + override */
            ow_puts(w, kw); ow_puts(w, cls); ow_puts(w, "; alias :_orig_m :"); ow_puts(w, meth);
            ow_puts(w, " rescue nil; def "); ow_puts(w, meth);
            ow_puts(w, "(*a, &b); "); ow_put(w, x_ptr, x_len); ow_puts(w, "; end; end\n");
            break;
        case 5:
            /* Singleton-class reopen (`class << Cls`) */
            ow_puts(w, "class << "); ow_puts(w, cls); ow_puts(w, "; def "); ow_puts(w, meth);
            ow_puts(w, "(*a, &b); "); ow_put(w, x_ptr, x_len); ow_puts(w, "; end; end\n");
            break;
        case 6:
            /* Dynamic reopen via `class_eval` / `define_method` */
            ow_puts(w, cls); ow_puts(w, ".class_eval { define_method(:"); ow_puts(w, meth);
            ow_puts(w, ") { |*a, &b| "); ow_put(w, x_ptr, x_len); ow_puts(w, " } }\n");
            break;
        case 7:
            /* Core `undef_method` / `remove_method` (breaks C-level method assumptions) */
            ow_puts(w, cls); ow_puts(w, ".undef_method(:"); ow_puts(w, meth);
            ow_puts(w, ") rescue nil\n");
            break;
        default:
            /* Core visibility flip (`private` / `protected`) */
            ow_puts(w, cls); ow_puts(w, ".send(:private, :"); ow_puts(w, meth);
            ow_puts(w, ") rescue nil\n");
            break;
    }

    if (insert_at < src_len) {
        ow_put(w, src + insert_at, src_len - insert_at);
    }
    return w->len;
}

/* Family 2: Warm-up -> mid-loop invalidation (targets YJIT/ZJIT compilation threshold,
 * patchpoint invalidation, OSR, side-exits, and live-frame deoptimization). */
static size_t emit_warmup_deopt(
    prism_mutator_t *m,
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    mut_span_t x,
    const uint8_t *y_ptr,
    size_t y_len
) {
    const uint8_t *x_ptr = src + x.start;
    size_t x_len = x.length;
    size_t x_end = (size_t) x.start + (size_t) x.length;

    const char *cls = NULL;
    const char *meth = NULL;
    pick_reopen_target(m, x.sem_kind, &cls, &meth);

    ow_put(w, src, x.start);
    ow_puts(w, "(35.times { |_i| (");
    ow_put(w, x_ptr, x_len);
    ow_puts(w, "); if _i == 30; ");

    switch (rng_below(m, 6)) {
        case 0:
            /* Mid-loop method redefinition (BOP / method-cache / JIT patchpoint invalidation) */
            ow_puts(w, cls); ow_puts(w, ".define_method(:"); ow_puts(w, meth);
            ow_puts(w, ") { |*a, &b| "); ow_put(w, y_ptr, y_len); ow_puts(w, " } rescue nil");
            break;
        case 1:
            /* Mid-loop module prepend (iclass chain + JIT invalidation) */
            ow_puts(w, cls); ow_puts(w, ".prepend(Module.new { def "); ow_puts(w, meth);
            ow_puts(w, "(*a, &b); "); ow_put(w, y_ptr, y_len); ow_puts(w, "; end }) rescue nil");
            break;
        case 2:
            /* Mid-loop undef_method */
            ow_puts(w, cls); ow_puts(w, ".undef_method(:"); ow_puts(w, meth);
            ow_puts(w, ") rescue nil");
            break;
        case 3:
            /* Mid-loop TracePoint enable (forces JIT frame materialization / deopt) */
            ow_puts(w, "TracePoint.new(:call, :return, :line) { |tp| tp.self }.enable { ");
            ow_put(w, y_ptr, y_len); ow_puts(w, " }");
            break;
        case 4:
            /* Mid-loop GC.compact (moves objects referenced by JITted code / IC caches) */
            ow_puts(w, "GC.compact");
            break;
        default:
            /* Mid-loop constant cache invalidation */
            ow_puts(w, "Object.send(:remove_const, :K_) rescue nil; Object.const_set(:K_, ");
            ow_put(w, y_ptr, y_len); ow_puts(w, ")");
            break;
    }

    ow_puts(w, "; end })");
    if (x_end < src_len) {
        ow_put(w, src + x_end, src_len - x_end);
    }
    return w->len;
}

/* Family 3: Object Shapes & ivar transitions (`remove_instance_variable`, `SHAPE_TOO_COMPLEX`,
 * `extend`, `freeze`, singleton-method + ivar interaction, `dup`/`clone`). */
static size_t emit_shape_torture(
    prism_mutator_t *m,
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    mut_span_t x,
    const uint8_t *y_ptr,
    size_t y_len
) {
    const uint8_t *x_ptr = src + x.start;
    size_t x_len = x.length;
    size_t x_end = (size_t) x.start + (size_t) x.length;

    ow_put(w, src, x.start);

    switch (rng_below(m, 4)) {
        case 0:
            /* Add/remove ivars + GC.compact + dup across shape transitions */
            ow_puts(w, "(Object.new.tap { |o| o.instance_variable_set(:@a, ");
            ow_put(w, x_ptr, x_len);
            ow_puts(w, "); o.instance_variable_set(:@b, ");
            ow_put(w, y_ptr, y_len);
            ow_puts(w, "); o.remove_instance_variable(:@a); GC.compact; o.dup; o.instance_variable_set(:@a, ");
            ow_put(w, y_ptr, y_len);
            ow_puts(w, ") })");
            break;
        case 1:
            /* Push object into SHAPE_TOO_COMPLEX (many ivars + delete middle + clone) */
            ow_puts(w, "(Object.new.tap { |o| 12.times { |i| o.instance_variable_set(:@_v0.to_s.sub('0', i.to_s), ");
            ow_put(w, x_ptr, x_len);
            ow_puts(w, ") }; o.remove_instance_variable(:@_v3); o.clone; o.freeze })");
            break;
        case 2:
            /* Interleaved extend + ivar mutation + freeze */
            ow_puts(w, "(Object.new.tap { |o| o.instance_variable_set(:@x, ");
            ow_put(w, x_ptr, x_len);
            ow_puts(w, "); o.extend(Module.new { def _t; @x; end }); o._t; o.instance_variable_set(:@y, ");
            ow_put(w, y_ptr, y_len);
            ow_puts(w, "); o.freeze })");
            break;
        default:
            /* Singleton method + ivar removal + re-add */
            ow_puts(w, "(Object.new.tap { |o| o.instance_variable_set(:@k, ");
            ow_put(w, x_ptr, x_len);
            ow_puts(w, "); o.define_singleton_method(:_g) { @k }; o._g; o.remove_instance_variable(:@k); o._g })");
            break;
    }

    if (x_end < src_len) {
        ow_put(w, src + x_end, src_len - x_end);
    }
    return w->len;
}

/* Family 4: GC.compact inside coercion / dispatch callbacks (exposes missing RB_GC_GUARD
 * and unpinned RSTRING_PTR / RARRAY_CONST_PTR across C boundaries). */
static size_t emit_gc_compact_torture(
    prism_mutator_t *m,
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    mut_span_t x,
    const uint8_t *y_ptr,
    size_t y_len
) {
    const uint8_t *x_ptr = src + x.start;
    size_t x_len = x.length;
    size_t x_end = (size_t) x.start + (size_t) x.length;

    switch (rng_below(m, 3)) {
        case 0:
            /* Coercion proxy object that runs GC.compact on every C-level conversion hook */
            ow_put(w, src, x.start);
            ow_puts(w, "(class G_; def to_int; GC.compact; ");
            ow_put(w, x_ptr, x_len);
            ow_puts(w, "; end; def to_str; GC.compact; (");
            ow_put(w, y_ptr, y_len);
            ow_puts(w, ").to_s; end; def to_ary; GC.compact; [");
            ow_put(w, x_ptr, x_len);
            ow_puts(w, "]; end; def hash; GC.compact; 42; end; def eql?(o); GC.compact; true; end; end; G_.new)");
            if (x_end < src_len) {
                ow_put(w, src + x_end, src_len - x_end);
            }
            return w->len;
        case 1: {
            /* Prepend a core-class hook that runs GC.compact inside a hot method */
            const char *cls = NULL;
            const char *meth = NULL;
            pick_reopen_target(m, x.sem_kind, &cls, &meth);
            bool is_module = (strcmp(cls, "Kernel") == 0);
            size_t insert_at = skip_leading_comments(src, src_len);
            if (insert_at > 0) {
                ow_put(w, src, insert_at);
            }
            ow_puts(w, is_module ? "module " : "class ");
            ow_puts(w, cls);
            ow_puts(w, "; def ");
            ow_puts(w, meth);
            ow_puts(w, "(*a, &b); GC.compact; ");
            ow_put(w, x_ptr, x_len);
            ow_puts(w, "; end; end\n");
            if (insert_at < src_len) {
                ow_put(w, src + insert_at, src_len - insert_at);
            }
            return w->len;
        }
        default:
            /* Inline GC.compact around expression X */
            ow_put(w, src, x.start);
            ow_puts(w, "((");
            ow_put(w, x_ptr, x_len);
            ow_puts(w, ").tap { GC.compact })");
            if (x_end < src_len) {
                ow_put(w, src + x_end, src_len - x_end);
            }
            return w->len;
    }
}

/* Family 5: Scoped TracePoint frame / binding materialization. */
static size_t emit_tracepoint_torture(
    prism_mutator_t *m,
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    mut_span_t x
) {
    const uint8_t *x_ptr = src + x.start;
    size_t x_len = x.length;
    size_t x_end = (size_t) x.start + (size_t) x.length;

    ow_put(w, src, x.start);
    switch (rng_below(m, 3)) {
        case 0:
            ow_puts(w, "(TracePoint.new(:call, :return) { |tp| tp.self; tp.return_value if tp.event == :return }.enable { ");
            ow_put(w, x_ptr, x_len);
            ow_puts(w, " })");
            break;
        case 1:
            ow_puts(w, "(TracePoint.new(:b_call, :raise) { |tp| tp.binding }.enable { ");
            ow_put(w, x_ptr, x_len);
            ow_puts(w, " })");
            break;
        default:
            ow_puts(w, "(TracePoint.new(:line) { |tp| tp.binding.local_variables }.enable { ");
            ow_put(w, x_ptr, x_len);
            ow_puts(w, " })");
            break;
    }
    if (x_end < src_len) {
        ow_put(w, src + x_end, src_len - x_end);
    }
    return w->len;
}

/* Family 6: Constant cache invalidation, `autoload`, and `require` (`load.c` / `Ruby::Box#require`). */
static size_t emit_const_cache_torture(
    prism_mutator_t *m,
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    mut_span_t x,
    const uint8_t *y_ptr,
    size_t y_len
) {
    const uint8_t *x_ptr = src + x.start;
    size_t x_len = x.length;
    size_t x_end = (size_t) x.start + (size_t) x.length;

    ow_put(w, src, x.start);
    switch (rng_below(m, 6)) {
        case 0:
            ow_puts(w, "(module C_; K = (");
            ow_put(w, x_ptr, x_len);
            ow_puts(w, "); end; C_::K; C_.send(:remove_const, :K); C_.const_set(:K, (");
            ow_put(w, y_ptr, y_len);
            ow_puts(w, ")); C_::K)");
            break;
        case 1:
            ow_puts(w, "(module C_; def self.const_missing(n); ");
            ow_put(w, x_ptr, x_len);
            ow_puts(w, "; end; end; C_::MISSING)");
            break;
        case 2:
            ow_puts(w, "(module C_; K = (");
            ow_put(w, x_ptr, x_len);
            ow_puts(w, "); private_constant :K; end; (C_::K rescue nil))");
            break;
        case 3:
            /* autoload + const_get triggering load.c */
            ow_puts(w, "(module C_; autoload :A_, 'delegate'; end; (C_::A_ rescue nil); ");
            ow_put(w, x_ptr, x_len);
            ow_puts(w, ")");
            break;
        case 4:
            /* Pure-Ruby stdlib require (safe under read-only seccomp + RUBY_BOX=1) */
            ow_puts(w, "(require 'forwardable'; require 'weakref'; ");
            ow_put(w, x_ptr, x_len);
            ow_puts(w, ")");
            break;
        default:
            /* Ruby::Box#require on pure-Ruby stdlib */
            ow_puts(w, "((defined?(Ruby::Box) ? (Ruby::Box.new.require('delegate') rescue nil) : nil); ");
            ow_put(w, x_ptr, x_len);
            ow_puts(w, ")");
            break;
    }
    if (x_end < src_len) {
        ow_put(w, src + x_end, src_len - x_end);
    }
    return w->len;
}

/* Family 7: Calling-convention, non-local escape (`Proc.new { return }` + `ensure`),
 * `UnboundMethod#bind_call`, `...` forwarding, and Ruby 4.x `Ruby::Box`. */
static size_t emit_callconv_torture(
    prism_mutator_t *m,
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    mut_span_t x,
    const uint8_t *y_ptr,
    size_t y_len
) {
    const uint8_t *x_ptr = src + x.start;
    size_t x_len = x.length;
    size_t x_end = (size_t) x.start + (size_t) x.length;

    ow_put(w, src, x.start);
    switch (rng_below(m, 4)) {
        case 0:
            /* Ruby 4.x Ruby::Box isolated eval (guarded when RUBY_BOX is disabled) */
            ow_puts(w, "(defined?(Ruby::Box) ? (Ruby::Box.new.eval(");
            ow_put_single_quoted(w, x_ptr, x_len);
            ow_puts(w, ") rescue nil) : (");
            ow_put(w, x_ptr, x_len);
            ow_puts(w, "))");
            break;
        case 1:
            /* Argument forwarding `...` into mixed splat/kwrest/block receiver */
            ow_puts(w, "(def _f(...); _g(...); end; def _g(*a, **kw, &b); ");
            ow_put(w, x_ptr, x_len);
            ow_puts(w, "; end; _f(");
            ow_put(w, y_ptr, y_len);
            ow_puts(w, "))");
            break;
        case 2:
            /* UnboundMethod#bind_call */
            ow_puts(w, "(Object.instance_method(:to_s).bind_call(");
            ow_put(w, x_ptr, x_len);
            ow_puts(w, "))");
            break;
        default:
            /* Non-local return from Proc.new across ensure */
            ow_puts(w, "(def _nl; _p = Proc.new { return (");
            ow_put(w, x_ptr, x_len);
            ow_puts(w, ") }; begin; _p.call; ensure; ");
            ow_put(w, y_ptr, y_len);
            ow_puts(w, "; end; end; _nl)");
            break;
    }
    if (x_end < src_len) {
        ow_put(w, src + x_end, src_len - x_end);
    }
    return w->len;
}

size_t pm_mut_emit_torture(
    prism_mutator_t *m,
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    const ast_index_t *idx_a,
    const ast_index_t *idx_b,
    const uint8_t *src_b
) {
    mut_span_t x = pm_mut_pick_value_node(m, idx_a);

    const uint8_t *y_ptr;
    size_t y_len;
    if (idx_b != NULL && src_b != NULL && idx_b->node_count > 0 && rng_below(m, 2) == 0) {
        mut_span_t y = pm_mut_pick_value_node(m, idx_b);
        y_ptr = src_b + y.start;
        y_len = y.length;
    } else {
        mut_span_t y = pm_mut_pick_value_node(m, idx_a);
        y_ptr = src + y.start;
        y_len = y.length;
    }

    size_t roll = rng_below(m, 100);
    if (roll < 25) {
        /* 25%: Core-class reopen / refine+using / undef_method / prepend / visibility flip */
        return emit_class_reopen(m, w, src, src_len, x);
    }
    if (roll < 45) {
        /* 20%: Warm-up -> mid-loop invalidation (YJIT/ZJIT deopt, OSR, patchpoints) */
        return emit_warmup_deopt(m, w, src, src_len, x, y_ptr, y_len);
    }
    if (roll < 60) {
        /* 15%: Object Shapes & ivar transitions (TOO_COMPLEX, remove_instance_variable) */
        return emit_shape_torture(m, w, src, src_len, x, y_ptr, y_len);
    }
    if (roll < 75) {
        /* 15%: GC.compact inside coercion / dispatch callbacks */
        return emit_gc_compact_torture(m, w, src, src_len, x, y_ptr, y_len);
    }
    if (roll < 85) {
        /* 10%: Mid-execution TracePoint frame / binding materialization */
        return emit_tracepoint_torture(m, w, src, src_len, x);
    }
    if (roll < 93) {
        /* 8%: Constant cache invalidation */
        return emit_const_cache_torture(m, w, src, src_len, x, y_ptr, y_len);
    }
    /* 7%: Calling-convention, non-local escape, and Ruby::Box */
    return emit_callconv_torture(m, w, src, src_len, x, y_ptr, y_len);
}
