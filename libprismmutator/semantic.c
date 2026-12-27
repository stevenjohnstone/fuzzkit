/*
 * Semantic, runtime, stdlib, eval, and GC mutation emitters for libprismmutator.
 *
 * Uses AST node semantic classifications (sem_kind_t) to:
 *   - filter method-chaining and wrapper targets to value expressions,
 *   - dispatch type-matched stdlib method chains (Array/String/Integer/Float/Hash/Range),
 *   - inject metaprogramming / runtime statements into class/module/def bodies, and
 *   - perform type-preserving subtree crossover across donor inputs.
 */

#include "internal.h"

/* Pick a value-producing node from idx, preferring typed literals (Array/String/Int/Float/Hash/Range)
 * 60% of the time when any exist, and avoiding bare control-flow statements (return/break/while). */
mut_span_t pm_mut_pick_value_node(prism_mutator_t *m, const ast_index_t *idx) {
    size_t typed_indices[PM_MUT_MAX_NODES];
    size_t typed_count = 0;
    size_t val_indices[PM_MUT_MAX_NODES];
    size_t val_count = 0;

    for (size_t i = 0; i < idx->node_count; i++) {
        sem_kind_t k = idx->nodes[i].sem_kind;
        if (pm_mut_is_typed_literal(k)) {
            typed_indices[typed_count++] = i;
            val_indices[val_count++] = i;
        } else if (pm_mut_is_value_kind(k)) {
            val_indices[val_count++] = i;
        }
    }

    if (typed_count > 0 && rng_below(m, 10) < 6) {
        return idx->nodes[typed_indices[rng_below(m, typed_count)]];
    }
    if (val_count > 0) {
        return idx->nodes[val_indices[rng_below(m, val_count)]];
    }
    return idx->nodes[rng_below(m, idx->node_count)];
}

static const char *pick_chain_for_kind(prism_mutator_t *m, sem_kind_t kind) {
    static const char *const array_chains[] = {
        ".pack('C*')", ".pack('Q<*')", ".pack('m0')", ".pack('a4x2C*')",
        ".bsearch { |e| e }", ".bsearch_index { |e| e }",
        ".each_cons(2).to_a", ".each_slice(2).to_a",
        ".combination(2).to_a", ".permutation(2).to_a",
        ".rotate(1)", ".flatten(1)", ".compact", ".uniq", ".transpose",
        ".sort", ".reverse", ".zip([1, 2])", ".product([1])",
        ".dig(0)", ".fetch(0, nil)", ".slice!(0, 1)", ".fill(0, 0, 2)"
    };
    static const char *const string_chains[] = {
        ".unpack('C*')", ".unpack1('H*')", ".unpack('m0')", ".unpack('s<L>G')",
        ".byteslice(0, 2)", ".tr('a-z', 'A-Z')", ".squeeze", ".rpartition('a')",
        ".center(8, '0')", ".ljust(8, '0')", ".split('', -1)", ".succ",
        ".gsub('a', 'b')", ".delete_prefix('a')", ".chomp",
        ".bytes", ".chars", ".each_byte.to_a",
        ".upcase", ".downcase", ".swapcase", ".capitalize",
        ".upcase(:turkic)", ".downcase(:lithuanian)", ".downcase(:fold)",
        ".b.force_encoding('Windows-1252').upcase",
        ".b.force_encoding('ISO-8859-1').swapcase",
        ".hex", ".oct", ".to_i(16)", ".to_f", ".to_sym"
    };
    static const char *const int_chains[] = {
        ".divmod(3)", ".pow(3, 7)", ".gcd(6)", ".lcm(4)",
        ".bit_length", ".digits(16)", ".chr", ".to_s(16)",
        ".clamp(0, 10)", ".fdiv(3)", ".abs",
        ".nobits?(1)", ".allbits?(1)", ".anybits?(1)",
        ".times.to_a", ".upto(5).to_a"
    };
    static const char *const float_chains[] = {
        ".round(2)", ".ceil", ".floor", ".truncate",
        ".clamp(0.0, 10.0)", ".divmod(2.5)",
        ".finite?", ".infinite?", ".nan?",
        ".next_float", ".prev_float", ".to_i", ".to_s", ".abs"
    };
    static const char *const hash_chains[] = {
        ".invert", ".rehash",
        ".transform_values { |v| v }", ".transform_keys { |k| k }",
        ".merge({a: 1})", ".dig(:a)", ".fetch(:a, nil)",
        ".select { |k, v| k }", ".reject { |k, v| !k }",
        ".slice(:a)", ".except(:a)", ".flatten(2)",
        ".assoc(:a)", ".rassoc(1)", ".keys", ".values", ".compact"
    };
    static const char *const range_chains[] = {
        ".cover?(0)", ".include?(0)", ".step(2).to_a",
        ".size", ".min", ".max", ".minmax",
        ".bsearch { |e| e }", ".entries", ".each.take(3)",
        ".first(2)", ".last(2)", ".begin", ".end", ".exclude_end?"
    };
    static const char *const universal_chains[] = {
        ".dup", ".clone", ".freeze", ".hash", ".inspect",
        ".to_s", ".to_a", ".to_h", ".itself", ".class",
        ".object_id", ".respond_to?(:to_int)",
        ".send(:to_s)", ".instance_eval { self }", ".tap { GC.start }"
    };

    /* 15% cross-type chaos so coercion / NoMethodError / method_missing paths stay exercised. */
    if (pm_mut_is_typed_literal(kind) && rng_below(m, 20) < 3) {
        kind = (sem_kind_t) (SEM_ARRAY + rng_below(m, 6));
    } else if (kind == SEM_VALUE && rng_below(m, 2) == 0) {
        /* For general value expressions (calls, vars, etc.), pick a typed table half the time
         * so non-literal expressions like `x` or `foo()` still get rich stdlib chains. */
        kind = (sem_kind_t) (SEM_ARRAY + rng_below(m, 6));
    }

    switch (kind) {
        case SEM_ARRAY:
            return array_chains[rng_below(m, sizeof(array_chains) / sizeof(array_chains[0]))];
        case SEM_STRING:
            return string_chains[rng_below(m, sizeof(string_chains) / sizeof(string_chains[0]))];
        case SEM_INT:
            return int_chains[rng_below(m, sizeof(int_chains) / sizeof(int_chains[0]))];
        case SEM_FLOAT:
            return float_chains[rng_below(m, sizeof(float_chains) / sizeof(float_chains[0]))];
        case SEM_HASH:
            return hash_chains[rng_below(m, sizeof(hash_chains) / sizeof(hash_chains[0]))];
        case SEM_RANGE:
            return range_chains[rng_below(m, sizeof(range_chains) / sizeof(range_chains[0]))];
        default:
            return universal_chains[rng_below(m, sizeof(universal_chains) / sizeof(universal_chains[0]))];
    }
}

static size_t emit_typed_chain(
    prism_mutator_t *m,
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    mut_span_t x
) {
    const uint8_t *x_ptr = src + x.start;
    size_t x_len = x.length;
    size_t x_end = (size_t) x.start + (size_t) x.length;
    const char *ch = pick_chain_for_kind(m, x.sem_kind);

    ow_put(w, src, x.start);
    ow_puts(w, "((");
    ow_put(w, x_ptr, x_len);
    ow_puts(w, ")");
    ow_puts(w, ch);
    ow_puts(w, ")");
    if (x_end < src_len) {
        ow_put(w, src + x_end, src_len - x_end);
    }
    return w->len;
}

static size_t emit_body_inject(
    prism_mutator_t *m,
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    const ast_index_t *idx
) {
    if (idx->body_site_count == 0) {
        return 0;
    }
    mut_body_site_t site = idx->body_sites[rng_below(m, idx->body_site_count)];
    if (site.insert_pos > src_len) {
        return 0;
    }

    static const char *const class_stmts[] = {
        "attr_accessor :_a",
        "def method_missing(m, *a); self; end",
        "def to_int; 1; end",
        "def to_str; ''; end",
        "def to_ary; [1]; end",
        "def hash; 42; end; def eql?(o); true; end",
        "alias :_m :to_s",
        "undef :_m rescue nil",
        "include Enumerable",
        "prepend Module.new",
        "private",
        "protected",
        "define_method(:_dm) { |*a| a }",
        "const_set(:_K, 1)",
        "refine Integer do; def +(o); super; end; end rescue nil"
    };
    static const char *const def_stmts[] = {
        "GC.start",
        "return super rescue nil",
        "yield if block_given?",
        "binding.local_variables",
        "eval('1')",
        "ensure; nil"
    };

    const char *stmt = site.is_class_like
        ? class_stmts[rng_below(m, sizeof(class_stmts) / sizeof(class_stmts[0]))]
        : def_stmts[rng_below(m, sizeof(def_stmts) / sizeof(def_stmts[0]))];

    ow_put(w, src, site.insert_pos);
    ow_puts(w, "; ");
    ow_puts(w, stmt);
    ow_puts(w, "; ");
    ow_put(w, src + site.insert_pos, src_len - site.insert_pos);
    return w->len;
}

size_t pm_mut_emit_typed_crossover(
    prism_mutator_t *m,
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    const ast_index_t *idx_a,
    const ast_index_t *idx_b,
    const uint8_t *src_b
) {
    if (idx_b == NULL || src_b == NULL || idx_b->node_count == 0) {
        return 0;
    }

    /* Collect candidate kinds present in both A and B (preferring typed literals). */
    size_t a_indices[PM_MUT_MAX_NODES];
    size_t a_count = 0;
    bool b_has_kind[10] = { false };

    for (size_t i = 0; i < idx_b->node_count; i++) {
        sem_kind_t k = idx_b->nodes[i].sem_kind;
        if (pm_mut_is_value_kind(k)) {
            b_has_kind[k] = true;
        }
    }

    /* First try typed literals (Array/String/Int/Float/Hash/Range). */
    for (size_t i = 0; i < idx_a->node_count; i++) {
        sem_kind_t k = idx_a->nodes[i].sem_kind;
        if (pm_mut_is_typed_literal(k) && b_has_kind[k]) {
            a_indices[a_count++] = i;
        }
    }
    /* Fall back to matching SEM_VALUE nodes if no typed literals overlap. */
    if (a_count == 0 && b_has_kind[SEM_VALUE]) {
        for (size_t i = 0; i < idx_a->node_count; i++) {
            if (idx_a->nodes[i].sem_kind == SEM_VALUE) {
                a_indices[a_count++] = i;
            }
        }
    }
    if (a_count == 0) {
        return 0;
    }

    mut_span_t x = idx_a->nodes[a_indices[rng_below(m, a_count)]];
    size_t b_matches[PM_MUT_MAX_NODES];
    size_t b_match_count = 0;
    for (size_t i = 0; i < idx_b->node_count; i++) {
        if (idx_b->nodes[i].sem_kind == x.sem_kind) {
            b_matches[b_match_count++] = i;
        }
    }
    if (b_match_count == 0) {
        return 0;
    }

    mut_span_t y = idx_b->nodes[b_matches[rng_below(m, b_match_count)]];
    bool parens = (x.sem_kind == SEM_VALUE || x.sem_kind == SEM_RANGE) && rng_below(m, 3) == 0;
    return pm_mut_emit_replace(w, src, src_len, x.start, x.length, src_b + y.start, y.length, parens);
}

static size_t emit_gadget_pack_mutation(
    prism_mutator_t *m,
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    mut_span_t x,
    const uint8_t *y_ptr,
    size_t y_len
) {
    uint32_t enabled[7];
    size_t n = 0;
    if (m->gadget_mask & PM_GADGET_TIME)      enabled[n++] = PM_GADGET_TIME;
    if (m->gadget_mask & PM_GADGET_IOBUFFER)  enabled[n++] = PM_GADGET_IOBUFFER;
    if (m->gadget_mask & PM_GADGET_OBJSPACE)  enabled[n++] = PM_GADGET_OBJSPACE;
    if (m->gadget_mask & PM_GADGET_TRANSCODE) enabled[n++] = PM_GADGET_TRANSCODE;
    if (m->gadget_mask & PM_GADGET_RACTOR)    enabled[n++] = PM_GADGET_RACTOR;
    if (m->gadget_mask & PM_GADGET_STRSCAN)   enabled[n++] = PM_GADGET_STRSCAN;
    if (m->gadget_mask & PM_GADGET_ZLIB)      enabled[n++] = PM_GADGET_ZLIB;
    if (n == 0) {
        return 0;
    }

    const uint8_t *x_ptr = src + x.start;
    size_t x_len = x.length;
    size_t x_end = (size_t) x.start + (size_t) x.length;

    ow_put(w, src, x.start);

    uint32_t pack = enabled[rng_below(m, n)];
    switch (pack) {
        case PM_GADGET_TIME:
            switch (rng_below(m, 5)) {
                case 0:
                    ow_puts(w, "Time.new(2024, 2, 29, 23, 59, ("); ow_put(w, x_ptr, x_len); ow_puts(w, "), '+09:00').then { |t| [t.strftime('%Y-%m-%dT%H:%M:%S.%9N%z %Z %a %b %U %W %G-W%V-%u'), t.round(3), t.floor(2), t.ceil(2), t.subsec] }");
                    break;
                case 1:
                    ow_puts(w, "(class _TZ; def local_to_utc(t); t - 3600; end; def utc_to_local(t); t + 3600; end; def abbr(t); 'FZ'; end; end; _tz = _TZ.new; _t = Time.new(2024, 6, 15, 12, 0, 0, _tz); [_t.getlocal(_tz), _t.localtime(_tz), _t + ("); ow_put(w, x_ptr, x_len); ow_puts(w, ")])");
                    break;
                case 2:
                    ow_puts(w, "Time.at(("); ow_put(w, x_ptr, x_len); ow_puts(w, "), ("); ow_put(w, y_ptr, y_len); ow_puts(w, "), :nsec, in: '+05:30').then { |t| [t.to_r, t.to_f, t.to_a, t.getutc, t.gmt?, t.dst?, t.zone, t.utc_offset] }");
                    break;
                case 3:
                    ow_puts(w, "Time.utc(1970, 1, 1).then { |t| [t - ("); ow_put(w, x_ptr, x_len); ow_puts(w, "), t + ("); ow_put(w, y_ptr, y_len); ow_puts(w, "), t <=> Time.at(0), t.hash, t.eql?(Time.at(0))] }");
                    break;
                default:
                    ow_puts(w, "Time.local(2038, 1, 19, 3, 14, 7).then { |t| [t.monday?, t.sunday?, t.yday, t.wday, t.tv_nsec, t.inspect] }");
                    break;
            }
            break;
        case PM_GADGET_IOBUFFER:
            switch (rng_below(m, 5)) {
                case 0:
                    ow_puts(w, "IO::Buffer.new(64).then { |b| b.set_string(("); ow_put(w, x_ptr, x_len); ow_puts(w, ").to_s); [b.get_value(:U32, 0), b.get_value(:s64, 0), b.get_value(:f64, 0), b.slice(0, 16).get_string] }");
                    break;
                case 1:
                    ow_puts(w, "IO::Buffer.new(32).then { |b| b.set_value(:u32, 0, ("); ow_put(w, x_ptr, x_len); ow_puts(w, ").to_i); b.set_values([:U8, :S16, :u32], 0, [1, -2, ("); ow_put(w, y_ptr, y_len); ow_puts(w, ").to_i]); b.values(:U8, 0, 8) }");
                    break;
                case 2:
                    ow_puts(w, "IO::Buffer.new(32).then { |b| b2 = IO::Buffer.new(16); b2.clear(0xff); b.copy(b2, 4, 8, 0); b.and!(b2); b.or!(b2); b.xor!(b2); b.not!; b.hexdump }");
                    break;
                case 3:
                    ow_puts(w, "IO::Buffer.for(("); ow_put(w, x_ptr, x_len); ow_puts(w, ").to_s.dup).then { |b| b.locked { b.each(:U8, 0, 4).to_a }; b.resize(48); b.transfer.size }");
                    break;
                default:
                    ow_puts(w, "IO::Buffer.new(16, IO::Buffer::MAPPED).then { |b| b.pwrite(("); ow_put(w, x_ptr, x_len); ow_puts(w, ").to_s, 0); b.pread(8, 0); b.free }");
                    break;
            }
            break;
        case PM_GADGET_OBJSPACE:
            switch (rng_below(m, 3)) {
                case 0:
                    ow_puts(w, "(require 'objspace'; _o = ("); ow_put(w, x_ptr, x_len); ow_puts(w, "); [ObjectSpace.memsize_of(_o), ObjectSpace.reachable_objects_from(_o)&.size, ObjectSpace.dump(_o), ObjectSpace.internal_class_of(_o)])");
                    break;
                case 1:
                    ow_puts(w, "(require 'objspace'; [ObjectSpace.count_objects_size, ObjectSpace.count_tdata_objects, ObjectSpace.count_imemo_objects, ObjectSpace.memsize_of_all])");
                    break;
                default:
                    ow_puts(w, "(require 'objspace'; ObjectSpace.trace_object_allocations { _v = ("); ow_put(w, x_ptr, x_len); ow_puts(w, "); [ObjectSpace.allocation_sourcefile(_v), ObjectSpace.allocation_sourceline(_v), ObjectSpace.allocation_generation(_v)] })");
                    break;
            }
            break;
        case PM_GADGET_TRANSCODE:
            switch (rng_below(m, 4)) {
                case 0:
                    ow_puts(w, "Encoding::Converter.new('UTF-8', 'UTF-16BE', undef: :replace, invalid: :replace, replace: '?').then { |ec| _o = +''.b; [ec.primitive_convert(("); ow_put(w, x_ptr, x_len); ow_puts(w, ").to_s.dup, _o, nil, 64), ec.finish, ec.primitive_errinfo, _o] }");
                    break;
                case 1:
                    ow_puts(w, "Encoding::Converter.new('UTF-8', 'ISO-2022-JP', crlf_newline: true, xml: :attr).then { |ec| ec.convert(("); ow_put(w, x_ptr, x_len); ow_puts(w, ").to_s) + ec.finish }");
                    break;
                case 2:
                    ow_puts(w, "Encoding::Converter.new('EUC-JP', 'Shift_JIS', universal_newline: true).then { |ec| _o = +''.b; ec.primitive_convert(("); ow_put(w, x_ptr, x_len); ow_puts(w, ").to_s.b, _o, nil, 32, partial_input: true); ec.putback(1); ec.insert_output('?'); ec.last_error }");
                    break;
                default:
                    ow_puts(w, "(("); ow_put(w, x_ptr, x_len); ow_puts(w, ").to_s.encode('UTF-32LE', 'UTF-8', invalid: :replace, undef: :replace, fallback: ->(c) { c.ord.to_s }))");
                    break;
            }
            break;
        case PM_GADGET_RACTOR:
            switch (rng_below(m, 4)) {
                case 0:
                    ow_puts(w, "(Ractor.make_shareable(("); ow_put(w, x_ptr, x_len); ow_puts(w, ").dup) rescue nil)");
                    break;
                case 1:
                    ow_puts(w, "(_p = Ractor::Port.new; _p.send(("); ow_put(w, x_ptr, x_len); ow_puts(w, ").to_s.freeze); _p.receive; _p.close)");
                    break;
                case 2:
                    ow_puts(w, "(Ractor.shareable_proc { "); ow_put(w, x_ptr, x_len); ow_puts(w, " } rescue nil)");
                    break;
                default:
                    ow_puts(w, "(Thread.new { Thread.current[:_k] = ("); ow_put(w, x_ptr, x_len); ow_puts(w, "); Thread.pass; Thread.current.keys }.value rescue nil)");
                    break;
            }
            break;
        case PM_GADGET_STRSCAN:
            switch (rng_below(m, 2)) {
                case 0:
                    ow_puts(w, "(require 'strscan'; StringScanner.new(("); ow_put(w, x_ptr, x_len); ow_puts(w, ").to_s, fixed_anchor: true).then { |s| [s.scan(/\\w+/), s.scan_until(/./), s.check(/.+/), s.peek(4), s.captures, s.named_captures, s.unscan, s.terminate] rescue nil })");
                    break;
                default:
                    ow_puts(w, "(require 'strscan'; StringScanner.new(("); ow_put(w, x_ptr, x_len); ow_puts(w, ").to_s).then { |s| s.skip_until(/./); s.getch; s.get_byte; s.matched_size; s.pre_match; s.post_match; s.reset })");
                    break;
            }
            break;
        default: /* PM_GADGET_ZLIB */
            switch (rng_below(m, 3)) {
                case 0:
                    ow_puts(w, "(require 'zlib'; _d = Zlib::Deflate.new(Zlib::BEST_COMPRESSION, Zlib::MAX_WBITS, 8, Zlib::FILTERED); _z = _d.deflate(("); ow_put(w, x_ptr, x_len); ow_puts(w, ").to_s, Zlib::SYNC_FLUSH) + _d.finish; _i = Zlib::Inflate.new; _i.inflate(_z) + _i.finish)");
                    break;
                case 1:
                    ow_puts(w, "(require 'zlib'; require 'stringio'; _io = StringIO.new(+''); Zlib::GzipWriter.wrap(_io) { |gz| gz.write(("); ow_put(w, x_ptr, x_len); ow_puts(w, ").to_s) }; _io.rewind; Zlib::GzipReader.new(_io).read)");
                    break;
                default:
                    ow_puts(w, "(require 'zlib'; [Zlib.crc32(("); ow_put(w, x_ptr, x_len); ow_puts(w, ").to_s), Zlib.adler32(("); ow_put(w, y_ptr, y_len); ow_puts(w, ").to_s), Zlib.crc32_combine(1, 2, 3), Zlib.adler32_combine(1, 2, 3)])");
                    break;
            }
            break;
    }

    if (x_end < src_len) {
        ow_put(w, src + x_end, src_len - x_end);
    }
    return w->len;
}

size_t pm_mut_emit_runtime_mutation(
    prism_mutator_t *m,
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    const ast_index_t *idx_a,
    const ast_index_t *idx_b,
    const uint8_t *src_b
) {
    size_t mode = rng_below(m, 20);
    if (m->gadget_mask != 0 && mode < 7) {
        /* 35% when PRISM_MUTATOR_GADGETS is enabled: emit a targeted stdlib/core gadget */
        mut_span_t gx = pm_mut_pick_value_node(m, idx_a);
        const uint8_t *gy_ptr;
        size_t gy_len;
        if (idx_b != NULL && src_b != NULL && idx_b->node_count > 0 && rng_below(m, 2) == 0) {
            mut_span_t gy = pm_mut_pick_value_node(m, idx_b);
            gy_ptr = src_b + gy.start;
            gy_len = gy.length;
        } else {
            mut_span_t gy = pm_mut_pick_value_node(m, idx_a);
            gy_ptr = src + gy.start;
            gy_len = gy.length;
        }
        return emit_gadget_pack_mutation(m, w, src, src_len, gx, gy_ptr, gy_len);
    }
    if (mode < 8) {
        /* 40%: Type-matched method chain on a value expression X */
        mut_span_t x = pm_mut_pick_value_node(m, idx_a);
        return emit_typed_chain(m, w, src, src_len, x);
    }
    if (mode < 11 && idx_a->body_site_count > 0) {
        /* 15%: Inject metaprogramming / runtime statement into class/module/def body */
        return emit_body_inject(m, w, src, src_len, idx_a);
    }

    mut_span_t x = pm_mut_pick_value_node(m, idx_a);
    const uint8_t *x_ptr = src + x.start;
    size_t x_len = x.length;
    size_t x_end = (size_t) x.start + (size_t) x.length;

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

    ow_put(w, src, x.start);

    if (mode < 18) {
        /* 35% (+15% fallback when no body sites): Wrap value X (and Y) in a stdlib / eval / GC construct */
        switch (rng_below(m, 41)) {
            case 0:
                ow_puts(w, "["); ow_put(w, x_ptr, x_len); ow_puts(w, ", "); ow_put(w, y_ptr, y_len); ow_puts(w, "].pack('C*').unpack('C*')");
                break;
            case 1:
                ow_puts(w, "Set.new(["); ow_put(w, x_ptr, x_len); ow_puts(w, ", "); ow_put(w, y_ptr, y_len); ow_puts(w, "]) ^ Set.new(["); ow_put(w, y_ptr, y_len); ow_puts(w, "])");
                break;
            case 2:
                ow_puts(w, "Set.new(["); ow_put(w, x_ptr, x_len); ow_puts(w, "]).divide { |a| a }");
                break;
            case 3:
                ow_puts(w, "Time.at("); ow_put(w, x_ptr, x_len); ow_puts(w, ")");
                break;
            case 4:
                ow_puts(w, "Time.utc(2024, 2, 29, 0, 0, "); ow_put(w, x_ptr, x_len); ow_puts(w, ")");
                break;
            case 5:
                ow_puts(w, "Data.define(:a, :b).new("); ow_put(w, x_ptr, x_len); ow_puts(w, ", "); ow_put(w, y_ptr, y_len); ow_puts(w, ").with(a: "); ow_put(w, y_ptr, y_len); ow_puts(w, ")");
                break;
            case 6:
                ow_puts(w, "Struct.new(:a, :b).new("); ow_put(w, x_ptr, x_len); ow_puts(w, ", "); ow_put(w, y_ptr, y_len); ow_puts(w, ").to_h");
                break;
            case 7:
                ow_puts(w, "Fiber.new { Fiber.yield("); ow_put(w, x_ptr, x_len); ow_puts(w, "); "); ow_put(w, y_ptr, y_len); ow_puts(w, " }.resume");
                break;
            case 8:
                ow_puts(w, "Enumerator.new { |g| g << ("); ow_put(w, x_ptr, x_len); ow_puts(w, "); g << ("); ow_put(w, y_ptr, y_len); ow_puts(w, ") }.take(2)");
                break;
            case 9:
                ow_puts(w, "ObjectSpace.each_object { |o| break o }; "); ow_put(w, x_ptr, x_len);
                break;
            case 10:
                ow_puts(w, "sprintf('%#08x %p', "); ow_put(w, x_ptr, x_len); ow_puts(w, ", "); ow_put(w, y_ptr, y_len); ow_puts(w, ")");
                break;
            case 11:
                ow_puts(w, "(("); ow_put(w, x_ptr, x_len); ow_puts(w, ")..("); ow_put(w, y_ptr, y_len); ow_puts(w, ")).cover?("); ow_put(w, x_ptr, x_len); ow_puts(w, ")");
                break;
            case 12:
                ow_puts(w, "(("); ow_put(w, x_ptr, x_len); ow_puts(w, ")...("); ow_put(w, y_ptr, y_len); ow_puts(w, ")).step(2).to_a");
                break;
            case 13:
                ow_puts(w, "GC.start; ("); ow_put(w, x_ptr, x_len); ow_puts(w, "); GC.start");
                break;
            case 14:
                ow_puts(w, "class M_; def method_missing(m, *a, &b); "); ow_put(w, x_ptr, x_len); ow_puts(w, "; end; def respond_to_missing?(m, i = false); true; end; end; M_.new.foo("); ow_put(w, y_ptr, y_len); ow_puts(w, ")");
                break;
            case 15:
                ow_puts(w, "class T_; def to_int; "); ow_put(w, x_ptr, x_len); ow_puts(w, "; end; def to_str; ("); ow_put(w, y_ptr, y_len); ow_puts(w, ").to_s; end; def to_ary; ["); ow_put(w, x_ptr, x_len); ow_puts(w, "]; end; def coerce(o); [o, "); ow_put(w, x_ptr, x_len); ow_puts(w, "]; end; end; T_.new");
                break;
            case 16:
                ow_puts(w, "Object.new.tap { |o| o.define_singleton_method(:_f) { |*a| "); ow_put(w, x_ptr, x_len); ow_puts(w, " }; o._f("); ow_put(w, y_ptr, y_len); ow_puts(w, ") }");
                break;
            case 17:
                ow_puts(w, "catch(:_k) { throw(:_k, "); ow_put(w, x_ptr, x_len); ow_puts(w, ") }");
                break;
            case 18:
                ow_puts(w, "("); ow_put(w, x_ptr, x_len); ow_puts(w, ").public_send(:==, "); ow_put(w, y_ptr, y_len); ow_puts(w, ")");
                break;
            case 19:
                ow_puts(w, "Math.hypot("); ow_put(w, x_ptr, x_len); ow_puts(w, ", "); ow_put(w, y_ptr, y_len); ow_puts(w, ")");
                break;
            case 20:
                /* Eval AST subtree X in current scope */
                ow_puts(w, "eval("); ow_put_single_quoted(w, x_ptr, x_len); ow_puts(w, ")");
                break;
            case 21:
                /* Eval AST subtree X via explicit Binding with local variable */
                ow_puts(w, "(_b = binding; _b.local_variable_set(:_v, "); ow_put(w, y_ptr, y_len); ow_puts(w, "); _b.eval("); ow_put_single_quoted(w, x_ptr, x_len); ow_puts(w, "))");
                break;
            case 22:
                /* Eval AST subtree X against an escaped (closed REnv) method binding */
                ow_puts(w, "(def _eb; _v = ("); ow_put(w, y_ptr, y_len); ow_puts(w, "); binding; end; _eb.eval("); ow_put_single_quoted(w, x_ptr, x_len); ow_puts(w, "))");
                break;
            case 23:
                /* Module#class_eval string with AST subtree X */
                ow_puts(w, "Class.new { class_eval("); ow_put_single_quoted(w, x_ptr, x_len); ow_puts(w, ") }");
                break;
            case 24:
                /* BasicObject#instance_eval string with AST subtree X */
                ow_puts(w, "Object.new.instance_eval("); ow_put_single_quoted(w, x_ptr, x_len); ow_puts(w, ")");
                break;
            case 25:
                /* Dynamic eval with outer local variable capture (REnv) */
                ow_puts(w, "(_x = ("); ow_put(w, y_ptr, y_len); ow_puts(w, "); eval("); ow_put_single_quoted(w, x_ptr, x_len); ow_puts(w, ", binding))");
                break;
            case 26:
                /* Incremental (non-generational) GC mode around X */
                ow_puts(w, "(GC.generational_mode = false; GC.interval_ratio = 100; GC.step_ratio = 100; "); ow_put(w, x_ptr, x_len); ow_puts(w, ")");
                break;
            case 27:
                /* Disable/re-enable GC around X */
                ow_puts(w, "(GC.disable; "); ow_put(w, x_ptr, x_len); ow_puts(w, "; GC.enable; GC.start)");
                break;
            case 28:
                /* StringIO C extension: write/rewind/gets/ungetc/read */
                ow_puts(w, "(StringIO.new(("); ow_put(w, x_ptr, x_len); ow_puts(w, ").to_s).tap { |s| s.write(("); ow_put(w, y_ptr, y_len); ow_puts(w, ").to_s); s.rewind; s.gets; s.ungetc('a'); s.read(4) })");
                break;
            case 29:
                /* StringScanner C extension: scan/scan_until/pos/rest */
                ow_puts(w, "(StringScanner.new(("); ow_put(w, x_ptr, x_len); ow_puts(w, ").to_s).tap { |s| s.scan(/\\w+/); s.scan_until(/./); s.pos = 0; s.rest })");
                break;
            case 30:
                /* ext/objspace: memsize_of / reachable_objects_from / dump */
                ow_puts(w, "(require 'objspace'; ObjectSpace.memsize_of("); ow_put(w, x_ptr, x_len); ow_puts(w, "); ObjectSpace.reachable_objects_from("); ow_put(w, x_ptr, x_len); ow_puts(w, "); ObjectSpace.dump("); ow_put(w, x_ptr, x_len); ow_puts(w, "))");
                break;
            case 31:
                /* JSON C parser/generator */
                ow_puts(w, "(JSON.parse(JSON.generate(["); ow_put(w, x_ptr, x_len); ow_puts(w, ", "); ow_put(w, y_ptr, y_len); ow_puts(w, "])))");
                break;
            case 32:
                /* Zlib C extension: deflate + inflate round-trip */
                ow_puts(w, "(Zlib.inflate(Zlib.deflate(("); ow_put(w, x_ptr, x_len); ow_puts(w, ").to_s)))");
                break;
            case 33:
                /* Ripper C parser (parse.y) */
                ow_puts(w, "(Ripper.sexp(("); ow_put(w, x_ptr, x_len); ow_puts(w, ").to_s))");
                break;
            case 34:
                /* Date C extension */
                ow_puts(w, "(Date.parse(("); ow_put(w, x_ptr, x_len); ow_puts(w, ").to_s) rescue Date.jd(2451545))");
                break;
            case 35:
                /* Onigmo dynamic Regexp compilation + to_s + case-insensitive match */
                ow_puts(w, "(Regexp.new(("); ow_put(w, x_ptr, x_len); ow_puts(w, ").to_s, Regexp::IGNORECASE).then { |r| [r.to_s, r.match(("); ow_put(w, y_ptr, y_len); ow_puts(w, ").to_s)] })");
                break;
            case 36:
                /* Onigmo repeated-atom Regexp compilation (stress repeat/null-check counters without OOMing 512 MiB RLIMIT_AS) */
                ow_puts(w, "Regexp.new((("); ow_put(w, x_ptr, x_len); ow_puts(w, ").to_s) * 200).to_s");
                break;
            case 37:
                /* Onigmo Regexp.union + to_s + backreference match */
                ow_puts(w, "Regexp.union(("); ow_put(w, x_ptr, x_len); ow_puts(w, ").to_s, /([a-z&&[^b]])\\1/i).then { |r| [r.to_s, r.match(("); ow_put(w, y_ptr, y_len); ow_puts(w, ").to_s)] }");
                break;
            case 38:
                /* CRuby re.c: mid-gsub string mutation + MatchData ($~) + GC.compact */
                ow_puts(w, "(_s = ("); ow_put(w, x_ptr, x_len); ow_puts(w, ").to_s.dup; _s.gsub(/(?<a>.)/) { _s.clear; GC.compact; $~[:a] })");
                break;
            case 39:
                /* Onigmo linear_time? + sub-ms Regexp timeout abort/cleanup */
                ow_puts(w, "(Regexp.new(("); ow_put(w, x_ptr, x_len); ow_puts(w, ").to_s, timeout: 0.0001).then { |r| [Regexp.linear_time?(r), (r.match(("); ow_put(w, y_ptr, y_len); ow_puts(w, ").to_s) rescue nil)] })");
                break;
            default:
                /* Single-byte encoding case conversion (ISO-8859-1 / Windows-1252) */
                ow_puts(w, "(("); ow_put(w, x_ptr, x_len); ow_puts(w, ").to_s.b.force_encoding('Windows-1252').then { |s| [s.upcase, s.downcase, s.swapcase, s.capitalize] })");
                break;
        }
    } else {
        /* 10%: Replace value expression X with a runtime-rich stdlib literal / value atom */
        static const char *const rt_atoms[] = {
            "Set[1, 2]", "Time.at(0)", "(1..10)", "('a'..'z')", "(1..)", "(..10)",
            "1r/3", "1+2i", "10**30", "Float::NAN", "Float::INFINITY",
            "\"\\x00\\xff\"", "'C*'", "'Q<*'", "'m0'", "'%#08x'",
            "Data.define(:a).new(1)", "Struct.new(:a).new(1)", "Fiber.new { 1 }",
            "StringIO.new('abc')", "StringScanner.new('abc')", "Date.jd(2451545)",
            "/(\\w+|[a-z&&[^b]])\\1/i", "/(?:a|b){0,3}/i",
            "\"\\x8a\\xdf\\xff\".b.force_encoding('Windows-1252')", "\"\\u00df\\u0130\\u017f\""
        };
        const char *atom = rt_atoms[rng_below(m, sizeof(rt_atoms) / sizeof(rt_atoms[0]))];
        ow_puts(w, atom);
    }

    if (x_end < src_len) {
        ow_put(w, src + x_end, src_len - x_end);
    }
    return w->len;
}

static const char *pick_rbs_type(prism_mutator_t *m) {
    static const char *const rbs_types[] = {
        "Integer", "Float", "String", "Symbol", "nil", "bool", "true", "false",
        "Object", "Numeric", "Array[Integer]", "Array[String]", "Array[untyped]",
        "Hash[Symbol, Integer]", "Hash[String, untyped]", "Range[Integer]",
        "Proc", "Class", "Module", "untyped", "void", "bot", "self", "top",
        "Integer?", "String?", "Float?", "Symbol?",
        "Integer | String", "Integer | Float", "Integer | nil",
        "String | Symbol", "Array[Integer] | Hash[Symbol, Integer]",
        "::Integer", "::String", "_ToS", "_Each", "T"
    };
    return rbs_types[rng_below(m, sizeof(rbs_types) / sizeof(rbs_types[0]))];
}

static void emit_rbs_def_sig(prism_mutator_t *m, out_writer_t *w, const mut_rbs_site_t *site) {
    ow_puts(w, "#: ");
    if (site->has_kw && rng_below(m, 3) == 0) {
        ow_puts(w, "(?) -> ");
        ow_puts(w, pick_rbs_type(m));
        return;
    }

    uint8_t req = site->req_params;
    uint8_t opt = site->opt_params;
    uint8_t post = site->post_params;
    bool rest = site->has_rest;

    /* 15%: deliberately perturb arity to exercise ZRuby RBS mismatch/warning paths. */
    if (rng_below(m, 20) < 3) {
        if (rng_below(m, 2) == 0) {
            req = (uint8_t) (req + 1u);
        } else if (req > 0) {
            req = (uint8_t) (req - 1u);
        }
    }

    ow_puts(w, "(");
    bool first = true;
    for (uint8_t i = 0; i < req; i++) {
        if (!first) ow_puts(w, ", ");
        ow_puts(w, pick_rbs_type(m));
        first = false;
    }
    for (uint8_t i = 0; i < opt; i++) {
        if (!first) ow_puts(w, ", ");
        ow_puts(w, "?");
        ow_puts(w, pick_rbs_type(m));
        first = false;
    }
    if (rest) {
        if (!first) ow_puts(w, ", ");
        ow_puts(w, "*");
        ow_puts(w, pick_rbs_type(m));
        first = false;
    }
    for (uint8_t i = 0; i < post; i++) {
        if (!first) ow_puts(w, ", ");
        ow_puts(w, pick_rbs_type(m));
        first = false;
    }
    ow_puts(w, ") -> ");
    ow_puts(w, pick_rbs_type(m));
}

size_t pm_mut_emit_rbs_mutation(
    prism_mutator_t *m,
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    const ast_index_t *idx
) {
    if (idx->rbs_site_count == 0) {
        /* Sprout a small RBS-annotated class/method harness around bare expression inputs. */
        static const char *const harnesses[] = {
            "#: [T]\nclass _RbsBox\n  # @final\n  #: (T) -> T\n  def initialize(x)\n    @v = x #: T\n  end\n  #: () -> Integer\n  #: () -> String\n  def get\n    @v\n  end\nend\n_RbsBox.new(1).get\n",
            "# @frozen\n#: (Integer) -> Integer\n#: (String) -> String\ndef _rbs_id(x)\n  x\nend\n_rbs_id(1)\n_rbs_id('a')\n",
            "#: (Integer, ?String) -> (Integer | String)\ndef _rbs_pick(a, b = 'x')\n  a > 0 ? a : b\nend\n_rbs_pick(1)\n_rbs_pick(0, 'y')\n"
        };
        ow_puts(w, harnesses[rng_below(m, sizeof(harnesses) / sizeof(harnesses[0]))]);
        ow_put(w, src, src_len);
        return w->len;
    }

    const mut_rbs_site_t *site = &idx->rbs_sites[rng_below(m, idx->rbs_site_count)];

    if (site->kind == RBS_SITE_DEF) {
        /* Find safe insertion offset: either line start or right after ';'. */
        uint32_t pos = site->start;
        uint32_t scan = pos;
        while (scan > 0 && (src[scan - 1] == ' ' || src[scan - 1] == '\t')) {
            scan--;
        }
        bool need_leading_nl = false;
        if (scan > 0 && src[scan - 1] == ';') {
            need_leading_nl = true;
        } else if (scan > 0 && src[scan - 1] != '\n') {
            /* Mid-line (e.g. `private def f`): walk back to start of line. */
            while (pos > 0 && src[pos - 1] != '\n') {
                pos--;
            }
        }

        ow_put(w, src, pos);
        if (need_leading_nl) {
            ow_puts(w, "\n");
        }
        size_t roll = rng_below(m, 100);
        if (roll < 45) {
            /* Single arity-matched signature */
            emit_rbs_def_sig(m, w, site);
            ow_puts(w, "\n");
        } else if (roll < 75) {
            /* Multi-line overload (2 or 3 `#:` lines) */
            unsigned n = 2u + (unsigned) rng_below(m, 2);
            for (unsigned i = 0; i < n; i++) {
                emit_rbs_def_sig(m, w, site);
                ow_puts(w, "\n");
            }
        } else if (roll < 92) {
            /* Lock directive (`# @frozen` or `# @final`) + optional signature */
            ow_puts(w, rng_below(m, 2) == 0 ? "# @frozen\n" : "# @final\n");
            if (rng_below(m, 3) != 0) {
                emit_rbs_def_sig(m, w, site);
                ow_puts(w, "\n");
            }
        } else {
            /* Malformed or bottom-type RBS edge case */
            static const char *const edge_sigs[] = {
                "#: (Integer -> void\n",
                "#: (bot) -> bot\n",
                "# @rbs return: Integer\n",
                "#: (Integer | ) -> untyped\n"
            };
            ow_puts(w, edge_sigs[rng_below(m, sizeof(edge_sigs) / sizeof(edge_sigs[0]))]);
        }
        ow_put(w, src + pos, src_len - pos);
        return w->len;
    }

    if (site->kind == RBS_SITE_CLASS) {
        uint32_t pos = site->start;
        uint32_t scan = pos;
        while (scan > 0 && (src[scan - 1] == ' ' || src[scan - 1] == '\t')) {
            scan--;
        }
        bool need_leading_nl = false;
        if (scan > 0 && src[scan - 1] == ';') {
            need_leading_nl = true;
        } else if (scan > 0 && src[scan - 1] != '\n') {
            while (pos > 0 && src[pos - 1] != '\n') {
                pos--;
            }
        }
        static const char *const class_anns[] = {
            "#: [T]\n",
            "#: [T, out U < Numeric]\n",
            "#: [in A, out B]\n",
            "# @final\n",
            "# @frozen\n"
        };
        ow_put(w, src, pos);
        if (need_leading_nl) {
            ow_puts(w, "\n");
        }
        ow_puts(w, class_anns[rng_below(m, sizeof(class_anns) / sizeof(class_anns[0]))]);
        ow_put(w, src + pos, src_len - pos);
        return w->len;
    }

    if (site->kind == RBS_SITE_IVAR_WRITE) {
        uint32_t pos = site->start;
        uint32_t scan = pos;
        while (scan < src_len && (src[scan] == ' ' || src[scan] == '\t')) {
            scan++;
        }
        if (scan == src_len || src[scan] == '\n' || src[scan] == '\r') {
            ow_put(w, src, pos);
            ow_puts(w, " #: ");
            ow_puts(w, pick_rbs_type(m));
            ow_put(w, src + pos, src_len - pos);
            return w->len;
        }
        if (src[scan] == ';') {
            ow_put(w, src, pos);
            ow_puts(w, " #: ");
            ow_puts(w, pick_rbs_type(m));
            ow_puts(w, "\n");
            ow_put(w, src + scan + 1u, src_len - (scan + 1u));
            return w->len;
        }
        return 0;
    }

    /* RBS_SITE_COMMENT: mutate an existing `#:` / `# @rbs` / `# @frozen` / `# @final` comment. */
    uint32_t c_start = site->start;
    uint32_t c_end = c_start + site->length;
    if (c_end > src_len) {
        return 0;
    }
    /* Strip trailing newline from replacement span if Prism included one. */
    while (c_end > c_start && (src[c_end - 1] == '\n' || src[c_end - 1] == '\r')) {
        c_end--;
    }

    ow_put(w, src, c_start);
    size_t roll = rng_below(m, 100);
    if (roll < 40) {
        /* Replace with a fresh single-type or 1-arg signature */
        if (rng_below(m, 2) == 0) {
            ow_puts(w, "#: ");
            ow_puts(w, pick_rbs_type(m));
        } else {
            ow_puts(w, "#: (");
            ow_puts(w, pick_rbs_type(m));
            ow_puts(w, ") -> ");
            ow_puts(w, pick_rbs_type(m));
        }
    } else if (roll < 65) {
        /* Keep existing comment and stack a second overload line underneath */
        ow_put(w, src + c_start, c_end - c_start);
        ow_puts(w, "\n#: (");
        ow_puts(w, pick_rbs_type(m));
        ow_puts(w, ") -> ");
        ow_puts(w, pick_rbs_type(m));
    } else if (roll < 85) {
        /* Flip or prepend lock directive */
        if (rng_below(m, 2) == 0) {
            ow_puts(w, rng_below(m, 2) == 0 ? "# @frozen" : "# @final");
        } else {
            ow_puts(w, rng_below(m, 2) == 0 ? "# @frozen\n" : "# @final\n");
            ow_put(w, src + c_start, c_end - c_start);
        }
    } else {
        /* Stress rbs_c parser recovery / type-conflict diagnostics */
        static const char *const weird[] = {
            "#: (bot) -> bot",
            "#: (Integer | String | nil) -> void",
            "#: [T, T]",
            "#: (Integer ->",
            "# @rbs return: bot"
        };
        ow_puts(w, weird[rng_below(m, sizeof(weird) / sizeof(weird[0]))]);
    }
    ow_put(w, src + c_end, src_len - c_end);
    return w->len;
}
