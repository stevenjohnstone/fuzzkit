/*
 * Syntax, parser, and compiler-torture mutation emitters for libprismmutator.
 */

#include "internal.h"

size_t pm_mut_emit_replace(
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    uint32_t rep_start,
    uint32_t rep_len,
    const uint8_t *repl,
    size_t repl_len,
    bool wrap_parens
) {
    ow_put(w, src, rep_start);
    if (wrap_parens) {
        ow_puts(w, "(");
    }
    ow_put(w, repl, repl_len);
    if (wrap_parens) {
        ow_puts(w, ")");
    }
    size_t tail = (size_t) rep_start + (size_t) rep_len;
    if (tail < src_len) {
        ow_put(w, src + tail, src_len - tail);
    }
    return w->len;
}

size_t pm_mut_emit_swap(
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    mut_span_t a,
    mut_span_t b
) {
    if (a.start > b.start) {
        mut_span_t tmp = a;
        a = b;
        b = tmp;
    }
    size_t a_end = (size_t) a.start + (size_t) a.length;
    size_t b_end = (size_t) b.start + (size_t) b.length;
    if (a_end > b.start) {
        return 0;
    }
    ow_put(w, src, a.start);
    ow_put(w, src + b.start, b.length);
    ow_put(w, src + a_end, b.start - a_end);
    ow_put(w, src + a.start, a.length);
    if (b_end < src_len) {
        ow_put(w, src + b_end, src_len - b_end);
    }
    return w->len;
}

size_t pm_mut_emit_heredoc_inject(
    prism_mutator_t *m,
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    mut_span_t x,
    const uint8_t *y_ptr,
    size_t y_len
) {
    static const struct {
        const char *open;
        const char *close;
        bool interp;
    } styles[] = {
        { "<<~_H",   "_H", true  },
        { "<<-_H",   "_H", true  },
        { "<<_H",    "_H", true  },
        { "<<'_H'",  "_H", false },
        { "<<\"_H\"", "_H", true },
        { "<<`_H`",  "_H", true  },
        { "<<~'_H'", "_H", false }
    };
    size_t style_idx = rng_below(m, sizeof(styles) / sizeof(styles[0]));
    const char *nl = (rng_below(m, 5) == 0) ? "\r\n" : "\n";
    size_t x_end = (size_t) x.start + (size_t) x.length;

    /* Find the end of the line containing X so the heredoc body starts on the next line. */
    size_t line_end = x_end;
    while (line_end < src_len && src[line_end] != '\n') {
        line_end++;
    }

    ow_put(w, src, x.start);
    ow_puts(w, styles[style_idx].open);
    if (line_end > x_end) {
        ow_put(w, src + x_end, line_end - x_end);
    }
    ow_puts(w, nl);
    if (styles[style_idx].interp) {
        ow_puts(w, "  #{");
        ow_put(w, y_ptr, y_len);
        ow_puts(w, "}");
    } else {
        ow_puts(w, "  ");
        ow_put(w, y_ptr, y_len);
    }
    ow_puts(w, nl);
    ow_puts(w, styles[style_idx].close);
    ow_puts(w, nl);

    if (line_end < src_len) {
        ow_put(w, src + line_end + 1, src_len - (line_end + 1));
    }
    return w->len;
}

size_t pm_mut_emit_magic_or_end(
    prism_mutator_t *m,
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len
) {
    static const char *const prefixes[] = {
        "# encoding: UTF-8\n",
        "# encoding: ASCII-8BIT\n",
        "# encoding: US-ASCII\n",
        "# encoding: EUC-JP\n",
        "# encoding: EUC-KR\n",
        "# encoding: Shift_JIS\n",
        "# encoding: Windows-31J\n",
        "# encoding: SJIS-KDDI\n",
        "# encoding: CESU-8\n",
        "# encoding: Big5\n",
        "# encoding: GBK\n",
        "# encoding: IBM437\n",
        "# encoding: CP852\n",
        "# encoding: ISO-8859-1\n",
        "# encoding: Windows-1252\n",
        "# encoding: Windows-1251\n",
        "# frozen_string_literal: true\n",
        "# frozen_string_literal: false\n",
        "# shareable_constant_value: literal\n",
        "# shareable_constant_value: experimental_copy\n",
        "#!/usr/bin/ruby\n# encoding: UTF-8\n",
        "\xef\xbb\xbf"
    };
    size_t kind = rng_below(m, 8);
    if (kind == 0) {
        ow_put(w, src, src_len);
        ow_puts(w, "\n__END__\ndata\n");
        return w->len;
    }
    if (kind <= 2) {
        /* Mutate a random newline in src to \r\r\n, \r\n, \n\r, or \r\n\f */
        size_t nl_pos[32];
        size_t nl_cnt = 0;
        for (size_t i = 0; i < src_len && nl_cnt < 32; i++) {
            if (src[i] == '\n') {
                nl_pos[nl_cnt++] = i;
            }
        }
        if (nl_cnt > 0) {
            static const char *const eols[] = { "\r\r\n", "\r\n", "\n\r", "\r\n\f" };
            size_t pos = nl_pos[rng_below(m, nl_cnt)];
            const char *eol = eols[rng_below(m, sizeof(eols) / sizeof(eols[0]))];
            ow_put(w, src, pos);
            ow_puts(w, eol);
            if (pos + 1 < src_len) {
                ow_put(w, src + pos + 1, src_len - (pos + 1));
            }
            return w->len;
        }
    }
    const char *pfx = prefixes[rng_below(m, sizeof(prefixes) / sizeof(prefixes[0]))];
    ow_puts(w, pfx);
    ow_put(w, src, src_len);
    return w->len;
}

size_t pm_mut_emit_wrapper(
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

    switch (rng_below(m, 62)) {
        case 0:
            ow_puts(w, "defined?("); ow_put(w, x_ptr, x_len); ow_puts(w, ")");
            break;
        case 1:
            ow_puts(w, "begin; "); ow_put(w, x_ptr, x_len); ow_puts(w, "; ensure; "); ow_put(w, y_ptr, y_len); ow_puts(w, "; end");
            break;
        case 2:
            ow_puts(w, "begin; "); ow_put(w, x_ptr, x_len); ow_puts(w, "; rescue => _e; "); ow_put(w, y_ptr, y_len); ow_puts(w, "; else; "); ow_put(w, x_ptr, x_len); ow_puts(w, "; ensure; "); ow_put(w, y_ptr, y_len); ow_puts(w, "; end");
            break;
        case 3:
            ow_puts(w, "(_w = 0; while ("); ow_put(w, x_ptr, x_len); ow_puts(w, ") && (_w += 1) < 4; "); ow_put(w, y_ptr, y_len); ow_puts(w, "; end)");
            break;
        case 4:
            ow_puts(w, "(_w = 0; until ("); ow_put(w, x_ptr, x_len); ow_puts(w, ") || (_w += 1) > 3; "); ow_put(w, y_ptr, y_len); ow_puts(w, "; end)");
            break;
        case 5:
            ow_puts(w, "(_w = 0; ("); ow_put(w, x_ptr, x_len); ow_puts(w, ") while ("); ow_put(w, y_ptr, y_len); ow_puts(w, ") && (_w += 1) < 4)");
            break;
        case 6:
            ow_puts(w, "(_w = 0; ("); ow_put(w, x_ptr, x_len); ow_puts(w, ") until ("); ow_put(w, y_ptr, y_len); ow_puts(w, ") || (_w += 1) > 3)");
            break;
        case 7:
            ow_puts(w, "for _i in "); ow_put(w, x_ptr, x_len); ow_puts(w, "; "); ow_put(w, y_ptr, y_len); ow_puts(w, "; end");
            break;
        case 8:
            ow_puts(w, "return("); ow_put(w, x_ptr, x_len); ow_puts(w, ")");
            break;
        case 9:
            ow_puts(w, "break("); ow_put(w, x_ptr, x_len); ow_puts(w, ")");
            break;
        case 10:
            ow_puts(w, "next("); ow_put(w, x_ptr, x_len); ow_puts(w, ")");
            break;
        case 11:
            ow_puts(w, "yield("); ow_put(w, x_ptr, x_len); ow_puts(w, ")");
            break;
        case 12:
            ow_puts(w, "def _f(a, b = ("); ow_put(w, x_ptr, x_len); ow_puts(w, "), *c, d, k: ("); ow_put(w, y_ptr, y_len); ow_puts(w, "), **kw, &blk); "); ow_put(w, x_ptr, x_len); ow_puts(w, "; end");
            break;
        case 13:
            ow_puts(w, "->(a = ("); ow_put(w, x_ptr, x_len); ow_puts(w, "), *b, **c) { "); ow_put(w, y_ptr, y_len); ow_puts(w, " }");
            break;
        case 14:
            ow_puts(w, "case "); ow_put(w, x_ptr, x_len); ow_puts(w, "; in ^("); ow_put(w, y_ptr, y_len); ow_puts(w, "); "); ow_put(w, x_ptr, x_len); ow_puts(w, "; in [a, *b] if "); ow_put(w, y_ptr, y_len); ow_puts(w, "; a; else; "); ow_put(w, y_ptr, y_len); ow_puts(w, "; end");
            break;
        case 15:
            ow_puts(w, "if "); ow_put(w, x_ptr, x_len); ow_puts(w, "; "); ow_put(w, y_ptr, y_len); ow_puts(w, "; else; "); ow_put(w, x_ptr, x_len); ow_puts(w, "; end");
            break;
        case 16:
            ow_puts(w, "("); ow_put(w, x_ptr, x_len); ow_puts(w, ") ? ("); ow_put(w, y_ptr, y_len); ow_puts(w, ") : ("); ow_put(w, x_ptr, x_len); ow_puts(w, ")");
            break;
        case 17: {
            static const char *const ops[] = { " && ", " || ", " and ", " or " };
            ow_puts(w, "("); ow_put(w, x_ptr, x_len); ow_puts(w, ")");
            ow_puts(w, ops[rng_below(m, 4)]);
            ow_puts(w, "("); ow_put(w, y_ptr, y_len); ow_puts(w, ")");
            break;
        }
        case 18:
            ow_puts(w, "_a, (_b, *_c) = "); ow_put(w, x_ptr, x_len);
            break;
        case 19:
            ow_puts(w, "_x ||= ("); ow_put(w, x_ptr, x_len); ow_puts(w, "); _x &&= ("); ow_put(w, y_ptr, y_len); ow_puts(w, ")");
            break;
        case 20:
            ow_puts(w, "class C_; "); ow_put(w, x_ptr, x_len); ow_puts(w, "; end");
            break;
        case 21:
            ow_puts(w, "%I[#{"); ow_put(w, x_ptr, x_len); ow_puts(w, "} a]");
            break;
        case 22:
            ow_puts(w, "%w[a b]");
            break;
        case 23:
            ow_puts(w, "%r{(?<k>#{"); ow_put(w, x_ptr, x_len); ow_puts(w, "})}imx");
            break;
        case 24:
            ow_puts(w, "%x[#{"); ow_put(w, x_ptr, x_len); ow_puts(w, "}]");
            break;
        case 25:
            ow_puts(w, "/(?<k>#{"); ow_put(w, x_ptr, x_len); ow_puts(w, "})/ =~ ("); ow_put(w, y_ptr, y_len); ow_puts(w, ")");
            break;
        case 26: {
            const char *dots = (rng_below(m, 2) == 0) ? ".." : "...";
            ow_puts(w, "if ("); ow_put(w, x_ptr, x_len); ow_puts(w, ")"); ow_puts(w, dots); ow_puts(w, "("); ow_put(w, y_ptr, y_len); ow_puts(w, "); "); ow_put(w, x_ptr, x_len); ow_puts(w, "; end");
            break;
        }
        case 27: {
            const char *dots = (rng_below(m, 2) == 0) ? ".." : "...";
            ow_puts(w, "(("); ow_put(w, x_ptr, x_len); ow_puts(w, ")"); ow_puts(w, dots); ow_puts(w, "("); ow_put(w, y_ptr, y_len); ow_puts(w, ") ? ("); ow_put(w, x_ptr, x_len); ow_puts(w, ") : ("); ow_put(w, y_ptr, y_len); ow_puts(w, "))");
            break;
        }
        case 28: {
            const char *dots = (rng_below(m, 2) == 0) ? ".." : "...";
            ow_puts(w, "while !("); ow_put(w, x_ptr, x_len); ow_puts(w, ")"); ow_puts(w, dots); ow_puts(w, "("); ow_put(w, y_ptr, y_len); ow_puts(w, "); "); ow_put(w, x_ptr, x_len); ow_puts(w, "; end");
            break;
        }
        case 29: {
            const char *dots = (rng_below(m, 2) == 0) ? ".." : "...";
            ow_puts(w, "(("); ow_put(w, x_ptr, x_len); ow_puts(w, ")"); ow_puts(w, dots); ow_puts(w, "("); ow_put(w, y_ptr, y_len); ow_puts(w, "))");
            break;
        }
        case 30: {
            static const char *const forms[] = { "(..(", "(...(", "((", "((" };
            size_t fi = rng_below(m, 4);
            if (fi < 2) {
                ow_puts(w, forms[fi]); ow_put(w, x_ptr, x_len); ow_puts(w, "))");
            } else {
                ow_puts(w, forms[fi]); ow_put(w, x_ptr, x_len); ow_puts(w, fi == 2 ? ")..)" : ")...)");
            }
            break;
        }
        case 31:
            ow_puts(w, "module M_; K = ("); ow_put(w, x_ptr, x_len); ow_puts(w, "); "); ow_put(w, y_ptr, y_len); ow_puts(w, "; end");
            break;
        case 32:
            ow_puts(w, "module ("); ow_put(w, x_ptr, x_len); ow_puts(w, ")::_M; "); ow_put(w, y_ptr, y_len); ow_puts(w, "; end");
            break;
        case 33:
            ow_puts(w, "class << ("); ow_put(w, x_ptr, x_len); ow_puts(w, "); "); ow_put(w, y_ptr, y_len); ow_puts(w, "; end");
            break;
        case 34:
            ow_puts(w, "class C_ < ("); ow_put(w, x_ptr, x_len); ow_puts(w, "); "); ow_put(w, y_ptr, y_len); ow_puts(w, "; end");
            break;
        case 35:
            ow_puts(w, "(("); ow_put(w, x_ptr, x_len); ow_puts(w, ") rescue ("); ow_put(w, y_ptr, y_len); ow_puts(w, "))");
            break;
        case 36:
            ow_puts(w, "begin; "); ow_put(w, x_ptr, x_len); ow_puts(w, "; rescue *("); ow_put(w, y_ptr, y_len); ow_puts(w, ") => _e; retry; rescue; "); ow_put(w, y_ptr, y_len); ow_puts(w, "; end");
            break;
        case 37:
            ow_puts(w, "def _f; "); ow_put(w, x_ptr, x_len); ow_puts(w, "; rescue => _e; "); ow_put(w, y_ptr, y_len); ow_puts(w, "; ensure; "); ow_put(w, x_ptr, x_len); ow_puts(w, "; end");
            break;
        case 38:
            ow_puts(w, "def _f(a = ("); ow_put(w, x_ptr, x_len); ow_puts(w, "), **k) = ("); ow_put(w, y_ptr, y_len); ow_puts(w, ")");
            break;
        case 39:
            ow_puts(w, "def _f(...); _g(...); "); ow_put(w, x_ptr, x_len); ow_puts(w, "; end");
            break;
        case 40:
            ow_puts(w, "def _f(*, **, &); _g(*, **, &); "); ow_put(w, x_ptr, x_len); ow_puts(w, "; end");
            break;
        case 41:
            ow_puts(w, "tap { _1 &&= ("); ow_put(w, x_ptr, x_len); ow_puts(w, "); _2 || ("); ow_put(w, y_ptr, y_len); ow_puts(w, ") }");
            break;
        case 42:
            ow_puts(w, "tap { it ||= ("); ow_put(w, x_ptr, x_len); ow_puts(w, "); ("); ow_put(w, y_ptr, y_len); ow_puts(w, ") }");
            break;
        case 43:
            ow_puts(w, "(/(?<_k>a)/ =~ ("); ow_put(w, x_ptr, x_len); ow_puts(w, "); _k)");
            break;
        case 44:
            ow_puts(w, "def ("); ow_put(w, x_ptr, x_len); ow_puts(w, ")._m; "); ow_put(w, y_ptr, y_len); ow_puts(w, "; end");
            break;
        case 45:
            ow_puts(w, "(("); ow_put(w, x_ptr, x_len); ow_puts(w, ") => [a, ^("); ow_put(w, y_ptr, y_len); ow_puts(w, ")])");
            break;
        case 46:
            ow_puts(w, "(("); ow_put(w, x_ptr, x_len); ow_puts(w, ") in {k: ^("); ow_put(w, y_ptr, y_len); ow_puts(w, ")})");
            break;
        case 47:
            ow_puts(w, "alias :_a :_b until ("); ow_put(w, x_ptr, x_len); ow_puts(w, ")");
            break;
        case 48:
            ow_puts(w, "case ("); ow_put(w, x_ptr, x_len); ow_puts(w, "); in {a:, b: Integer, **nil}; a; in {a: ^("); ow_put(w, y_ptr, y_len); ow_puts(w, "), **rest}; rest; end");
            break;
        case 49:
            ow_puts(w, "case ("); ow_put(w, x_ptr, x_len); ow_puts(w, "); in {\"a\":, \"\\d\":, **}; [a, d]; in Hash[a: String => _s, **nil]; _s; end");
            break;
        case 50:
            ow_puts(w, "(("); ow_put(w, x_ptr, x_len); ow_puts(w, ") in {a:, b: ^@a | ^@@b | ^$c})");
            break;
        case 51:
            ow_puts(w, "(("); ow_put(w, x_ptr, x_len); ow_puts(w, ") => {a: Integer => _v, b: ^("); ow_put(w, y_ptr, y_len); ow_puts(w, "), **rest})");
            break;
        case 52:
            ow_puts(w, "case ("); ow_put(w, x_ptr, x_len); ow_puts(w, "); in [*, Integer => _i, *]; _i; in [a, *b] if ("); ow_put(w, y_ptr, y_len); ow_puts(w, "); a; end");
            break;
        case 53:
            ow_puts(w, "case ("); ow_put(w, x_ptr, x_len); ow_puts(w, "); in {a: ^("); ow_put(w, y_ptr, y_len); ow_puts(w, ")} | {b: ^("); ow_put(w, y_ptr, y_len); ow_puts(w, ")}; "); ow_put(w, y_ptr, y_len); ow_puts(w, "; end");
            break;
        case 54:
            ow_puts(w, "(("); ow_put(w, x_ptr, x_len); ow_puts(w, ") in Object[a:, b: Integer, **nil])");
            break;
        case 55:
            ow_puts(w, "(("); ow_put(w, x_ptr, x_len); ow_puts(w, ") => [Integer, String => _s, {k:, **nil}])");
            break;
        case 56:
            ow_puts(w, "case ("); ow_put(w, x_ptr, x_len); ow_puts(w, "); in {k: [*, ^("); ow_put(w, y_ptr, y_len); ow_puts(w, "), *], **nil}; "); ow_put(w, y_ptr, y_len); ow_puts(w, "; end");
            break;
        case 57:
            ow_puts(w, "(/(?<a>.)(?<a>.)/ =~ ("); ow_put(w, x_ptr, x_len); ow_puts(w, "); a)");
            break;
        case 58:
            ow_puts(w, "(/(?<\xe3\x81\x82>.)/ =~ ("); ow_put(w, x_ptr, x_len); ow_puts(w, "); \xe3\x81\x82)");
            break;
        case 59:
            ow_puts(w, "defined?(/(?<_m>.)/ =~ ("); ow_put(w, x_ptr, x_len); ow_puts(w, "))");
            break;
        case 60:
            ow_puts(w, "(if /(?<a>.)/ =~ ("); ow_put(w, x_ptr, x_len); ow_puts(w, ") .. /(?<b>.)/ =~ ("); ow_put(w, y_ptr, y_len); ow_puts(w, "); [a, b]; end)");
            break;
        default:
            ow_puts(w, "[*("); ow_put(w, x_ptr, x_len); ow_puts(w, "), "); ow_put(w, y_ptr, y_len); ow_puts(w, "]");
            break;
    }

    if (x_end < src_len) {
        ow_put(w, src + x_end, src_len - x_end);
    }
    return w->len;
}

size_t pm_mut_emit_tok_flip(
    prism_mutator_t *m,
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    mut_tok_t tok
) {
    const char *repl = NULL;
    switch (tok.kind) {
        case TOK_IF_UNLESS:
            repl = (tok.length == 2) ? "unless" : "if";
            break;
        case TOK_WHILE_UNTIL:
            repl = (tok.length == 5 && memcmp(src + tok.start, "while", 5) == 0) ? "until" : "while";
            break;
        case TOK_AND_OR: {
            static const char *const ops[] = { "&&", "||", "and", "or" };
            repl = ops[rng_below(m, 4)];
            break;
        }
        case TOK_DOT2_DOT3:
            repl = (tok.length == 2) ? "..." : "..";
            break;
        case TOK_CALL_OP:
            repl = (tok.length == 1) ? "&." : ".";
            break;
        case TOK_HEREDOC_OPEN: {
            const uint8_t *p = src + tok.start + 2;
            const uint8_t *end = src + tok.start + tok.length;
            if (p < end && (*p == '-' || *p == '~')) {
                p++;
            }
            if (p < end && (*p == '\'' || *p == '"' || *p == '`')) {
                uint8_t q = *p++;
                if (end > p && end[-1] == q) {
                    end--;
                }
            }
            size_t id_len = (size_t) (end - p);
            static const char *const indents[] = { "", "-", "~" };
            static const char quotes[] = { '\0', '\'', '"', '`' };
            const char *ind = indents[rng_below(m, 3)];
            char q = (id_len == 0) ? quotes[1 + rng_below(m, 3)] : quotes[rng_below(m, 4)];
            size_t tail = (size_t) tok.start + (size_t) tok.length;

            ow_put(w, src, tok.start);
            ow_puts(w, "<<");
            ow_puts(w, ind);
            if (q != '\0') {
                ow_put(w, &q, 1);
            }
            ow_put(w, p, id_len);
            if (q != '\0') {
                ow_put(w, &q, 1);
            }
            if (tail < src_len) {
                ow_put(w, src + tail, src_len - tail);
            }
            return w->len;
        }
        case TOK_ASSIGN_OP: {
            if (tok.length == 1 && src[tok.start] == '=') {
                static const char *const compound_ops[] = { "||=", "&&=", "||=", "&&=", "+=", "-=", "*=" };
                repl = compound_ops[rng_below(m, sizeof(compound_ops) / sizeof(compound_ops[0]))];
            } else {
                static const char *const ops[] = { "=", "||=", "&&=", "+=", "-=", "*=" };
                repl = ops[rng_below(m, sizeof(ops) / sizeof(ops[0]))];
            }
            break;
        }
        case TOK_REGEXP_FLAGS: {
            static const char *const flag_sets[] = {
                "", "i", "m", "x", "o", "n", "u", "e", "s",
                "im", "ix", "imxo", "in", "mu", "xo", "no", "su", "ne", "ii"
            };
            const char *flags = flag_sets[rng_below(m, sizeof(flag_sets) / sizeof(flag_sets[0]))];
            size_t tail = (size_t) tok.start + (size_t) tok.length;
            /* Preserve the closing delimiter byte (e.g. '/', '}', ']', ')') at tok.start. */
            ow_put(w, src, tok.start + 1u);
            ow_puts(w, flags);
            if (tail < src_len) {
                ow_put(w, src + tail, src_len - tail);
            }
            return w->len;
        }
        case TOK_REGEXP_BODY: {
            static const char *const rx_frags[] = {
                "|{1000000}", "|", "&&[a-z]", "[a-z&&[^b]]", "[^a&&[^b]]",
                "[[a-z]&&[^b]&&[\\p{Emoji}]]",
                "(\\w+)\\1", "(?<a>.)\\k<a>", "\\g<1>", "(?i:\\1)",
                "(?:a|b){0,100}", "(?:(?:a)?|(?:b)?)*", "(?>a+)", "(?<=a)",
                "(?<=a|bb)\\K", "(?<!(?<=a)b)", "\\X", "\\R",
                "(?~a)", "(?~(?~a))", "(?~)",
                "(?<a>x\\g<a>?)", "(?<a>.)(?<a>.)\\g<a>", "\\g<+1>", "\\g<-1>", "\\g<0>",
                "\\k<a+1>", "\\k<a-1>", "(?(1)a|b)", "(?(<a+1>)a|b)",
                "(?i:ss|\\u00df)", "\\xdf\\xff", "{0,65535}", "{100000,}"
            };
            const char *frag = rx_frags[rng_below(m, sizeof(rx_frags) / sizeof(rx_frags[0]))];
            size_t tail = (size_t) tok.start + (size_t) tok.length;
            if (tok.length == 0 || rng_below(m, 3) == 0) {
                /* Replace regexp body with an Onigmo torture fragment. */
                ow_put(w, src, tok.start);
                ow_puts(w, frag);
                if (tail < src_len) {
                    ow_put(w, src + tail, src_len - tail);
                }
            } else {
                /* Splice fragment into the middle/end of the existing regexp body. */
                size_t ins = (size_t) tok.start + rng_below(m, tok.length + 1u);
                ow_put(w, src, ins);
                ow_puts(w, frag);
                if (ins < src_len) {
                    ow_put(w, src + ins, src_len - ins);
                }
            }
            return w->len;
        }
        case TOK_PERCENT_OPEN: {
            uint8_t cur = src[tok.start + 1u];
            uint8_t delim = src[tok.start + 2u];
            static const char word_kinds[] = { 'w', 'W', 'i', 'I' };
            static const char str_kinds[] = { 'q', 'Q', 'x', 'r', 's' };
            char next_k;
            if (cur == 'w' || cur == 'W' || cur == 'i' || cur == 'I') {
                next_k = word_kinds[rng_below(m, sizeof(word_kinds))];
            } else {
                next_k = str_kinds[rng_below(m, sizeof(str_kinds))];
            }
            uint8_t rep_buf[3] = { '%', (uint8_t) next_k, delim };
            return pm_mut_emit_replace(w, src, src_len, tok.start, tok.length, rep_buf, 3, false);
        }
        case TOK_MATCH_OP:
            repl = (tok.length == 2 && memcmp(src + tok.start, "in", 2) == 0) ? "=>" : "in";
            break;
        case TOK_HASH_PATTERN_CLOSE: {
            static const char *const extras[] = {
                "**nil", "**rest", "**", "k:", "\"\\d\":", "\"k\":",
                "k: Integer", "k: String => _v", "k: ^_a", "k: ^@a", "k: ^(0)",
                "k: Integer | String"
            };
            const char *extra = extras[rng_below(m, sizeof(extras) / sizeof(extras[0]))];
            size_t scan = tok.start;
            while (scan > 0 && (src[scan - 1] == ' ' || src[scan - 1] == '\t' || src[scan - 1] == '\n' || src[scan - 1] == '\r')) {
                scan--;
            }
            bool need_comma = (scan > 0 && src[scan - 1] != '{' && src[scan - 1] != '[' && src[scan - 1] != '(' && src[scan - 1] != ',');
            ow_put(w, src, tok.start);
            if (need_comma) {
                ow_puts(w, ", ");
            }
            ow_puts(w, extra);
            ow_put(w, src + tok.start, src_len - tok.start);
            return w->len;
        }
        case TOK_HASH_PATTERN_REST: {
            static const char *const rests[] = { "**nil", "**", "**_rest", "" };
            repl = rests[rng_below(m, sizeof(rests) / sizeof(rests[0]))];
            break;
        }
        case TOK_PATTERN_VAL: {
            static const char *const vals[] = {
                "", "Integer", "String", "Hash", "Array", "nil", "1..5",
                "^_a", "^@a", "^@@a", "^$a", "^(0)", "Integer => _x", "Integer | String"
            };
            repl = vals[rng_below(m, sizeof(vals) / sizeof(vals[0]))];
            break;
        }
        case TOK_PATTERN_KEY: {
            /* tok is a label ending in ':' (e.g. a: or "a":). Toggle bare <-> quoted / escaped. */
            if (tok.length < 2) {
                return 0;
            }
            size_t tail = (size_t) tok.start + (size_t) tok.length;
            uint8_t first = src[tok.start];
            ow_put(w, src, tok.start);
            if (first == '"' || first == '\'') {
                /* Unquote if inner looks like a bare identifier, otherwise inject a backslash escape. */
                if (tok.length >= 4 && src[tok.start + tok.length - 2] == first) {
                    const uint8_t *inner = src + tok.start + 1;
                    size_t inner_len = tok.length - 3;
                    if (rng_below(m, 2) == 0 && inner_len > 0 && inner[0] >= 'a' && inner[0] <= 'z') {
                        ow_put(w, inner, inner_len);
                        ow_puts(w, ":");
                    } else {
                        ow_puts(w, "\"\\");
                        ow_put(w, inner, inner_len);
                        ow_puts(w, "\":");
                    }
                } else {
                    ow_puts(w, "k:");
                }
            } else {
                const uint8_t *inner = src + tok.start;
                size_t inner_len = tok.length - 1;
                switch (rng_below(m, 3)) {
                    case 0:
                        ow_puts(w, "\"");
                        ow_put(w, inner, inner_len);
                        ow_puts(w, "\":");
                        break;
                    case 1:
                        ow_puts(w, "\"\\");
                        ow_put(w, inner, inner_len);
                        ow_puts(w, "\":");
                        break;
                    default:
                        ow_puts(w, "'");
                        ow_put(w, inner, inner_len);
                        ow_puts(w, "':");
                        break;
                }
            }
            if (tail < src_len) {
                ow_put(w, src + tail, src_len - tail);
            }
            return w->len;
        }
        case TOK_HASH_TO_PATTERN: {
            /* Turn a HashNode {...} into a pattern match expression */
            size_t tail = (size_t) tok.start + (size_t) tok.length;
            ow_put(w, src, tok.start);
            switch (rng_below(m, 3)) {
                case 0:
                    ow_puts(w, "({} in ");
                    ow_put(w, src + tok.start, tok.length);
                    ow_puts(w, ")");
                    break;
                case 1:
                    ow_puts(w, "({} => ");
                    ow_put(w, src + tok.start, tok.length);
                    ow_puts(w, ")");
                    break;
                default:
                    ow_puts(w, "(case {}; in ");
                    ow_put(w, src + tok.start, tok.length);
                    ow_puts(w, "; end)");
                    break;
            }
            if (tail < src_len) {
                ow_put(w, src + tail, src_len - tail);
            }
            return w->len;
        }
        case TOK_PATTERN_TO_HASH: {
            /* Extract a HashPatternNode into a plain Hash literal (inside a matching expression or standalone) */
            const uint8_t *p = src + tok.start;
            size_t len = tok.length;
            /* Strip optional leading Constant[...] or Constant(...) to get inner body */
            size_t open_off = 0;
            while (open_off < len && p[open_off] != '{' && p[open_off] != '[' && p[open_off] != '(') {
                open_off++;
            }
            if (open_off + 1 >= len) {
                return 0;
            }
            const uint8_t *inner = p + open_off + 1;
            size_t inner_len = len - open_off - 2;
            size_t tail = (size_t) tok.start + (size_t) tok.length;
            ow_put(w, src, tok.start);
            ow_puts(w, "{");
            ow_put(w, inner, inner_len);
            ow_puts(w, "}");
            if (tail < src_len) {
                ow_put(w, src + tail, src_len - tail);
            }
            return w->len;
        }
        case TOK_CLASS_ADD_SUPER: {
            static const char *const supers[] = {
                " < Object", " < BasicObject", " < ::Object",
                " < (self)", " < (nil)", " < Struct.new(:a)"
            };
            const char *sup = supers[rng_below(m, sizeof(supers) / sizeof(supers[0]))];
            size_t tail = (size_t) tok.start + (size_t) tok.length;
            ow_put(w, src, tail);
            ow_puts(w, sup);
            if (tail < src_len) {
                ow_put(w, src + tail, src_len - tail);
            }
            return w->len;
        }
        case TOK_CLASS_STRIP_SUPER: {
            static const char *const repls[] = {
                "", "", "", " < BasicObject", " < ::Object", " < (self)", " < (nil)"
            };
            repl = repls[rng_below(m, sizeof(repls) / sizeof(repls[0]))];
            break;
        }
        case TOK_CLASS_MODULE_FLIP: {
            if (tok.length == 5 && memcmp(src + tok.start, "class", 5) == 0) {
                repl = (rng_below(m, 2) == 0) ? "module" : "class <<";
            } else {
                repl = (rng_below(m, 2) == 0) ? "class" : "class <<";
            }
            break;
        }
        case TOK_SCLASS_FLIP: {
            static const char *const repls[] = { "class C_ < ", "class C_; ", "module M_; " };
            repl = repls[rng_below(m, sizeof(repls) / sizeof(repls[0]))];
            break;
        }
        case TOK_VAR_SIGIL: {
            const uint8_t *p = src + tok.start;
            size_t len = tok.length;
            size_t cur_idx = 0;
            if (len >= 2 && p[0] == '@' && p[1] == '@') {
                cur_idx = 2;
                p += 2;
                len -= 2;
            } else if (len >= 1 && p[0] == '@') {
                cur_idx = 1;
                p += 1;
                len -= 1;
            } else if (len >= 1 && p[0] == '$') {
                cur_idx = 3;
                p += 1;
                len -= 1;
            }
            if (len == 0 || !((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z') || p[0] == '_')) {
                p = (const uint8_t *) "_v";
                len = 2;
            }
            static const char *const sigils[4] = { "", "@", "@@", "$" };
            size_t next_idx = (cur_idx + 1u + rng_below(m, 3)) % 4u;
            size_t tail = (size_t) tok.start + (size_t) tok.length;
            ow_put(w, src, tok.start);
            ow_puts(w, sigils[next_idx]);
            ow_put(w, p, len);
            if (tail < src_len) {
                ow_put(w, src + tail, src_len - tail);
            }
            return w->len;
        }
    }
    if (repl == NULL) {
        return 0;
    }
    return pm_mut_emit_replace(w, src, src_len, tok.start, tok.length, (const uint8_t *) repl, strlen(repl), false);
}

size_t pm_mut_emit_delim_pair_toggle(
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    mut_delim_pair_t dp
) {
    size_t open_end = (size_t) dp.open_start + (size_t) dp.open_len;
    size_t close_end = (size_t) dp.close_start + (size_t) dp.close_len;
    if (open_end > dp.close_start || close_end > src_len) {
        return 0;
    }
    ow_put(w, src, dp.open_start);
    ow_puts(w, dp.open_repl);
    ow_put(w, src + open_end, dp.close_start - open_end);
    ow_puts(w, dp.close_repl);
    if (close_end < src_len) {
        ow_put(w, src + close_end, src_len - close_end);
    }
    return w->len;
}

static size_t emit_whitespace_compact(
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len
) {
    bool changed = false;
    size_t i = 0;
    while (i < src_len && w->len < w->cap) {
        uint8_t c = src[i];
        if (c == ' ' || c == '\t') {
            size_t j = i + 1;
            while (j < src_len && (src[j] == ' ' || src[j] == '\t')) {
                j++;
            }
            if (j - i >= 2) {
                changed = true;
            }
            ow_put(w, " ", 1);
            i = j;
        } else if (c == '\n') {
            size_t j = i + 1;
            while (j < src_len && src[j] == '\n') {
                j++;
            }
            if (j - i >= 2) {
                changed = true;
            }
            ow_put(w, "\n", 1);
            i = j;
        } else {
            ow_put(w, &c, 1);
            i++;
        }
    }
    return changed ? w->len : 0;
}

size_t pm_mut_emit_strip_errors(
    prism_mutator_t *m,
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    const ast_index_t *idx
) {
    if (idx->error_span_count == 0) {
        return 0;
    }
    mut_span_t err = idx->error_spans[rng_below(m, idx->error_span_count)];
    uint32_t err_start = err.start;
    uint32_t err_end = err.start + (err.length > 0 ? err.length : 1u);
    if (err_end > src_len) err_end = (uint32_t) src_len;

    /* Find the tightest AST node overlapping the diagnostic (excluding full-file). */
    bool found = false;
    mut_span_t best = { 0, 0, PM_PROGRAM_NODE, SEM_OTHER, -1 };
    for (size_t i = 0; i < idx->node_count; i++) {
        mut_span_t n = idx->nodes[i];
        if (n.length == 0 || n.length >= src_len) continue;
        uint32_t n_end = n.start + n.length;
        if (n.start <= err_end && n_end >= err_start) {
            if (!found || n.length < best.length) {
                best = n;
                found = true;
            }
        }
    }

    uint32_t rep_start = found ? best.start : err.start;
    uint32_t rep_len = found ? best.length : err.length;
    if (rep_len == 0 && rep_start < src_len) rep_len = 1u;
    if ((size_t) rep_start + (size_t) rep_len > src_len) {
        rep_len = (uint32_t) (src_len - rep_start);
    }

    static const char *const repairs[] = { "", " ", "nil", "1", "a", "[1, 2]" };
    const char *repl = repairs[rng_below(m, sizeof(repairs) / sizeof(repairs[0]))];
    return pm_mut_emit_replace(w, src, src_len, rep_start, rep_len, (const uint8_t *) repl, strlen(repl), false);
}

size_t pm_mut_emit_std_ident(
    prism_mutator_t *m,
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    const ast_index_t *idx
) {
    if (idx->ident_span_count == 0) {
        return 0;
    }
    mut_span_t id = idx->ident_spans[rng_below(m, idx->ident_span_count)];
    static const char *const pool[] = { "a", "b", "c", "x", "y", "f", "g", "m" };
    const char *repl = pool[rng_below(m, sizeof(pool) / sizeof(pool[0]))];
    return pm_mut_emit_replace(w, src, src_len, id.start, id.length, (const uint8_t *) repl, strlen(repl), false);
}

size_t pm_mut_emit_ast_shrink(
    prism_mutator_t *m,
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    const ast_index_t *idx
) {
    if (idx->shrink_count == 0 || rng_below(m, 4) == 0) {
        size_t ws_n = emit_whitespace_compact(w, src, src_len);
        if (ws_n > 0) {
            return ws_n;
        }
        w->len = 0;
    }
    if (idx->shrink_count == 0) {
        return 0;
    }
    mut_shrink_t sh = idx->shrinks[rng_below(m, idx->shrink_count)];
    return pm_mut_emit_replace(w, src, src_len, sh.start, sh.length, (const uint8_t *) sh.repl, sh.repl_len, false);
}
