/*
 * Prism AST Source-Slice Custom Mutator for AFL++ (libprismmutator.so)
 *
 * Parses Ruby inputs with mainline Prism (pm_parse), collects AST node byte
 * spans and keyword/operator token spans, and mutates at the source-slice level
 * (subtree crossover from AFL++'s add_buf, internal copy/swap, compiler-torture
 * wrappers, surgical keyword/operator flips, and statement insertion/deletion).
 *
 * Environment variables:
 *   PRISM_MUTATOR_HEADER_BYTES  Number of leading non-Ruby header bytes to
 *                               preserve before parsing (default: 4, matching
 *                               the uniform 4-byte header used by prism_parse,
 *                               prism_diff_ruby, cruby_compile, and
 *                               cruby_pipeline_diff; set to 0 for raw Ruby).
 *   PRISM_MUTATOR_HEADER_MASK   Optional hex byte mask specifying which header
 *                               bits may be flipped (e.g. "0000fc00" for CRuby
 *                               byte-2 flags, "00000000" to freeze the header).
 *                               Unset = all bits mutable (default).
 *   PRISM_MUTATOR_VALIDATE_PARSE Optional retry count (0 = off, 1 = 4 retries,
 *                               2..16 = N retries) to reject mutations that
 *                               overflow max_size or fail pm_parse().
 *   PRISM_MUTATOR_PROFILE       Mutation profile: "syntax" (default), "hybrid"
 *                               (30% semantic/runtime), or "semantic" (65%
 *                               semantic/runtime + type-preserving crossover).
 *   PRISM_MUTATOR_RUNTIME       Legacy alias: non-zero selects "hybrid" when
 *                               PRISM_MUTATOR_PROFILE is unset.
 *   PRISM_MUTATOR_GADGETS       Comma-separated stdlib/core gadget packs to
 *                               enable in runtime mutations: time, iobuffer,
 *                               objspace, transcode, ractor, strscan, zlib,
 *                               or "all" (default: unset/off).
 */

#include "internal.h"
#include <stdio.h>
#include <stdlib.h>

static uint64_t fnv1a_64(const uint8_t *data, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t) data[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static bool ensure_out_cap(prism_mutator_t *m, size_t needed) {
    if (needed <= m->out_cap) {
        return true;
    }
    size_t next = m->out_cap ? m->out_cap : PM_MUT_INIT_CAP;
    while (next < needed) {
        if (next > SIZE_MAX / 2) {
            return false;
        }
        next *= 2;
    }
    uint8_t *p = (uint8_t *) realloc(m->out_buf, next);
    if (p == NULL) {
        return false;
    }
    m->out_buf = p;
    m->out_cap = next;
    return true;
}

static inline bool valid_loc(pm_location_t loc, size_t src_len) {
    return loc.length > 0 && loc.start <= src_len && loc.length <= src_len - loc.start;
}

static inline bool is_ident_message(const uint8_t *src, pm_location_t loc) {
    if (loc.length == 0) {
        return false;
    }
    uint8_t first = src[loc.start];
    uint8_t last = src[loc.start + loc.length - 1];
    bool start_ok = (first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || first == '_';
    return start_ok && last != '=';
}

static void record_delim_pair(
    ast_index_t *idx,
    uint32_t open_start,
    uint32_t open_len,
    uint32_t close_start,
    uint32_t close_len,
    const char *open_repl,
    const char *close_repl
) {
    if (idx->delim_pair_count >= PM_MUT_MAX_TOKENS) {
        return;
    }
    size_t open_end = (size_t) open_start + (size_t) open_len;
    size_t close_end = (size_t) close_start + (size_t) close_len;
    if (open_end > close_start || close_end > idx->src_len) {
        return;
    }
    idx->delim_pairs[idx->delim_pair_count++] = (mut_delim_pair_t) {
        .open_start = open_start,
        .open_len = open_len,
        .close_start = close_start,
        .close_len = close_len,
        .open_repl = open_repl,
        .close_repl = close_repl
    };
}

static void record_tok(ast_index_t *idx, pm_location_t loc, tok_kind_t kind) {
    if (idx->token_count < PM_MUT_MAX_TOKENS && valid_loc(loc, idx->src_len)) {
        idx->tokens[idx->token_count++] = (mut_tok_t) {
            .start = loc.start,
            .length = loc.length,
            .kind = kind
        };
    }
}

static void record_rbs_site(ast_index_t *idx, mut_rbs_site_t site) {
    if (idx->rbs_site_count < PM_MUT_MAX_RBS_SITES && site.start <= idx->src_len) {
        idx->rbs_sites[idx->rbs_site_count++] = site;
    }
}

static bool is_rbs_comment(const uint8_t *src, pm_location_t cloc) {
    if (cloc.length < 2 || src[cloc.start] != '#') {
        return false;
    }
    if (src[cloc.start + 1] == ':') {
        return true;
    }
    size_t i = 1;
    while (i < cloc.length && (src[cloc.start + i] == ' ' || src[cloc.start + i] == '\t')) {
        i++;
    }
    size_t rem = cloc.length - i;
    if (rem >= 4 && memcmp(src + cloc.start + i, "@rbs", 4) == 0) {
        return true;
    }
    if (rem >= 7 && memcmp(src + cloc.start + i, "@frozen", 7) == 0) {
        return true;
    }
    if (rem >= 6 && memcmp(src + cloc.start + i, "@final", 6) == 0) {
        return true;
    }
    return false;
}

static void record_shrink(
    ast_index_t *idx,
    uint32_t start,
    uint32_t length,
    const char *repl,
    uint32_t repl_len
) {
    if (idx->shrink_count >= PM_MUT_MAX_SHRINKS) {
        return;
    }
    if (start > idx->src_len || length > idx->src_len - start || length <= repl_len) {
        return;
    }
    idx->shrinks[idx->shrink_count++] = (mut_shrink_t) {
        .start = start,
        .length = length,
        .repl = repl,
        .repl_len = repl_len
    };
}

static void record_shrink_list_items(ast_index_t *idx, const pm_node_list_t *list) {
    for (size_t i = 0; i < list->size && idx->shrink_count < PM_MUT_MAX_SHRINKS; i++) {
        const pm_node_t *el = list->nodes[i];
        if (el == NULL || !valid_loc(el->location, idx->src_len)) {
            continue;
        }
        uint32_t s = el->location.start;
        uint32_t e = s + el->location.length;
        uint32_t pe = e;
        while (pe < idx->src_len && (idx->src[pe] == ' ' || idx->src[pe] == '\t')) {
            pe++;
        }
        if (pe < idx->src_len && idx->src[pe] == ',') {
            pe++;
            while (pe < idx->src_len && (idx->src[pe] == ' ' || idx->src[pe] == '\t')) {
                pe++;
            }
            record_shrink(idx, s, pe - s, "", 0);
        } else {
            uint32_t ps = s;
            while (ps > 0 && (idx->src[ps - 1] == ' ' || idx->src[ps - 1] == '\t')) {
                ps--;
            }
            if (ps > 0 && idx->src[ps - 1] == ',') {
                ps--;
                record_shrink(idx, ps, e - ps, "", 0);
            } else {
                record_shrink(idx, s, e - s, "", 0);
            }
        }
    }
}

static void record_shrink_ident(ast_index_t *idx, pm_location_t loc) {
    if (!valid_loc(loc, idx->src_len) || loc.length < 4) {
        return;
    }
    uint8_t c = idx->src[loc.start];
    if (!((c >= 'a' && c <= 'z') || c == '_')) {
        return;
    }
    /* Shrink long identifier to its first character (preserving lowercase/underscore start). */
    record_shrink(idx, loc.start + 1u, loc.length - 1u, "", 0);
}

static void record_heredoc_open(ast_index_t *idx, pm_location_t loc) {
    if (valid_loc(loc, idx->src_len) && loc.length >= 3 &&
        idx->src[loc.start] == '<' && idx->src[loc.start + 1] == '<') {
        record_tok(idx, loc, TOK_HEREDOC_OPEN);
    }
}

static void record_percent_open(ast_index_t *idx, pm_location_t loc) {
    if (valid_loc(loc, idx->src_len) && loc.length == 3 && idx->src[loc.start] == '%') {
        uint8_t c = idx->src[loc.start + 1];
        if (c == 'w' || c == 'W' || c == 'i' || c == 'I' ||
            c == 'q' || c == 'Q' || c == 'x' || c == 'r' || c == 's') {
            record_tok(idx, loc, TOK_PERCENT_OPEN);
        }
    }
}

static bool is_replaceable_node(pm_node_type_t type) {
    switch (type) {
        case PM_PROGRAM_NODE:
        case PM_PARAMETERS_NODE:
        case PM_BLOCK_PARAMETERS_NODE:
        case PM_REQUIRED_PARAMETER_NODE:
        case PM_OPTIONAL_PARAMETER_NODE:
        case PM_REST_PARAMETER_NODE:
        case PM_REQUIRED_KEYWORD_PARAMETER_NODE:
        case PM_OPTIONAL_KEYWORD_PARAMETER_NODE:
        case PM_KEYWORD_REST_PARAMETER_NODE:
        case PM_BLOCK_PARAMETER_NODE:
        case PM_NO_KEYWORDS_PARAMETER_NODE:
        case PM_FORWARDING_PARAMETER_NODE:
        case PM_ARGUMENTS_NODE:
        case PM_RESCUE_NODE:
        case PM_ENSURE_NODE:
        case PM_ELSE_NODE:
        case PM_WHEN_NODE:
        case PM_IN_NODE:
        case PM_ASSOC_NODE:
        case PM_ASSOC_SPLAT_NODE:
        case PM_KEYWORD_HASH_NODE:
            return false;
        default:
            return true;
    }
}

static sem_kind_t classify_sem_kind(const pm_node_t *node, const uint8_t *src, size_t src_len) {
    pm_node_type_t type = PM_NODE_TYPE(node);
    switch (type) {
        case PM_ARRAY_NODE:
            return SEM_ARRAY;
        case PM_STRING_NODE:
        case PM_INTERPOLATED_STRING_NODE:
        case PM_X_STRING_NODE:
        case PM_INTERPOLATED_X_STRING_NODE:
            return SEM_STRING;
        case PM_INTEGER_NODE:
            return SEM_INT;
        case PM_FLOAT_NODE:
        case PM_RATIONAL_NODE:
        case PM_IMAGINARY_NODE:
            return SEM_FLOAT;
        case PM_HASH_NODE:
            return SEM_HASH;
        case PM_RANGE_NODE:
            return SEM_RANGE;
        case PM_CLASS_NODE:
        case PM_MODULE_NODE:
        case PM_SINGLETON_CLASS_NODE:
            return SEM_CLASS_DEF;
        case PM_DEF_NODE:
            return SEM_METHOD_DEF;
        case PM_SYMBOL_NODE: {
            /* Exclude hash label keys like `a:` (which end with ':') from value expressions. */
            pm_location_t loc = node->location;
            if (loc.length > 0 && loc.start + loc.length <= src_len &&
                src[loc.start + loc.length - 1] == ':') {
                return SEM_OTHER;
            }
            return SEM_VALUE;
        }
        case PM_CALL_NODE:
        case PM_LOCAL_VARIABLE_READ_NODE:
        case PM_INSTANCE_VARIABLE_READ_NODE:
        case PM_CLASS_VARIABLE_READ_NODE:
        case PM_GLOBAL_VARIABLE_READ_NODE:
        case PM_CONSTANT_READ_NODE:
        case PM_CONSTANT_PATH_NODE:
        case PM_SELF_NODE:
        case PM_TRUE_NODE:
        case PM_FALSE_NODE:
        case PM_NIL_NODE:
        case PM_INTERPOLATED_SYMBOL_NODE:
        case PM_REGULAR_EXPRESSION_NODE:
        case PM_INTERPOLATED_REGULAR_EXPRESSION_NODE:
        case PM_PARENTHESES_NODE:
        case PM_LAMBDA_NODE:
        case PM_DEFINED_NODE:
            return SEM_VALUE;
        default:
            return SEM_OTHER;
    }
}

static void record_body_site(ast_index_t *idx, pm_location_t end_loc, bool is_class_like) {
    if (idx->body_site_count >= PM_MUT_MAX_TOKENS) {
        return;
    }
    if (!valid_loc(end_loc, idx->src_len)) {
        return;
    }
    idx->body_sites[idx->body_site_count++] = (mut_body_site_t) {
        .insert_pos = end_loc.start,
        .is_class_like = is_class_like
    };
}

static pm_visit_result_t collect_ast_cb(const pm_node_t *node, void *data) {
    ast_index_t *idx = (ast_index_t *) data;
    if (idx->depth >= PM_MUT_MAX_DEPTH || idx->node_count >= PM_MUT_MAX_NODES) {
        return PM_VISIT_SKIP;
    }

    pm_node_type_t type = PM_NODE_TYPE(node);
    if (is_replaceable_node(type) && valid_loc(node->location, idx->src_len)) {
        idx->nodes[idx->node_count++] = (mut_span_t) {
            .start = node->location.start,
            .length = node->location.length,
            .type = type,
            .sem_kind = classify_sem_kind(node, idx->src, idx->src_len)
        };
    }

    switch (type) {
        case PM_IF_NODE: {
            const pm_if_node_t *n = (const pm_if_node_t *) node;
            if (valid_loc(n->if_keyword_loc, idx->src_len) && n->if_keyword_loc.length == 2 &&
                memcmp(idx->src + n->if_keyword_loc.start, "if", 2) == 0) {
                record_tok(idx, n->if_keyword_loc, TOK_IF_UNLESS);
            }
            break;
        }
        case PM_UNLESS_NODE: {
            const pm_unless_node_t *n = (const pm_unless_node_t *) node;
            record_tok(idx, n->unless_keyword_loc, TOK_IF_UNLESS);
            break;
        }
        case PM_WHILE_NODE: {
            const pm_while_node_t *n = (const pm_while_node_t *) node;
            record_tok(idx, n->while_keyword_loc, TOK_WHILE_UNTIL);
            break;
        }
        case PM_UNTIL_NODE: {
            const pm_until_node_t *n = (const pm_until_node_t *) node;
            record_tok(idx, n->until_keyword_loc, TOK_WHILE_UNTIL);
            break;
        }
        case PM_AND_NODE: {
            const pm_and_node_t *n = (const pm_and_node_t *) node;
            record_tok(idx, n->operator_loc, TOK_AND_OR);
            break;
        }
        case PM_OR_NODE: {
            const pm_or_node_t *n = (const pm_or_node_t *) node;
            record_tok(idx, n->operator_loc, TOK_AND_OR);
            break;
        }
        case PM_RANGE_NODE: {
            const pm_range_node_t *n = (const pm_range_node_t *) node;
            record_tok(idx, n->operator_loc, TOK_DOT2_DOT3);
            break;
        }
        case PM_FLIP_FLOP_NODE: {
            const pm_flip_flop_node_t *n = (const pm_flip_flop_node_t *) node;
            record_tok(idx, n->operator_loc, TOK_DOT2_DOT3);
            break;
        }
        case PM_CALL_NODE: {
            const pm_call_node_t *n = (const pm_call_node_t *) node;
            if (valid_loc(n->call_operator_loc, idx->src_len) &&
                ((n->call_operator_loc.length == 1 && idx->src[n->call_operator_loc.start] == '.') ||
                 (n->call_operator_loc.length == 2 && memcmp(idx->src + n->call_operator_loc.start, "&.", 2) == 0))) {
                record_tok(idx, n->call_operator_loc, TOK_CALL_OP);
            }
            if (valid_loc(n->message_loc, idx->src_len) && is_ident_message(idx->src, n->message_loc)) {
                record_shrink_ident(idx, n->message_loc);
                if (n->receiver == NULL && n->opening_loc.length == 0 && n->arguments == NULL &&
                    idx->ident_span_count < PM_MUT_MAX_TOKENS) {
                    idx->ident_spans[idx->ident_span_count++] = (mut_span_t) {
                        .start = n->message_loc.start,
                        .length = n->message_loc.length,
                        .type = PM_NODE_TYPE(node)
                    };
                }
            }
            if (n->arguments != NULL &&
                valid_loc(n->message_loc, idx->src_len) && is_ident_message(idx->src, n->message_loc)) {
                if (valid_loc(n->opening_loc, idx->src_len) && valid_loc(n->closing_loc, idx->src_len) &&
                    n->opening_loc.length == 1 && idx->src[n->opening_loc.start] == '(' &&
                    n->closing_loc.length == 1 && idx->src[n->closing_loc.start] == ')') {
                    record_delim_pair(idx, n->opening_loc.start, 1, n->closing_loc.start, 1, " ", "");
                } else if (n->opening_loc.length == 0 && valid_loc(n->arguments->base.location, idx->src_len)) {
                    uint32_t msg_end = n->message_loc.start + n->message_loc.length;
                    uint32_t arg_start = n->arguments->base.location.start;
                    uint32_t arg_end = arg_start + n->arguments->base.location.length;
                    if (msg_end <= arg_start) {
                        record_delim_pair(idx, msg_end, arg_start - msg_end, arg_end, 0, "(", ")");
                    }
                }
            }
            break;
        }
        case PM_BLOCK_NODE: {
            const pm_block_node_t *n = (const pm_block_node_t *) node;
            if (valid_loc(n->opening_loc, idx->src_len) && valid_loc(n->closing_loc, idx->src_len)) {
                if (n->opening_loc.length == 1 && idx->src[n->opening_loc.start] == '{') {
                    record_delim_pair(idx, n->opening_loc.start, n->opening_loc.length,
                                      n->closing_loc.start, n->closing_loc.length, " do ", " end ");
                } else if (n->opening_loc.length == 2 && memcmp(idx->src + n->opening_loc.start, "do", 2) == 0) {
                    record_delim_pair(idx, n->opening_loc.start, n->opening_loc.length,
                                      n->closing_loc.start, n->closing_loc.length, " { ", " } ");
                }
            }
            break;
        }
        case PM_LAMBDA_NODE: {
            const pm_lambda_node_t *n = (const pm_lambda_node_t *) node;
            if (valid_loc(n->opening_loc, idx->src_len) && valid_loc(n->closing_loc, idx->src_len)) {
                if (n->opening_loc.length == 1 && idx->src[n->opening_loc.start] == '{') {
                    record_delim_pair(idx, n->opening_loc.start, n->opening_loc.length,
                                      n->closing_loc.start, n->closing_loc.length, " do ", " end ");
                } else if (n->opening_loc.length == 2 && memcmp(idx->src + n->opening_loc.start, "do", 2) == 0) {
                    record_delim_pair(idx, n->opening_loc.start, n->opening_loc.length,
                                      n->closing_loc.start, n->closing_loc.length, " { ", " } ");
                }
            }
            break;
        }
        case PM_PARENTHESES_NODE: {
            const pm_parentheses_node_t *n = (const pm_parentheses_node_t *) node;
            if (valid_loc(n->opening_loc, idx->src_len) && valid_loc(n->closing_loc, idx->src_len) &&
                n->opening_loc.length == 1 && idx->src[n->opening_loc.start] == '(' &&
                n->closing_loc.length == 1 && idx->src[n->closing_loc.start] == ')') {
                record_delim_pair(idx, n->opening_loc.start, 1, n->closing_loc.start, 1, " begin; ", "; end ");
            }
            break;
        }
        case PM_BEGIN_NODE: {
            const pm_begin_node_t *n = (const pm_begin_node_t *) node;
            if (n->rescue_clause == NULL && n->ensure_clause == NULL && n->else_clause == NULL &&
                valid_loc(n->begin_keyword_loc, idx->src_len) && valid_loc(n->end_keyword_loc, idx->src_len)) {
                record_delim_pair(idx, n->begin_keyword_loc.start, n->begin_keyword_loc.length,
                                  n->end_keyword_loc.start, n->end_keyword_loc.length, "(", ")");
            }
            break;
        }
        case PM_STRING_NODE: {
            const pm_string_node_t *sn = (const pm_string_node_t *) node;
            pm_location_t oloc = sn->opening_loc;
            record_heredoc_open(idx, oloc);
            record_percent_open(idx, oloc);
            if (valid_loc(sn->content_loc, idx->src_len) && sn->content_loc.length >= 4) {
                record_shrink(idx, sn->content_loc.start, sn->content_loc.length, "a", 1);
            }
            break;
        }
        case PM_INTERPOLATED_STRING_NODE: {
            pm_location_t oloc = ((const pm_interpolated_string_node_t *) node)->opening_loc;
            record_heredoc_open(idx, oloc);
            record_percent_open(idx, oloc);
            break;
        }
        case PM_X_STRING_NODE: {
            pm_location_t oloc = ((const pm_x_string_node_t *) node)->opening_loc;
            record_heredoc_open(idx, oloc);
            record_percent_open(idx, oloc);
            break;
        }
        case PM_INTERPOLATED_X_STRING_NODE: {
            pm_location_t oloc = ((const pm_interpolated_x_string_node_t *) node)->opening_loc;
            record_heredoc_open(idx, oloc);
            record_percent_open(idx, oloc);
            break;
        }
        case PM_ARRAY_NODE: {
            const pm_array_node_t *an = (const pm_array_node_t *) node;
            record_percent_open(idx, an->opening_loc);
            record_shrink_list_items(idx, &an->elements);
            break;
        }
        case PM_HASH_NODE: {
            const pm_hash_node_t *hn = (const pm_hash_node_t *) node;
            if (valid_loc(hn->opening_loc, idx->src_len) && valid_loc(hn->closing_loc, idx->src_len)) {
                record_tok(idx, node->location, TOK_HASH_TO_PATTERN);
            }
            record_shrink_list_items(idx, &hn->elements);
            break;
        }
        case PM_HASH_PATTERN_NODE: {
            const pm_hash_pattern_node_t *hp = (const pm_hash_pattern_node_t *) node;
            if (valid_loc(hp->opening_loc, idx->src_len) && valid_loc(hp->closing_loc, idx->src_len)) {
                record_tok(idx, hp->closing_loc, TOK_HASH_PATTERN_CLOSE);
                record_tok(idx, node->location, TOK_PATTERN_TO_HASH);
                if (hp->constant == NULL && hp->opening_loc.length == 1 && idx->src[hp->opening_loc.start] == '{' &&
                    hp->closing_loc.length == 1 && idx->src[hp->closing_loc.start] == '}') {
                    record_delim_pair(idx, hp->opening_loc.start, 1, hp->closing_loc.start, 1, "Hash[", "]");
                } else if (hp->constant != NULL && hp->opening_loc.length == 1 && hp->closing_loc.length == 1) {
                    if (idx->src[hp->opening_loc.start] == '[' && idx->src[hp->closing_loc.start] == ']') {
                        record_delim_pair(idx, hp->opening_loc.start, 1, hp->closing_loc.start, 1, "(", ")");
                    } else if (idx->src[hp->opening_loc.start] == '(' && idx->src[hp->closing_loc.start] == ')') {
                        record_delim_pair(idx, hp->opening_loc.start, 1, hp->closing_loc.start, 1, "[", "]");
                    }
                }
            }
            if (hp->rest != NULL) {
                record_tok(idx, hp->rest->location, TOK_HASH_PATTERN_REST);
            }
            for (size_t i = 0; i < hp->elements.size && idx->token_count < PM_MUT_MAX_TOKENS; i++) {
                const pm_node_t *el = hp->elements.nodes[i];
                if (el != NULL && PM_NODE_TYPE(el) == PM_ASSOC_NODE) {
                    const pm_assoc_node_t *assoc = (const pm_assoc_node_t *) el;
                    if (assoc->key != NULL && PM_NODE_TYPE(assoc->key) == PM_SYMBOL_NODE &&
                        valid_loc(assoc->key->location, idx->src_len) &&
                        idx->src[assoc->key->location.start + assoc->key->location.length - 1] == ':') {
                        record_tok(idx, assoc->key->location, TOK_PATTERN_KEY);
                    }
                    if (assoc->value != NULL && PM_NODE_TYPE(assoc->value) != PM_IMPLICIT_NODE) {
                        record_tok(idx, assoc->value->location, TOK_PATTERN_VAL);
                    }
                }
            }
            break;
        }
        case PM_ARRAY_PATTERN_NODE: {
            const pm_array_pattern_node_t *ap = (const pm_array_pattern_node_t *) node;
            if (ap->constant == NULL &&
                valid_loc(ap->opening_loc, idx->src_len) && valid_loc(ap->closing_loc, idx->src_len) &&
                ap->opening_loc.length == 1 && idx->src[ap->opening_loc.start] == '[' &&
                ap->closing_loc.length == 1 && idx->src[ap->closing_loc.start] == ']') {
                record_delim_pair(idx, ap->opening_loc.start, 1, ap->closing_loc.start, 1, "Array[", "]");
                record_delim_pair(idx, ap->opening_loc.start, 1, ap->closing_loc.start, 1, "[*, ", ", *]");
            }
            break;
        }
        case PM_MATCH_PREDICATE_NODE:
            record_tok(idx, ((const pm_match_predicate_node_t *) node)->keyword_loc, TOK_MATCH_OP);
            break;
        case PM_MATCH_REQUIRED_NODE:
            record_tok(idx, ((const pm_match_required_node_t *) node)->operator_loc, TOK_MATCH_OP);
            break;
        case PM_CLASS_NODE: {
            const pm_class_node_t *cn = (const pm_class_node_t *) node;
            record_body_site(idx, cn->end_keyword_loc, true);
            if (valid_loc(node->location, idx->src_len)) {
                record_rbs_site(idx, (mut_rbs_site_t) {
                    .start = node->location.start,
                    .length = 0,
                    .kind = RBS_SITE_CLASS
                });
            }
            if (cn->superclass == NULL) {
                if (cn->constant_path != NULL) {
                    record_tok(idx, cn->constant_path->location, TOK_CLASS_ADD_SUPER);
                }
                record_tok(idx, cn->class_keyword_loc, TOK_CLASS_MODULE_FLIP);
            } else if (valid_loc(cn->inheritance_operator_loc, idx->src_len) &&
                       valid_loc(cn->superclass->location, idx->src_len)) {
                uint32_t s = cn->inheritance_operator_loc.start;
                uint32_t e = cn->superclass->location.start + cn->superclass->location.length;
                if (e > s && e <= idx->src_len) {
                    pm_location_t span = { .start = s, .length = e - s };
                    record_tok(idx, span, TOK_CLASS_STRIP_SUPER);
                }
            }
            break;
        }
        case PM_MODULE_NODE: {
            const pm_module_node_t *mn = (const pm_module_node_t *) node;
            record_body_site(idx, mn->end_keyword_loc, true);
            record_tok(idx, mn->module_keyword_loc, TOK_CLASS_MODULE_FLIP);
            break;
        }
        case PM_SINGLETON_CLASS_NODE: {
            const pm_singleton_class_node_t *sc = (const pm_singleton_class_node_t *) node;
            record_body_site(idx, sc->end_keyword_loc, true);
            if (valid_loc(sc->class_keyword_loc, idx->src_len) && valid_loc(sc->operator_loc, idx->src_len)) {
                uint32_t s = sc->class_keyword_loc.start;
                uint32_t e = sc->operator_loc.start + sc->operator_loc.length;
                if (e > s && e <= idx->src_len) {
                    pm_location_t span = { .start = s, .length = e - s };
                    record_tok(idx, span, TOK_SCLASS_FLIP);
                }
            }
            break;
        }
        case PM_DEF_NODE: {
            const pm_def_node_t *dn = (const pm_def_node_t *) node;
            record_body_site(idx, dn->end_keyword_loc, false);
            if (valid_loc(node->location, idx->src_len)) {
                mut_rbs_site_t site = {
                    .start = node->location.start,
                    .length = 0,
                    .kind = RBS_SITE_DEF
                };
                if (dn->parameters != NULL) {
                    const pm_parameters_node_t *ps = dn->parameters;
                    site.req_params = (uint8_t) (ps->requireds.size > 6 ? 6 : ps->requireds.size);
                    site.opt_params = (uint8_t) (ps->optionals.size > 4 ? 4 : ps->optionals.size);
                    site.post_params = (uint8_t) (ps->posts.size > 4 ? 4 : ps->posts.size);
                    site.has_rest = (ps->rest != NULL);
                    site.has_kw = (ps->keywords.size > 0 || ps->keyword_rest != NULL);
                }
                record_rbs_site(idx, site);
            }
            break;
        }
        case PM_SYMBOL_NODE:
            record_percent_open(idx, ((const pm_symbol_node_t *) node)->opening_loc);
            break;
        case PM_REGULAR_EXPRESSION_NODE: {
            const pm_regular_expression_node_t *rn = (const pm_regular_expression_node_t *) node;
            record_tok(idx, rn->closing_loc, TOK_REGEXP_FLAGS);
            record_tok(idx, rn->content_loc, TOK_REGEXP_BODY);
            record_percent_open(idx, rn->opening_loc);
            break;
        }
        case PM_INTERPOLATED_REGULAR_EXPRESSION_NODE: {
            const pm_interpolated_regular_expression_node_t *rn = (const pm_interpolated_regular_expression_node_t *) node;
            record_tok(idx, rn->closing_loc, TOK_REGEXP_FLAGS);
            record_percent_open(idx, rn->opening_loc);
            break;
        }
        case PM_CALL_AND_WRITE_NODE: {
            const pm_call_and_write_node_t *n = (const pm_call_and_write_node_t *) node;
            if (valid_loc(n->call_operator_loc, idx->src_len) &&
                ((n->call_operator_loc.length == 1 && idx->src[n->call_operator_loc.start] == '.') ||
                 (n->call_operator_loc.length == 2 && memcmp(idx->src + n->call_operator_loc.start, "&.", 2) == 0))) {
                record_tok(idx, n->call_operator_loc, TOK_CALL_OP);
            }
            record_tok(idx, n->operator_loc, TOK_ASSIGN_OP);
            break;
        }
        case PM_CALL_OR_WRITE_NODE: {
            const pm_call_or_write_node_t *n = (const pm_call_or_write_node_t *) node;
            if (valid_loc(n->call_operator_loc, idx->src_len) &&
                ((n->call_operator_loc.length == 1 && idx->src[n->call_operator_loc.start] == '.') ||
                 (n->call_operator_loc.length == 2 && memcmp(idx->src + n->call_operator_loc.start, "&.", 2) == 0))) {
                record_tok(idx, n->call_operator_loc, TOK_CALL_OP);
            }
            record_tok(idx, n->operator_loc, TOK_ASSIGN_OP);
            break;
        }
        case PM_CALL_OPERATOR_WRITE_NODE: {
            const pm_call_operator_write_node_t *n = (const pm_call_operator_write_node_t *) node;
            if (valid_loc(n->call_operator_loc, idx->src_len) &&
                ((n->call_operator_loc.length == 1 && idx->src[n->call_operator_loc.start] == '.') ||
                 (n->call_operator_loc.length == 2 && memcmp(idx->src + n->call_operator_loc.start, "&.", 2) == 0))) {
                record_tok(idx, n->call_operator_loc, TOK_CALL_OP);
            }
            record_tok(idx, n->binary_operator_loc, TOK_ASSIGN_OP);
            break;
        }
        case PM_LOCAL_VARIABLE_READ_NODE:
        case PM_LOCAL_VARIABLE_TARGET_NODE:
            record_tok(idx, node->location, TOK_VAR_SIGIL);
            record_shrink_ident(idx, node->location);
            if (idx->ident_span_count < PM_MUT_MAX_TOKENS && valid_loc(node->location, idx->src_len) &&
                node->location.length > 0 && idx->src[node->location.start] != '_') {
                idx->ident_spans[idx->ident_span_count++] = (mut_span_t) {
                    .start = node->location.start,
                    .length = node->location.length,
                    .type = PM_NODE_TYPE(node)
                };
            }
            break;
        case PM_INSTANCE_VARIABLE_READ_NODE:
        case PM_INSTANCE_VARIABLE_TARGET_NODE:
        case PM_CLASS_VARIABLE_READ_NODE:
        case PM_CLASS_VARIABLE_TARGET_NODE:
        case PM_GLOBAL_VARIABLE_READ_NODE:
        case PM_GLOBAL_VARIABLE_TARGET_NODE:
            record_tok(idx, node->location, TOK_VAR_SIGIL);
            break;
        case PM_LOCAL_VARIABLE_WRITE_NODE: {
            const pm_local_variable_write_node_t *n = (const pm_local_variable_write_node_t *) node;
            record_tok(idx, n->operator_loc, TOK_ASSIGN_OP);
            record_tok(idx, n->name_loc, TOK_VAR_SIGIL);
            break;
        }
        case PM_LOCAL_VARIABLE_AND_WRITE_NODE: {
            const pm_local_variable_and_write_node_t *n = (const pm_local_variable_and_write_node_t *) node;
            record_tok(idx, n->operator_loc, TOK_ASSIGN_OP);
            record_tok(idx, n->name_loc, TOK_VAR_SIGIL);
            break;
        }
        case PM_LOCAL_VARIABLE_OR_WRITE_NODE: {
            const pm_local_variable_or_write_node_t *n = (const pm_local_variable_or_write_node_t *) node;
            record_tok(idx, n->operator_loc, TOK_ASSIGN_OP);
            record_tok(idx, n->name_loc, TOK_VAR_SIGIL);
            break;
        }
        case PM_LOCAL_VARIABLE_OPERATOR_WRITE_NODE: {
            const pm_local_variable_operator_write_node_t *n = (const pm_local_variable_operator_write_node_t *) node;
            record_tok(idx, n->binary_operator_loc, TOK_ASSIGN_OP);
            record_tok(idx, n->name_loc, TOK_VAR_SIGIL);
            break;
        }
        case PM_INSTANCE_VARIABLE_WRITE_NODE: {
            const pm_instance_variable_write_node_t *n = (const pm_instance_variable_write_node_t *) node;
            record_tok(idx, n->operator_loc, TOK_ASSIGN_OP);
            record_tok(idx, n->name_loc, TOK_VAR_SIGIL);
            if (valid_loc(node->location, idx->src_len)) {
                record_rbs_site(idx, (mut_rbs_site_t) {
                    .start = node->location.start + node->location.length,
                    .length = 0,
                    .kind = RBS_SITE_IVAR_WRITE
                });
            }
            break;
        }
        case PM_INSTANCE_VARIABLE_AND_WRITE_NODE: {
            const pm_instance_variable_and_write_node_t *n = (const pm_instance_variable_and_write_node_t *) node;
            record_tok(idx, n->operator_loc, TOK_ASSIGN_OP);
            record_tok(idx, n->name_loc, TOK_VAR_SIGIL);
            break;
        }
        case PM_INSTANCE_VARIABLE_OR_WRITE_NODE: {
            const pm_instance_variable_or_write_node_t *n = (const pm_instance_variable_or_write_node_t *) node;
            record_tok(idx, n->operator_loc, TOK_ASSIGN_OP);
            record_tok(idx, n->name_loc, TOK_VAR_SIGIL);
            break;
        }
        case PM_INSTANCE_VARIABLE_OPERATOR_WRITE_NODE: {
            const pm_instance_variable_operator_write_node_t *n = (const pm_instance_variable_operator_write_node_t *) node;
            record_tok(idx, n->binary_operator_loc, TOK_ASSIGN_OP);
            record_tok(idx, n->name_loc, TOK_VAR_SIGIL);
            break;
        }
        case PM_CLASS_VARIABLE_WRITE_NODE: {
            const pm_class_variable_write_node_t *n = (const pm_class_variable_write_node_t *) node;
            record_tok(idx, n->operator_loc, TOK_ASSIGN_OP);
            record_tok(idx, n->name_loc, TOK_VAR_SIGIL);
            break;
        }
        case PM_CLASS_VARIABLE_AND_WRITE_NODE: {
            const pm_class_variable_and_write_node_t *n = (const pm_class_variable_and_write_node_t *) node;
            record_tok(idx, n->operator_loc, TOK_ASSIGN_OP);
            record_tok(idx, n->name_loc, TOK_VAR_SIGIL);
            break;
        }
        case PM_CLASS_VARIABLE_OR_WRITE_NODE: {
            const pm_class_variable_or_write_node_t *n = (const pm_class_variable_or_write_node_t *) node;
            record_tok(idx, n->operator_loc, TOK_ASSIGN_OP);
            record_tok(idx, n->name_loc, TOK_VAR_SIGIL);
            break;
        }
        case PM_CLASS_VARIABLE_OPERATOR_WRITE_NODE: {
            const pm_class_variable_operator_write_node_t *n = (const pm_class_variable_operator_write_node_t *) node;
            record_tok(idx, n->binary_operator_loc, TOK_ASSIGN_OP);
            record_tok(idx, n->name_loc, TOK_VAR_SIGIL);
            break;
        }
        case PM_GLOBAL_VARIABLE_WRITE_NODE: {
            const pm_global_variable_write_node_t *n = (const pm_global_variable_write_node_t *) node;
            record_tok(idx, n->operator_loc, TOK_ASSIGN_OP);
            record_tok(idx, n->name_loc, TOK_VAR_SIGIL);
            break;
        }
        case PM_GLOBAL_VARIABLE_AND_WRITE_NODE: {
            const pm_global_variable_and_write_node_t *n = (const pm_global_variable_and_write_node_t *) node;
            record_tok(idx, n->operator_loc, TOK_ASSIGN_OP);
            record_tok(idx, n->name_loc, TOK_VAR_SIGIL);
            break;
        }
        case PM_GLOBAL_VARIABLE_OR_WRITE_NODE: {
            const pm_global_variable_or_write_node_t *n = (const pm_global_variable_or_write_node_t *) node;
            record_tok(idx, n->operator_loc, TOK_ASSIGN_OP);
            record_tok(idx, n->name_loc, TOK_VAR_SIGIL);
            break;
        }
        case PM_GLOBAL_VARIABLE_OPERATOR_WRITE_NODE: {
            const pm_global_variable_operator_write_node_t *n = (const pm_global_variable_operator_write_node_t *) node;
            record_tok(idx, n->binary_operator_loc, TOK_ASSIGN_OP);
            record_tok(idx, n->name_loc, TOK_VAR_SIGIL);
            break;
        }
        case PM_CONSTANT_WRITE_NODE:
            record_tok(idx, ((const pm_constant_write_node_t *) node)->operator_loc, TOK_ASSIGN_OP);
            break;
        case PM_CONSTANT_AND_WRITE_NODE:
            record_tok(idx, ((const pm_constant_and_write_node_t *) node)->operator_loc, TOK_ASSIGN_OP);
            break;
        case PM_CONSTANT_OR_WRITE_NODE:
            record_tok(idx, ((const pm_constant_or_write_node_t *) node)->operator_loc, TOK_ASSIGN_OP);
            break;
        case PM_CONSTANT_OPERATOR_WRITE_NODE:
            record_tok(idx, ((const pm_constant_operator_write_node_t *) node)->binary_operator_loc, TOK_ASSIGN_OP);
            break;
        case PM_CONSTANT_PATH_WRITE_NODE:
            record_tok(idx, ((const pm_constant_path_write_node_t *) node)->operator_loc, TOK_ASSIGN_OP);
            break;
        case PM_CONSTANT_PATH_AND_WRITE_NODE:
            record_tok(idx, ((const pm_constant_path_and_write_node_t *) node)->operator_loc, TOK_ASSIGN_OP);
            break;
        case PM_CONSTANT_PATH_OR_WRITE_NODE:
            record_tok(idx, ((const pm_constant_path_or_write_node_t *) node)->operator_loc, TOK_ASSIGN_OP);
            break;
        case PM_CONSTANT_PATH_OPERATOR_WRITE_NODE:
            record_tok(idx, ((const pm_constant_path_operator_write_node_t *) node)->binary_operator_loc, TOK_ASSIGN_OP);
            break;
        case PM_INDEX_AND_WRITE_NODE:
            record_tok(idx, ((const pm_index_and_write_node_t *) node)->operator_loc, TOK_ASSIGN_OP);
            break;
        case PM_INDEX_OR_WRITE_NODE:
            record_tok(idx, ((const pm_index_or_write_node_t *) node)->operator_loc, TOK_ASSIGN_OP);
            break;
        case PM_INDEX_OPERATOR_WRITE_NODE:
            record_tok(idx, ((const pm_index_operator_write_node_t *) node)->binary_operator_loc, TOK_ASSIGN_OP);
            break;
        case PM_STATEMENTS_NODE: {
            const pm_statements_node_t *sn = (const pm_statements_node_t *) node;
            if (sn->body.size >= 2) {
                for (size_t i = 0; i < sn->body.size && idx->shrink_count < PM_MUT_MAX_SHRINKS; i++) {
                    const pm_node_t *stmt = sn->body.nodes[i];
                    if (stmt == NULL || !valid_loc(stmt->location, idx->src_len)) {
                        continue;
                    }
                    uint32_t s = stmt->location.start;
                    uint32_t e = s + stmt->location.length;
                    while (e < idx->src_len && (idx->src[e] == ' ' || idx->src[e] == '\t')) {
                        e++;
                    }
                    if (e < idx->src_len && (idx->src[e] == ';' || idx->src[e] == '\n')) {
                        e++;
                    } else if (e + 1 < idx->src_len && idx->src[e] == '\r' && idx->src[e + 1] == '\n') {
                        e += 2;
                    }
                    record_shrink(idx, s, e - s, "", 0);
                }
            }
            break;
        }
        case PM_ELSE_NODE:
        case PM_RESCUE_NODE:
        case PM_ENSURE_NODE:
            if (valid_loc(node->location, idx->src_len)) {
                record_shrink(idx, node->location.start, node->location.length, "", 0);
            }
            break;
        case PM_CASE_NODE: {
            const pm_case_node_t *cn = (const pm_case_node_t *) node;
            if (cn->conditions.size >= 2) {
                for (size_t i = 0; i < cn->conditions.size; i++) {
                    const pm_node_t *w = cn->conditions.nodes[i];
                    if (w != NULL && valid_loc(w->location, idx->src_len)) {
                        record_shrink(idx, w->location.start, w->location.length, "", 0);
                    }
                }
            }
            break;
        }
        case PM_CASE_MATCH_NODE: {
            const pm_case_match_node_t *cm = (const pm_case_match_node_t *) node;
            if (cm->conditions.size >= 2) {
                for (size_t i = 0; i < cm->conditions.size; i++) {
                    const pm_node_t *w = cm->conditions.nodes[i];
                    if (w != NULL && valid_loc(w->location, idx->src_len)) {
                        record_shrink(idx, w->location.start, w->location.length, "", 0);
                    }
                }
            }
            break;
        }
        case PM_ARGUMENTS_NODE:
            record_shrink_list_items(idx, &((const pm_arguments_node_t *) node)->arguments);
            break;
        default:
            break;
    }

    idx->depth++;
    pm_visit_child_nodes(node, collect_ast_cb, data);
    idx->depth--;
    return PM_VISIT_SKIP;
}

static void compute_node_parents(ast_index_t *idx) {
    int16_t stk[PM_MUT_MAX_NODES];
    size_t top = 0;
    for (size_t i = 0; i < idx->node_count; i++) {
        uint32_t s = idx->nodes[i].start;
        uint32_t e = s + idx->nodes[i].length;
        while (top > 0) {
            mut_span_t p = idx->nodes[stk[top - 1]];
            uint32_t pe = p.start + p.length;
            if (s >= p.start && e <= pe) {
                break;
            }
            top--;
        }
        idx->nodes[i].parent_idx = (top > 0) ? stk[top - 1] : -1;
        stk[top++] = (int16_t) i;
    }
}

static bool index_ruby_source(const uint8_t *src, size_t src_len, ast_index_t *idx) {
    memset(idx, 0, sizeof(*idx));
    idx->src = src;
    idx->src_len = src_len;
    if (src == NULL || src_len == 0 || src_len > PM_MUT_MAX_PARSE_LEN) {
        return false;
    }

    pm_arena_t *arena = pm_arena_new();
    if (arena == NULL) {
        return false;
    }
    pm_parser_t *parser = pm_parser_new(arena, src, src_len, NULL);
    if (parser == NULL) {
        pm_arena_free(arena);
        return false;
    }

    pm_node_t *root = pm_parse(parser);
    for (const pm_diagnostic_t *d = pm_parser_errors_first(parser);
         d != NULL && idx->error_span_count < PM_MUT_MAX_ERROR_SPANS;
         d = pm_diagnostic_next(d)) {
        pm_location_t eloc = pm_diagnostic_location(d);
        if (eloc.start <= src_len) {
            uint32_t elen = eloc.length;
            if ((size_t) eloc.start + (size_t) elen > src_len) {
                elen = (uint32_t) (src_len - eloc.start);
            }
            idx->error_spans[idx->error_span_count++] = (mut_span_t) {
                .start = eloc.start,
                .length = elen,
                .type = PM_PROGRAM_NODE
            };
        }
    }
    if (root != NULL) {
        pm_visit_node(root, collect_ast_cb, idx);
        compute_node_parents(idx);
    }

    /* Record non-magic comments as shrink candidates (strip dead comment bytes),
     * while preserving RBS inline type/lock comments and indexing them for mutation. */
    for (const pm_comment_t *cm = pm_parser_comments_first(parser);
         cm != NULL;
         cm = pm_comment_next(cm)) {
        pm_location_t cloc = pm_comment_location(cm);
        if (!valid_loc(cloc, src_len) || cloc.length <= 2) {
            continue;
        }
        if (is_rbs_comment(src, cloc)) {
            record_rbs_site(idx, (mut_rbs_site_t) {
                .start = cloc.start,
                .length = cloc.length,
                .kind = RBS_SITE_COMMENT
            });
            continue;
        }
        if (idx->shrink_count >= PM_MUT_MAX_SHRINKS) {
            continue;
        }
        if (src[cloc.start] == '#' && src[cloc.start + 1] == '!') {
            continue;
        }
        bool magic = false;
        for (size_t k = 0; k + 6 <= cloc.length; k++) {
            uint8_t c = src[cloc.start + k];
            if ((c == 'c' || c == 'C') &&
                (memcmp(src + cloc.start + k, "coding", 6) == 0 || memcmp(src + cloc.start + k, "CODING", 6) == 0)) {
                magic = true;
                break;
            }
            if ((c == 'f' || c == 'F') && k + 6 <= cloc.length && memcmp(src + cloc.start + k, "frozen", 6) == 0) {
                magic = true;
                break;
            }
        }
        if (!magic) {
            record_shrink(idx, cloc.start, cloc.length, "", 0);
        }
    }

    pm_parser_free(parser);
    pm_arena_free(arena);
    return idx->node_count > 0;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void init_header_mask(prism_mutator_t *m, const char *mask_env) {
    uint8_t masks[16];
    memset(masks, 0, sizeof(masks));
    if (mask_env != NULL && mask_env[0] != '\0') {
        size_t slen = strlen(mask_env);
        for (size_t i = 0; i < m->header_bytes && (i * 2 + 1) < slen; i++) {
            int hi = hex_nibble(mask_env[i * 2]);
            int lo = hex_nibble(mask_env[i * 2 + 1]);
            if (hi >= 0 && lo >= 0) {
                masks[i] = (uint8_t) ((hi << 4) | lo);
            }
        }
    } else if (m->header_bytes == 1) {
        masks[0] = 0x3fu;
    } else {
        for (size_t i = 0; i < m->header_bytes; i++) {
            masks[i] = 0xffu;
        }
    }

    m->header_bit_count = 0;
    for (size_t i = 0; i < m->header_bytes; i++) {
        for (unsigned b = 0; b < 8; b++) {
            if (masks[i] & (1u << b)) {
                m->header_bits[m->header_bit_count].byte_idx = (uint8_t) i;
                m->header_bits[m->header_bit_count].bit_mask = (uint8_t) (1u << b);
                m->header_bit_count++;
            }
        }
    }
}

static void maybe_mutate_header(prism_mutator_t *m, uint8_t *hdr, size_t hdr_len) {
    if (hdr_len == 0 || m->header_bit_count == 0) {
        return;
    }
    if (rng_below(m, 4) == 0) {
        header_bit_t hb = m->header_bits[rng_below(m, m->header_bit_count)];
        if (hb.byte_idx < hdr_len) {
            hdr[hb.byte_idx] ^= hb.bit_mask;
        }
    }
}

static bool ruby_source_parses_cleanly(const uint8_t *src, size_t len) {
    if (len == 0 || len > PM_MUT_MAX_PARSE_LEN) {
        return false;
    }
    pm_arena_t *arena = pm_arena_new();
    if (arena == NULL) {
        return false;
    }
    pm_parser_t *parser = pm_parser_new(arena, src, len, NULL);
    if (parser == NULL) {
        pm_arena_free(arena);
        return false;
    }
    pm_node_t *root = pm_parse(parser);
    bool ok = (root != NULL && pm_parser_errors_first(parser) == NULL);
    pm_parser_free(parser);
    pm_arena_free(arena);
    return ok;
}

void *afl_custom_init(void *afl, unsigned int seed) {
    (void) afl;
    prism_mutator_t *m = (prism_mutator_t *) calloc(1, sizeof(*m));
    if (m == NULL) {
        return NULL;
    }
    m->rng = ((uint64_t) seed << 32) ^ 0x9e3779b97f4a7c15ULL;
    if (m->rng == 0) {
        m->rng = 0x2545f4914f6cdd1dULL;
    }
    m->header_bytes = 4;
    const char *hdr_env = getenv("PRISM_MUTATOR_HEADER_BYTES");
    if (hdr_env != NULL && hdr_env[0] != '\0') {
        long v = strtol(hdr_env, NULL, 10);
        if (v >= 0 && v <= 16) {
            m->header_bytes = (size_t) v;
        }
    }
    init_header_mask(m, getenv("PRISM_MUTATOR_HEADER_MASK"));
    const char *val_env = getenv("PRISM_MUTATOR_VALIDATE_PARSE");
    if (val_env != NULL && val_env[0] != '\0') {
        long v = strtol(val_env, NULL, 10);
        if (v == 1) {
            m->validate_parse_retries = 4;
        } else if (v > 1) {
            m->validate_parse_retries = (unsigned) (v > 16 ? 16 : v);
        }
    }
    const char *rep_env = getenv("PRISM_MUTATOR_REPAIR_ERRORS");
    if (rep_env != NULL && rep_env[0] != '\0' && strcmp(rep_env, "0") != 0) {
        m->repair_errors = true;
    }
    const char *rbs_env = getenv("PRISM_MUTATOR_RBS");
    if (rbs_env != NULL && rbs_env[0] != '\0' && strcmp(rbs_env, "0") != 0) {
        m->rbs_mode = true;
    }
    const char *gad_env = getenv("PRISM_MUTATOR_GADGETS");
    if (gad_env != NULL && gad_env[0] != '\0' && strcmp(gad_env, "0") != 0 && strcmp(gad_env, "none") != 0) {
        const char *p = gad_env;
        while (*p != '\0') {
            while (*p == ',' || *p == ' ' || *p == '\t') p++;
            const char *start = p;
            while (*p != '\0' && *p != ',' && *p != ' ' && *p != '\t') p++;
            size_t len = (size_t) (p - start);
            if (len == 3 && strncmp(start, "all", 3) == 0) {
                m->gadget_mask |= PM_GADGET_ALL;
            } else if (len == 4 && strncmp(start, "time", 4) == 0) {
                m->gadget_mask |= PM_GADGET_TIME;
            } else if (len == 8 && strncmp(start, "iobuffer", 8) == 0) {
                m->gadget_mask |= PM_GADGET_IOBUFFER;
            } else if (len == 8 && strncmp(start, "objspace", 8) == 0) {
                m->gadget_mask |= PM_GADGET_OBJSPACE;
            } else if (len == 9 && strncmp(start, "transcode", 9) == 0) {
                m->gadget_mask |= PM_GADGET_TRANSCODE;
            } else if (len == 6 && strncmp(start, "ractor", 6) == 0) {
                m->gadget_mask |= PM_GADGET_RACTOR;
            } else if (len == 7 && strncmp(start, "strscan", 7) == 0) {
                m->gadget_mask |= PM_GADGET_STRSCAN;
            } else if (len == 4 && strncmp(start, "zlib", 4) == 0) {
                m->gadget_mask |= PM_GADGET_ZLIB;
            }
        }
    }
    const char *prof_env = getenv("PRISM_MUTATOR_PROFILE");
    if (prof_env != NULL && prof_env[0] != '\0') {
        if (strcmp(prof_env, "torture") == 0) {
            m->profile = PM_PROFILE_TORTURE;
        } else if (strcmp(prof_env, "semantic") == 0) {
            m->profile = PM_PROFILE_SEMANTIC;
        } else if (strcmp(prof_env, "hybrid") == 0) {
            m->profile = PM_PROFILE_HYBRID;
        } else {
            m->profile = PM_PROFILE_SYNTAX;
        }
    } else {
        const char *rt_env = getenv("PRISM_MUTATOR_RUNTIME");
        if (rt_env != NULL && rt_env[0] != '\0' && strcmp(rt_env, "0") != 0) {
            m->profile = PM_PROFILE_HYBRID;
        }
    }
    const char *bandit_env = getenv("PRISM_MUTATOR_BANDIT");
    if (bandit_env != NULL && bandit_env[0] != '\0') {
        if (strcmp(bandit_env, "ucb1") == 0) {
            m->bandit_mode = PM_BANDIT_UCB1;
        } else if (strcmp(bandit_env, "thompson") == 0) {
            m->bandit_mode = PM_BANDIT_THOMPSON;
        } else if (strcmp(bandit_env, "exp3") == 0) {
            m->bandit_mode = PM_BANDIT_EXP3;
        }
    }
    const char *focus_env = getenv("PRISM_MUTATOR_FOCUS");
    if (focus_env != NULL && focus_env[0] != '\0') {
        if (strcmp(focus_env, "flat") == 0) {
            m->focus_mode = PM_FOCUS_FLAT;
        } else if (strcmp(focus_env, "off") == 0) {
            m->focus_mode = PM_FOCUS_OFF;
        } else {
            m->focus_mode = PM_FOCUS_TREE;
        }
    }
    m->bandit_stats_path = getenv("PRISM_MUTATOR_BANDIT_STATS");
    for (unsigned i = 0; i < PM_BANDIT_ARMS; i++) {
        m->bandit_weights[i] = 0.0;
        m->bandit_last_prob[i] = 1.0 / (double) PM_BANDIT_ARMS;
    }
    ensure_out_cap(m, PM_MUT_INIT_CAP);
    return m;
}

static const char *const BANDIT_ARM_NAMES[PM_BANDIT_ARMS] = {
    "strip_errors",
    "torture",
    "semantic",
    "crossover",
    "wrapper",
    "heredoc",
    "magic",
    "swap_copy",
    "tok_delim",
    "shrink_atom"
};

static double pm_sqrt(double x) {
    if (x <= 0.0) {
        return 0.0;
    }
    double g = x > 1.0 ? x * 0.5 : 1.0;
    for (int i = 0; i < 12; i++) {
        g = 0.5 * (g + x / g);
    }
    return g;
}

static double pm_log(double x) {
    if (x <= 0.0) {
        return -1e9;
    }
    int e = 0;
    while (x >= 2.0) {
        x *= 0.5;
        e++;
    }
    while (x < 0.5) {
        x *= 2.0;
        e--;
    }
    double y = (x - 1.0) / (x + 1.0);
    double y2 = y * y;
    double term = y;
    double sum = y;
    for (int k = 3; k <= 11; k += 2) {
        term *= y2;
        sum += term / (double) k;
    }
    return 2.0 * sum + (double) e * 0.6931471805599453;
}

static double pm_exp(double x) {
    if (x > 40.0) {
        x = 40.0;
    } else if (x < -40.0) {
        return 0.0;
    }
    int k = (int) (x / 0.6931471805599453 + (x >= 0.0 ? 0.5 : -0.5));
    double r = x - (double) k * 0.6931471805599453;
    double p = 1.0 + r * (1.0 + r * (0.5 + r * (0.16666666666666666 + r * (0.041666666666666664 + r * 0.008333333333333333))));
    while (k > 0) {
        p *= 2.0;
        k--;
    }
    while (k < 0) {
        p *= 0.5;
        k++;
    }
    return p;
}

static double rng_uniform01(prism_mutator_t *m) {
    return (double) ((rng_next(m) >> 11) + 1ULL) * (1.0 / 9007199254740993.0);
}

static double rng_normal(prism_mutator_t *m) {
    /* Marsaglia polar method without sin/cos */
    for (;;) {
        double u = 2.0 * rng_uniform01(m) - 1.0;
        double v = 2.0 * rng_uniform01(m) - 1.0;
        double s = u * u + v * v;
        if (s > 0.0 && s < 1.0) {
            return u * pm_sqrt(-2.0 * pm_log(s) / s);
        }
    }
}

static double rng_gamma(prism_mutator_t *m, double shape) {
    if (shape < 1.0) {
        double u = rng_uniform01(m);
        return rng_gamma(m, shape + 1.0) * pm_exp(pm_log(u) / shape);
    }
    double d = shape - 1.0 / 3.0;
    double c = 1.0 / pm_sqrt(9.0 * d);
    for (;;) {
        double x = rng_normal(m);
        double v = 1.0 + c * x;
        if (v <= 0.0) {
            continue;
        }
        v = v * v * v;
        double u = rng_uniform01(m);
        if (u < 1.0 - 0.0331 * (x * x) * (x * x)) {
            return d * v;
        }
        if (pm_log(u) < 0.5 * x * x + d * (1.0 - v + pm_log(v))) {
            return d * v;
        }
    }
}

static double rng_beta(prism_mutator_t *m, double a, double b) {
    double ga = rng_gamma(m, a);
    double gb = rng_gamma(m, b);
    double s = ga + gb;
    return s > 0.0 ? ga / s : 0.5;
}

static void bandit_decay_if_needed(prism_mutator_t *m) {
    /* Non-stationary discount every 256 pulls so stale early wins fade */
    if ((m->bandit_total_pulls & 255ULL) != 0) {
        return;
    }
    for (unsigned i = 0; i < PM_BANDIT_ARMS; i++) {
        m->bandit_pulls[i] *= 0.99;
        m->bandit_wins[i] *= 0.99;
        m->bandit_weights[i] *= 0.99;
    }
    for (unsigned i = 0; i < PM_BANDIT_NODE_TYPES; i++) {
        if (m->node_raw_pulls[i] > 0) {
            m->node_pulls[i] *= 0.99;
            m->node_wins[i] *= 0.99;
        }
    }
}

/* O(1) tournament bandit selection over AST node types present in idx_a,
 * optionally biased toward the filename-carried focus node from afl_custom_queue_get. */
static mut_span_t pick_target_node(
    prism_mutator_t *m,
    const ast_index_t *idx,
    unsigned *out_node_type,
    unsigned *out_node_idx
) {
    if (m->bandit_mode == PM_BANDIT_OFF || idx->node_count <= 1) {
        size_t pos = rng_below(m, idx->node_count);
        mut_span_t s = idx->nodes[pos];
        if (out_node_type != NULL) {
            *out_node_type = (unsigned) s.type < PM_BANDIT_NODE_TYPES ? (unsigned) s.type : PM_BANDIT_NODE_TYPES;
        }
        if (out_node_idx != NULL) {
            *out_node_idx = (unsigned) pos;
        }
        return s;
    }

    /* Filename-carried AST focus:
     *   tree (default): hierarchical distribution peaked on focus node (15% self,
     *                   10% direct children, 10% parent/siblings, 65% global bandit).
     *   flat:           legacy 35% focus_idx +/- 1, 65% global bandit.
     *   off:            100% global UCB1 node-type bandit. */
    if (m->focus_valid && m->focus_node_idx < idx->node_count && m->focus_mode != PM_FOCUS_OFF) {
        size_t pos = idx->node_count;
        if (m->focus_mode == PM_FOCUS_FLAT) {
            if (rng_below(m, 100) < 35) {
                pos = m->focus_node_idx;
                size_t jitter = rng_below(m, 3);
                if (jitter == 1 && pos > 0) {
                    pos--;
                } else if (jitter == 2 && pos + 1 < idx->node_count) {
                    pos++;
                }
            }
        } else {
            size_t roll = rng_below(m, 100);
            if (roll < 15) {
                /* Peak: exact focus node */
                pos = m->focus_node_idx;
            } else if (roll < 35) {
                size_t focus = m->focus_node_idx;
                int16_t parent = idx->nodes[focus].parent_idx;
                size_t cands[PM_MUT_MAX_NODES];
                size_t n_cands = 0;

                if (roll < 25) {
                    /* Direct children of focus */
                    for (size_t i = focus + 1; i < idx->node_count; i++) {
                        if (idx->nodes[i].parent_idx == (int16_t) focus) {
                            cands[n_cands++] = i;
                        }
                    }
                }
                if (n_cands == 0) {
                    /* Parent + siblings of focus (also fallback when focus is a leaf) */
                    if (parent >= 0 && (size_t) parent < idx->node_count) {
                        cands[n_cands++] = (size_t) parent;
                    }
                    for (size_t i = 0; i < idx->node_count; i++) {
                        if (i != focus && idx->nodes[i].parent_idx == parent) {
                            cands[n_cands++] = i;
                        }
                    }
                }
                pos = (n_cands > 0) ? cands[rng_below(m, n_cands)] : focus;
            }
        }
        if (pos < idx->node_count) {
            mut_span_t s = idx->nodes[pos];
            if (out_node_type != NULL) {
                *out_node_type = (unsigned) s.type < PM_BANDIT_NODE_TYPES ? (unsigned) s.type : PM_BANDIT_NODE_TYPES;
            }
            if (out_node_idx != NULL) {
                *out_node_idx = (unsigned) pos;
            }
            return s;
        }
    }

    size_t k = idx->node_count < 6 ? idx->node_count : 6;
    double log_t = pm_log(m->node_total_pulls > 1 ? (double) m->node_total_pulls : 1.0);
    size_t best_pos = 0;
    double best_score = -1.0;

    for (size_t j = 0; j < k; j++) {
        size_t pos = rng_below(m, idx->node_count);
        mut_span_t cand = idx->nodes[pos];
        unsigned nt = (unsigned) cand.type;
        double score;
        if (nt >= PM_BANDIT_NODE_TYPES) {
            score = 0.0;
        } else if (m->node_raw_pulls[nt] == 0) {
            score = 1e6 + rng_uniform01(m);
        } else {
            /* Fast UCB1 tournament keeps per-mutation overhead minimal across all modes */
            double n = m->node_pulls[nt] > 1e-6 ? m->node_pulls[nt] : 1e-6;
            score = (m->node_wins[nt] / n) + 0.25 * pm_sqrt(log_t / n);
        }
        if (score > best_score) {
            best_score = score;
            best_pos = pos;
        }
    }

    mut_span_t best = idx->nodes[best_pos];
    if (out_node_type != NULL) {
        *out_node_type = (unsigned) best.type < PM_BANDIT_NODE_TYPES ? (unsigned) best.type : PM_BANDIT_NODE_TYPES;
    }
    if (out_node_idx != NULL) {
        *out_node_idx = (unsigned) best_pos;
    }
    return best;
}

static unsigned bandit_select_arm(prism_mutator_t *m, uint32_t eligible_mask) {
    unsigned eligible[PM_BANDIT_ARMS];
    unsigned k = 0;
    for (unsigned i = 0; i < PM_BANDIT_ARMS; i++) {
        if (eligible_mask & (1u << i)) {
            eligible[k++] = i;
        }
    }
    if (k == 0) {
        return 4u; /* wrapper fallback */
    }
    if (k == 1) {
        m->bandit_last_prob[eligible[0]] = 1.0;
        return eligible[0];
    }

    if (m->bandit_mode == PM_BANDIT_UCB1) {
        double total = 0.0;
        for (unsigned j = 0; j < k; j++) {
            unsigned i = eligible[j];
            if (m->bandit_raw_pulls[i] == 0) {
                return i;
            }
            total += m->bandit_pulls[i];
        }
        double log_t = pm_log(total > 1.0 ? total : 1.0);
        unsigned best = eligible[0];
        double best_score = -1.0;
        for (unsigned j = 0; j < k; j++) {
            unsigned i = eligible[j];
            double n = m->bandit_pulls[i] > 1e-6 ? m->bandit_pulls[i] : 1e-6;
            double mean = m->bandit_wins[i] / n;
            double bonus = 0.25 * pm_sqrt(log_t / n);
            double score = mean + bonus;
            if (score > best_score) {
                best_score = score;
                best = i;
            }
        }
        return best;
    }

    if (m->bandit_mode == PM_BANDIT_THOMPSON) {
        unsigned best = eligible[0];
        double best_sample = -1.0;
        for (unsigned j = 0; j < k; j++) {
            unsigned i = eligible[j];
            double a = 1.0 + m->bandit_wins[i];
            double losses = m->bandit_pulls[i] - m->bandit_wins[i];
            if (losses < 0.0) {
                losses = 0.0;
            }
            double b = 20.0 + losses;
            double s = rng_beta(m, a, b);
            if (s > best_sample) {
                best_sample = s;
                best = i;
            }
        }
        return best;
    }

    /* PM_BANDIT_EXP3 */
    const double gamma = 0.12;
    double max_w = m->bandit_weights[eligible[0]];
    for (unsigned j = 1; j < k; j++) {
        if (m->bandit_weights[eligible[j]] > max_w) {
            max_w = m->bandit_weights[eligible[j]];
        }
    }
    double sum_e = 0.0;
    double exps[PM_BANDIT_ARMS];
    for (unsigned j = 0; j < k; j++) {
        exps[j] = pm_exp(m->bandit_weights[eligible[j]] - max_w);
        sum_e += exps[j];
    }
    double r = rng_uniform01(m);
    double acc = 0.0;
    unsigned chosen = eligible[k - 1];
    for (unsigned j = 0; j < k; j++) {
        unsigned i = eligible[j];
        double p = (1.0 - gamma) * (exps[j] / sum_e) + gamma / (double) k;
        m->bandit_last_prob[i] = p;
        acc += p;
        if (r <= acc) {
            chosen = i;
            break;
        }
    }
    return chosen;
}

static void bandit_record_pull(prism_mutator_t *m, unsigned arm, unsigned node_type) {
    if (arm < PM_BANDIT_ARMS) {
        m->bandit_total_pulls++;
        m->bandit_raw_pulls[arm]++;
        m->bandit_pulls[arm] += 1.0;
    }
    if (node_type < PM_BANDIT_NODE_TYPES) {
        m->node_total_pulls++;
        m->node_raw_pulls[node_type]++;
        m->node_pulls[node_type] += 1.0;
    }
    bandit_decay_if_needed(m);
}

static void bandit_reward(prism_mutator_t *m, unsigned arm, unsigned node_type, bool has_node_type) {
    if (arm < PM_BANDIT_ARMS) {
        m->bandit_raw_wins[arm]++;
        m->bandit_wins[arm] += 1.0;
        if (m->bandit_mode == PM_BANDIT_EXP3) {
            double p = m->bandit_last_prob[arm];
            if (p < 0.01) {
                p = 0.01;
            }
            m->bandit_weights[arm] += 0.05 / p;
            if (m->bandit_weights[arm] > 20.0) {
                m->bandit_weights[arm] = 20.0;
            }
        }
    }
    if (has_node_type && node_type < PM_BANDIT_NODE_TYPES) {
        m->node_raw_wins[node_type]++;
        m->node_wins[node_type] += 1.0;
    }
}

static void bandit_dump_stats(const prism_mutator_t *m) {
    if (m->bandit_mode == PM_BANDIT_OFF || m->bandit_stats_path == NULL || m->bandit_stats_path[0] == '\0') {
        return;
    }
    FILE *fp = (strcmp(m->bandit_stats_path, "stderr") == 0) ? stderr : fopen(m->bandit_stats_path, "w");
    if (fp == NULL) {
        return;
    }
    fprintf(fp, "arm,pulls,wins,win_rate,weight\n");
    for (unsigned i = 0; i < PM_BANDIT_ARMS; i++) {
        double rate = m->bandit_raw_pulls[i] > 0
                          ? (double) m->bandit_raw_wins[i] / (double) m->bandit_raw_pulls[i]
                          : 0.0;
        fprintf(
            fp,
            "%s,%llu,%llu,%.6f,%.4f\n",
            BANDIT_ARM_NAMES[i],
            (unsigned long long) m->bandit_raw_pulls[i],
            (unsigned long long) m->bandit_raw_wins[i],
            rate,
            m->bandit_weights[i]
        );
    }
    fprintf(fp, "\nnode_type,pulls,wins,win_rate\n");
    /* Emit top 12 AST node types by wins */
    bool emitted[PM_BANDIT_NODE_TYPES] = { false };
    for (int rank = 0; rank < 12; rank++) {
        int best = -1;
        for (unsigned i = 0; i < PM_BANDIT_NODE_TYPES; i++) {
            if (emitted[i] || m->node_raw_wins[i] == 0) {
                continue;
            }
            if (best < 0 || m->node_raw_wins[i] > m->node_raw_wins[best]) {
                best = (int) i;
            }
        }
        if (best < 0) {
            break;
        }
        emitted[best] = true;
        double rate = m->node_raw_pulls[best] > 0
                          ? (double) m->node_raw_wins[best] / (double) m->node_raw_pulls[best]
                          : 0.0;
        fprintf(
            fp,
            "node_%d,%llu,%llu,%.6f\n",
            best,
            (unsigned long long) m->node_raw_pulls[best],
            (unsigned long long) m->node_raw_wins[best],
            rate
        );
    }
    if (fp != stderr) {
        fclose(fp);
    }
}

const char *afl_custom_describe(void *data, size_t max_description_len) {
    prism_mutator_t *m = (prism_mutator_t *) data;
    if (m == NULL || max_description_len == 0) {
        return "";
    }
    if (m->last_arm < PM_BANDIT_ARMS) {
        if (m->last_has_node_type) {
            snprintf(
                m->desc_buf,
                sizeof(m->desc_buf),
                "pm_a%u_n%u_i%u",
                m->last_arm,
                m->last_node_type,
                m->last_node_idx
            );
        } else {
            snprintf(m->desc_buf, sizeof(m->desc_buf), "pm_a%u", m->last_arm);
        }
    } else {
        snprintf(m->desc_buf, sizeof(m->desc_buf), "pm");
    }
    if (max_description_len < sizeof(m->desc_buf)) {
        m->desc_buf[max_description_len] = '\0';
    }
    return m->desc_buf;
}

uint8_t afl_custom_queue_get(void *data, const uint8_t *filename) {
    prism_mutator_t *m = (prism_mutator_t *) data;
    if (m == NULL) {
        return 1;
    }
    m->focus_valid = false;
    if (filename != NULL) {
        const char *tag = strstr((const char *) filename, "pm_a");
        if (tag != NULL) {
            unsigned arm = 0, ntype = 0, nidx = 0;
            if (sscanf(tag, "pm_a%u_n%u_i%u", &arm, &ntype, &nidx) == 3 &&
                ntype < PM_BANDIT_NODE_TYPES && nidx < PM_MUT_MAX_NODES) {
                m->focus_node_type = ntype;
                m->focus_node_idx = nidx;
                m->focus_valid = true;
            }
        }
    }
    return 1;
}

uint8_t afl_custom_queue_new_entry(
    void *data,
    const uint8_t *filename_new_queue,
    const uint8_t *filename_orig_queue
) {
    prism_mutator_t *m = (prism_mutator_t *) data;
    if (m == NULL || m->bandit_mode == PM_BANDIT_OFF || !m->last_valid ||
        filename_new_queue == NULL || filename_orig_queue == NULL) {
        return 0;
    }
    FILE *fp = fopen((const char *) filename_new_queue, "rb");
    if (fp == NULL) {
        return 0;
    }
    uint8_t tmp[4096];
    uint64_t h = 14695981039346656037ULL;
    size_t total = 0;
    size_t n;
    while ((n = fread(tmp, 1, sizeof(tmp), fp)) > 0) {
        for (size_t i = 0; i < n; i++) {
            h ^= (uint64_t) tmp[i];
            h *= 1099511628211ULL;
        }
        total += n;
        if (total > m->last_out_len) {
            break;
        }
    }
    fclose(fp);
    if (total == m->last_out_len && h == m->last_out_hash) {
        bandit_reward(m, m->last_arm, m->last_node_type, m->last_has_node_type);
        m->last_valid = false;
    }
    return 0;
}

void pm_mut_get_last_meta(void *data, pm_meta_t *out) {
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    prism_mutator_t *m = (prism_mutator_t *) data;
    if (m == NULL || !m->last_valid) {
        return;
    }
    out->valid = 1;
    out->has_node_type = m->last_has_node_type ? 1 : 0;
    out->arm = (uint8_t) (m->last_arm < PM_BANDIT_ARMS ? m->last_arm : 0);
    out->node_type = (uint16_t) m->last_node_type;
    out->node_idx = (uint32_t) m->last_node_idx;
}

void pm_mut_set_focus(void *data, const pm_meta_t *in) {
    prism_mutator_t *m = (prism_mutator_t *) data;
    if (m == NULL) {
        return;
    }
    m->focus_valid = false;
    if (in != NULL && in->valid && in->has_node_type &&
        in->node_type < PM_BANDIT_NODE_TYPES && in->node_idx < PM_MUT_MAX_NODES) {
        m->focus_node_type = in->node_type;
        m->focus_node_idx = in->node_idx;
        m->focus_valid = true;
    }
}

void pm_mut_reward(void *data, const pm_meta_t *in) {
    prism_mutator_t *m = (prism_mutator_t *) data;
    if (m == NULL || m->bandit_mode == PM_BANDIT_OFF || in == NULL || !in->valid) {
        return;
    }
    if (in->arm < PM_BANDIT_ARMS) {
        bandit_reward(m, in->arm, in->node_type, in->has_node_type != 0);
    }
}

void afl_custom_deinit(void *data) {
    prism_mutator_t *m = (prism_mutator_t *) data;
    if (m == NULL) {
        return;
    }
    bandit_dump_stats(m);
    free(m->cache_src);
    free(m->out_buf);
    free(m);
}

static bool get_or_index_a(prism_mutator_t *m, const uint8_t *src, size_t src_len) {
    uint64_t h = fnv1a_64(src, src_len);
    if (m->cache_valid && m->cache_len == src_len && m->cache_hash == h &&
        (src_len == 0 || memcmp(m->cache_src, src, src_len) == 0)) {
        m->cache_idx.src = src;
        return m->cache_has_nodes;
    }

    m->cache_has_nodes = index_ruby_source(src, src_len, &m->cache_idx);
    m->cache_valid = false;
    if (src_len <= PM_MUT_MAX_PARSE_LEN) {
        if (src_len > m->cache_cap) {
            size_t next = src_len < 1024 ? 1024 : src_len;
            uint8_t *p = (uint8_t *) realloc(m->cache_src, next);
            if (p != NULL) {
                m->cache_src = p;
                m->cache_cap = next;
            }
        }
        if (src_len == 0 || (m->cache_src != NULL && src_len <= m->cache_cap)) {
            if (src_len > 0) {
                memcpy(m->cache_src, src, src_len);
            }
            m->cache_len = src_len;
            m->cache_hash = h;
            m->cache_valid = true;
        }
    }
    return m->cache_has_nodes;
}

size_t afl_custom_fuzz(
    void *data,
    uint8_t *buf,
    size_t buf_size,
    uint8_t **out_buf,
    uint8_t *add_buf,
    size_t add_buf_size,
    size_t max_size
) {
    prism_mutator_t *m = (prism_mutator_t *) data;
    if (m == NULL || buf == NULL || max_size == 0) {
        *out_buf = buf;
        return buf_size;
    }

    size_t cap = max_size;
    if (!ensure_out_cap(m, cap)) {
        *out_buf = buf;
        return buf_size;
    }

    size_t hdr_len = m->header_bytes;
    if (buf_size <= hdr_len || cap <= hdr_len) {
        size_t copy_len = buf_size < cap ? buf_size : cap;
        memcpy(m->out_buf, buf, copy_len);
        *out_buf = m->out_buf;
        return copy_len;
    }

    const uint8_t *src = buf + hdr_len;
    size_t src_len = buf_size - hdr_len;

    if (!get_or_index_a(m, src, src_len)) {
        size_t copy_len = buf_size < cap ? buf_size : cap;
        memcpy(m->out_buf, buf, copy_len);
        maybe_mutate_header(m, m->out_buf, copy_len < hdr_len ? copy_len : hdr_len);
        *out_buf = m->out_buf;
        return copy_len;
    }
    const ast_index_t *idx_a = &m->cache_idx;

    ast_index_t idx_b;
    bool has_b = false;
    const uint8_t *src_b = NULL;
    if (add_buf != NULL && add_buf_size > hdr_len) {
        src_b = add_buf + hdr_len;
        has_b = index_ruby_source(src_b, add_buf_size - hdr_len, &idx_b);
    }

    memcpy(m->out_buf, buf, hdr_len);
    maybe_mutate_header(m, m->out_buf, hdr_len);

    unsigned max_attempts = (m->validate_parse_retries > 0) ? (m->validate_parse_retries + 1u) : 3u;
    size_t written = 0;
    bool accepted = false;
    unsigned chosen_arm = PM_BANDIT_ARMS;
    unsigned chosen_node_type = PM_BANDIT_NODE_TYPES;
    unsigned chosen_node_idx = 0;

    uint32_t eligible_mask = (1u << 1) | (1u << 2) | (1u << 4) | (1u << 5) | (1u << 6) | (1u << 9);
    if (idx_a->error_span_count > 0) {
        eligible_mask |= (1u << 0);
    }
    if (has_b) {
        eligible_mask |= (1u << 3);
    }
    if (idx_a->node_count >= 2) {
        eligible_mask |= (1u << 7);
    }
    if (idx_a->token_count > 0 || idx_a->delim_pair_count > 0) {
        eligible_mask |= (1u << 8);
    }

    for (unsigned attempt = 0; attempt < max_attempts; attempt++) {
        out_writer_t w = {
            .buf = m->out_buf + hdr_len,
            .len = 0,
            .cap = cap - hdr_len,
            .overflow = false
        };
        written = 0;
        chosen_arm = PM_BANDIT_ARMS;
        chosen_node_type = PM_BANDIT_NODE_TYPES;
        chosen_node_idx = 0;

        /* On later retries after an overflow/parse failure, bias toward non-growing
         * surgical ops (token flip, delimiter toggle, AST shrink) so inputs near
         * max_size still produce valid mutations. */
        if (attempt >= 2 && (idx_a->token_count > 0 || idx_a->delim_pair_count > 0 || idx_a->shrink_count > 0)) {
            size_t r = rng_below(m, 3);
            if (r == 0 && idx_a->token_count > 0) {
                mut_tok_t tok = idx_a->tokens[rng_below(m, idx_a->token_count)];
                written = pm_mut_emit_tok_flip(m, &w, src, src_len, tok);
                chosen_arm = 8u;
            } else if (r == 1 && idx_a->shrink_count > 0) {
                written = pm_mut_emit_ast_shrink(m, &w, src, src_len, idx_a);
                chosen_arm = 9u;
            } else if (idx_a->delim_pair_count > 0) {
                mut_delim_pair_t dp = idx_a->delim_pairs[rng_below(m, idx_a->delim_pair_count)];
                written = pm_mut_emit_delim_pair_toggle(&w, src, src_len, dp);
                chosen_arm = 8u;
            } else if (idx_a->token_count > 0) {
                mut_tok_t tok = idx_a->tokens[rng_below(m, idx_a->token_count)];
                written = pm_mut_emit_tok_flip(m, &w, src, src_len, tok);
                chosen_arm = 8u;
            }
        } else {
            unsigned arm;
            if (m->bandit_mode != PM_BANDIT_OFF) {
                arm = bandit_select_arm(m, eligible_mask);
            } else {
                size_t op = rng_below(m, 100);
                size_t prof_roll = rng_below(m, 100);
                bool run_torture = (m->profile == PM_PROFILE_TORTURE && prof_roll < 60) ||
                                   (m->profile == PM_PROFILE_SEMANTIC && prof_roll < 15) ||
                                   (m->profile == PM_PROFILE_HYBRID && prof_roll < 10);
                bool run_semantic = !run_torture && (
                                        (m->profile == PM_PROFILE_TORTURE && prof_roll < 80) ||
                                        (m->profile == PM_PROFILE_SEMANTIC && prof_roll < 65) ||
                                        (m->profile == PM_PROFILE_HYBRID && prof_roll < 32)
                                    );
                if (idx_a->error_span_count > 0 && (m->repair_errors ? rng_below(m, 10) < 6 : rng_below(m, 16) == 0)) {
                    arm = 0u;
                } else if (run_torture) {
                    arm = 1u;
                } else if (run_semantic) {
                    arm = 2u;
                } else if (op < 24 && has_b) {
                    arm = 3u;
                } else if (op < 52) {
                    arm = 4u;
                } else if (op < 62) {
                    arm = 5u;
                } else if (op < 68) {
                    arm = 6u;
                } else if (op < 75 && idx_a->node_count >= 2) {
                    arm = 7u;
                } else if (op < 85 && (idx_a->token_count > 0 || idx_a->delim_pair_count > 0)) {
                    arm = 8u;
                } else {
                    arm = 9u;
                }
            }
            chosen_arm = arm;

            switch (arm) {
            case 0u:
                written = pm_mut_emit_strip_errors(m, &w, src, src_len, idx_a);
                break;
            case 1u:
                written = pm_mut_emit_torture(
                    m, &w, src, src_len, idx_a, has_b ? &idx_b : NULL, has_b ? src_b : NULL
                );
                break;
            case 2u:
                if (m->rbs_mode && rng_below(m, 10) < 3) {
                    written = pm_mut_emit_rbs_mutation(m, &w, src, src_len, idx_a);
                }
                if ((written == 0 || w.overflow) && has_b && rng_below(m, 5) == 0) {
                    w.len = 0;
                    w.overflow = false;
                    written = pm_mut_emit_typed_crossover(m, &w, src, src_len, idx_a, &idx_b, src_b);
                }
                if (written == 0 || w.overflow) {
                    w.len = 0;
                    w.overflow = false;
                    written = pm_mut_emit_runtime_mutation(
                        m, &w, src, src_len, idx_a, has_b ? &idx_b : NULL, has_b ? src_b : NULL
                    );
                }
                break;
            case 3u:
                if (m->profile != PM_PROFILE_SYNTAX && rng_below(m, 2) == 0) {
                    written = pm_mut_emit_typed_crossover(m, &w, src, src_len, idx_a, &idx_b, src_b);
                }
                if (written == 0 || w.overflow) {
                    w.len = 0;
                    w.overflow = false;
                    mut_span_t x = pick_target_node(m, idx_a, &chosen_node_type, &chosen_node_idx);
                    mut_span_t y = idx_b.nodes[rng_below(m, idx_b.node_count)];
                    bool parens = rng_below(m, 5) < 2;
                    written = pm_mut_emit_replace(&w, src, src_len, x.start, x.length, src_b + y.start, y.length, parens);
                }
                break;
            case 4u: {
                mut_span_t x = pick_target_node(m, idx_a, &chosen_node_type, &chosen_node_idx);
                const uint8_t *y_ptr;
                size_t y_len;
                if (has_b && rng_below(m, 2) == 0) {
                    mut_span_t y = idx_b.nodes[rng_below(m, idx_b.node_count)];
                    y_ptr = src_b + y.start;
                    y_len = y.length;
                } else {
                    mut_span_t y = idx_a->nodes[rng_below(m, idx_a->node_count)];
                    y_ptr = src + y.start;
                    y_len = y.length;
                }
                written = pm_mut_emit_wrapper(m, &w, src, src_len, x, y_ptr, y_len);
                break;
            }
            case 5u: {
                mut_span_t x = pick_target_node(m, idx_a, &chosen_node_type, &chosen_node_idx);
                const uint8_t *y_ptr;
                size_t y_len;
                if (has_b && rng_below(m, 2) == 0) {
                    mut_span_t y = idx_b.nodes[rng_below(m, idx_b.node_count)];
                    y_ptr = src_b + y.start;
                    y_len = y.length;
                } else {
                    mut_span_t y = idx_a->nodes[rng_below(m, idx_a->node_count)];
                    y_ptr = src + y.start;
                    y_len = y.length;
                }
                written = pm_mut_emit_heredoc_inject(m, &w, src, src_len, x, y_ptr, y_len);
                break;
            }
            case 6u:
                if (m->rbs_mode && rng_below(m, 2) == 0) {
                    written = pm_mut_emit_rbs_mutation(m, &w, src, src_len, idx_a);
                }
                if (written == 0 || w.overflow) {
                    w.len = 0;
                    w.overflow = false;
                    written = pm_mut_emit_magic_or_end(m, &w, src, src_len);
                }
                break;
            case 7u: {
                mut_span_t a = pick_target_node(m, idx_a, &chosen_node_type, &chosen_node_idx);
                mut_span_t b = idx_a->nodes[rng_below(m, idx_a->node_count)];
                if (rng_below(m, 2) == 0) {
                    written = pm_mut_emit_swap(&w, src, src_len, a, b);
                }
                if (written == 0 || w.overflow) {
                    w.len = 0;
                    w.overflow = false;
                    bool parens = rng_below(m, 3) == 0;
                    written = pm_mut_emit_replace(&w, src, src_len, a.start, a.length, src + b.start, b.length, parens);
                }
                break;
            }
            case 8u:
                if (idx_a->delim_pair_count > 0 && (idx_a->token_count == 0 || rng_below(m, 2) == 0)) {
                    mut_delim_pair_t dp = idx_a->delim_pairs[rng_below(m, idx_a->delim_pair_count)];
                    written = pm_mut_emit_delim_pair_toggle(&w, src, src_len, dp);
                } else {
                    mut_tok_t tok = idx_a->tokens[rng_below(m, idx_a->token_count)];
                    written = pm_mut_emit_tok_flip(m, &w, src, src_len, tok);
                }
                break;
            default:
                if (rng_below(m, 10) < 6) {
                    if (idx_a->ident_span_count > 0 && rng_below(m, 3) == 0) {
                        written = pm_mut_emit_std_ident(m, &w, src, src_len, idx_a);
                    }
                    if (written == 0 || w.overflow) {
                        w.len = 0;
                        w.overflow = false;
                        written = pm_mut_emit_ast_shrink(m, &w, src, src_len, idx_a);
                    }
                } else {
                    mut_span_t x = pick_target_node(m, idx_a, &chosen_node_type, &chosen_node_idx);
                    if (rng_below(m, 2) == 0) {
                        static const char *const atoms[] = {
                            "nil", "0", "true", "false", "yield", "super", "redo", "retry",
                            "break", "next", "return", "self", "__FILE__", "()"
                        };
                        const char *atom = atoms[rng_below(m, sizeof(atoms) / sizeof(atoms[0]))];
                        written = pm_mut_emit_replace(&w, src, src_len, x.start, x.length, (const uint8_t *) atom, strlen(atom), false);
                    } else {
                        const uint8_t *ins_ptr = src + x.start;
                        size_t ins_len = x.length;
                        if (has_b) {
                            mut_span_t y = idx_b.nodes[rng_below(m, idx_b.node_count)];
                            ins_ptr = src_b + y.start;
                            ins_len = y.length;
                        }
                        ow_put(&w, src, x.start);
                        ow_put(&w, ins_ptr, ins_len);
                        ow_puts(&w, "\n");
                        ow_put(&w, src + x.start, src_len - x.start);
                        written = w.len;
                    }
                }
                break;
            }
        }

        if (written == 0 || w.overflow) {
            continue;
        }
        if (m->validate_parse_retries > 0 && !ruby_source_parses_cleanly(w.buf, written)) {
            continue;
        }
        accepted = true;
        break;
    }

    if (!accepted) {
        size_t copy_len = src_len < (cap - hdr_len) ? src_len : (cap - hdr_len);
        memcpy(m->out_buf + hdr_len, src, copy_len);
        written = copy_len;
        m->last_arm = PM_BANDIT_ARMS;
        m->last_has_node_type = false;
        m->last_valid = false;
    } else if (chosen_arm < PM_BANDIT_ARMS) {
        size_t total_len = hdr_len + written;
        m->last_arm = chosen_arm;
        m->last_node_type = chosen_node_type;
        m->last_node_idx = chosen_node_idx;
        m->last_has_node_type = chosen_node_type < PM_BANDIT_NODE_TYPES;
        if (m->bandit_mode != PM_BANDIT_OFF) {
            bandit_record_pull(m, chosen_arm, chosen_node_type);
            m->last_out_len = total_len;
            m->last_out_hash = fnv1a_64(m->out_buf, total_len);
            m->last_valid = true;
        }
    }

    *out_buf = m->out_buf;
    return hdr_len + written;
}

#ifdef PRISM_MUTATOR_LIBFUZZER
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) {
        return 0;
    }

    uint32_t seed = ((uint32_t) data[0]) | ((uint32_t) data[1] << 8);
    size_t hdr_bytes = data[2] % 5u; /* 0..4 */
    size_t max_size = (size_t) data[3] * 8u; /* 0..2040, exercises small/zero caps */
    const uint8_t *payload = data + 4;
    size_t payload_len = size - 4;

    /* Split payload into buf and add_buf */
    size_t split = payload_len > 0 ? ((size_t) data[0] % (payload_len + 1)) : 0;
    size_t buf_len = split;
    size_t add_len = payload_len - split;

    uint8_t *buf = buf_len > 0 ? (uint8_t *) malloc(buf_len) : NULL;
    uint8_t *add_buf = add_len > 0 ? (uint8_t *) malloc(add_len) : NULL;
    if ((buf_len > 0 && buf == NULL) || (add_len > 0 && add_buf == NULL)) {
        free(buf);
        free(add_buf);
        return 0;
    }
    if (buf_len > 0) memcpy(buf, payload, buf_len);
    if (add_len > 0) memcpy(add_buf, payload + split, add_len);

    char hdr_str[8];
    snprintf(hdr_str, sizeof(hdr_str), "%zu", hdr_bytes);
    setenv("PRISM_MUTATOR_HEADER_BYTES", hdr_str, 1);

    void *m = afl_custom_init(NULL, seed);
    if (m != NULL) {
        /* Run multiple rounds on the same buf to exercise both cache miss & cache hit,
         * with and without add_buf, and with both constrained and generous max_size. */
        size_t caps[3] = { max_size, buf_len + 256u, 16u };
        for (int i = 0; i < 6; i++) {
            uint8_t *out = NULL;
            uint8_t *donor = (i % 3 == 2) ? NULL : add_buf;
            size_t donor_len = (i % 3 == 2) ? 0 : add_len;
            size_t cap = caps[i % 3];
            size_t n = afl_custom_fuzz(m, buf, buf_len, &out, donor, donor_len, cap);
            if (cap > 0 && buf != NULL) {
                if (n > cap) {
                    abort();
                }
                volatile uint8_t sink = 0;
                for (size_t j = 0; j < n; j++) {
                    sink ^= out[j];
                }
                (void) sink;
            }
        }
        afl_custom_deinit(m);
    }

    free(buf);
    free(add_buf);
    return 0;
}
#endif

#ifdef PRISM_MUTATOR_STANDALONE_TEST
int main(void) {
    setenv("PRISM_MUTATOR_HEADER_BYTES", "1", 1);
    void *m = afl_custom_init(NULL, 42);
    uint8_t a[] = "\0" "def f(x); a = x + 1; if a; return a; end; end";
    uint8_t b[] = "\0" "while yield; begin; 1 && 2; ensure; next; end; end";
    for (int i = 0; i < 15; i++) {
        uint8_t *out = NULL;
        size_t n = afl_custom_fuzz(m, a, sizeof(a) - 1, &out, b, sizeof(b) - 1, 256);
        printf("[%02d] hdr=0x%02x len=%zu: %.*s\n", i, out[0], n - 1, (int) (n - 1), (const char *) (out + 1));
    }
    afl_custom_deinit(m);
    return 0;
}
#endif
