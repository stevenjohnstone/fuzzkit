/*
 * Shared internal types, helpers, and emitter declarations for
 * libprismmutator (Prism AST source-slice custom mutator).
 */

#ifndef PRISM_MUTATOR_INTERNAL_H
#define PRISM_MUTATOR_INTERNAL_H

#include <prism.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define PM_MUT_MAX_PARSE_LEN 16384u
#define PM_MUT_MAX_NODES       256u
#define PM_MUT_MAX_TOKENS      64u
#define PM_MUT_MAX_SHRINKS     64u
#define PM_MUT_MAX_ERROR_SPANS 32u
#define PM_MUT_MAX_RBS_SITES   32u
#define PM_MUT_MAX_DEPTH       128u
#define PM_MUT_INIT_CAP      32768u

typedef enum {
    SEM_OTHER = 0,
    SEM_VALUE = 1,
    SEM_ARRAY = 2,
    SEM_STRING = 3,
    SEM_INT = 4,
    SEM_FLOAT = 5,
    SEM_HASH = 6,
    SEM_RANGE = 7,
    SEM_CLASS_DEF = 8,
    SEM_METHOD_DEF = 9
} sem_kind_t;

typedef struct {
    uint32_t start;
    uint32_t length;
    pm_node_type_t type;
    sem_kind_t sem_kind;
    int16_t parent_idx;
} mut_span_t;

typedef struct {
    uint32_t insert_pos;
    bool is_class_like;
} mut_body_site_t;

typedef enum {
    PM_PROFILE_SYNTAX = 0,
    PM_PROFILE_HYBRID = 1,
    PM_PROFILE_SEMANTIC = 2,
    PM_PROFILE_TORTURE = 3
} mut_profile_t;

typedef enum {
    TOK_IF_UNLESS = 0,
    TOK_WHILE_UNTIL = 1,
    TOK_AND_OR = 2,
    TOK_DOT2_DOT3 = 3,
    TOK_CALL_OP = 4,
    TOK_HEREDOC_OPEN = 5,
    TOK_ASSIGN_OP = 6,
    TOK_REGEXP_FLAGS = 7,
    TOK_PERCENT_OPEN = 8,
    TOK_MATCH_OP = 9,
    TOK_HASH_PATTERN_CLOSE = 10,
    TOK_HASH_PATTERN_REST = 11,
    TOK_PATTERN_VAL = 12,
    TOK_PATTERN_KEY = 13,
    TOK_HASH_TO_PATTERN = 14,
    TOK_PATTERN_TO_HASH = 15,
    TOK_CLASS_ADD_SUPER = 16,
    TOK_CLASS_STRIP_SUPER = 17,
    TOK_CLASS_MODULE_FLIP = 18,
    TOK_SCLASS_FLIP = 19,
    TOK_VAR_SIGIL = 20,
    TOK_REGEXP_BODY = 21
} tok_kind_t;

typedef struct {
    uint32_t start;
    uint32_t length;
    tok_kind_t kind;
} mut_tok_t;

typedef struct {
    uint32_t open_start;
    uint32_t open_len;
    uint32_t close_start;
    uint32_t close_len;
    const char *open_repl;
    const char *close_repl;
} mut_delim_pair_t;

typedef struct {
    uint32_t start;
    uint32_t length;
    const char *repl;
    uint32_t repl_len;
} mut_shrink_t;

typedef enum {
    RBS_SITE_DEF = 0,
    RBS_SITE_CLASS = 1,
    RBS_SITE_IVAR_WRITE = 2,
    RBS_SITE_COMMENT = 3
} rbs_site_kind_t;

typedef struct {
    uint32_t start;
    uint32_t length;
    rbs_site_kind_t kind;
    uint8_t req_params;
    uint8_t opt_params;
    uint8_t post_params;
    bool has_rest;
    bool has_kw;
} mut_rbs_site_t;

typedef struct {
    const uint8_t *src;
    size_t src_len;
    mut_span_t nodes[PM_MUT_MAX_NODES];
    size_t node_count;
    mut_tok_t tokens[PM_MUT_MAX_TOKENS];
    size_t token_count;
    mut_delim_pair_t delim_pairs[PM_MUT_MAX_TOKENS];
    size_t delim_pair_count;
    mut_shrink_t shrinks[PM_MUT_MAX_SHRINKS];
    size_t shrink_count;
    mut_span_t error_spans[PM_MUT_MAX_ERROR_SPANS];
    size_t error_span_count;
    mut_span_t ident_spans[PM_MUT_MAX_TOKENS];
    size_t ident_span_count;
    mut_body_site_t body_sites[PM_MUT_MAX_TOKENS];
    size_t body_site_count;
    mut_rbs_site_t rbs_sites[PM_MUT_MAX_RBS_SITES];
    size_t rbs_site_count;
    unsigned depth;
} ast_index_t;

typedef struct {
    uint8_t byte_idx;
    uint8_t bit_mask;
} header_bit_t;

typedef enum {
    PM_BANDIT_OFF = 0,
    PM_BANDIT_UCB1 = 1,
    PM_BANDIT_THOMPSON = 2,
    PM_BANDIT_EXP3 = 3
} mut_bandit_mode_t;

typedef enum {
    PM_FOCUS_TREE = 0,
    PM_FOCUS_FLAT = 1,
    PM_FOCUS_OFF = 2
} mut_focus_mode_t;

#define PM_BANDIT_ARMS 10u
#define PM_BANDIT_NODE_TYPES 256u

#define PM_GADGET_TIME       (1u << 0)
#define PM_GADGET_IOBUFFER   (1u << 1)
#define PM_GADGET_OBJSPACE   (1u << 2)
#define PM_GADGET_TRANSCODE  (1u << 3)
#define PM_GADGET_RACTOR     (1u << 4)
#define PM_GADGET_STRSCAN    (1u << 5)
#define PM_GADGET_ZLIB       (1u << 6)
#define PM_GADGET_ALL        0x7fu

typedef struct {
    uint64_t rng;
    size_t header_bytes;
    header_bit_t header_bits[16 * 8];
    size_t header_bit_count;
    bool repair_errors;
    bool rbs_mode;
    uint32_t gadget_mask;
    unsigned validate_parse_retries;
    mut_profile_t profile;
    mut_bandit_mode_t bandit_mode;
    mut_focus_mode_t focus_mode;
    const char *bandit_stats_path;
    double bandit_pulls[PM_BANDIT_ARMS];
    double bandit_wins[PM_BANDIT_ARMS];
    double bandit_weights[PM_BANDIT_ARMS];
    double bandit_last_prob[PM_BANDIT_ARMS];
    uint64_t bandit_raw_pulls[PM_BANDIT_ARMS];
    uint64_t bandit_raw_wins[PM_BANDIT_ARMS];
    uint64_t bandit_total_pulls;
    double node_pulls[PM_BANDIT_NODE_TYPES];
    double node_wins[PM_BANDIT_NODE_TYPES];
    uint64_t node_raw_pulls[PM_BANDIT_NODE_TYPES];
    uint64_t node_raw_wins[PM_BANDIT_NODE_TYPES];
    uint64_t node_total_pulls;
    unsigned last_arm;
    unsigned last_node_type;
    unsigned last_node_idx;
    bool last_has_node_type;
    unsigned focus_node_idx;
    unsigned focus_node_type;
    bool focus_valid;
    char desc_buf[32];
    size_t last_out_len;
    uint64_t last_out_hash;
    bool last_valid;
    uint8_t *out_buf;
    size_t out_cap;
    uint8_t *cache_src;
    size_t cache_len;
    size_t cache_cap;
    uint64_t cache_hash;
    bool cache_valid;
    bool cache_has_nodes;
    ast_index_t cache_idx;
} prism_mutator_t;

typedef struct {
    uint8_t *buf;
    size_t len;
    size_t cap;
    bool overflow;
} out_writer_t;

static inline uint64_t rng_next(prism_mutator_t *m) {
    uint64_t x = m->rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    m->rng = x;
    return x * 2685821657736338717ULL;
}

static inline size_t rng_below(prism_mutator_t *m, size_t n) {
    return n <= 1 ? 0 : (size_t) (rng_next(m) % n);
}

static inline void ow_put(out_writer_t *w, const void *src, size_t n) {
    if (n == 0) {
        return;
    }
    if (w->len >= w->cap) {
        w->overflow = true;
        return;
    }
    size_t avail = w->cap - w->len;
    if (n > avail) {
        w->overflow = true;
        n = avail;
    }
    memcpy(w->buf + w->len, src, n);
    w->len += n;
}

static inline void ow_puts(out_writer_t *w, const char *s) {
    ow_put(w, s, strlen(s));
}

static inline void ow_put_single_quoted(out_writer_t *w, const uint8_t *src, size_t len) {
    ow_puts(w, "'");
    for (size_t i = 0; i < len && w->len < w->cap; i++) {
        uint8_t c = src[i];
        if (c == '\'' || c == '\\') {
            ow_puts(w, "\\");
        }
        ow_put(w, &c, 1);
    }
    ow_puts(w, "'");
}

/* Syntax / parser / compiler mutation emitters (syntax.c) */
size_t pm_mut_emit_replace(
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    uint32_t rep_start,
    uint32_t rep_len,
    const uint8_t *repl,
    size_t repl_len,
    bool wrap_parens
);

size_t pm_mut_emit_swap(
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    mut_span_t a,
    mut_span_t b
);

size_t pm_mut_emit_heredoc_inject(
    prism_mutator_t *m,
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    mut_span_t x,
    const uint8_t *y_ptr,
    size_t y_len
);

size_t pm_mut_emit_magic_or_end(
    prism_mutator_t *m,
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len
);

size_t pm_mut_emit_wrapper(
    prism_mutator_t *m,
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    mut_span_t x,
    const uint8_t *y_ptr,
    size_t y_len
);

size_t pm_mut_emit_tok_flip(
    prism_mutator_t *m,
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    mut_tok_t tok
);

size_t pm_mut_emit_delim_pair_toggle(
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    mut_delim_pair_t dp
);

size_t pm_mut_emit_strip_errors(
    prism_mutator_t *m,
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    const ast_index_t *idx
);

size_t pm_mut_emit_std_ident(
    prism_mutator_t *m,
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    const ast_index_t *idx
);

size_t pm_mut_emit_ast_shrink(
    prism_mutator_t *m,
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    const ast_index_t *idx
);

static inline bool pm_mut_is_typed_literal(sem_kind_t k) {
    return k >= SEM_ARRAY && k <= SEM_RANGE;
}

static inline bool pm_mut_is_value_kind(sem_kind_t k) {
    return k >= SEM_VALUE && k <= SEM_RANGE;
}

/* Semantic / runtime / stdlib mutation emitters (semantic.c) */
mut_span_t pm_mut_pick_value_node(prism_mutator_t *m, const ast_index_t *idx);

size_t pm_mut_emit_runtime_mutation(
    prism_mutator_t *m,
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    const ast_index_t *idx_a,
    const ast_index_t *idx_b,
    const uint8_t *src_b
);

size_t pm_mut_emit_typed_crossover(
    prism_mutator_t *m,
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    const ast_index_t *idx_a,
    const ast_index_t *idx_b,
    const uint8_t *src_b
);

size_t pm_mut_emit_rbs_mutation(
    prism_mutator_t *m,
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    const ast_index_t *idx
);

/* Adversarial VM / JIT / GC torture emitters (torture.c) */
size_t pm_mut_emit_torture(
    prism_mutator_t *m,
    out_writer_t *w,
    const uint8_t *src,
    size_t src_len,
    const ast_index_t *idx_a,
    const ast_index_t *idx_b,
    const uint8_t *src_b
);

/* Structured metadata ABI for non-filename-based engines (e.g. LibAFL) */
typedef struct {
    uint8_t  valid;
    uint8_t  has_node_type;
    uint8_t  arm;
    uint8_t  _pad;
    uint16_t node_type;
    uint16_t _pad2;
    uint32_t node_idx;
} pm_meta_t;

void pm_mut_get_last_meta(void *data, pm_meta_t *out);
void pm_mut_set_focus(void *data, const pm_meta_t *in);
void pm_mut_reward(void *data, const pm_meta_t *in);

#endif /* PRISM_MUTATOR_INTERNAL_H */
