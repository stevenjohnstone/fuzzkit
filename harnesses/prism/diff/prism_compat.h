#ifndef PRISM_DIFF_PRISM_COMPAT_H
#define PRISM_DIFF_PRISM_COMPAT_H

#include <prism.h>
#if defined(__has_include)
#  if __has_include("prism_fuzz_compat.h")
#    include "prism_fuzz_compat.h"
#  endif
#endif

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#ifdef PRISM_FUZZ_LEGACY_VISIT_BOOL
typedef bool diff_pm_visit_result_t;
#define DIFF_PM_VISIT_DESCEND true
#define DIFF_PM_VISIT_SKIP false
#else
typedef pm_visit_result_t diff_pm_visit_result_t;
#define DIFF_PM_VISIT_DESCEND PM_VISIT_DESCEND
#define DIFF_PM_VISIT_SKIP PM_VISIT_SKIP
#endif

static inline const uint8_t *diff_pm_parser_start(const pm_parser_t *parser) {
#ifdef PRISM_FUZZ_LEGACY_PARSER_SOURCE
    return parser->start;
#else
    return pm_parser_start(parser);
#endif
}

static inline const uint8_t *diff_pm_parser_end(const pm_parser_t *parser) {
#ifdef PRISM_FUZZ_LEGACY_PARSER_SOURCE
    return parser->end;
#else
    return pm_parser_end(parser);
#endif
}

static inline uint32_t diff_pm_loc_start(const pm_parser_t *parser, pm_location_t loc) {
#ifdef PRISM_FUZZ_POINTER_LOCATIONS
    const uint8_t *src = diff_pm_parser_start(parser);
    if (loc.start == NULL || src == NULL || (uintptr_t) loc.start < (uintptr_t) src) {
        return 0;
    }
    uintptr_t off = (uintptr_t) loc.start - (uintptr_t) src;
    return off <= UINT32_MAX ? (uint32_t) off : UINT32_MAX;
#else
    (void) parser;
    return loc.start;
#endif
}

static inline uint32_t diff_pm_loc_length(const pm_parser_t *parser, pm_location_t loc) {
#ifdef PRISM_FUZZ_POINTER_LOCATIONS
    (void) parser;
    if (loc.start == NULL || loc.end == NULL || (uintptr_t) loc.end < (uintptr_t) loc.start) {
        return 0;
    }
    uintptr_t len = (uintptr_t) loc.end - (uintptr_t) loc.start;
    return len <= UINT32_MAX ? (uint32_t) len : UINT32_MAX;
#else
    (void) parser;
    return loc.length;
#endif
}

static inline const char *diff_pm_parser_encoding_name(const pm_parser_t *parser) {
#ifdef PRISM_FUZZ_LEGACY_PARSER_ENCODING
    return (parser->encoding != NULL) ? parser->encoding->name : NULL;
#else
    return pm_parser_encoding_name(parser);
#endif
}

static inline const pm_location_t *diff_pm_parser_data_loc(const pm_parser_t *parser) {
#ifdef PRISM_FUZZ_LEGACY_PARSER_DATA_LOC
    return &parser->data_loc;
#else
    return pm_parser_data_loc(parser);
#endif
}

static inline const pm_constant_t *diff_pm_parser_constant(const pm_parser_t *parser, pm_constant_id_t id) {
#ifdef PRISM_FUZZ_LEGACY_PARSER_CONSTANTS
    return pm_constant_pool_id_to_constant(&parser->constant_pool, id);
#else
    return pm_parser_constant(parser, id);
#endif
}

static inline const uint8_t *diff_pm_constant_start(const pm_constant_t *c) {
#ifdef PRISM_FUZZ_LEGACY_CONSTANT_FIELDS
    return c->start;
#else
    return pm_constant_start(c);
#endif
}

static inline size_t diff_pm_constant_length(const pm_constant_t *c) {
#ifdef PRISM_FUZZ_LEGACY_CONSTANT_FIELDS
    return c->length;
#else
    return pm_constant_length(c);
#endif
}

static inline const uint32_t *diff_pm_integer_words(const pm_integer_t *iv, uint32_t *nwords_out) {
#ifdef PRISM_FUZZ_NO_INTEGER_WORDS
    if (iv->length == 0) {
        if (iv->value == 0) {
            *nwords_out = 0;
            return NULL;
        }
        *nwords_out = 1;
        return &iv->value;
    }
    *nwords_out = (uint32_t) iv->length;
    return iv->values;
#else
    return pm_integer_words(iv, nwords_out);
#endif
}

static inline pm_location_t diff_pm_diag_location(const pm_diagnostic_t *d) {
#ifdef PRISM_FUZZ_LEGACY_DIAG_FIELDS
    return d->location;
#else
    return pm_diagnostic_location(d);
#endif
}

static inline const char *diff_pm_diag_type(const pm_diagnostic_t *d) {
#ifdef PRISM_FUZZ_NO_DIAGNOSTIC_TYPE
    (void) d;
    return "error";
#else
    return pm_diagnostic_type(d);
#endif
}

static inline const char *diff_pm_node_type_name(pm_node_type_t type) {
#ifdef PRISM_FUZZ_NO_NODE_TYPE_NAME
    (void) type;
    return NULL;
#elif defined(PRISM_FUZZ_NODE_TYPE_TO_STR)
    return pm_node_type_to_str(type);
#else
    return pm_node_type(type);
#endif
}

#ifdef PRISM_FUZZ_EACH_ITERATORS
typedef struct {
    size_t count;
    const pm_diagnostic_t *first;
} diff_pm_err_each_t;

static void diff_pm_err_each_cb(const pm_diagnostic_t *d, void *ctx) {
    diff_pm_err_each_t *st = (diff_pm_err_each_t *) ctx;
    if (st->first == NULL) {
        st->first = d;
    }
    st->count++;
}
#endif

static inline size_t diff_pm_parser_errors_size(const pm_parser_t *parser) {
#ifndef PRISM_FUZZ_LEGACY_PARSER_ERRORS_SIZE
    return pm_parser_errors_size(parser);
#elif defined(PRISM_FUZZ_LIST_ITERATORS)
    return parser->error_list.size;
#elif defined(PRISM_FUZZ_ITER_OBJS)
    size_t n = 0;
    pm_diagnostics_iter_t *it = pm_parser_errors(parser);
    while (pm_diagnostics_iter_next(it) != NULL) {
        n++;
    }
    pm_diagnostics_iter_free(it);
    return n;
#elif defined(PRISM_FUZZ_EACH_ITERATORS)
    diff_pm_err_each_t st = { 0, NULL };
    pm_parser_errors_each(parser, diff_pm_err_each_cb, &st);
    return st.count;
#else
    size_t n = 0;
    for (const pm_diagnostic_t *d = pm_parser_errors_first(parser); d != NULL; d = pm_diagnostic_next(d)) {
        n++;
    }
    return n;
#endif
}

static inline const pm_diagnostic_t *diff_pm_parser_errors_first(const pm_parser_t *parser) {
#ifdef PRISM_FUZZ_LIST_ITERATORS
    return (const pm_diagnostic_t *) parser->error_list.head;
#elif defined(PRISM_FUZZ_ITER_OBJS)
    pm_diagnostics_iter_t *it = pm_parser_errors(parser);
    const pm_diagnostic_t *first = pm_diagnostics_iter_next(it);
    pm_diagnostics_iter_free(it);
    return first;
#elif defined(PRISM_FUZZ_EACH_ITERATORS)
    diff_pm_err_each_t st = { 0, NULL };
    pm_parser_errors_each(parser, diff_pm_err_each_cb, &st);
    return st.first;
#else
    return pm_parser_errors_first(parser);
#endif
}

static inline bool diff_pm_parser_line_offset(const pm_parser_t *parser, uint32_t line_1based, uint32_t *offset_out) {
    if (line_1based < 1) {
        return false;
    }
#ifdef PRISM_FUZZ_PARSER_NEWLINE_LIST
    const pm_newline_list_t *nl = &parser->newline_list;
    if (nl->size == 0) {
        return false;
    }
    size_t idx = (size_t) (line_1based - 1);
    if (idx >= nl->size) idx = nl->size - 1;
    *offset_out = (uint32_t) nl->offsets[idx];
    return true;
#elif defined(PRISM_FUZZ_LEGACY_PARSER_LINE_OFFSETS)
    const pm_line_offset_list_t *lo = &parser->line_offsets;
    if (lo->size == 0) {
        return false;
    }
    size_t idx = (size_t) (line_1based - 1);
    if (idx >= lo->size) idx = lo->size - 1;
    *offset_out = (uint32_t) lo->offsets[idx];
    return true;
#else
    const pm_line_offset_list_t *lo = pm_parser_line_offsets(parser);
    if (lo == NULL || lo->size == 0) {
        return false;
    }
    size_t idx = (size_t) (line_1based - 1);
    if (idx >= lo->size) idx = lo->size - 1;
    *offset_out = (uint32_t) lo->offsets[idx];
    return true;
#endif
}

typedef struct {
#ifdef PRISM_FUZZ_LEGACY_OPTIONS_STRUCT
    pm_options_t options_storage;
#endif
    pm_options_t *options;
#ifdef PRISM_FUZZ_LEGACY_NO_ARENA
    void *arena;
#elif defined(PRISM_FUZZ_LEGACY_ARENA_STRUCT)
    pm_arena_t arena_storage;
    pm_arena_t *arena;
#else
    pm_arena_t *arena;
#endif
#ifdef PRISM_FUZZ_LEGACY_PARSER_INIT
    pm_parser_t parser_storage;
#endif
    pm_parser_t *parser;
    pm_node_t *root;
} diff_pm_session_t;

static inline bool diff_pm_session_parse(diff_pm_session_t *s, const uint8_t *source, size_t size) {
    s->options = NULL;
    s->arena = NULL;
    s->parser = NULL;
    s->root = NULL;

#ifdef PRISM_FUZZ_LEGACY_OPTIONS_STRUCT
    s->options_storage = (pm_options_t) { 0 };
    s->options = &s->options_storage;
#else
    s->options = pm_options_new();
    if (s->options == NULL) {
        return false;
    }
#endif

#ifndef PRISM_FUZZ_NO_VERSION_SET
    if (!pm_options_version_set(s->options, "4.1", 3)) {
        if (!pm_options_version_set(s->options, "4.0", 3)) {
            if (!pm_options_version_set(s->options, "3.4", 3)) {
                (void) pm_options_version_set(s->options, "latest", 6);
            }
        }
    }
#endif

#ifdef PRISM_FUZZ_LEGACY_NO_ARENA
    s->arena = NULL;
#elif defined(PRISM_FUZZ_LEGACY_ARENA_STRUCT)
    s->arena_storage = (pm_arena_t) { 0 };
    s->arena = &s->arena_storage;
#else
    s->arena = pm_arena_new();
    if (s->arena == NULL) {
#  ifndef PRISM_FUZZ_LEGACY_OPTIONS_STRUCT
        pm_options_free(s->options);
#  elif defined(PRISM_FUZZ_OPTIONS_CLEANUP)
        pm_options_cleanup(s->options);
#  else
        pm_options_free(s->options);
#  endif
        s->options = NULL;
        return false;
    }
#endif

#ifdef PRISM_FUZZ_LEGACY_PARSER_INIT
    s->parser = &s->parser_storage;
#  ifdef PRISM_FUZZ_PARSER_INIT_ARENA
    pm_parser_init(s->arena, s->parser, source, size, s->options);
#  else
    pm_parser_init(s->parser, source, size, s->options);
#  endif
#else
    s->parser = pm_parser_new(s->arena, source, size, s->options);
    if (s->parser == NULL) {
#  if !defined(PRISM_FUZZ_LEGACY_NO_ARENA) && !defined(PRISM_FUZZ_LEGACY_ARENA_STRUCT)
        pm_arena_free(s->arena);
#  endif
#  ifndef PRISM_FUZZ_LEGACY_OPTIONS_STRUCT
        pm_options_free(s->options);
#  elif defined(PRISM_FUZZ_OPTIONS_CLEANUP)
        pm_options_cleanup(s->options);
#  else
        pm_options_free(s->options);
#  endif
        s->arena = NULL;
        s->options = NULL;
        return false;
    }
#endif

    s->root = pm_parse(s->parser);
    return true;
}

static inline void diff_pm_session_free(diff_pm_session_t *s) {
#ifdef PRISM_FUZZ_LEGACY_NO_ARENA
    if (s->root != NULL && s->parser != NULL) {
        pm_node_destroy(s->parser, s->root);
    }
#endif
    s->root = NULL;

    if (s->parser != NULL) {
#ifdef PRISM_FUZZ_LEGACY_PARSER_INIT
#  ifdef PRISM_FUZZ_PARSER_CLEANUP
        pm_parser_cleanup(s->parser);
#  else
        pm_parser_free(s->parser);
#  endif
#else
        pm_parser_free(s->parser);
#endif
        s->parser = NULL;
    }

#ifdef PRISM_FUZZ_LEGACY_NO_ARENA
    s->arena = NULL;
#elif defined(PRISM_FUZZ_LEGACY_ARENA_STRUCT)
    if (s->arena != NULL) {
#  ifdef PRISM_FUZZ_ARENA_CLEANUP
        pm_arena_cleanup(s->arena);
#  else
        pm_arena_free(s->arena);
#  endif
        s->arena = NULL;
    }
#else
    if (s->arena != NULL) {
        pm_arena_free(s->arena);
        s->arena = NULL;
    }
#endif

    if (s->options != NULL) {
#ifdef PRISM_FUZZ_LEGACY_OPTIONS_STRUCT
#  ifdef PRISM_FUZZ_OPTIONS_CLEANUP
        pm_options_cleanup(s->options);
#  else
        pm_options_free(s->options);
#  endif
#else
        pm_options_free(s->options);
#endif
        s->options = NULL;
    }
}

#endif
