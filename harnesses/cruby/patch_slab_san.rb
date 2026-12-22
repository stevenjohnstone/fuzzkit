#!/usr/bin/env ruby
# frozen_string_literal: true

# Injects RUBY_FUZZ_SLAB_SAN into CRuby (gc/default/default.c + core headers):
#   1. VWA intra-slab RVALUE 16-byte trailing redzone canaries across all size
#      pools (40B/80B/160B/320B/640B), stamped in newobj_init() and verified in
#      gc_obj_free() and verify_internal_consistency_i().
#   2. ruby_xmalloc/xcalloc/xrealloc/xfree 16-byte head magic + 16-byte exact
#      tail redzone (0xCD) + double-free detection + 0xDF free-poisoning.
#   3. Strict RSTRING() / RARRAY() / RTYPEDDATA() macro type assertions in
#      include/ruby/internal/core/{rstring,rarray,rtypeddata}.h (disable via
#      -DSLAB_SAN_TYPE_CHECK=0 or #define SLAB_SAN_NO_TYPE_CHECK).
#   4. RVALUE slot quarantine (per-page quarantine_bits bitmap + 0xDB body
#      poisoning + write-after-free verification on next sweep & GC.verify;
#      disable via -DSLAB_SAN_QUARANTINE=0).
#   5. Ractor ownership checks across write barriers (writebarrier,
#      writebarrier_unprotect, writebarrier_remember, obj_became_shareable)
#      and local GC marking (disable via -DSLAB_SAN_RACTOR_CHECK=0).
#
# Zero ASan FakeStack, zero arm64 coroutine/Ractor stack conflicts, 100%
# compatible with CRuby's conservative GC, compaction, YJIT, and ZJIT.

module PatchSlabSan
  module_function

  def apply!(path)
    if File.directory?(path)
      ruby_root = path
      default_c = File.join(ruby_root, "gc", "default", "default.c")
    else
      default_c = path
      ruby_root = File.expand_path("../../..", path)
    end

    changed = false
    changed = true if patch_default_c!(default_c)
    changed = true if patch_gc_c!(File.join(ruby_root, "gc.c"))
    changed = true if patch_type_check_headers!(ruby_root)
    changed
  end

  def patch_gc_c!(path)
    return false unless File.file?(path)

    src = File.read(path)
    return false if src.include?("SLAB_SAN_GC_OLD_ROOT")

    # gc_ref_update_array() computes pointer offset against `old_root` after
    # UPDATE_IF_MOVED() has turned `old_root` into T_MOVED (0x1e). It only takes
    # the address of `as.ary` without dereferencing the moved slot.
    target = "            size_t offset = (size_t)(RARRAY(v)->as.heap.ptr - RARRAY(old_root)->as.ary);\n" \
             "            GC_ASSERT(RARRAY(v)->as.heap.ptr >= RARRAY(old_root)->as.ary);"
    replacement = "            /* SLAB_SAN_GC_OLD_ROOT: old_root is T_MOVED here; only its address is used */\n" \
                  "            size_t offset = (size_t)(RARRAY(v)->as.heap.ptr - RBIMPL_CAST((struct RArray *)(old_root))->as.ary);\n" \
                  "            GC_ASSERT(RARRAY(v)->as.heap.ptr >= RBIMPL_CAST((struct RArray *)(old_root))->as.ary);"
    src = replace_once!(src, target, replacement)
    File.write(path, src)
    true
  end

  def patch_default_c!(path)
    src = File.read(path)
    return false if src.include?("RUBY_FUZZ_SLAB_SAN")

    # 1. Force CALC_EXACT_MALLOC_SIZE=1 when RUBY_FUZZ_SLAB_SAN is set
    src = replace_once!(
      src,
      "#ifndef CALC_EXACT_MALLOC_SIZE\n# define CALC_EXACT_MALLOC_SIZE 0\n#endif",
      <<~'C'.chomp
        #ifdef RUBY_FUZZ_SLAB_SAN
        # undef CALC_EXACT_MALLOC_SIZE
        # define CALC_EXACT_MALLOC_SIZE 1
        #endif
        #ifndef CALC_EXACT_MALLOC_SIZE
        # define CALC_EXACT_MALLOC_SIZE 0
        #endif
      C
    )

    # 2. Add 16-byte RVALUE_OVERHEAD redzone canary struct & helpers
    src = replace_once!(
      src,
      <<~'C'.chomp,
        #else
        # ifndef RVALUE_OVERHEAD
        #  define RVALUE_OVERHEAD 0
        # endif
        #endif
      C
      <<~'C'.chomp
        #elif defined(RUBY_FUZZ_SLAB_SAN)
        # define SLAB_SAN_CANARY_LO 0xD1E51AB0F00DCAFEULL
        # define SLAB_SAN_CANARY_HI 0xBADF00D5C0FFEE99ULL
        struct rvalue_overhead {
            uint64_t canary_lo;
            uint64_t canary_hi;
        };
        # define RVALUE_OVERHEAD sizeof(struct rvalue_overhead)
        size_t rb_gc_impl_obj_slot_size(VALUE obj);
        # define GET_RVALUE_OVERHEAD(obj) ((struct rvalue_overhead *)((uintptr_t)(obj) + rb_gc_impl_obj_slot_size(obj)))
        static inline void
        slab_san_stamp_rvalue(VALUE obj)
        {
            struct rvalue_overhead *ov = GET_RVALUE_OVERHEAD(obj);
            asan_unpoison_memory_region(ov, RVALUE_OVERHEAD, false);
            ov->canary_lo = SLAB_SAN_CANARY_LO;
            ov->canary_hi = SLAB_SAN_CANARY_HI;
            asan_poison_memory_region(ov, RVALUE_OVERHEAD);
        }
        static inline void
        slab_san_check_rvalue(VALUE obj, const char *where)
        {
            const struct rvalue_overhead *ov = GET_RVALUE_OVERHEAD(obj);
            asan_unpoison_memory_region(ov, RVALUE_OVERHEAD, false);
            uint64_t lo = ov->canary_lo;
            uint64_t hi = ov->canary_hi;
            asan_poison_memory_region(ov, RVALUE_OVERHEAD);
            if (RB_UNLIKELY(lo != SLAB_SAN_CANARY_LO || hi != SLAB_SAN_CANARY_HI)) {
                rb_bug("[slab-san] RVALUE intra-slab OOB write detected (%s) on %p (type=%d, slot=%zu): "
                       "lo=0x%016"PRIx64" hi=0x%016"PRIx64,
                       where, (void *)obj, (int)BUILTIN_TYPE(obj), rb_gc_impl_obj_slot_size(obj),
                       lo, hi);
            }
        }
        RBIMPL_SYMBOL_EXPORT_BEGIN()
        RBIMPL_ATTR_NORETURN()
        void
        rb_slab_san_type_fail(const char *expected, VALUE obj, const char *file, int line)
        {
            if (RB_SPECIAL_CONST_P(obj)) {
                rb_bug("[slab-san] %s type assertion failed at %s:%d: special const obj=0x%"PRIxVALUE" (type=%d)",
                       expected, file, line, obj, (int)rb_type(obj));
            }
            else {
                rb_bug("[slab-san] %s type assertion failed at %s:%d: obj=%p (builtin_type=%d, flags=0x%"PRIxVALUE")",
                       expected, file, line, (void *)obj, (int)RB_BUILTIN_TYPE(obj), RBASIC(obj)->flags);
            }
        }
        RBIMPL_SYMBOL_EXPORT_END()
        #else
        # ifndef RVALUE_OVERHEAD
        #  define RVALUE_OVERHEAD 0
        # endif
        #endif
      C
    )

    # 3. Stamp RVALUE canary on every slot in heap_add_page() (covers ZJIT inline allocs!)
    src = replace_once!(
      src,
      "    page->flags.body_zeroed = FALSE;\n\n    struct free_region *region = (struct free_region *)start;",
      <<~'C'.chomp
            page->flags.body_zeroed = FALSE;

        #if defined(RUBY_FUZZ_SLAB_SAN) && !GC_DEBUG
            for (uintptr_t p = start; p < slots_end; p += heap->slot_size) {
                struct rvalue_overhead *ov = (struct rvalue_overhead *)(p + (heap->slot_size - RVALUE_OVERHEAD));
                asan_unpoison_memory_region(ov, RVALUE_OVERHEAD, false);
                ov->canary_lo = SLAB_SAN_CANARY_LO;
                ov->canary_hi = SLAB_SAN_CANARY_HI;
                asan_poison_memory_region(ov, RVALUE_OVERHEAD);
            }
        #endif

            struct free_region *region = (struct free_region *)start;
      C
    )

    # 3b. Stamp RVALUE canary in newobj_init()
    src = replace_once!(
      src,
      "    RBASIC(obj)->flags = flags;\n    *((VALUE *)&RBASIC(obj)->klass) = klass;",
      <<~'C'.chomp
            RBASIC(obj)->flags = flags;
            *((VALUE *)&RBASIC(obj)->klass) = klass;
        #if defined(RUBY_FUZZ_SLAB_SAN) && !GC_DEBUG
            slab_san_stamp_rvalue(obj);
        #endif
      C
    )

    # 4. Verify RVALUE canary in gc_obj_free()
    src = replace_once!(
      src,
      "    bool freed = rb_gc_obj_free(objspace, obj);",
      <<~'C'.chomp
        #if defined(RUBY_FUZZ_SLAB_SAN) && !GC_DEBUG
            slab_san_check_rvalue(obj, "gc_obj_free");
        #endif
            bool freed = rb_gc_obj_free(objspace, obj);
      C
    )

    # 5. Verify RVALUE canary (and quarantined slot WAF poison) in verify_internal_consistency_i()
    src = replace_once!(
      src,
      "            if (gc_slot_live_object_p(objspace, obj)) {\n                /* count objects */",
      <<~'C'.chomp
        #if defined(RUBY_FUZZ_SLAB_SAN) && !GC_DEBUG && SLAB_SAN_QUARANTINE
                    if (MARKED_IN_BITMAP(GET_HEAP_PAGE(obj)->quarantine_bits, obj)) {
                        slab_san_check_quarantined_slot(GET_HEAP_PAGE(obj), obj, stride, "verify_internal_consistency");
                    }
        #endif
                    if (gc_slot_live_object_p(objspace, obj)) {
        #if defined(RUBY_FUZZ_SLAB_SAN) && !GC_DEBUG
                        slab_san_check_rvalue(obj, "verify_internal_consistency");
        #endif
                        /* count objects */
      C
    )

    # 5a. Add per-page quarantine_bits bitmap on struct heap_page
    src = replace_once!(
      src,
      "    bits_t age_bits[HEAP_PAGE_BITMAP_LIMIT * RVALUE_AGE_BIT_COUNT];\n};",
      <<~'C'.chomp
            bits_t age_bits[HEAP_PAGE_BITMAP_LIMIT * RVALUE_AGE_BIT_COUNT];
        #if defined(RUBY_FUZZ_SLAB_SAN) && !GC_DEBUG
        # ifndef SLAB_SAN_QUARANTINE
        #  define SLAB_SAN_QUARANTINE 1
        # endif
        # ifndef SLAB_SAN_RACTOR_CHECK
        #  define SLAB_SAN_RACTOR_CHECK 1
        # endif
        # if SLAB_SAN_QUARANTINE
            bits_t quarantine_bits[HEAP_PAGE_BITMAP_LIMIT];
        # endif
        #endif
        };
      C
    )

    # 5a2. Inject quarantine helpers before gc_sweep_plane()
    src = replace_once!(
      src,
      "static inline void\ngc_sweep_plane(rb_objspace_t *objspace, rb_heap_t *heap, uintptr_t p, bits_t bitset, struct gc_sweep_context *ctx)",
      <<~'C'.chomp
        #if defined(RUBY_FUZZ_SLAB_SAN) && !GC_DEBUG && SLAB_SAN_QUARANTINE
        # define SLAB_SAN_QUARANTINE_BYTE 0xDB

        static inline void
        slab_san_quarantine_slot(struct heap_page *page, VALUE obj, short slot_size)
        {
            RBASIC(obj)->flags = 0;
            size_t body_len = (size_t)slot_size - RVALUE_OVERHEAD - sizeof(VALUE);
            memset((uint8_t *)obj + sizeof(VALUE), SLAB_SAN_QUARANTINE_BYTE, body_len);
            MARK_IN_BITMAP(page->quarantine_bits, obj);
            page->heap->total_freed_objects++;
            rb_asan_poison_object(obj);
        }

        static inline void
        slab_san_check_quarantined_slot(struct heap_page *page, VALUE obj, size_t slot_size, const char *where)
        {
            (void)page;
            if (RB_UNLIKELY(RBASIC(obj)->flags != 0)) {
                rb_bug("[slab-san] RVALUE WRITE-AFTER-FREE detected (%s) on %p (corrupted flags=0x%"PRIxVALUE")",
                       where, (void *)obj, RBASIC(obj)->flags);
            }
            const uint8_t *body = (const uint8_t *)obj + sizeof(VALUE);
            size_t body_len = slot_size - RVALUE_OVERHEAD - sizeof(VALUE);
            for (size_t i = 0; i < body_len; i++) {
                if (RB_UNLIKELY(body[i] != SLAB_SAN_QUARANTINE_BYTE)) {
                    rb_bug("[slab-san] RVALUE WRITE-AFTER-FREE detected (%s) on %p (bad byte +%zu = 0x%02x, expected 0x%02x)",
                           where, (void *)obj, sizeof(VALUE) + i, (unsigned)body[i], (unsigned)SLAB_SAN_QUARANTINE_BYTE);
                }
            }
            slab_san_check_rvalue(obj, where);
        }

        static inline void
        slab_san_release_quarantined_slot(struct heap_page *page, VALUE obj, short slot_size)
        {
            slab_san_check_quarantined_slot(page, obj, (size_t)slot_size, "quarantine_release");
            CLEAR_IN_BITMAP(page->quarantine_bits, obj);
            size_t body_len = (size_t)slot_size - RVALUE_OVERHEAD - sizeof(VALUE);
            memset((uint8_t *)obj + sizeof(VALUE), 0, body_len);
        }
        #endif

        static inline void
        gc_sweep_plane(rb_objspace_t *objspace, rb_heap_t *heap, uintptr_t p, bits_t bitset, struct gc_sweep_context *ctx)
      C
    )

    # 5a3. Release quarantined slots on next sweep & quarantine newly freed slots in gc_sweep_plane()
    src = replace_once!(
      src,
      "            switch (BUILTIN_TYPE(vp)) {\n              case T_MOVED:",
      <<~'C'.chomp
        #if defined(RUBY_FUZZ_SLAB_SAN) && !GC_DEBUG && SLAB_SAN_QUARANTINE
                    if (MARKED_IN_BITMAP(sweep_page->quarantine_bits, vp)) {
                        slab_san_release_quarantined_slot(sweep_page, vp, slot_size);
                        empty_slots++;
                        gc_sweep_register_free_slot(&regions, p, slot_size);
                        goto slab_san_next_slot;
                    }
        #endif
                    switch (BUILTIN_TYPE(vp)) {
                      case T_MOVED:
      C
    )

    src = replace_once!(
      src,
      "                if (!rb_gc_obj_needs_cleanup_p(vp)) {\n" \
      "                    (void)VALGRIND_MAKE_MEM_UNDEFINED((void*)p, slot_size);\n" \
      "                    RBASIC(vp)->flags = 0;\n" \
      "                    gc_sweep_register_free_slot(&regions, p, slot_size);\n" \
      "                    gc_report(3, objspace, \"page_sweep: %s (fast path) is freed\\n\", rb_obj_info(vp));\n" \
      "                    freed_slots++;\n" \
      "                }",
      <<~'C'.chomp
                        if (!rb_gc_obj_needs_cleanup_p(vp)) {
                            (void)VALGRIND_MAKE_MEM_UNDEFINED((void*)p, slot_size);
        #if defined(RUBY_FUZZ_SLAB_SAN) && !GC_DEBUG && SLAB_SAN_QUARANTINE
                            slab_san_quarantine_slot(sweep_page, vp, slot_size);
                            gc_report(3, objspace, "page_sweep: %s (fast path) is quarantined\n", rb_obj_info(vp));
        #else
                            RBASIC(vp)->flags = 0;
                            gc_sweep_register_free_slot(&regions, p, slot_size);
                            gc_report(3, objspace, "page_sweep: %s (fast path) is freed\n", rb_obj_info(vp));
                            freed_slots++;
        #endif
                        }
      C
    )

    src = replace_once!(
      src,
      "                        if (gc_defer_thread_unsafe_free(objspace, vp,\n" \
      "                                                        &ctx->trigger_thread_unsafe_sweep_postponed_job)) {\n" \
      "                            (void)VALGRIND_MAKE_MEM_UNDEFINED((void*)p, slot_size);\n" \
      "                            RBASIC(vp)->flags = 0;\n" \
      "                            gc_sweep_register_free_slot(&regions, p, slot_size);\n" \
      "                            freed_slots++;\n" \
      "                        }",
      <<~'C'.chomp
                                if (gc_defer_thread_unsafe_free(objspace, vp,
                                                                &ctx->trigger_thread_unsafe_sweep_postponed_job)) {
                                    (void)VALGRIND_MAKE_MEM_UNDEFINED((void*)p, slot_size);
        #if defined(RUBY_FUZZ_SLAB_SAN) && !GC_DEBUG && SLAB_SAN_QUARANTINE
                                    slab_san_quarantine_slot(sweep_page, vp, slot_size);
        #else
                                    RBASIC(vp)->flags = 0;
                                    gc_sweep_register_free_slot(&regions, p, slot_size);
                                    freed_slots++;
        #endif
                                }
      C
    )

    src = replace_once!(
      src,
      "                    if (gc_obj_free(objspace, vp)) {\n" \
      "                        (void)VALGRIND_MAKE_MEM_UNDEFINED((void*)p, slot_size);\n" \
      "                        RBASIC(vp)->flags = 0;\n" \
      "                        gc_sweep_register_free_slot(&regions, p, slot_size);\n" \
      "                        gc_report(3, objspace, \"page_sweep: %s is freed\\n\", rb_obj_info(vp));\n" \
      "                        freed_slots++;\n" \
      "                    }",
      <<~'C'.chomp
                            if (gc_obj_free(objspace, vp)) {
                                (void)VALGRIND_MAKE_MEM_UNDEFINED((void*)p, slot_size);
        #if defined(RUBY_FUZZ_SLAB_SAN) && !GC_DEBUG && SLAB_SAN_QUARANTINE
                                slab_san_quarantine_slot(sweep_page, vp, slot_size);
                                gc_report(3, objspace, "page_sweep: %s is quarantined\n", rb_obj_info(vp));
        #else
                                RBASIC(vp)->flags = 0;
                                gc_sweep_register_free_slot(&regions, p, slot_size);
                                gc_report(3, objspace, "page_sweep: %s is freed\n", rb_obj_info(vp));
                                freed_slots++;
        #endif
                            }
      C
    )

    src = replace_once!(
      src,
      "        }\n#if GC_SWEEP_DOWNWARDS\n        p -= slot_size;",
      <<~'C'.chomp
                }
        #if defined(RUBY_FUZZ_SLAB_SAN) && !GC_DEBUG && SLAB_SAN_QUARANTINE
        slab_san_next_slot:;
        #endif
        #if GC_SWEEP_DOWNWARDS
                p -= slot_size;
      C
    )

    # 5b. Keep RVALUE_OVERHEAD poisoned & intact across gc_move() (payload-only copy & clear)
    src = replace_once!(
      src,
      "    /* Move the object */\n" \
      "    memcpy((void *)dest, (void *)src, MIN(src_slot_size, slot_size));\n\n" \
      "    if (src_slot_size != slot_size) {\n" \
      "        rb_gc_obj_changed_slot_size(dest, slot_size - RVALUE_OVERHEAD);\n" \
      "    }\n\n" \
      "    if (RVALUE_OVERHEAD > 0) {\n" \
      "        void *dest_overhead = (void *)(((uintptr_t)dest) + slot_size - RVALUE_OVERHEAD);\n" \
      "        void *src_overhead = (void *)(((uintptr_t)src) + src_slot_size - RVALUE_OVERHEAD);\n\n" \
      "        memcpy(dest_overhead, src_overhead, RVALUE_OVERHEAD);\n" \
      "    }\n\n" \
      "    memset((void *)src, 0, src_slot_size);",
      <<~'C'.chomp
            /* Move the object */
        #if defined(RUBY_FUZZ_SLAB_SAN) && !GC_DEBUG
            slab_san_check_rvalue(src, "gc_move");
            memcpy((void *)dest, (void *)src, MIN(src_slot_size, slot_size) - RVALUE_OVERHEAD);
            if (src_slot_size != slot_size) {
                rb_gc_obj_changed_slot_size(dest, slot_size - RVALUE_OVERHEAD);
            }
            slab_san_stamp_rvalue(dest);
            memset((void *)src, 0, src_slot_size - RVALUE_OVERHEAD);
            slab_san_stamp_rvalue(src);
        #else
            memcpy((void *)dest, (void *)src, MIN(src_slot_size, slot_size));

            if (src_slot_size != slot_size) {
                rb_gc_obj_changed_slot_size(dest, slot_size - RVALUE_OVERHEAD);
            }

            if (RVALUE_OVERHEAD > 0) {
                void *dest_overhead = (void *)(((uintptr_t)dest) + slot_size - RVALUE_OVERHEAD);
                void *src_overhead = (void *)(((uintptr_t)src) + src_slot_size - RVALUE_OVERHEAD);

                memcpy(dest_overhead, src_overhead, RVALUE_OVERHEAD);
            }

            memset((void *)src, 0, src_slot_size);
        #endif
      C
    )

    # 5c. Unpoison page body before releasing it back to page_pool/OS
    src = replace_once!(
      src,
      "    heap_page_body_free(page->body, page->arena);\n    free(page);",
      <<~'C'.chomp
        #if defined(RUBY_FUZZ_SLAB_SAN) && !GC_DEBUG
            asan_unpoison_memory_region(page->body, HEAP_PAGE_SIZE, false);
        #endif
            heap_page_body_free(page->body, page->arena);
            free(page);
      C
    )

    # 5d. Stage 3: Ractor ownership checks in local gc_mark() and write barriers
    src = replace_once!(
      src,
      "    if (gc_skip_foreign_object_p(objspace, obj)) {\n        return;\n    }",
      <<~'C'.chomp
            if (gc_skip_foreign_object_p(objspace, obj)) {
        #if defined(RUBY_FUZZ_SLAB_SAN) && !GC_DEBUG && SLAB_SAN_RACTOR_CHECK
                if (!global_objspace->during_absorb &&
                    !RB_FL_TEST_RAW(obj, RUBY_FL_SHAREABLE) &&
                    obj != rb_gc_vm_top_self() &&
                    !MARKED_IN_BITMAP(GET_HEAP_SHREF_BITS(obj), obj)) {
                    VALUE parent = objspace->rgengc.parent_object;
                    if (!UNDEF_P(parent) && parent != Qfalse &&
                        !RB_SPECIAL_CONST_P(parent) &&
                        !RB_FL_TEST_RAW(parent, RUBY_FL_SHAREABLE)) {
                        rb_bug("[slab-san] Ractor ownership violation (local gc_mark): "
                               "unshareable %p (type=%d, objspace=%p) -> foreign unshareable %p (type=%d, owner=%p)",
                               (void *)parent, (int)BUILTIN_TYPE(parent), (void *)objspace,
                               (void *)obj, (int)BUILTIN_TYPE(obj), (void *)GET_HEAP_OBJSPACE(obj));
                    }
                }
        #endif
                return;
            }
      C
    )

    src = replace_once!(
      src,
      "    if (RB_UNLIKELY(RB_FL_TEST_RAW(a, RUBY_FL_SHAREABLE)) &&\n" \
      "            !RB_FL_TEST_RAW(b, RUBY_FL_SHAREABLE)) {\n" \
      "        GC_ASSERT(!gc_foreign_object_p(objspace, b));\n" \
      "        struct heap_page *bpage = GET_HEAP_PAGE(b);\n" \
      "        if (!_MARKED_IN_BITMAP(bpage->shref_bits, bpage, b)) {\n" \
      "            _MARK_IN_BITMAP(bpage->shref_bits, bpage, b);\n" \
      "            bpage->flags.has_shref_objects = TRUE;\n" \
      "        }\n" \
      "    }\n" \
      "    else {\n" \
      "        GC_ASSERT((!gc_foreign_object_p(objspace, a)) || RB_FL_TEST_RAW(a, RUBY_FL_SHAREABLE));\n" \
      "        GC_ASSERT((!gc_foreign_object_p(objspace, b)) || RB_FL_TEST_RAW(b, RUBY_FL_SHAREABLE));\n" \
      "    }",
      <<~'C'.chomp
            if (RB_UNLIKELY(RB_FL_TEST_RAW(a, RUBY_FL_SHAREABLE)) &&
                    !RB_FL_TEST_RAW(b, RUBY_FL_SHAREABLE)) {
                GC_ASSERT(!gc_foreign_object_p(objspace, b));
        #if defined(RUBY_FUZZ_SLAB_SAN) && !GC_DEBUG && SLAB_SAN_RACTOR_CHECK
                if (RB_UNLIKELY(!rb_gc_single_objspace_p() && !global_objspace->during_absorb &&
                                gc_foreign_object_p(objspace, b))) {
                    rb_bug("[slab-san] Ractor ownership violation (writebarrier s->u): "
                           "foreign unshareable child %p (type=%d, owner=%p, current=%p, parent=%p)",
                           (void *)b, (int)BUILTIN_TYPE(b), (void *)GET_HEAP_OBJSPACE(b),
                           (void *)objspace, (void *)a);
                }
        #endif
                struct heap_page *bpage = GET_HEAP_PAGE(b);
                if (!_MARKED_IN_BITMAP(bpage->shref_bits, bpage, b)) {
                    _MARK_IN_BITMAP(bpage->shref_bits, bpage, b);
                    bpage->flags.has_shref_objects = TRUE;
                }
            }
            else {
                GC_ASSERT((!gc_foreign_object_p(objspace, a)) || RB_FL_TEST_RAW(a, RUBY_FL_SHAREABLE));
                GC_ASSERT((!gc_foreign_object_p(objspace, b)) || RB_FL_TEST_RAW(b, RUBY_FL_SHAREABLE));
        #if defined(RUBY_FUZZ_SLAB_SAN) && !GC_DEBUG && SLAB_SAN_RACTOR_CHECK
                if (RB_UNLIKELY(!rb_gc_single_objspace_p() && !global_objspace->during_absorb)) {
                    if (RB_UNLIKELY(gc_foreign_object_p(objspace, a) && !RB_FL_TEST_RAW(a, RUBY_FL_SHAREABLE))) {
                        rb_bug("[slab-san] Ractor ownership violation (writebarrier parent): "
                               "foreign unshareable parent %p (type=%d, owner=%p, current=%p, child=%p)",
                               (void *)a, (int)BUILTIN_TYPE(a), (void *)GET_HEAP_OBJSPACE(a),
                               (void *)objspace, (void *)b);
                    }
                    if (RB_UNLIKELY(gc_foreign_object_p(objspace, b) && !RB_FL_TEST_RAW(b, RUBY_FL_SHAREABLE) &&
                                    b != rb_gc_vm_top_self() && !MARKED_IN_BITMAP(GET_HEAP_SHREF_BITS(b), b))) {
                        rb_bug("[slab-san] Ractor ownership violation (writebarrier child): "
                               "foreign unshareable child %p (type=%d, owner=%p, current=%p, parent=%p)",
                               (void *)b, (int)BUILTIN_TYPE(b), (void *)GET_HEAP_OBJSPACE(b),
                               (void *)objspace, (void *)a);
                    }
                }
        #endif
            }
      C
    )

    src = replace_once!(
      src,
      "void\nrb_gc_impl_obj_became_shareable(void *objspace_ptr, VALUE obj)\n{\n" \
      "    /* An object becomes shareable on its owner thread, so this page update is\n" \
      "     * single-writer. */\n" \
      "    struct heap_page *page = GET_HEAP_PAGE(obj);",
      <<~'C'.chomp
        void
        rb_gc_impl_obj_became_shareable(void *objspace_ptr, VALUE obj)
        {
            /* An object becomes shareable on its owner thread, so this page update is
             * single-writer. */
            struct heap_page *page = GET_HEAP_PAGE(obj);
        #if defined(RUBY_FUZZ_SLAB_SAN) && !GC_DEBUG && SLAB_SAN_RACTOR_CHECK
            rb_objspace_t *objspace = objspace_ptr;
            if (RB_UNLIKELY(!rb_gc_single_objspace_p() && !global_objspace->during_absorb &&
                            page->objspace != objspace)) {
                rb_bug("[slab-san] Ractor ownership violation (obj_became_shareable): "
                       "foreign object %p (type=%d, owner=%p, current=%p)",
                       (void *)obj, (int)BUILTIN_TYPE(obj), (void *)page->objspace, (void *)objspace);
            }
        #endif
      C
    )

    src = replace_once!(
      src,
      "    GC_ASSERT(!RB_FL_TEST_RAW(obj, RUBY_FL_SHAREABLE));\n\n    if (RVALUE_WB_UNPROTECTED(objspace, obj)) {",
      <<~'C'.chomp
            GC_ASSERT(!RB_FL_TEST_RAW(obj, RUBY_FL_SHAREABLE));
        #if defined(RUBY_FUZZ_SLAB_SAN) && !GC_DEBUG && SLAB_SAN_RACTOR_CHECK
            if (RB_UNLIKELY(!rb_gc_single_objspace_p() && !global_objspace->during_absorb)) {
                if (RB_UNLIKELY(RB_FL_TEST_RAW(obj, RUBY_FL_SHAREABLE))) {
                    rb_bug("[slab-san] Ractor ownership violation (writebarrier_unprotect): "
                           "shareable object %p (type=%d, objspace=%p)",
                           (void *)obj, (int)BUILTIN_TYPE(obj), (void *)objspace);
                }
                if (RB_UNLIKELY(gc_foreign_object_p(objspace, obj))) {
                    rb_bug("[slab-san] Ractor ownership violation (writebarrier_unprotect): "
                           "foreign object %p (type=%d, owner=%p, current=%p)",
                           (void *)obj, (int)BUILTIN_TYPE(obj), (void *)GET_HEAP_OBJSPACE(obj), (void *)objspace);
                }
            }
        #endif

            if (RVALUE_WB_UNPROTECTED(objspace, obj)) {
      C
    )

    src = replace_once!(
      src,
      "    if (RB_LIKELY(!gc_foreign_object_p(objspace, obj))) {\n" \
      "        gc_report(1, objspace, \"rb_gc_writebarrier_remember: %s\\n\", rb_obj_info(obj));",
      <<~'C'.chomp
        #if defined(RUBY_FUZZ_SLAB_SAN) && !GC_DEBUG && SLAB_SAN_RACTOR_CHECK
            if (RB_UNLIKELY(!rb_gc_single_objspace_p() && !global_objspace->during_absorb &&
                            gc_foreign_object_p(objspace, obj) && !RB_FL_TEST_RAW(obj, RUBY_FL_SHAREABLE))) {
                rb_bug("[slab-san] Ractor ownership violation (writebarrier_remember): "
                       "foreign unshareable object %p (type=%d, owner=%p, current=%p)",
                       (void *)obj, (int)BUILTIN_TYPE(obj), (void *)GET_HEAP_OBJSPACE(obj), (void *)objspace);
            }
        #endif
            if (RB_LIKELY(!gc_foreign_object_p(objspace, obj))) {
                gc_report(1, objspace, "rb_gc_writebarrier_remember: %s\n", rb_obj_info(obj));
      C
    )

    # 6. Expand struct malloc_obj_info with head magic + 16-byte tail redzone
    src = replace_once!(
      src,
      <<~'C'.chomp,
        struct malloc_obj_info { /* 4 words */
            size_t size;
        };
      C
      <<~'C'.chomp
        struct malloc_obj_info { /* 16-byte aligned */
            size_t size;
        #ifdef RUBY_FUZZ_SLAB_SAN
            uint64_t magic;
        #endif
        };

        #ifdef RUBY_FUZZ_SLAB_SAN
        # define XMALLOC_SAN_LIVE_MAGIC  0xA110C8ED5A11BEEFULL
        # define XMALLOC_SAN_FREED_MAGIC 0xDEAD5A11F3EEB00FULL
        # define XMALLOC_SAN_TAIL_RZ     16u
        # define XMALLOC_SAN_TAIL_BYTE   0xCD
        # define XMALLOC_SAN_FREE_BYTE   0xDF

        static inline void
        xmalloc_san_stamp(struct malloc_obj_info *info, size_t total_size)
        {
            asan_unpoison_memory_region(info, total_size, false);
            info->size = total_size;
            info->magic = XMALLOC_SAN_LIVE_MAGIC ^ (uintptr_t)(info + 1);
            size_t user_size = total_size - sizeof(struct malloc_obj_info) - XMALLOC_SAN_TAIL_RZ;
            uint8_t *tail = (uint8_t *)(info + 1) + user_size;
            memset(tail, XMALLOC_SAN_TAIL_BYTE, XMALLOC_SAN_TAIL_RZ);
            asan_poison_memory_region(info, sizeof(struct malloc_obj_info));
            asan_poison_memory_region(tail, XMALLOC_SAN_TAIL_RZ);
        }

        static inline void
        xmalloc_san_check(const struct malloc_obj_info *info, const char *where)
        {
            const uint8_t *user_ptr = (const uint8_t *)(info + 1);
            asan_unpoison_memory_region(info, sizeof(struct malloc_obj_info), false);
            uint64_t expect_live = XMALLOC_SAN_LIVE_MAGIC ^ (uintptr_t)user_ptr;
            uint64_t expect_freed = XMALLOC_SAN_FREED_MAGIC ^ (uintptr_t)user_ptr;
            if (RB_UNLIKELY(info->magic != expect_live)) {
                if (info->magic == expect_freed) {
                    rb_bug("[slab-san] xmalloc DOUBLE-FREE detected (%s) on %p", where, (const void *)user_ptr);
                }
                rb_bug("[slab-san] xmalloc head corruption / invalid free (%s) on %p (magic=0x%016"PRIx64")",
                       where, (const void *)user_ptr, info->magic);
            }
            if (RB_UNLIKELY(info->size < sizeof(struct malloc_obj_info) + XMALLOC_SAN_TAIL_RZ)) {
                rb_bug("[slab-san] xmalloc corrupted size (%s) on %p (size=%zu)", where, (const void *)user_ptr, info->size);
            }
            size_t user_size = info->size - sizeof(struct malloc_obj_info) - XMALLOC_SAN_TAIL_RZ;
            const uint8_t *tail = user_ptr + user_size;
            asan_unpoison_memory_region(tail, XMALLOC_SAN_TAIL_RZ, false);
            for (unsigned i = 0; i < XMALLOC_SAN_TAIL_RZ; i++) {
                if (RB_UNLIKELY(tail[i] != XMALLOC_SAN_TAIL_BYTE)) {
                    rb_bug("[slab-san] xmalloc HEAP OOB WRITE detected (%s) on %p (user_size=%zu, bad tail byte +%u = 0x%02x)",
                           where, (const void *)user_ptr, user_size, i, (unsigned)tail[i]);
                }
            }
        }
        #else
        # define XMALLOC_SAN_TAIL_RZ 0u
        #endif
      C
    )

    # 7. Include tail redzone in objspace_malloc_prepare
    src = replace_once!(
      src,
      "#if CALC_EXACT_MALLOC_SIZE\n    size += sizeof(struct malloc_obj_info);\n#endif",
      "#if CALC_EXACT_MALLOC_SIZE\n    size += sizeof(struct malloc_obj_info) + XMALLOC_SAN_TAIL_RZ;\n#endif"
    )

    # 8. Stamp head + tail redzone in objspace_malloc_fixup
    src = replace_once!(
      src,
      <<~'C'.chomp,
        #if CALC_EXACT_MALLOC_SIZE
            {
                struct malloc_obj_info *info = mem;
                info->size = size;
                mem = info + 1;
            }
        #endif
      C
      <<~'C'.chomp
        #if CALC_EXACT_MALLOC_SIZE
            {
                struct malloc_obj_info *info = mem;
        #ifdef RUBY_FUZZ_SLAB_SAN
                xmalloc_san_stamp(info, size);
        #else
                info->size = size;
        #endif
                mem = info + 1;
            }
        #endif
      C
    )

    # 9. Verify + poison in rb_gc_impl_free
    src = replace_once!(
      src,
      "    ptr = info;\n    old_size = info->size;\n#endif\n    old_size = objspace_malloc_size",
      <<~'C'.chomp
        #ifdef RUBY_FUZZ_SLAB_SAN
            xmalloc_san_check(info, "xfree");
            {
                size_t user_size = info->size - sizeof(struct malloc_obj_info) - XMALLOC_SAN_TAIL_RZ;
                info->magic = XMALLOC_SAN_FREED_MAGIC ^ (uintptr_t)(info + 1);
                memset(info + 1, XMALLOC_SAN_FREE_BYTE, user_size);
            }
        #endif
            ptr = info;
            old_size = info->size;
        #endif
            old_size = objspace_malloc_size
      C
    )

    # 10. Verify before realloc + re-stamp after realloc in rb_gc_impl_realloc
    src = replace_once!(
      src,
      "        struct malloc_obj_info *info = (struct malloc_obj_info *)ptr - 1;\n        new_size += sizeof(struct malloc_obj_info);\n        ptr = info;",
      <<~'C'.chomp
                struct malloc_obj_info *info = (struct malloc_obj_info *)ptr - 1;
        #ifdef RUBY_FUZZ_SLAB_SAN
                xmalloc_san_check(info, "xrealloc");
        #endif
                new_size += sizeof(struct malloc_obj_info) + XMALLOC_SAN_TAIL_RZ;
                ptr = info;
      C
    )

    src = replace_once!(
      src,
      <<~'C'.chomp,
        #if CALC_EXACT_MALLOC_SIZE
            {
                struct malloc_obj_info *info = mem;
                info->size = new_size;
                mem = info + 1;
            }
        #endif
      C
      <<~'C'.chomp
        #if CALC_EXACT_MALLOC_SIZE
            {
                struct malloc_obj_info *info = mem;
        #ifdef RUBY_FUZZ_SLAB_SAN
                xmalloc_san_stamp(info, new_size);
        #else
                info->size = new_size;
        #endif
                mem = info + 1;
            }
        #endif
      C
    )

    File.write(path, src)
    true
  end

  def patch_type_check_headers!(ruby_root)
    changed = false
    specs = [
      {
        rel: "include/ruby/internal/core/rstring.h",
        macro: "RSTRING",
        struct_name: "RString",
        ruby_type: "RUBY_T_STRING",
        target: "#define RSTRING(obj)            RBIMPL_CAST((struct RString *)(obj))"
      },
      {
        rel: "include/ruby/internal/core/rarray.h",
        macro: "RARRAY",
        struct_name: "RArray",
        ruby_type: "RUBY_T_ARRAY",
        target: "#define RARRAY(obj)            RBIMPL_CAST((struct RArray *)(obj))"
      },
      {
        rel: "include/ruby/internal/core/rtypeddata.h",
        macro: "RTYPEDDATA",
        struct_name: "RTypedData",
        ruby_type: "RUBY_T_DATA",
        target: "#define RTYPEDDATA(obj)              RBIMPL_CAST((struct RTypedData *)(obj))"
      }
    ]

    specs.each do |spec|
      hdr = File.join(ruby_root, spec[:rel])
      next unless File.exist?(hdr)

      src = File.read(hdr)
      next if src.include?("rb_slab_san_type_fail")

      fn = "rbimpl_slab_san_#{spec[:macro].downcase}"
      replacement = <<~C.chomp
        #if defined(RUBY_FUZZ_SLAB_SAN) && !defined(SLAB_SAN_NO_TYPE_CHECK)
        # ifndef SLAB_SAN_TYPE_CHECK
        #  define SLAB_SAN_TYPE_CHECK 1
        # endif
        #endif
        #if defined(SLAB_SAN_TYPE_CHECK) && SLAB_SAN_TYPE_CHECK
        # include "ruby/internal/attr/noreturn.h"
        struct #{spec[:struct_name]};
        RBIMPL_SYMBOL_EXPORT_BEGIN()
        RBIMPL_ATTR_NORETURN()
        void rb_slab_san_type_fail(const char *expected, VALUE obj, const char *file, int line);
        RBIMPL_SYMBOL_EXPORT_END()
        static inline struct #{spec[:struct_name]} *
        #{fn}(VALUE obj, const char *file, int line)
        {
            if (RB_UNLIKELY(RB_SPECIAL_CONST_P(obj) || RB_BUILTIN_TYPE(obj) != #{spec[:ruby_type]})) {
                rb_slab_san_type_fail("#{spec[:macro]}", obj, file, line);
            }
            return RBIMPL_CAST((struct #{spec[:struct_name]} *)(obj));
        }
        # define #{spec[:macro]}(obj) #{fn}(RBIMPL_CAST((VALUE)(obj)), __FILE__, __LINE__)
        #else
        #{spec[:target]}
        #endif
      C

      src = replace_once!(src, spec[:target], replacement)
      if spec[:macro] == "RSTRING"
        # Ensure RSTRING_PTR / RSTRING_END validate `str` before RB_FL_TEST_RAW dereferences it
        src = replace_once!(
          src,
          "static inline char *\nRSTRING_PTR(VALUE str)\n{\n    char *ptr = RB_FL_TEST_RAW(str, RSTRING_NOEMBED) ?",
          "static inline char *\nRSTRING_PTR(VALUE str)\n{\n    (void)RSTRING(str);\n    char *ptr = RB_FL_TEST_RAW(str, RSTRING_NOEMBED) ?"
        )
        src = replace_once!(
          src,
          "static inline char *\nRSTRING_END(VALUE str)\n{\n    char *ptr = RB_FL_TEST_RAW(str, RSTRING_NOEMBED) ?",
          "static inline char *\nRSTRING_END(VALUE str)\n{\n    (void)RSTRING(str);\n    char *ptr = RB_FL_TEST_RAW(str, RSTRING_NOEMBED) ?"
        )
      elsif spec[:macro] == "RARRAY"
        # Ensure RARRAY_EMBED_LEN / rb_array_len / rb_array_const_ptr validate before RB_FL_ANY_RAW
        src = replace_once!(
          src,
          "RARRAY_EMBED_LEN(VALUE ary)\n{\n    RBIMPL_ASSERT_TYPE(ary, RUBY_T_ARRAY);",
          "RARRAY_EMBED_LEN(VALUE ary)\n{\n    RBIMPL_ASSERT_TYPE(ary, RUBY_T_ARRAY);\n    (void)RARRAY(ary);"
        )
        src = replace_once!(
          src,
          "rb_array_len(VALUE a)\n{\n    RBIMPL_ASSERT_TYPE(a, RUBY_T_ARRAY);",
          "rb_array_len(VALUE a)\n{\n    RBIMPL_ASSERT_TYPE(a, RUBY_T_ARRAY);\n    (void)RARRAY(a);"
        )
        src = replace_once!(
          src,
          "rb_array_const_ptr(VALUE a)\n{\n    RBIMPL_ASSERT_TYPE(a, RUBY_T_ARRAY);",
          "rb_array_const_ptr(VALUE a)\n{\n    RBIMPL_ASSERT_TYPE(a, RUBY_T_ARRAY);\n    (void)RARRAY(a);"
        )
      end
      File.write(hdr, src)
      changed = true
    end

    changed
  end

  def replace_once!(src, target, replacement)
    idx = src.index(target)
    raise "patch_slab_san: target not found:\n#{target}" unless idx
    raise "patch_slab_san: target matched multiple times:\n#{target}" if src.index(target, idx + 1)

    src.sub(target, replacement)
  end
end

if __FILE__ == $PROGRAM_NAME
  path = ARGV[0] || abort("Usage: #{$PROGRAM_NAME} <path/to/ruby-root-or-gc/default/default.c>")
  changed = PatchSlabSan.apply!(path)
  puts changed ? "Patched #{path} with RUBY_FUZZ_SLAB_SAN" : "Already patched: #{path}"
end
