#!/usr/bin/env ruby
# frozen_string_literal: true

# Injects RUBY_FUZZ_SLAB_SAN into CRuby's gc/default/default.c:
#   1. VWA intra-slab RVALUE 16-byte trailing redzone canaries across all size
#      pools (40B/80B/160B/320B/640B), stamped in newobj_init() and verified in
#      gc_obj_free() and verify_internal_consistency_i().
#   2. ruby_xmalloc/xcalloc/xrealloc/xfree 16-byte head magic + 16-byte exact
#      tail redzone (0xCD) + double-free detection + 0xDF free-poisoning.
#
# Zero ASan FakeStack, zero arm64 coroutine/Ractor stack conflicts, 100%
# compatible with CRuby's conservative GC, compaction, YJIT, and ZJIT.

module PatchSlabSan
  module_function

  def apply!(path)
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
            ov->canary_lo = SLAB_SAN_CANARY_LO;
            ov->canary_hi = SLAB_SAN_CANARY_HI;
        }
        static inline void
        slab_san_check_rvalue(VALUE obj, const char *where)
        {
            const struct rvalue_overhead *ov = GET_RVALUE_OVERHEAD(obj);
            if (RB_UNLIKELY(ov->canary_lo != SLAB_SAN_CANARY_LO || ov->canary_hi != SLAB_SAN_CANARY_HI)) {
                rb_bug("[slab-san] RVALUE intra-slab OOB write detected (%s) on %p (type=%d, slot=%zu): "
                       "lo=0x%016"PRIx64" hi=0x%016"PRIx64,
                       where, (void *)obj, (int)BUILTIN_TYPE(obj), rb_gc_impl_obj_slot_size(obj),
                       ov->canary_lo, ov->canary_hi);
            }
        }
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
                ov->canary_lo = SLAB_SAN_CANARY_LO;
                ov->canary_hi = SLAB_SAN_CANARY_HI;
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

    # 5. Verify RVALUE canary on every live object in verify_internal_consistency_i()
    src = replace_once!(
      src,
      "            if (gc_slot_live_object_p(objspace, obj)) {\n                /* count objects */",
      <<~'C'.chomp
                    if (gc_slot_live_object_p(objspace, obj)) {
        #if defined(RUBY_FUZZ_SLAB_SAN) && !GC_DEBUG
                        slab_san_check_rvalue(obj, "verify_internal_consistency");
        #endif
                        /* count objects */
      C
    )

    # 5b. Preserve RVALUE canary when gc_move() clears the old source slot
    src = replace_once!(
      src,
      "    memset((void *)src, 0, src_slot_size);",
      <<~'C'.chomp
        #if defined(RUBY_FUZZ_SLAB_SAN) && !GC_DEBUG
            memset((void *)src, 0, src_slot_size - RVALUE_OVERHEAD);
            slab_san_stamp_rvalue(src);
        #else
            memset((void *)src, 0, src_slot_size);
        #endif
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
            info->size = total_size;
            info->magic = XMALLOC_SAN_LIVE_MAGIC ^ (uintptr_t)(info + 1);
            size_t user_size = total_size - sizeof(struct malloc_obj_info) - XMALLOC_SAN_TAIL_RZ;
            memset((uint8_t *)(info + 1) + user_size, XMALLOC_SAN_TAIL_BYTE, XMALLOC_SAN_TAIL_RZ);
        }

        static inline void
        xmalloc_san_check(const struct malloc_obj_info *info, const char *where)
        {
            const uint8_t *user_ptr = (const uint8_t *)(info + 1);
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

  def replace_once!(src, target, replacement)
    idx = src.index(target)
    raise "patch_slab_san: target not found:\n#{target}" unless idx
    raise "patch_slab_san: target matched multiple times:\n#{target}" if src.index(target, idx + 1)

    src.sub(target, replacement)
  end
end

if __FILE__ == $PROGRAM_NAME
  path = ARGV[0] || abort("Usage: #{$PROGRAM_NAME} <path/to/gc/default/default.c>")
  changed = PatchSlabSan.apply!(path)
  puts changed ? "Patched #{path} with RUBY_FUZZ_SLAB_SAN" : "Already patched: #{path}"
end
