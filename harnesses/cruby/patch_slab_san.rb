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
