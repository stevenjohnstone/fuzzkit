# frozen_string_literal: true

require_relative "../lib/autorun"
require_relative "../../runtime/topology"
require_relative "../../runtime/corpus"
require_relative "../../triage/lib/verify_profile"
require_relative "../../triage/cluster"
require_relative "../../harnesses/cruby/patch_slab_san"

class CrubyExecTopologyTest < Minitest::Test
  def fuzz_root
    File.expand_path("../..", __dir__)
  end

  def test_cruby_campaign_validates_and_plans_workers
    ir, = RubyFuzzer::Topology.load_ir(File.join(fuzz_root, "campaigns", "cruby.rb"), fuzz_root: fuzz_root)

    assert_equal "cruby-exec", ir["name"]
    assert_equal "ruby", ir.dig("sources", "cruby", "kind")
    assert_equal "cruby_exec", ir.dig("fuzzers", "fuzz.cruby.vmcheck", "shape")
    assert_equal true, ir.dig("fuzzers", "fuzz.cruby.vmcheck", "vm_check")
    assert_equal "both", ir.dig("fuzzers", "fuzz.cruby.vmcheck", "jit")
    assert_equal true, ir.dig("fuzzers", "fuzz.ijon.cruby.fast", "ijon")
    assert_equal "cmplog", ir.dig("fuzzers", "fuzz.cruby.cmplog", "afl")
    assert_equal 6, ir["fuzzers"].size
    assert_equal 18, ir["workers"].size

    plan = RubyFuzzer::Topology.compile_plan(ir, fuzz_root: fuzz_root)
    launch = RubyFuzzer::Topology.plan_launch(plan, fuzz_root: fuzz_root)

    main_w = launch["workers"].find { |w| w["id"] == "main" }
    refute_nil main_w
    afl = main_w["afl_launch"]
    assert_includes afl["env_prefix"], "PRISM_MUTATOR_HEADER_BYTES=4"
    assert_includes afl["env_prefix"], "PRISM_MUTATOR_RUNTIME=1"
    assert_includes afl["env_prefix"], "FUZZ_CRUBY_ENGINE=interp"
    assert_includes afl["afl_args_pre_input"], "1000+"
    assert_includes afl["afl_args_pre_input"], "516"

    yjit_w = launch["workers"].find { |w| w["id"] == "yjit-1" }
    zjit_w = launch["workers"].find { |w| w["id"] == "zjit-1" }
    gc_w = launch["workers"].find { |w| w["id"] == "gc" }
    assert_includes yjit_w.dig("afl_launch", "env_prefix"), "FUZZ_CRUBY_ENGINE=yjit"
    assert_includes zjit_w.dig("afl_launch", "env_prefix"), "FUZZ_CRUBY_ENGINE=zjit"
    assert_includes gc_w.dig("afl_launch", "env_prefix"), "FUZZ_CRUBY_GC_VERIFY=2"

    # Isolated 2 KB large-input island with one-way peer_import from afl/main
    large_w = launch["workers"].find { |w| w["id"] == "large" }
    refute_nil large_w
    assert_includes large_w.dig("afl_launch", "afl_args_pre_input"), "2052"
    peer_link = launch.dig("staging", "peer_import_links").find { |pi| pi["alias"] == "peer_main" }
    refute_nil peer_link
    assert peer_link["target_queue"].end_with?("/main/queue")

    arm32_w = launch["workers"].find { |w| w["id"] == "arm32" }
    refute_nil arm32_w
    assert_equal "/usr/bin/qemu-arm", arm32_w.dig("afl_launch", "target_cmd", 0)
    assert_includes arm32_w.dig("afl_launch", "afl_args_pre_input"), "2000+"
    arm32_peer = launch.dig("staging", "peer_import_links").find { |pi| pi["alias"] == "peer_main_arm32" }
    refute_nil arm32_peer
    assert arm32_peer["target_queue"].end_with?("/main/queue")

    cpop = launch["corpus_populations"].find { |cp| cp["id"] == "corpus_cruby" }
    refute_nil cpop
    refute_nil cpop["fixtures_dir"]
    refute_nil cpop["ruby_dir"]
  end

  def test_cruby_triage_profile_and_cluster_group
    assert FuzzVerifyProfile.cruby_exec_bucket?(executable: "/tmp/bin/fuzz.cruby.asan")
    assert FuzzVerifyProfile.cruby_exec_bucket?(executable: "/tmp/bin/fuzz.cruby.yjit")
    assert FuzzVerifyProfile.cruby_exec_bucket?(executable: "/tmp/bin/fuzz.cruby.zjit")
    assert_equal "cruby_exec", FuzzVerifyProfile.bucket_verify_profile(reason: "SEGV", executable: "/tmp/bin/fuzz.cruby.asan")

    oracle = FuzzClustering::Features.oracle_family({ "verify_profile" => "cruby_exec" })
    assert_equal "cruby_crash", oracle
    assert_equal "cruby_crash", FuzzClustering::Formatter.cluster_group_for_oracle(oracle)
  end

  def test_cruby_bootstraptest_seed_extraction
    Dir.mktmpdir do |dir|
      bdir = File.join(dir, "bootstraptest")
      FileUtils.mkdir_p(bdir)
      File.write(File.join(bdir, "test_sample.rb"), <<~RUBY)
        assert_equal '42', %q{
          a = 20 + 22
          a.to_s
        }
        assert_normal_exit <<~'END'
          10.times { |i| i * 2 }
        END
      RUBY

      seeds = RubyFuzzer::Corpus.extract_cruby_test_seeds(dir, 512)
      assert_equal 2, seeds.size
      assert seeds.any? { |_, body| body.include?("20 + 22") }
      assert seeds.any? { |_, body| body.include?("10.times") }
    end
  end
end

class PatchSlabSanTest < Minitest::Test
  def create_mock_cruby_tree(root)
    FileUtils.mkdir_p(File.join(root, "gc", "default"))
    FileUtils.mkdir_p(File.join(root, "include", "ruby", "internal", "core"))

    File.write(File.join(root, "gc", "default", "default.c"), <<~'C')
      #ifndef CALC_EXACT_MALLOC_SIZE
      # define CALC_EXACT_MALLOC_SIZE 0
      #endif
      #else
      # ifndef RVALUE_OVERHEAD
      #  define RVALUE_OVERHEAD 0
      # endif
      #endif
      struct heap_page {
          bits_t age_bits[HEAP_PAGE_BITMAP_LIMIT * RVALUE_AGE_BIT_COUNT];
      };
      static inline void
      gc_sweep_plane(rb_objspace_t *objspace, rb_heap_t *heap, uintptr_t p, bits_t bitset, struct gc_sweep_context *ctx)
      {
          do {
              if (bitset & 1) {
                  switch (BUILTIN_TYPE(vp)) {
                    case T_MOVED:
                      break;
                    default:
                      if (!rb_gc_obj_needs_cleanup_p(vp)) {
                          (void)VALGRIND_MAKE_MEM_UNDEFINED((void*)p, slot_size);
                          RBASIC(vp)->flags = 0;
                          gc_sweep_register_free_slot(&regions, p, slot_size);
                          gc_report(3, objspace, "page_sweep: %s (fast path) is freed\n", rb_obj_info(vp));
                          freed_slots++;
                      }
                      else {
                          if (RB_UNLIKELY(ctx->defer_thread_unsafe_local_sweep)) {
                              if (gc_defer_thread_unsafe_free(objspace, vp,
                                                              &ctx->trigger_thread_unsafe_sweep_postponed_job)) {
                                  (void)VALGRIND_MAKE_MEM_UNDEFINED((void*)p, slot_size);
                                  RBASIC(vp)->flags = 0;
                                  gc_sweep_register_free_slot(&regions, p, slot_size);
                                  freed_slots++;
                              }
                          }
                          if (gc_obj_free(objspace, vp)) {
                              (void)VALGRIND_MAKE_MEM_UNDEFINED((void*)p, slot_size);
                              RBASIC(vp)->flags = 0;
                              gc_sweep_register_free_slot(&regions, p, slot_size);
                              gc_report(3, objspace, "page_sweep: %s is freed\n", rb_obj_info(vp));
                              freed_slots++;
                          }
                      }
                      break;
                  }
              }
      #if GC_SWEEP_DOWNWARDS
              p -= slot_size;
      #endif
          } while (bitset);
      }
      void heap_add_page(void) {
          page->flags.body_zeroed = FALSE;

          struct free_region *region = (struct free_region *)start;
      }
      void newobj_init(void) {
          RBASIC(obj)->flags = flags;
          *((VALUE *)&RBASIC(obj)->klass) = klass;
      }
      void gc_obj_free(void) {
          bool freed = rb_gc_obj_free(objspace, obj);
      }
      void verify_internal_consistency_i(void) {
                  if (gc_slot_live_object_p(objspace, obj)) {
                      /* count objects */
                  }
      }
      void gc_move(void) {
          /* Move the object */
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
      }
      void heap_page_free(void) {
          heap_page_body_free(page->body, page->arena);
          free(page);
      }
      void gc_mark(void) {
          if (gc_skip_foreign_object_p(objspace, obj)) {
              return;
          }
      }
      void rb_gc_impl_writebarrier(void *objspace_ptr, VALUE a, VALUE b) {
          if (RB_UNLIKELY(RB_FL_TEST_RAW(a, RUBY_FL_SHAREABLE)) &&
                  !RB_FL_TEST_RAW(b, RUBY_FL_SHAREABLE)) {
              GC_ASSERT(!gc_foreign_object_p(objspace, b));
              struct heap_page *bpage = GET_HEAP_PAGE(b);
              if (!_MARKED_IN_BITMAP(bpage->shref_bits, bpage, b)) {
                  _MARK_IN_BITMAP(bpage->shref_bits, bpage, b);
                  bpage->flags.has_shref_objects = TRUE;
              }
          }
          else {
              GC_ASSERT((!gc_foreign_object_p(objspace, a)) || RB_FL_TEST_RAW(a, RUBY_FL_SHAREABLE));
              GC_ASSERT((!gc_foreign_object_p(objspace, b)) || RB_FL_TEST_RAW(b, RUBY_FL_SHAREABLE));
          }
      }
      void
      rb_gc_impl_obj_became_shareable(void *objspace_ptr, VALUE obj)
      {
          /* An object becomes shareable on its owner thread, so this page update is
           * single-writer. */
          struct heap_page *page = GET_HEAP_PAGE(obj);
      }
      void rb_gc_impl_writebarrier_unprotect(void *objspace_ptr, VALUE obj) {
          GC_ASSERT(!RB_FL_TEST_RAW(obj, RUBY_FL_SHAREABLE));

          if (RVALUE_WB_UNPROTECTED(objspace, obj)) {
              return;
          }
      }
      void rb_gc_impl_writebarrier_remember(void *objspace_ptr, VALUE obj) {
          if (RB_LIKELY(!gc_foreign_object_p(objspace, obj))) {
              gc_report(1, objspace, "rb_gc_writebarrier_remember: %s\n", rb_obj_info(obj));
          }
      }
      struct malloc_obj_info { /* 4 words */
          size_t size;
      };
      void objspace_malloc_prepare(void) {
      #if CALC_EXACT_MALLOC_SIZE
          size += sizeof(struct malloc_obj_info);
      #endif
      }
      void objspace_malloc_fixup(void) {
      #if CALC_EXACT_MALLOC_SIZE
          {
              struct malloc_obj_info *info = mem;
              info->size = size;
              mem = info + 1;
          }
      #endif
      }
      void rb_gc_impl_free(void) {
          ptr = info;
          old_size = info->size;
      #endif
          old_size = objspace_malloc_size(ptr);
      }
      void rb_gc_impl_realloc(void) {
              struct malloc_obj_info *info = (struct malloc_obj_info *)ptr - 1;
              new_size += sizeof(struct malloc_obj_info);
              ptr = info;
      #if CALC_EXACT_MALLOC_SIZE
          {
              struct malloc_obj_info *info = mem;
              info->size = new_size;
              mem = info + 1;
          }
      #endif
      }
    C

    File.write(File.join(root, "include", "ruby", "internal", "core", "rstring.h"), <<~'C')
      #define RSTRING(obj)            RBIMPL_CAST((struct RString *)(obj))
      static inline char *
      RSTRING_PTR(VALUE str)
      {
          char *ptr = RB_FL_TEST_RAW(str, RSTRING_NOEMBED) ? RSTRING(str)->as.heap.ptr : RSTRING(str)->as.embed.ary;
          return ptr;
      }
      static inline char *
      RSTRING_END(VALUE str)
      {
          char *ptr = RB_FL_TEST_RAW(str, RSTRING_NOEMBED) ? RSTRING(str)->as.heap.ptr : RSTRING(str)->as.embed.ary;
          return ptr;
      }
    C

    File.write(File.join(root, "include", "ruby", "internal", "core", "rarray.h"), <<~'C')
      #define RARRAY(obj)            RBIMPL_CAST((struct RArray *)(obj))
      static inline rb_len_t
      RARRAY_EMBED_LEN(VALUE ary)
      {
          RBIMPL_ASSERT_TYPE(ary, RUBY_T_ARRAY);
          return 0;
      }
      static inline rb_len_t
      rb_array_len(VALUE a)
      {
          RBIMPL_ASSERT_TYPE(a, RUBY_T_ARRAY);
          return 0;
      }
      static inline const VALUE *
      rb_array_const_ptr(VALUE a)
      {
          RBIMPL_ASSERT_TYPE(a, RUBY_T_ARRAY);
          return 0;
      }
    C

    File.write(File.join(root, "include", "ruby", "internal", "core", "rtypeddata.h"), <<~'C')
      #define RTYPEDDATA(obj)              RBIMPL_CAST((struct RTypedData *)(obj))
    C

    File.write(File.join(root, "gc.c"), <<~'C')
      static void gc_ref_update_array(void *objspace, VALUE v) {
          if (ARY_SHARED_P(v)) {
              if (RB_TYPE_P(new_root, T_ARRAY) && ARY_EMBED_P(new_root) && new_root != old_root) {
                  size_t offset = (size_t)(RARRAY(v)->as.heap.ptr - RARRAY(old_root)->as.ary);
                  GC_ASSERT(RARRAY(v)->as.heap.ptr >= RARRAY(old_root)->as.ary);
                  RARRAY(v)->as.heap.ptr = RARRAY(new_root)->as.ary + offset;
              }
          }
      }
    C
  end

  def test_apply_patches_default_c_and_type_check_headers_idempotently
    Dir.mktmpdir do |dir|
      create_mock_cruby_tree(dir)
      default_c = File.join(dir, "gc", "default", "default.c")

      assert_equal true, PatchSlabSan.apply!(default_c)
      assert_equal false, PatchSlabSan.apply!(default_c)
      assert_equal false, PatchSlabSan.apply!(dir)

      c_src = File.read(default_c)
      assert_includes c_src, "rb_slab_san_type_fail("
      assert_includes c_src, "slab_san_stamp_rvalue("
      assert_includes c_src, "xmalloc_san_check("
      assert_includes c_src, "asan_poison_memory_region(ov, RVALUE_OVERHEAD)"
      assert_includes c_src, "asan_poison_memory_region(tail, XMALLOC_SAN_TAIL_RZ)"
      assert_includes c_src, "asan_unpoison_memory_region(page->body, HEAP_PAGE_SIZE, false)"
      assert_includes c_src, "memcpy((void *)dest, (void *)src, MIN(src_slot_size, slot_size) - RVALUE_OVERHEAD);"
      assert_includes c_src, "bits_t quarantine_bits[HEAP_PAGE_BITMAP_LIMIT];"
      assert_includes c_src, "slab_san_quarantine_slot(sweep_page, vp, slot_size);"
      assert_includes c_src, "slab_san_release_quarantined_slot(sweep_page, vp, slot_size);"
      assert_includes c_src, "slab_san_check_quarantined_slot(GET_HEAP_PAGE(obj), obj, stride, \"verify_internal_consistency\");"
      assert_includes c_src, "Ractor ownership violation (local gc_mark)"
      assert_includes c_src, "Ractor ownership violation (writebarrier_unprotect)"
      assert_includes c_src, "Ractor ownership violation (writebarrier_remember)"
      assert_includes c_src, "Ractor ownership violation (obj_became_shareable)"

      rstring_h = File.read(File.join(dir, "include", "ruby", "internal", "core", "rstring.h"))
      assert_includes rstring_h, "rbimpl_slab_san_rstring("
      assert_includes rstring_h, "SLAB_SAN_TYPE_CHECK"
      assert_includes rstring_h, "RSTRING_PTR(VALUE str)\n{\n    (void)RSTRING(str);"
      assert_includes rstring_h, "RSTRING_END(VALUE str)\n{\n    (void)RSTRING(str);"

      rarray_h = File.read(File.join(dir, "include", "ruby", "internal", "core", "rarray.h"))
      assert_includes rarray_h, "rbimpl_slab_san_rarray("
      assert_includes rarray_h, "rb_array_len(VALUE a)\n{\n    RBIMPL_ASSERT_TYPE(a, RUBY_T_ARRAY);\n    (void)RARRAY(a);"

      rtypeddata_h = File.read(File.join(dir, "include", "ruby", "internal", "core", "rtypeddata.h"))
      assert_includes rtypeddata_h, "rbimpl_slab_san_rtypeddata("
      assert_includes rtypeddata_h, "RUBY_T_DATA"
    end
  end
end
