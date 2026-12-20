# frozen_string_literal: true

require "minitest/autorun"
require_relative "../../triage/lib/hir_equiv"
require_relative "../../triage/lib/cluster/formatter"
require_relative "../../triage/inspect"

class HirEquivTest < Minitest::Test
  def test_wrap_source_for_hir_preserves_magic_comments
    src = "# coding: binary\n# frozen_string_literal: true\nx = 1\n"
    wrapped = FuzzTriage::HirEquiv.wrap_source_for_hir(src, "__hir_0")
    lines = wrapped.lines
    assert_equal "# coding: binary\n", lines[0]
    assert_equal "# frozen_string_literal: true\n", lines[1]
    assert_match(/\Adef __hir_0\(__zjit_hir_skip_guard__\)\n\z/, lines[2])
    assert_equal "return if __zjit_hir_skip_guard__;\n", lines[3]
    assert_includes wrapped, "__hir_0(true)\n"
  end

  def test_compare_hirs_jump_merge_and_dead_const_equiv
    hir_parse_y = <<~HIR
      Initial HIR:
      fn __hir_0@(hir_0):1:
      bb1():
        EntryPoint interpreter
        v1:BasicObject = LoadSelf
        v2:NilClass = Const Value(nil)
        Jump bb3(v1, v2)
      bb3(v8:BasicObject, v9:NilClass):
        v13:NilClass = Const Value(nil)
        v25:ArrayExact = ToNewArray v9
        v30:BasicObject = Send v9, :|, v25 # SendFallbackReason: Uncategorized(opt_or)
        Jump bb6(v8, v30, v13)
      bb6(v35:BasicObject, v36:BasicObject, v37:NilClass):
        v46:NilClass = Const Value(nil)
        CheckInterrupts
        Return v46
    HIR

    hir_prism = <<~HIR
      Initial HIR:
      fn __hir_0@(hir_0):1:
      bb1():
        EntryPoint interpreter
        v1:BasicObject = LoadSelf
        v2:NilClass = Const Value(nil)
        Jump bb3(v1, v2)
      bb3(v8:BasicObject, v9:NilClass):
        v25:ArrayExact = ToNewArray v9
        v30:BasicObject = Send v9, :|, v25 # SendFallbackReason: Uncategorized(opt_or)
        v35:NilClass = Const Value(nil)
        CheckInterrupts
        Return v35
    HIR

    assert_equal "equiv", FuzzTriage::HirEquiv.compare_hirs(hir_parse_y, hir_prism)
  end

  def test_compare_hirs_string_concat_vs_copy_requires_matching_literals
    hir_parse_y = <<~HIR
      Initial HIR:
      fn __hir_0@(hir_0):1:
      bb1():
        EntryPoint interpreter
        v1:StringExact[VALUE(0xaaaa)] = Const Value(VALUE(0xaaaa))
        v2:StringExact = StringConcat v1
        Return v2
    HIR

    hir_prism = <<~HIR
      Initial HIR:
      fn __hir_0@(hir_0):1:
      bb1():
        EntryPoint interpreter
        v1:StringExact[VALUE(0xbbbb)] = Const Value(VALUE(0xbbbb))
        v2:StringExact = StringCopy v1
        Return v2
    HIR

    dis_same_a = "0000 putstring \"hello\"\n0002 concatstrings 1\n0004 leave\n"
    dis_same_b = "0000 putchilledstring \"hello\"\n0002 leave\n"
    dis_diff_b = "0000 putchilledstring \"world\"\n0002 leave\n"

    assert_equal "equiv", FuzzTriage::HirEquiv.compare_hirs(hir_parse_y, hir_prism, y_disasm: dis_same_a, p_disasm: dis_same_b)
    assert_equal "diff", FuzzTriage::HirEquiv.compare_hirs(hir_parse_y, hir_prism, y_disasm: dis_same_a, p_disasm: dis_diff_b)
    assert_equal "diff", FuzzTriage::HirEquiv.compare_hirs(hir_parse_y, hir_prism)
  end

  def test_compare_hirs_fresh_newarray_push_folding
    hir_parse_y = <<~HIR
      Initial HIR:
      fn __hir_0@(hir_0):1:
      bb1():
        EntryPoint interpreter
        v2:HashExact = NewHash
        v3:Fixnum[0] = Const Value(0)
        v4:ArrayExact = NewArray v2, v3
        Return v4
    HIR

    hir_prism = <<~HIR
      Initial HIR:
      fn __hir_0@(hir_0):1:
      bb1():
        EntryPoint interpreter
        v2:HashExact = NewHash
        v3:ArrayExact = NewArray v2
        v4:Fixnum[0] = Const Value(0)
        v5:CUInt64 = LoadField v3, :RBASIC_FLAGS@0x0
        v6:CUInt64 = GuardNoBitsSet v5, RUBY_FL_FREEZE=CUInt64(2048)
        ArrayPush v3, v4
        Return v3
    HIR

    assert_equal "equiv", FuzzTriage::HirEquiv.compare_hirs(hir_parse_y, hir_prism)
  end

  def test_compare_hirs_rejects_side_exit_child_iseq_and_real_diff
    hir_ok = "Initial HIR:\nfn __hir_0@(hir_0):1:\nbb1():\n  v1:BasicObject = LoadSelf\n  v2:BasicObject = Send v1, :w\n  Return v2\n"
    hir_side = "Initial HIR:\nfn __hir_0@(hir_0):1:\nbb1():\n  SideExit UnhandledYARVInsn(definemethod)\n"
    hir_child = "Initial HIR:\nfn __hir_0@(hir_0):1:\nbb1():\n  v1:BasicObject = LoadSelf\n  v2:BasicObject = Send v1, 0xffff1234, :m\n  Return v2\n"
    hir_diff = "Initial HIR:\nfn __hir_0@(hir_0):1:\nbb1():\n  v1:BasicObject = LoadSelf\n  v2:BasicObject = Send v1, :w\n  v3:BasicObject = Send v2, :<<\n  Return v3\n"

    assert_equal "side_exit", FuzzTriage::HirEquiv.compare_hirs(hir_ok, hir_side)
    assert_equal "diff", FuzzTriage::HirEquiv.compare_hirs(hir_child, hir_child)
    assert_equal "diff", FuzzTriage::HirEquiv.compare_hirs(hir_ok, hir_diff)
  end

  def test_hir_equiv_quirk_requires_all_disasm_diff_buckets
    all_equiv = {
      "group" => "diff_parse_y",
      "bucket_count" => 3,
      "digest_summary" => {
        "iseq_statuses" => { "disasm_diff" => 3 },
        "hir_statuses" => { "equiv" => 3 }
      }
    }
    mixed_hir = {
      "group" => "diff_parse_y",
      "bucket_count" => 3,
      "digest_summary" => {
        "iseq_statuses" => { "disasm_diff" => 3 },
        "hir_statuses" => { "equiv" => 2, "diff" => 1 }
      }
    }
    partial_checked = {
      "group" => "diff_parse_y",
      "bucket_count" => 3,
      "digest_summary" => {
        "iseq_statuses" => { "disasm_diff" => 3 },
        "hir_statuses" => { "equiv" => 2 }
      }
    }

    assert FuzzInspect.hir_equiv_quirk?(all_equiv)
    refute FuzzInspect.hir_equiv_quirk?(mixed_hir)
    refute FuzzInspect.hir_equiv_quirk?(partial_checked)
  end

  def test_representative_sort_key_promotes_non_equiv_bucket
    equiv_feat = { id: "ABRT/1", occurrences: 500, min_size_bytes: 10, digest: { "iseq_status" => "disasm_diff", "hir_status" => "equiv" } }
    diff_feat  = { id: "ABRT/2", occurrences: 1,   min_size_bytes: 40, digest: { "iseq_status" => "disasm_diff", "hir_status" => "diff" } }

    winner = [equiv_feat, diff_feat].min_by { |f| FuzzClustering::Formatter.representative_sort_key(f) }
    assert_equal "ABRT/2", winner[:id]
  end
end
