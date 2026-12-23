# frozen_string_literal: true

require "minitest/autorun"

require_relative "../../triage/lib/config"
require_relative "../../triage/lib/signature"
require_relative "../../triage/lib/crash_parser"
require_relative "../../triage/lib/cluster/constants"
require_relative "../../triage/lib/cluster/features"
require_relative "../../triage/lib/cluster/similarity"

class JitDiffTriageTest < Minitest::Test
  YJIT_CHECKTYPE_OUTPUT = <<~OUT
    [BUG] [jit-diff] interp vs yjit mismatch:
      interp: EXC|TypeError|OUT(0):""
      yjit:   EXC|NoMethodError|OUT(0):""
    -e: [BUG] Aborted at 0x000003e80000004b
  OUT

  YJIT_ASET_VAL_OUTPUT = <<~OUT
    [BUG] [jit-diff] interp vs yjit mismatch:
      interp: OK|Ary(2)[Hsh(0){},Integer:2]|Ary(2)[Hsh(0){},Integer:2]|OUT(0):""
      yjit:   OK|Ary(2)[Hsh(2){Str(UTF-8,1):"a"=>Integer:1},Integer:2]|Ary(2)[Hsh(2){Str(UTF-8,1):"a"=>Integer:1},Integer:2]|OUT(0):""
    -e: [BUG] Aborted at 0x000003e800000063
  OUT

  YJIT_ASET_VAL_OUTPUT_2 = <<~OUT
    [BUG] [jit-diff] interp vs yjit mismatch:
      interp: OK|Ary(2)[Hsh(0){},Integer:99]|Ary(2)[Hsh(0){},Integer:99]|OUT(0):""
      yjit:   OK|Ary(2)[Hsh(1){Str(UTF-8,1):"z"=>Integer:7},Integer:99]|Ary(2)[Hsh(1){Str(UTF-8,1):"z"=>Integer:7},Integer:99]|OUT(0):""
    -e: [BUG] Aborted at 0x000003e800001234
  OUT

  ZJIT_PRIV_EQ_OUTPUT = <<~OUT
    [BUG] [jit-diff] interp vs zjit mismatch:
      interp: OK|Symbol::ok|Symbol::ok|OUT(0):""
      zjit:   OK|Symbol::ok|CERR:NoMethodError|OUT(0):""
    -e: [BUG] Aborted at 0x000003e80000056b
  OUT

  PEEPHOLE_COMPAT_OUTPUT = <<~OUT
    [BUG] [jit-diff] interp vs peephole mismatch:
      interp: OK|Symbol::until|Symbol::until|OUT(0):""
      peephole:   EXC|Encoding::CompatibilityError|OUT(0):""
    -e: [BUG] Aborted at 0x000003e800000131
  OUT

  CHILD_SEGV_OUTPUT = <<~OUT
    fuzz.rb:3: [BUG] Segmentation fault at 0x00000000004ad0b4
    ruby 4.1.0dev (2026-12-23) +PRISM [aarch64-linux]
    [BUG] [jit-diff] interp child crashed with signal 11
    -e: [BUG] Aborted at 0x000003e8000000bd
  OUT

  def test_signature_extracts_structured_jit_diff_invariant
    assert_equal(
      "INVARIANT[jit_diff]: mode=yjit interp=EXC:TypeError other=EXC:NoMethodError",
      FuzzTriage::Signature.extract_jit_diff_invariant(YJIT_CHECKTYPE_OUTPUT)
    )
    assert_equal(
      "INVARIANT[jit_diff]: mode=yjit interp=OK:Ary other=OK:Ary",
      FuzzTriage::Signature.extract_jit_diff_invariant(YJIT_ASET_VAL_OUTPUT)
    )
    assert_equal(
      "INVARIANT[jit_diff]: mode=zjit interp=OK:Symbol other=CERR:NoMethodError",
      FuzzTriage::Signature.extract_jit_diff_invariant(ZJIT_PRIV_EQ_OUTPUT)
    )
    assert_equal(
      "INVARIANT[jit_diff]: mode=peephole interp=OK:Symbol other=EXC:Encoding::CompatibilityError",
      FuzzTriage::Signature.extract_jit_diff_invariant(PEEPHOLE_COMPAT_OUTPUT)
    )
    assert_nil FuzzTriage::Signature.extract_jit_diff_invariant(CHILD_SEGV_OUTPUT)
  end

  def test_signature_compute_deduplicates_same_diff_and_separates_distinct_diffs
    sig_val_1 = FuzzTriage::Signature.compute(YJIT_ASET_VAL_OUTPUT)
    sig_val_2 = FuzzTriage::Signature.compute(YJIT_ASET_VAL_OUTPUT_2)
    sig_checktype = FuzzTriage::Signature.compute(YJIT_CHECKTYPE_OUTPUT)
    sig_zjit = FuzzTriage::Signature.compute(ZJIT_PRIV_EQ_OUTPUT)
    sig_peephole = FuzzTriage::Signature.compute(PEEPHOLE_COMPAT_OUTPUT)

    assert_equal sig_val_1, sig_val_2
    refute_equal sig_val_1, sig_checktype
    refute_equal sig_checktype, sig_zjit
    refute_equal sig_zjit, sig_peephole
  end

  def test_crash_parser_populates_jit_diff_invariant_and_headline
    parsed = FuzzTriage::CrashParser.parse_crash_output(YJIT_CHECKTYPE_OUTPUT)
    sym = parsed["symptom"]

    assert_equal "INVARIANT[jit_diff]: mode=yjit interp=EXC:TypeError other=EXC:NoMethodError", sym["headline"]
    assert_equal "jit_diff", sym.dig("invariant", "namespace")
    assert_equal(
      { "mode" => "yjit", "interp" => "EXC:TypeError", "other" => "EXC:NoMethodError" },
      sym.dig("invariant", "fields")
    )

    child = FuzzTriage::CrashParser.parse_crash_output(CHILD_SEGV_OUTPUT)
    assert_nil child.dig("symptom", "invariant")
    assert_includes child.dig("symptom", "headline"), "Segmentation fault"
  end

  def test_clustering_separates_distinct_jit_diff_outcomes_and_merges_identical_ones
    feat = lambda do |id, output|
      parsed = FuzzTriage::CrashParser.parse_crash_output(output)
      bucket = {
        "bucket_id" => id,
        "reason" => "ABRT",
        "signature" => FuzzTriage::Signature.compute(output),
        "verify_profile" => "cruby_exec",
        "symptom" => parsed["symptom"],
        "frames" => [
          { "depth" => 0, "func" => "abort", "scope" => "external" },
          { "depth" => 1, "func" => "main", "file" => "harnesses/cruby/cruby_exec.c", "line" => 1379, "scope" => "external" }
        ],
        "occurrences" => { "count" => 1 }
      }
      FuzzClustering::Features.build_bucket_feature(bucket, { enabled: false }, {})
    end

    f_checktype = feat.call("b1", YJIT_CHECKTYPE_OUTPUT)
    f_aset_1 = feat.call("b2", YJIT_ASET_VAL_OUTPUT)
    f_aset_2 = feat.call("b3", YJIT_ASET_VAL_OUTPUT_2)
    f_zjit = feat.call("b4", ZJIT_PRIV_EQ_OUTPUT)
    f_child = feat.call("b5", CHILD_SEGV_OUTPUT)

    assert_equal "jit_diff:yjit:EXC:TypeError_vs_EXC:NoMethodError", f_checktype[:oracle]
    assert_equal "jit_diff:yjit:OK:Ary_vs_OK:Ary", f_aset_1[:oracle]
    assert_equal "cruby_crash", f_child[:oracle]

    assert_equal 0.0, FuzzClustering::Similarity.pair_similarity(f_checktype, f_aset_1)
    assert_equal 0.0, FuzzClustering::Similarity.pair_similarity(f_checktype, f_zjit)
    assert_equal 0.0, FuzzClustering::Similarity.pair_similarity(f_checktype, f_child)
    assert_operator FuzzClustering::Similarity.pair_similarity(f_aset_1, f_aset_2), :>, 0.9
  end
end
