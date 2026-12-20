# frozen_string_literal: true

require "minitest/autorun"
require_relative "../bin/mutator_health"

class MutatorHealthTest < Minitest::Test
  def test_strip_header
    assert_equal "1 + 2", MutatorHealth.strip_header("\x00\x00\x03\x011 + 2".b)
    assert_equal "1 + 2", MutatorHealth.strip_header("\x00\x20\x03\x011 + 2".b)
    assert_equal "1 + 2", MutatorHealth.strip_header("1 + 2".b)
    assert_equal "1+2", MutatorHealth.strip_header("1+2".b)
  end

  def test_parse_trace_output
    sample = <<~TSV
      noise line
      TRACE\tok\t-\t0\t0\t0\t12\t/tmp/m000000
      TRACE\truntime_error\tNoMethodError\t0\t0\t0\t24\t/tmp/m000001
      TRACE\tsyntax_error\tSyntaxError\t0\t0\t0\t18\t/tmp/m000002
      TRACE\tbudget_hit\tInterrupt\t0\t0\t0\t30\t/tmp/m000003
    TSV
    recs = MutatorHealth.parse_trace_output(sample)
    assert_equal 4, recs.size
    assert_equal "ok", recs[0][:outcome]
    assert_equal "NoMethodError", recs[1][:exc_class]
    assert_equal "syntax_error", recs[2][:outcome]
    assert_equal "budget_hit", recs[3][:outcome]
  end

  def test_check_thresholds
    results = [
      { profile: "hybrid", samples: 100, parse_pct: 80.0, compile_pct: 79.0, traced: 100, ok_pct: 30.0, exec_pct: 78.0 }
    ]
    assert_empty MutatorHealth.check_thresholds(results, min_parse_pct: 75.0, min_compile_pct: 75.0, min_ok_pct: 25.0, min_exec_pct: 70.0)

    fails = MutatorHealth.check_thresholds(results, min_parse_pct: 85.0, min_ok_pct: 40.0)
    assert_equal 2, fails.size
    assert_match(/parse_pct/, fails[0])
    assert_match(/ok_pct/, fails[1])
  end

  def test_check_thresholds_fails_when_trace_missing_for_ok_gate
    results = [
      { profile: "hybrid", samples: 100, parse_pct: 80.0, compile_pct: 80.0, traced: 0, ok_pct: 0.0, exec_pct: 0.0 }
    ]
    fails = MutatorHealth.check_thresholds(results, min_ok_pct: 20.0)
    assert_equal 1, fails.size
    assert_match(/execution trace unavailable/, fails[0])
  end
end
