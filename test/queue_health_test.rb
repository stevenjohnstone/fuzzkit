# frozen_string_literal: true

require "minitest/autorun"
require "json"
require_relative "../bin/queue_health"

class QueueHealthTest < Minitest::Test
  def test_trace_parser_parses_valid_lines_and_ignores_noise
    raw = <<~OUT
      some stray stdout
      TRACE\tok\t-\t120\t3\t45\t64\t/work/tmp/fuzz-mruby/afl/w1/queue/id:000001
      TRACE\truntime_error\tTypeError\t42\t2\t30\t50\t/work/tmp/fuzz-mruby/afl/w1/queue/id:000002
      TRACE\tsyntax_error\tSyntaxError\t0\t0\t12\t10\t/work/tmp/fuzz-mruby/afl/w1/queue/id:000003
      TRACE\tbudget_hit\tException\t5001\t8\t90\t80\t/work/tmp/fuzz-mruby/afl/w1/queue/id:000004
      TRACE\talloc_cap\tNoMemoryError\t210\t4\t100\t70\t/work/tmp/fuzz-mruby/afl/w1/queue/id:000005
    OUT

    recs = QueueHealth::TraceParser.parse_output(raw)
    assert_equal 5, recs.size
    assert_equal "ok", recs[0][:outcome]
    assert_equal 120, recs[0][:ops]
    assert_equal "TypeError", recs[1][:exc_class]
    assert_equal "alloc_cap", recs[4][:outcome]
  end

  def test_stats_summarize_and_profile_detection
    recs = [
      { outcome: "ok", exc_class: "-", ops: 100, ci_depth: 2, live_objs: 40, bytes: 30, path: "a" },
      { outcome: "runtime_error", exc_class: "TypeError", ops: 50, ci_depth: 5, live_objs: 35, bytes: 25, path: "b" },
      { outcome: "runtime_error", exc_class: "TypeError", ops: 80, ci_depth: 3, live_objs: 38, bytes: 28, path: "c" },
      { outcome: "runtime_error", exc_class: "ArgumentError", ops: 200, ci_depth: 4, live_objs: 50, bytes: 40, path: "d" },
      { outcome: "syntax_error", exc_class: "SyntaxError", ops: 0, ci_depth: 0, live_objs: 10, bytes: 12, path: "e" }
    ]

    s = QueueHealth::Stats.summarize_records(recs)
    assert_equal 5, s[:total]
    assert_equal 4, s[:executed]
    assert_equal 1, s[:counts]["ok"]
    assert_equal 3, s[:counts]["runtime_error"]
    assert_equal 1, s[:counts]["syntax_error"]
    assert_equal({ "TypeError" => 2, "ArgumentError" => 1 }, s[:exc_counts])
    assert_equal 5, s[:max_ci]
    assert_equal 100, s[:median_ops]

    assert_equal "semantic", QueueHealth::Stats.profile_for_worker(
      "mutator" => "libprismmutator.so",
      "env" => { "PRISM_MUTATOR_PROFILE" => "semantic", "PRISM_MUTATOR_RUNTIME" => "1" }
    )
    assert_equal "hybrid", QueueHealth::Stats.profile_for_worker(
      "mutator" => "libprismmutator.so",
      "env" => { "PRISM_MUTATOR_RUNTIME" => "1" }
    )
    assert_equal "syntax", QueueHealth::Stats.profile_for_worker(
      "mutator" => "libprismmutator.so",
      "env" => {}
    )
    assert_equal "havoc/other", QueueHealth::Stats.profile_for_worker(
      "env" => { "PRISM_MUTATOR_RUNTIME" => "1" }
    )
  end

  def test_formatter_table_and_json
    row_a = {
      id: "w-sem",
      profile: "semantic",
      records: [
        { outcome: "ok", exc_class: "-", ops: 150, ci_depth: 4, live_objs: 50, bytes: 40, path: "a" },
        { outcome: "runtime_error", exc_class: "TypeError", ops: 60, ci_depth: 2, live_objs: 30, bytes: 20, path: "b" }
      ]
    }
    row_a[:summary] = QueueHealth::Stats.summarize_records(row_a[:records])

    row_b = {
      id: "w-hyb",
      profile: "hybrid",
      records: [
        { outcome: "syntax_error", exc_class: "SyntaxError", ops: 0, ci_depth: 0, live_objs: 10, bytes: 10, path: "c" }
      ]
    }
    row_b[:summary] = QueueHealth::Stats.summarize_records(row_b[:records])

    table = QueueHealth::Formatter.format_table([row_a, row_b], top_n: 5, mode_label: "mutated-only (excl. orig:)")
    assert_includes table, "By Mutator Profile"
    assert_includes table, "semantic"
    assert_includes table, "hybrid"
    assert_includes table, "TypeError"

    parsed = JSON.parse(QueueHealth::Formatter.format_json([row_a, row_b], top_n: 5, mutated_only: true))
    assert_equal 3, parsed.dig("overall", "total")
    assert_equal 1, parsed.dig("overall", "exc_counts", "TypeError")
    assert_equal %w[w-sem], parsed.dig("by_profile", "semantic", "workers")
  end
end
