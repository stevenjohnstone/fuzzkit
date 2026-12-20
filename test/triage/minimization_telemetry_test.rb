# frozen_string_literal: true

require "json"
require "minitest/autorun"
require "tmpdir"
require_relative "../../triage/triage"

class MinimizationTelemetryTest < Minitest::Test
  def test_build_bucket_metadata_includes_minimization_telemetry
    Dir.mktmpdir do |dir|
      min_path = File.join(dir, "input.min")
      File.binwrite(min_path, "\x00\x00\x03\x011+1\n".b)
      stats = {
        "raw_bytes" => 100,
        "ast_bytes" => 40,
        "ast_elapsed_ms" => 120,
        "byte_phase" => "halfempty",
        "byte_bytes" => 8,
        "byte_elapsed_ms" => 340,
        "header_minimized" => false,
        "final_bytes" => 8,
        "bytes_saved" => 92,
        "reduction_pct" => 92.0,
        "elapsed_ms" => 460,
        "skipped_reason" => nil
      }
      meta = FuzzTriage::MetadataBuilder.build_bucket_metadata(
        bucket_id: "ABRT/1234",
        reason: "ABRT",
        signature: "1234",
        reproducible: true,
        timed_out: false,
        executable: "fuzz.cruby.fast",
        crash_output: "[BUG] Aborted\n",
        minimized_input: min_path,
        raw_size_bytes: 100,
        raw_sha256: "a" * 64,
        minimized_matches_signature: true,
        minimization: stats,
        occurrences: { "count" => 1 },
        triage_dir: dir
      )
      assert_equal stats, meta["minimization"]
    end
  end

  def test_known_quirk_matches_for_pre_minimization_skip
    rules = FuzzKnownIssues.load
    probe_bucket = {
      "reason" => "ABRT",
      "verify_profile" => "cruby_exec",
      "symptom" => {
        "headline" => "fuzz.rb:2: [BUG] Aborted at 0x000003e800001234",
        "preamble_lines" => ["memory allocation of 26624 bytes failed"]
      },
      "frames" => [],
      "input" => { "source_preview" => "Psych.parse_stream('a')" }
    }
    matched = FuzzKnownIssues.match_bucket(probe_bucket, rules: rules)
    assert matched, "expected cruby-rust-oom-abort quirk to match"
    assert_equal "quirk", matched["kind"]
    assert_equal "cruby-rust-oom-abort", matched["id"]
  end
end
