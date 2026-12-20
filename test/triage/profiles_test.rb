# frozen_string_literal: true

require "minitest/autorun"
require_relative "../../triage/triage"

class FuzzProfilesTest < Minitest::Test
  def test_cruby_exec_header_minimization_minimizes_independent_byte2_bits
    prof = FuzzProfiles.fetch("cruby_exec")
    # Crash requires only 0x80 (GC.auto_compact) and 0x10 (specialized_instruction=false), with 0x0c == 0.
    hdr = [0x00, 0x20, 0xFF, 0x07]
    probes = 0
    try_hdr = lambda do |cand|
      probes += 1
      if cand[0] == 0x00 && (cand[1] == 0x00 || cand[1] == 0x20) && (cand[2] & 0x90) == 0x90
        hdr = cand.dup
        true
      else
        false
      end
    end

    prof.minimize_header(-> { hdr }, try_hdr)

    assert_equal [0x00, 0x00, 0x93, 0x01], hdr
    assert_operator probes, :<=, 7, "expected <= 7 probes for cruby_exec header minimization, got #{probes}"
  end

  def test_cruby_exec_env_filtering_and_verify_script_env
    prof = FuzzProfiles.fetch("cruby_exec")
    raw_env = {
      "FUZZ_CRUBY_ENGINE" => "yjit",
      "FUZZ_CRUBY_GC_VERIFY" => "2",
      "RUBY_BOX" => "1",
      "PRISM_MUTATOR_PROFILE" => "torture",
      "AFL_CUSTOM_MUTATOR_ONLY" => "1"
    }

    assert_equal(
      { "FUZZ_CRUBY_ENGINE" => "yjit", "FUZZ_CRUBY_GC_VERIFY" => "2", "RUBY_BOX" => "1" },
      prof.filter_worker_env(raw_env)
    )
    assert_equal(
      { "FUZZ_CRUBY_ENGINE" => "yjit", "FUZZ_CRUBY_GC_VERIFY" => "2", "RUBY_BOX" => "1" },
      prof.verify_script_env(raw_env)
    )
  end

  def test_cruby_exec_standalone_repro_command_decodes_box_jit_and_header_flags
    prof = FuzzProfiles.fetch("cruby_exec")
    cmd = prof.standalone_repro_command(
      rel_rb: "tmp/fuzz-cruby/report/triage/SEGV/abc/input.min.rb",
      worker_env: { "RUBY_BOX" => "1", "FUZZ_CRUBY_ENGINE" => "yjit" },
      fuzzer_cfg: { "vm_check" => true, "sanitizers" => ["asan"] },
      header_hex: "00008f01" # 0x80 (auto_compact) | 0x08 (fsl) | 0x04 (tco) | 0x03
    )

    assert_includes cmd, "RUBY_BOX=1 ruby --yjit --yjit-call-threshold=1 --yjit-verify-ctx --enable=frozen-string-literal"
    assert_includes cmd, "VM_CHECK_MODE=1"
    assert_includes cmd, "tailcall_optimization=true"
    assert_includes cmd, "GC.auto_compact=true"
    refute_includes cmd, "RLIMIT_AS="

    repro_cmd = prof.standalone_repro_command(
      rel_rb: "tmp/fuzz-cruby/report/triage/SEGV/abc/repro.rb",
      worker_env: { "RUBY_BOX" => "1", "FUZZ_CRUBY_ENGINE" => "zjit" },
      fuzzer_cfg: { "vm_check" => false, "sanitizers" => [] },
      header_hex: "00008f01"
    )
    assert_includes repro_cmd, "RUBY_BOX=1 ruby --zjit --zjit-call-threshold=1 tmp/fuzz-cruby/report/triage/SEGV/abc/repro.rb"
    refute_includes repro_cmd, "--enable=frozen-string-literal"
    assert_includes repro_cmd, "RLIMIT_AS=512MiB"
  end

  def test_cruby_exec_build_standalone_repro_script
    prof = FuzzProfiles.fetch("cruby_exec")

    # Plain payload with default header and no preloaded stdlib needs no wrapper.
    plain = "1 + 2\n"
    assert_equal plain.b, prof.build_standalone_repro_script(payload: plain, worker_env: {}, header_hex: "00000301")

    # Payload referencing preloaded stdlib + compile flags + GC_VERIFY=2 emits full wrapper.
    script = prof.build_standalone_repro_script(
      payload: "JSON.parse('[]'); ObjectSpace.count_objects\n",
      worker_env: { "FUZZ_CRUBY_GC_VERIFY" => "2" },
      header_hex: "00008f01" # auto_compact + frozen_string_literal + tailcall_optimization
    )
    assert_includes script, 'require "json"'
    assert_includes script, 'require "objspace"'
    refute_includes script, 'require "zlib"'
    assert_includes script, "GC.auto_compact = true"
    assert_includes script, "tailcall_optimization: true, frozen_string_literal: true"
    assert_includes script, "GC.verify_internal_consistency"
    assert_includes script, "GC.verify_compaction_references(toward: :empty, expand_heap: false)"

    # Non-UTF-8 / binary payload uses base64 so bytes are preserved losslessly.
    bin_payload = "# encoding: binary\n\"\xff\x00\"\n".b
    bin_script = prof.build_standalone_repro_script(
      payload: bin_payload,
      worker_env: {},
      header_hex: "00000701" # tailcall_optimization
    )
    assert_includes bin_script, '.pack("m0")'
    assert_includes bin_script, [bin_payload].pack("m0")
  end

  def test_cruby_exec_extract_payload_and_header
    cruby = FuzzProfiles.fetch("cruby_exec")

    payload, hdr = cruby.extract_payload_and_header("\x00\x00\x07\x01puts 1".b)
    assert_equal "puts 1".b, payload
    assert_equal "00000701", hdr
    assert_equal 0x04, cruby.decode_header_flags(hdr)

    payload2, hdr2 = cruby.extract_payload_and_header("\x00\x20\x0b\x01puts 2".b)
    assert_equal "puts 2".b, payload2
    assert_equal "00200b01", hdr2
    assert_equal 0x08, cruby.decode_header_flags(hdr2)

    # Headerless raw Ruby source (e.g. "4\r**80000000" or "fork in ...") must NOT be stripped.
    raw_rb = "4\r**80000000".b
    payload3, hdr3 = cruby.extract_payload_and_header(raw_rb)
    assert_equal raw_rb, payload3
    assert_equal "", hdr3
    assert_equal 0, cruby.decode_header_flags("340d2a2a")
  end

  def test_dependency_injection_with_custom_profile
    custom = Class.new(FuzzProfiles::Base) do
      def disable_lsan? = true
      def skip_hangs_by_default? = true
      def extra_triage_env = { "FUZZ_CUSTOM_KNOB" => "42" }
    end.new("custom")

    env = FuzzTriage.env_sanitizer_env(profile: custom)
    assert_includes env["ASAN_OPTIONS"], "detect_leaks=0"
    assert_equal "42", env["FUZZ_CUSTOM_KNOB"]
    assert FuzzTriage.skip_hangs_for_executable?(nil, profile: custom)
    refute FuzzTriage.skip_hangs_for_executable?(nil, profile: FuzzProfiles.fetch("prism_parse"))
  end
end
