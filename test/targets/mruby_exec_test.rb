# frozen_string_literal: true

require_relative "../lib/autorun"
require_relative "../../runtime/topology"
require_relative "../../runtime/corpus"
require_relative "../../triage/lib/verify_profile"
require_relative "../../triage/cluster"

class MrubyExecTopologyTest < Minitest::Test
  def fuzz_root
    File.expand_path("../..", __dir__)
  end

  def test_mruby_campaign_validates_and_plans_20_workers
    ir, = RubyFuzzer::Topology.load_ir(File.join(fuzz_root, "campaigns", "mruby.rb"), fuzz_root: fuzz_root)

    assert_equal "mruby-exec", ir["name"]
    assert_equal "mruby", ir.dig("sources", "mruby", "kind")
    assert_equal "mruby_exec", ir.dig("fuzzers", "fuzz.mruby", "shape")
    assert_equal "mruby_exec", ir.dig("fuzzers", "fuzz.mruby.fast", "shape")
    assert_equal true, ir.dig("fuzzers", "fuzz.ijon.mruby", "ijon")
    assert_equal true, ir.dig("fuzzers", "fuzz.ijon.mruby.asan", "ijon")
    assert_equal "arm32", ir.dig("fuzzers", "fuzz.mruby.arm32", "arch")
    assert_equal "ppc", ir.dig("fuzzers", "fuzz.mruby.ppc", "arch")
    assert_equal ["-DMRB_NAN_BOXING"], ir.dig("fuzzers", "fuzz.mruby.nanbox", "cflags")
    assert_equal 20, ir["workers"].size

    plan = RubyFuzzer::Topology.compile_plan(ir, fuzz_root: fuzz_root)
    launch = RubyFuzzer::Topology.plan_launch(plan, fuzz_root: fuzz_root)

    main_w = launch["workers"].find { |w| w["id"] == "mruby-ast-main" }
    refute_nil main_w
    afl = main_w["afl_launch"]
    assert_includes afl["env_prefix"], "PRISM_MUTATOR_HEADER_BYTES=4"
    assert_includes afl["afl_args_pre_input"], "1000+"
    assert_includes afl["afl_args_pre_input"], "516"

    # Cross-arch 32-bit LE (arm32) and 32-bit BE (ppc) workers launch under QEMU
    arm_w = launch["workers"].find { |w| w["id"] == "mruby-arm32" }
    ppc_w = launch["workers"].find { |w| w["id"] == "mruby-ppc" }
    refute_nil arm_w
    refute_nil ppc_w
    assert_equal "/usr/bin/qemu-arm", arm_w.dig("cross_oracle", "qemu_bin")
    assert_equal "/usr/arm-linux-gnueabihf", arm_w.dig("cross_oracle", "sysroot")
    assert_equal "/usr/bin/qemu-arm", arm_w.dig("afl_launch", "target_cmd", 0)
    assert_includes arm_w.dig("afl_launch", "env_prefix"), "__AFL_PERSISTENT=1"
    assert_includes arm_w.dig("afl_launch", "env_prefix"), "AFL_SKIP_BIN_CHECK=1"

    assert_equal "/usr/bin/qemu-ppc", ppc_w.dig("cross_oracle", "qemu_bin")
    assert_equal "/usr/powerpc-linux-gnu", ppc_w.dig("cross_oracle", "sysroot")
    assert_equal "/usr/bin/qemu-ppc", ppc_w.dig("afl_launch", "target_cmd", 0)

    # Isolated 4 KB large-input island with one-way peer_import from afl/mruby-ast-main
    large_w = launch["workers"].find { |w| w["id"] == "mruby-large" }
    refute_nil large_w
    assert_includes large_w.dig("afl_launch", "afl_args_pre_input"), "4100"
    peer_link = launch.dig("staging", "peer_import_links").find { |pi| pi["alias"] == "peer_mruby_main" }
    refute_nil peer_link
    assert peer_link["target_queue"].end_with?("/mruby-ast-main/queue")
  end

  def test_mruby_triage_profile_and_cluster_group
    assert FuzzVerifyProfile.mruby_exec_bucket?(executable: "/tmp/bin/fuzz.mruby")
    assert FuzzVerifyProfile.mruby_exec_bucket?(executable: "/tmp/bin/fuzz.mruby.arm32")
    assert FuzzVerifyProfile.mruby_exec_bucket?(executable: "/tmp/bin/fuzz.mruby.ppc")
    assert_nil FuzzVerifyProfile.cross_oracle_kind(executable: "/tmp/bin/fuzz.mruby.arm32")
    assert_nil FuzzVerifyProfile.cross_oracle_kind(executable: "/tmp/bin/fuzz.mruby.ppc")
    assert_equal "arm32", FuzzVerifyProfile.mruby_cross_arch(executable: "/tmp/bin/fuzz.mruby.arm32")
    assert_equal "ppc", FuzzVerifyProfile.mruby_cross_arch(executable: "/tmp/bin/fuzz.mruby.ppc")
    assert_nil FuzzVerifyProfile.mruby_cross_arch(executable: "/tmp/bin/fuzz.mruby")
    assert_equal "mruby_exec", FuzzVerifyProfile.bucket_verify_profile(reason: "SEGV", executable: "/tmp/bin/fuzz.mruby")

    oracle = FuzzClustering::Features.oracle_family({ "verify_profile" => "mruby_exec" })
    assert_equal "mruby_crash", oracle
    assert_equal "mruby_crash", FuzzClustering::Formatter.cluster_group_for_oracle(oracle)
    assert_equal "mruby_crash", FuzzClustering::Features.oracle_family({ "verify_profile" => "mruby_exec_ppc" })
  end

  def test_mruby_campaign_coverage_pairs_include_mruby
    ir, = RubyFuzzer::Topology.load_ir(File.join(fuzz_root, "campaigns", "mruby.rb"), fuzz_root: fuzz_root)
    pairs = RubyFuzzer::Topology.coverage_pairs(ir, fuzz_root: fuzz_root)
    by_id = pairs.each_with_object({}) { |p, h| h[p["id"]] = p }

    assert_includes by_id.keys, "mruby__native"
    assert_equal "mruby", by_id["mruby__native"]["source_kind"]
    assert_equal 19, by_id["mruby__native"]["workers"].size

    wpairs = RubyFuzzer::Topology.worker_coverage_pairs(ir, fuzz_root: fuzz_root)
    assert_equal ["mruby__native"], wpairs["mruby-ast-main"]
    assert_equal ["mruby__native"], wpairs["mruby-arm32"]
    assert_equal ["mruby__native"], wpairs["mruby-ppc"]
  end

  def test_mruby_cmplog_runtime_dict_and_corpus_generator
    ir, = RubyFuzzer::Topology.load_ir(File.join(fuzz_root, "campaigns", "mruby.rb"), fuzz_root: fuzz_root)
    assert_equal "cmplog", ir.dig("fuzzers", "fuzz.mruby.cmplog", "afl")
    assert_equal ["mruby"], ir.dig("generators", "corpus_mruby", "extra_sources")

    plan = RubyFuzzer::Topology.compile_plan(ir, fuzz_root: fuzz_root)
    launch = RubyFuzzer::Topology.plan_launch(plan, fuzz_root: fuzz_root)

    main_w = launch["workers"].find { |w| w["id"] == "mruby-ast-main" }
    main_args = main_w.dig("afl_launch", "afl_args_pre_input")
    assert main_args[main_args.index("-x") + 1].end_with?("/dict/runtime.dict")
    assert_includes main_w.dig("afl_launch", "env_prefix"), "PRISM_MUTATOR_RUNTIME=1"

    sem_w = launch["workers"].find { |w| w["id"] == "mruby-ijon-2" }
    assert_includes sem_w.dig("afl_launch", "env_prefix"), "PRISM_MUTATOR_PROFILE=semantic"

    mmopt_w = launch["workers"].find { |item| item["id"] == "mruby-mmopt" }
    assert_equal "fuzz.mruby.cmplog", mmopt_w.dig("afl_launch", "cmplog_name")
    assert_includes mmopt_w.dig("afl_launch", "afl_args_pre_input"), "-c"

    cpop = launch["corpus_populations"].find { |cp| cp["id"] == "corpus_mruby" }
    refute_nil cpop
    refute_nil cpop["fixtures_dir"]
    refute_nil cpop["mruby_dir"]
  end

  def test_mruby_assert_body_rewriter
    src = <<~RUBY
      assert_equal 42, [1, 2].size
      assert_pack "m0", "QQ==", ["A"]
      assert_raise(TypeError) { 1 + "a" }
      assert_true ("a".."z").cover?("m")
    RUBY
    out = RubyFuzzer::Corpus.rewrite_mruby_assert_body(src)
    assert_includes out, "(42) == ([1, 2].size)"
    assert_includes out, '((["A"]).pack("m0"); ("QQ==").unpack("m0"))'
    assert_includes out, 'begin; 1 + "a"; rescue; end'
    assert_includes out, '("a".."z").cover?("m")'
  end
end
