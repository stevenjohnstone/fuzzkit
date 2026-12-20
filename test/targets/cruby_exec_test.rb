# frozen_string_literal: true

require_relative "../lib/autorun"
require_relative "../../runtime/topology"
require_relative "../../runtime/corpus"
require_relative "../../triage/lib/verify_profile"
require_relative "../../triage/cluster"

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
