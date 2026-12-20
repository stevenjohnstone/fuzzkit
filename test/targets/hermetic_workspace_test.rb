# frozen_string_literal: true

require_relative "../lib/autorun"

require "json"
require "tmpdir"
require_relative "../../runtime/campaign"

class HermeticWorkspaceTest < Minitest::Test
  CR = RubyFuzzer::Campaign::ContainerRuntime
  WB = RubyFuzzer::Campaign::WorkspaceBackend

  def with_env(overrides)
    saved = {}
    overrides.each do |k, v|
      saved[k] = ENV.key?(k) ? ENV[k] : :__unset__
      v.nil? ? ENV.delete(k) : ENV[k] = v
    end
    yield
  ensure
    saved.each do |k, v|
      v == :__unset__ ? ENV.delete(k) : ENV[k] = v
    end
  end

  def test_allowlist_excludes_private_and_heavy_paths
    %w[bugs TODO.md .git tmp build].each do |excluded|
      refute_includes WB::REPO_ALLOWLIST, excluded
    end
    %w[bin campaigns container dict harnesses report runtime seeds tools triage topology.schema.json].each do |included|
      assert_includes WB::REPO_ALLOWLIST, included
    end
  end

  def test_hermetic_mount_args_have_no_host_bind_mounts
    with_env("FUZZ_CONTAINER_RUNTIME" => "container", "FUZZ_CCACHE" => "1", "FUZZ_SHARED_CACHE" => "1") do
      hv = WB::HermeticVolume.new(run_id: "psych-123", image: "ruby-fuzzer")
      args = hv.mount_args({}, plan: {})
      assert_equal "ruby-fuzz-run-psych-123", hv.volume_name
      assert_equal [
        "-v", "ruby-fuzzer-ccache:/ccache",
        "-v", "ruby-fuzz-run-psych-123:/ruby-fuzzer",
        "-v", "ruby-fuzzer-cache:/ruby-fuzzer/tmp/ruby-afl-cache"
      ], args
      args.each_slice(2) do |_flag, spec|
        src = spec.split(":", 2).first
        refute src.start_with?("/"), "expected named volume, got host path: #{spec}"
      end

      fuzz_args = hv.mount_args({}, plan: {}, include_caches: false)
      assert_equal ["-v", "ruby-fuzz-run-psych-123:/ruby-fuzzer"], fuzz_args
    end
  end

  def test_bind_mount_uses_host_fuzz_root
    with_env("FUZZ_CONTAINER_RUNTIME" => "docker", "FUZZ_CCACHE" => "0") do
      Dir.mktmpdir("rf-root") do |root|
        bm = WB::BindMount.new
        args = bm.mount_args({ fuzz_root: root }, plan: {})
        assert_equal ["-v", "#{root}:/ruby-fuzzer"], args
      end
    end
  end

  def test_capability_checks_reject_unsupported_mode
    remote_only = Struct.new(:binary).new("remote-vm")
    def remote_only.supports_bind_mounts? = false
    def remote_only.supports_volumes? = true

    CR.register("remote-only", remote_only)
    with_env("FUZZ_CONTAINER_RUNTIME" => "remote-only") do
      assert_raises(RubyFuzzer::Campaign::CampaignError) { WB::BindMount.new.mount_args({ fuzz_root: "/tmp" }, plan: {}) }
      refute_empty WB::HermeticVolume.new(run_id: "r1", image: "img").mount_args({}, plan: {})
    end
  ensure
    CR.unregister("remote-only")
  end

  def test_parse_apple_and_docker_volumes
    apple_json = JSON.generate([{
      "id" => "ruby-fuzz-run-abc",
      "configuration" => {
        "name" => "ruby-fuzz-run-abc",
        "creationDate" => "2026-12-18T10:00:00Z",
        "sizeInBytes" => 1_073_741_824,
        "labels" => { "ruby_fuzzer.campaign" => "psych", "ruby_fuzzer.run_id" => "abc" }
      }
    }])
    av = CR.parse_apple_volumes(apple_json)
    assert_equal 1, av.size
    assert_equal "ruby-fuzz-run-abc", av.first["name"]
    assert_equal "abc", av.first["run_id"]
    assert_equal "psych", av.first["campaign"]

    dv = CR.parse_docker_volumes("ruby-fuzz-run-xyz\truby_fuzzer.campaign=oj,ruby_fuzzer.run_id=xyz\n")
    assert_equal 1, dv.size
    assert_equal "xyz", dv.first["run_id"]
    assert_equal "oj", dv.first["campaign"]
  end

  def test_run_id_generation_and_push_pull_cmds
    rid = WB.generate_run_id("Psych Hybrid!")
    assert_match(/\Apsych-hybrid-\d{8}-\d{6}-[0-9a-f]{6}\z/, rid)

    with_env("FUZZ_CONTAINER_RUNTIME" => "container", "FUZZ_CONTAINER_CPUS" => "2", "FUZZ_CONTAINER_MEMORY" => "2G") do
      pcmd = CR.push_tar_cmd(volume: "ruby-fuzz-run-r1", image: "ruby-fuzzer")
      assert_equal "container", pcmd[0]
      assert_includes pcmd, "ruby-fuzz-run-r1:/vol"
      refute_includes pcmd, "setarch"
      assert_includes pcmd, "-i"
    end
  end
end
