# frozen_string_literal: true

require_relative "../lib/autorun"

require "fileutils"
require "json"
require "tmpdir"
require_relative "../../runtime/campaign"

class ContainerRuntimeTest < Minitest::Test
  CR = RubyFuzzer::Campaign::ContainerRuntime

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

  def test_autodetect_prefers_container_and_falls_back_to_docker
    Dir.mktmpdir("ct-path") do |empty_dir|
      with_env("FUZZ_CONTAINER_RUNTIME" => nil, "RUBY_AFL_RUNTIME" => nil, "PATH" => empty_dir) do
        assert_equal "docker", CR.runtime_name
        refute CR.apple_container?
      end
      with_env("FUZZ_CONTAINER_RUNTIME" => "auto", "RUBY_AFL_RUNTIME" => nil, "PATH" => empty_dir) do
        assert_equal "docker", CR.runtime_name
      end

      fake_container = File.join(empty_dir, "container")
      File.write(fake_container, "#!/bin/sh\n")
      File.chmod(0o755, fake_container)

      with_env("FUZZ_CONTAINER_RUNTIME" => nil, "RUBY_AFL_RUNTIME" => nil, "PATH" => empty_dir) do
        assert_equal "container", CR.runtime_name
        assert CR.apple_container?
      end
      with_env("FUZZ_CONTAINER_RUNTIME" => "docker", "PATH" => empty_dir) do
        assert_equal "docker", CR.runtime_name
      end
    end

    with_env("FUZZ_CONTAINER_RUNTIME" => "podman") do
      assert_equal "podman", CR.binary
    end
    with_env("FUZZ_CONTAINER_RUNTIME" => "bogus") do
      assert_raises(RubyFuzzer::Campaign::CampaignError) { CR.runtime_name }
    end
  end

  def test_custom_registered_adapter
    adapter = Struct.new(:binary).new("firecracker-cli")
    def adapter.stop_cmd(name, timeout: 30) = [binary, "halt", name, timeout.to_s]

    CR.register("firecracker", adapter)
    with_env("FUZZ_CONTAINER_RUNTIME" => "firecracker") do
      assert_equal "firecracker", CR.runtime_name
      assert_equal "firecracker-cli", CR.binary
      assert_equal %w[firecracker-cli halt vm-1 10], CR.stop_cmd("vm-1", timeout: 10)
    end
  ensure
    CR.unregister("firecracker")
  end

  def test_docker_and_apple_run_cmd
    with_env("FUZZ_CONTAINER_RUNTIME" => "docker", "FUZZ_CONTAINER_CPUS" => nil, "FUZZ_CONTAINER_MEMORY" => nil) do
      cmd = CR.run_cmd(image: "ruby-fuzzer", cmd_args: ["echo", "hi"], detach: true, name: "rf-1",
                       labels: { "ruby_fuzzer.campaign" => "psych" }, tmpfs_flags: ["--tmpfs", "/tmp"])
      assert_equal "docker", cmd[0]
      assert_includes cmd, "--security-opt"
      assert_includes cmd, "seccomp=unconfined"
      refute_includes cmd, "--progress"
      refute cmd.any? { |a| a == "FUZZ_IN_CONTAINER=1" }
      assert_equal ["ruby-fuzzer", "setarch", "-R", "echo", "hi"], cmd.last(5)
    end

    with_env("FUZZ_CONTAINER_RUNTIME" => "container", "FUZZ_CONTAINER_CPUS" => "6", "FUZZ_CONTAINER_MEMORY" => "8G") do
      cmd = CR.run_cmd(image: "ruby-fuzzer", cmd_args: ["echo", "hi"], detach: true, name: "rf-1",
                       labels: { "ruby_fuzzer.campaign" => "psych" })
      assert_equal "container", cmd[0]
      assert_includes cmd, "--init"
      assert_includes cmd, "--progress"
      assert_includes cmd, "none"
      refute_includes cmd, "--security-opt"
      assert_includes cmd, "6"
      assert_includes cmd, "8G"
      assert_includes cmd, "FUZZ_IN_CONTAINER=1"
    end
  end

  def test_build_exec_stop_and_logs_cmd
    with_env("FUZZ_CONTAINER_RUNTIME" => "container", "FUZZ_CONTAINER_CPUS" => "8", "FUZZ_CONTAINER_MEMORY" => "12G") do
      bcmd = CR.build_cmd(image: "ruby-fuzzer", containerfile: "container/Containerfile", context: "container", build_args: { "A" => "1" })
      assert_equal ["container", "build", "-c", "8", "-m", "12G", "--progress", "plain", "--build-arg", "A=1", "-t", "ruby-fuzzer", "-f", "container/Containerfile", "container"], bcmd
      assert_equal ["container", "exec", "-it", "rf-1", "sh"], CR.exec_cmd("rf-1", ["sh"], interactive: true, tty: true)
      assert_equal ["container", "exec", "-i", "-w", "/ruby-fuzzer", "-e", "A=1", "rf-1", "sh"], CR.exec_cmd("rf-1", ["sh"], interactive: true, workdir: "/ruby-fuzzer", env: { "A" => "1" })
      rcmd = CR.run_cmd(image: "ruby-fuzzer", cmd_args: ["sh"], ports: ["127.0.0.1:8080:8080"])
      assert_includes rcmd, "-p"
      assert_includes rcmd, "127.0.0.1:8080:8080"
      assert_equal ["container", "stop", "-t", "15", "rf-1"], CR.stop_cmd("rf-1", timeout: 15)
      assert_equal ["container", "logs", "-f", "-n", "50", "rf-1"], CR.logs_cmd("rf-1", args: ["-f", "--tail", "50"])
    end
  end

  def test_parse_apple_image_id_and_containers
    img_json = JSON.generate([{
      "id" => "abc123",
      "configuration" => { "descriptor" => { "digest" => "sha256:deadbeef" } }
    }])
    assert_equal "sha256:deadbeef", CR.parse_apple_image_id(img_json)
    assert_equal "abc123", CR.parse_apple_image_id(JSON.generate({ "id" => "abc123" }))

    ls_json = JSON.generate([
      {
        "id" => "ruby-fuzzer-psych-1",
        "configuration" => {
          "id" => "ruby-fuzzer-psych-1",
          "labels" => { "ruby_fuzzer.campaign" => "psych", "ruby_fuzzer.workspace" => "/tmp/ws" }
        },
        "status" => { "state" => "running", "startedDate" => "2026-12-18T10:00:00Z" }
      }
    ])
    parsed = CR.parse_apple_containers(ls_json)
    assert_equal 1, parsed.size
    assert_equal({
      "name" => "ruby-fuzzer-psych-1",
      "status" => "running",
      "running_for" => "2026-12-18T10:00:00Z",
      "campaign" => "psych",
      "workspace" => "/tmp/ws"
    }, parsed.first)
  end

  def test_in_docker_honors_env_marker
    with_env("FUZZ_IN_CONTAINER" => "1") do
      assert RubyFuzzer::Campaign.in_docker?
    end
  end

  def test_pull_and_tag_commands_for_docker_and_apple_container
    rt = RubyFuzzer::Campaign::ContainerRuntime
    with_env("FUZZ_CONTAINER_RUNTIME" => "docker", "FUZZ_PLATFORM" => nil) do
      assert_equal ["docker", "pull", "ghcr.io/org/img:latest"], rt.pull_cmd("ghcr.io/org/img:latest")
      assert_equal ["docker", "tag", "ghcr.io/org/img:latest", "ruby-fuzzer"], rt.tag_cmd("ghcr.io/org/img:latest", "ruby-fuzzer")
    end

    with_env("FUZZ_CONTAINER_RUNTIME" => "docker", "FUZZ_PLATFORM" => "linux/amd64") do
      assert_equal ["docker", "pull", "--platform", "linux/amd64", "ghcr.io/org/img:latest"], rt.pull_cmd("ghcr.io/org/img:latest")
    end

    with_env("FUZZ_CONTAINER_RUNTIME" => "container", "FUZZ_PLATFORM" => "linux/arm64") do
      assert_equal ["container", "image", "pull", "--progress", "none", "--platform", "linux/arm64", "ghcr.io/org/img:latest"], rt.pull_cmd("ghcr.io/org/img:latest")
      assert_equal ["container", "image", "tag", "ghcr.io/org/img:latest", "ruby-fuzzer"], rt.tag_cmd("ghcr.io/org/img:latest", "ruby-fuzzer")
    end
  end

  def test_should_pull_registry_image_guards
    Dir.mktmpdir do |tmp|
      with_env("FUZZ_IMAGE_PULL" => nil, "FUZZ_DOCKER_IMAGE" => nil, "FUZZ_REGISTRY_IMAGE" => nil) do
        assert RubyFuzzer::Campaign.should_pull_registry_image?(fuzz_root: tmp, image: "ruby-fuzzer", force: false, ruby_git_ref: "", prism_git_ref: "")
        refute RubyFuzzer::Campaign.should_pull_registry_image?(fuzz_root: tmp, image: "ruby-fuzzer", force: true, ruby_git_ref: "", prism_git_ref: "")
        refute RubyFuzzer::Campaign.should_pull_registry_image?(fuzz_root: tmp, image: "ruby-fuzzer", force: false, ruby_git_ref: "abc123", prism_git_ref: "")
      end
      with_env("FUZZ_IMAGE_PULL" => "0") do
        refute RubyFuzzer::Campaign.should_pull_registry_image?(fuzz_root: tmp, image: "ruby-fuzzer", force: false, ruby_git_ref: "", prism_git_ref: "")
      end
    end
  end

  def test_campaign_dsl_container_directive_and_compile
    Dir.mktmpdir("ct-dsl") do |tmp|
      campaign_rb = File.join(tmp, "custom.rb")
      File.write(campaign_rb, <<~RUBY)
        RubyFuzzer.campaign "cruby-layered-test" do
          container containerfile: "container/Containerfile.cruby",
                    image: "fuzzkit-cruby:latest",
                    context: ".",
                    build_args: { RUST_VERSION: "1.88.0" }
          workspace "tmp/fuzz-test"
          prism :p, ref: "HEAD"
          corpus_generator :c, source: :p, fuzzer: "fuzz"
          fuzzer "fuzz", shape: :prism_parse, source: :p
          sync_group "afl"
          worker :main, fuzzer: "fuzz", sync_group: "afl", afl_role: :main do
            seeds from: :c
          end
        end
      RUBY

      ir, _path = RubyFuzzer::Topology.load_ir(campaign_rb)
      assert_equal({
        "image" => "fuzzkit-cruby:latest",
        "containerfile" => "container/Containerfile.cruby",
        "context" => ".",
        "build_args" => { "RUST_VERSION" => "1.88.0" }
      }, ir["container"])

      RubyFuzzer::Topology.validate_ir!(ir)
      plan = RubyFuzzer::Topology.compile_plan(ir)
      assert_equal ir["container"], plan["container"]
    end
  end

  def test_image_config_for_default_derived_and_env_override
    fuzz_root = File.expand_path("../..", __dir__)
    with_env("FUZZ_DOCKER_IMAGE" => nil) do
      default_cfg = RubyFuzzer::Campaign.image_config_for({ fuzz_root: fuzz_root, plan: {} })
      assert_equal "ruby-fuzzer", default_cfg[:image]
      assert_equal File.join(fuzz_root, "container/Containerfile"), default_cfg[:containerfile]
      refute default_cfg[:derived]

      cruby_cfg = RubyFuzzer::Campaign.image_config_for(
        {
          fuzz_root: fuzz_root,
          plan: {
            "name" => "cruby-exec",
            "container" => {
              "containerfile" => "container/Containerfile.cruby",
              "image" => "fuzzkit-cruby:latest",
              "build_args" => { "RUBY_GIT_REF" => "deadbeef" }
            }
          }
        }
      )
      assert_equal "fuzzkit-cruby:latest", cruby_cfg[:image]
      assert_equal File.join(fuzz_root, "container/Containerfile.cruby"), cruby_cfg[:containerfile]
      assert_equal({ "RUBY_GIT_REF" => "deadbeef" }, cruby_cfg[:build_args])
      assert cruby_cfg[:derived]

      auto_tag_cfg = RubyFuzzer::Campaign.image_config_for(
        {
          fuzz_root: fuzz_root,
          plan: {
            "name" => "My Custom App",
            "container" => { "containerfile" => "container/Containerfile.cruby" }
          }
        }
      )
      assert_equal "ruby-fuzzer-containerfile.cruby:latest", auto_tag_cfg[:image]
      assert auto_tag_cfg[:derived]
    end

    with_env("FUZZ_DOCKER_IMAGE" => "custom/override:dev") do
      over_cfg = RubyFuzzer::Campaign.image_config_for(
        {
          fuzz_root: fuzz_root,
          plan: { "container" => { "containerfile" => "container/Containerfile.cruby", "image" => "fuzzkit-cruby:latest" } }
        }
      )
      assert_equal "custom/override:dev", over_cfg[:image]
      refute over_cfg[:derived]
    end
  end

  def test_ensure_docker_image_derived_dry_run_builds_base_then_child
    fuzz_root = File.expand_path("../..", __dir__)
    with_env("FUZZ_CONTAINER_RUNTIME" => "docker", "FUZZ_DOCKER_IMAGE" => nil, "FUZZ_IMAGE_PULL" => "0") do
      ctx = {
        fuzz_root: fuzz_root,
        plan: {
          "name" => "cruby-exec",
          "container" => {
            "containerfile" => "container/Containerfile.cruby",
            "image" => "fuzzkit-cruby:latest"
          }
        }
      }
      out, _err = capture_io do
        RubyFuzzer::Campaign.ensure_docker_image!(fuzz_root: fuzz_root, ctx: ctx, force: true, dry_run: true)
      end
      lines = out.lines.map(&:strip)
      assert_equal 2, lines.size, "Expected base image build followed by derived build, got: #{lines.inspect}"
      assert_includes lines[0], "-t ruby-fuzzer"
      assert_includes lines[0], "container/Containerfile"
      refute_includes lines[0], "Containerfile.cruby"
      assert_includes lines[1], "-t fuzzkit-cruby:latest"
      assert_includes lines[1], "Containerfile.cruby"
      assert_includes Shellwords.split(lines[1]), "BASE_IMAGE=ruby-fuzzer"
    end
  end
end
