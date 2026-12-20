# frozen_string_literal: true

require "minitest/autorun"
require "fileutils"
require "open3"
require "rbconfig"
require "tmpdir"

require_relative "../../runtime/campaign"

class CampaignCommandsTest < Minitest::Test
  REPO_ROOT = File.expand_path("../..", __dir__)

  def setup
    RubyFuzzer::Campaign::Commands.reset!
  end

  def teardown
    RubyFuzzer::Campaign::Commands.reset!
  end

  def test_discovers_builtin_cmds
    RubyFuzzer::Campaign::Commands.discover!(fuzz_root: REPO_ROOT, reload: true)
    names = RubyFuzzer::Campaign::Commands.names
    %w[explore-crash stability-check queue-health mutator-health log-run].each do |cmd|
      assert_includes names, cmd
      refute_empty RubyFuzzer::Campaign::Commands[cmd].desc
      assert RubyFuzzer::Campaign::Commands.offline?(cmd)
    end
  end

  def test_project_cmd_overrides_framework_cmd
    Dir.mktmpdir do |dir|
      fw = File.join(dir, "fw")
      proj = File.join(dir, "proj")
      FileUtils.mkdir_p(File.join(fw, "cmds"))
      FileUtils.mkdir_p(File.join(proj, "fuzz", "cmds"))

      File.write(File.join(fw, "cmds", "hello.rb"), <<~RUBY)
        RubyFuzzer::Campaign.register_command("hello", desc: "from framework") { |_ctx, _argv| 1 }
      RUBY
      File.write(File.join(proj, "fuzz", "cmds", "hello.rb"), <<~RUBY)
        RubyFuzzer::Campaign.register_command("hello", desc: "from project") { |_ctx, _argv| 2 }
      RUBY

      RubyFuzzer::Campaign::Commands.discover!(fuzz_root: fw, project_root: proj)
      cmd = RubyFuzzer::Campaign::Commands["hello"]
      assert_equal "from project", cmd.desc
      assert_equal 2, cmd.handler.call({}, [])
    end
  end

  def test_extract_plugin_routing_opts_preserves_plugin_flags
    opts = {}
    argv = ["--run-id", "r123", "--fuzz-dir=/tmp/ws", "-c", "cluster-02", "-d", "60", "-w", "w0", "--help"]
    forwarded = RubyFuzzer::Campaign::CLI.extract_plugin_routing_opts!(argv, opts, instance: Object.new)

    assert_equal "r123", opts[:run_id]
    assert_equal "/tmp/ws", opts[:fuzz_dir]
    assert_nil opts[:campaign]
    assert_equal ["-c", "cluster-02", "-d", "60", "-w", "w0", "--help"], forwarded
  end

  def test_extract_plugin_routing_opts_accepts_campaign_flag_without_instance
    opts = {}
    argv = ["--campaign", "fuzz/campaign.rb", "-c", "cluster-02", "--hermetic"]
    forwarded = RubyFuzzer::Campaign::CLI.extract_plugin_routing_opts!(argv, opts, instance: nil)

    assert_equal "fuzz/campaign.rb", opts[:campaign]
    assert_equal true, opts[:hermetic]
    assert_equal ["-c", "cluster-02"], forwarded
  end

  def test_cli_help_lists_plugin_commands_and_forwards_plugin_help
    out, _err, st = Open3.capture3(
      RbConfig.ruby, File.join(REPO_ROOT, "bin", "campaign.rb"), "--help"
    )
    assert st.success?
    assert_includes out, "Plugin commands (cmds/ and fuzz/cmds/):"
    assert_includes out, "explore-crash"
    assert_includes out, "stability-check"

    out2, _err2, st2 = Open3.capture3(
      RbConfig.ruby, File.join(REPO_ROOT, "bin", "campaign.rb"),
      "explore-crash", "--campaign", File.join(REPO_ROOT, "campaigns", "json_hybrid.rb"), "--help"
    )
    assert st2.success?, "expected explore-crash --help to succeed, got: #{out2} #{_err2}"
    assert_includes out2, "Post-fuzzing crash exploration"
  end

  def test_project_local_plugin_runs_via_campaign_cli
    Dir.mktmpdir do |dir|
      FileUtils.mkdir_p(File.join(dir, "fuzz", "cmds"))
      File.write(File.join(dir, "fuzz", "cmds", "echo_args.rb"), <<~RUBY)
        RubyFuzzer::Campaign.register_command("echo-args", desc: "Echo args", requires_campaign: false) do |_ctx, argv|
          puts "GOT:\#{argv.join(',')}"
          0
        end
      RUBY

      out, err, st = Open3.capture3(
        { "FUZZ_PROJECT_ROOT" => dir },
        RbConfig.ruby, File.join(REPO_ROOT, "bin", "campaign.rb"),
        "echo-args", "-c", "cluster-07", "-d", "30", "--custom"
      )
      assert st.success?, "stderr: #{err}"
      assert_equal "GOT:-c,cluster-07,-d,30,--custom", out.strip
    end
  end
end
