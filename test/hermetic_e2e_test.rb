# frozen_string_literal: true

require_relative "lib/autorun"

require "fileutils"
require "json"
require "open3"
require "securerandom"
require "tmpdir"

require_relative "../runtime/campaign"

# End-to-end hermetic volume-per-run test against the lightweight
# `campaigns/ruby_afl_selftest.rb` obstacle course (3 fuzzers, no external git
# clones). Opt-in via `TEST_HERMETIC_E2E=1` (or `make test-hermetic-e2e`).
class HermeticE2ETest < Minitest::Test
  REPO_ROOT = File.expand_path("..", __dir__)
  CAMPAIGN_BIN = File.join(REPO_ROOT, "bin", "campaign.rb")
  CAMPAIGN_FILE = File.join(REPO_ROOT, "campaigns", "ruby_afl_selftest.rb")

  def run_cli(*args, env: {})
    full_env = {
      "FUZZ_VOLUME_SIZE" => "4G",
      "FUZZ_CONTAINER_CPUS" => "4",
      "FUZZ_CONTAINER_MEMORY" => "4G",
      "FUZZ_PROGRESS" => "plain"
    }.merge(env)
    Open3.capture3(full_env, RbConfig.ruby, CAMPAIGN_BIN, *args, chdir: REPO_ROOT)
  end

  def test_selftest_hermetic_run_report_coverage_pull
    skip "Set TEST_HERMETIC_E2E=1 to run the live hermetic container E2E test" unless ENV["TEST_HERMETIC_E2E"] == "1"

    img = RubyFuzzer::Campaign.default_image
    img_id = RubyFuzzer::Campaign::ContainerRuntime.image_id(img)
    skip "Container image '#{img}' not available on runtime '#{RubyFuzzer::Campaign::ContainerRuntime.runtime_name}'" unless img_id && !img_id.empty?

    run_id = "selftest-e2e-#{SecureRandom.hex(4)}"
    host_ws = File.join(REPO_ROOT, "tmp", "fuzz-ruby-afl-selftest")
    host_ws_existed = File.exist?(host_ws)

    # 1. Start detached hermetic run (sync -> build -> fuzz)
    out, err, st = run_cli(
      "run", CAMPAIGN_FILE,
      "--hermetic", "--run-id", run_id,
      "--detach", "--no-post"
    )
    assert st.success?, "hermetic run failed:\nSTDOUT:\n#{out}\nSTDERR:\n#{err}"

    # 2. Verify `runs` lists it as running
    runs_out, runs_err, runs_st = run_cli("runs", "--json")
    assert runs_st.success?, "runs --json failed: #{runs_err}"
    runs = JSON.parse(runs_out)
    entry = runs.find { |r| r["run_id"] == run_id }
    refute_nil entry, "expected run_id '#{run_id}' in runs: #{runs.inspect}"
    assert_equal "running", entry["status"]

    # 3. Verify allowlist isolation (via exec into running container)
    iso_out, iso_err, iso_st = run_cli(
      "exec", "--run-id", run_id, "--",
      "sh", "-c", "test -f bin/campaign.rb && ! test -e bugs && ! test -e TODO.md && ! test -e .git && echo ISO_OK"
    )
    assert iso_st.success?, "exec isolation check failed: #{iso_err}"
    assert_includes iso_out, "ISO_OK"

    # Let fuzzers execute briefly and trigger calibrated obstacle-course crashes
    sleep 8

    # 4. Stop cleanly and run post-run report (triage + LLVM coverage + HTML)
    stop_out, stop_err, stop_st = run_cli("stop", "--run-id", run_id, "--report")
    assert stop_st.success?, "stop --report failed:\nSTDOUT:\n#{stop_out}\nSTDERR:\n#{stop_err}"

    # 5. Pull compact artifacts and validate all expected outputs
    Dir.mktmpdir("hermetic-e2e-pull-") do |pull_dir|
      pull_out, pull_err, pull_st = run_cli("pull", "--run-id", run_id, "--out-dir", pull_dir)
      assert pull_st.success?, "pull failed:\nSTDOUT:\n#{pull_out}\nSTDERR:\n#{pull_err}"

      meta_path = File.join(pull_dir, "run.meta.json")
      assert_path_exists meta_path
      meta = JSON.parse(File.read(meta_path))
      assert_equal run_id, meta["run_id"]

      ws_dir = File.join(pull_dir, "tmp", "fuzz-ruby-afl-selftest")
      assert_path_exists File.join(ws_dir, "build", "fuzz.versions.json")

      html_path = File.join(ws_dir, "report", "index.html")
      assert_path_exists html_path
      assert_operator File.size(html_path), :>, 1024, "expected non-empty report/index.html"

      cov_path = File.join(ws_dir, "report", "coverage", "coverage.json")
      assert_path_exists cov_path
      assert_kind_of Hash, JSON.parse(File.read(cov_path))

      stats_files = Dir.glob(File.join(ws_dir, "afl*", "*", "fuzzer_stats"))
      refute_empty stats_files, "expected fuzzer_stats in pulled artifacts"
      total_execs = stats_files.sum { |p| File.read(p)[/^execs_done\s*:\s*(\d+)/, 1].to_i }
      total_crashes = stats_files.sum { |p| File.read(p)[/^saved_crashes\s*:\s*(\d+)/, 1].to_i }
      assert_operator total_execs, :>, 0, "expected execs_done > 0 across workers"

      clusters_path = File.join(ws_dir, "report", "triage", "clusters.json")
      if total_crashes > 0 || File.exist?(clusters_path)
        triage_files = Dir.glob(File.join(ws_dir, "report", "**", "*")).sort.map { |p| p.delete_prefix("#{ws_dir}/") }
        assert_path_exists clusters_path, "expected triage/clusters.json when saved_crashes=#{total_crashes}\nreport files: #{triage_files.inspect}\nstop_out:\n#{stop_out}\nstop_err:\n#{stop_err}"
        assert_kind_of Hash, JSON.parse(File.read(clusters_path))
      end
    end

    # 6. Host workspace must remain untouched
    refute File.exist?(host_ws), "hermetic run unexpectedly created host workspace #{host_ws}" unless host_ws_existed
  ensure
    if run_id
      run_cli("rm-run", "--run-id", run_id)
      FileUtils.rm_f(Dir.glob(File.join(Dir.tmpdir, "ruby-fuzzer-run-#{run_id}.*")))
    end
  end
end
