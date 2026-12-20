# frozen_string_literal: true

require "fileutils"
require "json"
require "minitest/autorun"
require "tmpdir"
require_relative "../../triage/lib/crash_explorer"

class CrashExplorerTest < Minitest::Test
  def sample_cruby_topology
    {
      "fuzzers" => {
        "fuzz.cruby.sand" => {
          "id" => "fuzz.cruby.sand",
          "shape" => "cruby_exec",
          "vm_check" => true,
          "sanitizers" => %w[asan ubsan],
          "afl" => "sand"
        },
        "fuzz.cruby.vmcheck" => {
          "id" => "fuzz.cruby.vmcheck",
          "shape" => "cruby_exec",
          "vm_check" => true,
          "sanitizers" => ["ubsan"],
          "afl" => "pcguard",
          "ijon" => true
        },
        "fuzz.ijon.cruby.fast" => {
          "id" => "fuzz.ijon.cruby.fast",
          "shape" => "cruby_exec",
          "vm_check" => false,
          "sanitizers" => [],
          "afl" => "pcguard",
          "ijon" => true
        },
        "fuzz.cruby.fast" => {
          "id" => "fuzz.cruby.fast",
          "shape" => "cruby_exec",
          "vm_check" => false,
          "sanitizers" => [],
          "afl" => "pcguard"
        },
        "fuzz.cruby.cmplog" => {
          "id" => "fuzz.cruby.cmplog",
          "shape" => "cruby_exec",
          "vm_check" => false,
          "sanitizers" => [],
          "afl" => "cmplog"
        }
      },
      "workers" => [
        {
          "id" => "cruby-fast-1",
          "fuzzer" => "fuzz.cruby.fast",
          "mutator" => "libprismmutator.so",
          "dict" => "runtime.dict",
          "no_trim" => true,
          "mem_limit" => "none",
          "max_input_size" => 256,
          "env" => {
            "FUZZ_CRUBY_MAX_OPS" => "50000",
            "RUBY_BOX" => "1",
            "AFL_SAN_ABSTRACTION" => "coverage_increase"
          }
        }
      ]
    }
  end

  def test_select_target_fuzzer_picks_vanilla_in_same_shape
    topo = sample_cruby_topology

    target = FuzzTriage::CrashExplorer.select_target_fuzzer(topo, source_fuzzer_id: "fuzz.cruby.vmcheck")
    assert_equal "fuzz.cruby.fast", target["id"]

    explicit = FuzzTriage::CrashExplorer.select_target_fuzzer(topo, source_fuzzer_id: "fuzz.cruby.vmcheck", explicit_target: "fuzz.cruby.vmcheck")
    assert_equal "fuzz.cruby.vmcheck", explicit["id"]
  end

  def test_select_target_fuzzer_respects_vanilla_flag_and_prism_strictness
    topo = {
      "fuzzers" => {
        "fuzz.ijon.slow" => { "id" => "fuzz.ijon.slow", "shape" => "prism_parse", "sanitizers" => %w[asan ubsan], "mode" => "slow", "afl" => "lto", "ijon" => true },
        "fuzz.ijon.asan" => { "id" => "fuzz.ijon.asan", "shape" => "prism_parse", "sanitizers" => %w[asan ubsan], "mode" => "fast", "afl" => "lto", "ijon" => true },
        "fuzz.ijon" => { "id" => "fuzz.ijon", "shape" => "prism_parse", "sanitizers" => [], "mode" => "fast", "xallocator" => true, "afl" => "lto", "ijon" => true }
      }
    }

    target = FuzzTriage::CrashExplorer.select_target_fuzzer(topo, source_fuzzer_id: "fuzz.ijon.slow")
    assert_equal "fuzz.ijon", target["id"]

    topo["fuzzers"]["fuzz.ijon.asan"]["vanilla"] = true
    override = FuzzTriage::CrashExplorer.select_target_fuzzer(topo, source_fuzzer_id: "fuzz.ijon.slow")
    assert_equal "fuzz.ijon.asan", override["id"]
  end

  def test_resolve_worker_template_strips_live_sync_env
    tpl = FuzzTriage::CrashExplorer.resolve_worker_template(sample_cruby_topology, "fuzz.cruby.fast")
    assert_equal "cruby-fast-1", tpl[:worker_id]
    assert_equal "libprismmutator.so", tpl[:mutator]
    assert_equal "runtime.dict", tpl[:dict]
    assert_equal true, tpl[:no_trim]
    assert_equal "50000", tpl[:env]["FUZZ_CRUBY_MAX_OPS"]
    assert_equal "1", tpl[:env]["RUBY_BOX"]
    refute tpl[:env].key?("AFL_SAN_ABSTRACTION")
  end

  def test_resolve_seed_from_triage_by_cluster_bucket_and_direct_seed
    Dir.mktmpdir do |dir|
      bucket_dir = File.join(dir, "ABRT", "64dbec6e1e9f5941")
      FileUtils.mkdir_p(bucket_dir)
      min_path = File.join(bucket_dir, "input.min")
      File.binwrite(min_path, "\x00\x00\x03\x01puts 1\n".b)
      File.write(File.join(bucket_dir, "meta.json"), JSON.generate({
        "bucket_id" => "ABRT/64dbec6e1e9f5941",
        "reproduced_by" => "fuzz.cruby.vmcheck",
        "target" => { "id" => "fuzz.cruby.vmcheck", "shape" => "cruby_exec" },
        "occurrences" => { "by_worker" => { "cruby-gc-2" => 3 } }
      }))
      File.write(File.join(dir, "clusters.json"), JSON.generate({
        "clusters" => [
          { "cluster_id" => "cluster-02", "representative" => { "bucket_id" => "ABRT/64dbec6e1e9f5941" } }
        ]
      }))

      by_cluster = FuzzTriage::CrashExplorer.resolve_seed_from_triage(dir, cluster: "2")
      assert_equal File.expand_path(min_path), by_cluster[:seed_path]
      assert_equal "fuzz.cruby.vmcheck", by_cluster[:source_fuzzer_id]
      assert_equal "cruby-gc-2", by_cluster[:source_worker_id]
      assert_equal "cruby_exec", by_cluster[:shape]

      by_bucket = FuzzTriage::CrashExplorer.resolve_seed_from_triage(dir, bucket: "ABRT/64dbec6e1e9f5941")
      assert_equal File.expand_path(min_path), by_bucket[:seed_path]

      by_seed = FuzzTriage::CrashExplorer.resolve_seed_from_triage(dir, seed: min_path)
      assert_equal File.expand_path(min_path), by_seed[:seed_path]
      assert_nil by_seed[:bucket_id]
    end
  end

  def test_probe_seed_and_mode_auto_selection
    Dir.mktmpdir do |dir|
      seed = File.join(dir, "seed.bin")
      File.write(seed, "ok")

      pass_bin = File.join(dir, "pass.sh")
      File.write(pass_bin, "#!/bin/sh\nexit 0\n")
      File.chmod(0o755, pass_bin)

      crash_bin = File.join(dir, "crash.sh")
      File.write(crash_bin, "#!/bin/sh\nkill -ABRT $$\n")
      File.chmod(0o755, crash_bin)

      pass_probe = FuzzTriage::CrashExplorer.probe_seed(binary: pass_bin, seed_path: seed)
      refute pass_probe[:crashed]
      assert_equal :escalate, FuzzTriage::CrashExplorer.resolve_mode("auto", pass_probe)

      crash_probe = FuzzTriage::CrashExplorer.probe_seed(binary: crash_bin, seed_path: seed)
      assert crash_probe[:crashed]
      assert_equal :explore, FuzzTriage::CrashExplorer.resolve_mode("auto", crash_probe)
    end
  end

  def test_build_afl_command_explore_vs_escalate
    Dir.mktmpdir do |dir|
      ws = File.join(dir, "ws")
      FileUtils.mkdir_p([File.join(ws, "bin"), File.join(dir, "dict")])
      mut_path = File.join(ws, "bin", "libprismmutator.so")
      dict_path = File.join(dir, "dict", "runtime.dict")
      File.write(mut_path, "")
      File.write(dict_path, "\"Fiber\"\n")

      tpl = FuzzTriage::CrashExplorer.resolve_worker_template(sample_cruby_topology, "fuzz.cruby.fast")

      env_e, cmd_e = FuzzTriage::CrashExplorer.build_afl_command(
        binary: "/bin/target",
        input_dir: "/tmp/in",
        output_dir: "/tmp/out",
        mode: :explore,
        duration_s: 180,
        worker_template: tpl,
        workspace_dir: ws,
        repo_root: dir
      )
      assert_includes cmd_e, "-C"
      assert_equal mut_path, env_e["AFL_CUSTOM_MUTATOR_LIBRARY"]
      assert_equal "1", env_e["AFL_DISABLE_TRIM"]
      assert_equal "1", env_e["AFL_NO_UI"]
      assert_includes cmd_e, dict_path
      assert_equal %w[-t 1000], cmd_e.slice(cmd_e.index("-t"), 2)
      assert_equal %w[-V 180], cmd_e.slice(cmd_e.index("-V"), 2)
      assert_equal %w[-- /bin/target @@], cmd_e.last(3)

      _env_s, cmd_s = FuzzTriage::CrashExplorer.build_afl_command(
        binary: "/bin/target",
        input_dir: "/tmp/in",
        output_dir: "/tmp/out",
        mode: :escalate,
        duration_s: 180,
        worker_template: tpl,
        workspace_dir: ws,
        repo_root: dir,
        timeout_ms: "2000"
      )
      refute_includes cmd_s, "-C"
      assert_equal %w[-t 2000], cmd_s.slice(cmd_s.index("-t"), 2)
    end
  end
end
