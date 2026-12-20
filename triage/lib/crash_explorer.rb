# frozen_string_literal: true

require "fileutils"
require "json"
require "open3"
require "timeout"

module FuzzTriage
  # Post-fuzzing crash exploration (`afl-fuzz -C`) and strict-to-vanilla crash
  # escalation across any topology-backed campaign (CRuby, mruby, Prism, etc.).
  module CrashExplorer
    NON_STANDALONE_AFL_MODES = %w[cmplog sand].freeze
    STRIPPED_WORKER_ENV_KEYS = %w[
      AFL_SAN_ABSTRACTION
      AFL_AUTORESUME
      AFL_IMPORT_FIRST
      AFL_FINAL_SYNC
    ].freeze

    module_function

    # Lower score = closer to a vanilla/production build.
    # Fuzzers marked `vanilla: true` in the campaign DSL always win.
    def strictness_score(fuzzer_spec)
      spec = fuzzer_spec.is_a?(Hash) ? fuzzer_spec : {}
      sanitizers = Array(spec["sanitizers"]).map(&:to_s).reject(&:empty?)
      [
        spec["vanilla"] ? 0 : 1,
        sanitizers.size,
        spec["vm_check"] ? 1 : 0,
        spec["mode"].to_s == "slow" ? 1 : 0,
        spec["xallocator"] ? 1 : 0,
        spec["oom"] ? 1 : 0,
        spec["ijon"] ? 1 : 0,
        spec["id"].to_s
      ]
    end

    def load_topology(workspace_dir)
      candidates = [
        File.join(workspace_dir, "build", "topology.resolved.json"),
        File.join(workspace_dir, "topology.resolved.json")
      ]
      path = candidates.find { |p| File.file?(p) }
      raise "topology.resolved.json not found under #{workspace_dir}" unless path

      JSON.parse(File.read(path))
    end

    # Picks the target fuzzer for exploration/escalation:
    # - explicit_target if provided
    # - otherwise the least-strict ("vanilla") standalone fuzzer in the same shape
    def select_target_fuzzer(topology, source_fuzzer_id: nil, shape: nil, explicit_target: nil)
      fuzzers = topology["fuzzers"].is_a?(Hash) ? topology["fuzzers"] : {}
      raise "No fuzzers defined in topology" if fuzzers.empty?

      if explicit_target && !explicit_target.to_s.empty?
        spec = fuzzers[explicit_target.to_s]
        raise "Unknown target fuzzer '#{explicit_target}' (available: #{fuzzers.keys.sort.join(', ')})" unless spec

        return spec
      end

      resolved_shape = shape.to_s
      if resolved_shape.empty? && source_fuzzer_id && fuzzers[source_fuzzer_id.to_s]
        resolved_shape = fuzzers[source_fuzzer_id.to_s]["shape"].to_s
      end

      candidates = fuzzers.values.select do |spec|
        next false unless spec.is_a?(Hash)
        next false if NON_STANDALONE_AFL_MODES.include?(spec["afl"].to_s)
        next true if resolved_shape.empty?

        spec["shape"].to_s == resolved_shape
      end

      if candidates.empty? && source_fuzzer_id && fuzzers[source_fuzzer_id.to_s]
        return fuzzers[source_fuzzer_id.to_s]
      end
      raise "No standalone fuzzer found for shape '#{resolved_shape}'" if candidates.empty?

      candidates.min_by { |spec| strictness_score(spec) }
    end

    # Finds a worker definition to inherit mutator, dict, env, and size bounds from.
    def resolve_worker_template(topology, target_fuzzer_id, source_worker_id: nil, shape: nil)
      workers = Array(topology["workers"]).select { |w| w.is_a?(Hash) }
      fuzzers = topology["fuzzers"].is_a?(Hash) ? topology["fuzzers"] : {}

      # 1. Worker running the target fuzzer with a custom mutator
      picked = workers.find { |w| w["fuzzer"].to_s == target_fuzzer_id.to_s && !w["mutator"].to_s.empty? }
      # 2. Any worker running the target fuzzer
      picked ||= workers.find { |w| w["fuzzer"].to_s == target_fuzzer_id.to_s }
      # 3. The originating worker that found the crash
      picked ||= workers.find { |w| w["id"].to_s == source_worker_id.to_s } if source_worker_id
      # 4. Any worker in the same shape with a custom mutator
      if picked.nil? && shape && !shape.to_s.empty?
        picked = workers.find do |w|
          fspec = fuzzers[w["fuzzer"].to_s]
          fspec && fspec["shape"].to_s == shape.to_s && !w["mutator"].to_s.empty?
        end
      end
      picked ||= {}

      raw_env = picked["env"].is_a?(Hash) ? picked["env"].transform_keys(&:to_s).transform_values(&:to_s) : {}
      STRIPPED_WORKER_ENV_KEYS.each { |k| raw_env.delete(k) }

      resolved_shape = shape.to_s
      if resolved_shape.empty?
        fspec = fuzzers[target_fuzzer_id.to_s] || fuzzers[picked["fuzzer"].to_s]
        resolved_shape = fspec["shape"].to_s if fspec.is_a?(Hash)
      end
      default_timeout = %w[cruby_exec cruby_compile cruby_pipeline_diff prism_diff_ruby].include?(resolved_shape) ? "1000" : "250"

      {
        worker_id: picked["id"],
        mutator: picked["mutator"],
        dict: picked["dict"],
        env: raw_env,
        no_trim: !!picked["no_trim"],
        mem_limit: picked["mem_limit"] || "none",
        max_input_size: picked["max_input_size"],
        timeout_ms: (picked["timeout_ms"] || default_timeout).to_s
      }
    end

    def resolve_seed_from_triage(triage_dir, cluster: nil, bucket: nil, seed: nil)
      if seed && !seed.to_s.empty?
        raise "Seed file not found: #{seed}" unless File.file?(seed)

        return {
          label: File.basename(seed).gsub(/[^A-Za-z0-9_.-]/, "_"),
          seed_path: File.expand_path(seed),
          bucket_id: nil,
          meta: {},
          source_fuzzer_id: nil,
          source_worker_id: nil,
          shape: nil
        }
      end

      bucket_id = bucket.to_s
      if bucket_id.empty? && cluster && !cluster.to_s.empty?
        clusters_path = File.join(triage_dir, "clusters.json")
        raise "clusters.json not found at #{clusters_path}" unless File.file?(clusters_path)

        clusters_data = JSON.parse(File.read(clusters_path))
        cid = cluster.to_s.match?(/\A\d+\z/) ? format("cluster-%02d", cluster.to_i) : cluster.to_s
        entry = Array(clusters_data["clusters"]).find { |c| c["cluster_id"].to_s == cid }
        raise "Cluster '#{cid}' not found in #{clusters_path}" unless entry

        bucket_id = entry.dig("representative", "bucket_id").to_s
        raise "Cluster '#{cid}' has no representative bucket_id" if bucket_id.empty?
      end

      raise "Must specify --cluster, --bucket, or --seed" if bucket_id.empty?

      bucket_dir = File.join(triage_dir, bucket_id)
      meta_path = File.join(bucket_dir, "meta.json")
      meta = File.file?(meta_path) ? JSON.parse(File.read(meta_path)) : {}

      seed_path = (%w[input.min min.bin raw.bin].map { |f| File.join(bucket_dir, f) } +
                   Dir.glob(File.join(bucket_dir, "id:*")).sort).find { |p| File.file?(p) }
      raise "No input.min, min.bin, raw.bin, or id:* seed found in #{bucket_dir}" unless seed_path

      by_worker = meta.dig("occurrences", "by_worker")
      source_worker_id = by_worker.is_a?(Hash) ? by_worker.max_by { |_, v| v.to_i }&.first : nil

      {
        label: bucket_id.tr("/", "_"),
        seed_path: File.expand_path(seed_path),
        bucket_id: bucket_id,
        meta: meta,
        source_fuzzer_id: meta.dig("target", "id") || meta["reproduced_by"],
        source_worker_id: source_worker_id,
        shape: meta.dig("target", "shape") || meta["verify_profile"]
      }
    end

    def resolve_binary_path(fuzzer_spec, workspace_dir:, repo_root:)
      id = fuzzer_spec["id"].to_s
      rel_bin = fuzzer_spec["binary"].to_s
      candidates = [
        File.join(workspace_dir, "bin", id),
        rel_bin.empty? ? nil : File.expand_path(rel_bin, repo_root),
        File.join(workspace_dir, "build", id)
      ].compact.uniq

      candidates.find { |p| File.executable?(p) } || candidates.first
    end

    # Probes whether `seed_path` crashes `binary` under `env`.
    def probe_seed(binary:, seed_path:, env: {}, timeout_s: 5)
      # Disable harness wall-clock SIGALRM (_exit(0)) during probing so CRuby/sanitizer
      # crash backtrace symbolization cannot be truncated into a false exit 0.
      probe_env = env.transform_keys(&:to_s).transform_values(&:to_s)
      probe_env["FUZZ_CRUBY_WALL_TIMEOUT_MS"] = "0"
      output = +""
      status = nil
      timed_out = false

      begin
        Open3.popen2e(probe_env, binary, seed_path) do |stdin, stdout_err, wait_thr|
          stdin.close
          begin
            Timeout.timeout(timeout_s) do
              output << stdout_err.read.to_s
              status = wait_thr.value
            end
          rescue Timeout::Error
            timed_out = true
            begin
              Process.kill("KILL", wait_thr.pid)
            rescue Errno::ESRCH
              nil
            end
            status = wait_thr.value
          end
        end
      rescue Errno::ENOEXEC, Errno::ENOENT => e
        raise "Cannot execute target binary '#{binary}' on this host (#{e.message}); run inside the ruby-fuzzer container"
      end

      if !timed_out && status && !status.signaled? && [126, 127].include?(status.exitstatus)
        raise "Target binary '#{binary}' failed to execute (exit=#{status.exitstatus}); run inside the ruby-fuzzer container"
      end

      crashed = !timed_out && status && (status.signaled? || (status.exitstatus && status.exitstatus >= 128) || !status.success?)
      {
        crashed: !!crashed,
        timed_out: timed_out,
        exitstatus: status&.exitstatus,
        termsig: status&.termsig,
        output: output
      }
    end

    def resolve_mode(requested_mode, probe_result)
      case requested_mode.to_s
      when "explore"
        :explore
      when "escalate"
        :escalate
      when "", "auto"
        probe_result[:crashed] ? :explore : :escalate
      else
        raise "Invalid --mode '#{requested_mode}' (expected auto, explore, or escalate)"
      end
    end

    def build_afl_command(
      binary:,
      input_dir:,
      output_dir:,
      mode:,
      duration_s:,
      worker_template:,
      workspace_dir:,
      repo_root:,
      ui: false,
      timeout_ms: nil,
      extra_env: {}
    )
      env = (worker_template[:env] || {}).dup
      env["AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES"] = "1"
      env["AFL_SKIP_CPUFREQ"] = "1"
      env["AFL_NO_UI"] = "1" unless ui
      env["AFL_DISABLE_TRIM"] = "1" if worker_template[:no_trim]

      if (mut = worker_template[:mutator]) && !mut.to_s.empty?
        mut_candidates = [
          File.join(workspace_dir, "bin", mut.to_s),
          File.join(workspace_dir, "build", mut.to_s),
          File.expand_path(mut.to_s, repo_root)
        ]
        mut_path = mut_candidates.find { |p| File.file?(p) }
        env["AFL_CUSTOM_MUTATOR_LIBRARY"] = mut_path if mut_path
      end

      extra_env.each { |k, v| env[k.to_s] = v.to_s }

      cmd = ["afl-fuzz", "-i", input_dir, "-o", output_dir]
      cmd << "-C" if mode == :explore
      cmd.push("-V", duration_s.to_i.to_s) if duration_s.to_i > 0

      eff_timeout = timeout_ms.to_s.strip
      eff_timeout = worker_template[:timeout_ms].to_s.strip if eff_timeout.empty?
      eff_timeout = "1000" if eff_timeout.empty?
      cmd.push("-t", eff_timeout)

      mem = worker_template[:mem_limit].to_s
      cmd.push("-m", mem.empty? ? "none" : mem)

      if (max_sz = worker_template[:max_input_size]) && max_sz.to_i > 0
        cmd.push("-G", max_sz.to_i.to_s)
      end

      if (dict = worker_template[:dict]) && !dict.to_s.empty?
        dict_path = File.exist?(dict.to_s) ? dict.to_s : File.join(repo_root, "dict", dict.to_s)
        cmd.push("-x", dict_path) if File.file?(dict_path)
      end

      cmd.push("--", binary, "@@")
      [env, cmd]
    end

    def collect_findings(output_dir:, mode:)
      crashes = Dir.glob(File.join(output_dir, "default", "crashes", "id:*")).sort
      if mode == :explore
        queue = Dir.glob(File.join(output_dir, "default", "queue", "id:*")).sort
        { crashes: crashes, explored_variants: queue }
      else
        { crashes: crashes, explored_variants: [] }
      end
    end
  end
end
