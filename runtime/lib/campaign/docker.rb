# frozen_string_literal: true

module RubyFuzzer
  module Campaign
    module_function

    def in_docker?
      File.exist?("/.dockerenv") || File.exist?("/run/.containerenv") || ENV["FUZZ_IN_CONTAINER"] == "1"
    end

    def default_image
      env = ENV["FUZZ_DOCKER_IMAGE"].to_s.strip
      env.empty? ? DEFAULT_DOCKER_IMAGE : env
    end

    def default_tmpfs_flags
      Shellwords.split(ENV.fetch("FUZZ_TMPFS_FLAGS", "--tmpfs /tmp:rw,exec,mode=1777"))
    end

    def container_name_for(plan, ws: nil, override: nil, fuzz_root: Topology.locate_fuzz_root)
      explicit = override || ENV["FUZZ_CONTAINER_NAME"]
      return explicit.strip if explicit && !explicit.strip.empty?

      slug = plan.fetch("name", "default").to_s.downcase.gsub(/[^a-z0-9]+/, "-").gsub(/\A-+|-+\z/, "")
      slug = "default" if slug.empty?
      base = "ruby-fuzzer-#{slug[0, 36]}"

      resolved_dir = ws ? ws[:fuzz_dir].to_s : nil
      raw_dir = resolved_dir && !resolved_dir.empty? ? resolved_dir : plan.dig("workspace", "dir").to_s
      return base if raw_dir.empty?

      abs_dir = File.expand_path(raw_dir, fuzz_root)
      default_dir = File.expand_path("tmp/fuzz", fuzz_root)
      return base if abs_dir == default_dir

      digest = Digest::SHA256.hexdigest(abs_dir)[0, 6]
      "#{base}-#{digest}"
    end

    def guest_path_for(host_path, ctx, ws_key: nil)
      fuzz_root = File.expand_path(ctx[:fuzz_root])
      abs = File.expand_path(host_path)
      return File.join("/ruby-fuzzer", abs.delete_prefix("#{fuzz_root}/")) if abs.start_with?("#{fuzz_root}/")
      return "/ruby-fuzzer" if abs == fuzz_root

      if ctx[:campaign_path] && abs == File.expand_path(ctx[:campaign_path])
        ext = File.extname(abs) == ".rb" ? ".rb" : ".json"
        return ext == ".rb" ? "/external/campaign.rb" : "/external/topology#{ext}"
      end

      ws = ctx[:ws] || {}
      ws_mounts = [
        ["build_dir", ws[:build_dir]],
        ["triage_dir", ws[:triage_dir]],
        ["corpus_dir", ws[:corpus_dir]],
        ["coverage_dir", ws[:coverage_dir]],
        ["report_dir", ws[:report_dir]],
        ["logs_dir", ws[:logs_dir]],
        ["dir", ws[:fuzz_dir]]
      ].filter_map do |k, raw|
        next if raw.nil? || raw.to_s.empty?

        base = File.expand_path(raw)
        next if base == fuzz_root || base.start_with?("#{fuzz_root}/")

        [k, base]
      end.sort_by { |(_k, base)| -base.length }

      ws_mounts.each do |k, base|
        guest_base = "/external/ws_#{k}"
        return guest_base if abs == base
        return File.join(guest_base, abs.delete_prefix("#{base}/")) if abs.start_with?("#{base}/")
      end

      return "/external/ws_#{ws_key}" if ws_key

      abs
    end

    def container_ir(ctx)
      ir = Topology.deep_dup(ctx[:ir])
      fuzz_root = ctx[:fuzz_root]
      ws = ctx[:ws]
      if ctx[:ws_overridden] || !ir["workspace"].is_a?(Hash)
        base_ws = ir["workspace"].is_a?(Hash) ? ir["workspace"].dup : {}
        base_ws["dir"] = Topology.path_relative_or_abs(ws[:fuzz_dir], fuzz_root)
        base_ws["build_dir"] = Topology.path_relative_or_abs(ws[:build_dir], fuzz_root)
        if ctx[:ws_overridden] || base_ws.key?("corpus_dir")
          base_ws["corpus_dir"] = Topology.path_relative_or_abs(ws[:corpus_dir], fuzz_root)
        end
        if ctx[:ws_overridden]
          base_ws["triage_dir"] = Topology.path_relative_or_abs(ws[:triage_dir], fuzz_root) if !Topology.blank?(ENV["TRIAGE_DIR"]) || ctx[:ws_custom_dir]
          base_ws["coverage_dir"] = Topology.path_relative_or_abs(ws[:coverage_dir], fuzz_root) if ctx[:ws_custom_dir]
          base_ws["report_dir"] = Topology.path_relative_or_abs(ws[:report_dir], fuzz_root) if ctx[:ws_custom_dir]
          base_ws["logs_dir"] = Topology.path_relative_or_abs(ws[:logs_dir], fuzz_root) if !Topology.blank?(ENV["FUZZ_LOGS_DIR"]) || ctx[:ws_custom_dir]
          base_ws["reports_dir"] = Topology.path_relative_or_abs(ws[:reports_dir], fuzz_root) unless Topology.blank?(ENV["REPORTS_DIR"])
        end
        ir["workspace"] = base_ws
      end

      if ir["sources"].is_a?(Hash)
        ir["sources"].each do |id, s|
          next unless s.is_a?(Hash)

          plan_dir = ctx.dig(:plan, "sources", id, "dir")
          s["dir"] = plan_dir if s["dir"] && !Topology.blank?(plan_dir)
        end
      end
      ir["lifecycle"] = Topology.deep_dup(ctx[:lifecycle]) if ctx[:lifecycle].is_a?(Hash) && !ctx[:lifecycle].empty?
      ir
    end

    def container_plan(ctx)
      plan = Topology.deep_dup(ctx[:plan])
      ir_ws = container_ir(ctx)["workspace"]
      plan["workspace"] = ir_ws if ir_ws.is_a?(Hash)
      plan
    end

    def ir_snapshot_host_path(ctx)
      File.join(ctx[:ws][:build_dir], "topology.ir.json")
    end

    def container_ir_guest_path(ctx)
      guest_path_for(ir_snapshot_host_path(ctx), ctx, ws_key: "build_dir")
    end

    def write_container_ir!(ctx, dry_run: false)
      host_path = ir_snapshot_host_path(ctx)
      unless dry_run
        ir_data = container_ir(ctx)
        serialized = "#{JSON.pretty_generate(ir_data)}\n"
        existing = begin
          File.read(host_path, encoding: "UTF-8")
        rescue SystemCallError, IOError
          nil
        end
        Topology.write_json_atomic(host_path, ir_data) unless existing == serialized
      end
      host_path
    end

    def host_forwarded_env(ctx, extra = {})
      env = {}
      DOCKER_FORWARD_ENV_KEYS.each do |k|
        env[k] = ENV[k] if ENV.key?(k) && !ENV[k].to_s.empty?
      end
      ENV.each do |k, v|
        next if v.to_s.empty?

        env[k] ||= v if k.match?(/\A[A-Z0-9_]+_(REF|REPO)\z/)
      end
      guest_ir = container_ir_guest_path(ctx)
      env["CAMPAIGN"] = guest_ir
      env["TOPOLOGY"] = guest_ir
      env.delete("TOPOLOGY_FILE")
      env["FUZZ_IMAGE_ID"] = docker_image_id(default_image) unless in_docker? || docker_image_id(default_image).nil?
      env["FUZZ_DIR"] = guest_path_for(ctx[:ws][:fuzz_dir], ctx, ws_key: "dir") if ctx[:ws_custom_dir]
      env["FUZZ_BUILD_DIR"] = guest_path_for(ctx[:ws][:build_dir], ctx, ws_key: "build_dir") if ctx[:ws_custom_build] || ctx[:ws_custom_dir]
      env["TRIAGE_CORPUS_DIR"] = guest_path_for(ctx[:ws][:corpus_dir], ctx, ws_key: "corpus_dir") if ctx[:ws_custom_corpus]
      env.merge!(extra.transform_keys(&:to_s).transform_values(&:to_s))
      env
    end

    def docker_image_id(image = default_image)
      ContainerRuntime.image_id(image)
    end

    def invalidate_docker_dependent_caches!(fuzz_root: Topology.locate_fuzz_root, build_dir: nil)
      FileUtils.rm_f(File.join(fuzz_root, "build", ".fuzz.afl.stamp"))
      oracle_dirs = [
        File.join(fuzz_root, "build", "diff-oracle"),
        File.join(Topology.default_build_dir(fuzz_root), "diff-oracle"),
        *Dir.glob(File.join(fuzz_root, "tmp", "*", "build", "diff-oracle")),
        *Dir.glob(File.join(fuzz_root, "tmp", "examples", "*", "build", "diff-oracle")),
        *Dir.glob(File.join(fuzz_root, "tmp", "*", ".coverage-cache")),
        *Dir.glob(File.join(fuzz_root, "tmp", "examples", "*", ".coverage-cache"))
      ]
      if build_dir && !build_dir.to_s.empty?
        eff_build = File.expand_path(build_dir.to_s, fuzz_root)
        FileUtils.rm_f(File.join(eff_build, ".fuzz.afl.stamp"))
        oracle_dirs << File.join(eff_build, "diff-oracle")
      end
      oracle_dirs.map { |d| File.expand_path(d) }.uniq.each do |d|
        FileUtils.rm_rf(d) if File.directory?(d)
      end
    end

    def image_config_for(ctx, fuzz_root: nil)
      root = fuzz_root || (ctx && ctx[:fuzz_root]) || Topology.locate_fuzz_root
      raw = ctx.is_a?(Hash) ? (ctx.dig(:plan, "container") || ctx.dig(:ir, "container")) : nil
      raw = {} unless raw.is_a?(Hash)

      env_img = ENV["FUZZ_DOCKER_IMAGE"].to_s.strip
      cf_rel = raw["containerfile"].to_s.strip
      cf_abs = cf_rel.empty? ? File.join(root, "container", "Containerfile") : File.expand_path(cf_rel, root)
      default_cf = File.expand_path(File.join(root, "container", "Containerfile"))
      derived = env_img.empty? && cf_abs != default_cf

      img = if !env_img.empty?
              env_img
            elsif !raw["image"].to_s.strip.empty?
              raw["image"].to_s.strip
            elsif derived
              base = File.basename(cf_abs).downcase.gsub(/[^a-z0-9_.-]+/, "-")
              "ruby-fuzzer-#{base}:latest"
            else
              default_image
            end

      ctx_rel = raw["context"].to_s.strip
      ctx_abs = ctx_rel.empty? ? root : File.expand_path(ctx_rel, root)
      bargs = raw["build_args"].is_a?(Hash) ? raw["build_args"].transform_keys(&:to_s).transform_values(&:to_s) : {}

      {
        image: img,
        containerfile: cf_abs,
        context: ctx_abs,
        build_args: bargs,
        derived: derived
      }
    end

    def image_stamp_path(fuzz_root, image)
      if image == default_image
        File.join(fuzz_root, "build", ".fuzz.docker.#{ContainerRuntime.runtime_name}.stamp")
      else
        slug = image.to_s.downcase.gsub(/[^a-z0-9_.-]+/, "_")
        File.join(fuzz_root, "build", ".fuzz.docker.#{ContainerRuntime.runtime_name}.#{slug}.stamp")
      end
    end

    def ensure_docker_image!(fuzz_root: Topology.locate_fuzz_root, build_dir: nil, ctx: nil, image: nil, containerfile: nil, context: nil, build_args: nil, ruby_git_ref: ENV["RUBY_GIT_REF"], prism_git_ref: ENV["PRISM_GIT_REF"], force: false, dry_run: false, logs_dir: nil, emit_cached: false)
      return true if in_docker?

      cfg = ctx ? image_config_for(ctx, fuzz_root: fuzz_root) : nil
      eff_image = (image && !image.to_s.strip.empty?) ? image.to_s.strip : (cfg ? cfg[:image] : default_image)
      eff_cf = if containerfile && !containerfile.to_s.strip.empty?
                 File.expand_path(containerfile.to_s, fuzz_root)
               elsif cfg
                 cfg[:containerfile]
               else
                 File.join(fuzz_root, "container", "Containerfile")
               end
      eff_context = (context && !context.to_s.strip.empty?) ? File.expand_path(context.to_s, fuzz_root) : (cfg ? cfg[:context] : fuzz_root)
      eff_bargs = (cfg ? cfg[:build_args].dup : {}).merge(build_args.is_a?(Hash) ? build_args.transform_keys(&:to_s).transform_values(&:to_s) : {})
      default_cf = File.expand_path(File.join(fuzz_root, "container", "Containerfile"))
      is_derived = File.expand_path(eff_cf) != default_cf

      raise CampaignError, "Containerfile not found at #{eff_cf}" unless File.file?(eff_cf)

      base_id = nil
      if is_derived && File.read(eff_cf).match?(/^\s*FROM\s+\$\{?BASE_IMAGE\}?/i)
        ensure_docker_image!(
          fuzz_root: fuzz_root,
          build_dir: build_dir,
          image: default_image,
          containerfile: default_cf,
          force: force,
          dry_run: dry_run,
          logs_dir: logs_dir,
          emit_cached: emit_cached
        )
        eff_bargs["BASE_IMAGE"] ||= default_image
        base_id = docker_image_id(eff_bargs["BASE_IMAGE"])
      end

      stamp = image_stamp_path(fuzz_root, eff_image)
      ref_val = ruby_git_ref.to_s.strip
      prism_ref_val = prism_git_ref.to_s.strip
      sync_script = File.join(fuzz_root, "container", "sync_prism_into_ruby.rb")
      prebuilt_script = File.join(fuzz_root, "container", "build_prebuilt_rubies.sh")
      sync_src = File.file?(sync_script) ? File.read(sync_script) : ""
      prebuilt_src = File.file?(prebuilt_script) ? File.read(prebuilt_script) : ""
      sorted_bargs = eff_bargs.sort.map { |k, v| "#{k}=#{v}" }.join("\n")
      digest = Digest::SHA256.hexdigest(
        File.read(eff_cf) + "\n" + sync_src + "\n" + prebuilt_src +
        "\nBASE_ID=#{base_id}\nRUBY_GIT_REF=#{ref_val}\nPRISM_GIT_REF=#{prism_ref_val}\n#{sorted_bargs}\n"
      )
      existing_id = docker_image_id(eff_image)
      stamp_lines = File.file?(stamp) ? File.read(stamp).lines.map(&:strip) : []
      prev_digest = stamp_lines[0]
      prev_id = stamp_lines[1]

      up_to_date = !force && !existing_id.nil? && !existing_id.empty? && File.file?(stamp) && (prev_digest.to_s.empty? || prev_digest == digest)
      if up_to_date
        Progress.cached("Container image '#{eff_image}' up to date (#{ContainerRuntime.runtime_name})") if emit_cached && !dry_run
        return true
      end

      pulled = false
      if !is_derived && should_pull_registry_image?(fuzz_root: fuzz_root, image: eff_image, force: force, ruby_git_ref: ref_val, prism_git_ref: prism_ref_val)
        reg_image = ENV.fetch("FUZZ_REGISTRY_IMAGE", DEFAULT_REGISTRY_IMAGE).to_s.strip
        p_cmd = ContainerRuntime.pull_cmd(reg_image)
        t_cmd = ContainerRuntime.tag_cmd(reg_image, eff_image)
        if dry_run
          puts "[dry-run] #{p_cmd.map { |t| Shellwords.escape(t) }.join(' ')} && #{t_cmd.map { |t| Shellwords.escape(t) }.join(' ')} (fallback: local build)"
          return true
        end
        log_abs = logs_dir ? File.join(logs_dir, "docker-build.log") : File.join(Topology.default_build_dir(fuzz_root), "docker-build.log")
        rel = Topology.path_relative_or_abs(log_abs, fuzz_root)
        display_log = rel.start_with?("/") ? rel : "./#{rel}"
        begin
          Progress.stage("Pull container image #{reg_image} (#{ContainerRuntime.runtime_name})", log_path: log_abs, display_log: display_log, done_message: "Pulled '#{reg_image}' -> '#{eff_image}' (#{ContainerRuntime.runtime_name})") do |stage|
            stage.exec_stream(*p_cmd, fail_message: "Pull failed for '#{reg_image}'")
            stage.exec_stream(*t_cmd, fail_message: "Tag failed for '#{reg_image}' -> '#{eff_image}'") if reg_image != eff_image
          end
          pulled = true
        rescue CampaignError => e
          warn "[info] Pre-built image pull unavailable (#{e.message}); falling back to local build."
        end
      end

      unless pulled
        merged_bargs = eff_bargs.merge("RUBY_GIT_REF" => ref_val, "PRISM_GIT_REF" => prism_ref_val)
        cmd = ContainerRuntime.build_cmd(
          image: eff_image,
          containerfile: eff_cf,
          context: eff_context,
          build_args: merged_bargs
        )

        if dry_run
          puts "[dry-run] #{cmd.map { |t| Shellwords.escape(t) }.join(' ')}"
          return true
        end

        log_abs = logs_dir ? File.join(logs_dir, "docker-build.log") : File.join(Topology.default_build_dir(fuzz_root), "docker-build.log")
        rel = Topology.path_relative_or_abs(log_abs, fuzz_root)
        display_log = rel.start_with?("/") ? rel : "./#{rel}"
        Progress.stage("Build container image #{eff_image} (#{ContainerRuntime.runtime_name})", log_path: log_abs, display_log: display_log, done_message: "Container image '#{eff_image}' ready (#{ContainerRuntime.runtime_name})") do |stage|
          stage.exec_stream(*cmd, env: { "BUILDKIT_PROGRESS" => "plain" }, fail_message: "Container image build failed for '#{eff_image}' (#{ContainerRuntime.runtime_name})")
        end
        prune_dangling_images!
      end

      new_id = docker_image_id(eff_image)
      prior_id = (existing_id && !existing_id.empty?) ? existing_id : prev_id
      if new_id && !new_id.empty? && prior_id && !prior_id.empty? && new_id != prior_id
        invalidate_docker_dependent_caches!(fuzz_root: fuzz_root, build_dir: build_dir)
      end
      FileUtils.mkdir_p(File.dirname(stamp))
      File.write(stamp, [digest, new_id].compact.reject(&:empty?).join("\n") + "\n")
      true
    end

    def prune_dangling_images!
      return if ENV["FUZZ_DOCKER_PRUNE"].to_s.strip == "0"

      cmd = ContainerRuntime.apple_container? ? [ContainerRuntime.bin, "image", "prune"] : [ContainerRuntime.bin, "image", "prune", "-f"]
      Open3.capture2e(*cmd)
    rescue StandardError
      nil
    end

    def should_pull_registry_image?(fuzz_root:, image:, force:, ruby_git_ref:, prism_git_ref:)
      return false if force
      return false if ENV["FUZZ_IMAGE_PULL"].to_s.strip == "0"
      return false unless ENV["FUZZ_DOCKER_IMAGE"].to_s.strip.empty? && image == DEFAULT_DOCKER_IMAGE
      return false unless ruby_git_ref.empty? && prism_git_ref.empty?

      reg = ENV.fetch("FUZZ_REGISTRY_IMAGE", DEFAULT_REGISTRY_IMAGE).to_s.strip
      return false if reg.empty?

      !containerfile_dirty?(fuzz_root)
    end

    def containerfile_dirty?(fuzz_root)
      return false unless File.directory?(File.join(fuzz_root, ".git"))

      out, _err, st = Open3.capture3("git", "-C", fuzz_root, "status", "--porcelain", "--", "container/Containerfile", "container/build_prebuilt_rubies.sh", "container/sync_prism_into_ruby.rb")
      st.success? && !out.strip.empty?
    rescue SystemCallError
      false
    end

    def workspace_backend_for(ctx)
      ctx[:workspace_backend] ||= WorkspaceBackend.for_context(ctx)
    end

    def docker_cmd_for(ctx, cmd_args, interactive: false, detach: false, name: nil, extra_env: {}, include_caches: true, ports: [])
      plan = container_plan(ctx)
      backend = workspace_backend_for(ctx)
      mount_args = backend.mount_args(ctx, plan: plan, include_caches: include_caches)

      labels = {
        "ruby_fuzzer.campaign" => plan["name"],
        "ruby_fuzzer.campaign_file" => ctx[:campaign_rel] || ctx[:campaign_path],
        "ruby_fuzzer.workspace" => Topology.path_relative_or_abs(ctx.dig(:ws, :fuzz_dir).to_s, ctx[:fuzz_root]),
        "ruby_fuzzer.run_id" => ctx[:run_id]
      }
      ContainerRuntime.run_cmd(
        image: image_config_for(ctx)[:image],
        cmd_args: cmd_args,
        interactive: interactive,
        detach: detach,
        name: name,
        labels: labels,
        tmpfs_flags: default_tmpfs_flags,
        mount_args: mount_args,
        env: host_forwarded_env(ctx, extra_env),
        workdir: "/ruby-fuzzer",
        use_setarch: true,
        ports: ports
      )
    end

    def run_in_container!(ctx, cmd_args, interactive: false, extra_env: {}, dry_run: false, capture: false, stage: nil, include_caches: true, ports: [])
      if in_docker?
        ir_host = write_container_ir!(ctx, dry_run: dry_run)
        if dry_run
          puts "[dry-run] #{cmd_args.map { |t| Shellwords.escape(t) }.join(' ')}"
          return capture ? "" : true
        end
        child_env = { "CAMPAIGN" => ir_host, "TOPOLOGY" => ir_host }.merge(extra_env.transform_keys(&:to_s).transform_values(&:to_s))
        if capture
          out, err, st = Open3.capture3(child_env, *cmd_args, chdir: ctx[:fuzz_root])
          raise CampaignError, "Command failed (#{cmd_args.join(' ')}): #{err}" unless st.success?

          return out
        end
        if stage
          stage.exec_stream(*cmd_args, env: child_env.merge("FUZZ_PROGRESS" => "inner"), chdir: ctx[:fuzz_root], fail_message: "Command failed (#{cmd_args.join(' ')})")
          return true
        end
        ok = system(child_env, *cmd_args, chdir: ctx[:fuzz_root])
        raise CampaignError, "Command failed (#{cmd_args.join(' ')})" unless ok

        return true
      end

      backend = workspace_backend_for(ctx)
      eff_extra = stage ? extra_env.merge("FUZZ_PROGRESS" => "inner") : extra_env
      if backend.hermetic? && !dry_run && container_running?(ctx[:container_name])
        docker_cmd = ContainerRuntime.exec_cmd(
          ctx[:container_name],
          cmd_args,
          interactive: interactive,
          tty: interactive && $stdin.tty? && $stdout.tty?,
          workdir: "/ruby-fuzzer",
          env: eff_extra.transform_keys(&:to_s).transform_values(&:to_s)
        )
      else
        backend.prepare!(ctx, dry_run: dry_run)
        backend.write_ir!(ctx, dry_run: dry_run)
        docker_cmd = docker_cmd_for(ctx, cmd_args, interactive: interactive, extra_env: eff_extra, include_caches: include_caches, ports: ports)
      end
      if dry_run
        puts "[dry-run] #{docker_cmd.map { |t| Shellwords.escape(t) }.join(' ')}"
        return capture ? "" : true
      end

      if capture
        out, err, st = Open3.capture3(*docker_cmd)
        raise CampaignError, "Container command failed (#{cmd_args.join(' ')}): #{err}" unless st.success?

        return out
      end

      if stage
        stage.exec_stream(*docker_cmd, fail_message: "Container command failed (#{cmd_args.join(' ')})")
        return true
      end

      ok = system(*docker_cmd)
      raise CampaignError, "Container command failed (#{cmd_args.join(' ')})" unless ok

      true
    end

    def container_running?(name)
      ContainerRuntime.container_running?(name)
    end

    def stop_container!(name, timeout: 30, quiet: false)
      return false unless container_running?(name)

      puts "Stopping container '#{name}' cleanly (saving unread seeds & shutting down tmux)..." unless quiet
      system(*ContainerRuntime.stop_cmd(name, timeout: timeout), out: File::NULL, err: File::NULL)
      # Wait briefly for --rm container cleanup
      20.times do
        break unless container_running?(name)

        sleep 0.25
      end
      true
    end

    def list_containers
      ContainerRuntime.list_containers
    end

    def start_detached_container!(ctx)
      backend = workspace_backend_for(ctx)
      backend.prepare!(ctx, dry_run: false)
      backend.write_ir!(ctx, dry_run: false)
      cname = ctx[:container_name]
      stop_container!(cname) if container_running?(cname)
      run_token = write_run_state!(ctx, lifecycle: ctx[:lifecycle], post_handled: false)
      mon_port = ctx.dig(:cli, :monitor_port)
      ports = mon_port ? ["127.0.0.1:#{mon_port}:#{mon_port}"] : []
      extra_env = { "FUZZ_DAEMON" => "1" }
      extra_env["FUZZ_MONITOR_PORT"] = mon_port.to_s if mon_port
      cmd = docker_cmd_for(
        ctx,
        ["/bin/bash", "-c", "exec ./runtime/run.sh"],
        detach: true,
        name: cname,
        extra_env: extra_env,
        include_caches: !backend.hermetic?,
        ports: ports
      )
      out, err, st = Open3.capture3(*cmd)
      raise CampaignError, "Failed to start container '#{cname}': #{err}" unless st.success?

      puts "Hermetic run ID: #{ctx[:run_id]} (volume: #{backend.volume_name})" if backend.hermetic?
      puts "Monitor URL    : http://127.0.0.1:#{mon_port}" if mon_port
      [out.strip[0, 12], run_token]
    end

    DEFAULT_START_TIMEOUT = 180

    def start_timeout_seconds
      raw = ENV["FUZZ_START_TIMEOUT"].to_s.strip
      val = raw.empty? ? DEFAULT_START_TIMEOUT : raw.to_i
      val > 0 ? val : DEFAULT_START_TIMEOUT
    end

    def wait_for_tmux_session!(name, timeout: start_timeout_seconds, abort_if: nil)
      deadline = Time.now + timeout
      loop do
        return false if abort_if&.call
        return false unless container_running?(name)

        _, _, st = Open3.capture3(*ContainerRuntime.exec_cmd(name, ["sh", "-c", "test -f /tmp/.fuzzer.tmux.ready && tmux has-session -t fuzzer"]))
        return true if st.success?
        return false if abort_if&.call || Time.now >= deadline

        sleep 0.25
      end
    rescue Errno::ENOENT
      false
    end

    def tmux_session_alive?(name)
      return false unless container_running?(name)

      _, _, st = Open3.capture3(*ContainerRuntime.exec_cmd(name, ["tmux", "has-session", "-t", "fuzzer"]))
      st.success?
    rescue Errno::ENOENT
      false
    end

    def wait_for_container_exit(name, timeout: 30)
      steps = (timeout / 0.25).to_i
      steps.times do
        break unless container_running?(name)

        sleep 0.25
      end
    end
  end
end
