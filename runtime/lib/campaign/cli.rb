# frozen_string_literal: true

module RubyFuzzer
  module Campaign
    # Shared CLI dispatcher used by both executable campaign scripts and `bin/campaign.rb`.
    module CLI
      module_function

      KNOWN_SUBCOMMANDS = %w[
        run validate compile plan paths sync sync-ruby build docker-build
        ensure-afl-passes invalidate-docker-caches
        attach stop logs ps runs pull rm-run monitor exec status stats clean shell
        report coverage retriage verify bisect match explain inspect publish accel
        env docker-args plan-launch
      ].freeze

      def run(argv = ARGV, instance: nil)
        argv = argv.dup
        subcmd = if argv.first && !argv.first.start_with?("-")
                   if KNOWN_SUBCOMMANDS.include?(argv.first)
                     argv.shift
                   elsif instance.nil? && (File.extname(argv.first) == ".rb" || File.extname(argv.first) == ".json")
                     "run"
                   else
                     argv.shift
                   end
                 else
                   "run"
                 end

        fuzz_root = instance ? instance.fuzz_root : RubyFuzzer::Topology.locate_fuzz_root
        project_root = ENV["FUZZ_PROJECT_ROOT"]
        project_root = nil if project_root.to_s.strip.empty?
        RubyFuzzer::Campaign::Commands.discover!(fuzz_root: fuzz_root, project_root: project_root)
        plugin = KNOWN_SUBCOMMANDS.include?(subcmd) ? nil : RubyFuzzer::Campaign::Commands[subcmd]

        opts = {
          campaign: nil,
          build_dir: nil,
          cache_dir: ENV.fetch("TARGETS_CACHE_DIR", RubyFuzzer::Topology.default_cache_dir(fuzz_root)),
          fuzz_dir: nil,
          corpus_dir: nil,
          bin_dir: nil,
          container_name: nil,
          build_ruby: false,
          dry_run: false,
          no_stage: false,
          detach: false,
          no_coverage: false,
          skip_sync: false,
          skip_build: false,
          in_container_step: false,
          force: false,
          live: false,
          relative: false,
          shell: false,
          json: false
        }

        passthrough = []
        if (sep = argv.index("--"))
          passthrough = argv[(sep + 1)..]
          argv = argv[0...sep]
        end

        prog_name = if instance
                      ($0 && !$0.empty? ? $0 : instance.source_path)
                    else
                      "campaign.rb"
                    end

        parser = OptionParser.new do |op|
          usage_target = instance ? "#{prog_name} <subcommand> [options]" : "campaign.rb <subcommand> [campaign.rb] [options]"
          op.banner = <<~BANNER
            Usage: #{usage_target} [-- passthrough-args]

            Subcommands:
              run            Sync, build, start fuzzers, wait on duration timer (if set), and run after_run steps
              attach         Attach to the running tmux session in the campaign container
              stop / logs    Stop container (and run after_run steps) or show logs
              ps             List running ruby-fuzzer campaign containers with attach commands
              runs           List hermetic per-run volumes (running and stopped)
              pull           Pull compact artifacts from a hermetic run volume (--run-id ID [--out-dir DIR] [--full])
              rm-run         Stop and remove a hermetic run volume (--run-id ID)
              monitor        Serve bin/monitor.rb dashboard for a workspace or hermetic run (--run-id ID [--port 8080])
              exec           Run an accessory command inside a container/volume (--run-id ID -- <cmd...>)
              status / stats Show live container status (--live) or workspace campaign statistics
              report         Triage crashes, write HTML report (<ws>/report/index.html), then collect LLVM coverage (--no-coverage skips)
              coverage       Collect LLVM source coverage (<ws>/report/coverage/) independently
              retriage       Sync targets and re-triage buckets in workspace (pass --report to refresh HTML)
              verify         Sync targets and verify fixed inputs across triage buckets
              bisect         Bisect regression/fix commit across Prism history
              match / inspect / explain / publish
              accel / shell / clean
              validate / compile / plan / paths / sync / sync-ruby / build / docker-build
          BANNER
          plugins = RubyFuzzer::Campaign::Commands.all.reject { |c| KNOWN_SUBCOMMANDS.include?(c.name) }
          unless plugins.empty?
            op.banner += "\nPlugin commands (cmds/ and fuzz/cmds/):\n"
            plugins.each do |c|
              op.banner += format("  %-14s %s\n", c.name, c.desc)
            end
          end
          op.on("-c", "--campaign PATH", "--topology PATH", "Campaign DSL (.rb) or topology IR (.json) (default: campaigns/default.rb)") { |v| opts[:campaign] = v }
          op.on("--build-dir PATH", "Override workspace build_dir") { |v| opts[:build_dir] = File.expand_path(v) }
          op.on("--cache-dir PATH", "Git mirror cache directory") { |v| opts[:cache_dir] = File.expand_path(v) }
          op.on("--fuzz-dir PATH", "Override workspace runtime dir") { |v| opts[:fuzz_dir] = File.expand_path(v) }
          op.on("--corpus-dir PATH", "Override workspace corpus dir") { |v| opts[:corpus_dir] = File.expand_path(v) }
          op.on("--bin-dir PATH", "Override snapshot bin dir") { |v| opts[:bin_dir] = File.expand_path(v) }
          op.on("--container-name NAME", "Override Docker container name") { |v| opts[:container_name] = v }
          op.on("--duration SPEC", "Override campaign timer duration (e.g. 30m, 2h, 300; 0 clears)") do |v|
            opts[:duration_seconds] = v.to_s.strip == "0" ? nil : RubyFuzzer::CampaignDSL.parse_duration(v)
          end
          op.on("-d", "--detach", "Run fuzzers detached and print Docker attach commands") { opts[:detach] = true }
          op.on("--post", "Run report (triage, coverage, HTML report) after fuzzing stops") { opts[:post] = true }
          op.on("--no-post", "Skip all after_run post-processing steps") { opts[:no_post] = true }
          op.on("--report", "Enable post-run report (triage + coverage + unified HTML)") { opts[:report] = true }
          op.on("--no-coverage", "--skip-coverage", "Skip LLVM coverage collection during report") { opts[:no_coverage] = true }
          op.on("--publish", "Enable post-run report publishing") { opts[:publish] = true }
          op.on("--hermetic", "Run inside an isolated per-run named volume (no host bind mounts)") { opts[:hermetic] = true }
          op.on("--full", "Pull entire workspace including queue/ (for pull subcommand)") { opts[:full] = true }
          op.on("--monitor-port PORT", Integer, "Publish localhost:PORT -> PORT and auto-start bin/monitor.rb on run") { |v| opts[:monitor_port] = v }
          op.on("--port PORT", Integer, "HTTP port for monitor subcommand (default: 8080)") { |v| opts[:port] = v }
          op.on("--run-id ID", "Hermetic run ID (or publish run ID for publish subcommand)") do |v|
            opts[:run_id] = v
          end
          op.on("--title TEXT", "Title for publish step") { |v| opts[:publish_title] = v }
          op.on("--out-dir DIR", "Output directory for publish step") { |v| opts[:publish_out_dir] = v }
          op.on("--skip-sync", "Skip source sync") { opts[:skip_sync] = true }
          op.on("--skip-build", "Skip binary build") { opts[:skip_build] = true }
          op.on("--in-container-step", "Internal flag for container build dispatch") { opts[:in_container_step] = true }
          op.on("--build-ruby", "Build custom ruby source ref if different from /opt/ruby") { opts[:build_ruby] = true }
          op.on("-j", "--jobs N", Integer, "Maximum parallel build jobs") { |v| ENV["JOBS"] = v.to_s if v && v > 0 }
          op.on("--dry-run", "Print planned actions without executing") { opts[:dry_run] = true }
          op.on("--no-stage", "--pure", "Compute plan-launch output without staging (for plan-launch)") { opts[:no_stage] = true }
          op.on("--force", "Force Docker rebuild (for docker-build)") { opts[:force] = true }
          op.on("--live", "Attach/query live running status inside container") { opts[:live] = true }
          op.on("-f", "--follow", "Follow log output (for logs subcommand)") { opts[:follow] = true }
          op.on("-n", "--tail LINES", Integer, "Number of trailing log lines to show") { |v| opts[:tail] = v }
          op.on("--raw", "Preserve ANSI escapes when printing worker logs") { opts[:raw] = true }
          op.on("--progress MODE", "Progress UI mode: auto, tty, plain") { |v| ENV["FUZZ_PROGRESS"] = v }
          op.on("--relative", "Output relative paths (for paths subcommand)") { opts[:relative] = true }
          op.on("--shell", "Shell-escape values for eval (for paths subcommand)") { opts[:shell] = true }
          op.on("--json", "Output JSON") { opts[:json] = true }
          op.on("-h", "--help", "Show help") { puts op; return 0 }
        end

        if plugin
          extra_args = extract_plugin_routing_opts!(argv, opts, instance: instance) + passthrough
        else
          if instance.nil? && opts[:campaign].nil? && argv.first && !argv.first.start_with?("-") && (File.extname(argv.first) == ".rb" || File.extname(argv.first) == ".json")
            opts[:campaign] = argv.shift
          end
          parser.order!(argv)
          if instance.nil? && opts[:campaign].nil? && argv.first && !argv.first.start_with?("-") && (File.extname(argv.first) == ".rb" || File.extname(argv.first) == ".json")
            opts[:campaign] = argv.shift
          end
          extra_args = argv + passthrough
        end

        if opts[:run_id]
          if subcmd == "publish" || opts[:publish]
            opts[:publish_run_id] = opts[:run_id]
          else
            opts[:hermetic] = true
          end
        end

        case subcmd
        when "runs"
          runs = RubyFuzzer::Campaign::WorkspaceBackend.list_runs
          if opts[:json]
            puts JSON.pretty_generate(runs)
          elsif runs.empty?
            puts "No hermetic ruby-fuzzer run volumes found."
          else
            runs.each do |r|
              meta = []
              meta << "campaign=#{r['campaign']}" if r["campaign"]
              meta << "created=#{r['created_at']}" if r["created_at"] && !r["created_at"].empty?
              suffix = meta.empty? ? "" : " [#{meta.join(' ')}]"
              puts "#{r['run_id']} (#{r['status']})#{suffix}  volume=#{r['volume']}"
            end
          end
          return 0
        when "pull"
          rid = opts[:run_id] || extra_args.shift
          raise RubyFuzzer::Campaign::CampaignError, "pull requires --run-id ID" if rid.to_s.strip.empty?

          info = RubyFuzzer::Campaign::WorkspaceBackend.list_runs.find { |r| r["run_id"] == rid }
          out_dir = opts[:publish_out_dir] || File.join(fuzz_root, "tmp", "pulled-#{rid}")
          backend = RubyFuzzer::Campaign::WorkspaceBackend::HermeticVolume.new(run_id: rid, image: RubyFuzzer::Campaign.default_image)
          backend.pull_artifacts!(out_dir: out_dir, full: opts[:full] == true, workspace_rel: info&.dig("workspace"))
          puts "Pulled #{opts[:full] ? 'full workspace' : 'artifacts'} for '#{rid}' -> #{out_dir}"
          return 0
        when "rm-run"
          rid = opts[:run_id] || extra_args.shift
          raise RubyFuzzer::Campaign::CampaignError, "rm-run requires --run-id ID" if rid.to_s.strip.empty?

          RubyFuzzer::Campaign::WorkspaceBackend.remove_run!(rid)
          puts "Removed hermetic run '#{rid}'."
          return 0
        when "ps"
          containers = RubyFuzzer::Campaign.list_containers
          if opts[:json]
            puts JSON.pretty_generate(containers)
          elsif containers.empty?
            puts "No running ruby-fuzzer campaign containers."
          else
            containers.each do |c|
              meta = []
              meta << "campaign=#{c['campaign_file']}" if c["campaign_file"]
              meta << "ws=#{c['workspace']}" if c["workspace"]
              suffix = meta.empty? ? "" : " [#{meta.join(' ')}]"
              puts "#{c['name']} (#{c['status']})#{suffix} -> #{RubyFuzzer::Campaign::ContainerRuntime.binary} exec -it #{Shellwords.escape(c['name'])} tmux -2 attach-session -t fuzzer"
            end
          end
          return 0
        when "docker-build"
          build_ctx = if instance && opts[:campaign].nil?
                        RubyFuzzer::Campaign.resolve_context(ir: instance.ir, campaign_path: instance.source_path, cli: opts, fuzz_root: fuzz_root)
                      elsif opts[:campaign]
                        RubyFuzzer::Campaign.resolve_context(campaign_path: opts[:campaign], cli: opts, fuzz_root: fuzz_root)
                      end
          RubyFuzzer::Campaign.ensure_docker_image!(fuzz_root: fuzz_root, build_dir: opts[:build_dir], ctx: build_ctx, force: opts[:force], dry_run: opts[:dry_run])
          return 0
        when "ensure-afl-passes"
          RubyFuzzer::Campaign.ensure_afl_passes!(fuzz_root: fuzz_root, dry_run: opts[:dry_run])
          return 0
        when "invalidate-docker-caches"
          RubyFuzzer::Campaign.invalidate_docker_dependent_caches!(fuzz_root: fuzz_root, build_dir: opts[:build_dir]) unless opts[:dry_run]
          return 0
        end

        if plugin && !plugin.requires_campaign?
          res = plugin.handler.call({ fuzz_root: fuzz_root, project_root: project_root, cli: opts }, extra_args)
          return res.is_a?(Integer) ? res : 0
        end

        if opts[:hermetic] && opts[:run_id] && opts[:campaign].nil? && instance.nil?
          info = RubyFuzzer::Campaign::WorkspaceBackend.list_runs.find { |r| r["run_id"] == opts[:run_id] }
          opts[:campaign] = info["campaign_file"] if info && info["campaign_file"] && !info["campaign_file"].empty?
        end

        ctx = if instance && opts[:campaign].nil?
                RubyFuzzer::Campaign.resolve_context(ir: instance.ir, campaign_path: instance.source_path, cli: opts, fuzz_root: fuzz_root)
              else
                RubyFuzzer::Campaign.resolve_context(campaign_path: opts[:campaign], cli: opts, fuzz_root: fuzz_root)
              end
        ws = ctx[:ws]
        plan = ctx[:plan]

        if opts[:run_id].nil? && opts[:container_name].to_s.strip.empty? &&
           !opts[:dry_run] && !ctx[:ws_overridden] && !RubyFuzzer::Campaign.in_docker? &&
           (%w[attach status logs stop stats monitor exec].include?(subcmd) ||
             (plugin&.targets_run? && !RubyFuzzer::Campaign::Commands.help_requested?(extra_args))) &&
           !RubyFuzzer::Campaign.container_running?(ctx[:container_name])
          running = RubyFuzzer::Campaign::WorkspaceBackend.list_runs.select do |r|
            r["status"] == "running" && r["campaign"] == plan["name"]
          end
          if running.size == 1
            opts[:hermetic] = true
            opts[:run_id] = running.first["run_id"]
            $stderr.puts "[info] Targeting running hermetic run '#{opts[:run_id]}'"
            ctx = if instance && opts[:campaign].nil?
                    RubyFuzzer::Campaign.resolve_context(ir: instance.ir, campaign_path: instance.source_path, cli: opts, fuzz_root: fuzz_root)
                  else
                    RubyFuzzer::Campaign.resolve_context(campaign_path: opts[:campaign], cli: opts, fuzz_root: fuzz_root)
                  end
            ws = ctx[:ws]
            plan = ctx[:plan]
          elsif running.size > 1
            ids = running.map { |r| r["run_id"] }.join(", ")
            raise RubyFuzzer::Campaign::CampaignError, "Multiple running hermetic runs for '#{plan['name']}': #{ids} (pass --run-id ID)"
          end
        end

        case subcmd
        when "run"
          return RubyFuzzer::Campaign.run_campaign!(ctx, detach: opts[:detach], dry_run: opts[:dry_run], skip_sync: opts[:skip_sync], skip_build: opts[:skip_build])
        when "validate"
          sp = RubyFuzzer::Topology.schema_path(fuzz_root)
          if opts[:json]
            puts JSON.pretty_generate(
              "valid" => true,
              "schema" => sp,
              "campaign" => ctx[:campaign_path],
              "schema_version" => plan["schema_version"],
              "name" => plan["name"],
              "workspace" => plan["workspace"],
              "lifecycle" => ctx[:lifecycle],
              "sources" => plan["sources"].keys,
              "fuzzers" => plan["fuzzers"].keys,
              "workers" => plan["workers"].map { |w| w["id"] }
            )
          else
            puts "OK: #{ctx[:campaign_path]} valid against #{sp} (schema_version=#{plan['schema_version']}, #{plan['fuzzers'].size} fuzzers, #{plan['workers'].size} workers)"
          end
          0
        when "compile"
          puts JSON.pretty_generate(ctx[:ir])
          0
        when "plan"
          puts JSON.pretty_generate(plan)
          0
        when "paths", "env", "docker-args", "plan-launch", "sync", "sync-ruby"
          delegated = [subcmd]
          delegated.push("--build-dir", ws[:build_dir]) if opts[:build_dir]
          delegated.push("--cache-dir", opts[:cache_dir]) if opts[:cache_dir]
          delegated.push("--fuzz-dir", ws[:fuzz_dir]) if opts[:fuzz_dir]
          delegated.push("--corpus-dir", ws[:corpus_dir]) if opts[:corpus_dir]
          delegated.push("--bin-dir", ws[:bin_dir]) if opts[:bin_dir]
          delegated << "--build-ruby" if opts[:build_ruby]
          delegated << "--dry-run" if opts[:dry_run]
          delegated << "--no-stage" if opts[:no_stage]
          delegated << "--relative" if opts[:relative]
          delegated << "--shell" if opts[:shell]
          delegated << "--json" if opts[:json]
          RubyFuzzer::TopologyCLI.run(
            delegated,
            preloaded_ir: ctx[:ir],
            preloaded_plan: plan,
            preloaded_path: ctx[:campaign_path]
          )
        when "build"
          if opts[:in_container_step]
            RubyFuzzer::Campaign.ensure_afl_passes!(fuzz_root: fuzz_root, dry_run: opts[:dry_run])
            resolved = RubyFuzzer::Topology.read_json(File.join(ws[:build_dir], "topology.resolved.json"))
            RubyFuzzer::Topology.normalize_runtime_paths!(resolved, fuzz_root: fuzz_root) if resolved
            resolved ||= plan
            plan["sources"].each do |id, s|
              s.merge!(resolved["sources"][id].slice("resolved", "path", "gen_dir", "commit", "oracle_dir", "ruby_bin").compact) if resolved["sources"][id]
            end
            RubyFuzzer::Topology.build_plan!(plan, fuzz_root: fuzz_root, build_dir: ws[:build_dir], dry_run: opts[:dry_run])
            unless opts[:dry_run]
              puts FuzzProvenance.write_build_manifest(ws[:build_dir], repo_root: fuzz_root)
              puts "Fuzzers up to date"
            end
          else
            RubyFuzzer::Campaign.build!(ctx, skip_sync: opts[:skip_sync], dry_run: opts[:dry_run], build_ruby: opts[:build_ruby])
          end
          0
        when "attach"
          cname = ctx[:container_name]
          if opts[:dry_run]
            puts RubyFuzzer::Campaign.attach_command_string(ctx)
            return 0
          end
          unless RubyFuzzer::Campaign.container_running?(cname)
            raise RubyFuzzer::Campaign::CampaignError, "Container '#{cname}' is not running (check '#{RubyFuzzer::Campaign.script_cli_prefix(ctx)} ps')"
          end

          exec(*RubyFuzzer::Campaign::ContainerRuntime.exec_cmd(cname, ["tmux", "-2", "attach-session", "-t", "fuzzer"], interactive: true, tty: true))
        when "stop"
          RubyFuzzer::Campaign.stop_campaign!(ctx, cli_opts: opts, dry_run: opts[:dry_run])
          0
        when "logs"
          log_args = extra_args.dup
          log_args << "-f" if opts[:follow]
          log_args << "--raw" if opts[:raw]
          log_args.push("--tail", opts[:tail].to_s) if opts[:tail]
          return RubyFuzzer::Campaign.show_workspace_logs(ctx, log_args, json: opts[:json])
        when "status", "stats"
          cname = ctx[:container_name]
          if (subcmd == "status" || opts[:live]) && RubyFuzzer::Campaign.container_running?(cname) && !opts[:json]
            guest_afl = RubyFuzzer::Campaign.guest_path_for(ws[:afl_dir], ctx, ws_key: "dir")
            exec(*RubyFuzzer::Campaign::ContainerRuntime.exec_cmd(cname, ["ruby", "/ruby-fuzzer/runtime/status.rb", guest_afl], interactive: $stdin.tty?, tty: $stdout.tty?))
          end
          if ctx[:hermetic] && !RubyFuzzer::Campaign.in_docker?
            inner = ["ruby", "./bin/campaign.rb", "stats", "--campaign", RubyFuzzer::Campaign.container_ir_guest_path(ctx)]
            inner << "--json" if opts[:json]
            RubyFuzzer::Campaign.run_in_container!(ctx, inner, include_caches: false, dry_run: opts[:dry_run])
            return 0
          end
          stats = RubyFuzzer::Campaign.collect_stats(ctx)
          if opts[:json]
            puts JSON.pretty_generate(stats)
          else
            RubyFuzzer::Campaign.print_stats_summary(ctx, stats)
          end
          0
        when "report"
          RubyFuzzer::Campaign.run_report!(ctx, dry_run: opts[:dry_run])
          0
        when "coverage"
          RubyFuzzer::Campaign.run_standalone_coverage!(
            ctx,
            skip_sync: opts[:skip_sync],
            build_ruby: opts[:build_ruby],
            cache_dir: opts[:cache_dir],
            dry_run: opts[:dry_run]
          )
          0
        when "publish"
          RubyFuzzer::Campaign.run_publish!(ctx, extra_args: extra_args, dry_run: opts[:dry_run])
          0
        when "retriage"
          RubyFuzzer::Campaign.run_retriage!(
            ctx,
            extra_args: extra_args,
            skip_sync: opts[:skip_sync],
            skip_build: opts[:skip_build],
            run_report: opts[:report],
            run_publish: opts[:publish],
            build_ruby: opts[:build_ruby],
            cache_dir: opts[:cache_dir],
            dry_run: opts[:dry_run]
          )
          0
        when "verify"
          RubyFuzzer::Campaign.run_verify!(
            ctx,
            extra_args: extra_args,
            skip_sync: opts[:skip_sync],
            build_ruby: opts[:build_ruby],
            cache_dir: opts[:cache_dir],
            dry_run: opts[:dry_run]
          )
          0
        when "monitor"
          port = opts[:port] || opts[:monitor_port] || 8080
          if ctx[:hermetic] && !RubyFuzzer::Campaign.in_docker?
            guest_ws = RubyFuzzer::Campaign.guest_path_for(ws[:fuzz_dir], ctx, ws_key: "dir")
            mon_cmd = ["ruby", "./bin/monitor.rb", guest_ws, "--host", "0.0.0.0", "--port", port.to_s, *extra_args]
            ports = extra_args.include?("--once") ? [] : ["127.0.0.1:#{port}:#{port}"]
            RubyFuzzer::Campaign.run_in_container!(ctx, mon_cmd, interactive: true, include_caches: false, ports: ports, dry_run: opts[:dry_run])
            0
          else
            mon_cmd = [RbConfig.ruby, File.join(fuzz_root, "bin", "monitor.rb"), ws[:fuzz_dir], "--port", port.to_s, *extra_args]
            system(*mon_cmd, chdir: fuzz_root) ? 0 : 1
          end
        when "exec"
          raise RubyFuzzer::Campaign::CampaignError, "exec requires a command after -- (e.g. exec --run-id ID -- ruby ./bin/queue_health.rb ...)" if extra_args.empty?

          RubyFuzzer::Campaign.run_in_container!(ctx, extra_args, interactive: true, include_caches: false, dry_run: opts[:dry_run])
          0
        when "bisect"
          if ctx[:hermetic] && !RubyFuzzer::Campaign.in_docker?
            triage_guest = RubyFuzzer::Campaign.guest_path_for(ws[:triage_dir], ctx, ws_key: "triage_dir")
            RubyFuzzer::Campaign.run_in_container!(ctx, ["ruby", "./triage/bisect.rb", "--triage-dir", triage_guest, *extra_args], interactive: true, include_caches: false, dry_run: opts[:dry_run])
            return 0
          end
          RubyFuzzer::Campaign.ensure_docker_image!(fuzz_root: fuzz_root, ctx: ctx, dry_run: opts[:dry_run])
          ir_host = RubyFuzzer::Campaign.write_container_ir!(ctx, dry_run: opts[:dry_run])
          camp_env = File.file?(ir_host) ? ir_host : ctx[:campaign_path]
          ok = system({ "CAMPAIGN" => camp_env, "TOPOLOGY" => camp_env }, RbConfig.ruby, File.join(fuzz_root, "triage", "bisect.rb"), "--triage-dir", ws[:triage_dir], *extra_args, chdir: fuzz_root)
          ok ? 0 : 1
        when "match"
          RubyFuzzer::Campaign.ensure_docker_image!(fuzz_root: fuzz_root, ctx: ctx, dry_run: opts[:dry_run])
          RubyFuzzer::Campaign.run_in_container!(ctx, ["ruby", "./triage/match.rb", "--triage-dir", RubyFuzzer::Campaign.guest_path_for(ws[:triage_dir], ctx, ws_key: "triage_dir"), *extra_args], interactive: true, dry_run: opts[:dry_run])
          0
        when "explain"
          RubyFuzzer::Campaign.ensure_docker_image!(fuzz_root: fuzz_root, ctx: ctx, dry_run: opts[:dry_run])
          RubyFuzzer::Campaign.build!(ctx, skip_sync: opts[:skip_sync], skip_build: opts[:skip_build], dry_run: opts[:dry_run]) unless opts[:skip_build]
          triage_guest = RubyFuzzer::Campaign.guest_path_for(ws[:triage_dir], ctx, ws_key: "triage_dir")
          RubyFuzzer::Campaign.run_in_container!(ctx, ["ruby", "./triage/explain.rb", "--triage-dir", triage_guest, *extra_args], interactive: true, dry_run: opts[:dry_run])
          0
        when "inspect"
          if ctx[:hermetic] && !RubyFuzzer::Campaign.in_docker?
            triage_guest = RubyFuzzer::Campaign.guest_path_for(ws[:triage_dir], ctx, ws_key: "triage_dir")
            RubyFuzzer::Campaign.run_in_container!(ctx, ["ruby", "./triage/inspect.rb", "--triage-dir", triage_guest, *extra_args], interactive: true, include_caches: false, dry_run: opts[:dry_run])
            return 0
          end
          ir_host = RubyFuzzer::Campaign.write_container_ir!(ctx, dry_run: opts[:dry_run])
          camp_env = File.file?(ir_host) ? ir_host : ctx[:campaign_path]
          ok = system({ "CAMPAIGN" => camp_env, "TOPOLOGY" => camp_env }, RbConfig.ruby, File.join(fuzz_root, "triage", "inspect.rb"), "--triage-dir", ws[:triage_dir], *extra_args, chdir: fuzz_root)
          ok ? 0 : 1
        when "accel"
          RubyFuzzer::Campaign.ensure_docker_image!(fuzz_root: fuzz_root, ctx: ctx, dry_run: opts[:dry_run])
          RubyFuzzer::Campaign.run_in_container!(ctx, ["./test/test_accel.sh", *extra_args], dry_run: opts[:dry_run])
          0
        when "shell"
          RubyFuzzer::Campaign.ensure_docker_image!(fuzz_root: fuzz_root, ctx: ctx, dry_run: opts[:dry_run])
          RubyFuzzer::Campaign.run_in_container!(ctx, ["/bin/bash", *extra_args], interactive: true, dry_run: opts[:dry_run])
          0
        when "clean"
          if ctx[:hermetic] && !RubyFuzzer::Campaign.in_docker?
            inner = ["ruby", "./bin/campaign.rb", "clean", "--campaign", RubyFuzzer::Campaign.container_ir_guest_path(ctx)]
            RubyFuzzer::Campaign.run_in_container!(ctx, inner, include_caches: false, dry_run: opts[:dry_run])
            return 0
          end
          ws_abs = File.expand_path(ws[:fuzz_dir])
          preserved_dirs = [ws[:triage_dir], ws[:build_dir]].map { |p| File.expand_path(p) }.uniq
          kept_labels = preserved_dirs.map do |p|
            p.start_with?("#{ws_abs}/") ? "#{p.delete_prefix("#{ws_abs}/")}/" : p
          end
          puts "Removing runtime files under #{ws[:fuzz_dir]}/ (preserving #{kept_labels.join(', ')})"
          RubyFuzzer::Campaign.clean_preserving_paths(ws[:fuzz_dir], preserved_dirs) unless opts[:dry_run]
          0
        else
          if plugin
            res = plugin.handler.call(ctx, extra_args)
            res.is_a?(Integer) ? res : 0
          else
            raise RubyFuzzer::Campaign::CampaignError, "Unknown subcommand '#{subcmd}' (run --help)"
          end
        end
      rescue RubyFuzzer::Topology::TopologyError, RubyFuzzer::Campaign::CampaignError, RubyFuzzer::CampaignDSL::Error, RubyFuzzer::Progress::StageCommandError, OptionParser::ParseError => e
        warn "Error: #{e.message}" unless e.instance_variable_defined?(:@logged_by_progress)
        1
      end

      # Peel off only campaign-routing flags for plugin subcommands so short
      # flags like `-c cluster-02`, `-d 60`, `-w worker`, and `-h/--help` pass
      # through untouched to the plugin.
      def extract_plugin_routing_opts!(argv, opts, instance:)
        value_flags = {
          "--campaign" => ->(v) { opts[:campaign] = v },
          "--topology" => ->(v) { opts[:campaign] = v },
          "--build-dir" => ->(v) { opts[:build_dir] = File.expand_path(v) },
          "--cache-dir" => ->(v) { opts[:cache_dir] = File.expand_path(v) },
          "--fuzz-dir" => ->(v) { opts[:fuzz_dir] = File.expand_path(v) },
          "--corpus-dir" => ->(v) { opts[:corpus_dir] = File.expand_path(v) },
          "--bin-dir" => ->(v) { opts[:bin_dir] = File.expand_path(v) },
          "--container-name" => ->(v) { opts[:container_name] = v },
          "--run-id" => ->(v) { opts[:run_id] = v }
        }
        if instance.nil? && opts[:campaign].nil? && argv.first && !argv.first.start_with?("-") &&
           %w[.rb .json].include?(File.extname(argv.first))
          opts[:campaign] = argv.shift
        end
        forwarded = []
        until argv.empty?
          tok = argv.shift
          if tok == "--hermetic"
            opts[:hermetic] = true
          elsif value_flags.key?(tok)
            raise OptionParser::MissingArgument, tok if argv.empty?

            value_flags[tok].call(argv.shift)
          elsif (eq = tok.index("=")) && value_flags.key?(tok[0...eq])
            value_flags[tok[0...eq]].call(tok[(eq + 1)..])
          elsif tok == "-c" && instance.nil? && opts[:campaign].nil? && argv.first &&
                (%w[.rb .json].include?(File.extname(argv.first)) || File.file?(argv.first))
            opts[:campaign] = argv.shift
          else
            forwarded << tok
          end
        end
        forwarded
      end
    end
  end
end
