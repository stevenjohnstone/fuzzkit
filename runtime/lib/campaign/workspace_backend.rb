# frozen_string_literal: true

require "fileutils"
require "json"
require "open3"
require "securerandom"
require "time"
require "zlib"

module RubyFuzzer
  module Campaign
    # Workspace storage strategies orthogonal to {ContainerRuntime}.
    #
    # - {BindMount}: default local mode; mounts `fuzz_root` directly at
    #   `/ruby-fuzzer`. Zero push/pull overhead, immediate host visibility.
    # - {HermeticVolume}: mounts a per-run named volume `ruby-fuzz-run-<id>`
    #   at `/ruby-fuzzer` (plus optional shared cache volumes). No host bind
    #   mounts — works over remote `DOCKER_HOST=ssh://...`, supports concurrent
    #   runs of the same campaign, and gets native Linux ext4 I/O on macOS.
    module WorkspaceBackend
      VOLUME_PREFIX = "ruby-fuzz-run-"
      DEFAULT_CACHE_VOLUME = "ruby-fuzzer-cache"

      # Explicit allowlist streamed into hermetic run volumes (~5 MB raw / ~1 MB
      # gzipped). Private/heavy paths (`bugs/`, `TODO.md`, `.git/`, `tmp/`,
      # `build/`, `*.zip`) are intentionally excluded.
      REPO_ALLOWLIST = %w[
        bin
        campaigns
        container
        dict
        gems
        harnesses
        lib
        engine
        libprismmutator
        oracles
        patches
        report
        runtime
        seeds
        tools
        triage
        Makefile
        topology.schema.json
      ].freeze

      REPO_TAR_EXCLUDES = %w[
        .git
        *.o
        *.so
        *.a
        *.bundle
        *.profraw
        *.profdata
        .ruby_afl
        tmp
      ].freeze

      module_function

      def volume_name_for(run_id)
        "#{VOLUME_PREFIX}#{run_id}"
      end

      RUN_ID_ADJECTIVES = %w[
        amber agile bold brisk bright calm crisp clever coral crimson
        daring deft eager fair fast fierce frosty gentle gleaming golden
        grand hardy hasty keen kind lively lucid merry mighty misty
        nimble noble ochre crisp pale placid proud quick quiet rapid
        ready rosy ruby rustic sage sharp silent silver sleek smart
        smooth snappy solar solid sonic spry steady stout sunny swift
        tidy vivid warm wild witty zesty
      ].uniq.freeze

      RUN_ID_NOUNS = %w[
        acorn alder badger birch brook cedar cliff cloud comet coral
        crane creek crow dawn delta dune eagle ember falcon fern
        finch fjord flint fox gale gecko glade grove gull hawk
        heron ibis jade jay kestrel lark laurel lynx maple marsh
        meadow merlin mink moss newt oak osprey otter owl panda
        pebble pine plover puma quartz raven reed robin seal spark
        spruce stork swift tern thrush tiger wren
      ].uniq.freeze

      def generate_run_id(campaign_name)
        slug = campaign_name.to_s.downcase.gsub(/[^a-z0-9]+/, "-").gsub(/\A-+|-+\z/, "")
        slug = "default" if slug.empty?
        adj = RUN_ID_ADJECTIVES[SecureRandom.random_number(RUN_ID_ADJECTIVES.length)]
        noun = RUN_ID_NOUNS[SecureRandom.random_number(RUN_ID_NOUNS.length)]
        "#{slug[0, 28]}-#{adj}-#{noun}"
      end

      def for_context(ctx)
        if ctx[:hermetic]
          HermeticVolume.new(run_id: ctx[:run_id], image: ctx[:image] || Campaign.default_image)
        else
          BindMount.new
        end
      end

      # Default local filesystem bind-mount backend.
      class BindMount
        def hermetic? = false
        def run_id = nil
        def volume_name = nil

        def mount_args(ctx, plan:, include_caches: true)
          _ = include_caches
          raise CampaignError, "Runtime '#{ContainerRuntime.runtime_name}' does not support bind mounts; use --hermetic" unless ContainerRuntime.supports_bind_mounts?

          fuzz_root = ctx[:fuzz_root]
          args = Topology.docker_mount_args(plan, topology_path: nil, fuzz_root: fuzz_root)
          if ENV["FUZZ_CCACHE"].to_s.strip != "0" && ENV["CCACHE_DIR"].to_s.strip.empty?
            ccache_vol = ENV.fetch("FUZZ_CCACHE_VOLUME", DEFAULT_CCACHE_VOLUME).to_s.strip
            args = ["-v", "#{ccache_vol}:/ccache", *args] unless ccache_vol.empty?
          end
          [*args, "-v", "#{fuzz_root}:/ruby-fuzzer"]
        end

        def prepare!(_ctx, dry_run: false) = true
        def write_ir!(ctx, dry_run: false) = Campaign.write_container_ir!(ctx, dry_run: dry_run)
      end

      # Hermetic per-run named-volume backend (zero host bind mounts).
      class HermeticVolume
        attr_reader :run_id, :volume_name, :image

        def initialize(run_id:, image:)
          @run_id = run_id.to_s.strip
          raise CampaignError, "HermeticVolume requires a non-empty run_id" if @run_id.empty?

          @volume_name = WorkspaceBackend.volume_name_for(@run_id)
          @image = image
        end

        def hermetic? = true

        def mount_args(_ctx, plan: nil, include_caches: true)
          raise CampaignError, "Runtime '#{ContainerRuntime.runtime_name}' does not support named volumes" unless ContainerRuntime.supports_volumes?

          args = []
          if include_caches && ENV["FUZZ_CCACHE"].to_s.strip != "0" && ENV["CCACHE_DIR"].to_s.strip.empty?
            ccache_vol = ENV.fetch("FUZZ_CCACHE_VOLUME", DEFAULT_CCACHE_VOLUME).to_s.strip
            args.push("-v", "#{ccache_vol}:/ccache") unless ccache_vol.empty?
          end
          args.push("-v", "#{@volume_name}:/ruby-fuzzer")
          if include_caches && ENV["FUZZ_SHARED_CACHE"].to_s.strip != "0"
            cache_vol = ENV.fetch("FUZZ_CACHE_VOLUME", DEFAULT_CACHE_VOLUME).to_s.strip
            args.push("-v", "#{cache_vol}:/ruby-fuzzer/tmp/ruby-afl-cache") unless cache_vol.empty?
          end
          args
        end

        def prepare!(ctx, dry_run: false)
          return true if dry_run
          return true if ContainerRuntime.volume_exists?(@volume_name)

          plan = ctx[:plan] || {}
          labels = {
            "ruby_fuzzer.run_id" => @run_id,
            "ruby_fuzzer.campaign" => plan["name"],
            "ruby_fuzzer.campaign_file" => ctx[:campaign_rel] || ctx[:campaign_path],
            "ruby_fuzzer.workspace" => Topology.path_relative_or_abs(ctx.dig(:ws, :fuzz_dir).to_s, ctx[:fuzz_root])
          }
          ContainerRuntime.volume_create(@volume_name, labels: labels)
          init_volume_permissions!
          push_repo!(ctx[:fuzz_root])
          push_external_sources!(ctx)
          write_meta!(ctx)
          true
        end

        def init_volume_permissions!
          mounts = ["-v", "#{@volume_name}:/vol"]
          dirs = "/vol"
          if ENV["FUZZ_CCACHE"].to_s.strip != "0" && ENV["CCACHE_DIR"].to_s.strip.empty?
            ccache_vol = ENV.fetch("FUZZ_CCACHE_VOLUME", DEFAULT_CCACHE_VOLUME).to_s.strip
            unless ccache_vol.empty?
              ContainerRuntime.volume_create(ccache_vol) unless ContainerRuntime.volume_exists?(ccache_vol)
              mounts.push("-v", "#{ccache_vol}:/ccache")
              dirs = "#{dirs} /ccache"
            end
          end
          if ENV["FUZZ_SHARED_CACHE"].to_s.strip != "0"
            cache_vol = ENV.fetch("FUZZ_CACHE_VOLUME", DEFAULT_CACHE_VOLUME).to_s.strip
            unless cache_vol.empty?
              ContainerRuntime.volume_create(cache_vol) unless ContainerRuntime.volume_exists?(cache_vol)
              mounts.push("-v", "#{cache_vol}:/cache")
              dirs = "#{dirs} /cache"
            end
          end
          cmd = ContainerRuntime.run_cmd(
            image: @image,
            cmd_args: ["sh", "-c", "mkdir -p /vol/tmp/ruby-afl-cache /vol/tmp/gems && chmod 0777 #{dirs} /vol/tmp /vol/tmp/ruby-afl-cache /vol/tmp/gems"],
            mount_args: mounts,
            workdir: "/vol",
            use_setarch: false,
            user: "0:0"
          )
          _out, err, st = Open3.capture3(*cmd)
          raise CampaignError, "Failed initializing volume permissions: #{err.strip}" unless st.success?
        end

        def write_ir!(ctx, dry_run: false)
          ir_data = rewritten_ir(ctx)
          rel_path = Topology.path_relative_or_abs(Campaign.ir_snapshot_host_path(ctx), ctx[:fuzz_root])
          return rel_path if dry_run

          push_single_file!(rel_path, "#{JSON.pretty_generate(ir_data)}\n")
          rel_path
        end

        def write_meta!(ctx)
          repo_sha, = Open3.capture2("git", "-C", ctx[:fuzz_root], "rev-parse", "--short=9", "HEAD")
          meta = {
            "run_id" => @run_id,
            "volume" => @volume_name,
            "campaign" => ctx.dig(:plan, "name"),
            "campaign_rel" => ctx[:campaign_rel],
            "workspace_rel" => Topology.path_relative_or_abs(ctx.dig(:ws, :fuzz_dir).to_s, ctx[:fuzz_root]),
            "image" => @image,
            "image_id" => ContainerRuntime.image_id(@image),
            "runtime" => ContainerRuntime.runtime_name,
            "repo_sha" => repo_sha.to_s.strip,
            "created_at" => Time.now.utc.iso8601
          }
          push_single_file!("run.meta.json", "#{JSON.pretty_generate(meta)}\n")
        end

        def rewritten_ir(ctx)
          ir = Campaign.container_ir(ctx)
          fuzz_root = File.expand_path(ctx[:fuzz_root])
          if ir["sources"].is_a?(Hash)
            ir["sources"].each do |id, spec|
              next unless spec.is_a?(Hash) && spec["dir"] && !Topology.blank?(spec["dir"])

              abs = File.expand_path(spec["dir"])
              next if abs == fuzz_root || abs.start_with?("#{fuzz_root}/")

              safe_id = id.to_s.gsub(/[^a-zA-Z0-9_-]/, "_")
              spec["dir"] = ".external/src_#{safe_id}"
            end
          end
          ir
        end

        def push_repo!(fuzz_root)
          entries = REPO_ALLOWLIST.select { |e| File.exist?(File.join(fuzz_root, e)) }
          raise CampaignError, "No allowlisted framework entries found under #{fuzz_root}" if entries.empty?

          tar_cmd = ["tar"]
          REPO_TAR_EXCLUDES.each { |pat| tar_cmd.push("--exclude", pat) }
          tar_cmd.push("-czf", "-", "-C", fuzz_root, *entries)
          stream_tar_into_volume!(tar_cmd, dest_path: ".")
        end

        def push_external_sources!(ctx)
          fuzz_root = File.expand_path(ctx[:fuzz_root])
          sources = ctx.dig(:ir, "sources")
          return unless sources.is_a?(Hash)

          sources.each do |id, spec|
            next unless spec.is_a?(Hash) && spec["dir"] && !Topology.blank?(spec["dir"])

            abs = File.expand_path(spec["dir"])
            next if abs == fuzz_root || abs.start_with?("#{fuzz_root}/") || !File.directory?(abs)

            safe_id = id.to_s.gsub(/[^a-zA-Z0-9_-]/, "_")
            tar_cmd = ["tar", "--exclude", ".git", "-czf", "-", "-C", abs, "."]
            stream_tar_into_volume!(tar_cmd, dest_path: ".external/src_#{safe_id}")
          end
        end

        def push_single_file!(rel_path, content)
          cmd = ContainerRuntime.run_cmd(
            image: @image,
            cmd_args: ["sh", "-c", 'mkdir -p "$(dirname "$1")" && cat > "$1"', "--", rel_path],
            interactive: true,
            tty: false,
            mount_args: ["-v", "#{@volume_name}:/vol"],
            workdir: "/vol",
            use_setarch: false
          )
          _out, err, st = Open3.capture3(*cmd, stdin_data: content, binmode: true)
          raise CampaignError, "Failed to write '#{rel_path}' into volume '#{@volume_name}': #{err.strip}" unless st.success?
        end

        def stream_tar_into_volume!(tar_cmd, dest_path:)
          push_cmd = ContainerRuntime.push_tar_cmd(volume: @volume_name, image: @image, dest_path: dest_path)
          tar_env = { "COPYFILE_DISABLE" => "1" }
          r, w = IO.pipe
          r.binmode
          w.binmode
          tar_pid = Process.spawn(tar_env, *tar_cmd, out: w)
          w.close
          _out, err, push_st = Open3.capture3(*push_cmd, stdin_data: r.read, binmode: true)
          r.close
          _, tar_st = Process.wait2(tar_pid)
          raise CampaignError, "Failed creating tar stream for '#{dest_path}'" unless tar_st.success?
          raise CampaignError, "Failed pushing tar into volume '#{@volume_name}': #{err.strip}" unless push_st.success?
        end

        def pull_artifacts!(out_dir:, full: false, workspace_rel: nil)
          ws_glob = workspace_rel.to_s.strip.empty? ? "tmp/fuzz*" : workspace_rel.to_s.strip
          script = if full
                     "tar -czf - --ignore-failed-read run.meta.json #{ws_glob} 2>/dev/null || true"
                   else
                     <<~SH
                       files="run.meta.json"
                       for d in #{ws_glob}; do
                         [ -d "$d" ] || continue
                         for sub in build/fuzz.versions.json report/index.html report/live_metrics.jsonl report/sys_metrics.jsonl report/coverage report/chunks logs; do
                           [ -e "$d/$sub" ] && files="$files $d/$sub"
                         done
                         if [ -d "$d/report/triage" ]; then
                           for f in clusters.json metadata.json; do
                             [ -f "$d/report/triage/$f" ] && files="$files $d/report/triage/$f"
                           done
                           find "$d/report/triage" -maxdepth 3 \\( -name 'input.min*' -o -name 'meta.json' -o -name 'verify.sh' \\) > /tmp/pull_list 2>/dev/null || true
                         fi
                         find "$d" -maxdepth 4 -name 'fuzzer_stats' >> /tmp/pull_list 2>/dev/null || true
                       done
                       for f in $files; do [ -e "$f" ] && echo "$f" >> /tmp/pull_list; done
                       if [ -s /tmp/pull_list ]; then
                         sort -u /tmp/pull_list | tar -czf - -T -
                       else
                         tar -czf - --files-from /dev/null
                       fi
                     SH
                   end
          cname = "ruby-fuzzer-run-#{@run_id}"
          pull_cmd = if Campaign.container_running?(cname)
                       ContainerRuntime.exec_cmd(cname, ["sh", "-c", script], workdir: "/ruby-fuzzer")
                     else
                       ContainerRuntime.pull_tar_cmd(volume: @volume_name, image: @image, script: script)
                     end
          FileUtils.mkdir_p(out_dir)
          data, err, st = Open3.capture3(*pull_cmd, binmode: true)
          raise CampaignError, "Failed pulling artifacts from '#{@volume_name}': #{err.strip}" unless st.success? && !data.empty?

          _o2, e2, s2 = Open3.capture3("tar", "-xzf", "-", "-C", out_dir, stdin_data: data, binmode: true)
          raise CampaignError, "Failed extracting pulled artifacts into '#{out_dir}': #{e2.strip}" unless s2.success?

          out_dir
        end
      end

      def list_runs
        vols = ContainerRuntime.volume_ls(prefix: VOLUME_PREFIX)
        running = ContainerRuntime.list_containers.each_with_object({}) do |c, h|
          rid = c["run_id"]
          h[rid] = c if rid && !rid.empty?
          h[c["name"].delete_prefix("ruby-fuzzer-run-")] ||= c
          h[c["name"].delete_prefix("ruby-fuzzer-")] ||= c
        end
        vols.map do |v|
          rid = v["run_id"] || v["name"].delete_prefix(VOLUME_PREFIX)
          cont = running[rid]
          {
            "run_id" => rid,
            "volume" => v["name"],
            "campaign" => v["campaign"] || cont&.dig("campaign"),
            "campaign_file" => v["campaign_file"] || cont&.dig("campaign_file"),
            "workspace" => v["workspace"] || cont&.dig("workspace"),
            "created_at" => v["created_at"],
            "size_bytes" => v["size_bytes"],
            "status" => cont ? "running" : "stopped",
            "container" => cont&.dig("name")
          }
        end
      end

      def remove_run!(run_id)
        vol = volume_name_for(run_id)
        cname = "ruby-fuzzer-run-#{run_id}"
        Campaign.stop_container!(cname, quiet: true) if Campaign.container_running?(cname)
        ContainerRuntime.volume_rm(vol)
      end
    end
  end
end
