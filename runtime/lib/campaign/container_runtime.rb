# frozen_string_literal: true

require "etc"
require "json"
require "open3"
require "shellwords"

module RubyFuzzer
  module Campaign
    # Thin adapter normalizing CLI differences across container and micro-VM
    # runtimes (`docker`, `podman`, Apple's `container` CLI >= 1.8.0, or any
    # custom adapter registered via {.register}).
    #
    # == Runtime Selection
    # 1. `FUZZ_CONTAINER_RUNTIME` (or `RUBY_AFL_RUNTIME`) when set to a
    #    non-empty value other than `"auto"`.
    # 2. Auto-detection: `"container"` if `container` is executable on `PATH`,
    #    otherwise `"docker"`.
    #
    # See `docs/container_runtime.md` for environment variables, the full
    # adapter contract, and guest-VM requirements for writing custom backends.
    module ContainerRuntime
      SUPPORTED_RUNTIMES = %w[docker podman container].freeze
      DEFAULT_APPLE_MEMORY = "16G"
      DEFAULT_VOLUME_SIZE = "64G"

      @custom_adapters = {}

      module_function

      # Register a custom runtime adapter responding to the ContainerRuntime
      # contract (`binary`, `build_cmd`, `run_cmd`, `exec_cmd`, `stop_cmd`,
      # `logs_cmd`, `image_id`, `container_running?`, `list_containers`).
      def register(name, adapter)
        @custom_adapters[name.to_s.strip.downcase] = adapter
      end

      def unregister(name)
        @custom_adapters.delete(name.to_s.strip.downcase)
      end

      def custom_adapter(name = runtime_name)
        @custom_adapters[name]
      end

      def command_available?(cmd)
        ENV.fetch("PATH", "").split(File::PATH_SEPARATOR).any? do |dir|
          next false if dir.empty?

          path = File.join(dir, cmd)
          File.executable?(path) && !File.directory?(path)
        end
      end

      def detect_runtime
        command_available?("container") ? "container" : "docker"
      end

      def runtime_name
        raw = ENV["FUZZ_CONTAINER_RUNTIME"].to_s.strip
        raw = ENV["RUBY_AFL_RUNTIME"].to_s.strip if raw.empty?
        name = (raw.empty? || raw.downcase == "auto") ? detect_runtime : raw.downcase
        unless SUPPORTED_RUNTIMES.include?(name) || @custom_adapters.key?(name)
          valid = (SUPPORTED_RUNTIMES + @custom_adapters.keys).uniq.join(", ")
          raise CampaignError, "Unsupported container runtime '#{name}' (expected one of: #{valid})"
        end

        name
      end

      def binary
        adapter = custom_adapter
        return adapter.binary if adapter

        runtime_name
      end

      def apple_container?
        runtime_name == "container"
      end

      def supports_volumes?
        adapter = custom_adapter
        return adapter.supports_volumes? if adapter&.respond_to?(:supports_volumes?)

        true
      end

      def supports_bind_mounts?
        adapter = custom_adapter
        return adapter.supports_bind_mounts? if adapter&.respond_to?(:supports_bind_mounts?)

        true
      end

      def default_apple_cpus
        n = begin
          Etc.nprocessors
        rescue StandardError
          8
        end
        [n, 16].min.to_s
      end

      def resource_flags
        cpus = ENV["FUZZ_CONTAINER_CPUS"].to_s.strip
        mem = ENV["FUZZ_CONTAINER_MEMORY"].to_s.strip
        if apple_container?
          cpus = default_apple_cpus if cpus.empty?
          mem = DEFAULT_APPLE_MEMORY if mem.empty?
        end
        flags = []
        flags.push("-c", cpus) unless cpus.empty?
        flags.push("-m", mem) unless mem.empty?
        flags
      end

      def build_cmd(image:, containerfile:, context:, build_args: {}, progress: "plain")
        if (adapter = custom_adapter)
          return adapter.build_cmd(image: image, containerfile: containerfile, context: context, build_args: build_args, progress: progress)
        end

        cmd = [binary, "build"]
        if apple_container?
          cmd.concat(resource_flags)
          cmd.push("--progress", progress) if progress && !progress.empty?
        end
        build_args.each do |k, v|
          cmd.push("--build-arg", "#{k}=#{v}") unless v.to_s.empty?
        end
        cmd.push("-t", image, "-f", containerfile, context)
        cmd
      end

      def pull_cmd(image, platform: nil, progress: "none")
        if (adapter = custom_adapter) && adapter.respond_to?(:pull_cmd)
          return adapter.pull_cmd(image, platform: platform, progress: progress)
        end

        eff_platform = platform.to_s.strip
        eff_platform = ENV["FUZZ_PLATFORM"].to_s.strip if eff_platform.empty?
        cmd = apple_container? ? [binary, "image", "pull"] : [binary, "pull"]
        cmd.push("--progress", progress) if apple_container? && progress && !progress.empty?
        cmd.push("--platform", eff_platform) unless eff_platform.empty?
        cmd.push(image)
        cmd
      end

      def tag_cmd(source, target)
        if (adapter = custom_adapter) && adapter.respond_to?(:tag_cmd)
          return adapter.tag_cmd(source, target)
        end

        apple_container? ? [binary, "image", "tag", source, target] : [binary, "tag", source, target]
      end

      def run_cmd(image:, cmd_args:, interactive: false, tty: nil, detach: false, name: nil,
                  labels: {}, tmpfs_flags: [], mount_args: [], env: {},
                  workdir: "/ruby-fuzzer", use_setarch: true, user: nil, ports: [])
        if (adapter = custom_adapter)
          return adapter.run_cmd(
            image: image, cmd_args: cmd_args, interactive: interactive, detach: detach,
            name: name, labels: labels, tmpfs_flags: tmpfs_flags, mount_args: mount_args,
            env: env, workdir: workdir, use_setarch: use_setarch
          )
        end

        cmd = [binary, "run", "--init", "--rm"]
        if apple_container?
          cmd.push("--progress", "none")
          cmd.concat(resource_flags)
        else
          cmd.push("--security-opt", "seccomp=unconfined")
          cpus = ENV["FUZZ_CONTAINER_CPUS"].to_s.strip
          mem = ENV["FUZZ_CONTAINER_MEMORY"].to_s.strip
          cmd.push("--cpus", cpus) unless cpus.empty?
          cmd.push("--memory", mem) unless mem.empty?
        end

        if detach
          cmd << "-d"
        elsif interactive
          use_tty = tty.nil? ? ($stdin.tty? && $stdout.tty?) : tty
          cmd << (use_tty ? "-it" : "-i")
        end

        if name
          cmd.push("--name", name)
          labels.each do |k, v|
            cmd.push("--label", "#{k}=#{v}") unless v.nil? || v.to_s.empty?
          end
        end

        cmd.concat(tmpfs_flags)
        Array(ports).each do |p|
          cmd.push("-p", p.to_s) unless p.nil? || p.to_s.empty?
        end

        eff_env = env.dup
        eff_env["FUZZ_IN_CONTAINER"] = "1" if apple_container? && !eff_env.key?("FUZZ_IN_CONTAINER")
        eff_env.each do |k, v|
          cmd.push("-e", "#{k}=#{v}")
        end

        cmd.concat(mount_args)
        cmd.push("-u", user.to_s) if user && !user.to_s.empty?
        cmd.push("-w", workdir) if workdir && !workdir.empty?
        cmd << image
        cmd.push("setarch", "-R") if use_setarch
        cmd.concat(cmd_args)
        cmd
      end

      def exec_cmd(name, cmd_args, interactive: false, tty: false, workdir: nil, env: {})
        if (adapter = custom_adapter)
          return adapter.exec_cmd(name, cmd_args, interactive: interactive, tty: tty, workdir: workdir, env: env)
        end

        cmd = [binary, "exec"]
        if interactive && tty
          cmd << "-it"
        elsif interactive
          cmd << "-i"
        elsif tty
          cmd << "-t"
        end
        cmd.push("-w", workdir) if workdir && !workdir.empty?
        env.each do |k, v|
          cmd.push("-e", "#{k}=#{v}")
        end
        cmd << name
        cmd.concat(cmd_args)
        cmd
      end

      def stop_cmd(name, timeout: 30)
        if (adapter = custom_adapter)
          return adapter.stop_cmd(name, timeout: timeout)
        end

        [binary, "stop", "-t", timeout.to_s, name]
      end

      def logs_cmd(name, args: [])
        if (adapter = custom_adapter)
          return adapter.logs_cmd(name, args: args)
        end

        translated = if apple_container?
                       args.map { |a| a == "--tail" ? "-n" : a }
                     else
                       args
                     end
        [binary, "logs", *translated, name]
      end

      def image_id(image)
        if (adapter = custom_adapter)
          return adapter.image_id(image)
        end

        if apple_container?
          out, _err, st = Open3.capture3(binary, "image", "inspect", image)
          return nil unless st.success?

          parse_apple_image_id(out)
        else
          out, _err, st = Open3.capture3(binary, "image", "inspect", "-f", "{{.Id}}", image)
          st.success? ? out.strip : nil
        end
      rescue Errno::ENOENT
        nil
      end

      def parse_apple_image_id(json_str)
        parsed = JSON.parse(json_str)
        obj = parsed.is_a?(Array) ? parsed.first : parsed
        return nil unless obj.is_a?(Hash)

        digest = obj.dig("configuration", "descriptor", "digest").to_s.strip
        return digest unless digest.empty?

        id = obj["id"].to_s.strip
        id.empty? ? nil : id
      rescue JSON::ParserError
        nil
      end

      def container_running?(name)
        if (adapter = custom_adapter)
          return adapter.container_running?(name)
        end

        if apple_container?
          out, _err, st = Open3.capture3(binary, "ls", "--format", "json")
          return false unless st.success?

          parse_apple_containers(out).any? { |c| c["name"] == name && c["status"] == "running" }
        else
          out, _err, st = Open3.capture3(binary, "ps", "-q", "-f", "name=^/#{name}$")
          st.success? && !out.strip.empty?
        end
      rescue Errno::ENOENT
        false
      end

      def container_ip(name)
        if (adapter = custom_adapter) && adapter.respond_to?(:container_ip)
          return adapter.container_ip(name)
        end

        if apple_container?
          out, _err, st = Open3.capture3(binary, "ls", "--format", "json")
          return nil unless st.success?

          entry = parse_apple_containers(out).find { |c| c["name"] == name }
          ip = entry && entry["ip"].to_s.strip
          ip && !ip.empty? ? ip : nil
        else
          out, _err, st = Open3.capture3(binary, "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name)
          return nil unless st.success?

          ip = out.strip
          ip.empty? ? nil : ip
        end
      rescue Errno::ENOENT
        nil
      end

      def list_containers
        if (adapter = custom_adapter)
          return adapter.list_containers
        end

        if apple_container?
          out, _err, st = Open3.capture3(binary, "ls", "--format", "json")
          return [] unless st.success?

          parse_apple_containers(out).select { |c| c["name"].to_s.start_with?("ruby-fuzzer", "ruby-fuzz") }
        else
          fmt = "{{.Names}}\t{{.Status}}\t{{.RunningFor}}\t{{.Label \"ruby_fuzzer.campaign\"}}\t{{.Label \"ruby_fuzzer.campaign_file\"}}\t{{.Label \"ruby_fuzzer.workspace\"}}\t{{.Label \"ruby_fuzz.campaign\"}}\t{{.Label \"ruby_fuzz.campaign_file\"}}\t{{.Label \"ruby_fuzz.workspace\"}}\t{{.Label \"ruby_fuzzer.run_id\"}}"
          out, _err, st = Open3.capture3(binary, "ps", "--filter", "name=^/ruby-fuzzer", "--filter", "name=^/ruby-fuzz", "--format", fmt)
          return [] unless st.success?

          parse_docker_containers(out)
        end
      rescue Errno::ENOENT
        []
      end

      def parse_apple_containers(json_str)
        parsed = JSON.parse(json_str)
        return [] unless parsed.is_a?(Array)

        parsed.filter_map do |c|
          next unless c.is_a?(Hash)

          cfg = c["configuration"].is_a?(Hash) ? c["configuration"] : {}
          st = c["status"].is_a?(Hash) ? c["status"] : {}
          labels = cfg["labels"].is_a?(Hash) ? cfg["labels"] : {}
          name = (c["id"] || cfg["id"]).to_s
          next if name.empty?

          ip = st.dig("networks", 0, "ipv4Address") ||
               c.dig("networks", 0, "address") ||
               c.dig("networks", 0, "ipv4Address")
          ip = ip.to_s.split("/").first.to_s.strip

          entry = {
            "name" => name,
            "status" => (st["state"] || c["status"]).to_s,
            "running_for" => st["startedDate"].to_s
          }
          entry["ip"] = ip unless ip.empty?
          attach_campaign_labels!(entry, labels)
          entry
        end
      rescue JSON::ParserError
        []
      end

      def parse_docker_containers(tsv_str)
        tsv_str.lines(chomp: true).map do |ln|
          name, status, running_for, camp, camp_file, ws_dir, leg_camp, leg_file, leg_ws, run_id = ln.split("\t", 10)
          entry = { "name" => name, "status" => status, "running_for" => running_for }
          labels = {
            "ruby_fuzzer.campaign" => camp,
            "ruby_fuzzer.campaign_file" => camp_file,
            "ruby_fuzzer.workspace" => ws_dir,
            "ruby_fuzz.campaign" => leg_camp,
            "ruby_fuzz.campaign_file" => leg_file,
            "ruby_fuzz.workspace" => leg_ws,
            "ruby_fuzzer.run_id" => run_id
          }
          attach_campaign_labels!(entry, labels)
          entry
        end
      end

      def attach_campaign_labels!(entry, labels)
        {
          "campaign" => %w[ruby_fuzzer.campaign ruby_fuzz.campaign],
          "campaign_file" => %w[ruby_fuzzer.campaign_file ruby_fuzz.campaign_file],
          "workspace" => %w[ruby_fuzzer.workspace ruby_fuzz.workspace],
          "run_id" => %w[ruby_fuzzer.run_id]
        }.each do |key, candidates|
          val = candidates.lazy.map { |k| labels[k].to_s }.find { |v| !v.empty? }
          entry[key] = val if val
        end
      end

      def volume_create(name, size: nil, labels: {})
        if (adapter = custom_adapter)
          return adapter.volume_create(name, size: size, labels: labels)
        end

        cmd = [binary, "volume", "create"]
        if apple_container?
          eff_size = size.to_s.strip
          eff_size = ENV.fetch("FUZZ_VOLUME_SIZE", DEFAULT_VOLUME_SIZE).to_s.strip if eff_size.empty?
          cmd.push("-s", eff_size) unless eff_size.empty?
        end
        labels.each do |k, v|
          cmd.push("--label", "#{k}=#{v}") unless v.nil? || v.to_s.empty?
        end
        cmd << name
        _out, err, st = Open3.capture3(*cmd)
        raise CampaignError, "Failed to create volume '#{name}': #{err.strip}" unless st.success?

        true
      end

      def volume_rm(name)
        if (adapter = custom_adapter)
          return adapter.volume_rm(name)
        end

        _out, err, st = Open3.capture3(binary, "volume", "rm", name)
        raise CampaignError, "Failed to remove volume '#{name}': #{err.strip}" unless st.success?

        true
      end

      def volume_ls(prefix: nil)
        if (adapter = custom_adapter)
          return adapter.volume_ls(prefix: prefix)
        end

        vols = if apple_container?
                 out, _err, st = Open3.capture3(binary, "volume", "ls", "--format", "json")
                 st.success? ? parse_apple_volumes(out) : []
               else
                 out, _err, st = Open3.capture3(binary, "volume", "ls", "--format", "{{.Name}}\t{{.Labels}}")
                 st.success? ? parse_docker_volumes(out) : []
               end
        prefix ? vols.select { |v| v["name"].to_s.start_with?(prefix) } : vols
      rescue Errno::ENOENT
        []
      end

      def volume_exists?(name)
        volume_ls(prefix: name).any? { |v| v["name"] == name }
      end

      def parse_apple_volumes(json_str)
        parsed = JSON.parse(json_str)
        return [] unless parsed.is_a?(Array)

        parsed.filter_map do |v|
          next unless v.is_a?(Hash)

          cfg = v["configuration"].is_a?(Hash) ? v["configuration"] : {}
          labels = cfg["labels"].is_a?(Hash) ? cfg["labels"] : {}
          name = (cfg["name"] || v["id"]).to_s
          next if name.empty?

          entry = {
            "name" => name,
            "created_at" => cfg["creationDate"].to_s,
            "size_bytes" => cfg["sizeInBytes"],
            "labels" => labels
          }
          attach_campaign_labels!(entry, labels)
          entry
        end
      rescue JSON::ParserError
        []
      end

      def parse_docker_volumes(tsv_str)
        tsv_str.lines(chomp: true).filter_map do |ln|
          name, raw_labels = ln.split("\t", 2)
          next if name.nil? || name.empty?

          labels = {}
          raw_labels.to_s.split(",").each do |pair|
            k, v = pair.split("=", 2)
            labels[k.strip] = v.to_s if k && !k.strip.empty?
          end
          entry = { "name" => name, "labels" => labels }
          attach_campaign_labels!(entry, labels)
          entry
        end
      end

      def push_tar_cmd(volume:, image:, dest_path: ".")
        if (adapter = custom_adapter)
          return adapter.push_tar_cmd(volume: volume, image: image, dest_path: dest_path)
        end

        run_cmd(
          image: image,
          cmd_args: ["sh", "-c", 'mkdir -p "$1" && tar --warning=no-unknown-keyword --no-same-owner -xzf - -C "$1"', "--", dest_path],
          interactive: true,
          tty: false,
          mount_args: ["-v", "#{volume}:/vol"],
          workdir: "/vol",
          use_setarch: false
        )
      end

      def pull_tar_cmd(volume:, image:, script:)
        if (adapter = custom_adapter)
          return adapter.pull_tar_cmd(volume: volume, image: image, script: script)
        end

        run_cmd(
          image: image,
          cmd_args: ["sh", "-c", script],
          interactive: false,
          mount_args: ["-v", "#{volume}:/vol"],
          workdir: "/vol",
          use_setarch: false
        )
      end
    end
  end
end
