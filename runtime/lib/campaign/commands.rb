# frozen_string_literal: true

module RubyFuzzer
  module Campaign
    # Plugin registry for custom campaign CLI subcommands.
    #
    # Commands are discovered from (in load order; later registrations override):
    #   1. <fuzz_root>/cmds/*.rb         (framework built-ins; baked into /opt/ruby-fuzzer/cmds/)
    #   2. <project_root>/fuzz/cmds/*.rb (project-local commands, committed alongside fuzz/campaign.rb)
    #   3. <project_root>/cmds/*.rb      (when project_root differs from fuzz_root)
    module Commands
      Command = Struct.new(
        :name,
        :desc,
        :in_container,
        :offline,
        :targets_run,
        :requires_campaign,
        :source_path,
        :handler,
        keyword_init: true
      ) do
        def in_container? = !!in_container
        def offline? = !!offline
        def targets_run? = !!targets_run
        def requires_campaign? = requires_campaign != false
      end

      @commands = {}
      @loaded_files = {}

      module_function

      def register(name, desc: "", in_container: false, offline: true, targets_run: false, requires_campaign: true, source_path: nil, &handler)
        key = name.to_s.strip
        raise ArgumentError, "Command name must not be empty" if key.empty?
        raise ArgumentError, "Command '#{key}' requires a block handler" unless handler

        cmd = Command.new(
          name: key,
          desc: desc.to_s,
          in_container: in_container,
          offline: offline,
          targets_run: targets_run,
          requires_campaign: requires_campaign,
          source_path: source_path || caller_locations(1, 1)&.first&.absolute_path,
          handler: handler
        )
        @commands[key] = cmd
        cmd
      end

      def unregister(name)
        @commands.delete(name.to_s.strip)
      end

      def [](name)
        @commands[name.to_s.strip]
      end

      def all
        @commands.values.sort_by(&:name)
      end

      def names
        @commands.keys.sort
      end

      def offline?(name)
        cmd = self[name]
        cmd ? cmd.offline? : false
      end

      def search_dirs(fuzz_root:, project_root: nil)
        dirs = []
        fr = fuzz_root && !fuzz_root.to_s.empty? ? File.expand_path(fuzz_root.to_s) : nil
        pr = project_root && !project_root.to_s.empty? ? File.expand_path(project_root.to_s) : nil
        dirs << File.join(fr, "cmds") if fr
        if pr
          dirs << File.join(pr, "fuzz", "cmds")
          dirs << File.join(pr, "cmds") if pr != fr
        end
        dirs.uniq
      end

      def discover!(fuzz_root:, project_root: nil, reload: false)
        search_dirs(fuzz_root: fuzz_root, project_root: project_root).each do |dir|
          next unless File.directory?(dir)

          Dir.glob(File.join(dir, "*.rb")).sort.each do |file|
            abs = File.expand_path(file)
            next if !reload && @loaded_files[abs]

            if reload
              load abs
            else
              require abs
            end
            @loaded_files[abs] = true
          end
        end
        all
      end

      def reset!
        @commands.clear
        @loaded_files.clear
      end

      def container_path(ctx, host_path, ws_key:)
        return host_path if RubyFuzzer::Campaign.in_docker?

        RubyFuzzer::Campaign.guest_path_for(host_path, ctx, ws_key: ws_key)
      end

      def help_requested?(argv)
        argv.any? { |a| a == "-h" || a == "--help" }
      end

      def run_script(ctx, rel_script, args, interactive: false, include_caches: false, in_container: true)
        script_path = File.join(ctx[:fuzz_root], rel_script)
        if !in_container || (!RubyFuzzer::Campaign.in_docker? && help_requested?(args) && File.file?(script_path))
          ok = system(RbConfig.ruby, script_path, *args, chdir: ctx[:fuzz_root])
          return ok ? 0 : 1
        end

        RubyFuzzer::Campaign.run_in_container!(
          ctx,
          ["ruby", "./#{rel_script}", *args],
          interactive: interactive,
          include_caches: include_caches
        )
        0
      end
    end

    module_function

    def register_command(name, **opts, &handler)
      Commands.register(name, source_path: caller_locations(1, 1)&.first&.absolute_path, **opts, &handler)
    end
  end
end
