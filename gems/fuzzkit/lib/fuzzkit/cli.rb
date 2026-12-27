# frozen_string_literal: true

require "fileutils"
require "json"
require "open3"
require "optparse"
require "rbconfig"
require "sqlite3"
require_relative "../fuzzkit"

module FuzzKit
  # Single-target developer CLI: init, fuzz, run, triage, tmin, status, cov.
  class CLI
    DEFAULT_IMAGE = "ghcr.io/stevenjohnstone/fuzzkit:v#{FuzzKit::VERSION}"
    DEFAULT_DOCKER_IMAGE = DEFAULT_IMAGE

    def self.start(argv)
      new(argv).run
    end

    def initialize(argv)
      @argv = argv.dup
    end

    def run
      cmd = @argv.shift
      case cmd
      when "init"     then cmd_init
      when "fuzz"     then cmd_fuzz
      when "campaign" then cmd_campaign
      when "run"      then cmd_run
      when "triage" then cmd_triage
      when "tmin"   then cmd_tmin
      when "status" then cmd_status
      when "tui"    then cmd_tui
      when "cov"    then cmd_cov
      when "-v", "--version"
        puts "fuzzkit #{FuzzKit::VERSION}"
      else
        print_help
        exit(cmd.nil? || %w[-h --help help].include?(cmd) ? 0 : 1)
      end
    end

    private

    def print_help
      puts <<~USAGE
        Usage: fuzzkit <command> [options]

        Commands:
          init [harness.rb] [--container]     Scaffold a runnable harness (and optional Dockerfile.fuzz)
          fuzz <harness.rb> [options]         Run single-target LibAFL fuzzing (container by default; --native for host)
          campaign <file.rb> [subcmd] [opts]  Run a FuzzKit.campaign file (fleet, monitor, triage & HTML reports)
          run <harness.rb> <crash_file>       Replay a single input with full Ruby backtrace
          triage <harness.rb> [crashes_dir]   Deduplicate & cluster crashes (--markdown / --json)
          tmin <harness.rb> <crash_file>      Minimize a crash input with afl-tmin
          status [out_dir]                    Summarize LibAFL corpus.db worker_stats
          tui [out_dir]                       Open Campaigns Hub TUI (host) or ratatui dashboard for workspace
          cov <harness.rb> [corpus_dir]       Collect Ruby line/branch coverage over corpus
      USAGE
    end

    def cmd_init
      with_docker = (@argv.delete("--container") || @argv.delete("--docker")) ? true : false
      target = @argv.first || "fuzz_harness.rb"
      unless File.exist?(target)
        File.write(target, <<~RUBY)
          # frozen_string_literal: true

          require "fuzzkit"
          # FuzzKit.instrument("./lib")
          # FuzzKit.instrument(gem: "my_gem")
          # FuzzKit.source("https://github.com/ruby/rexml", ref: "master")
          # FuzzKit.ignore_exceptions(ArgumentError)

          FuzzKit.fuzz do |data|
            # Replace with target call:
            data.bytesize
          end
        RUBY
        puts "Created #{target}"
      end

      if with_docker
        tmpl = File.expand_path("../../templates/Dockerfile.fuzz", __dir__)
        dst = "Dockerfile.fuzz"
        unless File.exist?(dst)
          File.write(dst, File.read(tmpl).gsub("{{VERSION}}", FuzzKit::VERSION))
        end
        puts "Created #{dst}"
      end
    end

    def cmd_fuzz
      raw_rt = ENV.fetch("FUZZKIT_RUNTIME", ENV.fetch("FUZZ_CONTAINER_RUNTIME", "")).to_s.strip.downcase
      opts = {
        seeds: nil,
        out: ".fuzzkit/out",
        container: !in_container?,
        time: nil,
        image: ENV.fetch("FUZZKIT_IMAGE", DEFAULT_IMAGE),
        runtime: raw_rt.empty? ? "auto" : raw_rt
      }
      parser = OptionParser.new do |op|
        op.on("-i", "--in DIR", "Input seeds directory") { |v| opts[:seeds] = v }
        op.on("-o", "--out DIR", "LibAFL output directory (corpus.db + crashes)") { |v| opts[:out] = v }
        op.on("--container", "--docker", "Run inside container (default; Apple container, docker, or podman)") { opts[:container] = true }
        op.on("--native", "--no-container", "Run directly on the host using local fuzzkit-libafl") { opts[:container] = false }
        op.on("--runtime NAME", "Container runtime: docker, podman, or container") { |v| opts[:runtime] = v.downcase; opts[:container] = true }
        op.on("--image IMG", "Container image (default: #{DEFAULT_IMAGE})") { |v| opts[:image] = v }
        op.on("-V", "--time SECS", Integer, "Stop after N seconds") { |v| opts[:time] = v }
      end
      parser.parse!(@argv)
      harness = @argv.shift || abort("Usage: fuzzkit fuzz <harness.rb> [options]")

      if opts[:container]
        rt = opts[:runtime]
        if rt == "auto"
          has_container = ENV.fetch("PATH", "").split(File::PATH_SEPARATOR).any? do |d|
            !d.empty? && File.executable?(File.join(d, "container")) && !File.directory?(File.join(d, "container"))
          end
          rt = has_container ? "container" : "docker"
        end
        abort("Unsupported container runtime '#{rt}' (expected: docker, podman, container)") unless %w[docker podman container].include?(rt)

        docker_cmd = [rt, "run", "--init", "--rm", "-e", "FUZZ_IN_CONTAINER=1"]
        if rt == "container"
          cpus = ENV.fetch("FUZZ_CONTAINER_CPUS", "4")
          mem = ENV.fetch("FUZZ_CONTAINER_MEMORY", "4G")
          docker_cmd.push("--progress", "none", "-c", cpus, "-m", mem)
        else
          docker_cmd.push("--security-opt", "seccomp=unconfined")
        end
        docker_cmd.push(
          "-v", "#{Dir.pwd}:/work", "-w", "/work",
          opts[:image],
          "fuzzkit", "fuzz", "--native", harness,
          *(opts[:seeds] ? ["-i", opts[:seeds]] : []),
          "-o", opts[:out],
          *(opts[:time] ? ["-V", opts[:time].to_s] : [])
        )
        exec(*docker_cmd)
      end

      seeds_dir = File.expand_path(opts[:seeds] || ".fuzzkit/seeds")
      unless Dir.exist?(seeds_dir) && !Dir.children(seeds_dir).empty?
        FileUtils.mkdir_p(seeds_dir)
        File.binwrite(File.join(seeds_dir, "seed_0"), "00000000")
      end
      out_dir = File.expand_path(opts[:out])
      FileUtils.mkdir_p(out_dir)

      dict_path = File.expand_path(".fuzzkit/autodict.txt")
      # Pre-run once on a seed to extract Prism autodict tokens if available
      system({ "FUZZKIT_REPLAY_FILE" => Dir.glob(File.join(seeds_dir, "*")).first.to_s, "FUZZKIT_WRITE_AUTODICT" => dict_path },
             RbConfig.ruby, harness, out: File::NULL, err: File::NULL)

      libafl_bin = locate_libafl_bin
      abort("fuzzkit-libafl not found (set FUZZKIT_LIBAFL_BIN or run inside ruby-fuzzer container)") unless libafl_bin

      pre_args = ["-t", "1000"]
      pre_args.push("-x", dict_path) if File.file?(dict_path) && File.size(dict_path).positive?
      plan = {
        "fuzz_dir" => out_dir,
        "primary_afl_dir" => out_dir,
        "workers" => [
          {
            "id" => "default",
            "kind" => "afl",
            "fuzzer" => File.basename(harness, ".rb"),
            "shape" => "ruby_afl",
            "sync_group" => "afl",
            "input_dir" => seeds_dir,
            "output_dir" => out_dir,
            "afl_launch" => {
              "env_prefix" => [
                "AFL_PERSISTENT=1",
                "AFL_SKIP_BIN_CHECK=1",
                "AFL_MAP_SIZE=524288"
              ],
              "afl_args_pre_input" => pre_args,
              "input_dir" => seeds_dir,
              "afl_args_post_input" => ["-p", "fast"],
              "target_cmd" => [RbConfig.ruby, File.expand_path(harness)]
            }
          }
        ]
      }
      plan_path = File.join(out_dir, "launch.plan.json")
      db_path = File.join(out_dir, "corpus.db")
      File.write(plan_path, JSON.pretty_generate(plan))

      run_cmd = [libafl_bin, "run", "--plan", plan_path, "--db", db_path]
      if opts[:time]
        run_cmd = ["timeout", "-s", "TERM", opts[:time].to_s, *run_cmd]
      end
      system(*run_cmd)

      crashes_dir = File.join(out_dir, "default", "crashes")
      crashes = list_crash_files(crashes_dir)
      unless crashes.empty?
        puts "\nFound #{crashes.size} crash(es). Triage with:"
        puts "  fuzzkit triage #{harness}"
        puts "  fuzzkit run #{harness} #{crashes.first}"
      end
    end

    def cmd_run
      harness = @argv.shift || abort("Usage: fuzzkit run <harness.rb> <crash_file>")
      crash = @argv.shift || abort("Usage: fuzzkit run <harness.rb> <crash_file>")
      exec({ "FUZZKIT_REPLAY_FILE" => crash }, RbConfig.ruby, harness)
    end

    def cmd_triage
      fmt = :text
      parser = OptionParser.new do |op|
        op.on("--markdown", "Emit Markdown summary") { fmt = :markdown }
        op.on("--json", "Emit JSON summary") { fmt = :json }
      end
      parser.parse!(@argv)
      harness = @argv.shift || abort("Usage: fuzzkit triage <harness.rb> [crashes_dir]")
      crashes_dir = @argv.shift || ".fuzzkit/out/default/crashes"
      files = list_crash_files(crashes_dir)

      buckets = {}
      files.each do |f|
        _out, err, st = Open3.capture3({ "FUZZKIT_REPLAY_FILE" => f }, RbConfig.ruby, harness)
        next if st.success?

        first_line = err.lines.first.to_s.strip
        sig = if first_line =~ /\A([^:]+:\d+:in .*?): (.*) \(([^)]+)\)\z/
                "#{Regexp.last_match(3)} @ #{Regexp.last_match(1)}"
              elsif !first_line.empty?
                first_line[0, 100]
              else
                "signal=#{st.termsig || st.exitstatus}"
              end
        size = File.size(f)
        b = (buckets[sig] ||= { signature: sig, count: 0, smallest_file: f, smallest_size: size, sample_error: first_line })
        b[:count] += 1
        if size < b[:smallest_size]
          b[:smallest_file] = f
          b[:smallest_size] = size
        end
      end

      list = buckets.values.sort_by { |b| [-b[:count], b[:signature]] }
      case fmt
      when :json
        puts JSON.pretty_generate(list)
      when :markdown
        puts "| Count | Signature | Smallest Repro |"
        puts "| ---: | --- | --- |"
        list.each { |b| puts "| #{b[:count]} | `#{b[:signature]}` | `#{b[:smallest_file]}` (#{b[:smallest_size]}B) |" }
      else
        puts "Triaged #{files.size} crash(es) -> #{list.size} unique bucket(s):"
        list.each_with_index do |b, idx|
          puts "  [#{idx + 1}] (#{b[:count]}x) #{b[:signature]}"
          puts "      repro: fuzzkit run #{harness} #{b[:smallest_file]} (#{b[:smallest_size]} bytes)"
        end
      end
    end

    def cmd_tmin
      out_file = nil
      OptionParser.new { |op| op.on("-o", "--out FILE") { |v| out_file = v } }.parse!(@argv)
      harness = @argv.shift || abort("Usage: fuzzkit tmin <harness.rb> <crash_file> [-o out]")
      crash = @argv.shift || abort("Usage: fuzzkit tmin <harness.rb> <crash_file> [-o out]")
      out_file ||= "#{crash}.min"
      exec({ "AFL_SKIP_BIN_CHECK" => "1" }, "afl-tmin", "-i", crash, "-o", out_file, "-m", "none", "--", RbConfig.ruby, harness)
    end

    def cmd_status
      out_dir = @argv.shift || ".fuzzkit/out"
      db_path = File.file?(out_dir) ? out_dir : File.join(out_dir, "corpus.db")
      abort("No corpus.db found at #{db_path}") unless File.file?(db_path)

      rows = begin
        db = SQLite3::Database.new(db_path, readonly: true, results_as_hash: true)
        db.busy_timeout = 15_000
        db.execute("SELECT * FROM worker_stats ORDER BY worker")
      rescue SQLite3::Exception => e
        abort("Failed to read #{db_path}: #{e.message}")
      ensure
        db&.close
      end
      abort("No worker_stats recorded yet in #{db_path}") if rows.empty?

      rows.each do |r|
        puts "[#{r['worker']}]" if rows.size > 1
        map_sz = r["map_size"].to_i
        cvg = map_sz.positive? ? format("%.2f%% (%d/%d)", (r["edges"].to_f / map_sz) * 100.0, r["edges"].to_i, map_sz) : r["edges"].to_s
        {
          "execs_done" => r["execs"],
          "execs_per_sec" => format("%.1f", r["execs_per_sec"].to_f),
          "corpus_count" => r["corpus_count"],
          "edges" => cvg,
          "saved_crashes" => r["crashes"],
          "saved_hangs" => r["timeouts"],
          "stability" => r["stability"] ? format("%.2f%%", r["stability"].to_f) : nil,
          "rss_kb" => r["rss_kb"]
        }.compact.each do |k, v|
          puts format("  %-16s %s", k, v)
        end
      end
    end

    def cmd_tui
      has_explicit_dir = @argv.first && !@argv.first.start_with?("-")
      if !in_container? && !has_explicit_dir
        tui_hub = locate_tui_hub_script
        exec(RbConfig.ruby, tui_hub, *@argv) if tui_hub
      end

      dir = has_explicit_dir ? @argv.shift : ".fuzzkit/out"
      libafl_bin = locate_libafl_bin
      abort("fuzzkit-libafl not found (set FUZZKIT_LIBAFL_BIN or run inside ruby-fuzzer container)") unless libafl_bin

      exec(libafl_bin, "tui", File.expand_path(dir), *@argv)
    end

    def cmd_cov
      harness = @argv.shift || abort("Usage: fuzzkit cov <harness.rb> [corpus_dir_or_db]")
      target = @argv.shift
      default_db = ".fuzzkit/out/corpus.db"
      if target.nil? && File.file?(default_db)
        target = default_db
      elsif target.nil?
        target = ".fuzzkit/out/default/queue"
      end

      if File.file?(target) && target.end_with?(".db")
        require "tmpdir"
        libafl_bin = locate_libafl_bin
        abort("fuzzkit-libafl not found to export #{target}") unless libafl_bin

        Dir.mktmpdir("fuzzkit-cov-") do |tmp|
          system(libafl_bin, "export", "--db", target, "--out", tmp, out: File::NULL) ||
            abort("Failed to export corpus from #{target}")
          system({ "FUZZKIT_COV_DIR" => tmp }, RbConfig.ruby, harness)
          exit($?.exitstatus || 1)
        end
      else
        exec({ "FUZZKIT_COV_DIR" => target }, RbConfig.ruby, harness)
      end
    end

    def locate_tui_hub_script
      framework_lib = FuzzKit.locate_framework_lib
      candidates = [
        framework_lib ? File.expand_path("../bin/tui.rb", framework_lib) : nil,
        File.expand_path("../../../../bin/tui.rb", __dir__)
      ].compact.uniq
      candidates.find { |p| File.file?(p) }
    end

    def locate_libafl_bin
      candidates = [
        ENV["FUZZKIT_LIBAFL_BIN"],
        "/usr/local/bin/fuzzkit-libafl"
      ].compact.reject(&:empty?)
      candidates.each { |p| return p if File.executable?(p) && !File.directory?(p) }
      ENV.fetch("PATH", "").split(File::PATH_SEPARATOR).each do |dir|
        next if dir.empty?

        p = File.join(dir, "fuzzkit-libafl")
        return p if File.executable?(p) && !File.directory?(p)
      end
      nil
    end

    def list_crash_files(crashes_dir)
      return [] unless Dir.exist?(crashes_dir)

      Dir.children(crashes_dir).sort.filter_map do |name|
        next if name.start_with?(".") || name == "README.txt" || name.end_with?(".meta")

        p = File.join(crashes_dir, name)
        p if File.file?(p)
      end
    end

    def cmd_campaign
      raw_rt = ENV.fetch("FUZZKIT_RUNTIME", ENV.fetch("FUZZ_CONTAINER_RUNTIME", "")).to_s.strip.downcase
      opts = {
        runtime: raw_rt.empty? ? "auto" : raw_rt,
        image: ENV.fetch("FUZZKIT_IMAGE", DEFAULT_IMAGE),
        monitor_port: nil,
        detach: false,
        fuzz_dir: nil,
        name: nil
      }
      passthrough = []
      parser = OptionParser.new do |op|
        op.banner = "Usage: fuzzkit campaign <file.rb> [run|attach|status|stats|report|stop|logs|validate|...] [options]"
        op.on("--runtime NAME", "Container runtime: container, docker, or podman") { |v| opts[:runtime] = v.downcase }
        op.on("--image IMG", "Container image (default: #{DEFAULT_IMAGE})") { |v| opts[:image] = v }
        op.on("--monitor-port PORT", Integer, "Publish localhost:PORT and auto-start live HTTP monitor") { |v| opts[:monitor_port] = v }
        op.on("-d", "--detach", "Run campaign container in the background") { opts[:detach] = true }
        op.on("--fuzz-dir DIR", "Workspace directory inside project (default: .fuzzkit/<name>)") { |v| opts[:fuzz_dir] = v }
        op.on("--container-name NAME", "Override container name") { |v| opts[:name] = v }
        op.on("-h", "--help", "Show help") { puts op; exit 0 }
      end

      file = (@argv.first && !@argv.first.start_with?("-")) ? @argv.shift : nil
      if file.nil? && (%w[-h --help].include?(@argv.first) || @argv.empty?)
        puts parser
        exit(@argv.empty? ? 1 : 0)
      end
      abort(parser.to_s) unless file

      explicit_subcmd = @argv.first && !@argv.first.start_with?("-")
      subcmd = explicit_subcmd ? @argv.shift : "run"

      remaining = @argv.dup
      until remaining.empty?
        tok = remaining.first
        if tok == "--"
          passthrough.concat(remaining)
          break
        elsif %w[--runtime --image --monitor-port --fuzz-dir --container-name].include?(tok)
          parser.order!(remaining)
        elsif tok.start_with?("--runtime=", "--image=", "--monitor-port=", "--fuzz-dir=", "--container-name=") ||
              (!explicit_subcmd && %w[-h --help].include?(tok)) ||
              (subcmd == "run" && %w[-d --detach].include?(tok))
          parser.order!(remaining)
        else
          passthrough << remaining.shift
        end
      end

      abs_file = File.expand_path(file)
      abort("Campaign file not found: #{file}") unless File.file?(abs_file)
      cwd = Dir.pwd
      unless abs_file == cwd || abs_file.start_with?("#{cwd}/")
        abort("Campaign file must live inside the current directory (#{cwd}): #{file}")
      end

      rel_file = abs_file.delete_prefix("#{cwd}/")
      slug = File.basename(file, File.extname(file)).downcase.gsub(/[^a-z0-9]+/, "-").gsub(/\A-|-\z/, "")
      cname = opts[:name] || "fuzzkit-#{slug}"
      rel_ws = opts[:fuzz_dir] ? File.expand_path(opts[:fuzz_dir], cwd).delete_prefix("#{cwd}/") : ".fuzzkit/#{slug}"
      guest_file = "/work/#{rel_file}"
      guest_ws = "/work/#{rel_ws}"

      if in_container?
        root = ENV.fetch("FUZZ_ROOT", "/opt/ruby-fuzzer")
        exec(
          { "FUZZ_ROOT" => root, "FUZZ_PROJECT_ROOT" => cwd },
          RbConfig.ruby, "-I#{root}/lib", "#{root}/bin/campaign.rb",
          subcmd, "--campaign", abs_file, "--fuzz-dir", File.expand_path(rel_ws, cwd), *passthrough
        )
      end

      rt = resolve_runtime(opts[:runtime])
      case subcmd
      when "attach"
        exec(
          rt, "exec", "-it", cname,
          "/usr/local/bin/fuzzkit-libafl", "tui", guest_ws, "--title", slug
        )
      when "stop"
        exec(rt, "stop", cname)
      when "logs"
        exec(rt, "logs", *passthrough, cname)
      end

      cmd = [rt, "run", "--init", "--rm"]
      cmd << "-d" if subcmd == "run" && opts[:detach]
      cmd.push("-it") if subcmd == "run" && !opts[:detach] && $stdin.tty? && $stdout.tty?
      cmd.push("--name", cname) if subcmd == "run"
      if rt == "container"
        cpus = ENV.fetch("FUZZ_CONTAINER_CPUS", "4")
        mem = ENV.fetch("FUZZ_CONTAINER_MEMORY", "4G")
        cmd.push("--progress", "none", "-c", cpus, "-m", mem)
      else
        cmd.push("--security-opt", "seccomp=unconfined")
      end
      if opts[:monitor_port]
        cmd.push("-p", "127.0.0.1:#{opts[:monitor_port]}:#{opts[:monitor_port]}")
        cmd.push("-e", "FUZZ_MONITOR_PORT=#{opts[:monitor_port]}")
      end
      cmd.push(
        "--tmpfs", "/tmp:rw,exec,mode=1777",
        "-e", "FUZZ_IN_CONTAINER=1",
        "-e", "FUZZ_ROOT=/opt/ruby-fuzzer",
        "-e", "FUZZ_PROJECT_ROOT=/work",
        "-v", "#{cwd}:/work",
        "-v", "ruby-fuzzer-ccache:/ccache",
        "-v", "ruby-fuzzer-cache:/opt/ruby-fuzzer/tmp/ruby-afl-cache",
        "-w", "/opt/ruby-fuzzer",
        opts[:image],
        "setarch", "-R",
        "ruby", "-I/opt/ruby-fuzzer/lib", "/opt/ruby-fuzzer/bin/campaign.rb",
        subcmd, "--campaign", guest_file, "--fuzz-dir", guest_ws, *passthrough
      )
      puts "Monitor URL: http://127.0.0.1:#{opts[:monitor_port]}" if opts[:monitor_port] && subcmd == "run"
      puts "Attach     : fuzzkit campaign #{rel_file} attach" if subcmd == "run" && opts[:detach]
      exec(*cmd)
    end

    def resolve_runtime(rt)
      if rt == "auto"
        has_container = ENV.fetch("PATH", "").split(File::PATH_SEPARATOR).any? do |d|
          !d.empty? && File.executable?(File.join(d, "container")) && !File.directory?(File.join(d, "container"))
        end
        rt = has_container ? "container" : "docker"
      end
      abort("Unsupported container runtime '#{rt}' (expected: docker, podman, container)") unless %w[docker podman container].include?(rt)
      rt
    end

    def in_container?
      File.exist?("/.dockerenv") || File.exist?("/run/.containerenv") || ENV["FUZZ_IN_CONTAINER"].to_s.strip == "1"
    end
  end
end
