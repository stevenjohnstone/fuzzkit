# frozen_string_literal: true

require "fileutils"
require "json"
require "open3"
require "optparse"
require "rbconfig"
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
          fuzz <harness.rb> [options]         Run single-target AFL++ fuzzing (container by default; --native for host)
          campaign <file.rb> [subcmd] [opts]  Run a FuzzKit.campaign file (fleet, monitor, triage & HTML reports)
          run <harness.rb> <crash_file>       Replay a single input with full Ruby backtrace
          triage <harness.rb> [crashes_dir]   Deduplicate & cluster crashes (--markdown / --json)
          tmin <harness.rb> <crash_file>      Minimize a crash input with afl-tmin
          status [out_dir]                    Summarize AFL++ fuzzer_stats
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
        op.on("-o", "--out DIR", "AFL++ output directory") { |v| opts[:out] = v }
        op.on("--container", "--docker", "Run inside container (default; Apple container, docker, or podman)") { opts[:container] = true }
        op.on("--native", "--no-container", "Run directly on the host using local AFL++") { opts[:container] = false }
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

      seeds_dir = opts[:seeds] || ".fuzzkit/seeds"
      unless Dir.exist?(seeds_dir) && !Dir.children(seeds_dir).empty?
        FileUtils.mkdir_p(seeds_dir)
        File.binwrite(File.join(seeds_dir, "seed_0"), "00000000")
      end
      FileUtils.mkdir_p(opts[:out])

      dict_path = File.expand_path(".fuzzkit/autodict.txt")
      # Pre-run once on a seed to extract Prism autodict tokens if available
      system({ "FUZZKIT_REPLAY_FILE" => Dir.glob(File.join(seeds_dir, "*")).first.to_s, "FUZZKIT_WRITE_AUTODICT" => dict_path },
             RbConfig.ruby, harness, out: File::NULL, err: File::NULL)

      afl_args = ["afl-fuzz", "-i", seeds_dir, "-o", opts[:out], "-m", "none"]
      afl_args.push("-x", dict_path) if File.file?(dict_path) && File.size(dict_path).positive?
      afl_args.push("-V", opts[:time].to_s) if opts[:time]
      afl_args.push("--", RbConfig.ruby, harness)

      env = {
        "AFL_SKIP_BIN_CHECK" => "1",
        "AFL_PERSISTENT" => "1",
        "AFL_SKIP_CPUFREQ" => ENV.fetch("AFL_SKIP_CPUFREQ", "1"),
        "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES" => ENV.fetch("AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES", "1")
      }
      system(env, *afl_args)

      crashes = Dir.glob(File.join(opts[:out], "default", "crashes", "id:*")).sort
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
      files = Dir.glob(File.join(crashes_dir, "id:*")).select { |f| File.file?(f) }.sort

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
      stats_file = File.join(out_dir, "default", "fuzzer_stats")
      abort("No fuzzer_stats found at #{stats_file}") unless File.file?(stats_file)

      stats = {}
      File.foreach(stats_file) do |ln|
        k, v = ln.split(":", 2)
        stats[k.strip] = v.strip if k && v
      end
      %w[execs_done execs_per_sec corpus_count saved_crashes saved_hangs bitmap_cvg stability].each do |k|
        puts format("  %-16s %s", k, stats[k]) if stats[k]
      end
    end

    def cmd_cov
      harness = @argv.shift || abort("Usage: fuzzkit cov <harness.rb> [corpus_dir]")
      corpus_dir = @argv.shift || ".fuzzkit/out/default/queue"
      exec({ "FUZZKIT_COV_DIR" => corpus_dir }, RbConfig.ruby, harness)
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
        exec(rt, "exec", "-it", cname, "tmux", "-2", "attach-session", "-t", "fuzzer")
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
