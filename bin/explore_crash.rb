#!/usr/bin/env ruby
# frozen_string_literal: true

require "fileutils"
require "optparse"
require "shellwords"
require_relative "../triage/lib/crash_explorer"

repo_root = File.expand_path("..", __dir__)

options = {
  workspace: "tmp/fuzz-cruby",
  triage_dir: nil,
  cluster: nil,
  bucket: nil,
  seed: nil,
  target: nil,
  mode: "auto",
  duration: 300,
  output: nil,
  timeout: nil,
  probe_timeout: 5,
  ui: false,
  triage: false,
  dry_run: false,
  no_docker: false
}

parser = OptionParser.new do |opts|
  opts.banner = "Usage: #{$PROGRAM_NAME} [options]"
  opts.separator ""
  opts.separator "Post-fuzzing crash exploration (-C) and strict-to-vanilla crash escalation."
  opts.separator "Auto-selects the campaign's least-strict ('vanilla') fuzzer in the same shape"
  opts.separator "from topology.resolved.json, probes the seed, and runs:"
  opts.separator "  - afl-fuzz -C  (explore)  when the seed already crashes the target binary"
  opts.separator "  - afl-fuzz     (escalate) when the seed does not crash the target binary"
  opts.separator ""

  opts.on("-w", "--workspace DIR", "Campaign workspace directory (default: #{options[:workspace]})") { |v| options[:workspace] = v }
  opts.on("--triage-dir DIR", "Triage directory (default: <workspace>/report/triage)") { |v| options[:triage_dir] = v }
  opts.on("-c", "--cluster ID", "Cluster ID from clusters.json (e.g. cluster-02 or 2)") { |v| options[:cluster] = v }
  opts.on("-b", "--bucket ID", "Bucket ID (e.g. ABRT/64dbec6e1e9f5941)") { |v| options[:bucket] = v }
  opts.on("-s", "--seed PATH", "Direct path to a seed file") { |v| options[:seed] = v }
  opts.on("-t", "--target FUZZER_ID", "Explicit target fuzzer ID (default: auto-selected vanilla fuzzer)") { |v| options[:target] = v }
  opts.on("-m", "--mode MODE", %w[auto explore escalate], "Execution mode: auto | explore | escalate (default: auto)") { |v| options[:mode] = v }
  opts.on("-d", "--duration SEC", Integer, "Fuzzing duration in seconds (default: #{options[:duration]})") { |v| options[:duration] = v }
  opts.on("-o", "--output DIR", "Output directory (default: <workspace>/explore/<timestamp>-<label>)") { |v| options[:output] = v }
  opts.on("--timeout MS", "Per-exec AFL++ timeout passed to -t (e.g. 1000+ or 2000; default: shape default)") { |v| options[:timeout] = v }
  opts.on("--probe-timeout SEC", Integer, "Seed probe timeout in seconds (default: #{options[:probe_timeout]})") { |v| options[:probe_timeout] = v }
  opts.on("--ui", "Show AFL++ interactive status UI") { options[:ui] = true }
  opts.on("--triage", "Fold discovered crashes into <workspace>/report/triage and re-cluster") { options[:triage] = true }
  opts.on("--dry-run", "Probe seed and print afl-fuzz command without executing it") { options[:dry_run] = true }
  opts.on("--no-docker", "Do not auto-reexec inside Docker when afl-fuzz is missing locally") { options[:no_docker] = true }
  opts.on("-h", "--help", "Show this help") do
    puts opts
    exit 0
  end
end

orig_argv = ARGV.dup
parser.parse!(ARGV)

# Auto-reexec inside the ruby-fuzzer container when run on macOS / host without afl-fuzz.
unless options[:no_docker] || File.exist?("/.dockerenv") || system("command -v afl-fuzz >/dev/null 2>&1")
  docker_image = ENV.fetch("FUZZ_DOCKER_IMAGE", "ruby-fuzzer")
  tty_flags = ($stdin.tty? && $stdout.tty? && options[:ui]) ? %w[-it] : %w[-i]
  docker_cmd = [
    "docker", "run", "--rm", "--security-opt", "seccomp=unconfined", *tty_flags,
    "-v", "#{repo_root}:/ruby-fuzzer",
    "-w", "/ruby-fuzzer",
    docker_image,
    "setarch", "-R", "ruby", "bin/explore_crash.rb", "--no-docker", *orig_argv
  ]
  exec(*docker_cmd)
end

workspace_dir = File.expand_path(options[:workspace], repo_root)
triage_dir = options[:triage_dir] ? File.expand_path(options[:triage_dir], repo_root) : File.join(workspace_dir, "report", "triage")

begin
  topology = FuzzTriage::CrashExplorer.load_topology(workspace_dir)
  seed_info = FuzzTriage::CrashExplorer.resolve_seed_from_triage(
    triage_dir,
    cluster: options[:cluster],
    bucket: options[:bucket],
    seed: options[:seed]
  )
  target_spec = FuzzTriage::CrashExplorer.select_target_fuzzer(
    topology,
    source_fuzzer_id: seed_info[:source_fuzzer_id],
    shape: seed_info[:shape],
    explicit_target: options[:target]
  )
  binary = FuzzTriage::CrashExplorer.resolve_binary_path(target_spec, workspace_dir: workspace_dir, repo_root: repo_root)
  worker_tpl = FuzzTriage::CrashExplorer.resolve_worker_template(
    topology,
    target_spec["id"],
    source_worker_id: seed_info[:source_worker_id],
    shape: target_spec["shape"]
  )
rescue StandardError => e
  warn "error: #{e.message}"
  exit 1
end

unless binary && File.executable?(binary)
  warn "error: target binary not found or not executable: #{binary || target_spec['id']}"
  exit 1
end

probe = FuzzTriage::CrashExplorer.probe_seed(
  binary: binary,
  seed_path: seed_info[:seed_path],
  env: worker_tpl[:env],
  timeout_s: options[:probe_timeout]
)
mode = FuzzTriage::CrashExplorer.resolve_mode(options[:mode], probe)

stamp = Time.now.utc.strftime("%Y%m%dT%H%M%SZ")
out_root = options[:output] ? File.expand_path(options[:output], repo_root) : File.join(workspace_dir, "explore", "#{stamp}-#{seed_info[:label]}")
in_dir = File.join(out_root, "in")
afl_out = File.join(out_root, "out")

env, cmd = FuzzTriage::CrashExplorer.build_afl_command(
  binary: binary,
  input_dir: in_dir,
  output_dir: afl_out,
  mode: mode,
  duration_s: options[:duration],
  worker_template: worker_tpl,
  workspace_dir: workspace_dir,
  repo_root: repo_root,
  ui: options[:ui],
  timeout_ms: options[:timeout]
)

puts "Seed:          #{seed_info[:seed_path]} (#{seed_info[:bucket_id] || 'direct'})"
puts "Source fuzzer: #{seed_info[:source_fuzzer_id] || 'unknown'} (shape=#{target_spec['shape']})"
puts "Target fuzzer: #{target_spec['id']} -> #{binary}"
puts "Probe result:  #{probe[:crashed] ? "CRASHED (sig=#{probe[:termsig] || 'none'}, exit=#{probe[:exitstatus]})" : (probe[:timed_out] ? 'TIMED OUT' : 'clean exit 0')}"
puts "Mode:          #{mode}#{mode == :explore ? ' (afl-fuzz -C crash exploration)' : ' (strict->vanilla escalation)'}"
puts "Mutator:       #{env['AFL_CUSTOM_MUTATOR_LIBRARY'] || 'none'}"
puts "Duration:      #{options[:duration]}s"
puts "Output dir:    #{out_root}"

if options[:dry_run]
  env_str = env.sort.map { |k, v| "#{k}=#{Shellwords.escape(v)}" }.join(" ")
  puts "\nDry run command:"
  puts "#{env_str} #{Shellwords.join(cmd)}"
  exit 0
end

FileUtils.mkdir_p(in_dir)
FileUtils.cp(seed_info[:seed_path], File.join(in_dir, "seed_000"))

pid = Process.spawn(env, *cmd)
Signal.trap("INT") do
  begin
    Process.kill("INT", pid)
  rescue Errno::ESRCH
    nil
  end
end
Process.wait(pid)

findings = FuzzTriage::CrashExplorer.collect_findings(output_dir: afl_out, mode: mode)
puts "\n=== Exploration Complete (#{mode}) ==="
puts "Crashes found:     #{findings[:crashes].size} (#{File.join(afl_out, 'default', 'crashes')})"
puts "Explored variants: #{findings[:explored_variants].size} (#{File.join(afl_out, 'default', 'queue')})" if mode == :explore
findings[:crashes].first(10).each { |p| puts "  - #{p}" }

if options[:triage] && (!findings[:crashes].empty? || (mode == :explore && !findings[:explored_variants].empty?))
  puts "\nFolding findings into #{triage_dir} ..."
  triage_env = {
    "AFL_OUTPUT_DIR" => afl_out,
    "TESTCASES_DIR" => triage_dir
  }
  system(triage_env, "ruby", File.join(repo_root, "triage", "triage.rb"))
  system("ruby", File.join(repo_root, "triage", "cluster.rb"), "--metadata", File.join(triage_dir, "metadata.json"), "-o", File.join(triage_dir, "clusters.json"))
end
