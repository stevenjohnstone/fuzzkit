#!/usr/bin/env ruby
# frozen_string_literal: true

require "fileutils"
require "json"
require "optparse"

module RubyFuzzer
  # Lightweight background system-health sampler for campaign containers.
  # Reads Linux /proc counters and df once per interval (default 30s) and
  # appends one compact JSON line to <workspace>/report/sys_metrics.jsonl.
  module SysSampler
    module_function

    def parse_proc_stat(text)
      cpu = nil
      ctxt = nil
      procs_running = nil
      procs_blocked = nil

      text.to_s.each_line do |line|
        if cpu.nil? && line.start_with?("cpu ")
          cols = line.split[1..].map(&:to_i)
          cpu = {
            user: cols[0].to_i + cols[1].to_i, # user + nice
            sys: cols[2].to_i + cols[5].to_i + cols[6].to_i, # system + irq + softirq
            idle: cols[3].to_i,
            iowait: cols[4].to_i,
            steal: cols[7].to_i
          }
          cpu[:total] = cpu.values.sum
        elsif line.start_with?("ctxt ")
          ctxt = line.split[1].to_i
        elsif line.start_with?("procs_running ")
          procs_running = line.split[1].to_i
        elsif line.start_with?("procs_blocked ")
          procs_blocked = line.split[1].to_i
        end
      end

      { cpu: cpu, ctxt: ctxt, procs_running: procs_running, procs_blocked: procs_blocked }
    end

    def parse_proc_meminfo(text)
      vals = {}
      text.to_s.each_line do |line|
        next unless line =~ /\A([A-Za-z0-9_()]+):\s+(\d+)/

        vals[Regexp.last_match(1)] = Regexp.last_match(2).to_i # KiB
      end
      mem_total = vals["MemTotal"].to_i
      mem_avail = vals["MemAvailable"] || (vals["MemFree"].to_i + vals["Buffers"].to_i + vals["Cached"].to_i)
      swap_total = vals["SwapTotal"].to_i
      swap_free = vals["SwapFree"].to_i
      {
        mem_used_mb: ((mem_total - mem_avail) / 1024.0).round(1),
        mem_avail_mb: (mem_avail / 1024.0).round(1),
        swap_used_mb: ((swap_total - swap_free) / 1024.0).round(1)
      }
    end

    def parse_proc_vmstat(text)
      vals = {}
      text.to_s.each_line do |line|
        k, v = line.split
        vals[k] = v.to_i if k && v
      end
      {
        pgmajfault: vals["pgmajfault"].to_i,
        pswpin: vals["pswpin"].to_i,
        pswpout: vals["pswpout"].to_i
      }
    end

    def parse_proc_loadavg(text)
      text.to_s.split.first.to_f.round(2)
    end

    def parse_proc_psi(text)
      res = {}
      text.to_s.each_line do |line|
        next unless line =~ /\A(some|full)\s+.*?\bavg10=([0-9.]+).*?\btotal=(\d+)/

        kind = Regexp.last_match(1).to_sym
        res[kind] = { avg10: Regexp.last_match(2).to_f, total_us: Regexp.last_match(3).to_i }
      end
      res
    end

    def read_psi_all(proc_root: "/proc")
      psi = {}
      %i[cpu io memory].each do |res|
        path = File.join(proc_root, "pressure", res.to_s)
        next unless File.readable?(path)

        parsed = parse_proc_psi(File.read(path))
        psi[res] = parsed unless parsed.empty?
      rescue SystemCallError
        next
      end
      psi
    end

    def compute_psi_pcts(prev_psi, cur_psi, dt_wall)
      return {} if cur_psi.nil? || cur_psi.empty?

      out = {}
      [
        [:cpu, :some, :psi_cpu_some_pct],
        [:io, :some, :psi_io_some_pct],
        [:io, :full, :psi_io_full_pct],
        [:memory, :some, :psi_mem_some_pct],
        [:memory, :full, :psi_mem_full_pct]
      ].each do |res, kind, key|
        cur = cur_psi.dig(res, kind)
        next unless cur

        prev = prev_psi&.dig(res, kind)
        pct = if prev && dt_wall > 0.1
                delta_us = cur[:total_us] - prev[:total_us]
                delta_us >= 0 ? (delta_us / (dt_wall * 10_000.0)).clamp(0.0, 100.0) : cur[:avg10]
              else
                cur[:avg10]
              end
        out[key] = pct.round(2)
      end
      out
    end

    def parse_process_status(text)
      name = nil
      state = nil
      threads = 1
      vm_rss = 0
      vm_swap = 0
      text.to_s.each_line do |line|
        if line.start_with?("Name:")
          name = line.split(":", 2)[1].to_s.strip
        elsif line.start_with?("State:")
          state = line.split(":", 2)[1].to_s.strip[0]
        elsif line.start_with?("Threads:")
          threads = line.split(":", 2)[1].to_i
        elsif line.start_with?("VmRSS:")
          vm_rss = line.split(":", 2)[1].to_i
        elsif line.start_with?("VmSwap:")
          vm_swap = line.split(":", 2)[1].to_i
        end
      end
      { name: name, state: state, threads: threads, vm_rss_kb: vm_rss, vm_swap_kb: vm_swap }
    end

    def scan_processes(proc_root: "/proc")
      procs = 0
      threads = 0
      zombies = 0
      max_parent_swap_kb = 0
      sum_parent_rss_kb = 0
      max_parent_vmas = 0

      Dir.glob(File.join(proc_root, "[0-9]*")).each do |pdir|
        status_path = File.join(pdir, "status")
        next unless File.readable?(status_path)

        st = begin
          parse_process_status(File.read(status_path))
        rescue SystemCallError
          next
        end
        procs += 1
        threads += st[:threads]
        zombies += 1 if st[:state] == "Z"

        next unless st[:name].to_s.start_with?("fuzz.")

        sum_parent_rss_kb += st[:vm_rss_kb]
        max_parent_swap_kb = st[:vm_swap_kb] if st[:vm_swap_kb] > max_parent_swap_kb
        maps_path = File.join(pdir, "maps")
        if File.readable?(maps_path)
          vmas = begin
            File.foreach(maps_path).count
          rescue SystemCallError
            0
          end
          max_parent_vmas = vmas if vmas > max_parent_vmas
        end
      end

      {
        procs: procs,
        threads: threads,
        zombies: zombies,
        max_parent_swap_kb: max_parent_swap_kb,
        sum_parent_rss_mb: (sum_parent_rss_kb / 1024.0).round(1),
        max_parent_vmas: max_parent_vmas
      }
    end

    def df_mb(path)
      return [nil, nil] unless path && File.exist?(path)

      out = IO.popen(["df", "-Pm", path], err: File::NULL, &:read)
      lines = out.lines
      return [nil, nil] if lines.size < 2

      cols = lines[1].split
      [cols[2].to_i, cols[3].to_i] # [used_mb, avail_mb]
    rescue StandardError
      [nil, nil]
    end

    def compute_cpu_pcts(prev_cpu, cur_cpu)
      return {} unless prev_cpu && cur_cpu

      dt = cur_cpu[:total] - prev_cpu[:total]
      return {} if dt <= 0

      {
        us_pct: ((cur_cpu[:user] - prev_cpu[:user]) * 100.0 / dt).round(1),
        sy_pct: ((cur_cpu[:sys] - prev_cpu[:sys]) * 100.0 / dt).round(1),
        iowait_pct: ((cur_cpu[:iowait] - prev_cpu[:iowait]) * 100.0 / dt).round(1),
        idle_pct: ((cur_cpu[:idle] - prev_cpu[:idle]) * 100.0 / dt).round(1),
        steal_pct: ((cur_cpu[:steal] - prev_cpu[:steal]) * 100.0 / dt).round(1)
      }
    end

    def collect_sample(prev_state: nil, start_ts: nil, workspace: nil, proc_root: "/proc")
      now_ts = Time.now.to_f
      start_ts ||= now_ts
      dt_wall = prev_state ? (now_ts - prev_state[:ts]) : 0.0

      stat = File.readable?(File.join(proc_root, "stat")) ? parse_proc_stat(File.read(File.join(proc_root, "stat"))) : {}
      mem = File.readable?(File.join(proc_root, "meminfo")) ? parse_proc_meminfo(File.read(File.join(proc_root, "meminfo"))) : {}
      vm = File.readable?(File.join(proc_root, "vmstat")) ? parse_proc_vmstat(File.read(File.join(proc_root, "vmstat"))) : {}
      load1 = File.readable?(File.join(proc_root, "loadavg")) ? parse_proc_loadavg(File.read(File.join(proc_root, "loadavg"))) : 0.0
      psi = read_psi_all(proc_root: proc_root)
      pinfo = File.directory?(proc_root) ? scan_processes(proc_root: proc_root) : {}

      tmp_used, = df_mb("/tmp")
      _, disk_avail = df_mb(workspace || ".")

      cpu_pcts = prev_state ? compute_cpu_pcts(prev_state[:cpu], stat[:cpu]) : {}
      psi_pcts = compute_psi_pcts(prev_state&.dig(:psi), psi, dt_wall)
      rates = {}
      if prev_state && dt_wall > 0.1
        if prev_state[:ctxt] && stat[:ctxt]
          rates[:ctxt_per_s] = ((stat[:ctxt] - prev_state[:ctxt]) / dt_wall).round(0)
        end
        if prev_state[:vm] && !vm.empty?
          rates[:pgmajfault_per_s] = ((vm[:pgmajfault] - prev_state[:vm][:pgmajfault]) / dt_wall).round(1)
          rates[:pswpin_per_s] = ((vm[:pswpin] - prev_state[:vm][:pswpin]) / dt_wall).round(1)
          rates[:pswpout_per_s] = ((vm[:pswpout] - prev_state[:vm][:pswpout]) / dt_wall).round(1)
        end
      end

      record = {
        ts: now_ts.round(1),
        rel_s: (now_ts - start_ts).round(1),
        dt_wall_s: dt_wall.round(1),
        load1: load1,
        procs_running: stat[:procs_running],
        procs_blocked: stat[:procs_blocked],
        tmpfs_used_mb: tmp_used,
        disk_avail_mb: disk_avail
      }.merge(cpu_pcts).merge(psi_pcts).merge(mem).merge(rates).merge(pinfo).compact

      next_state = { ts: now_ts, cpu: stat[:cpu], ctxt: stat[:ctxt], vm: vm, psi: psi }
      [record, next_state]
    end

    def run_cli(argv)
      opts = { output: nil, workspace: ".", interval: 30 }
      OptionParser.new do |op|
        op.banner = "Usage: sys_sampler.rb --output PATH [--workspace DIR] [--interval SEC]"
        op.on("-o", "--output PATH", "Output JSONL path") { |v| opts[:output] = v }
        op.on("-w", "--workspace DIR", "Workspace path for disk availability") { |v| opts[:workspace] = v }
        op.on("-i", "--interval SEC", Float, "Sample interval in seconds (default: 30)") { |v| opts[:interval] = [v, 1.0].max }
      end.parse!(argv)

      abort "Missing --output PATH" unless opts[:output] && !opts[:output].empty?

      FileUtils.mkdir_p(File.dirname(opts[:output]))
      stop = false
      %w[INT TERM].each { |sig| Signal.trap(sig) { stop = true } }

      start_ts = Time.now.to_f
      prev_state = nil

      until stop
        rec, prev_state = collect_sample(prev_state: prev_state, start_ts: start_ts, workspace: opts[:workspace])
        begin
          FileUtils.mkdir_p(File.dirname(opts[:output]))
          File.open(opts[:output], "a") { |f| f.puts(JSON.generate(rec)) }
        rescue StandardError
          nil
        end
        slept = 0.0
        while !stop && slept < opts[:interval]
          step = [opts[:interval] - slept, 1.0].min
          sleep(step)
          slept += step
        end
      end
    end
  end
end

RubyFuzzer::SysSampler.run_cli(ARGV) if __FILE__ == $PROGRAM_NAME
