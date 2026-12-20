# frozen_string_literal: true

require "minitest/autorun"
require "tmpdir"
require_relative "../../runtime/sys_sampler"
require_relative "../../report/lib/sys_metrics_view"

class SysSamplerTest < Minitest::Test
  def test_parse_proc_stat_and_compute_cpu_pcts
    s1 = RubyFuzzer::SysSampler.parse_proc_stat(<<~STAT)
      cpu  1000 0 200 800 0 0 0 0 0 0
      ctxt 50000
      procs_running 4
      procs_blocked 1
    STAT
    s2 = RubyFuzzer::SysSampler.parse_proc_stat(<<~STAT)
      cpu  1070 0 890 1040 0 0 0 0 0 0
      ctxt 80000
      procs_running 22
      procs_blocked 0
    STAT

    pcts = RubyFuzzer::SysSampler.compute_cpu_pcts(s1[:cpu], s2[:cpu])
    assert_equal 7.0, pcts[:us_pct]
    assert_equal 69.0, pcts[:sy_pct]
    assert_equal 24.0, pcts[:idle_pct]
    assert_equal 0.0, pcts[:iowait_pct]
    assert_equal 22, s2[:procs_running]
  end

  def test_parse_proc_meminfo_and_process_status
    mem = RubyFuzzer::SysSampler.parse_proc_meminfo(<<~MEM)
      MemTotal:       16610304 kB
      MemFree:         5644288 kB
      MemAvailable:    9677824 kB
      SwapTotal:       1048576 kB
      SwapFree:         524288 kB
    MEM
    assert_in_delta 6770.0, mem[:mem_used_mb], 1.0
    assert_in_delta 512.0, mem[:swap_used_mb], 0.1

    st = RubyFuzzer::SysSampler.parse_process_status(<<~STATUS)
      Name:	fuzz.cruby.vmch
      State:	S (sleeping)
      Threads:	2
      VmRSS:	    1032 kB
      VmSwap:	    5992 kB
    STATUS
    assert_equal "fuzz.cruby.vmch", st[:name]
    assert_equal "S", st[:state]
    assert_equal 2, st[:threads]
    assert_equal 1032, st[:vm_rss_kb]
    assert_equal 5992, st[:vm_swap_kb]
  end

  def test_sys_metrics_view_renders_charts_and_warning_pills
    samples = [
      {
        "ts" => 1000.0, "rel_s" => 0.0, "dt_wall_s" => 0.0,
        "us_pct" => 85.0, "sy_pct" => 10.0, "iowait_pct" => 0.5, "steal_pct" => 0.0,
        "mem_used_mb" => 4000.0, "swap_used_mb" => 0.0,
        "sum_parent_rss_mb" => 240.0, "max_parent_swap_kb" => 0,
        "max_parent_vmas" => 120, "threads" => 60, "zombies" => 0,
        "tmpfs_used_mb" => 12, "disk_avail_mb" => 50_000
      },
      {
        "ts" => 1120.0, "rel_s" => 120.0, "dt_wall_s" => 120.0,
        "us_pct" => 7.0, "sy_pct" => 69.0, "iowait_pct" => 0.0, "steal_pct" => 0.0,
        "mem_used_mb" => 6770.0, "swap_used_mb" => 512.0,
        "sum_parent_rss_mb" => 40.0, "max_parent_swap_kb" => 5992,
        "max_parent_vmas" => 127, "threads" => 64, "zombies" => 3,
        "tmpfs_used_mb" => 24, "disk_avail_mb" => 49_000
      }
    ]

    html = RubyFuzzerReport::SysMetricsView.render_section(samples, baseline_ts: 1000)
    assert_includes html, "Container CPU Breakdown"
    assert_includes html, "Memory, Swap &amp; Forkserver Parent Swap"
    assert_includes html, "69.0%"
    assert_includes html, "512 MiB"
    assert_includes html, "5,992 KiB"
    assert_includes html, "Host sleep / pause gaps"
  end
end
