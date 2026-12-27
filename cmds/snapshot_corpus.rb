# frozen_string_literal: true

require "fileutils"
require "open3"
require "shellwords"

RubyFuzzer::Campaign.register_command(
  "snapshot-corpus",
  desc: "Export deduplicated corpus as a pure-Ruby OCI 1.1 artifact layout",
  in_container: false,
  offline: true,
  targets_run: true
) do |ctx, argv|
  cmds = RubyFuzzer::Campaign::Commands
  campaign = RubyFuzzer::Campaign
  rt = campaign::ContainerRuntime

  if cmds.help_requested?(argv)
    puts <<~HELP
      Usage: #{File.basename($PROGRAM_NAME)} snapshot-corpus [--run-id ID] [options]

      Exports a flat, content-addressed, deduplicated seed snapshot from a
      campaign's worker queues (read-only; works stopped or running) as a
      pure-Ruby OCI 1.1 Image Layout (`artifactType: application/vnd.fuzzkit.corpus.v1+json`)
      with zero container-build/BuildKit dependency. Push to any OCI registry
      with `oras cp --from-oci-layout DIR:TAG ghcr.io/...:TAG` or `skopeo`.

      Options:
        --oci DIR            Write OCI 1.1 layout to host DIR (default: tmp/corpus-snapshots/<run-id>.oci)
        --tag REF            OCI ref.name tag in index.json (default: <run-id>)
        --out DIR            Also export unpacked flat directory (DIR/corpus/ + DIR/manifest.json)
        --sync-group ID      Snapshot only the named sync group
        --max-bytes N        Exclude seeds larger than N bytes
        --strip-header N     Strip N leading header bytes (default: auto from topology)
        --keep-header        Keep harness header bytes instead of stripping
        --dry-run            Report unique seed counts without exporting
    HELP
    next 0
  end

  oci_dir = nil
  out_dir = nil
  dry_run = false
  script_args = []
  i = 0
  while i < argv.length
    arg = argv[i]
    case arg
    when "--oci"
      oci_dir = argv[i + 1]
      i += 2
    when "--out"
      out_dir = argv[i + 1]
      i += 2
    when "--dry-run"
      dry_run = true
      script_args << arg
      i += 1
    else
      script_args << arg
      i += 1
    end
  end

  if !dry_run && oci_dir.nil? && out_dir.nil?
    run_label = ctx[:run_id] || ctx[:campaign_name] || "corpus"
    oci_dir = File.join(ctx[:fuzz_root], "tmp", "corpus-snapshots", "#{run_label}.oci")
  end

  script_args.push("--run-id", ctx[:run_id].to_s) if ctx[:run_id] && !ctx[:run_id].to_s.empty?
  script_args.push("--campaign", ctx[:campaign_name].to_s) if ctx[:campaign_name] && !ctx[:campaign_name].to_s.empty?

  # Ensure bin/snapshot_corpus.rb is available inside existing hermetic volumes.
  if ctx[:hermetic] && !campaign.in_docker?
    host_script = File.join(ctx[:fuzz_root], "bin", "snapshot_corpus.rb")
    campaign.workspace_backend_for(ctx).push_single_file!("bin/snapshot_corpus.rb", File.binread(host_script)) if File.exist?(host_script)
  end

  ws_path = cmds.container_path(ctx, ctx[:ws][:fuzz_dir], ws_key: "dir")

  if dry_run
    next cmds.run_script(ctx, "bin/snapshot_corpus.rb", [ws_path, *script_args], in_container: true)
  end

  if ctx[:hermetic] && !campaign.in_docker?
    backend = campaign.workspace_backend_for(ctx)
    stage_rel = "tmp/.corpus-snapshot-#{Process.pid}"
    stage_container = "/ruby-fuzzer/#{stage_rel}"
    stage_oci = "#{stage_container}/oci"
    stage_flat = "#{stage_container}/flat"

    run_args = [ws_path]
    run_args.push("--oci", stage_oci) if oci_dir
    run_args.push("--out", stage_flat) if out_dir
    run_args.concat(script_args)

    rc = cmds.run_script(ctx, "bin/snapshot_corpus.rb", run_args, in_container: true)
    next rc unless rc == 0

    pull_targets = []
    pull_targets << "oci" if oci_dir
    pull_targets << "flat" if out_dir

    pull_sub = lambda do |sub_name, host_dest|
      host_abs = File.expand_path(host_dest)
      FileUtils.rm_rf(host_abs)
      FileUtils.mkdir_p(host_abs)
      if rt.container_running?(ctx[:container_name])
        src_dir = "#{stage_container}/#{sub_name}"
        pull_script = "tar -C #{Shellwords.escape(src_dir)} -cf - ."
        pull_cmd = rt.exec_cmd(ctx[:container_name], ["sh", "-c", pull_script], workdir: "/ruby-fuzzer")
      else
        src_dir = "/vol/#{stage_rel}/#{sub_name}"
        pull_script = "tar -C #{Shellwords.escape(src_dir)} -cf - ."
        pull_cmd = rt.pull_tar_cmd(volume: backend.volume_name, image: backend.image, script: pull_script)
      end
      ok = false
      Open3.popen2(*pull_cmd) do |pin, pout, pwait|
        pin.close
        Open3.popen2("tar", "-C", host_abs, "-xf", "-") do |tin, tout, twait|
          IO.copy_stream(pout, tin)
          tin.close
          tout.read
          ok = pwait.value.success? && twait.value.success?
        end
      end
      ok
    end

    ok = true
    ok &&= pull_sub.call("oci", oci_dir) if oci_dir
    ok &&= pull_sub.call("flat", out_dir) if out_dir

    # Clean up staging directory inside the volume.
    if rt.container_running?(ctx[:container_name])
      system(*rt.exec_cmd(ctx[:container_name], ["rm", "-rf", stage_container], workdir: "/ruby-fuzzer"))
    else
      cleanup_cmd = rt.pull_tar_cmd(volume: backend.volume_name, image: backend.image, script: "rm -rf #{Shellwords.escape("/vol/#{stage_rel}")}")
      Open3.capture3(*cleanup_cmd)
    end

    unless ok
      warn "snapshot-corpus error: failed to pull snapshot from volume #{backend.volume_name}"
      next 1
    end

    puts "OCI 1.1 layout ready : #{File.expand_path(oci_dir)}" if oci_dir
    puts "Flat corpus dir ready: #{File.expand_path(out_dir)}" if out_dir
    0
  else
    run_args = [ws_path]
    run_args.push("--oci", File.expand_path(oci_dir)) if oci_dir
    run_args.push("--out", File.expand_path(out_dir)) if out_dir
    run_args.concat(script_args)
    cmds.run_script(ctx, "bin/snapshot_corpus.rb", run_args, in_container: false)
  end
end
