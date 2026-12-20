# frozen_string_literal: true

RubyFuzzer::Campaign.register_command(
  "stability-check",
  desc: "Measure target edge stability for a worker (--worker ID)",
  in_container: true,
  offline: true,
  targets_run: true
) do |ctx, argv|
  cmds = RubyFuzzer::Campaign::Commands
  args = argv.dup
  unless cmds.help_requested?(args)
    ws_path = cmds.container_path(ctx, ctx[:ws][:fuzz_dir], ws_key: "dir")
    args.unshift(ws_path)
  end
  cmds.run_script(ctx, "bin/stability_check.rb", args)
end
