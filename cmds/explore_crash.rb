# frozen_string_literal: true

RubyFuzzer::Campaign.register_command(
  "explore-crash",
  desc: "Explore (-C) or escalate a triaged crash bucket/cluster",
  in_container: true,
  offline: true,
  targets_run: true
) do |ctx, argv|
  cmds = RubyFuzzer::Campaign::Commands
  args = argv.dup
  has_ws = args.any? { |a| a == "-w" || a == "--workspace" || a.start_with?("--workspace=") }
  unless has_ws || cmds.help_requested?(args)
    ws_path = cmds.container_path(ctx, ctx[:ws][:fuzz_dir], ws_key: "dir")
    args.unshift("-w", ws_path)
  end
  cmds.run_script(ctx, "bin/explore_crash.rb", args, interactive: args.include?("--ui"))
end
