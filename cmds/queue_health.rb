# frozen_string_literal: true

RubyFuzzer::Campaign.register_command(
  "queue-health",
  desc: "Analyze CRuby/mruby runtime queue parse/compile/exec health",
  in_container: true,
  offline: true,
  targets_run: true
) do |ctx, argv|
  cmds = RubyFuzzer::Campaign::Commands
  args = argv.dup
  has_pos = args.first && !args.first.start_with?("-")
  unless has_pos || cmds.help_requested?(args)
    ws_path = cmds.container_path(ctx, ctx[:ws][:fuzz_dir], ws_key: "dir")
    args.unshift(ws_path)
  end
  cmds.run_script(ctx, "bin/queue_health.rb", args)
end
