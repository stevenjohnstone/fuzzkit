# frozen_string_literal: true

RubyFuzzer::Campaign.register_command(
  "tui",
  desc: "Interactive Campaigns Hub TUI (discover, attach, stop, triage, delete)",
  in_container: false,
  offline: true,
  requires_campaign: false
) do |ctx, argv|
  RubyFuzzer::Campaign::Commands.run_script(ctx, "bin/tui.rb", argv, in_container: false)
end
