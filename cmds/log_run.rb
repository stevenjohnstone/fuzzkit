# frozen_string_literal: true

RubyFuzzer::Campaign.register_command(
  "log-run",
  desc: "Record campaign run metrics into bugs/RUNS.jsonl and RUNS.md",
  in_container: false,
  offline: true
) do |ctx, argv|
  cmds = RubyFuzzer::Campaign::Commands
  args = argv.dup
  if !ctx[:run_id].to_s.empty?
    args.unshift("--run-id", ctx[:run_id].to_s) unless args.include?("--run-id")
  elsif !cmds.help_requested?(args) && !args.include?("--rebuild-md")
    args.unshift(ctx[:ws][:fuzz_dir])
  end
  cmds.run_script(ctx, "bin/log_run.rb", args, in_container: false)
end
