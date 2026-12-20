# frozen_string_literal: true

RubyFuzzer::Campaign.register_command(
  "mutator-health",
  desc: "Benchmark libprismmutator yield against campaign corpus seeds",
  in_container: true,
  offline: true
) do |ctx, argv|
  cmds = RubyFuzzer::Campaign::Commands
  args = argv.dup
  has_seeds = args.any? { |a| a == "--seeds" || a.start_with?("--seeds=") }
  corpus_dir = ctx[:ws][:corpus_dir]
  if !has_seeds && !cmds.help_requested?(args) && corpus_dir && (ctx[:hermetic] || File.directory?(corpus_dir))
    seeds_path = cmds.container_path(ctx, corpus_dir, ws_key: "corpus_dir")
    args.unshift("--seeds", seeds_path)
  end
  cmds.run_script(ctx, "bin/mutator_health.rb", args)
end
