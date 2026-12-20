# frozen_string_literal: true

# Structure-Aware Bytecode YAML Generator Harness (`psych_gen`).
#
# Interprets AFL++'s compact bytecode input via `PsychYamlGen.generate(raw)` to
# synthesize well-formed (and subtly adversarial) YAML 1.1/1.2 documents, then
# delegates directly to `harnesses/psych/harness.rb`'s round-trip & oracle checks.

begin
  require_relative "yaml_gen"
rescue LoadError
  require File.expand_path("harnesses/psych_gen/yaml_gen.rb", Dir.pwd)
end

begin
  require_relative "../psych/harness"
rescue LoadError
  require File.expand_path("harnesses/psych/harness.rb", Dir.pwd)
end

module RubyAflHarness
  class << self
    alias psych_raw_run run

    def run(raw)
      return nil if raw.nil? || raw.bytesize < 3

      synthesized = PsychYamlGen.generate(raw)
      psych_raw_run(synthesized)
    end
  end
end
