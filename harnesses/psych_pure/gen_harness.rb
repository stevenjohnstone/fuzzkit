# frozen_string_literal: true

# Structure-Aware Bytecode YAML Generator Harness for `kddnewton/psych-pure`.
#
# Reuses `harnesses/psych_gen/yaml_gen.rb` (`PsychYamlGen.generate`) to
# synthesize structurally rich YAML 1.2 documents, then delegates directly to
# `harnesses/psych_pure/harness.rb`.

begin
  require_relative "../psych_gen/yaml_gen"
rescue LoadError
  require File.expand_path("harnesses/psych_gen/yaml_gen.rb", Dir.pwd)
end

begin
  require_relative "harness"
rescue LoadError
  require File.expand_path("harnesses/psych_pure/harness.rb", Dir.pwd)
end

module RubyAflHarness
  class << self
    alias psych_pure_raw_run run

    def run(raw)
      return nil if raw.nil? || raw.bytesize < 3

      synthesized = PsychYamlGen.generate(raw)
      psych_pure_raw_run(synthesized)
    end
  end
end
