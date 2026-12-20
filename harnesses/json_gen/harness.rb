# frozen_string_literal: true

# Structure-Aware Bytecode JSON Generator Harness (`json_gen`).
#
# Interprets AFL++'s compact bytecode input via `JsonGen.generate(raw)` to
# synthesize structurally valid (and SIMD/number/escape edge-case) JSON
# documents, then delegates directly to `harnesses/json/harness.rb`.

begin
  require_relative "json_gen"
rescue LoadError
  require File.expand_path("harnesses/json_gen/json_gen.rb", Dir.pwd)
end

begin
  require_relative "../json/harness"
rescue LoadError
  require File.expand_path("harnesses/json/harness.rb", Dir.pwd)
end

module RubyAflHarness
  class << self
    alias json_raw_run run

    def run(raw)
      return nil if raw.nil? || raw.bytesize < 3

      synthesized = JsonGen.generate(raw)
      json_raw_run(synthesized)
    end
  end
end
