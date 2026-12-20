# frozen_string_literal: true

# Bytecode-VM Liquid Generator Harness for `liquid_hybrid` (`:ruby_afl`).
#
# Decodes compact AFL++ bytecode into syntactically rich Liquid templates
# via `LiquidGen` and feeds them directly into `harnesses/liquid/harness.rb`.

require "liquid_gen"
require "liquid_raw/harness"

module RubyAflHarness
  class << self
    alias run_raw_liquid run

    def run(raw)
      return nil if raw.bytesize < 2

      run_raw_liquid(LiquidGen.generate(raw))
    end
  end
end
