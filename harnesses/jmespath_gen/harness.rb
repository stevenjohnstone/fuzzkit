# frozen_string_literal: true

# Bytecode-VM JSON Generator Harness for `jmespath_hybrid` (`:ruby_afl`).
#
# Decodes compact AFL++ bytecode into `(expr_idx, flags, json)` via `JsonGen`
# and feeds it directly into `harnesses/jmespath_data/harness.rb`.

require "json_gen"
require "jmespath_data/harness"

module RubyAflHarness
  class << self
    alias run_raw_jmespath_data run

    def run(raw)
      return nil if raw.bytesize < 3

      run_raw_jmespath_data(JsonGen.generate(raw))
    end
  end
end
