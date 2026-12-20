# frozen_string_literal: true

# Bytecode-VM JWT Generator Harness for `jwt_hybrid` (`:ruby_afl`).

require "jwt_gen"
require "jwt_raw/harness"

module RubyAflHarness
  class << self
    alias run_raw_jwt run

    def run(raw)
      return nil if raw.bytesize < 2

      run_raw_jwt(JwtGen.generate(raw))
    end
  end
end
