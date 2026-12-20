# frozen_string_literal: true

# Bytecode-VM SAML Generator Harness for `saml_hybrid` (`:ruby_afl`).

require "saml_gen"
require "saml_raw/harness"

module RubyAflHarness
  class << self
    alias run_raw_saml run

    def run(raw)
      return nil if raw.bytesize < 2

      run_raw_saml(SamlGen.generate(raw))
    end
  end
end
