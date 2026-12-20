# frozen_string_literal: true

# Bytecode-VM CBOR Generator Harness for `cbor_hybrid` (`:ruby_afl`).
#
# Decodes compact AFL++ bytecode into length-accurate binary CBOR frames
# via `CborGen` and feeds them directly into `harnesses/cbor/harness.rb`.

require "cbor_gen"
require "cbor_raw/harness"

module RubyAflHarness
  class << self
    alias run_raw_cbor run

    def run(raw)
      return nil if raw.bytesize < 2

      run_raw_cbor(CborGen.generate(raw))
    end
  end
end
