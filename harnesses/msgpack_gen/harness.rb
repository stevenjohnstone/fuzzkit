# frozen_string_literal: true

# Bytecode-VM MessagePack Generator Harness for `msgpack_hybrid` (`:ruby_afl`).
#
# Decodes compact AFL++ bytecode into length-accurate binary MessagePack frames
# via `MsgpackGen` and feeds them directly into `harnesses/msgpack/harness.rb`.

require "msgpack_gen"
require "msgpack_raw/harness"

module RubyAflHarness
  class << self
    alias run_raw_msgpack run

    def run(raw)
      return nil if raw.bytesize < 2

      run_raw_msgpack(MsgpackGen.generate(raw))
    end
  end
end
