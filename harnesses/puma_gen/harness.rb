# frozen_string_literal: true

# Bytecode-VM HTTP/1.1 Smuggling Generator Harness for `puma` (`:ruby_afl`).
#
# Decodes compact AFL++ bytecode into pipelined HTTP/1.1 request streams via
# `Http11Gen` and feeds them directly into `harnesses/puma/harness.rb`.

require "http11_gen"
require "puma_raw/harness"

module RubyAflHarness
  class << self
    alias run_raw_puma run

    def run(raw)
      return nil if raw.bytesize < 2

      run_raw_puma(Http11Gen.generate(raw))
    end
  end
end
