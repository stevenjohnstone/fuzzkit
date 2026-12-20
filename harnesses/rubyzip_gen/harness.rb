# frozen_string_literal: true

# Bytecode-VM ZIP Generator Harness for `rubyzip_hybrid` (`:ruby_afl`).

require "zip_gen"
require "rubyzip_raw/harness"

module RubyAflHarness
  class << self
    alias run_raw_rubyzip run

    def run(raw)
      return nil if raw.bytesize < 2

      run_raw_rubyzip(ZipGen.generate(raw))
    end
  end
end
