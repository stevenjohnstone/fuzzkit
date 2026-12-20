# frozen_string_literal: true

# Pluggable display formatter for `puma_gen` bytecode inputs in triage/HTML reports.

require_relative "http11_gen"

module InputFormatter
  def self.format(raw_bytes)
    stream = Http11Gen.generate(raw_bytes)
    Kernel.format("# puma_gen bytes=%d\n%s\n", stream.bytesize, stream.inspect)
  end
end
