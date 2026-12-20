# frozen_string_literal: true

# Pluggable display formatter for `liquid_gen` bytecode inputs in triage/HTML reports.

require_relative "liquid_gen"

module InputFormatter
  def self.format(raw_bytes)
    tmpl = LiquidGen.generate(raw_bytes)
    Kernel.format("# liquid_gen bytes=%d\n%s\n", tmpl.bytesize, tmpl)
  end
end
