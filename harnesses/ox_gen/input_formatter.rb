# frozen_string_literal: true

# Pluggable display formatter for `ox_gen` bytecode inputs in triage/HTML reports.
# Loaded into an anonymous module by `FuzzTriage#apply_input_formatter`.

require_relative "xml_gen"

module InputFormatter
  def self.format(raw_bytes)
    OxXmlGen.generate(raw_bytes)
  end
end
