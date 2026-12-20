# frozen_string_literal: true

# Pluggable display formatter for `json_gen` bytecode inputs in triage/HTML reports.
# Loaded into an anonymous module by `FuzzTriage#apply_input_formatter`.

require_relative "json_gen"

module InputFormatter
  def self.format(raw_bytes)
    b = raw_bytes.to_s.b
    pf = b.bytesize >= 1 ? b.getbyte(0) : 0
    gf = b.bytesize >= 2 ? b.getbyte(1) : 0
    header = Kernel.format("// json_gen parse_flags=0x%02x gen_flags=0x%02x\n", pf, gf)
    header + JsonGen.generate_json(b)
  end
end
