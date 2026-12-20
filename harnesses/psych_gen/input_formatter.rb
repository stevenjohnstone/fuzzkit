# frozen_string_literal: true

# Pluggable display formatter for `psych_gen` bytecode inputs in triage/HTML reports.
# Loaded into an anonymous module by `FuzzTriage#apply_input_formatter`.

require_relative "yaml_gen"

module InputFormatter
  def self.format(raw_bytes)
    b = raw_bytes.to_s.b
    lf = b.bytesize >= 1 ? b.getbyte(0) : 0
    ef = b.bytesize >= 2 ? b.getbyte(1) : 0
    header = Kernel.format("# psych_gen load_flags=0x%02x emit_flags=0x%02x\n", lf, ef)
    header + PsychYamlGen.generate_yaml(b)
  end
end
