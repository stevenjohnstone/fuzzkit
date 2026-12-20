# frozen_string_literal: true

# Pluggable display formatter for `jmespath_gen` bytecode inputs in triage/HTML reports.

require_relative "../json_gen/json_gen"
require_relative "../jmespath_data/trusted_expressions"

module InputFormatter
  def self.format(raw_bytes)
    b = raw_bytes.to_s.b
    ei = b.bytesize >= 1 ? b.getbyte(0) : 0
    fl = b.bytesize >= 2 ? b.getbyte(1) : 0
    exprs = JmespathTrustedExpressions::EXPRS
    expr = exprs[ei % exprs.length]
    header = Kernel.format("// jmespath_gen expr[%d]=%s flags=0x%02x\n", ei % exprs.length, expr.inspect, fl)
    header + JsonGen.generate_json(b)
  end
end
