# frozen_string_literal: true

# Pluggable display formatter for `msgpack_gen` bytecode inputs in triage/HTML reports.

require_relative "msgpack_gen"

module InputFormatter
  def self.format(raw_bytes)
    b = raw_bytes.to_s.b
    fl = b.bytesize >= 1 ? b.getbyte(0) : 0
    payload = MsgpackGen.generate_payload(b)
    Kernel.format("# msgpack_gen flags=0x%02x bytes=%d\n%s\n", fl, payload.bytesize, payload.inspect)
  end
end
