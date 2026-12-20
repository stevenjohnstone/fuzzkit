# frozen_string_literal: true

# Pluggable display formatter for `cbor_gen` bytecode inputs in triage/HTML reports.

require_relative "cbor_gen"

module InputFormatter
  def self.format(raw_bytes)
    b = raw_bytes.to_s.b
    fl = b.bytesize >= 1 ? b.getbyte(0) : 0
    payload = CborGen.generate_payload(b)
    Kernel.format("# cbor_gen flags=0x%02x bytes=%d\n%s\n", fl, payload.bytesize, payload.inspect)
  end
end
