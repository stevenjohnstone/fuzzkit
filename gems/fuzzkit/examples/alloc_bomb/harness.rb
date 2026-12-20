# frozen_string_literal: true

# Ruby Allocation-Amplification Oracle (`FuzzKit.fuzz(alloc_oracle: true)` Demo)
#
# Demonstrates finding an exponential "Billion Laughs" memory/allocation bomb
# with ZERO Prism coverage instrumentation on the parser, using `GC.stat`
# allocation-amplification feedback (`allocs / input_bytes` -> `FuzzKit.ijon_max`).
#
#   - Default (`alloc_oracle: true`): AFL++ hill-climbs `GC.stat(:total_allocated_objects)`
#     per input byte and synthesizes a ~32-byte recursive macro bomb in seconds.
#   - Control (`NO_ORACLE=1`): zero guidance, stalls at `corpus_count: 1`.

require "fuzzkit"

# Uninstrumented mini macro expander (format: "a=xx;b=aa;c=bb;").
module MiniMacro
  MAX_INPUT_BYTES = 48
  MAX_DEPTH = 16
  MAX_OUT = 10_000

  module_function

  def expand(src)
    return if src.bytesize > MAX_INPUT_BYTES

    defs = {}
    last = nil
    src.split(";").each do |stmt|
      k, v = stmt.split("=", 2)
      next unless k && v && k.bytesize == 1 && v.bytesize <= 8

      defs[k] = v
      last = k
    end
    return unless last

    out = []
    stack = [[last, 0]]
    while (pair = stack.pop)
      sym, depth = pair
      break if depth > MAX_DEPTH

      body = defs[sym]
      if body
        body.each_char { |ch| stack << [ch, depth + 1] }
      else
        out << sym.dup
      end
      break if out.size > MAX_OUT
    end
    out
  end
end

FuzzKit.fuzz(alloc_oracle: ENV["NO_ORACLE"] != "1", alloc_limit: 5000) do |raw|
  MiniMacro.expand(raw)
end
