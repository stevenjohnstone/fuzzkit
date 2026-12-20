# frozen_string_literal: true

# Pluggable display formatter for `graphql_gen` bytecode inputs in triage/HTML reports.

require_relative "graphql_gen"

module InputFormatter
  def self.format(raw_bytes)
    doc = GraphqlGen.generate(raw_bytes)
    Kernel.format("# graphql_gen bytes=%d\n%s\n", doc.bytesize, doc)
  end
end
