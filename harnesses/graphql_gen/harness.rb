# frozen_string_literal: true

# Bytecode-VM GraphQL Generator Harness for `graphql_hybrid` (`:ruby_afl`).

require "graphql_gen"
require "graphql_raw/harness"

module RubyAflHarness
  class << self
    alias run_raw_graphql run

    def run(raw)
      return nil if raw.bytesize < 2

      run_raw_graphql(GraphqlGen.generate(raw))
    end
  end
end
