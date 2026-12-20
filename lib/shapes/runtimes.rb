# frozen_string_literal: true

require_relative "registry"

# Built-in shapes for fuzzing CRuby and mruby language-runtime internals
# (compiler, bytecode pipeline, and VM execution).
module RubyFuzz
  module Shapes
    register("cruby_compile", profiles: %w[cruby_compile], direct_verify: true)
    register("cruby_pipeline", profiles: %w[cruby_pipeline], direct_verify: true)
    register("cruby_exec", profiles: %w[cruby_exec], direct_verify: true)
    register("mruby_exec", profiles: %w[mruby_exec], direct_verify: true)
  end
end
