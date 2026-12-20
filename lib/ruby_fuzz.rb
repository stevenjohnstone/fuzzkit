# frozen_string_literal: true

# Backwards-compatibility entrypoint for campaign scripts using `require "ruby_fuzz"`
# and `RubyFuzz.campaign(...)`.
require_relative "ruby_fuzzer"

Object.const_set(:RubyFuzz, RubyFuzzer) unless Object.const_defined?(:RubyFuzz, false)
