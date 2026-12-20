# frozen_string_literal: true

require_relative "test_helpers"
RubyFuzzerTest.sanitize_env!

Minitest::Test.include(RubyFuzzerTest::Helpers) unless Minitest::Test < RubyFuzzerTest::Helpers

unless defined?(RubyFuzzerTest::RUNNER_ACTIVE) && RubyFuzzerTest::RUNNER_ACTIVE
  require "minitest/autorun"
end
