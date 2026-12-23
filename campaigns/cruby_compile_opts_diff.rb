#!/usr/bin/env ruby
# frozen_string_literal: true

ENV["FUZZ_DIFF_MODE"] ||= "compile_opts"
load File.expand_path("cruby_diff.rb", __dir__)
