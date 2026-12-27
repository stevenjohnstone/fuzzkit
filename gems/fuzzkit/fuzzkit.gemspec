# frozen_string_literal: true

require_relative "lib/fuzzkit/version"

Gem::Specification.new do |spec|
  spec.name = "fuzzkit"
  spec.version = FuzzKit::VERSION
  spec.authors = ["Steven Johnstone"]
  spec.summary = "Coverage-guided AFL++ fuzzer for Ruby and Ruby C extensions"
  spec.description = "Containerized AFL++ persistent-mode fuzzing and multi-worker campaign DSL with " \
                     "Prism AST edge/CmpLog/IJON instrumentation, BytecodeVM helpers, live monitoring, " \
                     "and automated crash triage for Ruby 3.3+ and 4.x."
  spec.homepage = "https://github.com/stevenjohnstone/fuzzkit"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.3.0"

  spec.metadata = {
    "source_code_uri" => "https://github.com/stevenjohnstone/fuzzkit",
    "bug_tracker_uri" => "https://github.com/stevenjohnstone/fuzzkit/issues",
    "documentation_uri" => "https://github.com/stevenjohnstone/fuzzkit/blob/main/gems/fuzzkit/README.md",
    "rubygems_mfa_required" => "true"
  }

  spec.files = Dir.glob("{lib,ext,exe,templates}/**/*").select { |f| File.file?(f) } + %w[README.md LICENSE.md fuzzkit.gemspec]
  spec.bindir = "exe"
  spec.executables = ["fuzzkit"]
  spec.require_paths = ["lib"]
  spec.extensions = ["ext/fuzzkit/extconf.rb"]
  spec.add_dependency "prism"
  spec.add_dependency "sqlite3", ">= 1.7"
end
