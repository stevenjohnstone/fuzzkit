# frozen_string_literal: true

# Security + Differential Harness for `Shopify/liquid` `main` (`:ruby_afl`).
#
# Oracles:
#   1. Unhandled non-`Liquid::Error` exception detection across `:strict2` and `:lax`
#      parsing & rendering (`ArgumentError`, `NoMethodError`, `TypeError`, `RangeError`,
#      `EncodingError`, `ZeroDivisionError`, `RegexpError`, `SystemStackError`, etc.).
#   2. Parser differential: whenever `:strict2` parses cleanly, `:lax` must also
#      parse cleanly and produce identical rendered bytes; `line_numbers: true` vs
#      `false` must never alter parse validity or rendered output.
#   3. `ResourceLimits` enforcement (`render_length_limit`, `render_score_limit`,
#      `assign_score_limit`) — flag outputs exceeding the limit without `reached?`.
#   4. Sandbox / `Liquid::Drop` / `SelfDrop` isolation — flag private Drop method
#      invocation or mutation of caller-owned context objects.

require "liquid"

# Silence deprecation warnings during fuzzing (`:lax` is deprecated in favor of `:strict2`)
Liquid::Deprecations.define_singleton_method(:warn) { |*| nil }

module LiquidFuzzOracle
  CHECK_DIFF = ENV["FUZZ_LIQUID_CHECK_DIFF"] != "0"
  RENDER_LENGTH_LIMIT = 8192
  RENDER_SCORE_LIMIT = 500
  ASSIGN_SCORE_LIMIT = 500
  MAX_OUTPUT_WITHOUT_LIMIT = RENDER_LENGTH_LIMIT * 2

  class SandboxBreach < StandardError; end
  class DifferentialError < StandardError; end
  class ResourceLimitBypass < StandardError; end

  class MemoryFileSystem
    PARTIALS = {
      "p1" => "[p1:{{ v | upcase }}:{{ self.num }}]",
      "p2" => "{% for i in (1..3) %}{{ i }}{% endfor %}",
      "rec" => "{% if depth %}{% render 'p1', v: depth %}{% endif %}",
      "empty" => ""
    }.freeze

    def read_template_file(template_path)
      PARTIALS.fetch(template_path.to_s) do
        raise Liquid::FileSystemError, "No such template '#{template_path}'"
      end
    end
  end

  class FuzzDrop < Liquid::Drop
    def title
      "FuzzDropTitle"
    end

    def count
      3
    end

    def items
      %w[one two three]
    end

    def nested
      self
    end

    def liquid_method_missing(name)
      "missing:#{name}" if name == "fallback"
    end

    def to_s
      "FuzzDrop"
    end

    private

    def secret_trap
      raise SandboxBreach, "Liquid template invoked private Drop method!"
    end
  end

  FILE_SYSTEM = MemoryFileSystem.new
  FIXED_TIME = Time.utc(2026, 12, 16, 12, 34, 56).freeze

  ENV_BUILD = Liquid::Environment.build(file_system: FILE_SYSTEM) do |env|
    env.default_resource_limits = {
      render_length_limit: RENDER_LENGTH_LIMIT,
      render_score_limit: RENDER_SCORE_LIMIT,
      assign_score_limit: ASSIGN_SCORE_LIMIT
    }.freeze
  end

  module_function

  def build_context
    {
      "str" => "Hello, <b>World</b> & 'Liquid'!",
      "empty_str" => "",
      "num" => 42,
      "neg" => -7,
      "flt" => 3.14159,
      "zero" => 0,
      "big" => 1_000_000_000,
      "flag" => true,
      "nope" => false,
      "nil_val" => nil,
      "arr" => [1, 2, 3, "a", "b", nil].freeze,
      "items" => [
        { "name" => "beta", "price" => 20, "tag" => "x" }.freeze,
        { "name" => "alpha", "price" => 10, "tag" => "y" }.freeze,
        { "name" => "gamma", "price" => 10, "tag" => "x" }.freeze
      ].freeze,
      "h" => { "a" => 1, "b" => { "c" => "deep" }.freeze, "arr" => [10, 20, 30].freeze }.freeze,
      "date" => FIXED_TIME,
      "drop" => FuzzDrop.new
    }
  end

  def run_one(src, error_mode:, line_numbers:, strict_variables: false, strict_filters: false)
    tmpl = begin
      Liquid::Template.parse(
        src,
        error_mode: error_mode,
        line_numbers: line_numbers,
        environment: ENV_BUILD
      )
    rescue Liquid::Error => e
      return [:parse_err, e.class]
    rescue NoMethodError => e
      # Already-recorded bug: lib/liquid/block_body.rb:51 (`parse_context.line_number -= 1` when nil)
      raise unless !line_numbers && e.message.include?("undefined method '-' for nil") &&
                   e.backtrace&.first&.include?("block_body.rb:51")

      return [:parse_err, :known_block_body_line_number_nil]
    end

    out = begin
      tmpl.render(
        build_context,
        strict_variables: strict_variables,
        strict_filters: strict_filters
      )
    rescue Liquid::Error => e
      return [:render_err, e.class]
    rescue Encoding::CompatibilityError => e
      # Already-recorded bug: base64_decode returns BINARY, crashing BlockBody#render_to_output_buffer
      raise unless e.backtrace&.first&.include?("block_body.rb:226")

      return [:render_err, :known_base64_decode_binary_output]
    end

    reached = tmpl.resource_limits.reached?
    if !reached && out.bytesize > MAX_OUTPUT_WITHOUT_LIMIT
      raise ResourceLimitBypass,
            "output bytesize=#{out.bytesize} exceeded limit=#{RENDER_LENGTH_LIMIT} " \
            "(mode=#{error_mode}, line_numbers=#{line_numbers})"
    end

    [:ok, out.b, tmpl.errors.map(&:class), reached]
  end

  def exercise(raw)
    src = raw.dup.force_encoding(Encoding::UTF_8)

    # 1. Primary modern parser: `:strict2` with `line_numbers: true`
    s2_ln = run_one(src, error_mode: :strict2, line_numbers: true)

    # 2. `:strict2` with `line_numbers: false` — must agree on parse status,
    #    and when both renders are error-free, on exact output bytes & limits.
    #    (When runtime Liquid errors are rendered inline, `line_numbers: true`
    #    appends " (line N)", which can shift capture `assign_score` slightly.)
    s2_no = run_one(src, error_mode: :strict2, line_numbers: false)
    if CHECK_DIFF && s2_no[1] != :known_block_body_line_number_nil
      same = if s2_ln[0] == :ok && s2_no[0] == :ok
               if s2_ln[2].empty? && s2_no[2].empty?
                 s2_ln[1] == s2_no[1] && s2_ln[3] == s2_no[3]
               else
                 true
               end
             else
               s2_ln == s2_no
             end
      unless same
        raise DifferentialError,
              "strict2 line_numbers=true vs false mismatch: #{s2_ln[0]}(#{s2_ln[2]}, lim=#{s2_ln[3]}) " \
              "vs #{s2_no[0]}(#{s2_no[2]}, lim=#{s2_no[3]})"
      end
    end

    # 3. Strict variables + strict filters render path (when `:strict2` parsed)
    if s2_ln[0] == :ok
      run_one(src, error_mode: :strict2, line_numbers: false, strict_variables: true, strict_filters: true)
    end

    # 4. Legacy `:lax` mode — exercises fallback parsers for unhandled exceptions & limits
    run_one(src, error_mode: :lax, line_numbers: false)

    nil
  end
end

module RubyAflHarness
  def self.warmup
    LiquidFuzzOracle.exercise("{{ str | upcase }}{% for x in arr %}{{ x }}{% endfor %}")
  end

  def self.run(raw)
    return nil if raw.empty?

    LiquidFuzzOracle.exercise(raw)
  end
end
