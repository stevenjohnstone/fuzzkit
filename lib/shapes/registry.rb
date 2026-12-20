# frozen_string_literal: true

module RubyFuzz
  # Central registry of fuzzer shape descriptors.
  # Unifies shape-to-profile resolution, data-profile classification, and
  # direct verify-script dispatch so triage/, coverage, and DSL layers do not
  # duplicate hardcoded shape/profile lists.
  #
  # Language-runtime shapes (CRuby/mruby internals) are registered separately
  # in `lib/shapes/runtimes.rb`.
  module Shapes
    Descriptor = Struct.new(
      :name,
      :profiles,
      :data_profile,
      :direct_verify,
      :profile_resolver,
      keyword_init: true
    ) do
      def data_profile? = !!data_profile
      def direct_verify? = !!direct_verify

      def resolve_profile(fspec:, executable:, crash_output:)
        return nil unless profile_resolver

        profile_resolver.call(fspec: fspec, executable: executable, crash_output: crash_output)
      end
    end

    @descriptors = {}
    @by_profile = {}

    class << self
      def register(name, profiles:, data_profile: false, direct_verify: false, &profile_resolver)
        key = name.to_s
        desc = Descriptor.new(
          name: key,
          profiles: Array(profiles).map(&:to_s).freeze,
          data_profile: data_profile,
          direct_verify: direct_verify,
          profile_resolver: profile_resolver
        )
        @descriptors[key] = desc
        desc.profiles.each { |p| @by_profile[p] = desc }
        desc
      end

      def [](shape_name)
        @descriptors[shape_name.to_s]
      end

      def for_profile(profile_name)
        @by_profile[profile_name.to_s]
      end

      def all
        @descriptors.values
      end

      def data_profile?(profile_name)
        desc = for_profile(profile_name)
        !!(desc && desc.data_profile?)
      end

      def direct_verify_profile?(profile_name)
        desc = for_profile(profile_name)
        !!(desc && desc.direct_verify?)
      end

      def resolve_data_shape_profile(fspec:, executable:, crash_output:)
        @descriptors.each_value do |desc|
          next unless desc.data_profile?

          prof = desc.resolve_profile(fspec: fspec, executable: executable, crash_output: crash_output)
          return prof if prof
        end
        nil
      end
    end

    # Generic embedded-CRuby + AFL++ shape for Ruby gems and C extensions.
    register("ruby_afl", profiles: %w[ruby_afl], data_profile: true, direct_verify: true) do |fspec:, executable:, crash_output:|
      _ = executable
      if (fspec && fspec["shape"].to_s == "ruby_afl") ||
         crash_output.include?("INVARIANT[ruby_afl]")
        "ruby_afl"
      end
    end
  end
end

require_relative "runtimes"
