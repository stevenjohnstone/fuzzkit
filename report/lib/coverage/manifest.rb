# frozen_string_literal: true

require "fileutils"
require "json"

module RubyFuzz
  module Coverage
    # Build manifest emitted alongside a coverage binary (`<binary>.manifest.json`).
    # Decouples coverage replay and llvm-cov rendering from fuzzer shape/target specifics.
    class Manifest
      SCHEMA_VERSION = 1

      attr_reader :data

      def self.path_for(binary_path)
        "#{binary_path}.manifest.json"
      end

      def self.load(path)
        new(JSON.parse(File.read(path, encoding: "UTF-8")))
      end

      def initialize(data)
        @data = data
      end

      def write!(path)
        FileUtils.mkdir_p(File.dirname(path))
        tmp = "#{path}.tmp.#{Process.pid}"
        File.write(tmp, "#{JSON.pretty_generate(@data)}\n")
        File.rename(tmp, path)
        self
      end

      def binary = @data["binary"].to_s
      def coverage_objects = Array(@data["coverage_objects"]).map(&:to_s).reject(&:empty?)
      def coverage_src_root = @data["coverage_src_root"].to_s
      def use_compilation_dir? = !!@data["use_compilation_dir"]
      def coverage_filter_paths = Array(@data["coverage_filter_paths"]).map(&:to_s).reject(&:empty?)
      def coverage_ignore_regex = @data["coverage_ignore_regex"].to_s
      def watch_paths = Array(@data["watch_paths"]).map(&:to_s).reject(&:empty?)
      def replay = @data["replay"] || {}
      def extra_coverage = @data["extra_coverage"]

      def llvm_cov_object_args
        args = [binary]
        coverage_objects.each do |obj|
          args.push("-object", obj) if File.exist?(obj)
        end
        args
      end

      def resolve_extra_cmd(vars)
        ec = extra_coverage
        return nil unless ec.is_a?(Hash) && ec["cmd_template"].is_a?(Array) && !ec["cmd_template"].empty?

        ec["cmd_template"].map do |tok|
          tok.to_s.gsub(/\{([a-z_]+)\}/) { vars.fetch(Regexp.last_match(1), Regexp.last_match(0)).to_s }
        end
      end
    end
  end
end
