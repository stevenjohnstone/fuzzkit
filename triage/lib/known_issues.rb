# frozen_string_literal: true

require "yaml"

module FuzzKnownIssues
  DEFAULT_PATH = File.expand_path("../known_issues.yml", __dir__)

  module_function

  def default_path
    env_path = ENV["FUZZ_KNOWN_ISSUES"].to_s.strip
    return nil if env_path.casecmp("none").zero? || env_path == "0"
    return env_path unless env_path.empty?

    DEFAULT_PATH
  end

  def load(path = default_path)
    return [] if path.nil? || path.to_s.empty? || !File.file?(path)

    raw = YAML.safe_load_file(path, permitted_classes: [], aliases: false)
    return [] unless raw.is_a?(Array)

    raw.filter_map do |entry|
      next unless entry.is_a?(Hash) && !entry["id"].to_s.strip.empty? && entry["match"].is_a?(Hash)

      entry
    end
  rescue Psych::SyntaxError, SystemCallError => e
    warn "[known_issues] failed to load #{path}: #{e.message}"
    []
  end

  def match_bucket(bucket, group: nil, rules: load)
    return nil unless bucket.is_a?(Hash) && rules.is_a?(Array) && !rules.empty?

    rules.each do |rule|
      next unless rule_matches?(rule["match"], bucket, group: group)

      out = {
        "id" => rule["id"].to_s,
        "title" => rule["title"].to_s,
        "kind" => (rule["kind"] || "known").to_s
      }
      out["url"] = rule["url"].to_s unless rule["url"].to_s.strip.empty?
      return out
    end
    nil
  end

  def rule_matches?(cond, bucket, group: nil)
    return false unless cond.is_a?(Hash) && !cond.empty?

    if cond.key?("group")
      return false unless value_matches?(cond["group"], group.to_s)
    end
    if cond.key?("reason")
      return false unless value_matches?(cond["reason"], bucket["reason"].to_s)
    end
    if cond.key?("verify_profile")
      return false unless value_matches?(cond["verify_profile"], bucket["verify_profile"].to_s)
    end
    if cond.key?("iseq_status")
      iseq = bucket.dig("digest", "iseq_status").to_s
      return false unless value_matches?(cond["iseq_status"], iseq)
    end
    if cond["invariant"].is_a?(Hash)
      inv = bucket.dig("symptom", "invariant")
      return false unless inv.is_a?(Hash)

      fields = inv["fields"].is_a?(Hash) ? inv["fields"] : {}
      cond["invariant"].each do |k, expected|
        actual = (k.to_s == "namespace" ? inv["namespace"] : fields[k.to_s]).to_s
        return false unless value_matches?(expected, actual)
      end
    end
    if cond["headline_regex"]
      headline = bucket.dig("symptom", "headline").to_s
      return false unless Regexp.new(cond["headline_regex"].to_s).match?(headline)
    end
    if cond["preamble_regex"]
      re = Regexp.new(cond["preamble_regex"].to_s)
      lines = Array(bucket.dig("symptom", "preamble_lines")).map(&:to_s)
      return false unless lines.any? { |l| re.match?(l) }
    end
    if cond["frame_regex"]
      re = Regexp.new(cond["frame_regex"].to_s)
      frames = Array(bucket["frames"])
      matched = frames.any? { |f| f.is_a?(Hash) && (re.match?(f["func"].to_s) || re.match?(f["file"].to_s)) }
      return false unless matched
    end
    if cond["source_regex"]
      src = bucket.dig("input", "source_preview").to_s
      return false unless Regexp.new(cond["source_regex"].to_s).match?(src)
    end

    true
  end

  def value_matches?(expected, actual)
    case expected
    when Array then expected.map(&:to_s).include?(actual.to_s)
    else expected.to_s == actual.to_s
    end
  end
end
