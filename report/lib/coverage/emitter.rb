# frozen_string_literal: true

require "digest"
require "fileutils"
require "json"
require "pathname"
require "time"

module RubyFuzz
  module Coverage
    module Emitter
      METRICS = %w[lines functions instantiations regions branches].freeze

      def self.commit_cache(cache_root:, pair_id:, cov_bin:, pair_work:, profdata_src:, summary_json_src:)
        next_state_path = File.join(pair_work, "next_state.json")
        return unless File.file?(next_state_path)

        next_state = JSON.parse(File.read(next_state_path, encoding: "UTF-8"))
        return unless next_state["cacheable"]

        pcache = File.join(cache_root, pair_id)
        FileUtils.mkdir_p(pcache)
        next_state["bin_sha256"] = Digest::SHA256.file(cov_bin).hexdigest

        prof_dst = File.join(pcache, "cached.profdata")
        if File.expand_path(profdata_src) != File.expand_path(prof_dst)
          prof_tmp = "#{prof_dst}.tmp.#{Process.pid}"
          FileUtils.cp(profdata_src, prof_tmp)
          File.rename(prof_tmp, prof_dst)
        end

        sum_dst = File.join(pcache, "summary.json")
        if File.expand_path(summary_json_src) != File.expand_path(sum_dst)
          sum_tmp = "#{sum_dst}.tmp.#{Process.pid}"
          FileUtils.cp(summary_json_src, sum_tmp)
          File.rename(sum_tmp, sum_dst)
        end

        seen_dst = File.join(pcache, "seen.sha256")
        new_digests_path = File.join(pair_work, "new_digests.sha256")
        new_bytes = File.file?(new_digests_path) ? File.binread(new_digests_path) : "".b
        prev_seen_bytes = next_state.delete("prev_seen_bytes").to_i
        if next_state["cache_hit"] && File.file?(seen_dst)
          File.open(seen_dst, File::RDWR | File::BINARY) do |f|
            f.truncate(prev_seen_bytes)
            f.seek(0, IO::SEEK_END)
            f.write(new_bytes) unless new_bytes.empty?
          end
        else
          seen_tmp = "#{seen_dst}.tmp.#{Process.pid}"
          File.binwrite(seen_tmp, new_bytes)
          File.rename(seen_tmp, seen_dst)
        end
        next_state.delete("cache_hit")
        next_state.delete("cacheable")

        state_dst = File.join(pcache, "state.json")
        state_tmp = "#{state_dst}.tmp.#{Process.pid}"
        File.write(state_tmp, "#{JSON.pretty_generate(next_state)}\n")
        File.rename(state_tmp, state_dst)
      end

      def self.format_js_payload(payload)
        json_js = JSON.generate(payload).gsub("<", "\\u003c").gsub(">", "\\u003e").gsub("\u2028", "\\u2028").gsub("\u2029", "\\u2029")
        <<~JS
          if (typeof window !== "undefined" && typeof window.__RUBY_FUZZER_ON_COVERAGE__ === "function") {
            window.__RUBY_FUZZER_ON_COVERAGE__(#{json_js});
          } else if (typeof window !== "undefined") {
            window.__RUBY_FUZZER_PENDING_COVERAGE__ = #{json_js};
          }
        JS
      end

      def self.restore_live_js(final_coverage_dir)
        json_path = File.join(final_coverage_dir, "coverage.json")
        js_path = File.join(final_coverage_dir, "coverage.js")
        if File.file?(json_path)
          begin
            doc = JSON.parse(File.read(json_path, encoding: "UTF-8"))
            doc["status"] ||= "complete"
            tmp = "#{js_path}.tmp.#{Process.pid}"
            File.write(tmp, format_js_payload(doc))
            File.rename(tmp, js_path)
          rescue SystemCallError, IOError, JSON::ParserError
            nil
          end
        else
          FileUtils.rm_f(js_path)
          Dir.glob(File.join(final_coverage_dir, ".coverage.js.tmp.*")).each { |f| FileUtils.rm_f(f) }
        end
      end

      def self.extract_summary(summary_hash)
        return {} unless summary_hash

        out = {}
        METRICS.each do |m|
          next unless summary_hash[m]

          out[m] = {
            "count" => summary_hash[m]["count"].to_i,
            "covered" => summary_hash[m]["covered"].to_i,
            "percent" => summary_hash[m]["percent"].to_f.round(2)
          }
        end
        out
      end

      def self.emit(work_dir:, pairs_meta_path:, coverage_dir:, out_json_path:, repo_root:, report_dir:, final_coverage_dir:, mode: "complete", stage: nil)
        report_abs = File.expand_path(report_dir, repo_root)
        final_cov_abs = File.expand_path(final_coverage_dir, repo_root)
        cov_rel_prefix = begin
          Pathname.new(final_cov_abs).relative_path_from(Pathname.new(report_abs)).to_s
        rescue ArgumentError
          "coverage"
        end
        cov_rel_prefix = "." if cov_rel_prefix.empty?
        meta_doc = JSON.parse(File.read(pairs_meta_path, encoding: "UTF-8"))
        pairs_meta = meta_doc.fetch("pairs")
        worker_pairs = meta_doc.fetch("worker_pairs", {})

        prev_pairs_by_id = {}
        if mode == "running"
          prev_json_path = File.join(final_cov_abs, "coverage.json")
          if File.file?(prev_json_path)
            prev_doc = begin
              JSON.parse(File.read(prev_json_path, encoding: "UTF-8"))
            rescue SystemCallError, IOError, JSON::ParserError
              nil
            end
            if prev_doc.is_a?(Hash) && prev_doc["pairs"].is_a?(Array)
              prev_doc["pairs"].each { |pp| prev_pairs_by_id[pp["id"].to_s] = pp if pp.is_a?(Hash) && pp["id"] }
            end
          end
        end

        pairs_out = pairs_meta.map do |p|
          pid = p["id"].to_s
          sum_path = File.join(work_dir, "pairs", pid, "summary.json")
          prof_path = File.join(coverage_dir, "pairs", pid, "coverage.profdata")
          reused_prev_marker = File.join(work_dir, "pairs", pid, "reused_prev_html")
          has_cov = File.exist?(sum_path) && File.exist?(prof_path)

          if has_cov
            raw = JSON.parse(File.read(sum_path, encoding: "UTF-8")).dig("data", 0) || {}
            totals = extract_summary(raw["totals"])
            src_prefix = File.expand_path(p["source_path"].to_s).sub(%r{/\z}, "") + "/"
            files = (raw["files"] || []).filter_map do |f|
              raw_fname = f["filename"].to_s
              fname = raw_fname.delete_prefix(src_prefix).sub(%r{\A\./}, "")
              fsum = extract_summary(f["summary"])
              next if fsum.dig("lines", "count").to_i.zero? && fsum.dig("functions", "count").to_i.zero?

              html_sub = raw_fname.sub(%r{\A\./}, "").sub(%r{\A/}, "")
              {
                "filename" => fname,
                "report_rel_path" => "#{cov_rel_prefix}/pairs/#{pid}/report/coverage/#{html_sub}.html",
                "summary" => fsum
              }
            end.sort_by { |f| f["filename"] }

            html_ready = if mode == "complete"
                           File.file?(File.join(coverage_dir, "pairs", pid, "report", "index.html"))
                         else
                           File.file?(reused_prev_marker) && File.file?(File.join(final_cov_abs, "pairs", pid, "report", "index.html"))
                         end

            ruby_cov_json_path = File.join(coverage_dir, "pairs", pid, "report", "ruby_coverage.json")
            ruby_cov = nil
            if File.file?(ruby_cov_json_path)
              begin
                rc = JSON.parse(File.read(ruby_cov_json_path))
                if rc.is_a?(Hash) && rc["files"].is_a?(Array)
                  ruby_cov = {
                    "report_rel_path" => "#{cov_rel_prefix}/pairs/#{pid}/report/ruby_coverage.html",
                    "replayed_inputs" => rc["replayed_inputs"].to_i,
                    "totals" => rc["totals"] || {},
                    "files" => rc["files"]
                  }
                end
              rescue SystemCallError, IOError, JSON::ParserError
                ruby_cov = nil
              end
            end

            {
              "id" => pid,
              "label" => p["label"],
              "source" => p["source"],
              "source_commit" => p["commit"],
              "source_ref" => p["requested_ref"],
              "target" => p["target"],
              "target_label" => p["target_label"],
              "cflags" => p["cflags"],
              "input_count" => p["input_count"],
              "queue_count" => p["queue_count"],
              "crash_count" => p["crash_count"],
              "fuzzers" => p["fuzzers"],
              "workers" => p["workers"],
              "generators" => p["generators"],
              "has_coverage" => true,
              "html_ready" => html_ready,
              "report_rel_path" => "#{cov_rel_prefix}/pairs/#{pid}/report/index.html",
              "lcov_rel_path" => "#{cov_rel_prefix}/pairs/#{pid}/lcov.info",
              "summary_rel_path" => "#{cov_rel_prefix}/pairs/#{pid}/summary.txt",
              "file_report_prefix" => "#{cov_rel_prefix}/pairs/#{pid}/report/coverage/",
              "totals" => totals,
              "files" => files,
              "ruby_coverage" => ruby_cov
            }.compact
          elsif mode == "running" && (prev_p = prev_pairs_by_id[pid]) && prev_p["has_coverage"]
            prev_html = File.file?(File.join(final_cov_abs, "pairs", pid, "report", "index.html"))
            prev_p.merge("updating" => true, "html_ready" => prev_html)
          else
            {
              "id" => pid,
              "label" => p["label"],
              "source" => p["source"],
              "source_commit" => p["commit"],
              "source_ref" => p["requested_ref"],
              "target" => p["target"],
              "target_label" => p["target_label"],
              "cflags" => p["cflags"],
              "input_count" => p["input_count"],
              "queue_count" => p["queue_count"],
              "crash_count" => p["crash_count"],
              "fuzzers" => p["fuzzers"],
              "workers" => p["workers"],
              "generators" => p["generators"],
              "has_coverage" => false,
              "html_ready" => false,
              "report_rel_path" => nil,
              "lcov_rel_path" => nil,
              "summary_rel_path" => nil,
              "file_report_prefix" => nil,
              "totals" => {},
              "files" => []
            }.compact
          end
        end

        primary_pair = pairs_out.find { |p| p["has_coverage"] } || pairs_out.first
        if mode == "complete" && !pairs_out.any? { |p| p["has_coverage"] }
          abort "Error: no coverage profile data was produced for any (source, target) pair."
        end

        payload = {
          "generated_at" => Time.now.utc.iso8601(3),
          "sequence" => Process.clock_gettime(Process::CLOCK_REALTIME, :millisecond),
          "status" => mode,
          "stage" => (mode == "running" ? stage : nil),
          "primary_pair_id" => primary_pair && primary_pair["id"],
          "totals" => primary_pair ? (primary_pair["totals"] || {}) : {},
          "pairs" => pairs_out,
          "worker_pairs" => worker_pairs
        }.compact

        js_body = format_js_payload(payload)
        if mode == "running"
          FileUtils.mkdir_p(final_cov_abs)
          live_js_dst = File.join(final_cov_abs, "coverage.js")
          live_js_tmp = File.join(final_cov_abs, ".coverage.js.tmp.#{Process.pid}")
          File.write(live_js_tmp, js_body)
          File.rename(live_js_tmp, live_js_dst)
        else
          File.write(out_json_path, JSON.pretty_generate(payload))
          File.write(File.join(coverage_dir, "coverage.js"), js_body)
        end
      end
    end
  end
end
