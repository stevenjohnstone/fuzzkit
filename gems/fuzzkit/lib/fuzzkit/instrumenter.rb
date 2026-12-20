# frozen_string_literal: true

require "digest"
require "fileutils"
require "prism"
require "set"

module FuzzKit
  # Load-time Prism AST edge instrumenter + autodict extractor.
  # Hooks `require` / `require_relative` to instrument matching Ruby files on load
  # with a SHA-256 disk cache.
  class Instrumenter
    IJON_COMMENT_RE = /\A#\s*(?:afl|fuzzkit):ijon_(max|min|set|str)\((.+)\)\s*\z/

    attr_reader :roots, :edge_count, :ijon_count, :tokens, :instrumented_files

    def initialize(cache_dir: ".fuzzkit/cache", start_edge_id: 1, enable_ijon: true)
      @cache_dir = File.expand_path(cache_dir)
      @roots = []
      @edge_id = start_edge_id
      @edge_count = 0
      @ijon_id = 1
      @ijon_count = 0
      @enable_ijon = enable_ijon
      @tokens = Set.new
      @instrumented_files = []
      @hook_installed = false
    end

    def add_path(path)
      abs = File.expand_path(path.to_s)
      @roots << abs unless @roots.include?(abs)
      install_require_hook!
      abs
    end

    def add_gem(gem_name)
      spec = Gem::Specification.find_by_name(gem_name.to_s)
      spec.full_require_paths.each { |p| add_path(p) if Dir.exist?(p) }
      spec
    end

    def match_file?(abs_path)
      return false if ENV["FUZZKIT_COV_DIR"] && !ENV["FUZZKIT_COV_DIR"].empty?
      return false unless abs_path.end_with?(".rb")

      @roots.any? do |root|
        abs_path == root || abs_path.start_with?("#{root}/")
      end
    end

    def instrument_source(source, filename = "(eval)")
      parsed = Prism.parse(source)
      return source unless parsed.success?

      edits = []
      collect_edits(parsed.value, edits)
      collect_ijon_comments(source, parsed.comments, edits) if @enable_ijon
      return source if edits.empty?

      out = source.b.dup
      edits.sort_by { |start_off, _, _| -start_off }.each do |start_off, end_off, snippet|
        out[start_off...end_off] = snippet.b
      end
      out.force_encoding(source.encoding)
      Prism.parse(out).success? ? out : source
    rescue StandardError => e
      warn "fuzzkit: skipping instrumentation of #{filename}: #{e.class}: #{e.message}"
      source
    end

    def load_instrumented(abs_path)
      return false if $LOADED_FEATURES.include?(abs_path)

      source = File.read(abs_path, encoding: "UTF-8")
      sha = Digest::SHA256.hexdigest("#{abs_path}:#{source}")[0, 16]
      FileUtils.mkdir_p(@cache_dir)
      cached = File.join(@cache_dir, "#{File.basename(abs_path, '.rb')}_#{sha}.rb")

      inst_src = if File.file?(cached)
                   File.read(cached, encoding: "UTF-8")
                 else
                   rewritten = instrument_source(source, abs_path)
                   File.write(cached, rewritten)
                   rewritten
                 end

      $LOADED_FEATURES << abs_path
      @instrumented_files << abs_path
      TOPLEVEL_BINDING.eval(inst_src, abs_path, 1)
      true
    end

    def write_autodict(path)
      return nil if @tokens.empty?

      FileUtils.mkdir_p(File.dirname(path))
      lines = @tokens.to_a.sort.each_with_index.map do |tok, idx|
        escaped = tok.bytes.map { |b| (b >= 32 && b < 127 && b != 34 && b != 92) ? b.chr : format("\\x%02x", b) }.join
        %(tok_#{idx}="#{escaped}")
      end
      File.write(path, "#{lines.join("\n")}\n")
      path
    end

    def resolve_feature(name)
      candidates = name.end_with?(".rb") ? [name] : ["#{name}.rb", name]
      if name.start_with?("/", "./", "../")
        candidates.each do |c|
          abs = File.expand_path(c)
          return abs if File.file?(abs)
        end
        return nil
      end

      $LOAD_PATH.each do |dir|
        candidates.each do |c|
          abs = File.expand_path(c, dir)
          return abs if File.file?(abs)
        end
      end
      nil
    end

    private

    def next_edge_id
      id = @edge_id
      @edge_id += 1
      @edge_count += 1
      id
    end

    def collect_edits(node, edits)
      return unless node

      case node
      when Prism::StringNode
        u = node.unescaped
        @tokens << u if u.bytesize.between?(2, 32) && @tokens.size < 256
      when Prism::IfNode
        inject_statements(node.statements, edits) if node.if_keyword_loc && !node.end_keyword_loc.nil?
      when Prism::UnlessNode
        inject_statements(node.statements, edits) if node.keyword_loc && !node.end_keyword_loc.nil?
      when Prism::ElseNode
        inject_statements(node.statements, edits) if node.else_keyword_loc
      when Prism::WhenNode, Prism::RescueNode, Prism::DefNode, Prism::BlockNode, Prism::LambdaNode, Prism::WhileNode, Prism::UntilNode
        inject_statements(node.body, edits) if node.respond_to?(:body)
        inject_statements(node.statements, edits) if node.respond_to?(:statements)
      end

      node.compact_child_nodes.each { |child| collect_edits(child, edits) }
    end

    def inject_statements(stmts, edits)
      return unless stmts.is_a?(Prism::StatementsNode) && !stmts.body.empty?

      first = stmts.body.first
      return unless first

      id = next_edge_id
      edits << [first.location.start_offset, first.location.start_offset, "::FuzzKit::Native.edge(#{id}); "]
    end

    def install_require_hook!
      return if @hook_installed

      @hook_installed = true
      instrumenter = self
      hook = Module.new do
        define_method(:require) do |name|
          resolved = instrumenter.resolve_feature(name.to_s)
          if resolved && instrumenter.match_file?(resolved)
            return instrumenter.load_instrumented(resolved)
          end

          super(name)
        end

        define_method(:require_relative) do |rel|
          caller_path = caller_locations(1, 1)&.first&.absolute_path
          if caller_path
            base = File.dirname(caller_path)
            cand = rel.to_s.end_with?(".rb") ? File.expand_path(rel.to_s, base) : File.expand_path("#{rel}.rb", base)
            if File.file?(cand)
              return instrumenter.load_instrumented(cand) if instrumenter.match_file?(cand)

              return ::Kernel.require(cand)
            end
          end

          super(rel)
        end
      end
      ::Kernel.prepend(hook)
    end

    def collect_ijon_comments(source, comments, edits)
      raw = source.b
      comments.each do |c|
        m = c.location.slice.match(IJON_COMMENT_RE)
        next unless m

        op = m[1]
        expr = m[2].strip
        id = @ijon_id
        @ijon_id += 1
        @ijon_count += 1

        start_off = c.location.start_offset
        line_start = raw.rindex("\n", start_off)
        line_start = line_start ? line_start + 1 : 0
        prefix = raw.byteslice(line_start, start_off - line_start)
        call_str = "::FuzzKit.ijon_#{op}(#{id}, (#{expr}))"
        repl = prefix.strip.empty? ? call_str : "; #{call_str}"
        edits << [start_off, c.location.end_offset, repl]
      end
    end
  end
end
