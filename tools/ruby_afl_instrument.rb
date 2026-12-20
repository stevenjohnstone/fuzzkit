#!/usr/bin/env ruby
# frozen_string_literal: true

# Prism-based Ruby AST instrumentor for AFL++ (`go-fuzz`-style shadow tree).
#
# Rewrites a Ruby source file or directory tree into a staged `instrumented_lib/`
# directory with:
#   - Collision-free LTO-style sequential edge IDs (`AflFuzz.e(id)`) at every
#     control-flow entry (methods, blocks, lambdas, if/elsif/else, unless,
#     case/when/in, while/until, rescue, ensure, &&/|| RHS).
#   - Comment-driven IJON directives:
#       # afl:ijon_max(expr)  -> AflFuzz.ijon_max(loc_id, (expr))
#       # afl:ijon_min(expr)  -> AflFuzz.ijon_min(loc_id, (expr))
#       # afl:ijon_set(expr)  -> AflFuzz.ijon_set(loc_id, (expr))
#       # afl:ijon_str(expr)  -> AflFuzz.ijon_str(loc_id, (expr))
#       # afl:no_instrument   -> skip instrumentation for file (top) or next node
#   - Optional `--cmp` comparison instrumentation (`a == b` -> `AflFuzz.cmp_eq(...)`).
#   - Emits `edge_map.json` mapping sequential edge IDs to `file:line:col:kind`.
#
# Usage:
#   tools/ruby_afl_instrument.rb --src DIR_OR_FILE --out OUT_DIR [options]

require "fileutils"
require "json"
require "optparse"
require "prism"

module RubyAflInstrument
  JUMP_NODES = [
    Prism::ReturnNode,
    Prism::NextNode,
    Prism::BreakNode,
    Prism::RedoNode,
    Prism::RetryNode
  ].freeze

  CMP_METHODS = {
    :== => "cmp_eq",
    :!= => "cmp_ne",
    :=== => "cmp_case",
    :start_with? => "cmp_start_with",
    :end_with? => "cmp_end_with",
    :include? => "cmp_include"
  }.freeze

  IJON_COMMENT_RE = /\A#\s*(?:afl|fuzzkit):ijon_(max|min|set|str)\((.+)\)\s*\z/
  NO_INSTRUMENT_RE = /\A#\s*afl:no_instrument\b/

  class EdgeRegistry
    attr_reader :edges, :ijon_sites

    def initialize(start_id: 0)
      @next_id = start_id
      @edges = []
      @next_ijon_id = 1
      @ijon_sites = []
      @dict_tokens = {} # binary_str => min_priority
      @dict_order = []
    end

    def alloc_edge(rel_path:, line:, col:, kind:)
      id = @next_id
      @next_id += 1
      @edges << { "id" => id, "file" => rel_path, "line" => line, "col" => col, "kind" => kind }
      id
    end

    def alloc_ijon(rel_path:, line:, op:, expr:)
      id = @next_ijon_id
      @next_ijon_id += 1
      @ijon_sites << { "id" => id, "file" => rel_path, "line" => line, "op" => op, "expr" => expr }
      id
    end

    def add_dict_token(str, priority: 1)
      return unless str.is_a?(String)

      b = str.b
      len = b.bytesize
      return if len < 2 || len > 32
      return if b.match?(/\A[ \t\r\n]+\z/n)
      return if len > 4 && b.match?(/\A\x00+\z/n)

      if @dict_tokens.key?(b)
        @dict_tokens[b] = priority if priority < @dict_tokens[b]
      else
        @dict_tokens[b] = priority
        @dict_order << b
      end
    end

    def autodict_tokens(max_tokens: 512)
      @dict_order.sort_by.with_index { |tok, idx| [@dict_tokens[tok], idx] }.first(max_tokens)
    end

    def count
      @edges.size
    end
  end

  # Lightweight pure-Ruby regex-to-example synthesizer for AFL++ autodict.
  # Walks Onigmo/Ruby regex syntax (alternations, groups, char classes, escapes,
  # bounded quantifiers) and emits concrete matching examples + static prefixes.
  module RegexSynthesizer
    MAX_DEPTH = 12
    MAX_REPEAT = 8

    module_function

    def examples(pattern, max_examples: 4)
      return [] unless pattern.is_a?(String) && !pattern.empty? && pattern.bytesize <= 256

      # Strip /x free-spacing comments/whitespace conservatively only if not needed;
      # parse raw pattern string.
      out = []
      prefix = static_prefix(pattern)
      out << prefix if prefix && prefix.bytesize >= 2

      parser = Parser.new(pattern, max_examples: max_examples)
      synthesized = parser.parse_alt(0)
      synthesized.each do |s|
        next if s.nil? || s.empty?

        out << s
      end

      out.uniq.first(max_examples + 1)
    rescue StandardError
      []
    end

    def static_prefix(pat)
      s = pat.dup
      s.sub!(/\A(?:\^|\\A)+/, "")
      buf = +""
      i = 0
      n = s.length
      while i < n
        ch = s[i]
        if ch == "\\" && i + 1 < n
          nxt = s[i + 1]
          break if %w[d D w W s S h H b B z Z p P k g 1 2 3 4 5 6 7 8 9].include?(nxt)

          buf << case nxt
                 when "n" then "\n"
                 when "r" then "\r"
                 when "t" then "\t"
                 when "0" then "\0"
                 when "x"
                   if i + 3 < n && s[i + 2, 2].match?(/\A[0-9a-fA-F]{2}\z/)
                     i += 2
                     [s[i, 2].to_i(16)].pack("C")
                   else
                     break
                   end
                 else
                   nxt
                 end
          i += 2
        elsif ".*+?()[]{}|^$".include?(ch)
          break
        else
          # If followed by ? or * or {0, this literal char is optional -> stop before it
          break if i + 1 < n && (s[i + 1] == "?" || s[i + 1] == "*" || s[i + 1, 2] == "{0")

          buf << ch
          i += 1
        end
      end
      buf
    end

    class Parser
      def initialize(pat, max_examples: 4)
        @pat = pat
        @len = pat.length
        @pos = 0
        @max = max_examples
      end

      def parse_alt(depth)
        return [""] if depth > MAX_DEPTH

        branches = [parse_seq(depth)]
        while @pos < @len && @pat[@pos] == "|"
          @pos += 1
          branches << parse_seq(depth)
        end
        out = []
        branches.each do |b|
          b.each do |s|
            out << s
            return out if out.size >= @max
          end
        end
        out.empty? ? [""] : out
      end

      def parse_seq(depth)
        results = [""]
        while @pos < @len
          ch = @pat[@pos]
          break if ch == "|" || ch == ")"

          atom_vals = parse_atom(depth)
          rep = parse_quantifier
          if rep == 0
            next
          elsif rep > 1
            atom_vals = atom_vals.map { |v| v * rep }
          end

          next_results = []
          results.each do |pref|
            atom_vals.each do |av|
              next_results << (pref + av)
              break if next_results.size >= @max
            end
            break if next_results.size >= @max
          end
          results = next_results
        end
        results
      end

      def parse_atom(depth)
        ch = @pat[@pos]
        case ch
        when "("
          @pos += 1
          neg = false
          if @pos < @len && @pat[@pos] == "?"
            @pos += 1
            if @pos < @len
              case @pat[@pos]
              when ":"
                @pos += 1
              when "<"
                @pos += 1
                if @pos < @len && (@pat[@pos] == "=" || @pat[@pos] == "!")
                  neg = (@pat[@pos] == "!")
                  @pos += 1
                else
                  # Named group (?<name>...)
                  gt = @pat.index(">", @pos)
                  @pos = gt ? gt + 1 : @len
                end
              when "="
                @pos += 1
              when "!", "#"
                neg = true
                @pos += 1
              else
                # Inline flags (?i:...) or (?mix)
                while @pos < @len && "imxo-".include?(@pat[@pos])
                  @pos += 1
                end
                if @pos < @len && @pat[@pos] == ":"
                  @pos += 1
                elsif @pos < @len && @pat[@pos] == ")"
                  @pos += 1
                  return [""]
                end
              end
            end
          end
          inner = parse_alt(depth + 1)
          @pos += 1 if @pos < @len && @pat[@pos] == ")"
          neg ? [""] : inner
        when "["
          [parse_char_class]
        when "\\"
          [parse_escape]
        when "."
          @pos += 1
          ["a"]
        when "^", "$"
          @pos += 1
          [""]
        else
          @pos += 1
          [ch]
        end
      end

      def parse_char_class
        @pos += 1 # skip '['
        neg = false
        if @pos < @len && @pat[@pos] == "^"
          neg = true
          @pos += 1
        end
        first_char = nil
        depth = 1
        while @pos < @len && depth > 0
          if @pat[@pos, 2] == "[:" && (close = @pat.index(":]", @pos + 2))
            posix = @pat[@pos + 2...close]
            first_char ||= case posix
                           when "digit", "xdigit" then "0"
                           when "upper" then "A"
                           when "space", "blank" then " "
                           when "punct" then "!"
                           else "a"
                           end
            @pos = close + 2
          elsif @pat[@pos] == "\\" && @pos + 1 < @len
            c = parse_escape
            first_char ||= c unless c.empty?
          elsif @pat[@pos] == "]"
            @pos += 1
            depth -= 1
          elsif @pat[@pos] == "["
            @pos += 1
            depth += 1
          else
            first_char ||= @pat[@pos]
            @pos += 1
          end
        end
        return "a" if neg

        first_char || "a"
      end

      def parse_escape
        @pos += 1 # skip '\'
        return "" if @pos >= @len

        c = @pat[@pos]
        @pos += 1
        case c
        when "A", "z", "Z", "b", "B", "G" then ""
        when "d", "h" then "0"
        when "D", "w", "S", "H" then "a"
        when "W" then "!"
        when "s" then " "
        when "n" then "\n"
        when "r" then "\r"
        when "t" then "\t"
        when "f" then "\f"
        when "v" then "\v"
        when "0" then "\0"
        when "x"
          if @pos + 2 <= @len && @pat[@pos, 2].match?(/\A[0-9a-fA-F]{2}\z/)
            hex = @pat[@pos, 2]
            @pos += 2
            [hex.to_i(16)].pack("C")
          else
            "x"
          end
        when "u"
          if @pos + 4 <= @len && @pat[@pos, 4].match?(/\A[0-9a-fA-F]{4}\z/)
            hex = @pat[@pos, 4]
            @pos += 4
            [hex.to_i(16)].pack("U")
          else
            "u"
          end
        when "p", "P"
          if @pos < @len && @pat[@pos] == "{" && (close = @pat.index("}", @pos + 1))
            @pos = close + 1
          end
          "a"
        when "1", "2", "3", "4", "5", "6", "7", "8", "9"
          ""
        else
          c
        end
      end

      def parse_quantifier
        return 1 if @pos >= @len

        rep = 1
        case @pat[@pos]
        when "?"
          @pos += 1
          rep = 0
        when "*"
          @pos += 1
          rep = 0
        when "+"
          @pos += 1
          rep = 1
        when "{"
          if (m = @pat[@pos..].match(/\A\{(\d+)(?:,(\d*))?\}/))
            @pos += m[0].length
            min_n = m[1].to_i
            rep = min_n.clamp(0, MAX_REPEAT)
          end
        else
          return 1
        end
        # Consume optional lazy/possessive modifier (?, +)
        @pos += 1 if @pos < @len && (@pat[@pos] == "?" || @pat[@pos] == "+")
        rep
      end
    end
  end

  # Extracts static string literals and synthesized regex examples from
  # control-flow predicates (when/in/if/unless/while/until) and comparisons.
  class AutodictCollector < Prism::Visitor
    DICT_CALL_METHODS = %i[
      == != === =~ !~ match match?
      start_with? end_with? include?
      delete_prefix delete_suffix
      key? has_key? fetch []
      index rindex split scan sub gsub
    ].freeze

    def initialize(registry:)
      super()
      @registry = registry
      @in_predicate = 0
    end

    def visit_when_node(node)
      @in_predicate += 1
      node.conditions.each { |c| visit(c) }
      @in_predicate -= 1
      visit(node.statements)
    end

    def visit_in_node(node)
      @in_predicate += 1
      visit(node.pattern)
      @in_predicate -= 1
      visit(node.statements)
    end

    def visit_if_node(node)
      @in_predicate += 1
      visit(node.predicate)
      @in_predicate -= 1
      visit(node.statements)
      visit(node.subsequent)
    end

    def visit_unless_node(node)
      @in_predicate += 1
      visit(node.predicate)
      @in_predicate -= 1
      visit(node.statements)
      visit(node.else_clause)
    end

    def visit_while_node(node)
      @in_predicate += 1
      visit(node.predicate)
      @in_predicate -= 1
      visit(node.statements)
    end

    def visit_until_node(node)
      @in_predicate += 1
      visit(node.predicate)
      @in_predicate -= 1
      visit(node.statements)
    end

    def visit_call_node(node)
      if DICT_CALL_METHODS.include?(node.name)
        harvest_node(node.receiver, priority: 0)
        node.arguments&.arguments&.each { |a| harvest_node(a, priority: 0) }
      end
      super
    end

    def visit_string_node(node)
      if @in_predicate > 0
        @registry.add_dict_token(node.unescaped, priority: 0)
      end
      super
    end

    def visit_regular_expression_node(node)
      prio = @in_predicate > 0 ? 0 : 2
      RegexSynthesizer.examples(node.unescaped).each do |ex|
        @registry.add_dict_token(ex, priority: prio)
      end
      super
    end

    private

    def harvest_node(node, priority:)
      return if node.nil?

      case node
      when Prism::StringNode
        @registry.add_dict_token(node.unescaped, priority: priority)
      when Prism::RegularExpressionNode
        RegexSynthesizer.examples(node.unescaped).each do |ex|
          @registry.add_dict_token(ex, priority: priority)
        end
      when Prism::ArrayNode
        node.elements.each { |el| harvest_node(el, priority: priority) }
      end
    end
  end

  # Represents a byte-range replacement [start_offset, end_offset) -> replacement.
  # Pure insertions have start_offset == end_offset.
  Edit = Struct.new(:start_offset, :end_offset, :text, :order, keyword_init: true)

  class Collector < Prism::Visitor
    attr_reader :edits

    def initialize(source:, rel_path:, registry:, no_inst_lines:, enable_cmp: false)
      super()
      @source = source
      @rel_path = rel_path
      @registry = registry
      @no_inst_lines = no_inst_lines
      @enable_cmp = enable_cmp
      @edits = []
      @order = 0
      @suppressed_depth = 0
    end

    def visit_def_node(node)
      with_suppression_check(node) do
        if node.body && !suppressed?
          if node.equal_loc
            # Endless method: `def foo = expr`
            wrap_expr(node.body, "def_endless")
          else
            instrument_body(node.body, "def")
          end
        end
        super
      end
    end

    def visit_block_node(node)
      with_suppression_check(node) do
        instrument_body(node.body, "block") if node.body && !suppressed?
        super
      end
    end

    def visit_lambda_node(node)
      with_suppression_check(node) do
        instrument_body(node.body, "lambda") if node.body && !suppressed?
        super
      end
    end

    def visit_if_node(node)
      with_suppression_check(node) do
        unless suppressed?
          if node.if_keyword_loc.nil?
            # Ternary: `cond ? then_expr : else_expr`
            wrap_single_stmt(node.statements, "ternary_then") if node.statements
            if node.subsequent.is_a?(Prism::ElseNode) && node.subsequent.statements
              wrap_single_stmt(node.subsequent.statements, "ternary_else")
            end
          elsif modifier_conditional?(node)
            # Modifier: `stmt if cond` -> skip wrapping jumps/complex forms safely;
            # wrap non-jump single expression if not a rescue/assignment modifier.
            if node.statements && single_wrappable_expr?(node.statements)
              wrap_single_stmt(node.statements, "if_mod")
            end
          else
            # Block `if` / `elsif`
            kind = node.if_keyword_loc.slice == "elsif" ? "elsif" : "if"
            instrument_statements(node.statements, kind) if node.statements
            if node.subsequent.is_a?(Prism::ElseNode) && node.subsequent.statements
              instrument_statements(node.subsequent.statements, "else")
            end
          end
        end
        super
      end
    end

    def visit_unless_node(node)
      with_suppression_check(node) do
        unless suppressed?
          if modifier_conditional?(node)
            if node.statements && single_wrappable_expr?(node.statements)
              wrap_single_stmt(node.statements, "unless_mod")
            end
          else
            instrument_statements(node.statements, "unless") if node.statements
            if node.else_clause&.statements
              instrument_statements(node.else_clause.statements, "unless_else")
            end
          end
        end
        super
      end
    end

    def visit_when_node(node)
      with_suppression_check(node) do
        instrument_statements(node.statements, "when") if node.statements && !suppressed?
        super
      end
    end

    def visit_in_node(node)
      with_suppression_check(node) do
        instrument_statements(node.statements, "in") if node.statements && !suppressed?
        super
      end
    end

    def visit_case_node(node)
      with_suppression_check(node) do
        if node.else_clause&.statements && !suppressed?
          instrument_statements(node.else_clause.statements, "case_else")
        end
        super
      end
    end

    def visit_case_match_node(node)
      with_suppression_check(node) do
        if node.else_clause&.statements && !suppressed?
          instrument_statements(node.else_clause.statements, "case_match_else")
        end
        super
      end
    end

    def visit_while_node(node)
      with_suppression_check(node) do
        if !suppressed? && node.closing_loc && node.statements
          instrument_statements(node.statements, "while")
        end
        super
      end
    end

    def visit_until_node(node)
      with_suppression_check(node) do
        if !suppressed? && node.closing_loc && node.statements
          instrument_statements(node.statements, "until")
        end
        super
      end
    end

    def visit_rescue_node(node)
      with_suppression_check(node) do
        instrument_statements(node.statements, "rescue") if node.statements && !suppressed?
        super
      end
    end

    def visit_ensure_node(node)
      with_suppression_check(node) do
        instrument_statements(node.statements, "ensure") if node.statements && !suppressed?
        super
      end
    end

    def visit_and_node(node)
      with_suppression_check(node) do
        if !suppressed? && node.operator_loc.slice == "&&" && wrappable_expr?(node.right)
          wrap_expr(node.right, "and_rhs")
        end
        super
      end
    end

    def visit_or_node(node)
      with_suppression_check(node) do
        if !suppressed? && node.operator_loc.slice == "||" && wrappable_expr?(node.right)
          wrap_expr(node.right, "or_rhs")
        end
        super
      end
    end

    def visit_call_node(node)
      with_suppression_check(node) do
        cmp_helper = @enable_cmp ? CMP_METHODS[node.name] : nil
        if cmp_helper && !suppressed? &&
           node.receiver &&
           !node.safe_navigation? &&
           node.block.nil? &&
           node.arguments&.arguments&.size == 1 &&
           wrappable_expr?(node.receiver) &&
           wrappable_expr?(node.arguments.arguments.first)
          lhs = node.receiver
          rhs = node.arguments.arguments.first
          loc = node.location
          id = @registry.alloc_ijon(
            rel_path: @rel_path,
            line: loc.start_line,
            op: cmp_helper,
            expr: node.name.to_s
          )
          add_insert(lhs.location.start_offset, "AflFuzz.#{cmp_helper}(#{id}, (")
          add_replace(lhs.location.end_offset, rhs.location.start_offset, "), (")
          add_replace(rhs.location.end_offset, loc.end_offset, "))")
        end
        super
      end
    end

    private

    def suppressed?
      @suppressed_depth > 0
    end

    def with_suppression_check(node)
      line = node.location.start_line
      hit = @no_inst_lines[line - 1] || @no_inst_lines[line]
      @suppressed_depth += 1 if hit
      yield
    ensure
      @suppressed_depth -= 1 if hit
    end

    def modifier_conditional?(node)
      node.end_keyword_loc.nil? &&
        node.statements &&
        node.predicate &&
        node.statements.location.start_offset < node.predicate.location.start_offset
    end

    def wrappable_expr?(node)
      return false if node.nil?
      return false if JUMP_NODES.any? { |k| node.is_a?(k) }
      return false if node.is_a?(Prism::RescueModifierNode)
      # Avoid breaking bare `a = 1` or multi-write or heredoc-containing exprs if unsafe
      return false if node.is_a?(Prism::MultiWriteNode)

      true
    end

    def single_wrappable_expr?(stmts)
      stmts.is_a?(Prism::StatementsNode) &&
        stmts.body.size == 1 &&
        wrappable_expr?(stmts.body.first)
    end

    def instrument_body(body, kind)
      case body
      when Prism::StatementsNode
        instrument_statements(body, kind)
      when Prism::BeginNode
        instrument_statements(body.statements, kind) if body.statements
      end
    end

    def instrument_statements(stmts, kind)
      return unless stmts.is_a?(Prism::StatementsNode) && !stmts.body.empty?

      first = stmts.body.first
      loc = first.location
      id = @registry.alloc_edge(
        rel_path: @rel_path,
        line: loc.start_line,
        col: loc.start_column,
        kind: kind
      )
      add_insert(loc.start_offset, "AflFuzz.e(#{id}); ")
    end

    def wrap_single_stmt(stmts, kind)
      return unless stmts.is_a?(Prism::StatementsNode) && stmts.body.size == 1

      wrap_expr(stmts.body.first, kind)
    end

    def wrap_expr(expr, kind)
      loc = expr.location
      id = @registry.alloc_edge(
        rel_path: @rel_path,
        line: loc.start_line,
        col: loc.start_column,
        kind: kind
      )
      add_insert(loc.start_offset, "(AflFuzz.e(#{id}); ")
      add_insert(loc.end_offset, ")")
    end

    def add_insert(offset, text)
      @order += 1
      @edits << Edit.new(start_offset: offset, end_offset: offset, text: text, order: @order)
    end

    def add_replace(start_offset, end_offset, text)
      @order += 1
      @edits << Edit.new(start_offset: start_offset, end_offset: end_offset, text: text, order: @order)
    end
  end

  module_function

  def instrument_source(src, rel_path:, registry:, enable_ijon: true, enable_cmp: false, enable_autodict: true)
    result = Prism.parse(src, filepath: rel_path)
    unless result.success?
      warn "ruby_afl_instrument: skipping #{rel_path} (Prism parse error)"
      return src
    end

    no_inst_lines = {}
    ijon_edits = []
    file_suppressed = false
    first_stmt_line = result.value.statements&.body&.first&.location&.start_line

    result.comments.each do |c|
      text = c.location.slice
      line = c.location.start_line
      if text.match?(NO_INSTRUMENT_RE)
        if first_stmt_line.nil? || line < first_stmt_line
          # File-level opt-out if on line 1..3 before any code (ignoring magic comments)
          file_suppressed = true if line <= 5
        end
        no_inst_lines[line] = true
      elsif enable_ijon && (m = text.match(IJON_COMMENT_RE))
        op = m[1]
        expr = m[2].strip
        loc_id = registry.alloc_ijon(rel_path: rel_path, line: line, op: op, expr: expr)
        # Check if there is non-whitespace code before the comment on the same line
        line_start = src.rindex("\n", c.location.start_offset)
        line_start = line_start ? line_start + 1 : 0
        prefix = src.byteslice(line_start, c.location.start_offset - line_start)
        call_str = "AflFuzz.ijon_#{op}(#{loc_id}, (#{expr}))"
        repl = prefix.strip.empty? ? call_str : "; #{call_str}"
        ijon_edits << Edit.new(
          start_offset: c.location.start_offset,
          end_offset: c.location.end_offset,
          text: repl,
          order: 0
        )
      end
    end

    return src if file_suppressed && ijon_edits.empty?

    edits = ijon_edits.dup
    unless file_suppressed
      collector = Collector.new(
        source: src,
        rel_path: rel_path,
        registry: registry,
        no_inst_lines: no_inst_lines,
        enable_cmp: enable_cmp
      )
      result.value.accept(collector)
      edits.concat(collector.edits)
      if enable_autodict
        result.value.accept(AutodictCollector.new(registry: registry))
      end
    end

    return src if edits.empty?

    # Apply edits from highest offset to lowest. For insertions at the same offset:
    # closing ')' (higher order) must appear BEFORE opening '(' at the same offset,
    # wait: when we apply from end to start, if two edits have the same start_offset:
    # - A closing ')' inserted at offset X has end_offset == X and belongs to an earlier expr.
    # - An opening '(' inserted at offset X has end_offset == X and belongs to a later expr.
    # Sorting by [start_offset DESC, end_offset DESC, order DESC] preserves nesting cleanly!
    out = src.b.dup
    sorted = edits.sort_by { |e| [-e.start_offset, -e.end_offset, -e.order] }
    sorted.each do |e|
      out[e.start_offset...e.end_offset] = e.text.b
    end

    # Re-parse to guarantee syntactic validity; fall back safely on any unexpected edge case.
    check = Prism.parse(out, filepath: rel_path)
    unless check.success?
      errs = check.errors.first(3).map { |er| "#{er.location.start_line}: #{er.message}" }.join("; ")
      raise "Instrumentation broke syntax of #{rel_path}: #{errs}"
    end

    out
  end

  def run_cli(argv)
    opts = {
      srcs: [],
      out: nil,
      edge_map: nil,
      ijon: true,
      cmp: false,
      autodict: true,
      autodict_max: 512,
      includes: [],
      excludes: [],
      start_id: 0,
      quiet: false
    }

    OptionParser.new do |o|
      o.banner = "Usage: ruby_afl_instrument.rb --src PATH --out DIR [options]"
      o.on("--src PATH", "Source file or directory to instrument (repeatable)") { |v| opts[:srcs] << v }
      o.on("--out DIR", "Output instrumented_lib directory") { |v| opts[:out] = v }
      o.on("--edge-map FILE", "Write JSON edge map to FILE") { |v| opts[:edge_map] = v }
      o.on("--[no-]ijon", "Lower # afl:ijon_* comments (default: true)") { |v| opts[:ijon] = v }
      o.on("--[no-]cmp", "Instrument == comparisons (default: false)") { |v| opts[:cmp] = v }
      o.on("--[no-]autodict", "Harvest static strings & regex examples for AFL++ autodict (default: true)") { |v| opts[:autodict] = v }
      o.on("--autodict-max N", Integer, "Maximum autodict tokens (default: 512)") { |v| opts[:autodict_max] = v }
      o.on("--include GLOB", "Only instrument .rb files matching GLOB (repeatable)") { |v| opts[:includes] << v }
      o.on("--exclude GLOB", "Copy without instrumenting .rb files matching GLOB (repeatable)") { |v| opts[:excludes] << v }
      o.on("--start-id N", Integer, "Starting sequential edge ID (default: 0)") { |v| opts[:start_id] = v }
      o.on("-q", "--quiet", "Suppress summary output") { opts[:quiet] = true }
    end.parse!(argv)

    abort "Error: --src and --out are required" if opts[:srcs].empty? || opts[:out].nil?

    FileUtils.mkdir_p(opts[:out])
    registry = EdgeRegistry.new(start_id: opts[:start_id])
    files_instrumented = 0
    files_copied = 0

    glob_match = lambda do |g, rel|
      flags = File::FNM_PATHNAME | File::FNM_EXTGLOB
      return true if File.fnmatch?(g, rel, flags)
      return true if g.end_with?("/**") && File.fnmatch?("#{g}/*", rel, flags)

      false
    end

    should_instrument = lambda do |rel|
      return false unless rel.end_with?(".rb")
      return false if opts[:excludes].any? { |g| glob_match.call(g, rel) }
      return true if opts[:includes].empty?

      opts[:includes].any? { |g| glob_match.call(g, rel) }
    end

    opts[:srcs].each do |src_path|
      abort "Error: --src not found: #{src_path}" unless File.exist?(src_path)

      if File.file?(src_path)
        rel = File.basename(src_path)
        dst = File.join(opts[:out], rel)
        raw = File.binread(src_path)
        if should_instrument.call(rel)
          File.binwrite(dst, instrument_source(raw, rel_path: rel, registry: registry, enable_ijon: opts[:ijon], enable_cmp: opts[:cmp], enable_autodict: opts[:autodict]))
          files_instrumented += 1
        else
          File.binwrite(dst, raw)
          files_copied += 1
        end
      else
        Dir.glob(File.join(src_path, "**", "*"), File::FNM_DOTMATCH).sort.each do |entry|
          next if File.directory?(entry)

          rel = entry.delete_prefix("#{src_path}/")
          dst = File.join(opts[:out], rel)
          FileUtils.mkdir_p(File.dirname(dst))
          raw = File.binread(entry)
          if should_instrument.call(rel)
            File.binwrite(dst, instrument_source(raw, rel_path: rel, registry: registry, enable_ijon: opts[:ijon], enable_cmp: opts[:cmp], enable_autodict: opts[:autodict]))
            files_instrumented += 1
          else
            File.binwrite(dst, raw)
            files_copied += 1
          end
        end
      end
    end

    dict_tokens = opts[:autodict] ? registry.autodict_tokens(max_tokens: opts[:autodict_max]) : []
    dict_hex = dict_tokens.map { |t| t.unpack1("H*") }

    if opts[:edge_map]
      FileUtils.mkdir_p(File.dirname(opts[:edge_map]))
      File.write(opts[:edge_map], JSON.pretty_generate({
        "schema_version" => 1,
        "edge_count" => registry.count,
        "ijon_count" => registry.ijon_sites.size,
        "autodict_count" => dict_hex.size,
        "edges" => registry.edges,
        "ijon_sites" => registry.ijon_sites,
        "autodict_hex" => dict_hex
      }) + "\n")
    end

    unless opts[:quiet]
      puts "ruby_afl_instrument: instrumented #{files_instrumented} .rb file(s) (#{files_copied} copied), #{registry.count} edges, #{registry.ijon_sites.size} IJON site(s), #{dict_hex.size} autodict token(s) -> #{opts[:out]}"
    end
  end
end

RubyAflInstrument.run_cli(ARGV) if $PROGRAM_NAME == __FILE__
