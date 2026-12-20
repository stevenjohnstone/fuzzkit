# frozen_string_literal: true

# Syntax-aware Ruby AST reducer used as a fast Phase-0 pass before byte-level
# `halfempty` minimization.
#
# Combines two classic program-reduction techniques using Ruby's built-in Prism
# parser so candidate probes stay syntactically valid instead of dying early in
# SyntaxError:
#
#   1. Hierarchical Delta Debugging (HDD) — top-down delta debugging over
#      sibling AST node lists (statements, call arguments, array/hash elements):
#        Ghassan Misherghi and Zhendong Su, "HDD: Hierarchical Delta Debugging",
#        ICSE 2006 (https://doi.org/10.1145/1134285.1134307).
#
#   2. Perses-style syntax-guided child promotion & minimal-atom replacement —
#      replacing compound AST nodes with smaller child subtrees or minimal
#      type-appropriate literals while preserving parse validity:
#        Chengnian Sun, Yuanbo Li, Qirun Zhang, Tianxiao Gu, and Zhendong Su,
#        "Perses: Syntax-Guided Program Reduction",
#        ICSE 2018 (https://doi.org/10.1145/3180155.3180236).

require "set"

begin
  require "prism"
rescue LoadError
  # Prism stdlib unavailable on older Rubies; reducer degrades to a no-op.
end

module FuzzTriage
  module AstReducer
    DEFAULT_MAX_TIME_SEC = 15.0
    DEFAULT_MAX_PROBES = 80
    MAX_ROUNDS = 4

    module_function

    def available?
      defined?(::Prism) && ::Prism.respond_to?(:parse)
    end

    def valid_ruby?(src)
      return false unless available?

      ::Prism.parse(src).success?
    rescue StandardError
      false
    end

    # Preflight parse check isolated in a forked child so a crash inside
    # libprism itself can never bring down the parent triage process.
    def safe_valid_ruby?(src)
      return false unless available?
      return valid_ruby?(src) unless Process.respond_to?(:fork)

      pid = Process.fork do
        ok = begin
          ::Prism.parse(src).success?
        rescue StandardError
          false
        end
        exit!(ok ? 0 : 1)
      end
      _, status = Process.waitpid2(pid)
      status&.success? || false
    rescue StandardError
      false
    end

    def collect_nodes_bfs(root)
      return [] unless root

      out = []
      queue = [root]
      while (node = queue.shift)
        out << node
        node.compact_child_nodes.each { |child| queue << child }
      end
      out
    end

    def span_of(node)
      loc = node.location
      [loc.start_offset, loc.end_offset]
    end

    def replace_span(src, start_off, end_off, repl)
      return nil if start_off < 0 || end_off > src.bytesize || start_off > end_off

      head = src.byteslice(0, start_off) || "".b
      tail = src.byteslice(end_off..) || "".b
      "#{head}#{repl.b}#{tail}".b
    end

    # Deletes a list of non-overlapping [start_off, end_off] spans from src.
    def delete_spans(src, spans)
      sorted = spans.sort_by(&:first)
      out = +"".b
      cursor = 0
      sorted.each do |s, e|
        return nil if s < cursor || e > src.bytesize

        out << src.byteslice(cursor, s - cursor)
        cursor = e
      end
      out << (src.byteslice(cursor..) || "".b)
      out
    end

    # Expands an element span inside a comma-separated list (args/array/hash) to
    # consume its adjacent comma so deletion yields valid syntax.
    def comma_element_span(src, siblings, idx)
      s, e = span_of(siblings[idx])
      if idx + 1 < siblings.size
        next_s = siblings[idx + 1].location.start_offset
        return [s, next_s] if next_s >= e && src.byteslice(e, next_s - e)&.include?(",")
      elsif idx > 0
        prev_e = siblings[idx - 1].location.end_offset
        return [prev_e, e] if prev_e <= s && src.byteslice(prev_e, s - prev_e)&.include?(",")
      end
      [s, e]
    end

    # Expands a statement span inside a StatementsNode to consume trailing
    # separator (`;` or `\n`) when present.
    def statement_delete_span(src, node)
      s, e = span_of(node)
      while e < src.bytesize
        b = src.getbyte(e)
        if b == 59 || b == 10 || b == 13 || b == 32 || b == 9 # ; \n \r space tab
          e += 1
          break if b == 59 || b == 10
        else
          break
        end
      end
      [s, e]
    end

    def promotion_candidates(node)
      children = node.compact_child_nodes
      return [] if children.empty?

      case node
      when ::Prism::BeginNode
        [node.statements, node.rescue_clause&.statements, node.ensure_clause&.statements, node.else_clause&.statements].compact
      when ::Prism::IfNode, ::Prism::UnlessNode
        [node.statements, node.subsequent, node.predicate].compact
      when ::Prism::WhileNode, ::Prism::UntilNode
        [node.statements, node.predicate].compact
      when ::Prism::DefNode, ::Prism::ClassNode, ::Prism::ModuleNode, ::Prism::SingletonClassNode, ::Prism::LambdaNode
        [node.body].compact
      when ::Prism::ParenthesesNode
        [node.body].compact
      when ::Prism::LocalVariableWriteNode, ::Prism::InstanceVariableWriteNode,
           ::Prism::ClassVariableWriteNode, ::Prism::GlobalVariableWriteNode,
           ::Prism::ConstantWriteNode
        [node.value].compact
      when ::Prism::AndNode, ::Prism::OrNode
        [node.left, node.right].compact
      when ::Prism::CallNode
        cands = []
        cands << node.receiver if node.receiver
        cands.concat(node.arguments.arguments) if node.arguments
        cands << node.block.body if node.block.is_a?(::Prism::BlockNode) && node.block.body
        cands
      else
        []
      end
    end

    def atom_replacements(node)
      case node
      when ::Prism::StringNode, ::Prism::InterpolatedStringNode
        %w["1" ""]
      when ::Prism::IntegerNode
        %w[0 1]
      when ::Prism::FloatNode
        %w[0.0 1]
      when ::Prism::ArrayNode
        %w[[] 0]
      when ::Prism::HashNode
        %w[{} 0]
      when ::Prism::CallNode, ::Prism::BeginNode, ::Prism::IfNode, ::Prism::UnlessNode,
           ::Prism::CaseNode, ::Prism::LambdaNode, ::Prism::ParenthesesNode, ::Prism::RangeNode
        %w[0 nil]
      else
        []
      end
    end

    # Extracts the AST focus node index from a libprismmutator-tagged crash filename
    # (e.g. `id:000016,sig:06,...,pm_a4_n86_i11` => 11). Returns nil if absent.
    def parse_focus_node_idx(name_or_path)
      return nil unless name_or_path

      m = File.basename(name_or_path.to_s).match(/\bpm_a\d+_n\d+_i(\d+)\b/)
      m ? m[1].to_i : nil
    end

    # Pre-order DFS collecting all AST nodes together with their parent map
    # (mirrors libprismmutator's pre-order AST traversal).
    def collect_nodes_dfs(root)
      return [[], {}] unless root

      nodes = []
      parents = {}
      stack = [[root, nil]]
      while (pair = stack.pop)
        node, parent = pair
        nodes << node
        parents[node] = parent
        children = node.compact_child_nodes
        (children.length - 1).downto(0) { |i| stack << [children[i], node] }
      end
      [nodes, parents]
    end

    # Pass 0 (Focus-Guided Spine Hoist):
    # When the crash filename carries `pm_a*_n*_i<idx>`, try hoisting the focus
    # node's subtree, its enclosing statement, its top-level statement, or the
    # prefix of top-level statements up to it in at most 4 probes before falling
    # back to blind HDD + Perses.
    def reduce_focus_spine(cur, focus_node_idx, budget_left, try_candidate)
      return cur unless focus_node_idx && focus_node_idx >= 0 && budget_left.call

      parsed = ::Prism.parse(cur)
      return cur unless parsed.success?

      root = parsed.value
      nodes, parents = collect_nodes_dfs(root)
      # Map focus index into collected nodes (clamped if replaceable-node filtering shifted it)
      target = nodes[focus_node_idx]
      return cur unless target

      # Build ancestor chain from target up to ProgramNode
      spine = []
      n = target
      while n
        spine << n
        n = parents[n]
      end

      top_stmts = root.is_a?(::Prism::ProgramNode) ? root.statements&.body : nil
      top_stmt = top_stmts ? spine.find { |anc| top_stmts.include?(anc) } : nil
      inner_stmt = spine.find { |anc| parents[anc].is_a?(::Prism::StatementsNode) && anc != top_stmt }

      candidates = []
      # 1. Tightest: focus node itself
      s, e = span_of(target)
      candidates << cur.byteslice(s, e - s) if e > s
      # 2. Enclosing inner statement (e.g. statement inside method/block/rescue)
      if inner_stmt
        s, e = span_of(inner_stmt)
        candidates << cur.byteslice(s, e - s) if e > s
      end
      # 3. Enclosing top-level statement (e.g. single method/class/expression)
      if top_stmt
        s, e = span_of(top_stmt)
        candidates << cur.byteslice(s, e - s) if e > s
      end
      # 4. Prefix of top-level statements up to & including top_stmt (preserves setup!)
      if top_stmt && top_stmts && top_stmts.size >= 2
        t_idx = top_stmts.index(top_stmt)
        if t_idx && t_idx + 1 < top_stmts.size
          _, te = span_of(top_stmt)
          candidates << cur.byteslice(0, te) if te > 0 && te < cur.bytesize
        end
      end

      candidates.each do |cand|
        break unless budget_left.call
        if try_candidate.call(cand)
          cur = cand
          break
        end
      end

      cur
    end

    # Reduces Ruby source `body` while `&predicate` returns truthy.
    # Returns the smallest verified Ruby source string (binary encoding).
    # Pass `focus_node_idx:` (e.g. from `parse_focus_node_idx(crash_path)`) to
    # enable Pass-0 focus-guided spine hoisting before HDD + Perses.
    def reduce_source(body, max_time_sec: DEFAULT_MAX_TIME_SEC, max_probes: DEFAULT_MAX_PROBES, focus_node_idx: nil, &predicate)
      cur = body.b
      return cur unless available? && !cur.empty? && valid_ruby?(cur)

      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + max_time_sec
      probes = 0
      tested = Set.new([cur])

      budget_left = lambda do
        probes < max_probes && Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
      end

      try_candidate = lambda do |cand|
        return false unless cand && cand.bytesize < cur.bytesize
        return false unless budget_left.call
        return false unless tested.add?(cand)
        return false unless valid_ruby?(cand)

        probes += 1
        if predicate.call(cand)
          cur = cand
          true
        else
          false
        end
      end

      # Pass 0 (Focus-Guided): hoist focus node / enclosing statement / setup prefix.
      cur = reduce_focus_spine(cur, focus_node_idx, budget_left, try_candidate) if focus_node_idx

      MAX_ROUNDS.times do
        break unless budget_left.call

        before_size = cur.bytesize

        # Pass 1 (HDD): ddmin over sibling statements in StatementsNode bodies.
        cur = reduce_statement_lists(cur, budget_left, try_candidate)

        # Pass 2 (HDD): prune individual elements from Arguments/Array/Hash lists.
        cur = reduce_comma_lists(cur, budget_left, try_candidate)

        # Pass 3 (Perses): child promotion / wrapper unwrapping.
        cur = reduce_child_promotions(cur, budget_left, try_candidate)

        # Pass 4 (Perses): minimal-atom replacement for remaining expressions.
        cur = reduce_to_atoms(cur, budget_left, try_candidate)

        break if cur.bytesize >= before_size
      end

      cur
    end

    def reduce_statement_lists(cur, budget_left, try_candidate)
      loop do
        break unless budget_left.call

        parsed = ::Prism.parse(cur)
        break unless parsed.success?

        stmt_lists = collect_nodes_bfs(parsed.value).select do |n|
          n.is_a?(::Prism::StatementsNode) && n.body.size >= 2
        end
        changed = false

        stmt_lists.each do |list_node|
          break unless budget_left.call

          stmts = list_node.body
          # Try ddmin chunks of size n/2 down to 1.
          granularity = 2
          while granularity <= stmts.size && budget_left.call
            chunk_size = (stmts.size.to_f / granularity).ceil
            idx = 0
            while idx < stmts.size && budget_left.call
              slice = stmts[idx, chunk_size]
              if slice && slice.size < stmts.size
                spans = slice.map { |st| statement_delete_span(cur, st) }
                cand = delete_spans(cur, spans)
                if try_candidate.call(cand)
                  cur = cand
                  changed = true
                  break
                end
              end
              idx += chunk_size
            end
            break if changed

            granularity *= 2
          end
          break if changed
        end
        break unless changed
      end
      cur
    end

    def reduce_comma_lists(cur, budget_left, try_candidate)
      loop do
        break unless budget_left.call

        parsed = ::Prism.parse(cur)
        break unless parsed.success?

        lists = collect_nodes_bfs(parsed.value).filter_map do |n|
          case n
          when ::Prism::ArgumentsNode then n.arguments if n.arguments.size >= 2
          when ::Prism::ArrayNode then n.elements if n.elements.size >= 2
          when ::Prism::HashNode then n.elements if n.elements.size >= 2
          end
        end

        changed = false
        lists.each do |siblings|
          break unless budget_left.call

          siblings.each_index do |i|
            break unless budget_left.call

            s, e = comma_element_span(cur, siblings, i)
            cand = replace_span(cur, s, e, "")
            if try_candidate.call(cand)
              cur = cand
              changed = true
              break
            end
          end
          break if changed
        end
        break unless changed
      end
      cur
    end

    def reduce_child_promotions(cur, budget_left, try_candidate)
      loop do
        break unless budget_left.call

        parsed = ::Prism.parse(cur)
        break unless parsed.success?

        nodes = collect_nodes_bfs(parsed.value)
        changed = false
        nodes.each do |node|
          break unless budget_left.call

          cands = promotion_candidates(node)
          next if cands.empty?

          ns, ne = span_of(node)
          cands.each do |child|
            break unless budget_left.call

            cs, ce = span_of(child)
            next unless cs >= ns && ce <= ne && (ce - cs) < (ne - ns)

            child_src = cur.byteslice(cs, ce - cs)
            next unless child_src && !child_src.empty?

            cand = replace_span(cur, ns, ne, child_src)
            if try_candidate.call(cand)
              cur = cand
              changed = true
              break
            end
          end
          break if changed
        end
        break unless changed
      end
      cur
    end

    def reduce_to_atoms(cur, budget_left, try_candidate)
      loop do
        break unless budget_left.call

        parsed = ::Prism.parse(cur)
        break unless parsed.success?

        nodes = collect_nodes_bfs(parsed.value)
        changed = false
        nodes.each do |node|
          break unless budget_left.call

          atoms = atom_replacements(node)
          next if atoms.empty?

          ns, ne = span_of(node)
          next if (ne - ns) <= 2

          atoms.each do |atom|
            break unless budget_left.call
            next if atom.bytesize >= (ne - ns)

            cand = replace_span(cur, ns, ne, atom)
            if try_candidate.call(cand)
              cur = cand
              changed = true
              break
            end
          end
          break if changed
        end
        break unless changed
      end
      cur
    end
  end
end
