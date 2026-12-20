# frozen_string_literal: true

# Structure-Aware Bytecode Liquid Template Generator (`LiquidGen`).
#
# Deterministically decodes compact AFL++ bytecode inputs into syntactically
# rich (and boundary/near-valid) Liquid templates covering:
#   - Output expressions `{{ ... }}` / `{{- ... -}}` with chained lookups,
#     ranges, literals, and all `StandardFilters` (positional & keyword args)
#   - All built-in tags: `if`/`elsif`/`else`, `unless`, `case`/`when`, `for`
#     (`limit:`, `offset:`, `reversed`, `break`, `continue`, `ifchanged`, `else`),
#     `tablerow`, `assign`, `capture`, `increment`, `decrement`, `cycle`, `raw`,
#     `comment`, `doc`, `#` inline comment, `liquid` multi-line block, `echo`,
#     `render`, `include`
#   - Boundary & parser-differential stress cases (whitespace trimming,
#     mismatched/nested delimiters, huge/negative filter args, dynamic bracket
#     indexing, empty/weird expressions)
#
# Exposes `.generate(raw)` for `bytecode_bridge.rb` and
# `harnesses/liquid_gen/harness.rb`.

module LiquidGen
  MAX_DEPTH = 4
  MAX_STMTS = 16
  MAX_OUT_BYTES = 3800

  VARS = %w[
    str empty_str num neg flt zero big flag nope nil_val arr items h date drop
    self v0 v1 v2 x i c forloop tablerowloop
  ].freeze

  FIELDS = %w[
    a b c arr name price tag title count items nested fallback secret_trap
    first last size index index0 rindex col row length
  ].freeze

  STR_LITS = [
    "", "a", "hello", " ", "<b>x</b>", "%Y-%m-%d", "o", "l", ",", "-",
    "p1", "p2", "rec", "empty", "x", "y", "price", "name", "tag",
    "a\\nb", "a\"b", "a'b", "{{x}}", "{%if%}"
  ].freeze

  NUM_LITS = %w[
    0 1 -1 2 3 5 10 42 -7 100 0.0 1.5 -3.14 999999999 -999999999
  ].freeze

  CONST_LITS = %w[true false nil null empty blank].freeze

  OPS = %w[== != <> < > <= >= contains].freeze

  UNARY_FILTERS = %w[
    size downcase upcase capitalize escape escape_once url_encode url_decode
    base64_encode base64_decode base64_url_safe_encode base64_url_safe_decode
    squish strip lstrip rstrip strip_html strip_newlines reverse compact uniq
    sort sort_natural first last abs ceil floor newline_to_br
  ].freeze

  BINARY_FILTERS = %w[
    split join append prepend concat plus minus times divided_by modulo
    round at_least at_most truncate truncatewords date default
    map sort sort_natural uniq compact where reject has find find_index
    remove remove_first remove_last replace replace_first replace_last slice
  ].freeze

  RAW_TEXTS = [
    " ", "\n", "\t", "  \n  ", "hello", "<div>", "</div>", "a|b", ":",
    "---", "123", "日本語"
  ].freeze

  PARTIALS = %w[p1 p2 rec empty missing_partial].freeze

  class VM
    def initialize(bytes)
      @bytes = bytes
      @len = bytes.bytesize
      @pos = 0
      @out = +""
      @stmts = 0
    end

    def next_byte
      return 0 if @pos >= @len

      b = @bytes.getbyte(@pos)
      @pos += 1
      b
    end

    def more?
      @pos < @len && @stmts < MAX_STMTS && @out.bytesize < MAX_OUT_BYTES
    end

    def pick(arr)
      arr[next_byte % arr.length]
    end

    def trim_open(base)
      (next_byte & 1) == 1 ? "#{base}-" : base
    end

    def trim_close(base)
      (next_byte & 1) == 1 ? "-#{base}" : base
    end

    def gen_string_lit
      s = pick(STR_LITS)
      if (next_byte & 1) == 1
        "'#{s.gsub("'", "")}'"
      else
        "\"#{s.gsub('"', "")}\""
      end
    end

    def gen_atom(depth = 0)
      case next_byte % 8
      when 0, 1
        gen_var_lookup(depth)
      when 2
        pick(NUM_LITS)
      when 3
        gen_string_lit
      when 4
        pick(CONST_LITS)
      when 5
        a = depth < 2 ? gen_atom(depth + 1) : pick(NUM_LITS)
        b = depth < 2 ? gen_atom(depth + 1) : pick(NUM_LITS)
        "(#{a}..#{b})"
      when 6
        "#{pick(VARS)}[#{depth < 2 ? gen_atom(depth + 1) : '0'}]"
      else
        "#{pick(VARS)}.#{pick(FIELDS)}"
      end
    end

    def gen_var_lookup(depth = 0)
      out = +pick(VARS)
      steps = next_byte % 3
      steps.times do
        case next_byte % 3
        when 0
          out << "." << pick(FIELDS)
        when 1
          out << "[" << gen_string_lit << "]"
        else
          idx = depth < 2 ? gen_atom(depth + 1) : (next_byte % 5).to_s
          out << "[" << idx << "]"
        end
      end
      out
    end

    def gen_filter_chain(base_expr)
      out = +base_expr
      count = next_byte % 4
      count.times do
        mode = next_byte % 4
        case mode
        when 0
          out << " | " << pick(UNARY_FILTERS)
        when 1
          f = pick(BINARY_FILTERS)
          out << " | " << f << ": " << gen_atom(1)
        when 2
          f = pick(BINARY_FILTERS)
          out << " | " << f << ": " << gen_atom(1) << ", " << gen_atom(1)
        else
          out << " | default: " << gen_atom(1) << ", allow_false: " << ((next_byte & 1) == 1 ? "true" : "false")
        end
      end
      out
    end

    def gen_condition(depth = 0)
      lhs = gen_atom(depth)
      cond = case next_byte % 3
             when 0
               lhs
             when 1
               "#{lhs} #{pick(OPS)} #{gen_atom(depth)}"
             else
               "#{lhs} #{pick(OPS)} #{gen_atom(depth)} #{(next_byte & 1) == 1 ? 'and' : 'or'} #{gen_atom(depth)}"
             end
      cond
    end

    def emit_tag(body)
      "#{trim_open('{%')} #{body} #{trim_close('%}')}"
    end

    def emit_var(body)
      "#{trim_open('{{')} #{body} #{trim_close('}}')}"
    end

    def gen_block(depth, max_stmts: 3, in_loop: false)
      return "" if depth >= MAX_DEPTH || !more?

      buf = +""
      n = 1 + (next_byte % max_stmts)
      n.times do
        break unless more?

        buf << gen_stmt(depth, in_loop: in_loop)
      end
      buf
    end

    def gen_liquid_multiline(depth)
      lines = []
      n = 1 + (next_byte % 4)
      n.times do
        break unless more?

        case next_byte % 6
        when 0
          lines << "assign v#{next_byte % 3} = #{gen_filter_chain(gen_atom(depth))}"
        when 1
          lines << "echo #{gen_filter_chain(gen_atom(depth))}"
        when 2
          lines << "# inline comment #{pick(RAW_TEXTS).tr("\n", ' ')}"
        when 3
          lines << "if #{gen_condition(depth)}"
          lines << "  echo #{gen_atom(depth)}"
          lines << "endif"
        when 4
          lines << "for x in (1..3)"
          lines << "  echo x"
          lines << "endfor"
        else
          lines << "increment c"
        end
      end
      emit_tag("liquid\n#{lines.join("\n")}\n")
    end

    def gen_edge_case
      case next_byte % 10
      when 0
        "{{}} {%%} {{- -}} {%- -%}"
      when 1
        "{{- #{gen_atom(1)} -}}{%- assign v0 = #{gen_atom(1)} -%}{{ v0 }}"
      when 2
        "{% for i in (1..#{next_byte}) limit:2 offset:#{next_byte % 4} %}{{ i }}{% endfor %}"
      when 3
        "{{ #{gen_atom(1)} | slice: #{(next_byte % 9) - 4}, #{(next_byte % 9) - 2} }}"
      when 4
        "{{ #{gen_atom(1)} | replace: #{gen_string_lit}, #{gen_string_lit} }}"
      when 5
        "{% assign v0 = #{gen_atom(1)} %}{{ h[v0][#{gen_atom(1)}] }}"
      when 6
        "{% raw %}{{ #{gen_atom(1)} }} {% if x %}{% endraw %}"
      when 7
        "{% # comment {{ }} {% if %} %}"
      when 8
        "{% capture v0 %}{{ str | append: str }}{% endcapture %}{{ v0 | size }}"
      else
        "{{ #{gen_atom(1)} | divided_by: #{pick(NUM_LITS)} | modulo: #{pick(NUM_LITS)} }}"
      end
    end

    def gen_stmt(depth, in_loop: false)
      @stmts += 1
      op = next_byte % 18

      case op
      when 0
        pick(RAW_TEXTS)
      when 1, 2
        emit_var(gen_filter_chain(gen_atom(depth)))
      when 3
        emit_tag("assign v#{next_byte % 3} = #{gen_filter_chain(gen_atom(depth))}")
      when 4
        v = "v#{next_byte % 3}"
        "#{emit_tag("capture #{v}")}#{gen_block(depth + 1, in_loop: in_loop)}#{emit_tag('endcapture')}"
      when 5
        out = +"#{emit_tag("if #{gen_condition(depth)}")}#{gen_block(depth + 1, in_loop: in_loop)}"
        if (next_byte & 1) == 1 && depth < MAX_DEPTH
          out << emit_tag("elsif #{gen_condition(depth)}") << gen_block(depth + 1, in_loop: in_loop)
        end
        if (next_byte & 1) == 1 && depth < MAX_DEPTH
          out << emit_tag("else") << gen_block(depth + 1, in_loop: in_loop)
        end
        out << emit_tag("endif")
      when 6
        "#{emit_tag("unless #{gen_condition(depth)}")}#{gen_block(depth + 1, in_loop: in_loop)}#{emit_tag('endunless')}"
      when 7
        out = +emit_tag("case #{gen_atom(depth)}")
        (1 + (next_byte % 2)).times do
          out << emit_tag("when #{gen_atom(depth)}, #{gen_atom(depth)}") << gen_block(depth + 1, in_loop: in_loop)
        end
        out << emit_tag("else") << gen_block(depth + 1, in_loop: in_loop) if (next_byte & 1) == 1
        out << emit_tag("endcase")
      when 8
        iter = (next_byte & 1) == 1 ? "(1..#{1 + (next_byte % 5)})" : pick(%w[arr items drop.items empty_str])
        mods = +""
        mods << " limit:#{next_byte % 4}" if (next_byte & 1) == 1
        mods << " offset:#{next_byte % 3}" if (next_byte & 1) == 1
        mods << " reversed" if (next_byte & 1) == 1
        out = +"#{emit_tag("for x in #{iter}#{mods}")}#{gen_block(depth + 1, in_loop: true)}"
        out << emit_tag("else") << gen_block(depth + 1, in_loop: in_loop) if (next_byte & 1) == 1
        out << emit_tag("endfor")
      when 9
        iter = (next_byte & 1) == 1 ? "(1..4)" : "arr"
        "#{emit_tag("tablerow x in #{iter} cols:#{1 + (next_byte % 3)} limit:4")}" \
          "#{gen_block(depth + 1, in_loop: true)}#{emit_tag('endtablerow')}"
      when 10
        if in_loop
          case next_byte % 3
          when 0 then emit_tag("break")
          when 1 then emit_tag("continue")
          else "#{emit_tag('ifchanged')}#{gen_block(depth + 1, in_loop: true)}#{emit_tag('endifchanged')}"
          end
        else
          emit_tag("#{(next_byte & 1) == 1 ? 'increment' : 'decrement'} c")
        end
      when 11
        grp = (next_byte & 1) == 1 ? "'g': " : ""
        emit_tag("cycle #{grp}#{gen_string_lit}, #{gen_string_lit}, #{gen_string_lit}")
      when 12
        "#{emit_tag('raw')}#{pick(RAW_TEXTS)}{{ raw_var }}{% if %}{% endraw %}"
      when 13
        case next_byte % 3
        when 0 then "#{emit_tag('comment')}#{pick(RAW_TEXTS)}{{ x }}#{emit_tag('endcomment')}"
        when 1 then emit_tag("# #{pick(RAW_TEXTS).tr("\n", ' ')}")
        else "#{emit_tag('doc')}doc text#{emit_tag('enddoc')}"
        end
      when 14
        gen_liquid_multiline(depth)
      when 15
        emit_tag("echo #{gen_filter_chain(gen_atom(depth))}")
      when 16
        p_name = pick(PARTIALS)
        case next_byte % 4
        when 0 then emit_tag("render '#{p_name}', v: #{gen_atom(depth)}")
        when 1 then emit_tag("render '#{p_name}' with #{gen_atom(depth)} as v")
        when 2 then emit_tag("render '#{p_name}' for arr as v")
        else emit_tag("include '#{p_name}'")
        end
      else
        gen_edge_case
      end
    end

    def run
      while more?
        @out << gen_stmt(0)
      end
      @out
    end
  end

  module_function

  def generate(raw)
    VM.new(raw.to_s.b).run
  end
end
