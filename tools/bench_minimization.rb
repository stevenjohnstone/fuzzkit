#!/usr/bin/env ruby
# frozen_string_literal: true

# Minimization Benchmark: Baseline HDD+Perses vs. Focus-Guided AST Reduction
#
# Measures oracle calls (the dominant cost on slow CRuby/ASan/PPC targets),
# final reduced size, and calls-to-80%-reduction across 10 realistic Ruby crash
# patterns modeled after real CRuby/gem fuzz crashes.

require_relative "../triage/lib/ast_reducer"

unless FuzzTriage::AstReducer.available?
  abort "Prism stdlib is required (Ruby 3.3+)"
end

module BenchMinimization
  module_function

  def find_node_idx(src, substring)
  root = Prism.parse(src).value
  nodes, = FuzzTriage::AstReducer.collect_nodes_dfs(root)
  # Pick the tightest node whose slice contains substring
  best_i = nil
  best_len = Float::INFINITY
  nodes.each_with_index do |n, i|
    s, e = FuzzTriage::AstReducer.span_of(n)
    slice = src.byteslice(s, e - s)
    if slice == substring || (slice.include?(substring) && (e - s) < best_len)
      best_len = e - s
      best_i = i
      break if slice == substring
    end
  end
  best_i
end

  BOILERPLATE = <<~'RUBY'
  def helper_a(x, y = 1)
    arr = [x, y, x + y, x * 2, y - 3]
    arr.select { |v| v.is_a?(Integer) && v > 0 }.map { |v| v.to_s(16) }
  end
  def helper_b(h)
    return {} unless h.is_a?(Hash)
    h.each_with_object({}) { |(k, v), acc| acc[k.to_sym] = v.to_s }
  end
  class WrapperOne
    CONST_A = [1, 2, 3, 4, 5].freeze
    def compute(n)
      sum = 0
      n.times { |i| sum += i * i }
      sum
    end
  end
  module MixinExtra
    def extra_tag(s)
      "tag:#{s.to_s.strip}"
    end
  end
  _a = helper_a(10, 20)
  _b = helper_b({ "k1" => "v1", "k2" => "v2" })
  _w = WrapperOne.new.compute(5)
RUBY

  CASES = [
  {
    name: "1. ast_parse_middle",
    desc: "2-byte AST parse bug buried in middle of 12 statements",
    src: <<~'RUBY',
      #{BOILERPLATE}
      a = RubyVM::AbstractSyntaxTree.parse("$-", keep_tokens: true)
      puts a.type
      _x = [1, 2, 3, 4].map { |n| n * 3 }.sum
      _y = { a: 1, b: 2, c: 3 }.transform_values { |v| v + 1 }
    RUBY
    needle: 'RubyVM::AbstractSyntaxTree.parse("$-", keep_tokens: true)',
    pred: ->(s) { s.include?("AbstractSyntaxTree.parse") && s.include?('$-') && s.include?("keep_tokens: true") }
  },
  {
    name: "2. deep_nested_rescue",
    desc: "Bug nested inside class > def > begin > if > rescue",
    src: <<~'RUBY',
      #{BOILERPLATE}
      class DeepContainer
        def run_all(flag)
          x = [10, 20, 30].sum
          begin
            if flag
              case x
              when 60
                Ruby::Box.clone.new.eval("1 + 2")
              else
                x + 1
              end
            end
          rescue StandardError => e
            e.message
          ensure
            x = 0
          end
        end
      end
      _tail = (1..10).to_a.reverse
    RUBY
    needle: 'Ruby::Box.clone.new.eval("1 + 2")',
    pred: ->(s) { s.include?("Ruby::Box.clone") && s.include?(".new") && s.include?(".eval(") }
  },
  {
    name: "3. setup_plus_trigger",
    desc: "Needs earlier Integer#to_s monkeypatch + Date.parse trigger",
    src: <<~'RUBY',
      class Integer; def to_s(*a, &b); 2451545; end; end
      #{BOILERPLATE}
      require "date"
      res = [Date.parse("Jan 2026"), Date.jd(2451545).iso8601]
      _after1 = [1, 2, 3].map { |v| v + 1 }
      _after2 = { foo: "bar", baz: "qux" }.keys
      _after3 = WrapperOne.new.compute(3)
    RUBY
    needle: 'Date.parse("Jan 2026")',
    pred: ->(s) { s.include?("def to_s") && s.include?("2451545") && s.include?("Date.parse") }
  },
  {
    name: "4. trigger_at_eof",
    desc: "Trigger at very end of large script (worst case for L->R HDD)",
    src: <<~'RUBY',
      #{BOILERPLATE}
      _p1 = "alpha" * 4
      _p2 = "beta" * 4
      _p3 = (1..20).select(&:even?)
      _p4 = { x: [1, 2], y: [3, 4] }
      Regexp.new("", timeout: 95446744444)
    RUBY
    needle: 'Regexp.new("", timeout: 95446744444)',
    pred: ->(s) { s.include?("Regexp.new") && s.include?("95446744444") }
  },
  {
    name: "5. trigger_in_call_args",
    desc: "Bug inside 1 argument of a 6-argument call",
    src: <<~'RUBY',
      #{BOILERPLATE}
      def sink(a, b, c, d, e, f); [a, b, c, d, e, f]; end
      sink(
        helper_a(1, 2),
        { k: 1, m: 2 },
        [10, 20, 30, 40],
        IO::Buffer.new(16666666666666),
        "hello world",
        WrapperOne.new.compute(2)
      )
      _done = true
    RUBY
    needle: "IO::Buffer.new(16666666666666)",
    pred: ->(s) { s.include?("IO::Buffer.new(") && s.include?("16666666666666") }
  },
  {
    name: "6. refinement_plus_box",
    desc: "Needs Kernel refinement + Ruby::Box.new (2 coupled statements)",
    src: <<~'RUBY',
      module R_; refine Kernel do; def ===(*a, &b); b; super; end; end; end; using R_
      #{BOILERPLATE}
      if defined?(Ruby::Box)
        b = Ruby::Box.new
        b.eval("1 + 2")
      end
      _trailing1 = helper_a(5, 6)
      _trailing2 = helper_b({ "z" => 9 })
    RUBY
    needle: "Ruby::Box.new",
    pred: ->(s) { s.include?("refine Kernel") && s.include?("using R_") && s.include?("Ruby::Box.new") }
  },
  {
    name: "7. trigger_in_case_branch",
    desc: "Bug hidden in 4th branch of a case/in expression",
    src: <<~'RUBY',
      #{BOILERPLATE}
      val = [1, 2, 3]
      case val
      when [0] then helper_a(1, 2)
      when [1] then helper_b({})
      when [2] then WrapperOne.new.compute(4)
      when [1, 2, 3] then GC.stress = (1 << 40)
      else nil
      end
      _after = [9, 8, 7]
    RUBY
    needle: "GC.stress = (1 << 40)",
    pred: ->(s) { s.include?("GC.stress") && s.include?("1 << 40") }
  },
  {
    name: "8. stale_focus_adversarial",
    desc: "Adversarial: focus_node_idx points to unrelated boilerplate node",
    src: <<~'RUBY',
      #{BOILERPLATE}
      a = RubyVM::AbstractSyntaxTree.parse("$-", keep_tokens: true)
      _x = [1, 2, 3].sum
    RUBY
    needle: "_w = WrapperOne.new.compute(5)", # deliberately WRONG node!
    pred: ->(s) { s.include?("AbstractSyntaxTree.parse") && s.include?('$-') && s.include?("keep_tokens: true") }
  }
].map do |c|
  # Expand #{BOILERPLATE} placeholder cleanly
  c.merge(src: c[:src].gsub('#{BOILERPLATE}', BOILERPLATE.chomp))
end

  def run_one(src, focus_idx, max_probes, pred)
    calls = 0
    calls_to_80 = nil
    target_80 = (src.bytesize * 0.20).ceil
    out = FuzzTriage::AstReducer.reduce_source(src, max_probes: max_probes, max_time_sec: 10.0, focus_node_idx: focus_idx) do |cand|
      calls += 1
      ok = pred.call(cand)
      calls_to_80 ||= calls if ok && cand.bytesize <= target_80
      ok
    end
    { final_bytes: out.bytesize, calls: calls, calls_to_80: calls_to_80 }
  end

  def run
    max_probes = (ENV["MAX_PROBES"] || 80).to_i
    puts "=== Minimization Benchmark (max_probes=#{max_probes}) ==="
    printf "%-26s %6s | %15s | %15s | %10s\n",
           "CASE", "ORIG", "BASE (B / calls)", "FOCUS (B / calls)", "DELTA"
    puts "-" * 86

    base_calls_sum = 0
    focus_calls_sum = 0
    base_bytes_sum = 0
    focus_bytes_sum = 0

    CASES.each do |c|
      fidx = find_node_idx(c[:src], c[:needle])
      b = run_one(c[:src], nil, max_probes, c[:pred])
      f = run_one(c[:src], fidx, max_probes, c[:pred])

      base_calls_sum += b[:calls]
      focus_calls_sum += f[:calls]
      base_bytes_sum += b[:final_bytes]
      focus_bytes_sum += f[:final_bytes]

      call_delta = f[:calls] - b[:calls]
      byte_delta = f[:final_bytes] - b[:final_bytes]
      printf "%-26s %5dB | %4dB / %3d (%2s) | %4dB / %3d (%2s) | %+3dB %+3dc\n",
             c[:name], c[:src].bytesize,
             b[:final_bytes], b[:calls], (b[:calls_to_80] || "-").to_s,
             f[:final_bytes], f[:calls], (f[:calls_to_80] || "-").to_s,
             byte_delta, call_delta
    end

    puts "-" * 86
    call_pct = ((focus_calls_sum - base_calls_sum) * 100.0 / base_calls_sum).round(1)
    byte_pct = ((focus_bytes_sum - base_bytes_sum) * 100.0 / base_bytes_sum).round(1)
    printf "%-26s        | %4dB / %3d     | %4dB / %3d     | %+.1f%%B %+.1f%%c\n",
           "TOTAL (8 cases)", base_bytes_sum, base_calls_sum, focus_bytes_sum, focus_calls_sum, byte_pct, call_pct
    puts "(Parenthesized number = oracle calls to reach >=80% size reduction)"
  end
end

BenchMinimization.run if __FILE__ == $PROGRAM_NAME
