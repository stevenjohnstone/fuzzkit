# frozen_string_literal: true

require "minitest/autorun"
require_relative "../../triage/lib/ast_reducer"

class TriageAstReducerTest < Minitest::Test
  def test_hdd_statement_deletion_and_perses_unwrapping
    skip "Prism stdlib not available" unless FuzzTriage::AstReducer.available?

    src = <<~RUBY
      a = 1 + 2
      b = [10, 20, 30]
      begin
        foo(bar(target_call(1, 2, 3)))
      rescue
        cleanup
      end
      c = "trailing noise"
    RUBY

    reduced = FuzzTriage::AstReducer.reduce_source(src) do |cand|
      cand.include?("target_call(")
    end

    assert FuzzTriage::AstReducer.valid_ruby?(reduced), "reduced output must remain valid Ruby: #{reduced.inspect}"
    assert_operator reduced.bytesize, :<, 30, "expected dramatic reduction, got: #{reduced.inspect}"
    assert_includes reduced, "target_call("
    refute_includes reduced, "trailing noise"
    refute_includes reduced, "cleanup"
  end

  def test_comma_list_and_atom_reduction
    skip "Prism stdlib not available" unless FuzzTriage::AstReducer.available?

    src = 'x = [1, 2, "very long unused string", boom(100, 200, "abc")]'
    reduced = FuzzTriage::AstReducer.reduce_source(src) do |cand|
      cand.include?("boom(") && cand.include?('"')
    end

    assert FuzzTriage::AstReducer.valid_ruby?(reduced)
    assert_operator reduced.bytesize, :<, 20, "expected minimal boom call, got: #{reduced.inspect}"
    assert_includes reduced, "boom("
  end

  def test_invalid_ruby_returns_unchanged
    skip "Prism stdlib not available" unless FuzzTriage::AstReducer.available?

    bad = "def f(; end end"
    probed = false
    reduced = FuzzTriage::AstReducer.reduce_source(bad) do |_cand|
      probed = true
      true
    end

    refute probed
    assert_equal bad.b, reduced
  end

  def test_safe_valid_ruby_preflight
    skip "Prism stdlib not available" unless FuzzTriage::AstReducer.available?

    assert FuzzTriage::AstReducer.safe_valid_ruby?("1 + 2")
    refute FuzzTriage::AstReducer.safe_valid_ruby?("def f(; end end")
  end

  def test_ast_reduce_hang_preserves_header_and_reduces_before_tmin
    skip "Prism stdlib not available" unless FuzzTriage::AstReducer.available?

    require "tmpdir"
    require_relative "../../triage/triage"

    Dir.mktmpdir do |dir|
      crash = File.join(dir, "hang.in")
      out = File.join(dir, "hang.astmin")
      hdr = "\x00\x00\x00\x00".b
      body = "a = 1\nb = 2\nloop { slow_call(1, 2, 3) }\nc = 3\n"
      File.binwrite(crash, hdr + body)

      mod = Module.new do
        include FuzzTriage::Minimizer
        extend self

        def resolve_topology_fuzzer(**)
          { "shape" => "mruby_exec" }
        end

        def run_testcase(_exe, path, symbolize: false) # rubocop:disable Lint/UnusedMethodArgument
          data = File.binread(path).byteslice(4..).to_s
          if data.include?("slow_call(")
            ["", false, true]
          else
            ["", false, false]
          end
        end
      end

      res = mod.ast_reduce_hang(crash, out, "/bin/true")
      assert_equal out, res
      reduced = File.binread(out)
      assert_equal hdr, reduced.byteslice(0, 4)
      reduced_body = reduced.byteslice(4..)
      assert_includes reduced_body, "slow_call("
      assert_operator reduced_body.bytesize, :<, body.bytesize
      refute_includes reduced_body, "a = 1"
      refute_includes reduced_body, "c = 3"
    end
  end

  def test_header_bytes_zero_ast_reduce_and_metadata
    skip "Prism stdlib not available" unless FuzzTriage::AstReducer.available?

    require "tmpdir"
    require_relative "../../triage/triage"

    Dir.mktmpdir do |dir|
      crash = File.join(dir, "raw.rb")
      out = File.join(dir, "raw.astmin")
      body = "a = 1\nwhile false do redo end\nc = 3\n"
      File.binwrite(crash, body)

      mod = Module.new do
        include FuzzTriage::Minimizer
        include FuzzTriage::MetadataBuilder
        extend self

        def resolve_topology_fuzzer(**)
          { "shape" => "custom", "header_bytes" => 0 }
        end

        def run_testcase(_exe, path, symbolize: false) # rubocop:disable Lint/UnusedMethodArgument
          data = File.binread(path)
          if data.include?("while") && data.include?("redo")
            ["thread 1 panic: successors() on empty block\n", true, false]
          else
            ["", false, false]
          end
        end
      end

      assert_equal 0, mod.header_bytes_for(executable: "/bin/true")
      res = mod.ast_reduce_crash(crash, out, "/bin/true", 10)
      assert_equal out, res
      reduced = File.binread(out)
      assert_equal "while false do redo end", reduced.strip
      refute_includes reduced, "a = 1"
      refute_includes reduced, "c = 3"

      meta = mod.input_and_options_metadata(
        out,
        reason: "ABRT",
        crash_output: "thread 1 panic: successors() on empty block\n",
        raw_size_bytes: body.bytesize,
        executable: "/bin/true",
        fspec: { "shape" => "custom", "header_bytes" => 0 }
      )
      assert_equal [], meta.dig("input", "header_bytes")
      assert_equal "", meta.dig("input", "header_hex")
      assert_equal reduced.bytesize, meta.dig("input", "payload_size_bytes")
      assert_includes meta.dig("input", "source_preview"), "while false do redo end"
    end
  end
end
