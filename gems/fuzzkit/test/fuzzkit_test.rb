# frozen_string_literal: true

require "minitest/autorun"
require "tmpdir"
require_relative "../lib/fuzzkit"

class FuzzKitTest < Minitest::Test
  class MiniXmlGen < FuzzKit::BytecodeVM
    max_ops 16
    initial_state { { out: +"", stack: [] } }

    op :open do |r, st|
      tag = r.pick(%w[a b c])
      st[:out] << "<#{tag}>"
      st[:stack] << tag
    end

    op :text do |r, st|
      st[:out] << r.str(8).gsub(/[<>&]/, "")
    end

    op :close do |_r, st|
      tag = st[:stack].pop
      st[:out] << "</#{tag}>" if tag
    end

    finalize do |st|
      st[:out] << "</#{st[:stack].pop}>" until st[:stack].empty?
      st[:out]
    end
  end

  def test_data_provider_eof_safe
    dp = FuzzKit::DataProvider.new("\x01\x02hi")
    assert_equal 1, dp.u8
    assert_equal "hi", dp.str(8)
    assert dp.eof?
    assert_equal 0, dp.u8
    assert_equal "", dp.str(8)
  end

  def test_bytecode_vm_encode_generate_and_disassemble
    seed = MiniXmlGen.encode do
      open(0)
      text("ok")
      close
    end
    assert_equal "<a>ok</a>", MiniXmlGen.generate(seed)
    assert_includes MiniXmlGen.disassemble(seed), "00: open"
    assert_equal "<a>ok</a>", MiniXmlGen.format(seed)
  end

  def test_instrumenter_rewrites_branches_and_extracts_tokens
    Dir.mktmpdir do |dir|
      inst = FuzzKit::Instrumenter.new(cache_dir: File.join(dir, "cache"))
      src = <<~RUBY
        def parse(s)
          if s == "MAGIC_TOKEN"
            1
          else
            2
          end
        end
      RUBY
      out = inst.instrument_source(src, "sample.rb")
      assert_includes out, "::FuzzKit::Native.edge("
      assert_operator inst.edge_count, :>=, 3
      assert_includes inst.tokens, "MAGIC_TOKEN"
    end
  end

  def test_source_local_path
    Dir.mktmpdir do |dir|
      lib = File.join(dir, "lib")
      FileUtils.mkdir_p(lib)
      spec = FuzzKit::Source.resolve(dir, workdir: File.join(dir, ".fuzzkit"))
      assert_equal lib, spec.lib_dir
      assert_nil spec.url
    end
  end

  def test_data_provider_primitives_ranges_and_slices
    raw = [0x01, 0x02, 0x00, 0x00, 0x00, 0x05, 0x01, 0x02, 0x03, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x04, 0x41, 0xFF, 0x42, 0x43, 0x5A].pack("C*")
    dp = FuzzKit::DataProvider.new(raw)
    assert_equal 0, dp.pos
    assert dp.remaining?
    assert_equal 0x0102, dp.u16
    assert_equal 5, dp.u32
    assert_equal true, dp.bool
    assert_equal false, dp.bool
    assert_equal 13, dp.int(10..15) # 10 + (3 % 6)
    assert_equal 11, dp.int(10...12) # 10 + (1 % 2)
    assert_equal 1, dp.int(0..300) # u16 span: 0x0001
    assert_equal 0x00010000, dp.int(0..100_000) # u32 span
    assert_equal :b, dp.pick(%i[a b c]) # 1 % 3
    assert_nil dp.pick([])
    assert_equal "ABC", dp.str(4) # 0x04 bytes: A, \xFF (stripped), B, C
    assert_equal "Z".b, dp.rest
    assert_equal 0, dp.remaining
    assert dp.eof?
    assert_equal 99, dp.u16(99)
    assert_equal 42, dp.u32(42)
    assert_equal "".b, dp.bytes(10)
    assert_equal "".b, dp.rest
  end

  def test_instrumenter_lowers_ijon_comments
    Dir.mktmpdir do |dir|
      inst = FuzzKit::Instrumenter.new(cache_dir: File.join(dir, "cache"))
      src = <<~RUBY
        def step(x, s)
          # afl:ijon_max(x)
          y = x + 1 # afl:ijon_min(y)
          # fuzzkit:ijon_set(y)
          # fuzzkit:ijon_str(s)
          y
        end
      RUBY
      out = inst.instrument_source(src, "ijon.rb")
      assert_equal 4, inst.ijon_count
      assert_includes out, "::FuzzKit.ijon_max(1, (x))"
      assert_includes out, "; ::FuzzKit.ijon_min(2, (y))"
      assert_includes out, "::FuzzKit.ijon_set(3, (y))"
      assert_includes out, "::FuzzKit.ijon_str(4, (s))"
      # Also verify helpers are callable under the fallback Native shim
      assert_nil FuzzKit.ijon_min(1, 42)
      assert_nil FuzzKit.ijon_str(2, "hello")
    end
  end

  def test_campaign_dsl_delegation_and_cli_help
    assert_respond_to FuzzKit, :campaign
    exe = File.expand_path("../exe/fuzzkit", __dir__)
    lib = File.expand_path("../lib", __dir__)
    out = `#{RbConfig.ruby} -I#{lib} #{exe} campaign --help`
    assert_includes out, "Usage: fuzzkit campaign <file.rb>"
    assert_includes out, "--monitor-port"
  end

  def test_campaign_direct_execution_dispatches_without_framework_lib
    require "open3"
    lib = File.expand_path("../lib", __dir__)
    Dir.mktmpdir do |dir|
      script = File.join(dir, "campaign.rb")
      File.write(script, <<~RUBY)
        require "fuzzkit"
        def FuzzKit.locate_framework_lib = nil
        FuzzKit.campaign("demo") { }
      RUBY
      out, err, st = Open3.capture3(RbConfig.ruby, "-I#{lib}", script, "--help", chdir: dir)
      assert st.success?, "stderr: #{err}"
      assert_includes out, "Usage: fuzzkit campaign <file.rb>"

      # Indirect require (not executed directly) raises LoadError mentioning the image
      out2, err2, st2 = Open3.capture3(
        RbConfig.ruby, "-I#{lib}", "-e", "require #{script.inspect}", chdir: dir
      )
      refute st2.success?, "expected LoadError on indirect require (out=#{out2})"
      assert_includes err2, "LoadError"
      assert_includes err2, "ghcr.io/stevenjohnstone/fuzzkit"
    end
  end

  def test_alloc_oracle_raises_alloc_limit_error_on_replay
    Dir.mktmpdir do |dir|
      seed = File.join(dir, "bomb")
      File.binwrite(seed, "boom")
      ENV["FUZZKIT_REPLAY_FILE"] = seed
      err = assert_raises(FuzzKit::AllocLimitError) do
        FuzzKit.fuzz(alloc_oracle: true, alloc_limit: 50) do |_raw|
          Array.new(100) { +"x" }
        end
      end
      assert_includes err.message, "limit=50"
    ensure
      ENV.delete("FUZZKIT_REPLAY_FILE")
    end
  end

  def test_init_container_renders_current_version_in_dockerfile
    require_relative "../lib/fuzzkit/cli"
    Dir.mktmpdir do |dir|
      Dir.chdir(dir) do
        capture_io { FuzzKit::CLI.new(["init", "h.rb", "--container"]).run }
        dockerfile = File.read(File.join(dir, "Dockerfile.fuzz"))
        assert_includes dockerfile, "FROM ghcr.io/stevenjohnstone/fuzzkit:v#{FuzzKit::VERSION}"
        refute_includes dockerfile, "{{VERSION}}"
      end
    end
  end
end
