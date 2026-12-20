# frozen_string_literal: true

require "minitest/autorun"
require "tmpdir"
require_relative "../../runtime/corpus"

class CorpusRegressionsTest < Minitest::Test
  def test_load_regression_seeds_filters_by_target_and_respects_max_size
    prism_only = RubyFuzzer::Corpus.load_regression_seeds(256, include_cruby: false, include_mruby: false)
    refute_empty prism_only
    assert prism_only.all? { |name, _, _| name.start_with?("reg_prism_") }

    with_cruby = RubyFuzzer::Corpus.load_regression_seeds(256, include_cruby: true, include_mruby: false)
    assert_operator with_cruby.size, :>, prism_only.size
    assert with_cruby.any? { |name, _, _| name.start_with?("reg_cruby_") }
    refute with_cruby.any? { |name, _, _| name.start_with?("reg_mruby_") }

    with_all = RubyFuzzer::Corpus.load_regression_seeds(16, include_cruby: true, include_mruby: true)
    assert with_all.any? { |name, _, _| name.start_with?("reg_mruby_") }
    assert with_all.all? { |_, hdr, payload| hdr.bytesize == 4 && payload.bytesize <= 16 }
  end

  def test_load_regression_seeds_preserves_custom_header_for_bin_files
    Dir.mktmpdir do |dir|
      pdir = File.join(dir, "prism")
      FileUtils.mkdir_p(pdir)
      File.binwrite(File.join(pdir, "custom_hdr.bin"), "\x00\x00\x8f\x01puts 1\n".b)

      seeds = RubyFuzzer::Corpus.load_regression_seeds(256, root: dir)
      assert_equal 1, seeds.size
      name, hdr, payload = seeds.first
      assert_equal "reg_prism_custom_hdr", name
      assert_equal "\x00\x00\x8f\x01".b, hdr
      assert_equal "puts 1\n".b, payload
    end
  end
end
