#!/usr/bin/env ruby
# frozen_string_literal: true

# Writes targeted Ruby 4.1 + ZRuby-specific seeds (RBS type annotations,
# @frozen/@final, Ractors, Fibers, Refinements, Marshal, Pack, Transcode,
# Regexp/Onigmo, JSON, Zlib, OpenSSL, Binding/eval, Struct/Data) into OUT_DIR.

module ZRubySeedGen
  SEEDS = {
    "rbs_methods.rb" => <<~'RUBY',
      # @final
      class TypedBox
        # @ivar @val : Integer
        #: (Integer) -> void
        def initialize(v)
          @val = v
        end
        # @frozen
        #: (Integer) -> Integer
        def add(n)
          @val + n
        end
      end
      b = TypedBox.new(10)
      b.add(32)
    RUBY
    "rbs_generics.rb" => <<~'RUBY',
      #: (Array[Integer], Hash[Symbol, String]) -> (Integer | String | nil)
      def pick(arr, map)
        x = arr.first
        x ? map[:a] || x + 1 : nil
      end
      pick([1, 2, 3], { a: "ok" })
      pick([], {})
    RUBY
    "rbs_type_mismatch.rb" => <<~'RUBY',
      #: (Integer) -> String
      def f(x)
        x.to_s
      end
      begin
        f("not_an_int")
      rescue TypeError => e
        e.message
      end
    RUBY
    "ractor_basic.rb" => <<~'RUBY',
      r = Ractor.new(10, 20) { |a, b| a + b }
      r.value
    RUBY
    "ractor_shareable.rb" => <<~'RUBY',
      obj = Ractor.make_shareable([1, "hi".freeze, { a: :b }].freeze)
      r1 = Ractor.new(obj) { |o| o.size }
      r2 = Ractor.new(obj) { |o| o[2][:a] }
      [r1.value, r2.value]
    RUBY
    "fiber_nested.rb" => <<~'RUBY',
      f1 = Fiber.new do
        f2 = Fiber.new { Fiber.yield :inner; raise "boom" }
        Fiber.yield f2.resume
        f2.resume rescue :caught
      end
      [f1.resume, f1.resume]
    RUBY
    "refinement_super.rb" => <<~'RUBY',
      module R
        refine String do
          def upcase; "R:" + super; end
        end
      end
      using R
      "hello".upcase
    RUBY
    "marshal_cycles.rb" => <<~'RUBY',
      a = [1, 2.5, :sym, "str", { k: true }]
      a << a
      d = Marshal.dump(a)
      Marshal.load(d)
    RUBY
    "pack_unpack_sprintf.rb" => <<~'RUBY',
      s = [1, -2, 3.5, "abc"].pack("c s< d a4")
      [s.unpack("c s< d a4"), sprintf("%08x %+.2f %p", 255, -1.5, :ok)]
    RUBY
    "transcode_enc.rb" => <<~'RUBY',
      s = "こんにちは世界".encode("UTF-16LE")
      ec = Encoding::Converter.new("UTF-16LE", "UTF-8")
      [ec.convert(s), s.encode("EUC-JP", invalid: :replace, undef: :replace)]
    RUBY
    "regexp_onigmo.rb" => <<~'RUBY',
      re = /(?<k>[a-z]+)=(?<v>\d+)(?<=\d)/i
      m = re.match("foo=123 bar=456")
      [m[:k], m[:v], "a1b2".gsub(/([a-z])(\d)/) { "#{$2}#{$1}" }]
    RUBY
    "json_stdlib.rb" => <<~'RUBY',
      require "json"
      s = JSON.generate({ a: [1, 2.5, true, nil, "hi\n\"q\""] })
      JSON.parse(s)
    RUBY
    "zlib_stdlib.rb" => <<~'RUBY',
      require "zlib"
      z = Zlib::Deflate.deflate("hello world " * 20)
      [Zlib::Inflate.inflate(z).bytesize, Zlib.crc32(z)]
    RUBY
    "openssl_stdlib.rb" => <<~'RUBY',
      require "openssl"
      d = OpenSSL::Digest::SHA256.hexdigest("ruby-fuzzer")
      h = OpenSSL::HMAC.hexdigest("SHA256", "key", "data")
      [d.size, h.size]
    RUBY
    "binding_eval.rb" => <<~'RUBY',
      def make_b(x)
        y = x + 1
        binding
      end
      b = make_b(41)
      b.eval("y + x")
    RUBY
    "struct_data_enum.rb" => <<~'RUBY',
      P = Struct.new(:x, :y)
      D = Data.define(:a, :b)
      p1 = P.new(1, 2)
      d1 = D.new(a: 3, b: 4)
      (1..5).lazy.map { |i| i * p1.y + d1.a }.take(3).to_a
    RUBY
    "closures_splats.rb" => <<~'RUBY',
      def mk(a, *rest, k: 1, **kw, &blk)
        ->(x) { [a, rest, k, kw, blk&.call(x)] }
      end
      fn = mk(1, 2, 3, k: 4, z: 5) { |v| v * 10 }
      fn.call(7)
    RUBY
    "gc_stress_shapes.rb" => <<~'RUBY',
      objs = 50.times.map do |i|
        o = Object.new
        o.instance_variable_set(:"@a#{i % 5}", i)
        o.instance_variable_set(:@b, "s#{i}")
        o
      end
      GC.start
      objs.map { |o| o.instance_variables.size }.sum
    RUBY
  }.freeze

  module_function

  def generate!(out_dir)
    require "fileutils"
    FileUtils.mkdir_p(out_dir)
    SEEDS.each do |name, code|
      File.binwrite(File.join(out_dir, name), code)
    end
    SEEDS.size
  end
end

if __FILE__ == $PROGRAM_NAME
  dir = ARGV[0] || abort("Usage: #{$PROGRAM_NAME} <out_dir>")
  n = ZRubySeedGen.generate!(dir)
  puts "Wrote #{n} ZRuby seeds to #{dir}"
end
