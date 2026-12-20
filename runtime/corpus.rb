#!/usr/bin/env ruby
# frozen_string_literal: true

require "digest"
require "fileutils"
require "optparse"
require "tmpdir"

module RubyFuzzer
  # Initial seed corpus generator from Prism fixtures, pm_options_t header
  # variants, and multi-encoding snippets with optional afl-cmin minimization.
  module Corpus
    FUZZ_ROOT = File.expand_path("..", __dir__)

    # 4-byte options header consumed by harness() in harnesses/prism/parse.c:
    #   byte 0 (0x00): default opt_flags (encoding_locked=false, freeze=false, etc.)
    #   byte 1 (0x00): default cmd_flags=0, main_script=false
    #   byte 2 (0x03): version_idx=3 ("4.1"), scopes_count=0, forwarding=0
    #   byte 3 (0x01): start_line=1
    DEFAULT_HEADER = "\x00\x00\x03\x01".b

    OPTION_SEED_VARIANTS = [
      ["opt_ruby_3_3",      "\x00\x00\x00\x01".b, "def f(a = 1, &blk); it + a; end\n"],
      ["opt_ruby_3_4",      "\x00\x00\x01\x01".b, "[1, 2].map { it * 2 }\n"],
      ["opt_ruby_3_5",      "\x00\x00\x02\x01".b, "case x; in [Integer => a, *rest]; a; end\n"],
      ["opt_freeze",        "\x01\x00\x03\x01".b, "x = 'hello'; y = [1, :sym, /re/i]\n"],
      ["opt_partial",       "\x02\x00\x03\x01".b, "return 1 if retry_ok || break_ok\nyield 2\n"],
      ["opt_comments",      "\x04\x00\x03\x01".b, "# frozen_string_literal: true\n=begin\ndoc\n=end\nx = 1 # inline\n"],
      ["opt_enc_locked",    "\x08\x00\x03\x01".b, "# encoding: ASCII-8BIT\nx = \"\\x80\\xff\"\n"],
      ["opt_fsl_false",     "\x10\x00\x03\x01".b, "s = \"mutable \#{1 + 2}\"\n"],
      ["opt_fsl_true",      "\x30\x00\x03\x01".b, "s = \"frozen\" + 'lit'\n"],
      ["opt_cmd_nl_split",  "\x00\x1d\x03\x01".b, "puts $F.first if $. == 1\n"],
      ["opt_cmd_e",         "\x00\x02\x03\x01".b, "if /foo/ .. /bar/; print; end\n"],
      ["opt_cmd_x_main",    "\x04\x60\x03\x01".b, "junk before shebang\n#!ruby\nx = 1\n__END__\ndata\n"],
      ["opt_scope_fwd_all", "\x00\x00\xf7\x01".b, "bar(...); baz(*, **, &)\n"],
      ["opt_scope_depth2",  "\x00\x00\x7b\x01".b, "local_0 = 1; call(*, **)\n"],
      ["opt_neg_line",      "\x04\x00\x03\xff".b, "__LINE__ + 1\ndef m; __LINE__; end\n"],
      ["opt_stream_mode",   "\x40\x04\x03\x01".b, "def stream_fn(x)\n  x + 1\nend\n__END__\ntrailing\n"]
    ].freeze

    MRUBY_EXCLUDED_GEMS = %w[
      mruby-io mruby-socket mruby-sleep mruby-exit
      mruby-bin-mruby mruby-bin-mirb mruby-bin-mrbc
      mruby-bin-strip mruby-bin-debugger mruby-bin-config
    ].freeze

    MRUBY_RUNTIME_SEEDS = [
      ["rt_pack_unpack",   "[1, -2, 255, 65535].pack('cCs<L>').unpack('cCs<L>')\n['hello'].pack('m0').unpack1('m0')\n[0x1234, 3.14].pack('nG').unpack('nG')\n"],
      ["rt_set_ops",       "a = Set[1, 2, 3]; b = Set[2, 3, 4]\n(a | b); (a & b); (a - b); (a ^ b)\na.subset?(a | b); a.divide { |x| x % 2 }\n"],
      ["rt_time_ops",      "t = Time.utc(2024, 2, 29, 12, 34, 56, 789)\n[t.year, t.yday, t.wday, t.usec, (t + 60) - t, Time.at(0)]\n"],
      ["rt_range_ext",     "r = ('a'..'z'); [r.cover?('m'), r.cover?('b'..'d'), (1..10).size, (1..10).bsearch { |x| x >= 7 }, (1..10).step(3).to_a]\n"],
      ["rt_data_struct",   "P = Data.define(:x, :y); p1 = P.new(1, 2); p2 = p1.with(x: 9)\nS = Struct.new(:a, :b); s = S.new(3, 4); [p2.to_h, s.to_a]\n"],
      ["rt_fiber_enum",    "f = Fiber.new { |x| Fiber.yield(x + 1); x * 2 }\n[f.resume(3), f.resume, Enumerator.new { |g| g << 1; g << 2 }.take(2)]\n"],
      ["rt_objectspace",   "c = 0; ObjectSpace.each_object(String) { c += 1; break if c > 5 }\nObjectSpace.count_objects; GC.start\n"],
      ["rt_metaprog_mm",   "class M; def method_missing(m, *a, &b); [m, a]; end; def respond_to_missing?(m, i = false); true; end; end\nm = M.new; m.define_singleton_method(:g) { |x| x + 1 }; [m.foo(1, 2), m.g(3)]\n"],
      ["rt_coercions",     "class C; def to_int; 2; end; def to_str; 'ab'; end; def to_ary; [1, 2]; end; def coerce(o); [o, 3]; end; end\nc = C.new; [1 + c, 'x' + c, [10, 20, 30][c], *c]\n"],
      ["rt_sprintf",       "sprintf('%#08x %+08.2f %*.*s %p', 255, -3.5, 5, 2, 'abcd', [1, 2])\n"],
      ["rt_array_ext",     "a = [3, 1, 4, 1, 5]; [a.rotate(2), a.combination(2).to_a, a.each_cons(2).to_a, a.bsearch_index { |x| x >= 4 }, a.uniq]\n"],
      ["rt_string_ext",    "s = 'hello world'; [s.tr('a-z', 'A-Z'), s.squeeze('l'), s.byteslice(2, 4), s.rpartition('o'), s.center(15, '-')]\n"],
      ["rt_eval_binding",  "def mk(v); b = binding; b.local_variable_set(:k, v); b; end\nb = mk(41); [b.eval('k + 1'), eval('1 + 2', b), Class.new { class_eval('def f; 3; end') }.new.f]\n"],
      ["rt_inc_gc",        "GC.generational_mode = false; GC.interval_ratio = 100; GC.step_ratio = 100\n200.times { |i| [i.to_s, { k: i }] }\nGC.generational_mode = true\n"]
    ].freeze

    module_function

    def load_topology!
      topology_lib = File.join(__dir__, "topology.rb")
      return unless File.file?(topology_lib)

      require topology_lib
    rescue LoadError, SyntaxError
      # Minimal OSS-Fuzz builders may ship distro Ruby (< 3.0) that cannot parse
      # campaign_dsl.rb; corpus generation with explicit/env paths still works.
    end

    def load_regression_seeds(max_payload_size, include_cruby: false, include_mruby: false, root: File.join(FUZZ_ROOT, "seeds", "regressions"))
      return [] unless File.directory?(root)

      subdirs = ["prism"]
      subdirs << "cruby" if include_cruby
      subdirs << "mruby" if include_mruby

      seeds = []
      subdirs.each do |sub|
        dir = File.join(root, sub)
        next unless File.directory?(dir)

        Dir.glob(File.join(dir, "*.{txt,bin}")).sort.each do |path|
          next unless File.file?(path)

          raw = File.binread(path)
          next if raw.empty?

          name = "reg_#{sub}_#{File.basename(path, File.extname(path))}"
          if path.end_with?(".bin") && raw.bytesize >= 4
            hdr = raw.byteslice(0, 4)
            payload = raw.byteslice(4, max_payload_size) || "".b
            seeds << [name, hdr, payload]
          else
            seeds << [name, DEFAULT_HEADER, raw.byteslice(0, max_payload_size)]
          end
        end
      end
      seeds
    end

    def default_fixtures_dir(build_root:, corpus_src_id:, corpus_src_dir:)
      [
        ENV["CORPUS_FIXTURES_DIR"],
        ENV["PRISM_A_DIR"] && File.join(ENV["PRISM_A_DIR"], "test/prism/fixtures"),
        corpus_src_dir && File.join(corpus_src_dir, "test/prism/fixtures"),
        File.join(build_root, "targets", corpus_src_id, "test/prism/fixtures"),
        File.join(build_root, "targets/prism_a/test/prism/fixtures"),
        File.join(FUZZ_ROOT, "test/prism/fixtures")
      ].compact.find { |d| !d.empty? && File.directory?(d) }
    end

    def prism_available?
      return @prism_available unless @prism_available.nil?

      @prism_available = begin
        require "prism"
        defined?(::Prism) ? true : false
      rescue LoadError
        false
      end
    end

    def max_node_end_offset(node)
      max_end = node.location.end_offset
      stack = [node]
      until stack.empty?
        cur = stack.pop
        e = cur.location.end_offset
        max_end = e if e > max_end
        if cur.respond_to?(:closing_loc) && (cl = cur.closing_loc)
          ce = cl.end_offset
          max_end = ce if ce > max_end
        end
        cur.compact_child_nodes.each { |ch| stack << ch }
      end
      max_end
    end

    def split_line_chunks(bytes, max_len)
      return [bytes] if bytes.bytesize <= max_len

      chunks = []
      pos = 0
      total = bytes.bytesize
      while pos < total
        rem = total - pos
        if rem <= max_len
          chunks << bytes.byteslice(pos, rem)
          break
        end

        window = bytes.byteslice(pos, max_len)
        para = window.rindex("\n\n".b)
        nl = window.rindex("\n".b)
        take = if para && para >= max_len / 3
                 para + 2
               elsif nl && nl >= max_len / 3
                 nl + 1
               else
                 max_len
               end
        chunks << bytes.byteslice(pos, take)
        pos += take
      end
      chunks
    end

    def split_payload_chunks(bytes, max_len)
      return [bytes] if bytes.bytesize <= max_len

      if prism_available?
        stmts = begin
          ::Prism.parse(bytes).value&.statements&.body
        rescue StandardError
          nil
        end
        if stmts && stmts.size > 1
          slices = []
          prev = 0
          stmts.each_with_index do |stmt, idx|
            if idx == stmts.size - 1
              cut = bytes.bytesize
            else
              raw_end = max_node_end_offset(stmt)
              next_start = stmts[idx + 1].location.start_offset
              cut = [raw_end, next_start].min
              nl = bytes.index("\n".b, raw_end)
              cut = nl + 1 if nl && nl < next_start
            end
            next if cut <= prev

            slices << bytes.byteslice(prev, cut - prev)
            prev = cut
          end

          chunks = []
          cur = +"".b
          slices.each do |sl|
            if !cur.empty? && cur.bytesize + sl.bytesize <= max_len
              cur << sl
            else
              unless cur.empty?
                chunks << cur
                cur = +"".b
              end
              if sl.bytesize <= max_len
                cur = sl.dup
              else
                chunks.concat(split_line_chunks(sl, max_len))
              end
            end
          end
          chunks << cur unless cur.empty?
          return chunks unless chunks.empty?
        end
      end

      split_line_chunks(bytes, max_len)
    end

    def parse_options(argv)
      opts = { minimize: true, fixtures_dir: nil, mruby_dir: nil, ruby_dir: nil, output_dir: nil }
      remaining = argv.dup
      OptionParser.new do |parser|
        parser.banner = "Usage: corpus.rb [options] [OUTPUT_DIR]"
        parser.on("--fixtures-dir DIR", "Path to Prism test/prism/fixtures") { |v| opts[:fixtures_dir] = v }
        parser.on("--mruby-dir DIR", "Path to mruby source tree for test-suite seed extraction") { |v| opts[:mruby_dir] = v }
        parser.on("--ruby-dir DIR", "Path to CRuby source tree for bootstraptest seed extraction") { |v| opts[:ruby_dir] = v }
        parser.on("--no-minimize", "Copy generated seed files without running afl-cmin") do
          opts[:minimize] = false
        end
        parser.on("-h", "--help", "Show this help message") do
          puts parser
          exit 0
        end
      end.parse!(remaining)
      opts[:output_dir] = remaining[0]
      opts
    end

    def rewrite_mruby_assert_body(src_bytes)
      return src_bytes unless prism_available?

      parsed = begin
        ::Prism.parse(src_bytes)
      rescue StandardError
        return src_bytes
      end
      return src_bytes unless parsed.errors.empty? && parsed.value

      edits = []
      walk = lambda do |node|
        return unless node

        if node.is_a?(::Prism::CallNode) && node.receiver.nil?
          mname = node.name.to_s
          args = node.arguments&.arguments || []
          blk = node.block
          replacement = case mname
                        when "assert_equal", "assert_float"
                          args.size >= 2 ? "(#{args[0].slice}) == (#{args[1].slice})" : nil
                        when "assert_pack"
                          args.size >= 3 ? "((#{args[2].slice}).pack(#{args[0].slice}); (#{args[1].slice}).unpack(#{args[0].slice}))" : nil
                        when "assert_not_equal"
                          args.size >= 2 ? "(#{args[0].slice}) != (#{args[1].slice})" : nil
                        when "assert_true", "assert_false", "assert_nil"
                          args.size >= 1 ? args[0].slice : nil
                        when "assert_include"
                          args.size >= 2 ? "(#{args[0].slice}).include?(#{args[1].slice})" : nil
                        when "assert_not_include"
                          args.size >= 2 ? "!(#{args[0].slice}).include?(#{args[1].slice})" : nil
                        when "assert_kind_of"
                          args.size >= 2 ? "(#{args[1].slice}).is_a?(#{args[0].slice})" : nil
                        when "assert_operator"
                          args.size >= 3 ? "(#{args[0].slice}).public_send(#{args[1].slice}, #{args[2].slice})" : nil
                        when "assert_predicate"
                          args.size >= 2 ? "(#{args[0].slice}).public_send(#{args[1].slice})" : nil
                        when "assert_raise", "assert_raise_with_message"
                          if blk.is_a?(::Prism::BlockNode) && blk.body
                            "begin; #{blk.body.slice}; rescue; end"
                          end
                        when "assert_nothing_raised"
                          blk.body.slice if blk.is_a?(::Prism::BlockNode) && blk.body
                        when "skip"
                          "nil"
                        end
          if replacement
            edits << [node.location.start_offset, node.location.end_offset, replacement.b]
            return
          end
        end
        node.compact_child_nodes.each { |ch| walk.call(ch) }
      end
      walk.call(parsed.value)
      return src_bytes if edits.empty?

      out = src_bytes.b.dup
      edits.sort_by { |s, _e, _r| -s }.each do |s, e, rep|
        out[s...e] = rep
      end
      out
    end

    def extract_mruby_test_seeds(mruby_dir, max_payload_size)
      return [] unless mruby_dir && File.directory?(mruby_dir)

      patterns = [
        File.join(mruby_dir, "test", "t", "**", "*.rb"),
        File.join(mruby_dir, "mrbgems", "*", "test", "**", "*.rb")
      ]
      files = patterns.flat_map { |pat| Dir.glob(pat) }.select { |f| File.file?(f) }.sort
      seen = {}
      seeds = []

      files.each do |fpath|
        rel = fpath.delete_prefix("#{mruby_dir}/")
        if rel.start_with?("mrbgems/")
          gem_name = rel.split("/")[1]
          next if MRUBY_EXCLUDED_GEMS.include?(gem_name)
        end

        raw = File.binread(fpath)
        blocks = []
        if prism_available?
          parsed = begin
            ::Prism.parse(raw)
          rescue StandardError
            nil
          end
          if parsed&.value
            stack = [parsed.value]
            until stack.empty?
              cur = stack.pop
              if cur.is_a?(::Prism::CallNode) && cur.receiver.nil? && cur.name == :assert &&
                 cur.block.is_a?(::Prism::BlockNode) && cur.block.body
                blocks << cur.block.body.slice.b
                next
              end
              cur.compact_child_nodes.reverse_each { |ch| stack << ch }
            end
          end
        end
        blocks << raw if blocks.empty?

        base = rel.gsub(/[^a-zA-Z0-9.-]/, "_")
        blocks.each_with_index do |blk_src, bidx|
          rewritten = rewrite_mruby_assert_body(blk_src).strip
          next if rewritten.empty?

          chunks = split_payload_chunks(rewritten + "\n".b, max_payload_size)
          chunks.each_with_index do |chunk, cidx|
            next if chunk.strip.empty?

            digest = Digest::SHA256.hexdigest(chunk)
            next if seen[digest]

            seen[digest] = true
            suffix = chunks.size > 1 ? ".b#{bidx}.p#{cidx}.rb" : ".b#{bidx}.rb"
            seeds << ["mruby_#{base}#{suffix}", chunk]
          end
        end
      end

      seeds
    end

    CRUBY_RUNTIME_SEEDS = [
      ["cruby_jit_hot_loop", "def f(x, y); x + y * 2; end\ns = 0; 100.times { |i| s += f(i, i & 7) }\n"],
      ["cruby_jit_poly",     "class A; def m(x); x + 1; end; end\nclass B; def m(x); x * 2; end; end\n[A.new, B.new].cycle(30).map { |o| o.m(3) }\n"],
      ["cruby_ractor",       "r = Ractor.new(10) { |n| n * 4 }\nr.value\n"],
      ["cruby_thread_fiber", "f = Fiber.new { |x| Fiber.yield(x + 1); x + 2 }\nThread.new { [f.resume(1), f.resume] }.value\n"],
      ["cruby_tracepoint",   "tp = TracePoint.new(:call, :return) { |t| t.method_id }\ntp.enable { 10.times { |i| i.to_s } }\n"],
      ["cruby_gc_compact",   "a = (1..80).map { |i| \"s\#{i}\" * 4 }\nGC.compact\nGC.verify_internal_consistency\na.size\n"],
      ["cruby_refinement",   "module R; refine Integer do; def +(o); super(o) + 1; end; end; end\nusing R\n1 + 2\n"],
      ["cruby_marshal",      "d = Marshal.dump({ a: [1, 2.5, :sym, \"hi\", 1..3] })\nMarshal.load(d)\n"],
      ["cruby_data_pattern", "P = Data.define(:x, :y)\ncase P.new(1, 2)\nin P(x:, y:) if x < y then x + y\nend\n"],
      ["cruby_iseq",         "RubyVM::InstructionSequence.compile('1 + 2').eval\n"],
      ["cruby_regexp_icase", "r = /(\\w+|[a-z&&[^b]]+)\\1/i\n[r.to_s, r.match(\"ss\\u00df\\u0130\\u017f\"), \"aAaA\" =~ r]\n"],
      ["cruby_regexp_dyn",   "r = Regexp.new(\"(a|b){0,3}[a-z&&[^c]]+(?i:\\\\1)\")\n[r.to_s, Regexp.union(r, /(?<=a)b/u).match(\"aba\")]\n"],
      ["cruby_str_case_sb",  "[\"ISO-8859-1\", \"Windows-1252\", \"Windows-1251\"].map { |e| s = \"a\\x8a\\xdf\\xff\".b.force_encoding(e); [s.upcase, s.downcase, s.swapcase, s.capitalize] }\n"],
      ["cruby_str_case_uni", "s = \"\\u00df\\u0130\\u017f\\ufb00\\u0390\"\n[s.upcase, s.downcase, s.swapcase, s.capitalize, s.upcase(:turkic), s.downcase(:lithuanian), s.downcase(:fold)]\n"],
      ["cruby_box_eval",     "if defined?(Ruby::Box) && Ruby::Box.enabled?\n  b = Ruby::Box.new\n  b.eval(\"1 + 2\")\n  b.require(\"delegate\")\nend\n"],
      ["cruby_ractor_port",  "if defined?(Ractor::Port)\n  p = Ractor::Port.new\n  r = Ractor.new { :ok }\n  r.monitor(p)\n  [r.value, p.receive]\nend\n"],
      ["cruby_date_parse",   "require \"date\"\n[Date.parse(\"Jan 2026\"), Date.strptime(\"2026-12-08\", \"%Y-%m-%d\"), Date.jd(2451545).iso8601]\n"],
      ["cruby_marshal_enc",  "d = Marshal.dump([__ENCODING__, Encoding::ISO_8859_1, /a/i])\nMarshal.load(d)\n"],
      ["cruby_tp_fiber",     "f = Fiber.new { |x| Fiber.yield(x); x + 1 }\nTracePoint.new(:call, :b_call) { |tp| tp.self }.enable { [f.resume(1), f.resume] }\n"],
      ["cruby_jit_shift",    "def sh(a, b); [a << b, a >> b, a % b]; end\n10.times { |i| sh(i + 1, 2) }\n"],
      ["cruby_rescue_interp", "def g(x); \"\#{x rescue :err}\"; end\n[g(1), defined?(1 + 2)]\n"],
      ["cruby_coverage",     "require \"coverage\"\nCoverage.start(lines: true, branches: true, methods: true, eval: true)\neval(\"def _cv(x); x > 0 ? x : -x; end; _cv(1); _cv(-2)\")\n[Coverage.running?, Coverage.peek_result.size, Coverage.result.size]\n"],
      ["cruby_io_buffer",    "b = IO::Buffer.new(32)\nb.set_value(:U32, 0, 0x12345678)\nb.set_string(\"hello\", 8)\ns = b.slice(0, 16)\nb2 = IO::Buffer.for(\"abcd\".dup)\nb.copy(b2, 16)\n[b.get_value(:U32, 0), s.get_string(8, 5), b.resize(64).size, b.transfer.size]\n"],
      ["cruby_psych",        "require \"psych\"\nd = Psych.dump({ \"a\" => [1, true, \"hi\"], \"b\" => { \"c\" => 2.5 } })\n[Psych.safe_load(d), Psych.parse_stream(\"---\\n- 1\\n---\\n- 2\\n\").children.size]\n"],
      ["cruby_openssl",      "require \"openssl\"\nder = OpenSSL::ASN1::Sequence.new([OpenSSL::ASN1::Integer.new(42), OpenSSL::ASN1::UTF8String.new(\"hi\")]).to_der\n[OpenSSL::ASN1.decode(der).value.size, OpenSSL::BN.new(12345).mod_exp(3, 97).to_i, OpenSSL::Cipher.new(\"aes-128-cbc\").name]\n"],
      ["cruby_ast",          "a = RubyVM::AbstractSyntaxTree.parse(\"def f(x); x + 1; end\", keep_tokens: true)\n[a.type, a.children.size, a.tokens.size]\n"],
      ["cruby_scheduler",    "class S\n  def block(*); end; def unblock(*); end; def kernel_sleep(*); end; def io_wait(*); end; def fiber_interrupt(*); end\n  def fiber(&b); f = Fiber.new(blocking: false, &b); f.resume; f; end\nend\nFiber.set_scheduler(S.new)\nFiber.schedule { sleep(0) }\nFiber.set_scheduler(nil)\n"],
      ["cruby_callcc",       "require \"continuation\"\nc = nil\nv = callcc { |k| c = k; 1 }\nc.call(2) if v == 1\nv\n"],
      ["cruby_weakmap",      "m = ObjectSpace::WeakMap.new\nkm = ObjectSpace::WeakKeyMap.new\nk = +\"k\"\nm[k] = 1; km[k] = 2\n[m[k], km[k], m.size]\n"],
      ["cruby_zlib_gzip",    "require \"stringio\"; require \"zlib\"\nio = StringIO.new\nZlib::GzipWriter.wrap(io) { |gz| gz.write(\"hello world\") }\n[Zlib::GzipReader.new(StringIO.new(io.string)).read, Zlib.crc32(\"abc\"), Zlib.adler32(\"abc\")]\n"],
      ["cruby_digest_cgi",   "require \"digest\"; require \"cgi/escape\"; require \"erb/escape\"\n[Digest::SHA256.hexdigest(\"abc\"), Digest::MD5.digest(\"abc\").bytesize, CGI.escapeHTML(\"<b>a&b</b>\"), ERB::Escape.html_escape(\"<x>\")]\n"],
      ["cruby_openssl_sym",  "o=OpenSSL; c=o::Cipher.new(\"aes-128-gcm\").encrypt; k=\"0\"*16; c.key=k; c.iv=\"1\"*12\nct=c.update(\"hi\")+c.final\n[ct.size, c.auth_tag.size, o::HMAC.digest(\"SHA256\",k,\"hi\").size, o::KDF.pbkdf2_hmac(\"p\",salt:\"s\",iterations:2,length:8,hash:\"SHA256\").size]\n"],
      ["cruby_openssl_pkey", "p=OpenSSL::PKey; k=p.new_raw_private_key(\"ED25519\",\"0\"*32); s=k.sign(nil,\"hi\")\nx=p.new_raw_private_key(\"X25519\",\"1\"*32); u=p.read(x.public_to_der)\n[k.verify(nil,s,\"hi\"), p.read(k.public_to_der).verify(nil,s,\"hi\"), x.derive(u).size]\n"],
      ["cruby_openssl_x509", "x=OpenSSL::X509; k=OpenSSL::PKey.new_raw_private_key(\"ED25519\",\"0\"*32); c=x::Certificate.new\nc.version=2; c.serial=1; c.subject=c.issuer=x::Name.parse(\"/CN=a\"); c.public_key=k\nc.not_before=c.not_after=Time.at(0); c.sign(k,nil); x::Certificate.new(c.to_der).verify(k)\n"],
      ["cruby_openssl_ext",  "x=OpenSSL::X509; k=OpenSSL::PKey.new_raw_private_key(\"ED25519\",\"0\"*32); r=x::Request.new\nr.subject=x::Name.parse(\"/CN=a\"); r.public_key=k; r.sign(k,nil)\ne=x::ExtensionFactory.new.create_extension(\"basicConstraints\",\"CA:TRUE\",true)\n[r.verify(k), e.to_der.size]\n"],
      ["cruby_prism_ext",    "r = Prism.parse(\"def f(x); x + 1; end\")\n[r.value.slice, Prism.lex(\"a + 1\").value.size, Prism.parse_comments(\"# hi\\n1\").size, Prism.load(\"1+2\", Prism.dump(\"1+2\")).value.slice]\n"],
      ["cruby_pathname_fnm", "p = Pathname.new(\"/a/b/../c.rb\")\n[p.cleanpath.to_s, p.sub_ext(\".c\").to_s, p.split.size, p.relative_path_from(Pathname.new(\"/a\")).to_s, File.fnmatch?(\"a/{b,c}*.rb\", \"a/bar.rb\", File::FNM_EXTGLOB)]\n"],
      ["cruby_digest_more",  "[Digest::RMD160.hexdigest(\"abc\"), Digest::BLAKE3.hexdigest(\"abc\"), Digest.bubblebabble(\"abc\"), Digest::CRC32.hexdigest(\"abc\")]\n"],
      ["cruby_zlib_stream",  "z = Zlib::Deflate.new(6, 15); z.set_dictionary(\"abc\"); d = z.deflate(\"abcdef\", Zlib::FINISH); z.close\ni = Zlib::Inflate.new(15)\nbegin; i.inflate(d); rescue Zlib::NeedDict; i.set_dictionary(\"abc\"); i.inflate(\"\"); end\n"],
      ["cruby_cgi_escape",   "[CGI.escapeURIComponent(\"a b+c/d\"), CGI.unescapeURIComponent(\"a%20b\"), CGI.unescapeHTML(\"&lt;a&gt;&#65;&#x42;\"), CGI.escapeElement(\"<b>x</b>\", \"b\")]\n"],
      ["cruby_io_buf_ops",   "a = IO::Buffer.new(16); b = IO::Buffer.new(16)\na.clear(0x55); b.clear(0x0f); a.set_values([:U16, :u16], 0, [1, 2])\na.and!(b); a.or!(b); a.xor!(b); a.not!\n[a.values(:U32, 0, 2), a.hexdump.size, a.free]\n"],
      ["cruby_onigmo_dark",  "[/(?~(?~a))/.match(\"ba\"), /(?<a>x)(?(<a>)y|z)/.match(\"xy\"), /\\A(?<a>a\\g<a>b|)\\z/.match(\"aabb\"), /(?<=a|bb)\\K(?<a>.)\\k<a+0>/.match(\"bbcc\"), /(?<a>x)|(?<a>y)\\k<a>/.match(\"yy\")]\n"],
      ["cruby_onigmo_to",    "r = Regexp.new(\"(a+)+\\\\1$\", timeout: 0.0001)\n[Regexp.linear_time?(r), Regexp.linear_time?(/a+b/), (r.match(\"a\" * 40 + \"b\") rescue :to)]\n"],
      ["cruby_re_enc_inv",   "s1 = \"\\xff\\xfe\\xc0\".b.force_encoding(\"UTF-8\"); s2 = \"\\x00a\\xdf\".b.force_encoding(\"UTF-16BE\"); s3 = \"\\x81a\".b.force_encoding(\"Shift_JIS\")\n[/\\X/ =~ \"e\\u0301\", /(?i:\\u00df)/ =~ \"SS\", [s1, s2, s3].map { |s| s.valid_encoding? }]\n"],
      ["cruby_match_write",  "s = \"ab\"\n/(?<a>.)(?<a>.)/ =~ s; /(?<\u3042>.)/ =~ s; d = defined?(/(?<_m>.)/ =~ s)\nf = if /(?<x>a)/ =~ s .. /(?<y>b)/ =~ s then [x, y] end\n[a, \u3042, d, f]\n"],
      ["cruby_matchdata_gc", "s = +\"abcd\"; (s.gsub!(/(?<a>.)/) { s.clear if $~[:a] == \"b\"; GC.compact; $~[:a].upcase } rescue nil)\nm = /(?<a>\\w+)(?<b>\\d+)/.match(\"ab12\").dup\n[m.byteoffset(1), m.named_captures(symbolize_names: true), m.deconstruct_keys([:a])]\n"]
    ].freeze

    def extract_cruby_test_seeds(ruby_dir, max_payload_size)
      return [] unless ruby_dir && File.directory?(ruby_dir)

      files = Dir.glob(File.join(ruby_dir, "bootstraptest", "test_*.rb")).select { |f| File.file?(f) }.sort
      seen = {}
      seeds = []

      files.each do |fpath|
        rel = fpath.delete_prefix("#{ruby_dir}/")
        raw = File.binread(fpath)
        snippets = []
        raw.scan(/assert_(?:equal|normal_exit|finish)\s*\(?[^%\n]*%q([\{\[\(\|])(.*?)(?:[\}\]\)\|])/m) do |_, body|
          snippets << body
        end
        raw.scan(/<<[~-]?['"]?(\w+)['"]?\n(.*?)\n\s*\1\b/m) do |_, body|
          snippets << body if body.bytesize >= 4 && body.bytesize <= max_payload_size * 2
        end

        base = rel.gsub(/[^a-zA-Z0-9.-]/, "_")
        snippets.each_with_index do |snip, sidx|
          clean = snip.strip
          next if clean.empty?

          chunks = split_payload_chunks(clean + "\n".b, max_payload_size)
          chunks.each_with_index do |chunk, cidx|
            next if chunk.strip.empty?

            digest = Digest::SHA256.hexdigest(chunk)
            next if seen[digest]

            seen[digest] = true
            suffix = chunks.size > 1 ? ".s#{sidx}.p#{cidx}.rb" : ".s#{sidx}.rb"
            seeds << ["cruby_#{base}#{suffix}", chunk]
          end
        end
      end

      seeds
    end

    def run(argv = ARGV)
      parsed = parse_options(argv)
      load_topology!

      topo = defined?(RubyFuzzer::Topology) ? RubyFuzzer::Topology.discover(start_dir: FUZZ_ROOT) : nil
      ws = (topo && defined?(RubyFuzzer::Topology)) ? RubyFuzzer::Topology.workspace_paths(topo, fuzz_root: FUZZ_ROOT) : nil
      corp_gen = topo&.dig("generators")&.values&.find { |g| g.is_a?(Hash) && g["kind"] == "corpus" }
      corpus_src_id = corp_gen&.dig("source") || topo&.dig("coverage", "source") || "prism_a"
      corpus_src_dir = topo&.dig("sources", corpus_src_id, "path")
      corpus_fuzzer = corp_gen&.dig("fuzzer")
      build_root = ws ? ws[:build_dir] : File.join(FUZZ_ROOT, "tmp", "fuzz", "build")

      minimize = parsed[:minimize]
      fixtures_dir = parsed[:fixtures_dir] || default_fixtures_dir(
        build_root: build_root,
        corpus_src_id: corpus_src_id,
        corpus_src_dir: corpus_src_dir
      )
      mruby_dir = parsed[:mruby_dir] || ENV["CORPUS_MRUBY_DIR"]
      mruby_dir = nil if mruby_dir && mruby_dir.strip.empty?
      ruby_dir = parsed[:ruby_dir] || ENV["CORPUS_RUBY_DIR"]
      ruby_dir = nil if ruby_dir && ruby_dir.strip.empty?
      output_dir = File.absolute_path(parsed[:output_dir] || (ws ? ws[:corpus_dir] : File.join(FUZZ_ROOT, "tmp/fuzz/corpus")))
      env_max = ENV["FUZZ_MAX_INPUT_SIZE"].to_s.strip
      topo_max = corp_gen&.dig("max_input_size") || topo&.dig("defaults", "max_input_size")
      max_input_size = Integer(!env_max.empty? ? env_max : (topo_max || 1024))
      # max_input_size bounds the Ruby source payload; the 4-byte option header is prepended on top.
      max_payload_size = [max_input_size, 1].max

      default_fuzz_bin = if corpus_fuzzer
                           fspec_bin = topo&.dig("fuzzers", corpus_fuzzer, "binary")
                           fspec_bin ? File.expand_path(fspec_bin, FUZZ_ROOT) : File.join(build_root, File.basename(corpus_fuzzer))
                         else
                           File.join(build_root, "fuzz")
                         end
      FileUtils.mkdir_p(File.dirname(output_dir))
      executable = ENV.fetch("CORPUS_FUZZ_BIN", default_fuzz_bin)
      executable = File.absolute_path(executable) if minimize
      has_fixtures = fixtures_dir && File.directory?(fixtures_dir)
      FileUtils.mkdir_p(output_dir) unless has_fixtures

      puts "Generating corpus in directory: #{output_dir}"
      puts "------------------------------------------------"

      staging_dir = "#{output_dir}.tmp.#{Process.pid}"
      FileUtils.rm_rf(staging_dir)

      begin
        Dir.mktmpdir do |tmpdir|
          count = 0

          if has_fixtures
            Dir.chdir(fixtures_dir) do
              Dir.glob("**/*.txt") do |filename|
                next if File.directory?(filename)
                # Skip spanning_heredoc.txt until ruby/prism#4364 (duplicate InterpolatedSymbolNode
                # part locations across heredoc + %i/%I) is fixed so initial seed replay and afl-cmin pass.
                next if filename == "spanning_heredoc.txt"

                base = filename.gsub(/[^a-zA-Z0-9.-]/, "_")
                chunks = split_payload_chunks(File.binread(filename), max_payload_size)
                chunks.each_with_index do |chunk, idx|
                  suffix = chunks.size > 1 ? ".part#{idx}.rb" : ".rb"
                  target_filename = File.join(tmpdir, "#{base}#{suffix}")
                  File.binwrite(target_filename, DEFAULT_HEADER + chunk)
                  count += 1
                end
                puts "✅ Generated: #{base} (#{chunks.size} chunk#{'s' if chunks.size != 1})"
              end
            end
          end

          if mruby_dir && File.directory?(mruby_dir)
            mruby_seeds = extract_mruby_test_seeds(mruby_dir, max_payload_size)
            mruby_seeds.each do |name, chunk|
              File.binwrite(File.join(tmpdir, name), DEFAULT_HEADER + chunk)
              count += 1
            end
            puts "✅ Generated: #{mruby_seeds.size} mruby test-suite seed(s) from #{mruby_dir}"

            MRUBY_RUNTIME_SEEDS.each do |name, snippet|
              payload = snippet.b.byteslice(0, max_payload_size)
              File.binwrite(File.join(tmpdir, "#{name}.rb"), DEFAULT_HEADER + payload)
              count += 1
            end
            puts "✅ Generated: #{MRUBY_RUNTIME_SEEDS.size} curated mruby runtime seed(s)"

            if max_payload_size >= 2048
              ext_seeds = [
                ["rt_ext_locals_260", (0..259).map { |i| "v#{i}=#{i}" }.join(";") + ";v259\n"],
                ["rt_ext_syms_260", "[" + (0..259).map { |i| ":s#{i}" }.join(",") + "].size\n"],
                ["rt_ext_pool_260", "[" + (0..259).map { |i| "\"p#{i}\"" }.join(",") + "].size\n"]
              ]
              ext_seeds.each do |name, snippet|
                payload = snippet.b.byteslice(0, max_payload_size)
                File.binwrite(File.join(tmpdir, "#{name}.rb"), DEFAULT_HEADER + payload)
                count += 1
              end
              puts "✅ Generated: #{ext_seeds.size} wide-operand (OP_EXT1/2/3) mruby seed(s)"
            end
          end

          if ruby_dir && File.directory?(ruby_dir)
            cruby_seeds = extract_cruby_test_seeds(ruby_dir, max_payload_size)
            cruby_seeds.each do |name, chunk|
              File.binwrite(File.join(tmpdir, name), DEFAULT_HEADER + chunk)
              count += 1
            end
            puts "✅ Generated: #{cruby_seeds.size} CRuby bootstraptest seed(s) from #{ruby_dir}"

            CRUBY_RUNTIME_SEEDS.each do |name, snippet|
              payload = snippet.b.byteslice(0, max_payload_size)
              File.binwrite(File.join(tmpdir, "#{name}.rb"), DEFAULT_HEADER + payload)
              count += 1
            end
            puts "✅ Generated: #{CRUBY_RUNTIME_SEEDS.size} curated CRuby runtime seed(s)"
          end

          reg_seeds = load_regression_seeds(
            max_payload_size,
            include_cruby: !!(ruby_dir && File.directory?(ruby_dir)),
            include_mruby: !!(mruby_dir && File.directory?(mruby_dir))
          )
          reg_seeds.each do |name, hdr, payload|
            File.binwrite(File.join(tmpdir, "#{name}.rb"), hdr + payload)
            count += 1
          end
          puts "✅ Generated: #{reg_seeds.size} fixed-bug regression seed(s) from seeds/regressions/" unless reg_seeds.empty?

          OPTION_SEED_VARIANTS.each do |name, hdr, snippet|
            payload = snippet.b.byteslice(0, max_payload_size)
            target_filename = File.join(tmpdir, "#{name}.rb")
            File.binwrite(target_filename, hdr + payload)
            puts "✅ Generated: #{target_filename}"
            count += 1
          end

          if max_payload_size >= 1024
            buf_seed = "x = \"" + ("a" * 1017) + "\"\n"
            target_filename = File.join(tmpdir, "opt_buffer_1024_boundary.rb")
            File.binwrite(target_filename, DEFAULT_HEADER + buf_seed.b.byteslice(0, max_payload_size))
            puts "✅ Generated: #{target_filename}"
            count += 1
          end

          if max_payload_size >= 2049
            arena_seed = "x = \"" + ("a" * 2042) + "\"\n"
            target_filename = File.join(tmpdir, "opt_arena_2049_boundary.rb")
            File.binwrite(target_filename, DEFAULT_HEADER + arena_seed.b.byteslice(0, max_payload_size))
            puts "✅ Generated: #{target_filename}"
            count += 1
          end

          if max_payload_size >= 4096
            long_stream = if max_payload_size >= 4120
                            ("x" * 4095) + "\nfoo\n__END__\nbar\n"
                          else
                            ("x" * 4095) + "\n"
                          end
            target_filename = File.join(tmpdir, "opt_stream_long_line.rb")
            File.binwrite(target_filename, "\x40\x00\x03\x01".b + long_stream.b.byteslice(0, max_payload_size))
            puts "✅ Generated: #{target_filename}"
            count += 1

            if max_payload_size >= 4112
              split_end = ("#" * 4095) + "__END__\nx = 1\n"
              end_filename = File.join(tmpdir, "opt_stream_fgets_split_end.rb")
              File.binwrite(end_filename, "\x40\x00\x03\x01".b + split_end.b.byteslice(0, max_payload_size))
              puts "✅ Generated: #{end_filename}"
              count += 1
            end
          end

          base_content = <<~RUBY
            foo = "abc"
            bar = "ü"
            baz = "€"
            qux = "あ"
            puts [foo, bar, baz, qux]
          RUBY

          Encoding.list.each do |target_enc|
            next if target_enc.dummy?

            encoded_body = base_content.encode(target_enc, invalid: :replace, undef: :replace, replace: "")
            magic_comment = "# encoding: #{target_enc.name}\n".encode(target_enc)
            full_script = (magic_comment + encoded_body).b.byteslice(0, max_payload_size)

            safe_name = target_enc.name.gsub(/[^a-zA-Z0-9.-]/, "_")
            filename = File.join(tmpdir, "corpus_#{safe_name}.rb")

            File.binwrite(filename, DEFAULT_HEADER + full_script)
            puts "✅ Generated: #{filename}"
            count += 1
          rescue Encoding::UndefinedConversionError
            puts "⚠️  Skipped:   #{target_enc.name} (cannot represent all characters)"
          rescue Encoding::ConverterNotFoundError
            puts "❌ Error:     #{target_enc.name} (converter not found)"
          end

          puts "------------------------------------------------"
          FileUtils.mkdir_p(staging_dir)
          if minimize
            puts "Total corpus size: #{count} files. Now minimizing"
            cmin_env = {}
            if mruby_dir && File.directory?(mruby_dir)
              cmin_env["FUZZ_MRUBY_PRELUDE"] = ENV.fetch("FUZZ_MRUBY_PRELUDE", "1")
              cmin_env["FUZZ_MRUBY_MAX_OPS"] = ENV.fetch("FUZZ_MRUBY_MAX_OPS", "5000")
              cmin_env["FUZZ_MRUBY_MAX_ALLOC_MB"] = ENV.fetch("FUZZ_MRUBY_MAX_ALLOC_MB", "1")
            end
            if ruby_dir && File.directory?(ruby_dir)
              cmin_env["FUZZ_CRUBY_ENGINE"] = ENV.fetch("FUZZ_CRUBY_ENGINE", "interp")
              cmin_env["FUZZ_CRUBY_MAX_OPS"] = ENV.fetch("FUZZ_CRUBY_MAX_OPS", "20000")
              cmin_env["FUZZ_CRUBY_TIMEOUT_MS"] = ENV.fetch("FUZZ_CRUBY_TIMEOUT_MS", "200")
            end
            system(cmin_env, "afl-cmin", "-o", staging_dir, "-i", tmpdir, "--", executable, "@@", exception: true)
          else
            puts "Total corpus size: #{count} files. Skipping minimization (--no-minimize)"
            FileUtils.cp_r(File.join(tmpdir, "."), staging_dir)
          end
          FileUtils.rm_rf(output_dir)
          File.rename(staging_dir, output_dir)
        end
      ensure
        FileUtils.rm_rf(staging_dir)
      end
    end
  end
end

if __FILE__ == $PROGRAM_NAME
  RubyFuzzer::Corpus.run(ARGV)
end
