# frozen_string_literal: true

require "base64"
require "json"
require "open3"

module FuzzTriage
  # Lowers parse.y and Prism bytecode through CRuby's ZJIT Initial HIR (SSA),
  # applies sound CFG/DCE/algebraic normalizations, and checks whether two
  # differing YARV disassemblies are semantically equivalent.
  module HirEquiv
    extend self

    PURE_OPS = %w[Const RefineType].freeze
    SKIP_GUARD = "__zjit_hir_skip_guard__"
    MAGIC_COMMENT_RE = /\A(?:#!.*|#\s*(?:-\*-\s*)?(?:en)?coding\s*[:=]|#\s*(?:frozen_string_literal|warn_indent|shareable_constant_value)\s*:)/i

    @zjit_support_cache = {}
    @zjit_cache_mutex = Mutex.new

    def enabled?
      ENV["TRIAGE_HIR_EQUIV"] != "0"
    end

    def zjit_available?(ruby_bin, timeout_sec: 5.0)
      return false unless enabled?
      return false if ruby_bin.nil? || ruby_bin.to_s.empty?

      @zjit_cache_mutex.synchronize do
        return @zjit_support_cache[ruby_bin] if @zjit_support_cache.key?(ruby_bin)
      end

      res = if defined?(FuzzExplain) && FuzzExplain.respond_to?(:run_with_timeout)
              FuzzExplain.run_with_timeout(
                [ruby_bin, "--zjit", "--zjit-call-threshold=1", "--zjit-num-profiles=0", "-e", ""],
                timeout_sec: timeout_sec
              )
            else
              _o, _e, st = Open3.capture3(ruby_bin, "--zjit", "--zjit-call-threshold=1", "--zjit-num-profiles=0", "-e", "")
              { timed_out: false, exitstatus: st.exitstatus }
            end
      ok = !res[:timed_out] && res[:exitstatus] == 0
      @zjit_cache_mutex.synchronize { @zjit_support_cache[ruby_bin] = ok }
      ok
    rescue StandardError
      false
    end

    # Splits leading shebang / magic comment lines so they stay at the top of
    # the eval'd buffer, then wraps the body in a guarded method that compiles
    # under ZJIT without executing the fuzzed code.
    def wrap_source_for_hir(code, fn_name)
      raw = code.dup.force_encoding(Encoding::BINARY)
      header = +"".b
      rest = raw
      while rest.start_with?("#".b)
        nl = rest.index("\n".b)
        line = nl ? rest.byteslice(0, nl + 1) : rest
        break unless line.encode(Encoding::UTF_8, invalid: :replace, undef: :replace) =~ MAGIC_COMMENT_RE

        header << line
        rest = nl ? (rest.byteslice(nl + 1..) || "".b) : "".b
      end
      "#{header}def #{fn_name}(#{SKIP_GUARD})\nreturn if #{SKIP_GUARD};\n#{rest}\nend\n#{fn_name}(true)\n".b
    end

    BATCH_HIR_WORKER_SCRIPT = <<~'RUBY'.freeze
      require "base64"
      require "json"
      require "prism"
      require "timeout"

      SKIP_GUARD = "__zjit_hir_skip_guard__"
      MAGIC_RE = /\A(?:#!.*|#\s*(?:-\*-\s*)?(?:en)?coding\s*[:=]|#\s*(?:frozen_string_literal|warn_indent|shareable_constant_value)\s*:)/i

      def safe_wrapped_ast?(wrapped, fn_sym)
        pr = Prism.parse(wrapped)
        return false unless pr.errors.empty?

        body = pr.value.statements&.body
        return false unless body.is_a?(Array) && body.size == 2
        return false unless body[0].is_a?(Prism::DefNode) && body[0].name == fn_sym
        return false unless body[1].is_a?(Prism::CallNode) && body[1].name == fn_sym

        def_body = body[0].body
        first_stmt = def_body.is_a?(Prism::StatementsNode) ? def_body.body.first : nil
        return false unless first_stmt.is_a?(Prism::IfNode)
        return false unless first_stmt.predicate.is_a?(Prism::LocalVariableReadNode) &&
                            first_stmt.predicate.name == SKIP_GUARD.to_sym

        true
      end

      items = JSON.parse($stdin.read)
      items.each_with_index do |pair, idx|
        b64 = pair[1]
        raw = Base64.strict_decode64(b64)
        header = +"".b
        rest = raw
        while rest.start_with?("#".b)
          nl = rest.index("\n".b)
          line = nl ? rest.byteslice(0, nl + 1) : rest
          break unless line.encode(Encoding::UTF_8, invalid: :replace, undef: :replace) =~ MAGIC_RE

          header << line
          rest = nl ? (rest.byteslice(nl + 1..) || "".b) : "".b
        end
        fn = "__hir_#{idx}"
        wrapped = "#{header}def #{fn}(#{SKIP_GUARD})\nreturn if #{SKIP_GUARD};\n#{rest}\nend\n#{fn}(true)\n".b
        begin
          Timeout.timeout(2.0) do
            # Defense-in-depth: refuse to eval unless raw compiles standalone
            # and the wrapped AST has exactly [DefNode(fn), CallNode(fn)] with
            # the skip-guard return as its first statement.
            RubyVM::InstructionSequence.compile(raw, "(hir_raw_#{idx})", "(hir_raw_#{idx})", 1)
            next unless safe_wrapped_ast?(wrapped, fn.to_sym)

            iseq = RubyVM::InstructionSequence.compile(wrapped, "(hir_#{idx})", "(hir_#{idx})", 1)
            iseq.eval
          end
        rescue SyntaxError, ScriptError, StandardError, SystemStackError, Timeout::Error
          # Uncompilable inside def (e.g., top-level BEGIN{}) -> omitted from HIR output
        end
      end
    RUBY

    def extract_batch_hirs(combined_output)
      hirs = {}
      combined_output.to_s.scan(/(Initial HIR:\nfn __hir_(\d+)@.*?(?=\nOptimized HIR:|\nInitial HIR:|\z))/m) do |block, idx_str|
        hirs[idx_str.to_i] ||= block.strip
      end
      hirs
    end

    def parse_hir(text)
      blocks = {}
      order = []
      cur = nil
      text.each_line do |raw|
        line = raw.rstrip
        next if line.empty? || line.start_with?("Initial HIR:", "fn ")

        if line =~ /\A(bb\d+)\(([^)]*)\):\z/
          bb = Regexp.last_match(1)
          params = Regexp.last_match(2).split(",").map(&:strip).reject(&:empty?).map { |p| p.split(":").first }
          cur = { name: bb, params: params, insns: [] }
          blocks[bb] = cur
          order << bb
        elsif cur
          clean = line.strip.sub(/\s+#.*$/, "")
          next if clean.empty? || clean.start_with?("PatchPoint NoEPEscape(")

          cur[:insns] << clean
        end
      end
      [blocks, order]
    end

    def subst_vars(str, mapping)
      return str if mapping.empty?

      str.gsub(/\bv\d+\b/) { |v| mapping.fetch(v, v) }
    end

    # Returns [status, payload] where status is:
    #   :ok         - normalized HIR string with no opaque VALUE(0x...) pointers
    #   :ok_ptr     - normalized HIR string containing VALUE(<ptr>) placeholders
    #   :side_exit  - ZJIT bailed out with SideExit
    #   :child_iseq - contains an unlowered child block ISeq pointer in Send
    #   :no_hir     - HIR was nil or empty
    def normalize_hir(text)
      return [:no_hir, nil] if text.nil? || text.empty?
      return [:side_exit, text.scan(/SideExit[^\n]*/).uniq.first] if text.include?("SideExit")
      return [:child_iseq, "child_iseq_ptr"] if text =~ /\bSend\b[^\n]*\b0x[0-9a-fA-F]+\b/

      blocks, order = parse_hir(text)
      return [:no_hir, nil] if order.empty?

      has_ptr = text.include?("VALUE(0x")

      # 1. Single-predecessor unconditional Jump merging (to fixpoint)
      loop do
        preds = Hash.new { |h, k| h[k] = [] }
        blocks.each do |bb, b|
          b[:insns].each do |ins|
            ins.scan(/\bbb\d+\b/).each { |tgt| preds[tgt] << bb }
          end
        end

        merged = false
        order.each do |bb|
          b = blocks[bb]
          next unless b && !b[:insns].empty?

          last = b[:insns].last
          next unless last =~ /\AJump (bb\d+)\(([^)]*)\)\z/

          tgt = Regexp.last_match(1)
          next if tgt == bb || !blocks[tgt]
          next unless preds[tgt].size == 1

          args = Regexp.last_match(2).split(",").map(&:strip).reject(&:empty?)
          tb = blocks[tgt]
          next unless args.size == tb[:params].size

          mapping = tb[:params].zip(args).to_h
          b[:insns].pop
          tb[:insns].each { |ins| b[:insns] << subst_vars(ins, mapping) }
          blocks.delete(tgt)
          order.delete(tgt)
          merged = true
          break
        end
        break unless merged
      end

      # 2. Sound local algebraic rewrites:
      #    (a) 1-arg StringConcat(v) -> StringCopy(v)
      #    (b) Fresh NewArray(a...) + [pure Const/LoadField/GuardNoBitsSet(RUBY_FL_FREEZE)] + ArrayPush(arr, b)
      #        -> NewArray(a..., b)
      blocks.each_value do |b|
        b[:insns].map! do |ins|
          if ins =~ /\A(v\d+:StringExact) = StringConcat (v\d+)\z/
            "#{Regexp.last_match(1)} = StringCopy #{Regexp.last_match(2)}"
          else
            ins
          end
        end

        fold_fresh_array_pushes!(b[:insns])
      end

      # 3. Dead pure-instruction elimination + unused block-parameter pruning
      loop do
        uses = Hash.new(0)
        blocks.each_value do |b|
          b[:insns].each do |ins|
            rhs = ins.include?(" = ") ? ins.split(" = ", 2).last : ins
            rhs.scan(/\bv\d+\b/).each { |v| uses[v] += 1 }
          end
        end

        changed = false
        blocks.each_value do |b|
          before = b[:insns].size
          b[:insns].reject! do |ins|
            if ins =~ /\A(v\d+):[^ ]+ = (\w+)/
              v = Regexp.last_match(1)
              op = Regexp.last_match(2)
              (PURE_OPS.include?(op) || (op == "LoadField" && ins.include?(":RBASIC_FLAGS"))) && uses[v] == 0
            else
              false
            end
          end
          changed = true if b[:insns].size != before
        end

        blocks.each do |bb, b|
          keep = b[:params].each_index.select { |i| uses[b[:params][i]] > 0 }
          next if keep.size == b[:params].size

          b[:params] = keep.map { |i| b[:params][i] }
          blocks.each_value do |ob|
            ob[:insns].map! do |ins|
              ins.gsub(/\b#{Regexp.escape(bb)}\(([^)]*)\)/) do
                args = Regexp.last_match(1).split(",").map(&:strip)
                "#{bb}(#{keep.map { |i| args[i] }.join(', ')})"
              end
            end
          end
          changed = true
        end

        break unless changed
      end

      # 4. Canonical alpha-renaming of bbN and vN
      bb_map = {}
      v_map = {}
      order.each_with_index { |bb, i| bb_map[bb] = "B#{i}" }
      next_v = 0
      rename_v = ->(v) { v_map[v] ||= "V#{(next_v += 1) - 1}" }

      lines = []
      order.each do |bb|
        b = blocks[bb]
        params = b[:params].map { |p| rename_v.call(p) }.join(", ")
        lines << "#{bb_map[bb]}(#{params}):"
        b[:insns].each do |ins|
          s = ins.gsub(/VALUE\(0x[0-9a-fA-F]+\)/, "VALUE(<ptr>)")
          s = s.gsub(/\bbb\d+\b/) { |m| bb_map.fetch(m, m) }
          s = s.gsub(/\bv\d+\b/) { |m| rename_v.call(m) }
          lines << "  #{s}"
        end
      end

      [has_ptr ? :ok_ptr : :ok, lines.join("\n")]
    end

    def fold_fresh_array_pushes!(insns)
      loop do
        folded = false
        i = 0
        while i < insns.size
          if insns[i] =~ /\A(v\d+):ArrayExact = NewArray(?:\s+(.*))?\z/
            arr_var = Regexp.last_match(1)
            arr_args = Regexp.last_match(2).to_s.strip
            j = i + 1
            guard_indices = []
            safe = true
            while j < insns.size
              cur = insns[j]
              if cur =~ /\AArrayPush #{Regexp.escape(arr_var)}, (v\d+)\z/
                pushed_var = Regexp.last_match(1)
                new_args = arr_args.empty? ? pushed_var : "#{arr_args}, #{pushed_var}"
                # Place the folded NewArray at j (after any intervening Const
                # defining pushed_var) so SSA def-before-use order is preserved.
                insns[j] = "#{arr_var}:ArrayExact = NewArray #{new_args}"
                ([i] + guard_indices).sort.reverse_each { |gi| insns.delete_at(gi) }
                folded = true
                break
              elsif cur =~ /\A(v\d+):[^ ]+ = (?:Const|RefineType)\b/
                j += 1
              elsif cur =~ /\A(v\d+):CUInt64 = LoadField #{Regexp.escape(arr_var)}, :RBASIC_FLAGS@/
                guard_indices << j
                j += 1
              elsif cur =~ /\A(v\d+):CUInt64 = GuardNoBitsSet v\d+, RUBY_FL_FREEZE=/
                guard_indices << j
                j += 1
              else
                safe = false
                break
              end
            end
            break if folded
            _ = safe
          end
          i += 1
        end
        break unless folded
      end
    end

    # Extracts ordered heap-literal operand strings from YARV disassembly so
    # VALUE(<ptr>) placeholders in HIR are only treated as equal when the
    # underlying literal constants match.
    def extract_disasm_literals(disasm_text)
      return nil if disasm_text.nil? || disasm_text.empty?

      lits = []
      disasm_text.each_line do |ln|
        if ln =~ /^\d{4}\s+(?:putstring|putchilledstring|dupchilledstring|duparray|duphash|putobject)\s+(.+)$/
          op = Regexp.last_match(1).strip.sub(/\s+\(\s*\d+\)(?:\[\w+\])?\s*$/, "").strip
          # Only collect heap/non-immediate literals (strings, regexps, arrays, hashes)
          lits << op if op.start_with?('"', "/", "[", "{")
        end
      end
      lits
    end

    def compare_hirs(y_hir, p_hir, y_disasm: nil, p_disasm: nil)
      sy, ny = normalize_hir(y_hir)
      sp, np = normalize_hir(p_hir)

      return "unsupported" if sy == :no_hir || sp == :no_hir
      return "side_exit" if sy == :side_exit || sp == :side_exit
      return "diff" if sy == :child_iseq || sp == :child_iseq
      return "diff" unless ny == np

      if sy == :ok_ptr || sp == :ok_ptr
        yl = extract_disasm_literals(y_disasm)
        pl = extract_disasm_literals(p_disasm)
        return "diff" if yl.nil? || pl.nil? || yl != pl
      end

      "equiv"
    end

    # Batched HIR comparison for `items`: array of [key, raw_ruby_body, y_disasm, p_disasm].
    # Returns Hash { key => "equiv" | "diff" | "side_exit" | "unsupported" }.
    def compare_batch(ruby_bin, items)
      return {} if items.empty? || !zjit_available?(ruby_bin)

      payload = items.map { |key, body, _yd, _pd| [key, Base64.strict_encode64(body.to_s.b)] }
      stdin_json = JSON.generate(payload)
      batch_timeout = [items.size * 2.0 + 15.0, 20.0].max

      cmd_base = [
        ruby_bin, "-W0", "--zjit", "--zjit-call-threshold=1",
        "--zjit-num-profiles=0", "--zjit-dump-hir-init"
      ]

      y_thr = Thread.new do
        FuzzExplain.run_with_timeout(cmd_base + ["--parser=parse.y", "-e", BATCH_HIR_WORKER_SCRIPT], timeout_sec: batch_timeout, stdin_data: stdin_json)
      end
      p_thr = Thread.new do
        FuzzExplain.run_with_timeout(cmd_base + ["--parser=prism", "-e", BATCH_HIR_WORKER_SCRIPT], timeout_sec: batch_timeout, stdin_data: stdin_json)
      end

      y_res = y_thr.value
      p_res = p_thr.value
      y_hirs = extract_batch_hirs(y_res[:stdout])
      p_hirs = extract_batch_hirs(p_res[:stdout])

      results = {}
      items.each_with_index do |(key, _body, y_disasm, p_disasm), idx|
        results[key] = compare_hirs(y_hirs[idx], p_hirs[idx], y_disasm: y_disasm, p_disasm: p_disasm)
      end
      results
    rescue StandardError => e
      warn "HirEquiv: batch probe failed: #{e.class}: #{e.message}" unless ENV["FUZZ_QUIET"] == "1"
      {}
    end
  end
end
