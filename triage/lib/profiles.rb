# frozen_string_literal: true

# Declarative per-harness strategy profiles shared by triage, minimization,
# verify-script generation, and HTML report reproducer rendering.
#
# Injecting a profile object (`profile:`) decouples `FuzzTriage::Minimizer`,
# `FuzzTriage::Config`, and `RubyFuzzerReport::TriageView` from hard-coded
# `if is_cruby_exec` / `case profile` conditionals.
module FuzzProfiles
  class Base
    attr_reader :id

    def initialize(id)
      @id = id.to_s
    end

    def disable_lsan?
      false
    end

    def skip_hangs_by_default?
      false
    end

    def ast_reducible?
      true
    end

    def extra_triage_env
      {}
    end

    def filter_worker_env(env)
      return {} unless env.is_a?(Hash)

      env.each_with_object({}) do |(k, v), acc|
        key = k.to_s
        next unless forward_worker_env_key?(key)

        acc[key] = v.to_s
      end
    end

    def forward_worker_env_key?(key)
      key.start_with?("FUZZ_")
    end

    def verify_script_env(worker_env)
      return {} unless worker_env.is_a?(Hash)

      prefix = verify_script_env_prefix
      return {} unless prefix

      worker_env.select { |k, _| verify_script_env_key?(k.to_s, prefix) }
    end

    def verify_script_env_prefix
      nil
    end

    def verify_script_env_key?(key, prefix)
      key.start_with?(prefix)
    end

    # Minimize the 4-byte option header in-place via `try_hdr.call(candidate_bytes)`.
    # `get_hdr.call` returns the current accepted 4-byte Array; `try_hdr.call(cand)`
    # returns truthy and updates the current header when `cand` preserves the crash.
    def minimize_header(get_hdr, try_hdr)
      loop do
        hdr = get_hdr.call
        prev_hdr = hdr.dup

        # b0: stream_mode, has_encoding_opts, frozen_string_literal, and boolean flags
        try_hdr.call([hdr[0] & ~0x40, hdr[1], hdr[2], hdr[3]]) if (hdr[0] & 0x40) != 0
        hdr = get_hdr.call
        if (hdr[0] & 0x80) != 0
          unless try_hdr.call([hdr[0] & ~0x80, hdr[1], hdr[2], hdr[3]])
            try_hdr.call([hdr[0] & ~0x80, hdr[1], hdr[2], 0x01]) if (hdr[1] & 0x80) == 0 && hdr[3] != 0x01
          end
        end
        hdr = get_hdr.call
        try_hdr.call([hdr[0] & ~0x30, hdr[1], hdr[2], hdr[3]]) if (hdr[0] & 0x30) != 0
        hdr = get_hdr.call
        try_hdr.call([hdr[0] & ~0x20, hdr[1], hdr[2], hdr[3]]) if (hdr[0] & 0x10) == 0 && (hdr[0] & 0x20) != 0
        [0x08, 0x04, 0x02, 0x01].each do |bit|
          hdr = get_hdr.call
          try_hdr.call([hdr[0] & ~bit, hdr[1], hdr[2], hdr[3]]) if (hdr[0] & bit) != 0
        end

        # b1: has_limit_opts, main_script, and command_line flags
        hdr = get_hdr.call
        if (hdr[1] & 0x80) != 0
          alt_b3 = (hdr[0] & 0x80) != 0 ? (hdr[3] & 0x1f) : 0x01
          unless try_hdr.call([hdr[0], hdr[1] & ~0x80, hdr[2], alt_b3])
            try_hdr.call([hdr[0], hdr[1] & ~0x80, hdr[2], hdr[3]])
          end
        end
        hdr = get_hdr.call
        try_hdr.call([hdr[0], hdr[1] & ~0x40, hdr[2], hdr[3]]) if (hdr[1] & 0x40) != 0
        hdr = get_hdr.call
        if (hdr[1] & 0x3f) != 0 && !try_hdr.call([hdr[0], hdr[1] & ~0x3f, hdr[2], hdr[3]])
          [0x20, 0x10, 0x08, 0x04, 0x02, 0x01].each do |bit|
            hdr = get_hdr.call
            try_hdr.call([hdr[0], hdr[1] & ~bit, hdr[2], hdr[3]]) if (hdr[1] & bit) != 0
          end
        end

        # b2: version (prefer latest "4.1" = 3), scopes_count, and forwarding
        hdr = get_hdr.call
        try_hdr.call([hdr[0], hdr[1], (hdr[2] & ~0x03) | 0x03, hdr[3]]) if (hdr[2] & 0x03) != 0x03
        hdr = get_hdr.call
        if (hdr[2] & 0xfc) != 0 && !try_hdr.call([hdr[0], hdr[1], hdr[2] & 0x03, hdr[3]])
          scopes = (hdr[2] >> 2) & 0x03
          if scopes > 1 && !try_hdr.call([hdr[0], hdr[1], (hdr[2] & ~0x0c) | 0x04, hdr[3]])
            try_hdr.call([hdr[0], hdr[1], (hdr[2] & ~0x0c) | 0x08, hdr[3]]) if scopes > 2
          end
          hdr = get_hdr.call
          if ((hdr[2] >> 2) & 0x03) == 0
            try_hdr.call([hdr[0], hdr[1], hdr[2] & 0x03, hdr[3]])
          elsif (hdr[2] & 0xf0) != 0 && !try_hdr.call([hdr[0], hdr[1], hdr[2] & ~0xf0, hdr[3]])
            [0x80, 0x40, 0x20, 0x10].each do |bit|
              hdr = get_hdr.call
              try_hdr.call([hdr[0], hdr[1], hdr[2] & ~bit, hdr[3]]) if (hdr[2] & bit) != 0
            end
          end
        end

        # b3: start_line (default 1) and aux_byte subfields
        hdr = get_hdr.call
        if hdr[3] != 0x01 && !try_hdr.call([hdr[0], hdr[1], hdr[2], 0x01])
          if (hdr[0] & 0x80) != 0
            try_hdr.call([hdr[0], hdr[1], hdr[2], hdr[3] & ~0x08]) if (hdr[3] & 0x08) != 0
            hdr = get_hdr.call
            try_hdr.call([hdr[0], hdr[1], hdr[2], hdr[3] & ~0x10]) if (hdr[1] & 0x80) == 0 && (hdr[3] & 0x10) != 0
            hdr = get_hdr.call
            try_hdr.call([hdr[0], hdr[1], hdr[2], hdr[3] & 0x1f]) if (hdr[1] & 0x80) == 0 && (hdr[3] & 0xe0) != 0
            hdr = get_hdr.call
            try_hdr.call([hdr[0], hdr[1], hdr[2], hdr[3] & ~0x07]) if (hdr[3] & 0x07) != 0
          end
          hdr = get_hdr.call
          if (hdr[1] & 0x80) != 0
            try_hdr.call([hdr[0], hdr[1], hdr[2], hdr[3] & ~0xc0]) if (hdr[3] & 0xc0) != 0
            hdr = get_hdr.call
            try_hdr.call([hdr[0], hdr[1], hdr[2], hdr[3] | 0x30]) if (hdr[3] & 0x30) != 0x30
            hdr = get_hdr.call
            try_hdr.call([hdr[0], hdr[1], hdr[2], hdr[3] & 0xf0]) if (hdr[0] & 0x80) == 0 && (hdr[3] & 0x0f) != 0
          end
        end

        break if get_hdr.call == prev_hdr
      end
    end

    # Extract [payload_bytes, header_hex] from raw fuzz input bytes.
    # Default Prism-header harnesses always treat the first 4 bytes as an options header.
    def extract_payload_and_header(raw_bytes)
      raw = raw_bytes.to_s.b
      if raw.bytesize >= 4
        [raw.byteslice(4..) || "".b, raw.byteslice(0, 4).unpack1("H*")]
      else
        [raw, ""]
      end
    end

    # Optional self-contained Ruby reproducer script (e.g. `repro.rb`) wrapping the
    # raw payload with harness preloads, compile options, and post-eval hooks.
    def build_standalone_repro_script(payload:, worker_env: {}, header_hex: "")
      _ = [payload, worker_env, header_hex]
      nil
    end

    def standalone_repro_command(rel_rb:, worker_env: {}, fuzzer_cfg: nil, header_hex: "")
      _ = [rel_rb, worker_env, fuzzer_cfg, header_hex]
      nil
    end
  end

  class PrismParse < Base
    def ast_reducible?
      false
    end
  end

  class DiffParseY < Base
    def disable_lsan?
      true
    end

    def standalone_repro_command(rel_rb:, worker_env: {}, fuzzer_cfg: nil, header_hex: "")
      _ = [worker_env, fuzzer_cfg, header_hex]
      "ruby --parser=parse.y -c #{rel_rb} && ruby --parser=prism -c #{rel_rb}"
    end
  end

  class CrubyCompile < Base
    def disable_lsan?
      true
    end

    def standalone_repro_command(rel_rb:, worker_env: {}, fuzzer_cfg: nil, header_hex: "")
      _ = [worker_env, fuzzer_cfg, header_hex]
      "ruby --parser=prism --dump=insns #{rel_rb}"
    end
  end

  class CrubyExec < Base
    # Header byte 2 feature flag bits (00 00 03 01 = all defaults).
    HEADER_FLAGS = {
      0x04 => "tailcall_optimization=true",
      0x08 => "frozen_string_literal=true",
      0x10 => "specialized_instruction=false",
      0x20 => "peephole_optimization=false",
      0x40 => "instructions_unification=true",
      0x80 => "GC.auto_compact=true"
    }.freeze

    # Stdlib extensions preloaded by cruby_exec.c before __AFL_INIT().
    PRELOADED_LIBS = [
      ["stringio", /\bStringIO\b/],
      ["strscan", /\bStringScanner\b/],
      ["objspace", /\bObjectSpace\b/],
      ["ripper", /\bRipper\b/],
      ["json", /\bJSON\b/],
      ["zlib", /\bZlib\b/],
      ["date", /\bDate(?:Time)?\b/],
      ["coverage", /\bCoverage\b/],
      ["psych", /\b(?:Psych|YAML)\b/],
      ["openssl", /\bOpenSSL\b/],
      ["digest", /\bDigest\b/],
      ["digest/rmd160", /\bRMD160\b/],
      ["digest/blake3", /\bBLAKE3\b/],
      ["digest/bubblebabble", /\bbubblebabble\b/],
      ["digest/crc32", /\bCRC32\b/],
      ["cgi/escape", /\bCGI\b/],
      ["erb/escape", /\bERB\b/],
      ["continuation", /\b(?:callcc|Continuation)\b/],
      ["pathname", /\bPathname\b/],
      ["prism", /\bPrism\b/]
    ].freeze

    COMPILE_OPTION_BITS = {
      0x04 => [:tailcall_optimization, true],
      0x08 => [:frozen_string_literal, true],
      0x10 => [:specialized_instruction, false],
      0x20 => [:peephole_optimization, false],
      0x40 => [:instructions_unification, true]
    }.freeze

    def disable_lsan?
      true
    end

    def skip_hangs_by_default?
      true
    end

    def extra_triage_env
      {
        "FUZZ_CRUBY_WALL_TIMEOUT_MS" => "0",
        "FUZZ_CRUBY_TIMEOUT_MS" => "0"
      }
    end

    def forward_worker_env_key?(key)
      key.start_with?("FUZZ_") || key == "RUBY_BOX"
    end

    def verify_script_env_prefix
      "FUZZ_CRUBY_"
    end

    def verify_script_env_key?(key, prefix)
      key.start_with?(prefix) || key == "RUBY_BOX"
    end

    def minimize_header(get_hdr, try_hdr)
      hdr = get_hdr.call
      try_hdr.call([0x00, 0x00, (hdr[2] & 0xfc) | 0x03, 0x01])
      [0x80, 0x40, 0x20, 0x10, 0x08, 0x04].each do |bit|
        hdr = get_hdr.call
        try_hdr.call([hdr[0], hdr[1], hdr[2] & ~bit, hdr[3]]) if (hdr[2] & bit) != 0
      end
    end

    # Match harnesses/cruby/cruby_exec.c: only strip the 4-byte header when
    # byte 0 is 0x00 and byte 1 is 0x00 or 0x20; otherwise the entire buffer is Ruby source.
    def extract_payload_and_header(raw_bytes)
      raw = raw_bytes.to_s.b
      if raw.bytesize >= 4 && raw.getbyte(0) == 0x00 && (raw.getbyte(1) == 0x00 || raw.getbyte(1) == 0x20)
        [raw.byteslice(4..) || "".b, raw.byteslice(0, 4).unpack1("H*")]
      else
        [raw, ""]
      end
    end

    def decode_header_flags(header_hex)
      hex = header_hex.to_s.downcase
      return 0 unless hex.length >= 6 && hex.start_with?("0000", "0020")

      hex[4, 2].to_i(16) & 0xfc
    end

    def build_standalone_repro_script(payload:, worker_env: {}, header_hex: "")
      raw = payload.to_s.b
      env = worker_env.is_a?(Hash) ? worker_env : {}
      hdr_flags = decode_header_flags(header_hex)
      gc_verify = env["FUZZ_CRUBY_GC_VERIFY"].to_i
      auto_compact = (hdr_flags & 0x80) != 0 || gc_verify > 0

      compile_opts = {}
      COMPILE_OPTION_BITS.each do |bit, (key, val)|
        compile_opts[key] = val if (hdr_flags & bit) != 0
      end

      scan_text = raw.dup.force_encoding(Encoding::UTF_8).scrub("")
      requires = PRELOADED_LIBS.filter_map { |lib, pat| lib if scan_text.match?(pat) }

      # Plain payload needs no wrapper when all defaults apply and no preloaded stdlib is used.
      return raw if requires.empty? && compile_opts.empty? && !auto_compact && gc_verify <= 0

      lines = []
      requires.each { |lib| lines << %(require "#{lib}") }
      lines << "Regexp.timeout = 0.05"
      lines << "srand(0)"
      lines << "GC.auto_compact = true" if auto_compact

      utf8_candidate = raw.dup.force_encoding(Encoding::UTF_8)
      if utf8_candidate.valid_encoding? &&
         !raw.include?("\x00".b) &&
         !raw.include?("\r".b) &&
         !utf8_candidate.include?("__FUZZ_REPRO_EOF__")
        trailing_nl = utf8_candidate.end_with?("\n")
        body = trailing_nl ? utf8_candidate : "#{utf8_candidate}\n"
        lines << (trailing_nl ? "code = <<'__FUZZ_REPRO_EOF__'" : "code = <<'__FUZZ_REPRO_EOF__'.chomp")
        lines << "#{body}__FUZZ_REPRO_EOF__"
      else
        b64 = [raw].pack("m0")
        lines << %(code = ["#{b64}"].pack("m0"))
      end

      compile_call = if compile_opts.empty?
                       'RubyVM::InstructionSequence.compile(code, "fuzz.rb", "fuzz.rb", 1)'
                     else
                       opts_str = compile_opts.map { |k, v| "#{k}: #{v}" }.join(", ")
                       %(RubyVM::InstructionSequence.compile(code, "fuzz.rb", "fuzz.rb", 1, #{opts_str}))
                     end

      if gc_verify > 0
        lines << "begin"
        lines << "  #{compile_call}.eval"
        lines << "rescue Exception"
        lines << "end"
        lines << "GC.stress = false"
        if gc_verify >= 2
          lines << "GC.verify_internal_consistency"
          lines << "GC.verify_compaction_references(toward: :empty, expand_heap: false)"
        else
          lines << "GC.compact"
          lines << "GC.verify_internal_consistency"
        end
      else
        lines << "#{compile_call}.eval"
      end

      "#{lines.join("\n")}\n"
    end

    def standalone_repro_command(rel_rb:, worker_env: {}, fuzzer_cfg: nil, header_hex: "")
      env = worker_env.is_a?(Hash) ? worker_env : {}
      engine = env["FUZZ_CRUBY_ENGINE"].to_s
      box_prefix = env["RUBY_BOX"].to_s == "1" ? "RUBY_BOX=1 " : ""
      jit_flags = case engine
                  when "yjit" then " --yjit --yjit-call-threshold=1 --yjit-verify-ctx"
                  when "zjit" then " --zjit --zjit-call-threshold=1"
                  else ""
                  end
      hdr_flags = decode_header_flags(header_hex)
      using_repro_wrapper = rel_rb.to_s.end_with?("/repro.rb") || rel_rb.to_s == "repro.rb"
      fsl_flag = (!using_repro_wrapper && (hdr_flags & 0x08) != 0) ? " --enable=frozen-string-literal" : ""

      notes = []
      notes << "VM_CHECK_MODE=1" if fuzzer_cfg.is_a?(Hash) && fuzzer_cfg["vm_check"] == true
      unless using_repro_wrapper
        [0x04, 0x10, 0x20, 0x40].each do |bit|
          notes << HEADER_FLAGS.fetch(bit) if (hdr_flags & bit) != 0
        end
        notes << "GC.auto_compact=true" if env["FUZZ_CRUBY_GC_VERIFY"].to_i > 0 || (hdr_flags & 0x80) != 0
      end
      if fuzzer_cfg.is_a?(Hash) && !Array(fuzzer_cfg["sanitizers"]).include?("asan")
        max_mb = env["FUZZ_CRUBY_MAX_ALLOC_MB"].to_i
        max_mb = 512 if max_mb <= 0
        notes << "RLIMIT_AS=#{max_mb}MiB"
      end
      note_suffix = notes.empty? ? "" : "  # notes: #{notes.join(', ')}"
      "#{box_prefix}ruby#{jit_flags}#{fsl_flag} #{rel_rb}#{note_suffix}"
    end
  end

  class MrubyExec < Base
    def disable_lsan?
      true
    end

    def verify_script_env_prefix
      "FUZZ_MRUBY_"
    end

    def standalone_repro_command(rel_rb:, worker_env: {}, fuzzer_cfg: nil, header_hex: "")
      _ = [worker_env, fuzzer_cfg, header_hex]
      "mruby #{rel_rb}"
    end
  end

  class RubyAfl < Base
    def disable_lsan?
      true
    end

    def verify_script_env_prefix
      "FUZZ_RUBY_"
    end

    def extract_payload_and_header(raw_bytes)
      [raw_bytes.to_s.b, ""]
    end

    def standalone_repro_command(rel_rb:, worker_env: {}, fuzzer_cfg: nil, header_hex: "")
      _ = [worker_env, header_hex]
      harness = fuzzer_cfg.is_a?(Hash) ? fuzzer_cfg["harness"].to_s : ""
      if harness.empty?
        "ruby -e 'p File.binread(#{rel_rb.inspect}).bytesize'"
      else
        "ruby -r#{File.expand_path(harness).inspect} -e 'RubyAflHarness.warmup if RubyAflHarness.respond_to?(:warmup); p RubyAflHarness.run(File.binread(#{rel_rb.inspect}))'"
      end
    end
  end

  REGISTRY = {
    "prism_parse" => PrismParse.new("prism_parse"),
    "prism_diff" => PrismParse.new("prism_diff"),
    "diff_parse_y" => DiffParseY.new("diff_parse_y"),
    "cruby_compile" => CrubyCompile.new("cruby_compile"),
    "cruby_pipeline" => CrubyCompile.new("cruby_pipeline"),
    "cruby_exec" => CrubyExec.new("cruby_exec"),
    "mruby_exec" => MrubyExec.new("mruby_exec"),
    "ruby_afl" => RubyAfl.new("ruby_afl")
  }.freeze

  DEFAULT_PROFILE = Base.new("default").freeze

  module_function

  def fetch(name)
    key = name.to_s.strip
    REGISTRY[key] || REGISTRY[key.sub(/_(?:arm32|ppc)\z/, "")] || DEFAULT_PROFILE
  end

  def for_executable(executable:, triage_dir: nil, verify_profile: nil)
    name = verify_profile.to_s.strip
    if name.empty? && defined?(FuzzVerifyProfile) && executable && !executable.to_s.empty?
      name = FuzzVerifyProfile.bucket_verify_profile(
        reason: "",
        executable: executable.to_s,
        triage_dir: triage_dir
      )
    end
    fetch(name)
  end
end
