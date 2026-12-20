# frozen_string_literal: true

# mruby build configuration for fuzzing with AFL++ + ASan/UBSan + debug hook.
# Native Linux builds (x86_64/aarch64) include side-effectful stdlib mrbgems
# guarded at runtime by seccomp-bpf in harnesses/mruby/seccomp_sandbox.h.
# 32-bit cross builds (arm32/ppc under QEMU user-mode) omit side-effectful gems
# because seccomp-bpf is a no-op under QEMU user-mode emulation.
# Only mruby-exit is excluded on native builds because Kernel#exit! / at_exit
# calls C exit(1) directly, terminating persistent/coverage batches and causing
# false-positive non-zero exits in triage.

mruby_core_gems = %w[
  mruby-metaprog
  mruby-errno
  mruby-pack
  mruby-sprintf
  mruby-math
  mruby-time
  mruby-struct
  mruby-compar-ext
  mruby-enum-ext
  mruby-string-ext
  mruby-numeric-ext
  mruby-array-ext
  mruby-hash-ext
  mruby-range-ext
  mruby-proc-ext
  mruby-symbol-ext
  mruby-random
  mruby-random-formatter
  mruby-random-urandom
  mruby-object-ext
  mruby-objectspace
  mruby-objectspace-weakmap
  mruby-objectspace-finalizer
  mruby-os-memsize
  mruby-fiber
  mruby-enumerator
  mruby-enum-lazy
  mruby-enum-chain
  mruby-toplevel-ext
  mruby-kernel-ext
  mruby-class-ext
  mruby-method
  mruby-proc-binding
  mruby-error
  mruby-rational
  mruby-complex
  mruby-cmath
  mruby-coerce
  mruby-bigint
  mruby-set
  mruby-data
  mruby-catch
  mruby-binding
  mruby-eval
  mruby-regexp
  mruby-encoding
  mruby-encoding-transcode
  mruby-strftime
  mruby-string-bitops
  mruby-compiler
].freeze

mruby_side_effect_gems = %w[
  mruby-io
  mruby-io-ftype
  mruby-dir
  mruby-socket
  mruby-process
  mruby-signal
  mruby-env
  mruby-sleep
  mruby-benchmark
  mruby-warning
].freeze

configure_fuzz_build = lambda do |conf, cc:, cflags:, linker_cmd: nil, linker_flags: nil, archiver_cmd: nil, prism_cc_cmd: "clang", side_effect_gems: true|
  conf.ports :posix if conf.respond_to?(:ports)
  conf.cc do |c|
    c.command = cc
    c.flags = cflags.split + %w[-DMRB_USE_DEBUG_HOOK -DMRB_UTF8_STRING -DMRB_SYMBOL_MAX=128]
  end

  # Compile mruby's vendored Prism submodule with plain clang + -DNDEBUG so:
  #   1. Assertions in the older vendored Prism (e.g. line_offset_list.c:42)
  #      do not drown out real mruby bugs.
  #   2. AFL++ does not reward Prism parser/error-recovery edges, focusing 100%
  #      of mruby's queue and bitmap on codegen.c, vm.c, gc.c, and mrbgems.
  # Uses `dup` per invocation so each compiler keeps its finalized gem
  # include_paths/defines/flags and `rake -m` stays thread-safe.
  # Also strips LLVM coverage and AFL pass-plugin flags from vendored Prism.
  conf.cc.singleton_class.class_eval do
    alias_method :_fuzz_orig_run, :run
    define_method(:run) do |outfile, infile, defines = [], inc_paths = [], flags = []|
      if infile.to_s.include?("/prism/")
        prism_cc = dup
        prism_cc.command = prism_cc_cmd
        prism_cc.flags = Array(prism_cc.flags).reject do |f|
          f.start_with?("-fprofile-", "-fcoverage-", "-fpass-plugin=", "-fsanitize=", "-fno-sanitize-recover=")
        end
        prism_cc.run(outfile, infile, Array(defines) + ["NDEBUG"], inc_paths, flags)
      else
        _fuzz_orig_run(outfile, infile, defines, inc_paths, flags)
      end
    end
  end

  conf.linker do |l|
    l.command = linker_cmd || cc
    l.flags = (linker_flags || cflags).split
  end

  if archiver_cmd && !archiver_cmd.empty?
    conf.archiver do |a|
      a.command = archiver_cmd
    end
  end

  gems = side_effect_gems ? (mruby_core_gems + mruby_side_effect_gems) : mruby_core_gems
  gems.each { |gem_name| conf.gem core: gem_name }
end

build_dir = ENV["MRUBY_BUILD_DIR"]
cross_arch = ENV["MRUBY_CROSS_ARCH"].to_s.strip

if !cross_arch.empty?
  # Host build solely to compile host `mrbc` for mrblib bytecode generation.
  MRuby::Build.new do |conf|
    conf.toolchain :clang
    conf.build_dir = "#{build_dir}/host" if build_dir && !build_dir.empty?
    conf.cc do |c|
      c.command = "clang"
      c.flags = %w[-O1 -DMRB_UTF8_STRING]
    end
    conf.linker do |l|
      l.command = "clang"
      l.flags = []
    end
    conf.gem core: "mruby-compiler"
  end

  MRuby::CrossBuild.new("cross") do |conf|
    conf.toolchain :clang
    conf.build_dir = build_dir if build_dir && !build_dir.empty?
    cc = ENV.fetch("MRUBY_FUZZ_CC", "clang")
    cflags = ENV.fetch("MRUBY_FUZZ_CFLAGS", "-O1 -g")
    configure_fuzz_build.call(
      conf,
      cc: cc,
      cflags: cflags,
      linker_cmd: ENV["MRUBY_CROSS_LINKER"],
      linker_flags: ENV["MRUBY_CROSS_LDFLAGS"],
      archiver_cmd: ENV["MRUBY_CROSS_AR"],
      prism_cc_cmd: "clang",
      side_effect_gems: false
    )
  end
else
  MRuby::Build.new do |conf|
    conf.toolchain :clang
    conf.build_dir = build_dir if build_dir && !build_dir.empty?

    cc = ENV.fetch("MRUBY_FUZZ_CC", "afl-clang-fast")
    cflags = ENV.fetch("MRUBY_FUZZ_CFLAGS", "-O2 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined")
    configure_fuzz_build.call(conf, cc: cc, cflags: cflags)
  end
end
