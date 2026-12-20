# frozen_string_literal: true

# mruby build configuration for bugs/pocs/mruby-repro.
# Builds libmruby.a across native, arm32, and ppc targets with default gems
# plus the extra stdlib/regexp/weakmap/finalizer gems used in bug reports.

extra_gems = %w[
  mruby-regexp
  mruby-objectspace-weakmap
  mruby-objectspace-finalizer
  mruby-os-memsize
  mruby-enum-chain
  mruby-proc-binding
  mruby-cmath
  mruby-coerce
  mruby-encoding
  mruby-encoding-transcode
  mruby-strftime
  mruby-string-bitops
].freeze

add_repro_gems = lambda do |conf|
  conf.gembox "stdlib"
  conf.gembox "stdlib-ext"
  conf.gembox "math"
  conf.gembox "metaprog"
  conf.gem core: "mruby-compiler"
  extra_gems.each { |g| conf.gem core: g }
end

build_dir = ENV["MRUBY_BUILD_DIR"] || "build"
cc_cmd = ENV["MRUBY_CC"] || "gcc"
cflags = (ENV["MRUBY_CFLAGS"] || "-O2 -g").split
ldflags = (ENV["MRUBY_LDFLAGS"] || "").split
cross_arch = ENV["MRUBY_CROSS_ARCH"].to_s

if cross_arch.empty?
  MRuby::Build.new do |conf|
    conf.build_dir = build_dir
    conf.toolchain :gcc
    conf.cc do |c|
      c.command = cc_cmd
      c.flags = cflags
    end
    conf.linker do |l|
      l.command = cc_cmd
      l.flags = ldflags
    end
    add_repro_gems.call(conf)
  end
else
  # Host build for compiling mrbc
  MRuby::Build.new do |conf|
    conf.build_dir = "#{build_dir}/host"
    conf.toolchain :gcc
    conf.cc.flags = %w[-O2]
    conf.gem core: "mruby-compiler"
    conf.gem core: "mruby-bin-mrbc"
  end

  MRuby::CrossBuild.new(cross_arch) do |conf|
    conf.build_dir = "#{build_dir}/#{cross_arch}"
    conf.toolchain :gcc
    conf.cc do |c|
      c.command = cc_cmd
      c.flags = cflags
    end
    conf.linker do |l|
      l.command = cc_cmd
      l.flags = ldflags
    end
    conf.archiver.command = ENV["MRUBY_AR"] || "ar"
    add_repro_gems.call(conf)
  end
end
