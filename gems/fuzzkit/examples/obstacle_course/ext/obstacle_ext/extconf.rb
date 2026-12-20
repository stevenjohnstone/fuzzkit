# frozen_string_literal: true

require "rbconfig"

# Instrument C basic blocks with standard Clang SanitizerCoverage PCGUARD;
# fuzzkit.so exports `__sanitizer_cov_trace_pc_guard{,_init}` so C edges
# flow directly into the shared AFL++ bitmap with zero afl-clang conflicts.
RbConfig::MAKEFILE_CONFIG["CC"] = ENV.fetch("CC", "clang")
RbConfig::MAKEFILE_CONFIG["CFLAGS"] = "#{RbConfig::MAKEFILE_CONFIG['CFLAGS']} -fsanitize-coverage=trace-pc-guard"

require "mkmf"

create_makefile("obstacle_ext")
