#!/bin/bash -eu
# OSS-Fuzz build script template for a Ruby gem.
# Replace MY_GEM and fuzz_my_gem with your gem and harness names.

# 1. If your gem has a native C extension, compile it with OSS-Fuzz flags
#    (pass CC/cflags explicitly so mkmf doesn't reuse rbconfig.rb defaults):
# (
#   cd ext/my_gem
#   ruby extconf.rb --with-cflags="$CFLAGS" --with-ldflags="$LDFLAGS"
#   make -j"$(nproc)" CC="$CC"
# )

# 2. Bundle gem + harness script into $OUT/
mkdir -p "$OUT/my_gem"
cp -R lib "$OUT/my_gem/"
# cp -R ext "$OUT/my_gem/"

# 3. Copy or generate your fuzz target entrypoint into $OUT/fuzz_my_gem
#    (using base-builder-ruby's Ruzzy / compile_ruby_fuzzer helper, or an
#    embedded-CRuby C harness exposing LLVMFuzzerTestOneInput).
if [ -f "fuzz/fuzz_my_gem.rb" ]; then
  cp "fuzz/fuzz_my_gem.rb" "$OUT/my_gem/"
fi

# 4. Optional: bundle seed corpus and dictionary exported from ruby-fuzzer
if [ -d "fuzz/seeds" ]; then
  zip -j "$OUT/fuzz_my_gem_seed_corpus.zip" fuzz/seeds/*
fi
if [ -f "fuzz/fuzz_my_gem.dict" ]; then
  cp "fuzz/fuzz_my_gem.dict" "$OUT/fuzz_my_gem.dict"
fi
