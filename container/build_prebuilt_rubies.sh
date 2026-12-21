#!/usr/bin/env bash
# Build prebuilt static CRuby trees under /opt/ruby-afl/{nosan,ubsan,asan}
# inside the Docker image so :ruby_afl gem campaigns skip recompiling CRuby.
set -euo pipefail

RUBY_SRC_REPO="${1:-/opt/ruby}"
OUT_BASE="${2:-/opt/ruby-afl}"
JOBS="$(nproc 2>/dev/null || echo 4)"
WITH_EXT="stringio,strscan,date,coverage,json,cgi/escape"
VARIANTS="${PREBUILT_VARIANTS:-nosan ubsan asan}"
if command -v ccache >/dev/null 2>&1 && [ "${PREBUILT_USE_CCACHE:-1}" != "0" ]; then
  BUILD_CC="ccache clang"
  export CCACHE_BASEDIR="${CCACHE_BASEDIR:-/opt}"
  export CCACHE_NOHASHDIR="${CCACHE_NOHASHDIR:-1}"
  export CCACHE_SLOPPINESS="${CCACHE_SLOPPINESS:-file_macro,time_macros,include_file_mtime,include_file_ctime}"
else
  BUILD_CC="clang"
fi

if git -c safe.directory='*' -C "$RUBY_SRC_REPO" rev-parse HEAD >/dev/null 2>&1; then
  RUBY_HEAD="$(git -c safe.directory='*' -C "$RUBY_SRC_REPO" rev-parse HEAD)"
  IS_GIT=1
else
  RUBY_HEAD="no-git"
  IS_GIT=0
fi
CLEAN_SRC="$OUT_BASE/src"

echo "[prebuilt-ruby] Preparing clean CRuby source ($RUBY_HEAD) in $CLEAN_SRC ..."
rm -rf "$OUT_BASE"
mkdir -p "$CLEAN_SRC"
if [ "$IS_GIT" = "1" ]; then
  git -c safe.directory='*' -C "$RUBY_SRC_REPO" archive HEAD | tar -x -C "$CLEAN_SRC"
else
  cp -a "$RUBY_SRC_REPO"/. "$CLEAN_SRC"/
  make -C "$CLEAN_SRC" distclean >/dev/null 2>&1 || true
fi
[ -f "$CLEAN_SRC/gems/bundled_gems" ] && : > "$CLEAN_SRC/gems/bundled_gems"
(cd "$CLEAN_SRC" && ([ -f configure ] || ./autogen.sh))

build_variant() {
  local name="$1"
  local cflags="$2"
  local ldflags="$3"
  local dir="$OUT_BASE/$name"

  echo "[prebuilt-ruby] Building variant '$name' in $dir ..."
  mkdir -p \
    "$dir/prism/util" \
    "$dir/enc/trans" \
    "$dir/gc/default" \
    "$dir/missing" \
    "$dir/coroutine/arm64" \
    "$dir/coroutine/amd64" \
    "$dir/coroutine/copy" \
    "$dir/coroutine/ucontext" \
    "$dir/ccan/list" \
    "$dir/dmyext"

  local cache_args=()
  if [ "$name" = "nosan" ] && [ -n "${CONFIGURE_CACHE_FILE:-}" ] && [ -f "$CONFIGURE_CACHE_FILE" ]; then
    grep -vi 'baseruby' "$CONFIGURE_CACHE_FILE" > "$dir/.config.cache" || true
    cache_args+=(--cache-file="$dir/.config.cache")
  fi

  local baseruby_args=()
  if command -v ruby >/dev/null 2>&1; then
    baseruby_args+=(--with-baseruby="$(command -v ruby)")
  fi

  (
    cd "$dir"
    CC="$BUILD_CC" \
    CFLAGS="$cflags" \
    LDFLAGS="$ldflags" \
      "$CLEAN_SRC/configure" \
        "${cache_args[@]}" \
        "${baseruby_args[@]}" \
        --disable-shared \
        --disable-install-doc \
        --disable-yjit \
        --disable-zjit \
        --disable-dtrace \
        --disable-rubygems \
        --with-static-linked-ext \
        --with-ext="$WITH_EXT"
    ASAN_OPTIONS=detect_leaks=0 make -j"$JOBS" ruby
  )
  rm -f "$dir/.config.cache"

  # Generate static_ext_preload.inc for ruby_afl_runner.c
  ruby -e '
    src = File.read(ARGV[0])
    lines = []
    src.scan(/init\((Init_\w+),\s*"([^"]+)"\)/) do |fn, ext_name|
      lines << "{ extern void #{fn}(void); #{fn}(); rb_provide(\"#{ext_name}.so\"); }"
    end
    File.write(ARGV[1], lines.join("\n") + "\n")
  ' "$dir/ext/extinit.c" "$dir/static_ext_preload.inc"

  printf '%s\n' "$RUBY_HEAD" > "$dir/.ruby_head"
  printf '%s\n' "$WITH_EXT" > "$dir/.with_ext"

  # Prune intermediate .o files (keep extinit.o, encinit.o, dmyenc.o) to keep image lean
  find "$dir" -name '*.o' \
    ! -path "$dir/ext/extinit.o" \
    ! -path "$dir/enc/encinit.o" \
    ! -path "$dir/dmyenc.o" \
    -delete
  rm -f "$dir/miniruby"
}

for variant in $VARIANTS; do
  case "$variant" in
    nosan)
      build_variant "nosan" \
        "-O2 -g -fno-omit-frame-pointer" \
        ""
      ;;
    ubsan)
      build_variant "ubsan" \
        "-O2 -g -fno-omit-frame-pointer -fsanitize=undefined -fno-sanitize=function,alignment -fno-sanitize-recover=undefined -DVM_CHECK_MODE=1" \
        "-fsanitize=undefined -fno-sanitize=function,alignment -fno-sanitize-recover=undefined"
      ;;
    asan)
      build_variant "asan" \
        "-O2 -g -fno-omit-frame-pointer -fsanitize=address -fsanitize=undefined -fno-sanitize=function,alignment -fno-sanitize-recover=undefined -DVM_CHECK_MODE=1" \
        "-fsanitize=address -fsanitize=undefined -fno-sanitize=function,alignment -fno-sanitize-recover=undefined"
      ;;
    *)
      echo "[prebuilt-ruby] Unknown variant: $variant" >&2
      exit 1
      ;;
  esac
done

if [ "$BUILD_CC" = "ccache clang" ]; then
  ccache -s || true
fi
echo "[prebuilt-ruby] Done: $(du -sh "$OUT_BASE"/* | tr '\n' ' ')"
