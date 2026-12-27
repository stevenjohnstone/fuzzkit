#!/usr/bin/env bash
# Build a generic embedded-CRuby AFL++ fuzzer binary (`ruby_afl_runner`) with:
#   - Prism-instrumented Ruby libraries + harness (`instrumented_lib/` + `edge_map.json`)
#   - Statically linked CRuby `ext/*` extensions (AFL_LLVM_ALLOWLIST-scoped)
#   - Optional dynamically built AFL++-instrumented external C-extension gems
#
# Usage:
#   build_ruby_afl.sh --mode fuzz|cov --ruby-dir DIR --harness FILE --output PATH [options]
#
# Options:
#   --with-ext CSV             CRuby static extensions to build & instrument (e.g. zlib,stringio)
#   --instrument-ruby SPEC     Ruby tree to instrument: SRC_REL_OR_ABS[:SUBDIR[:GLOB1,GLOB2]]
#                              (repeatable; paths relative to CRuby src if not found on disk)
#   --gem-dir DIR              External gem directory to build with AFL++ (repeatable)
#   --cmp                      Enable Ruby ==/!=/===/start_with?/end_with?/include? instrumentation
#   --ijon                     Enable AFL++ IJON pass (AFL_LLVM_IJON=1)
#   --vm-check                 Build CRuby with -DVM_CHECK_MODE=1
#   --lto                      Use afl-clang-lto instead of afl-clang-fast
#   --max-input-size N         Compiled max input size (default 4096)
#   --jobs N                   Parallel make jobs
#   --cflag FLAG               Extra C compiler flag (repeatable)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
FUZZ_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

MODE="fuzz"
BACKEND=""
RUBY_DIR="/opt/ruby"
HARNESS=""
OUTPUT=""
WITH_EXT="stringio"
JOBS="$(nproc 2>/dev/null || echo 4)"
VM_CHECK=0
USE_LTO=0
USE_CMP=0
USE_IJON=0
MAX_INPUT_SIZE=4096
INSTRUMENT_SPECS=()
GEM_DIRS=()
EXTRA_CFLAGS=()

while [ $# -gt 0 ]; do
  case "$1" in
    --mode) MODE="$2"; shift 2 ;;
    --backend) BACKEND="$2"; shift 2 ;;
    --ruby-dir) RUBY_DIR="$2"; shift 2 ;;
    --harness) HARNESS="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --with-ext) WITH_EXT="$2"; shift 2 ;;
    --instrument-ruby) INSTRUMENT_SPECS+=("$2"); shift 2 ;;
    --gem-dir) GEM_DIRS+=("$2"); shift 2 ;;
    --cmp) USE_CMP=1; shift ;;
    --ijon) USE_IJON=1; shift ;;
    --vm-check) VM_CHECK=1; shift ;;
    --lto) USE_LTO=1; shift ;;
    --max-input-size) MAX_INPUT_SIZE="$2"; shift 2 ;;
    --jobs) JOBS="$2"; shift 2 ;;
    --cflag|--cflags) EXTRA_CFLAGS+=("$2"); shift 2 ;;
    *) echo "build_ruby_afl.sh: unknown option: $1" >&2; exit 2 ;;
  esac
done

[ -n "$OUTPUT" ] || { echo "build_ruby_afl.sh: --output is required" >&2; exit 2; }
[ -n "$HARNESS" ] || { echo "build_ruby_afl.sh: --harness is required" >&2; exit 2; }
[ -f "$HARNESS" ] || { echo "build_ruby_afl.sh: --harness not found: $HARNESS" >&2; exit 2; }
[ -d "$RUBY_DIR" ] || { echo "build_ruby_afl.sh: --ruby-dir not found: $RUBY_DIR" >&2; exit 2; }

RUBY_DIR="$(cd "$RUBY_DIR" && pwd)"
HARNESS="$(cd "$(dirname "$HARNESS")" && pwd)/$(basename "$HARNESS")"
mkdir -p "$(dirname "$OUTPUT")"
OUTPUT_DIR="$(cd "$(dirname "$OUTPUT")" && pwd)"
OUTPUT="$OUTPUT_DIR/$(basename "$OUTPUT")"

BUILD_ROOT="${FUZZ_BUILD_DIR:-$OUTPUT_DIR}"
mkdir -p "$BUILD_ROOT"
BUILD_ROOT="$(cd "$BUILD_ROOT" && pwd)"

CACHE_ROOT="${FUZZ_RUBY_AFL_CACHE:-$FUZZ_ROOT/tmp/ruby-afl-cache}"
mkdir -p "$CACHE_ROOT"
CACHE_ROOT="$(cd "$CACHE_ROOT" && pwd)"

SAN_TAG=""
SAN_FLAGS=""
RUNNER_SAN_FLAGS=""
if [ "${AFL_USE_ASAN:-0}" = "1" ]; then
  SAN_TAG="${SAN_TAG}-asan"
  SAN_FLAGS="$SAN_FLAGS -fsanitize=address"
  RUNNER_SAN_FLAGS="$RUNNER_SAN_FLAGS -fsanitize=address"
fi
if [ "${AFL_USE_UBSAN:-0}" = "1" ]; then
  SAN_TAG="${SAN_TAG}-ubsan"
  SAN_FLAGS="$SAN_FLAGS -fsanitize=undefined -fno-sanitize=function,alignment -fno-sanitize-recover=undefined"
  RUNNER_SAN_FLAGS="$RUNNER_SAN_FLAGS -fsanitize=undefined -fno-sanitize-recover=undefined"
fi
[ -z "$SAN_TAG" ] && SAN_TAG="-nosan"
[ "$VM_CHECK" = "1" ] && SAN_TAG="${SAN_TAG}-vmcheck"
[ "${AFL_LLVM_CMPLOG:-0}" = "1" ] && SAN_TAG="${SAN_TAG}-cmplog"
[ "${AFL_LLVM_ONLY_FSRV:-0}" = "1" ] && SAN_TAG="${SAN_TAG}-onlyfsrv"
[ "$USE_IJON" = "1" ] && SAN_TAG="${SAN_TAG}-ijon"

ORIG_WITH_EXT="$WITH_EXT"
if [ "$MODE" = "cov" ]; then
  CC_BIN="${CC:-clang}"
  COV_FLAGS="-fprofile-instr-generate -fcoverage-mapping"
  SAN_TAG="-cov"
  # Ensure Ruby stdlib coverage collector (`report/ruby_coverage.rb`) can run
  # inside this statically linked binary alongside any C-extension gems.
  for _cov_ext in coverage json cgi/escape; do
    case ",$WITH_EXT," in
      *",$_cov_ext,"*) ;;
      *) WITH_EXT="${WITH_EXT:+${WITH_EXT},}${_cov_ext}" ;;
    esac
  done
elif [ "$USE_LTO" = "1" ]; then
  CC_BIN="afl-clang-lto"
  COV_FLAGS=""
else
  CC_BIN="afl-clang-fast"
  COV_FLAGS=""
fi

RUBY_HEAD="$(git -c safe.directory='*' -C "$RUBY_DIR" rev-parse HEAD 2>/dev/null || echo 'no-git')"
RUBY_SHORT="${RUBY_HEAD:0:12}"

# Check whether a prebuilt static CRuby tree under /opt/ruby-afl/{nosan,ubsan,asan}
# satisfies this build (skips configuring & compiling CRuby completely).
PREBUILT_BASE="${FUZZ_RUBY_AFL_PREBUILT_DIR:-/opt/ruby-afl}"
PREBUILT_VARIANT=""
if [ "$MODE" = "cov" ]; then
  PREBUILT_VARIANT="nosan"
elif [ "${AFL_USE_ASAN:-0}" = "1" ] && [ "${AFL_USE_UBSAN:-0}" = "1" ] && [ "$VM_CHECK" = "1" ]; then
  PREBUILT_VARIANT="asan"
elif [ "${AFL_USE_ASAN:-0}" = "0" ] && [ "${AFL_USE_UBSAN:-0}" = "1" ] && [ "$VM_CHECK" = "1" ]; then
  PREBUILT_VARIANT="ubsan"
elif [ "${AFL_USE_ASAN:-0}" = "0" ] && [ "${AFL_USE_UBSAN:-0}" = "0" ] && [ "$VM_CHECK" = "0" ]; then
  PREBUILT_VARIANT="nosan"
fi

USE_PREBUILT=0
PREBUILT_DIR=""
if [ "${FUZZ_RUBY_AFL_NO_PREBUILT:-0}" != "1" ] && [ -n "$PREBUILT_VARIANT" ]; then
  case "$BACKEND" in
    ""|libyaml|libfyaml) _backend_prebuilt_ok=1 ;;
    *) _backend_prebuilt_ok=0 ;;
  esac
  PREBUILT_DIR="$PREBUILT_BASE/$PREBUILT_VARIANT"
  if [ "$_backend_prebuilt_ok" = "1" ] \
     && [ -f "$PREBUILT_DIR/libruby-static.a" ] && [ -f "$PREBUILT_DIR/.ruby_head" ] \
     && [ "$(cat "$PREBUILT_DIR/.ruby_head")" = "$RUBY_HEAD" ] \
     && [ -f "$PREBUILT_DIR/static_ext_preload.inc" ]; then
    _prebuilt_ok=1
    _prebuilt_exts=",$(cat "$PREBUILT_DIR/.with_ext" 2>/dev/null || true),"
    # Only use prebuilt CRuby when requested WITH_EXT are pure helper exts
    # (not fuzzed stdlib C extensions like json/psych/openssl/zlib; `date` is
    # allowed as a helper when external GEM_DIRS are being fuzzed, e.g. psych).
    IFS=',' read -ra _orig_exts <<< "$ORIG_WITH_EXT"
    for _e in "${_orig_exts[@]}"; do
      case "$_e" in
        ""|stringio|strscan|coverage|cgi/escape) ;;
        date)
          if [ "${#GEM_DIRS[@]}" -eq 0 ] || [[ "$_prebuilt_exts" != *",date,"* ]]; then
            _prebuilt_ok=0
          fi
          ;;
        *) _prebuilt_ok=0 ;;
      esac
    done
    # Any non-oracle custom CRuby CFLAG requires a custom CRuby build.
    for _f in "${EXTRA_CFLAGS[@]}"; do
      case "$_f" in
        -DFUZZ_WITH_URIPARSER|-DFUZZ_WITH_URIPARSER=*|-DFUZZ_WITH_LLHTTP|-DFUZZ_WITH_LLHTTP=*|-DFUZZ_WITH_EXPAT|-DFUZZ_WITH_EXPAT=*) ;;
        *) _prebuilt_ok=0 ;;
      esac
    done
    [ "$_prebuilt_ok" = "1" ] && USE_PREBUILT=1
  fi
fi

EXT_SLUG="$(printf '%s' "$WITH_EXT" | tr ',/' '__')"
BACKEND_TAG=""
[ -n "$BACKEND" ] && BACKEND_TAG="-${BACKEND}"
BUILD_TAG="${MODE}-${EXT_SLUG}${BACKEND_TAG}${SAN_TAG}"
YAML_LIB=""
YAML_PREFIX=""
YAML_CONF_EXTRA=()

# Optional C YAML backend build (libyaml / libfyaml) for Psych targets (shared across
# prebuilt and custom CRuby builds, keyed by backend + mode + sanitizer/instrumentation).
if [ "$BACKEND" = "libyaml" ] || [ "$BACKEND" = "libfyaml" ]; then
  YAML_CACHE_DIR="$CACHE_ROOT/yaml-${MODE}-${BACKEND}${SAN_TAG}"
  YAML_LOCK="${YAML_CACHE_DIR}.lock"
  mkdir -p "$YAML_CACHE_DIR"
  while ! mkdir "$YAML_LOCK" 2>/dev/null; do sleep 0.2; done
  trap 'rmdir "$YAML_LOCK" 2>/dev/null || true' EXIT

  YAML_PREFIX="$YAML_CACHE_DIR/yaml-prefix"
  LIBYAML_REPO="${LIBYAML_REPO:-https://github.com/yaml/libyaml.git}"
  LIBYAML_REF="${LIBYAML_REF:-0.2.7}"
  LIBFYAML_REPO="${LIBFYAML_REPO:-https://github.com/pantoniou/libfyaml.git}"
  LIBFYAML_REF="${LIBFYAML_REF:-b39cd5a09f0ef2c5fc9421f47f79f185db4ff98e}"

  fetch_yaml_repo() {
    local repo="$1" ref="$2" dest="$3"
    local lock="${dest}.lock"
    local ref_stamp="${dest}/.fetched_ref"
    while ! mkdir "$lock" 2>/dev/null; do sleep 0.2; done
    trap 'rmdir "$lock" 2>/dev/null || true' RETURN
    if [ ! -d "$dest/.git" ]; then
      echo "[ruby_afl] Cloning $repo ($ref) into $dest ..."
      mkdir -p "$dest"
      git -C "$dest" init -q
      git -C "$dest" remote add origin "$repo"
    fi
    if [ ! -f "$ref_stamp" ] || [ "$(cat "$ref_stamp")" != "$ref" ]; then
      echo "[ruby_afl] Fetching $repo ($ref) into $dest ..."
      git -C "$dest" -c safe.directory='*' fetch --depth 1 origin "$ref"
      git -C "$dest" -c safe.directory='*' checkout -q --force FETCH_HEAD
      printf '%s' "$ref" > "$ref_stamp"
    fi
    rmdir "$lock" 2>/dev/null || true
    trap - RETURN
  }

  if [ "$BACKEND" = "libyaml" ]; then
    YAML_SRC="$CACHE_ROOT/libyaml-src"
    fetch_yaml_repo "$LIBYAML_REPO" "$LIBYAML_REF" "$YAML_SRC"
    YAML_LIB="$YAML_PREFIX/lib/libyaml.a"
    YAML_CONF_EXTRA+=(--with-libyaml-dir="$YAML_PREFIX")
  else
    YAML_SRC="$CACHE_ROOT/libfyaml-src"
    fetch_yaml_repo "$LIBFYAML_REPO" "$LIBFYAML_REF" "$YAML_SRC"
    YAML_LIB="$YAML_PREFIX/lib/libfyaml.a"
    YAML_CONF_EXTRA+=(--enable-libfyaml)
  fi

  YAML_SAN_FLAGS="$SAN_FLAGS"
  YAML_BUILD_FLAGS="-O2 -g -fno-omit-frame-pointer $YAML_SAN_FLAGS $COV_FLAGS"
  for f in "${EXTRA_CFLAGS[@]}"; do
    YAML_BUILD_FLAGS="$YAML_BUILD_FLAGS $f"
  done
  YAML_STAMP="$YAML_PREFIX/.built.stamp"
  YAML_WANT="v1|${BACKEND}|${LIBYAML_REF}|${LIBFYAML_REF}|${CC_BIN}|${USE_LTO}|${YAML_BUILD_FLAGS}|${AFL_LLVM_CMPLOG:-0}|${AFL_LLVM_ONLY_FSRV:-0}"

  if [ ! -f "$YAML_LIB" ] || [ ! -f "$YAML_STAMP" ] || [ "$(cat "$YAML_STAMP")" != "$YAML_WANT" ]; then
    echo "[ruby_afl] Building $BACKEND ($BUILD_TAG) ..."
    YAML_WORK="$YAML_CACHE_DIR/yaml-build"
    rm -rf "$YAML_WORK" "$YAML_PREFIX"
    mkdir -p "$YAML_PREFIX"
    cp -aL "$YAML_SRC" "$YAML_WORK"
    (
      cd "$YAML_WORK"
      [ -d .git ] && git -c safe.directory='*' clean -fdx >/dev/null 2>&1 || true
      if [ "$USE_LTO" = "1" ]; then
        export AR="llvm-ar" RANLIB="llvm-ranlib" NM="llvm-nm"
      fi
      if [ ! -f configure ]; then
        ./bootstrap 2>/dev/null || ./bootstrap.sh 2>/dev/null || autoreconf -fi
      fi
      YAML_CONF_ARGS=()
      [ "$BACKEND" = "libfyaml" ] && YAML_CONF_ARGS+=(--disable-libclang --disable-network)
      SAVED_UBSAN_YAML="${AFL_USE_UBSAN:-0}"
      unset AFL_USE_UBSAN
      AFL_QUIET=1 \
      CC="$CC_BIN" \
      CFLAGS="$YAML_BUILD_FLAGS -fPIC" \
      LDFLAGS="$YAML_SAN_FLAGS $COV_FLAGS" \
        ./configure \
          --prefix="$YAML_PREFIX" \
          --enable-static \
          --disable-shared \
          --disable-dependency-tracking \
          "${YAML_CONF_ARGS[@]}"
      AFL_QUIET=1 make -j"$JOBS"
      YAML_STAGE="$(mktemp -d /tmp/rafl-yaml-stage.XXXXXX)"
      AFL_QUIET=1 make install DESTDIR="$YAML_STAGE"
      cp -R "${YAML_STAGE}${YAML_PREFIX}/." "$YAML_PREFIX/"
      rm -rf "$YAML_STAGE"
      if [ -f "$YAML_PREFIX/lib/pkgconfig/libfyaml.pc" ]; then
        sed -i 's/none required//g' "$YAML_PREFIX/lib/pkgconfig/libfyaml.pc"
      fi
      export AFL_USE_UBSAN="$SAVED_UBSAN_YAML"
    )
    printf '%s\n' "$YAML_WANT" > "$YAML_STAMP"
  fi
  rmdir "$YAML_LOCK" 2>/dev/null || true
  trap - EXIT
fi

if [ "$USE_PREBUILT" = "1" ]; then
  echo "[ruby_afl] Using prebuilt CRuby ($PREBUILT_DIR) for $(basename "$OUTPUT") ($BUILD_TAG) ..."
  CRUBY_SRC="$PREBUILT_BASE/src"
  CRUBY_BUILD="$PREBUILT_DIR"
  PRELOAD_INC="$PREBUILT_DIR/static_ext_preload.inc"
  CRUBY_CFLAGS="-O2 -g -fno-omit-frame-pointer $SAN_FLAGS $COV_FLAGS"
  [ "$VM_CHECK" = "1" ] && CRUBY_CFLAGS="$CRUBY_CFLAGS -DVM_CHECK_MODE=1"
  for f in "${EXTRA_CFLAGS[@]}"; do
    case "$f" in
      -DFUZZ_WITH_URIPARSER|-DFUZZ_WITH_URIPARSER=*) GEM_DIRS+=("$FUZZ_ROOT/oracles/uriparser") ;;
      -DFUZZ_WITH_LLHTTP|-DFUZZ_WITH_LLHTTP=*) GEM_DIRS+=("$FUZZ_ROOT/oracles/llhttp") ;;
      -DFUZZ_WITH_EXPAT|-DFUZZ_WITH_EXPAT=*) GEM_DIRS+=("$FUZZ_ROOT/oracles/expat") ;;
      *) ;;
    esac
  done
  ALLOWLIST="$BUILD_ROOT/.allowlist_$(basename "$OUTPUT").txt"
  {
    echo "src:*/ruby_afl_runner.c"
    echo "src:*/afl_fuzz_ext.h"
    for gd in "${GEM_DIRS[@]}"; do
      [ -n "$gd" ] && echo "src:${gd}/*"
    done
  } > "$ALLOWLIST"
  SAVED_AFL_USE_UBSAN="${AFL_USE_UBSAN:-0}"
  unset AFL_USE_UBSAN
else
RAFL_CACHE_DIR="$CACHE_ROOT/build-${RUBY_SHORT}-${BUILD_TAG}"
mkdir -p "$RAFL_CACHE_DIR"

# Serialize shared CRuby builds for the same (RUBY_SHORT, BUILD_TAG)
RAFL_CACHE_LOCK="${RAFL_CACHE_DIR}.lock"
while ! mkdir "$RAFL_CACHE_LOCK" 2>/dev/null; do sleep 0.2; done
cleanup_locks() {
  rmdir "$RAFL_CACHE_LOCK" 2>/dev/null || true
  [ -n "${CRUBY_SRC_LOCK:-}" ] && rmdir "$CRUBY_SRC_LOCK" 2>/dev/null || true
}
trap cleanup_locks EXIT

if [ "$BACKEND" = "nosimd" ]; then
  export JSON_DISABLE_SIMD=1
else
  unset JSON_DISABLE_SIMD
fi

# 1. Prepare clean CRuby source tree (shared across ruby_afl campaigns & variants).
CRUBY_SRC="$CACHE_ROOT/cruby-src-${RUBY_SHORT}"
CRUBY_SRC_LOCK="$CACHE_ROOT/.cruby-src-${RUBY_SHORT}.lock"
CRUBY_SRC_STAMP="$CRUBY_SRC/.cruby-ruby-afl-src.stamp"
CRUBY_SRC_WANT="v3|${RUBY_DIR}|${RUBY_HEAD}"

while ! mkdir "$CRUBY_SRC_LOCK" 2>/dev/null; do sleep 0.2; done
if [ ! -f "$CRUBY_SRC/configure" ] || [ ! -f "$CRUBY_SRC_STAMP" ] || [ "$(cat "$CRUBY_SRC_STAMP" 2>/dev/null)" != "$CRUBY_SRC_WANT" ]; then
  echo "[ruby_afl] Preparing clean CRuby source tree in $CRUBY_SRC ..."
  rm -rf "$CRUBY_SRC.tmp" "$CRUBY_SRC"
  mkdir -p "$CRUBY_SRC.tmp"
  if [ -d "$RUBY_DIR/.git" ]; then
    git -c safe.directory='*' -C "$RUBY_DIR" archive HEAD | tar -x -C "$CRUBY_SRC.tmp"
  else
    cp -a "$RUBY_DIR/." "$CRUBY_SRC.tmp/"
    # Strip any in-source build artifacts (e.g. from /opt/ruby) so VPATH never
    # tricks out-of-tree `make` into skipping dmyext.o / *-fake.rb / enc.mk.
    find "$CRUBY_SRC.tmp" -maxdepth 2 -name '*.o' -delete
    rm -rf "$CRUBY_SRC.tmp"/*-fake.rb \
           "$CRUBY_SRC.tmp"/Makefile \
           "$CRUBY_SRC.tmp"/GNUmakefile \
           "$CRUBY_SRC.tmp"/rbconfig.rb \
           "$CRUBY_SRC.tmp"/verconf.h \
           "$CRUBY_SRC.tmp"/enc.mk \
           "$CRUBY_SRC.tmp"/exts.mk \
           "$CRUBY_SRC.tmp"/miniruby \
           "$CRUBY_SRC.tmp"/ruby \
           "$CRUBY_SRC.tmp"/libruby* \
           "$CRUBY_SRC.tmp"/.ext \
           "$CRUBY_SRC.tmp"/config.status \
           "$CRUBY_SRC.tmp"/config.log \
           "$CRUBY_SRC.tmp"/.config.cache
  fi
  [ -f "$CRUBY_SRC.tmp/gems/bundled_gems" ] && : > "$CRUBY_SRC.tmp/gems/bundled_gems"
  (cd "$CRUBY_SRC.tmp" && ([ -f configure ] || ./autogen.sh))
  printf '%s\n' "$CRUBY_SRC_WANT" > "$CRUBY_SRC.tmp/.cruby-ruby-afl-src.stamp"
  mv "$CRUBY_SRC.tmp" "$CRUBY_SRC"
fi
rmdir "$CRUBY_SRC_LOCK" 2>/dev/null || true
CRUBY_SRC_LOCK=""

CRUBY_BUILD="$RAFL_CACHE_DIR/cruby"
mkdir -p "$CRUBY_BUILD"

# 2. Build AFL_LLVM_ALLOWLIST covering requested CRuby ext/* (shared cache)
#    and per-binary runner/gems allowlist in $BUILD_ROOT.
CRUBY_ALLOWLIST="$RAFL_CACHE_DIR/afl-allowlist.txt"
{
  echo "src:*/ruby_afl_runner.c"
  echo "src:*/afl_fuzz_ext.h"
  IFS=',' read -ra EXT_LIST <<< "$WITH_EXT"
  for e in "${EXT_LIST[@]}"; do
    [ -n "$e" ] && echo "src:*/ext/${e}/*"
  done
} > "$CRUBY_ALLOWLIST"

ALLOWLIST="$BUILD_ROOT/.allowlist_$(basename "$OUTPUT").txt"
cp "$CRUBY_ALLOWLIST" "$ALLOWLIST"
for gd in "${GEM_DIRS[@]}"; do
  [ -n "$gd" ] && echo "src:${gd}/*" >> "$ALLOWLIST"
done

CRUBY_CFLAGS="-O2 -g -fno-omit-frame-pointer $SAN_FLAGS $COV_FLAGS"
[ "$VM_CHECK" = "1" ] && CRUBY_CFLAGS="$CRUBY_CFLAGS -DVM_CHECK_MODE=1"
for f in "${EXTRA_CFLAGS[@]}"; do
  case "$f" in
    -DFUZZ_WITH_URIPARSER|-DFUZZ_WITH_URIPARSER=*) GEM_DIRS+=("$FUZZ_ROOT/oracles/uriparser") ;;
    -DFUZZ_WITH_LLHTTP|-DFUZZ_WITH_LLHTTP=*) GEM_DIRS+=("$FUZZ_ROOT/oracles/llhttp") ;;
    -DFUZZ_WITH_EXPAT|-DFUZZ_WITH_EXPAT=*) GEM_DIRS+=("$FUZZ_ROOT/oracles/expat") ;;
    *) CRUBY_CFLAGS="$CRUBY_CFLAGS $f" ;;
  esac
done

CRUBY_STAMP="$CRUBY_BUILD/.configured.stamp"
CRUBY_WANT="v3|${CRUBY_SRC_WANT}|${WITH_EXT}|${BACKEND}|${CC_BIN}|${USE_LTO}|${CRUBY_CFLAGS}|${AFL_LLVM_CMPLOG:-0}|${AFL_LLVM_ONLY_FSRV:-0}|${USE_IJON}"

SAVED_AFL_USE_UBSAN="${AFL_USE_UBSAN:-0}"
unset AFL_USE_UBSAN

if [ ! -f "$CRUBY_BUILD/Makefile" ] || [ ! -f "$CRUBY_STAMP" ] || [ "$(cat "$CRUBY_STAMP")" != "$CRUBY_WANT" ]; then
  echo "[ruby_afl] Configuring CRuby ($BUILD_TAG, ext=$WITH_EXT) ..."
  rm -rf "$CRUBY_BUILD/exts.mk" "$CRUBY_BUILD/ext/configure-ext.mk" "$CRUBY_BUILD/ext/psych" "$CRUBY_BUILD/libruby-static.a" "$CRUBY_BUILD/.vm_nocov.stamp"
  (
    cd "$CRUBY_BUILD"
    EXTRA_CONF=()
    if [ "$USE_LTO" = "1" ]; then
      EXTRA_CONF+=(AR="llvm-ar" RANLIB="llvm-ranlib" NM="llvm-nm")
    fi
    YAML_CPPFLAGS=""
    YAML_LDFLAGS=""
    if [ "${#YAML_CONF_EXTRA[@]}" -gt 0 ]; then
      EXTRA_CONF+=("${YAML_CONF_EXTRA[@]}")
      export PKG_CONFIG_PATH="${YAML_PREFIX}/lib/pkgconfig${PKG_CONFIG_PATH:+:${PKG_CONFIG_PATH}}"
      YAML_CPPFLAGS="-I${YAML_PREFIX}/include"
      YAML_LDFLAGS="-L${YAML_PREFIX}/lib"
    fi
    AFL_QUIET=1 \
    AFL_LLVM_ALLOWLIST="$CRUBY_ALLOWLIST" \
    CC="$CC_BIN" \
    CPPFLAGS="$YAML_CPPFLAGS" \
    CFLAGS="$CRUBY_CFLAGS" \
    LDFLAGS="$SAN_FLAGS $COV_FLAGS $YAML_LDFLAGS" \
      "$CRUBY_SRC/configure" \
        --disable-shared \
        --disable-install-doc \
        --disable-yjit \
        --disable-zjit \
        --disable-dtrace \
        --disable-rubygems \
        --with-static-linked-ext \
        --with-ext="$WITH_EXT" \
        "${EXTRA_CONF[@]}"
  )
  printf '%s\n' "$CRUBY_WANT" > "$CRUBY_STAMP"
fi

if [ ! -f "$CRUBY_BUILD/libruby-static.a" ] || [ ! -f "$CRUBY_BUILD/ext/extinit.c" ]; then
  echo "[ruby_afl] Building CRuby + static exts ($BUILD_TAG) ..."
  mkdir -p \
    "$CRUBY_BUILD/prism/util" \
    "$CRUBY_BUILD/enc/trans" \
    "$CRUBY_BUILD/gc/default" \
    "$CRUBY_BUILD/missing" \
    "$CRUBY_BUILD/coroutine/arm64" \
    "$CRUBY_BUILD/coroutine/amd64" \
    "$CRUBY_BUILD/coroutine/copy" \
    "$CRUBY_BUILD/coroutine/ucontext" \
    "$CRUBY_BUILD/ccan/list" \
    "$CRUBY_BUILD/dmyext"
  rm -f "$CRUBY_BUILD/.vm_nocov.stamp"
  (
    cd "$CRUBY_BUILD"
    if [ "${#YAML_CONF_EXTRA[@]}" -gt 0 ]; then
      export PKG_CONFIG_PATH="${YAML_PREFIX}/lib/pkgconfig${PKG_CONFIG_PATH:+:${PKG_CONFIG_PATH}}"
    fi
    AFL_QUIET=1 \
    AFL_LLVM_ALLOWLIST="$CRUBY_ALLOWLIST" \
    ASAN_OPTIONS=detect_leaks=0 \
      make yes-fake && \
    AFL_QUIET=1 \
    AFL_LLVM_ALLOWLIST="$CRUBY_ALLOWLIST" \
    ASAN_OPTIONS=detect_leaks=0 \
      make -j"$JOBS" dmyext.o dmyenc.o && \
    AFL_QUIET=1 \
    AFL_LLVM_ALLOWLIST="$CRUBY_ALLOWLIST" \
    ASAN_OPTIONS=detect_leaks=0 \
      make -j"$JOBS" ruby
  )
fi

if [ "$MODE" = "cov" ] && [ ! -f "$CRUBY_BUILD/.vm_nocov.stamp" ]; then
  vm_cmd="$( (make -C "$CRUBY_BUILD" Q= -n -W "$CRUBY_SRC/vm.c" vm.o | grep "clang " | tail -n 1 || true) | sed -E 's/-fprofile-instr-generate//g; s/-fcoverage-mapping//g')"
  if [ -n "$vm_cmd" ]; then
    echo "[ruby_afl] Recompiling vm.o without coverage mapping (Clang 20 covfun workaround) ..."
    (cd "$CRUBY_BUILD" && eval "$vm_cmd" && ar r libruby-static.a vm.o)
    : > "$CRUBY_BUILD/.vm_nocov.stamp"
  fi
fi

# 3. Generate static_ext_preload.inc from CRuby's ext/extinit.c so every static ext
#    is initialized and rb_provide()'d before harness.rb runs (zero dynamic .so loads).
PRELOAD_INC="$RAFL_CACHE_DIR/static_ext_preload.inc"
ruby -e '
  src = File.read(ARGV[0])
  lines = []
  src.scan(/init\((Init_\w+),\s*"([^"]+)"\)/) do |fn, name|
    lines << "{ extern void #{fn}(void); #{fn}(); rb_provide(\"#{name}.so\"); }"
  end
  File.write(ARGV[1], lines.join("\n") + "\n")
' "$CRUBY_BUILD/ext/extinit.c" "$PRELOAD_INC"

# Release shared CRuby cache lock — everything below is per-target in $BUILD_ROOT.
rmdir "$RAFL_CACHE_LOCK" 2>/dev/null || true
trap - EXIT
fi

# 4. Stage Prism-instrumented Ruby library tree + harness into instrumented_lib/.
INST_LIB="$BUILD_ROOT/instrumented_lib_$(basename "$OUTPUT")"
EDGE_MAP="$BUILD_ROOT/edge_map_$(basename "$OUTPUT").json"
rm -rf "$INST_LIB"
mkdir -p "$INST_LIB"

INST_FLAGS=(--ijon)
[ "$USE_CMP" = "1" ] && INST_FLAGS+=(--cmp)

NEXT_EDGE_ID=0
# Instrument harness.rb itself first
"$FUZZ_ROOT/tools/ruby_afl_instrument.rb" \
  --src "$HARNESS" \
  --out "$INST_LIB" \
  --edge-map "$EDGE_MAP" \
  --start-id "$NEXT_EDGE_ID" \
  "${INST_FLAGS[@]}"
NEXT_EDGE_ID="$(ruby -rjson -e 'puts JSON.parse(File.read(ARGV[0]))["edge_count"].to_i' "$EDGE_MAP")"

# Instrument each requested Ruby tree (format: SRC[:SUBDIR[:GLOB1,GLOB2]])
for spec in "${INSTRUMENT_SPECS[@]}"; do
  IFS=':' read -r raw_src sub_dir glob_csv <<< "$spec"
  if [ -e "$raw_src" ]; then
    src_abs="$raw_src"
  elif [ -e "$FUZZ_ROOT/$raw_src" ]; then
    src_abs="$FUZZ_ROOT/$raw_src"
  elif [ -e "$CRUBY_SRC/$raw_src" ]; then
    src_abs="$CRUBY_SRC/$raw_src"
  else
    echo "build_ruby_afl.sh: --instrument-ruby source not found: $raw_src" >&2
    exit 1
  fi
  dest_dir="$INST_LIB"
  [ -n "${sub_dir:-}" ] && dest_dir="$INST_LIB/$sub_dir"
  INC_ARGS=()
  if [ -n "${glob_csv:-}" ]; then
    IFS=',' read -ra GLOBS <<< "$glob_csv"
    for g in "${GLOBS[@]}"; do
      [ -n "$g" ] && INC_ARGS+=(--include "$g")
    done
  fi
  TMP_MAP="$BUILD_ROOT/.edge_map_part_$(basename "$OUTPUT").json"
  "$FUZZ_ROOT/tools/ruby_afl_instrument.rb" \
    --src "$src_abs" \
    --out "$dest_dir" \
    --edge-map "$TMP_MAP" \
    --start-id "$NEXT_EDGE_ID" \
    "${INC_ARGS[@]}" \
    "${INST_FLAGS[@]}"
  # Merge edge maps (including autodict tokens)
  NEXT_EDGE_ID="$(ruby -rjson -e '
    a = JSON.parse(File.read(ARGV[0]))
    b = JSON.parse(File.read(ARGV[1]))
    a["edges"].concat(b["edges"])
    a["ijon_sites"].concat(b["ijon_sites"])
    ad = (Array(a["autodict_hex"]) + Array(b["autodict_hex"])).uniq.first(512)
    a["autodict_hex"] = ad
    a["edge_count"] = a["edges"].size
    a["ijon_count"] = a["ijon_sites"].size
    a["autodict_count"] = ad.size
    File.write(ARGV[0], JSON.pretty_generate(a) + "\n")
    puts a["edge_count"]
  ' "$EDGE_MAP" "$TMP_MAP")"
done

# Generate autodict.inc (AFL++ length-prefixed [len][bytes...] static array)
AUTODICT_INC="$BUILD_ROOT/autodict_$(basename "$OUTPUT").inc"
AUTODICT_COUNT="$(ruby -rjson -e '
  m = JSON.parse(File.read(ARGV[0]))
  hexes = Array(m["autodict_hex"]).uniq.first(512)
  bytes = []
  tok_count = 0
  hexes.each do |h|
    raw = [h].pack("H*")
    next if raw.bytesize < 2 || raw.bytesize > 128

    bytes << raw.bytesize
    raw.each_byte { |b| bytes << b }
    tok_count += 1
  end
  File.open(ARGV[1], "w") do |f|
    if bytes.empty?
      f.puts "static const uint8_t g_afl_ruby_autodict[1] = {0};"
      f.puts "static const uint32_t g_afl_ruby_autodict_len = 0;"
    else
      f.puts "static const uint8_t g_afl_ruby_autodict[#{bytes.size}] = {"
      bytes.each_slice(16) do |slice|
        f.puts "  " + slice.map { |b| format("0x%02x", b) }.join(", ") + ","
      end
      f.puts "};"
      f.puts "static const uint32_t g_afl_ruby_autodict_len = #{bytes.size}u;"
    end
  end
  puts tok_count
' "$EDGE_MAP" "$AUTODICT_INC")"

# 5. Build all external C-extension gems (including `oracles/*`) as shared `.so`
#    extensions loaded via normal Ruby `require` before `__AFL_INIT()`.
EXTRA_LP_LIST=""
EXT_SO_DIR="$BUILD_ROOT/ext_so_$(basename "$OUTPUT")"
rm -rf "$EXT_SO_DIR"
mkdir -p "$EXT_SO_DIR"
SO_CC_BIN="$CC_BIN"
if [ "$MODE" = "fuzz" ] && [ "$USE_LTO" = "1" ]; then
  SO_CC_BIN="afl-clang-fast"
fi
BUILT_SO_PATHS=()

for gd in "${GEM_DIRS[@]}"; do
  gd_abs="$(cd "$gd" && pwd)"
  if [ -d "$gd_abs/lib" ]; then
    EXTRA_LP_LIST="${EXTRA_LP_LIST:+${EXTRA_LP_LIST}:}$gd_abs/lib"
  fi
  if [ -d "$gd_abs/ext" ]; then
    while IFS= read -r extconf; do
      ext_dir="$(dirname "$extconf")"
      ext_name="$(basename "$ext_dir")"
      gem_base="$(basename "$gd_abs")"
      gem_build="$(mktemp -d "/tmp/rafl_gem_$(basename "$OUTPUT")_${gem_base}_${ext_name}.XXXXXX")"
      echo "src:${gem_build}/*" >> "$ALLOWLIST"
      echo "[ruby_afl] Building shared C ext in $ext_dir ..."
      (
        cd "$gem_build"
        if [ "${#YAML_CONF_EXTRA[@]}" -gt 0 ]; then
          export PKG_CONFIG_PATH="${YAML_PREFIX}/lib/pkgconfig${PKG_CONFIG_PATH:+:${PKG_CONFIG_PATH}}"
        fi
        _ext_cflags="$CRUBY_CFLAGS${EXTRA_CFLAGS[*]:+ ${EXTRA_CFLAGS[*]}}"
        _ext_ldflags="$SAN_FLAGS${COV_FLAGS:+ $COV_FLAGS}${YAML_PREFIX:+ -L${YAML_PREFIX}/lib}"
        NOKOGIRI_USE_SYSTEM_LIBRARIES=1 \
        ASAN_OPTIONS=detect_leaks=0 \
        AFL_QUIET=1 \
        AFL_LLVM_ALLOWLIST="$ALLOWLIST" \
        CC="$SO_CC_BIN" \
        CPPFLAGS="${YAML_PREFIX:+-I${YAML_PREFIX}/include}" \
        CFLAGS="$_ext_cflags" \
        LDFLAGS="$_ext_ldflags" \
          "$CRUBY_BUILD/ruby" -I"$CRUBY_BUILD" -I"$CRUBY_BUILD/.ext/common" -I"$RUBY_DIR/lib" -rrubygems/version "$extconf" \
            --with-cflags="$_ext_cflags" \
            ${_ext_ldflags:+--with-ldflags="$_ext_ldflags"} \
            "${YAML_CONF_EXTRA[@]}"
        NOKOGIRI_USE_SYSTEM_LIBRARIES=1 \
        AFL_QUIET=1 \
        AFL_LLVM_ALLOWLIST="$ALLOWLIST" \
          make -j"$JOBS" CC="$SO_CC_BIN"
      )
      built_so="$(find "$gem_build" -maxdepth 2 -name "${ext_name}.so" -type f | head -n 1 || true)"
      if [ -z "$built_so" ]; then
        built_so="$(find "$gem_build" -maxdepth 2 -name "*.so" -type f | head -n 1 || true)"
      fi
      if [ -z "$built_so" ]; then
        echo "build_ruby_afl.sh: failed to locate built .so in $gem_build" >&2
        rm -rf "$gem_build"
        exit 1
      fi
      so_fname="$(basename "$built_so")"
      mkdir -p "$EXT_SO_DIR/$gem_base" "$EXT_SO_DIR/$ext_name"
      cp -f "$built_so" "$EXT_SO_DIR/$so_fname"
      rm -rf "$gem_build"
      if [ "${FUZZ_RUBY_AFL_SKIP_INST_CHECK:-0}" != "1" ]; then
        _so_is_oracle=0
        case "$gd_abs" in
          "$FUZZ_ROOT"/oracles/*) _so_is_oracle=1 ;;
        esac
        if [ "$_so_is_oracle" = "0" ]; then
          if [ "$MODE" = "fuzz" ] && [ "${AFL_LLVM_ONLY_FSRV:-0}" != "1" ]; then
            if ! grep -aqE '__sanitizer_cov_trace_pc_guard|__afl_area_ptr' "$EXT_SO_DIR/$so_fname"; then
              echo "build_ruby_afl.sh: ERROR: $so_fname ($gem_base) built without AFL++ instrumentation (CC=$SO_CC_BIN)" >&2
              exit 1
            fi
          elif [ "$MODE" = "cov" ]; then
            if ! grep -aq '__llvm_prf_' "$EXT_SO_DIR/$so_fname"; then
              echo "build_ruby_afl.sh: ERROR: $so_fname ($gem_base) built without LLVM coverage mapping (COV_FLAGS=$COV_FLAGS)" >&2
              exit 1
            fi
          fi
        fi
      fi
      ln -sf "../$so_fname" "$EXT_SO_DIR/$gem_base/$so_fname"
      if [ "$ext_name" != "$gem_base" ]; then
        ln -sf "../$so_fname" "$EXT_SO_DIR/$ext_name/$so_fname"
      fi
      # Also mirror nested ext subdirs (e.g. ext/json/ext/parser -> json/ext/parser.so)
      ext_rel="${ext_dir#"$gd_abs/ext/"}"
      ext_req_dir="$(dirname "$ext_rel")"
      if [ "$ext_req_dir" != "." ] && [ "$ext_req_dir" != "$ext_rel" ]; then
        mkdir -p "$EXT_SO_DIR/$ext_req_dir"
        ln -sf "$EXT_SO_DIR/$so_fname" "$EXT_SO_DIR/$ext_req_dir/$so_fname"
      fi
      BUILT_SO_PATHS+=("$EXT_SO_DIR/$so_fname")
    done < <(find "$gd_abs/ext" -name 'extconf.rb' | sort)
  fi
done

if [ "${#BUILT_SO_PATHS[@]}" -gt 0 ]; then
  EXTRA_LP_LIST="$EXT_SO_DIR${EXTRA_LP_LIST:+:${EXTRA_LP_LIST}}"
fi

ruby -rjson -e 'File.write(ARGV[0], "#{JSON.pretty_generate(ARGV[1..])}\n")' "${OUTPUT}.objects.json" "${BUILT_SO_PATHS[@]}"

INST_HARNESS="$INST_LIB/$(basename "$HARNESS")"

# 6. Link ruby_afl_runner.c against static CRuby + static core exts (exporting
#    symbols dynamically for shared gem/oracle `.so` extensions).
echo "[ruby_afl] Linking $OUTPUT ($BUILD_TAG, ${NEXT_EDGE_ID} Ruby edges) ..."

RUBY_INC_ARCH="$(find "$CRUBY_BUILD/.ext/include" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | head -n 1 || true)"
EXT_ARCHIVES=()
while IFS= read -r a; do
  [ -n "$a" ] && EXT_ARCHIVES+=("$a")
done < <(find "$CRUBY_BUILD/ext" -name '*.a' -type f | sort)

ENC_ARCHIVES=()
for ea in "$CRUBY_BUILD/enc/libenc.a" "$CRUBY_BUILD/enc/libtrans.a"; do
  [ -f "$ea" ] && ENC_ARCHIVES+=("$ea")
done

EXTINIT_OBJ=""
[ -f "$CRUBY_BUILD/ext/extinit.o" ] && EXTINIT_OBJ="$CRUBY_BUILD/ext/extinit.o"
ENCINIT_OBJ=""
[ -f "$CRUBY_BUILD/enc/encinit.o" ] && ENCINIT_OBJ="$CRUBY_BUILD/enc/encinit.o"
DMYEXT_OBJ=""
[ -f "$CRUBY_BUILD/dmyenc.o" ] && DMYEXT_OBJ="$CRUBY_BUILD/dmyenc.o"
[ -n "$ENCINIT_OBJ" ] && DMYEXT_OBJ="$ENCINIT_OBJ"

INC_FLAGS=(
  "-I$CRUBY_SRC/include"
  "-I$CRUBY_BUILD"
)
[ -n "$RUBY_INC_ARCH" ] && INC_FLAGS+=("-I$RUBY_INC_ARCH")

LINK_LIBS=(-lz -lrt -lgmp -ldl -lcrypt -lm -lpthread)
case ",$WITH_EXT," in
  *,openssl,*) LINK_LIBS=(-lssl -lcrypto "${LINK_LIBS[@]}") ;;
esac
VALID_LIBS=()
for lib in "${LINK_LIBS[@]}"; do
  if printf 'int main(void){return 0;}\n' | clang -x c - "$lib" -o /dev/null 2>/dev/null; then
    VALID_LIBS+=("$lib")
  fi
done

RUNNER_CFLAGS_ARR=(
  -O2 -g -fno-omit-frame-pointer
  "-DFUZZ_MAX_INPUT_SIZE=${MAX_INPUT_SIZE}"
  "-DFUZZ_RUBY_NUM_EDGES=${NEXT_EDGE_ID}"
  "-DFUZZ_RUBY_HARNESS_DEFAULT=\"${INST_HARNESS}\""
  "-DFUZZ_RUBY_INST_LIB_DEFAULT=\"${INST_LIB}\""
  "-DFUZZ_RUBY_EXTRA_LOAD_PATH_DEFAULT=\"${EXTRA_LP_LIST}\""
  "-DFUZZ_STATIC_EXT_PRELOAD_INC=\"${PRELOAD_INC}\""
  "-DFUZZ_RUBY_AUTODICT_INC=\"${AUTODICT_INC}\""
)

read -ra RUNNER_SAN_ARR <<< "$RUNNER_SAN_FLAGS"
read -ra SAN_ARR <<< "$SAN_FLAGS"
read -ra COV_ARR <<< "$COV_FLAGS"

IJON_ENV=()
[ "$USE_IJON" = "1" ] && IJON_ENV=(AFL_LLVM_IJON=1)

DT_NEEDED_ARGS=()
if [ "${#BUILT_SO_PATHS[@]}" -gt 0 ]; then
  DT_NEEDED_ARGS=("-Wl,--no-as-needed" "${BUILT_SO_PATHS[@]}" "-Wl,--as-needed" "-Wl,-rpath,\$ORIGIN/ext_so_$(basename "$OUTPUT")")
fi

env "${IJON_ENV[@]}" \
  AFL_QUIET=1 \
  AFL_LLVM_ALLOWLIST="$ALLOWLIST" \
  "$CC_BIN" \
    "${RUNNER_CFLAGS_ARR[@]}" \
    "${RUNNER_SAN_ARR[@]}" \
    "${COV_ARR[@]}" \
    "${INC_FLAGS[@]}" \
    "$SCRIPT_DIR/ruby_afl_runner.c" \
    ${EXTINIT_OBJ:+"$EXTINIT_OBJ"} \
    ${DMYEXT_OBJ:+"$DMYEXT_OBJ"} \
    -Wl,--start-group \
      "${EXT_ARCHIVES[@]}" \
      "${ENC_ARCHIVES[@]}" \
      ${YAML_LIB:+"$YAML_LIB"} \
      "$CRUBY_BUILD/libruby-static.a" \
    -Wl,--end-group \
    -Wl,--export-dynamic \
    "${DT_NEEDED_ARGS[@]}" \
    "${SAN_ARR[@]}" \
    "${COV_ARR[@]}" \
    "${VALID_LIBS[@]}" \
    -o "$OUTPUT"

export AFL_USE_UBSAN="$SAVED_AFL_USE_UBSAN"
echo "[ruby_afl] Built $OUTPUT (${NEXT_EDGE_ID} Ruby edges, ${AUTODICT_COUNT} autodict tokens -> $EDGE_MAP)"
