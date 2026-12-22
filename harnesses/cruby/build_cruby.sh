#!/usr/bin/env bash
# Builds a CRuby execution fuzzer (`--mode fuzz`) or standalone verifier
# (`--mode verify`) from a synced ruby/ruby source tree.
#
# Usage:
#   build_cruby.sh --mode fuzz|verify --ruby-dir DIR --output PATH
#                  [--jit none|yjit|zjit|both] [--vm-check] [--max-input-size N]
#                  [--cflag FLAG]...

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"

MODE="fuzz"
RUBY_DIR="${RUBY_ORACLE_DIR:-/opt/ruby}"
OUTPUT=""
JIT_MODE="none"
VM_CHECK="0"
SLAB_SAN="${FUZZ_CRUBY_SLAB_SAN:-0}"
WANT_LTO="${FUZZ_CRUBY_LTO:-0}"
MAX_INPUT_SIZE="4096"
ARCH=""
AFL_PATH_DIR="${AFL_PATH:-/usr/local/lib/afl}"
EXTRA_CFLAGS=()

while [ "$#" -gt 0 ]; do
  case "$1" in
    --mode) MODE="$2"; shift 2 ;;
    --ruby-dir) RUBY_DIR="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --jit) JIT_MODE="$2"; shift 2 ;;
    --vm-check) VM_CHECK="1"; shift ;;
    --slab-san) SLAB_SAN="1"; shift ;;
    --lto) WANT_LTO="1"; shift ;;
    --max-input-size) MAX_INPUT_SIZE="$2"; shift 2 ;;
    --arch) ARCH="$2"; shift 2 ;;
    --afl-path) AFL_PATH_DIR="$2"; shift 2 ;;
    --cflag) EXTRA_CFLAGS+=("$2"); [ "$2" = "-DRUBY_FUZZ_SLAB_SAN" ] && SLAB_SAN="1"; shift 2 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [ -z "$OUTPUT" ]; then
  echo "Usage: $0 --mode fuzz|verify [--ruby-dir DIR] --output PATH [--jit none|yjit|zjit|both] [--vm-check]" >&2
  exit 2
fi

if [ ! -f "$RUBY_DIR/configure.ac" ] || [ ! -f "$RUBY_DIR/vm_core.h" ]; then
  echo "Invalid --ruby-dir '$RUBY_DIR' (missing configure.ac or vm_core.h)" >&2
  exit 1
fi

OUTPUT_DIR="$(mkdir -p "$(dirname "$OUTPUT")" && cd "$(dirname "$OUTPUT")" && pwd)"
PATCH_DIR="$ROOT_DIR/patches/cruby"

# Prepare a single shared, patched CRuby source tree under OUTPUT_DIR/cruby-src
# using an atomic mkdir lockdir (reliable across Docker Desktop VirtioFS bind
# mounts) so parallel builds never race on git apply / autogen.sh and never
# mutate /opt/ruby or a user-provided RUBY_DIR.
SRC_WORK="$OUTPUT_DIR/cruby-src"
SRC_LOCKDIR="$OUTPUT_DIR/.cruby-src.lockdir"
SRC_STAMP="$SRC_WORK/.cruby-src.stamp"
PATCH_HASH="$(cat "$PATCH_DIR"/*.patch 2>/dev/null | cksum | awk '{print $1}')"
SRC_HEAD="$(GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0='*' git -C "$RUBY_DIR" rev-parse HEAD 2>/dev/null || echo 'no-git')"
WANT_STAMP="v3|${RUBY_DIR}|${SRC_HEAD}|${PATCH_HASH}"

prepare_cruby_src() {
  if [ -f "$SCRIPT_DIR/patch_slab_san.rb" ]; then
    WANT_STAMP="${WANT_STAMP}|slabsan=$(cksum "$SCRIPT_DIR/patch_slab_san.rb" | awk '{print $1}')"
  fi
  if [ -f "$SRC_STAMP" ] && [ "$(cat "$SRC_STAMP" 2>/dev/null)" = "$WANT_STAMP" ] && [ -f "$SRC_WORK/configure" ]; then
    return 0
  fi
  echo "[cruby] Preparing patched CRuby source tree in $SRC_WORK (from $RUBY_DIR) ..."
  rm -rf "$SRC_WORK.tmp"
  if [ -d "$RUBY_DIR/.git" ]; then
    mkdir -p "$SRC_WORK.tmp"
    git -c safe.directory='*' -C "$RUBY_DIR" archive HEAD | tar -x -C "$SRC_WORK.tmp"
    # Copy pre-generated enc/trans/*.c tables (if already built in RUBY_DIR) so
    # parallel out-of-tree builds never race writing generated tables into SRC_WORK.
    if [ -d "$RUBY_DIR/enc/trans" ]; then
      for f in "$RUBY_DIR"/enc/trans/*.c; do
        [ -f "$f" ] && [ ! -f "$SRC_WORK.tmp/enc/trans/$(basename "$f")" ] && cp -p "$f" "$SRC_WORK.tmp/enc/trans/"
      done
    fi
  else
    cp -a "$RUBY_DIR" "$SRC_WORK.tmp"
  fi
  # Skip bundled gems (debug/rbs/etc.) so parallel out-of-tree builds do not
  # clone into the shared source tree or require network access during build.
  if [ -f "$SRC_WORK.tmp/gems/bundled_gems" ]; then
    : > "$SRC_WORK.tmp/gems/bundled_gems"
  fi
  if [ -d "$PATCH_DIR" ]; then
    for p in "$PATCH_DIR"/*.patch; do
      [ -f "$p" ] || continue
      if ! (cd "$SRC_WORK.tmp" && GIT_CEILING_DIRECTORIES="$OUTPUT_DIR" git apply --reverse --check "$p" >/dev/null 2>&1); then
        echo "[cruby] Applying patch $(basename "$p") ..."
        (cd "$SRC_WORK.tmp" && GIT_CEILING_DIRECTORIES="$OUTPUT_DIR" git apply -C1 "$p")
      fi
    done
  fi
  if [ -f "$SCRIPT_DIR/patch_slab_san.rb" ] && [ -f "$SRC_WORK.tmp/gc/default/default.c" ]; then
    ruby "$SCRIPT_DIR/patch_slab_san.rb" "$SRC_WORK.tmp/gc/default/default.c"
  fi
  if [ ! -f "$SRC_WORK.tmp/configure" ]; then
    echo "[cruby] Running autogen.sh in $SRC_WORK.tmp ..."
    (cd "$SRC_WORK.tmp" && ./autogen.sh)
  fi
  printf '%s\n' "$WANT_STAMP" > "$SRC_WORK.tmp/.cruby-src.stamp"
  rm -rf "$SRC_WORK"
  mv "$SRC_WORK.tmp" "$SRC_WORK"
}

while ! mkdir "$SRC_LOCKDIR" 2>/dev/null; do
  sleep 0.2
done
trap 'rmdir "$SRC_LOCKDIR" 2>/dev/null || true' EXIT
prepare_cruby_src
rmdir "$SRC_LOCKDIR" 2>/dev/null || true
trap - EXIT
RUBY_DIR="$SRC_WORK"

CC_BIN="afl-clang-fast"
USE_LTO="0"
SAN_FLAGS=""
BUILD_TAG="fuzz"

if [ "$MODE" = "verify" ]; then
  CC_BIN="clang"
  SAN_FLAGS="-fsanitize=address,undefined -fno-sanitize=function,alignment -fno-sanitize-recover=undefined"
  BUILD_TAG="verify"
elif [ "$MODE" = "coverage" ]; then
  CC_BIN="clang"
  SAN_FLAGS="-fprofile-instr-generate -fcoverage-mapping"
  BUILD_TAG="coverage"
else
  BUG_PASS_ON="0"
  if [ "${AFL_LLVM_BUG:-0}" = "1" ] || [ "${AFL_LLVM_BUG_SCALAR:-0}" = "1" ] || \
     [ "${AFL_LLVM_BUG_BUDGET:-0}" = "1" ] || [ "${AFL_LLVM_BUG_SIZEFILL:-0}" = "1" ] || \
     [ "${AFL_LLVM_BUG_ALLOCSIZE:-0}" = "1" ] || [ "${AFL_LLVM_BUG_SLACK:-0}" = "1" ]; then
    BUG_PASS_ON="1"
  fi
  if [ -z "$ARCH" ] && [ "$BUG_PASS_ON" = "0" ] && [ "$WANT_LTO" = "1" ] && [ "${AFL_LLVM_ONLY_FSRV:-0}" != "1" ] && command -v afl-clang-lto >/dev/null 2>&1; then
    CC_BIN="afl-clang-lto"
    USE_LTO="1"
  fi
  SAN_LIST=()
  if [ "${AFL_USE_ASAN:-0}" = "1" ]; then
    SAN_LIST+=("address")
  fi
  if [ "${AFL_USE_UBSAN:-0}" = "1" ]; then
    SAN_LIST+=("undefined")
  fi
  if [ "${#SAN_LIST[@]}" -gt 0 ]; then
    JOINED="$(IFS=,; echo "${SAN_LIST[*]}")"
    SAN_FLAGS="-fsanitize=$JOINED"
    if [ "${AFL_USE_UBSAN:-0}" = "1" ]; then
      SAN_FLAGS="$SAN_FLAGS -fno-sanitize=function,alignment -fno-sanitize-recover=undefined"
      # Prevent afl-clang-fast/lto from re-appending -fsanitize=undefined after
      # -fno-sanitize=function,alignment (which would re-enable function/alignment checks).
      unset AFL_USE_UBSAN
    fi
    BUILD_TAG="fuzz-${JOINED//,/-}"
  else
    BUILD_TAG="fuzz-nosan"
  fi
  if [ "$USE_LTO" = "1" ]; then
    BUILD_TAG="${BUILD_TAG}-lto"
  fi
  if [ "${AFL_LLVM_ONLY_FSRV:-0}" = "1" ]; then
    BUILD_TAG="${BUILD_TAG}-sand"
  fi
  if [ "${AFL_LLVM_CMPLOG:-0}" = "1" ]; then
    BUILD_TAG="${BUILD_TAG}-cmplog"
  fi
  if [ "$BUG_PASS_ON" = "1" ]; then
    BUILD_TAG="${BUILD_TAG}-bug"
  fi
fi

OPT_FLAG="-O2"
[ -n "$SAN_FLAGS" ] && OPT_FLAG="-O1"
[ -n "$ARCH" ] && OPT_FLAG="-O1"

CROSS_TRIPLE=""
CROSS_RT_OBJ=""
CROSS_CONF_ARGS=()
CROSS_LDFLAGS=""
if [ -n "$ARCH" ]; then
  CC_BIN="clang"
  USE_LTO="0"
  JIT_MODE="none"
  case "$ARCH" in
    arm32)
      CROSS_TRIPLE="arm-linux-gnueabihf"
      CROSS_RT_OBJ="$(cd "$AFL_PATH_DIR" && pwd)/afl-compiler-rt-armhf.o"
      # Use _setjmp instead of __builtin_setjmp on arm32: __builtin_setjmp does
      # not save/restore callee-saved registers (r4-r10), so PCGUARD hoisting
      # __afl_area_ptr into r7 across ruby_setjmp() segfaults on longjmp.
      CROSS_CONF_ARGS=(--host=arm-linux-gnueabihf --with-setjmp-type=_setjmp --without-gmp "--with-out-ext=openssl,psych,zlib,-test-/*")
      CROSS_LDFLAGS="--target=arm-linux-gnueabihf -latomic"
      ;;
    ppc)
      CROSS_TRIPLE="powerpc-linux-gnu"
      CROSS_RT_OBJ="$(cd "$AFL_PATH_DIR" && pwd)/afl-compiler-rt-ppc.o"
      CROSS_CONF_ARGS=(--host=powerpc-linux-gnu --with-setjmp-type=_setjmp --without-gmp "--with-out-ext=openssl,psych,zlib,-test-/*")
      CROSS_LDFLAGS="--target=powerpc-linux-gnu -isystem /usr/powerpc-linux-gnu/include -msecure-plt -latomic"
      ;;
    *)
      echo "Unsupported --arch '$ARCH' (expected arm32|ppc)" >&2
      exit 2
      ;;
  esac
  BUILD_TAG="${BUILD_TAG}-${ARCH}"
fi

CPPFLAGS_STR="-DRUBY_FUZZ_OP_BUDGET"
if [ "$VM_CHECK" = "1" ]; then
  CPPFLAGS_STR="$CPPFLAGS_STR -DVM_CHECK_MODE=1"
  BUILD_TAG="${BUILD_TAG}-vmcheck"
fi
if [ "$SLAB_SAN" = "1" ]; then
  CPPFLAGS_STR="$CPPFLAGS_STR -DRUBY_FUZZ_SLAB_SAN"
  BUILD_TAG="${BUILD_TAG}-slabsan"
fi

OPTFLAGS_STR="$OPT_FLAG -fno-omit-frame-pointer"
SAN_LDFLAGS="$SAN_FLAGS"
if [ -n "$CROSS_TRIPLE" ]; then
  if [ "$MODE" = "fuzz" ]; then
    AFL_PATH_DIR="$(cd "$AFL_PATH_DIR" && pwd)"
    OPTFLAGS_STR="$OPTFLAGS_STR -fpass-plugin=$AFL_PATH_DIR/SanitizerCoveragePCGUARD.so"
  fi
  if [ -n "$SAN_FLAGS" ]; then
    SAN_LDFLAGS="-fno-sanitize-link-runtime -lubsan"
  fi
fi
if [ "$MODE" = "coverage" ]; then
  OPTFLAGS_STR="$OPTFLAGS_STR $SAN_FLAGS -fcoverage-prefix-map=$RUBY_DIR=."
elif [ -n "$SAN_FLAGS" ]; then
  OPTFLAGS_STR="$OPTFLAGS_STR $SAN_FLAGS"
fi

JIT_CONF_ARGS=()
case "$JIT_MODE" in
  none)
    JIT_CONF_ARGS+=(--disable-yjit --disable-zjit)
    ;;
  yjit)
    JIT_CONF_ARGS+=(--enable-yjit --disable-zjit)
    BUILD_TAG="${BUILD_TAG}-yjit"
    ;;
  zjit)
    JIT_CONF_ARGS+=(--disable-yjit --enable-zjit)
    BUILD_TAG="${BUILD_TAG}-zjit"
    ;;
  both)
    JIT_CONF_ARGS+=(--enable-yjit --enable-zjit)
    BUILD_TAG="${BUILD_TAG}-yjit-zjit"
    ;;
  *)
    echo "Unsupported --jit '$JIT_MODE' (expected none|yjit|zjit|both)" >&2
    exit 2
    ;;
esac

RUSTC_EXTRA_FLAGS=""
if [ "$MODE" = "fuzz" ] && [ "${AFL_LLVM_ONLY_FSRV:-0}" != "1" ] && [ "$JIT_MODE" != "none" ]; then
  # Instrument YJIT/ZJIT Rust crates with LLVM SanitizerCoverage trace-pc-guard
  # so Rust basic-block edges feed directly into AFL++'s afl-compiler-rt bitmap.
  RUSTC_EXTRA_FLAGS="-C passes=sancov-module -C llvm-args=-sanitizer-coverage-level=3 -C llvm-args=-sanitizer-coverage-trace-pc-guard"
fi

HARNESS_EXTRA_CFLAGS=()
LIB_EXTRA_CFLAGS=()
if [ "$MODE" = "coverage" ]; then
  HARNESS_EXTRA_CFLAGS+=(-DFUZZ_COVERAGE)
fi
for flag in "${EXTRA_CFLAGS[@]+"${EXTRA_CFLAGS[@]}"}"; do
  case "$flag" in
    -DPRISM_FUZZ_IJON|-DPRISM_FUZZ_IJON=*)
      HARNESS_EXTRA_CFLAGS+=("$flag")
      ;;
    *)
      LIB_EXTRA_CFLAGS+=("$flag")
      HARNESS_EXTRA_CFLAGS+=("$flag")
      ;;
  esac
done

CF_HASH="none"
if [ "${#LIB_EXTRA_CFLAGS[@]}" -gt 0 ]; then
  OPTFLAGS_STR="$OPTFLAGS_STR ${LIB_EXTRA_CFLAGS[*]}"
  CF_SIG="${LIB_EXTRA_CFLAGS[*]}"
  for flag in "${LIB_EXTRA_CFLAGS[@]}"; do
    case "$flag" in
      -fsanitize-ignorelist=*|-fsanitize-blacklist=*)
        ig_path="${flag#*=}"
        if [ -f "$ig_path" ]; then
          CF_SIG="${CF_SIG}|$(cksum "$ig_path" | awk '{print $1}')"
        fi
        ;;
    esac
  done
  CF_HASH="$(printf '%s' "$CF_SIG" | cksum | awk '{print $1}')"
  BUILD_TAG="${BUILD_TAG}-cf${CF_HASH}"
fi

CFLAGS_STR="$OPTFLAGS_STR -g $CPPFLAGS_STR"
HARNESS_CFLAGS_STR="$CFLAGS_STR"
if [ "${#HARNESS_EXTRA_CFLAGS[@]}" -gt 0 ]; then
  HARNESS_CFLAGS_STR="$HARNESS_CFLAGS_STR ${HARNESS_EXTRA_CFLAGS[*]}"
fi

CRUBY_BUILD_ROOT="$OUTPUT_DIR/cruby-build-$BUILD_TAG"
mkdir -p "$CRUBY_BUILD_ROOT"

DENYLIST_PATH=""
DENYLIST_HASH="none"
if [ "$MODE" = "fuzz" ] && [ "${AFL_LLVM_ONLY_FSRV:-0}" != "1" ] && [ -f "$SCRIPT_DIR/afl_denylist.txt" ]; then
  DENYLIST_PATH="${AFL_LLVM_DENYLIST:-$SCRIPT_DIR/afl_denylist.txt}"
  export AFL_LLVM_DENYLIST="$DENYLIST_PATH"
  DENYLIST_HASH="$(cksum "$DENYLIST_PATH" | awk '{print $1}')"
fi

CC_CONFIG="$CC_BIN"
[ -n "$CROSS_TRIPLE" ] && CC_CONFIG="$CC_BIN --target=$CROSS_TRIPLE"
if [ "${FUZZ_CCACHE:-1}" != "0" ] && command -v ccache >/dev/null 2>&1; then
  for cand in "${CCACHE_DIR:-}" "/ccache" "$ROOT_DIR/.cache/ccache"; do
    [ -n "$cand" ] || continue
    if mkdir -p "$cand" 2>/dev/null && [ -w "$cand" ]; then
      export CCACHE_DIR="$cand"
      export CCACHE_BASEDIR="$ROOT_DIR"
      export CCACHE_NOHASHDIR=1
      export CCACHE_SLOPPINESS="time_macros,file_macro,include_file_mtime,include_file_ctime"
      export CCACHE_NAMESPACE="cruby_exec|mode=$MODE|arch=${ARCH:-host}|lto=$USE_LTO|deny=$DENYLIST_HASH|cf=$CF_HASH|cmplog=${AFL_LLVM_CMPLOG:-0}|asan=${AFL_USE_ASAN:-0}|slabsan=$SLAB_SAN|bug=${AFL_LLVM_BUG:-0},${AFL_LLVM_BUG_SCALAR:-0},${AFL_LLVM_BUG_BUDGET:-0},${AFL_LLVM_BUG_SIZEFILL:-0},${AFL_LLVM_BUG_ALLOCSIZE:-0},${AFL_LLVM_BUG_SLACK:-0}|img=${FUZZ_IMAGE_ID:-}"
      CC_CONFIG="ccache $CC_CONFIG"
      break
    fi
  done
fi

JOBS="${FUZZ_BUILD_JOBS:-$(nproc 2>/dev/null || echo 4)}"
LIBRUBY_STAMP="$CRUBY_BUILD_ROOT/.libruby.stamp"
CONF_STAMP="$CRUBY_BUILD_ROOT/.configure.stamp"
CONF_KEY="$(printf '%s' "${BUILD_TAG}|${FUZZ_IMAGE_ID:-}|${SRC_HEAD}|${PATCH_HASH}|${CPPFLAGS_STR}|${OPTFLAGS_STR}|${SAN_FLAGS}|${RUSTC_EXTRA_FLAGS}|${DENYLIST_HASH}|${CROSS_CONF_ARGS[*]}|notestext" | cksum | awk '{print $1}')"
LIBRUBY_WANT="${WANT_STAMP}|${BUILD_TAG}|${CFLAGS_STR}|${JIT_MODE}|${AFL_LLVM_CMPLOG:-0}|${AFL_USE_ASAN:-0}|${RUSTC_EXTRA_FLAGS}|${DENYLIST_HASH}|v4"
BUILD_LOCKDIR="$CRUBY_BUILD_ROOT.lockdir"
LTO_LOCKDIR=""
if [ "$USE_LTO" = "1" ]; then
  # Serialize afl-clang-lto builds: parallel full-LTO mkmf conftest links against
  # libruby-static.a easily exhaust 16 GB VM memory and trigger silent OOM-kills
  # on have_func probes (e.g. HAVE_RB_REG_ONIG_MATCH, HAVE_RB_STR_TO_INTERNED_STR).
  LTO_LOCKDIR="$(dirname "$CRUBY_BUILD_ROOT")/.cruby-lto.lockdir"
  while ! mkdir "$LTO_LOCKDIR" 2>/dev/null; do
    sleep 0.5
  done
fi

while ! mkdir "$BUILD_LOCKDIR" 2>/dev/null; do
  sleep 0.2
done
trap 'rmdir "$BUILD_LOCKDIR" 2>/dev/null || true; [ -n "$LTO_LOCKDIR" ] && rmdir "$LTO_LOCKDIR" 2>/dev/null || true' EXIT

if [ -f "$CRUBY_BUILD_ROOT/libruby-static.a" ] && [ -f "$LIBRUBY_STAMP" ] && [ "$(cat "$LIBRUBY_STAMP" 2>/dev/null)" = "$LIBRUBY_WANT" ]; then
  echo "[cruby] Reusing cached libruby-static.a ($BUILD_TAG) ..."
else
  if [ ! -f "$CRUBY_BUILD_ROOT/Makefile" ] || [ "$(cat "$CONF_STAMP" 2>/dev/null)" != "$CONF_KEY" ]; then
    echo "[cruby] Configuring ($BUILD_TAG) in $CRUBY_BUILD_ROOT ..."
    rm -rf "$CRUBY_BUILD_ROOT/target"
    rm -f "$CRUBY_BUILD_ROOT"/*.o "$CRUBY_BUILD_ROOT/libruby-static.a"
    CONF_CACHE_ARGS=()
    CONF_CACHE_FILE=""
    if [ -n "${CCACHE_DIR:-}" ] && [ -w "${CCACHE_DIR}" ]; then
      CONF_CACHE_FILE="$CCACHE_DIR/cruby-config-${BUILD_TAG}-${CONF_KEY}.cache"
      CONF_CACHE_ARGS+=(--cache-file="$CONF_CACHE_FILE")
    fi
    run_cruby_configure() {
      (
        cd "$CRUBY_BUILD_ROOT"
        if [ -n "$CROSS_TRIPLE" ]; then
          export AR="${CROSS_TRIPLE}-ar"
          export RANLIB="${CROSS_TRIPLE}-ranlib"
          export NM="${CROSS_TRIPLE}-nm"
          export OBJCOPY="${CROSS_TRIPLE}-objcopy"
        elif [ "$USE_LTO" = "1" ]; then
          export AR="llvm-ar"
          export RANLIB="llvm-ranlib"
          export NM="llvm-nm"
        fi
        CONF_OUT_EXT=(--with-out-ext="-test-/*")
        [ "${#CROSS_CONF_ARGS[@]}" -gt 0 ] && CONF_OUT_EXT=()
        CONF_OPTFLAGS="$OPTFLAGS_STR"
        CONF_LIBS=""
        if [ -n "$CROSS_TRIPLE" ]; then
          # Keep -fpass-plugin and -fsanitize=undefined out of configure's link
          # probes (clang tries to link libclang_rt.ubsan_standalone.a for armhf
          # whenever -fsanitize=undefined appears on a link command); pass the
          # full OPTFLAGS_STR during make instead. Wrap CROSS_RT_OBJ in a .a
          # archive so mkmf.rb (which repeats LIBS + MAINLIBS on link lines)
          # never hits multiple-definition errors while probing extensions.
          CONF_OPTFLAGS="$OPT_FLAG -fno-omit-frame-pointer"
          "${CROSS_TRIPLE}-ar" rcs "$CRUBY_BUILD_ROOT/libafl_rt_cross.a" "$CROSS_RT_OBJ"
          CONF_LIBS="-L$CRUBY_BUILD_ROOT -lafl_rt_cross -lubsan -latomic"
        fi
        CONF_SCRIPT="$RUBY_DIR/configure"
        [ "$RUBY_DIR" = "$OUTPUT_DIR/cruby-src" ] && CONF_SCRIPT="../cruby-src/configure"
        AFL_QUIET=1 \
        CC="$CC_CONFIG" \
        CPPFLAGS="$CPPFLAGS_STR" \
        optflags="$CONF_OPTFLAGS" \
        debugflags="-g" \
        LDFLAGS="$CROSS_LDFLAGS $SAN_LDFLAGS" \
        LIBS="$CONF_LIBS" \
        rustc_flags="$RUSTC_EXTRA_FLAGS" \
        "$CONF_SCRIPT" \
          --disable-install-doc \
          --disable-shared \
          --with-static-linked-ext \
          "${CONF_OUT_EXT[@]}" \
          "${CROSS_CONF_ARGS[@]}" \
          --with-baseruby="/usr/local/bin/ruby --disable=gems" \
          "${JIT_CONF_ARGS[@]}" \
          "$@"
      )
    }
    if [ -n "$CONF_CACHE_FILE" ]; then
      if ! run_cruby_configure "${CONF_CACHE_ARGS[@]}"; then
        echo "[cruby] Retrying configure without stale cache $CONF_CACHE_FILE ..."
        rm -f "$CONF_CACHE_FILE"
        run_cruby_configure "${CONF_CACHE_ARGS[@]}"
      fi
    else
      run_cruby_configure
    fi
    printf '%s\n' "$CONF_KEY" > "$CONF_STAMP"
  fi

  echo "[cruby] Building ruby + libruby-static.a ($BUILD_TAG) ..."
  run_cruby_make() {
    AFL_QUIET=1 \
    LLVM_PROFILE_FILE=/dev/null \
    AFL_LLVM_IJON=0 \
    ASAN_OPTIONS="detect_leaks=0:detect_stack_use_after_return=0" \
    UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=0" \
      make -C "$CRUBY_BUILD_ROOT" -j"$JOBS" "$@"
  }
  if [ -n "$CROSS_TRIPLE" ]; then
    # Cross-compiling: build the native host build-tool/dump_ast helper first
    # with clean host flags, then inject PCGUARD + UBSan into optflags when
    # compiling cross objects for libruby-static.a, encs, and exts.
    CROSS_XCFLAGS="-fpass-plugin=$AFL_PATH_DIR/SanitizerCoveragePCGUARD.so $SAN_FLAGS -fno-sanitize-link-runtime"
    if [ "${#LIB_EXTRA_CFLAGS[@]}" -gt 0 ]; then
      CROSS_XCFLAGS="$CROSS_XCFLAGS ${LIB_EXTRA_CFLAGS[*]}"
    fi
    "${CROSS_TRIPLE}-ar" rcs "$CRUBY_BUILD_ROOT/libafl_rt_cross.a" "$CROSS_RT_OBJ"
    run_cruby_make DUMP_AST_TARGET=build-tool/dump_ast build-tool/dump_ast
    run_cruby_make DUMP_AST_TARGET=build-tool/dump_ast DUMP_AST=./build-tool/dump_ast optflags="$OPT_FLAG -fno-omit-frame-pointer $CROSS_XCFLAGS" LIBS="-L$CRUBY_BUILD_ROOT -lafl_rt_cross -lubsan -latomic -lm -lpthread -ldl" libruby-static.a encs exts || \
      run_cruby_make DUMP_AST_TARGET=build-tool/dump_ast DUMP_AST=./build-tool/dump_ast optflags="$OPT_FLAG -fno-omit-frame-pointer $CROSS_XCFLAGS" LIBS="-L$CRUBY_BUILD_ROOT -lafl_rt_cross -lubsan -latomic -lm -lpthread -ldl" libruby-static.a encs exts
  else
    run_cruby_make miniruby
    if [ "$USE_LTO" = "1" ]; then
      # Build libruby-static.a at full parallelism, then cap extension configure/link
      # jobs so parallel full-LTO mkmf conftest links don't OOM-kill each other.
      run_cruby_make libruby-static.a
      LTO_RUBY_JOBS="$JOBS"
      [ "$LTO_RUBY_JOBS" -gt 4 ] && LTO_RUBY_JOBS=4
      if ! JOBS="$LTO_RUBY_JOBS" run_cruby_make ruby; then
        echo "[cruby] Retrying make ruby ($BUILD_TAG, -j$LTO_RUBY_JOBS) after transient error ..."
        JOBS="$LTO_RUBY_JOBS" run_cruby_make ruby
      fi
    elif ! run_cruby_make ruby; then
      echo "[cruby] Retrying make ruby ($BUILD_TAG) after transient parallel/VirtioFS error ..."
      run_cruby_make ruby
    fi
  fi
  if [ "$MODE" = "coverage" ]; then
    # Clang 20 emits a malformed __llvm_covfun record in vm.c due to textual
    # #includes inside function bodies (vm.inc, vmtc.inc, etc.), causing
    # `llvm-cov` to fail with "truncated coverage data". Preprocessing vm.c
    # into $RUBY_DIR/vm_preproc.c (-E -P) eliminates in-body #includes and
    # restores full LLVM source-based coverage for vm.c, vm_exec_core, vm.inc,
    # vm_insnhelper.c, vm_method.c, and vm_eval.c.
    VM_C_PATH="$RUBY_DIR/vm.c"
    [ "$RUBY_DIR" = "$OUTPUT_DIR/cruby-src" ] && VM_C_PATH="../cruby-src/vm.c"
    vm_base="$( (make -C "$CRUBY_BUILD_ROOT" Q= -n -W "$VM_C_PATH" vm.o | grep "clang " | tail -n 1 || true) | sed -E "s|^ccache ||; s|-o vm\.o||; s|-c [^ ]*vm\.c||")"
    if [ -n "$vm_base" ]; then
      echo "[cruby] Recompiling vm.o via preprocessed vm_preproc.c (Clang 20 covfun workaround) ..."
      (
        cd "$CRUBY_BUILD_ROOT"
        eval "$vm_base -E -P \"$RUBY_DIR/vm.c\" -o \"$RUBY_DIR/vm_preproc.c\""
        eval "$vm_base -c \"$RUBY_DIR/vm_preproc.c\" -o vm.o"
        ar r libruby-static.a vm.o
      )
    fi
  fi
  printf '%s\n' "$LIBRUBY_WANT" > "$LIBRUBY_STAMP"
fi

rmdir "$BUILD_LOCKDIR" 2>/dev/null || true
[ -n "$LTO_LOCKDIR" ] && rmdir "$LTO_LOCKDIR" 2>/dev/null || true
trap - EXIT

# Extract arch-specific include dir and expanded link libraries from CRuby's build.
ARCH_INC_DIR="$(find "$CRUBY_BUILD_ROOT/.ext/include" -maxdepth 1 -mindepth 1 -type d 2>/dev/null | head -n 1 || true)"
RUBY_LINK_LIBS="$(/usr/local/bin/ruby --disable=gems -e '
  src = File.read(ARGV[0])
  vals = %w[MAINLIBS LIBS].filter_map { |k| src[/CONFIG\["#{k}"\]\s*=\s*"([^"]*)"/, 1] }
  puts vals.join(" ")
' "$CRUBY_BUILD_ROOT/rbconfig.rb")"
EXTLIBS=""
if [ -f "$CRUBY_BUILD_ROOT/exts.mk" ]; then
  EXTLIBS="$(make -s -C "$CRUBY_BUILD_ROOT" -f exts.mk -f - _pf_extlibs <<< '_pf_extlibs: ; @echo $(EXTLIBS)' 2>/dev/null || true)"
fi

# Collect statically linked extension and encoding objects/archives.
EXT_OBJS=()
[ -f "$CRUBY_BUILD_ROOT/ext/extinit.o" ] && EXT_OBJS+=("$CRUBY_BUILD_ROOT/ext/extinit.o")
[ -f "$CRUBY_BUILD_ROOT/enc/encinit.o" ] && EXT_OBJS+=("$CRUBY_BUILD_ROOT/enc/encinit.o")
while IFS= read -r a; do
  [ -f "$a" ] && EXT_OBJS+=("$a")
done < <(find "$CRUBY_BUILD_ROOT/ext" "$CRUBY_BUILD_ROOT/enc" -name "*.a" 2>/dev/null | sort || true)

INC_FLAGS=(-I"$RUBY_DIR/include" -I"$CRUBY_BUILD_ROOT")
[ -n "$ARCH_INC_DIR" ] && INC_FLAGS+=(-I"$ARCH_INC_DIR")

echo "[cruby] Linking $OUTPUT ($BUILD_TAG) ..."
LTO_LINK_ENV=()
if [ "$USE_LTO" = "1" ]; then
  DOC_IDS_PATH="${AFL_LLVM_DOCUMENT_IDS:-${OUTPUT}.edge_ids.txt}"
  rm -f "$DOC_IDS_PATH"
  LTO_LINK_ENV=(AFL_LLVM_DOCUMENT_IDS="$DOC_IDS_PATH")
  echo "[cruby] Writing LTO edge IDs to $DOC_IDS_PATH"
fi
CROSS_LINK_OBJS=()
if [ -n "$CROSS_RT_OBJ" ] && [ -f "$CROSS_RT_OBJ" ]; then
  CROSS_LINK_OBJS+=("$CROSS_RT_OBJ")
  # Remove CROSS_RT_OBJ from RUBY_LINK_LIBS so it is not linked twice
  # (it is already in CROSS_LINK_OBJS inside --start-group).
  RUBY_LINK_LIBS="${RUBY_LINK_LIBS//"$CROSS_RT_OBJ"/}"
fi
if [ -n "$CROSS_TRIPLE" ]; then
  # Cross-compile cruby_exec.c with PCGUARD + UBSan, then link with -lubsan
  # (clang doesn't ship libclang_rt.ubsan_standalone.a for armhf).
  CROSS_HARNESS_DEFS=()
  [ "$MODE" = "fuzz" ] && CROSS_HARNESS_DEFS+=(-DFUZZ_CRUBY_CROSS_AFL=1)
  # shellcheck disable=SC2086
  "$CC_BIN" --target="$CROSS_TRIPLE" $HARNESS_CFLAGS_STR \
    -DFUZZ_MAX_INPUT_SIZE="$MAX_INPUT_SIZE" \
    "${CROSS_HARNESS_DEFS[@]}" \
    "${INC_FLAGS[@]}" \
    -c "$SCRIPT_DIR/cruby_exec.c" \
    -o "$CRUBY_BUILD_ROOT/cruby_exec.o"
  # shellcheck disable=SC2086
  "$CC_BIN" --target="$CROSS_TRIPLE" \
    "$CRUBY_BUILD_ROOT/cruby_exec.o" \
    -Wl,--start-group \
    "${EXT_OBJS[@]}" \
    "$CRUBY_BUILD_ROOT/libruby-static.a" \
    "${CROSS_LINK_OBJS[@]}" \
    -Wl,--end-group \
    -Wl,--export-dynamic \
    $CROSS_LDFLAGS $SAN_LDFLAGS $EXTLIBS $RUBY_LINK_LIBS -lm -lpthread -ldl \
    -o "$OUTPUT"
else
  # shellcheck disable=SC2086
  env "${LTO_LINK_ENV[@]}" "$CC_BIN" $HARNESS_CFLAGS_STR \
    -DFUZZ_MAX_INPUT_SIZE="$MAX_INPUT_SIZE" \
    "${INC_FLAGS[@]}" \
    "$SCRIPT_DIR/cruby_exec.c" \
    -Wl,--start-group \
    "${EXT_OBJS[@]}" \
    "$CRUBY_BUILD_ROOT/libruby-static.a" \
    -Wl,--end-group \
    -Wl,--export-dynamic \
    $SAN_FLAGS $EXTLIBS $RUBY_LINK_LIBS -lm -lpthread -ldl \
    -o "$OUTPUT"
fi

echo "[cruby] Built $OUTPUT"
