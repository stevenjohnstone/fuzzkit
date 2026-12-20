#!/usr/bin/env bash
# Builds an mruby execution fuzzer (`--mode fuzz`), standalone verifier
# (`--mode verify`), or LLVM source-based coverage binary (`--mode coverage`)
# from a synced mruby source tree.
#
# Usage:
#   build_mruby.sh --mode fuzz|verify|coverage --mruby-dir DIR --output PATH [--cflag FLAG]... [--max-input-size N]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

MODE="fuzz"
MRUBY_DIR=""
OUTPUT=""
MAX_INPUT_SIZE="4096"
ARCH=""
AFL_PATH_DIR="${AFL_PATH:-/usr/local/lib/afl}"
EXTRA_CFLAGS=()

while [ "$#" -gt 0 ]; do
  case "$1" in
    --mode) MODE="$2"; shift 2 ;;
    --mruby-dir) MRUBY_DIR="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --max-input-size) MAX_INPUT_SIZE="$2"; shift 2 ;;
    --arch) ARCH="$2"; shift 2 ;;
    --afl-path) AFL_PATH_DIR="$2"; shift 2 ;;
    --cflag) EXTRA_CFLAGS+=("$2"); shift 2 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [ -z "$MRUBY_DIR" ] || [ -z "$OUTPUT" ]; then
  echo "Usage: $0 --mode fuzz|verify --mruby-dir DIR --output PATH [--cflag FLAG]..." >&2
  exit 2
fi

if [ ! -f "$MRUBY_DIR/include/mruby.h" ] || [ ! -f "$MRUBY_DIR/Rakefile" ]; then
  echo "Invalid --mruby-dir '$MRUBY_DIR' (missing include/mruby.h or Rakefile)" >&2
  exit 1
fi

# Determine compiler & sanitizer flags
CC_BIN="afl-clang-fast"
SAN_FLAGS=""
BUILD_TAG="fuzz"

if [ "$MODE" = "verify" ]; then
  CC_BIN="clang"
  SAN_FLAGS="-fsanitize=address,undefined -fno-sanitize-recover=undefined"
  BUILD_TAG="verify"
elif [ "$MODE" = "coverage" ]; then
  CC_BIN="clang"
  SAN_FLAGS="-fprofile-instr-generate -fcoverage-mapping"
  BUILD_TAG="coverage"
else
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
      SAN_FLAGS="$SAN_FLAGS -fno-sanitize-recover=undefined"
    fi
    BUILD_TAG="fuzz-${JOINED//,/-}"
  else
    BUILD_TAG="fuzz-nosan"
  fi
  if [ "${AFL_LLVM_IJON:-0}" = "1" ]; then
    BUILD_TAG="${BUILD_TAG}-ijon"
  fi
  if [ "${AFL_LLVM_CMPLOG:-0}" = "1" ]; then
    BUILD_TAG="${BUILD_TAG}-cmplog"
  fi
fi

OPT_FLAG="-O2"
[ "$MODE" = "coverage" ] && OPT_FLAG="-O1"
[ -n "$ARCH" ] && OPT_FLAG="-O1"
CFLAGS_STR="$OPT_FLAG -g -fno-omit-frame-pointer"
[ -n "$SAN_FLAGS" ] && CFLAGS_STR="$CFLAGS_STR $SAN_FLAGS"

CROSS_TRIPLE=""
CROSS_RT_SUFFIX=""
CROSS_LDFLAGS=""
if [ -n "$ARCH" ]; then
  CC_BIN="clang"
  case "$ARCH" in
    arm32)
      CROSS_TRIPLE="arm-linux-gnueabihf"
      CROSS_RT_SUFFIX="armhf"
      CFLAGS_STR="--target=arm-linux-gnueabihf -DMRB_32BIT $CFLAGS_STR"
      CROSS_LDFLAGS=""
      ;;
    ppc)
      CROSS_TRIPLE="powerpc-linux-gnu"
      CROSS_RT_SUFFIX="ppc"
      CFLAGS_STR="--target=powerpc-linux-gnu -isystem /usr/powerpc-linux-gnu/include -msecure-plt -DMRB_32BIT -DMRB_ENDIAN_BIG $CFLAGS_STR"
      CROSS_LDFLAGS="-latomic"
      ;;
    *)
      echo "Unsupported --arch '$ARCH' (expected arm32 or ppc)" >&2
      exit 2
      ;;
  esac
  if [ "$MODE" = "fuzz" ]; then
    AFL_PATH_DIR="$(cd "$AFL_PATH_DIR" && pwd)"
    CFLAGS_STR="$CFLAGS_STR -fpass-plugin=$AFL_PATH_DIR/SanitizerCoveragePCGUARD.so"
  fi
  BUILD_TAG="${BUILD_TAG}-${ARCH}"
fi

if [ "${#EXTRA_CFLAGS[@]}" -gt 0 ]; then
  CFLAGS_STR="$CFLAGS_STR ${EXTRA_CFLAGS[*]}"
  CF_HASH="$(printf '%s' "${EXTRA_CFLAGS[*]}" | cksum | awk '{print $1}')"
  BUILD_TAG="${BUILD_TAG}-cf${CF_HASH}"
fi

# Separate build root per sanitizer/arch/cflag flavor so parallel builds never collide.
OUTPUT_DIR="$(mkdir -p "$(dirname "$OUTPUT")" && cd "$(dirname "$OUTPUT")" && pwd)"
MRUBY_BUILD_ROOT="$OUTPUT_DIR/mruby-build-$BUILD_TAG"
mkdir -p "$MRUBY_BUILD_ROOT"

# If fuzz_config.rb changed, drop cached gem init / vendored Prism / archive artifacts so gem/flag changes take effect.
if [ -f "$MRUBY_BUILD_ROOT/lib/libmruby.a" ] && [ "$SCRIPT_DIR/fuzz_config.rb" -nt "$MRUBY_BUILD_ROOT/lib/libmruby.a" ]; then
  rm -rf "$MRUBY_BUILD_ROOT/mrbgems/mruby-compiler/lib" \
         "$MRUBY_BUILD_ROOT/mrbc/mrbgems/mruby-compiler/lib" \
         "$MRUBY_BUILD_ROOT/mrbgems/gem_init."* \
         "$MRUBY_BUILD_ROOT/lib/libmruby.a" \
         "$MRUBY_BUILD_ROOT/lib/libmruby.flags.mak"
fi

echo "[mruby] Building libmruby.a ($BUILD_TAG) in $MRUBY_BUILD_ROOT ..."
(
  cd "$MRUBY_DIR"
  # Target libmruby.a directly rather than the default `all` task so parallel
  # builds of different sanitizer/IJON/arch flavors do not race on $MRUBY_DIR/bin/mrbc.
  MRUBY_CONFIG="$SCRIPT_DIR/fuzz_config.rb" \
  MRUBY_BUILD_DIR="$MRUBY_BUILD_ROOT" \
  MRUBY_CROSS_ARCH="$ARCH" \
  MRUBY_CROSS_LINKER="${CROSS_TRIPLE:+${CROSS_TRIPLE}-gcc}" \
  MRUBY_CROSS_LDFLAGS="$SAN_FLAGS $CROSS_LDFLAGS" \
  MRUBY_CROSS_AR="${CROSS_TRIPLE:+${CROSS_TRIPLE}-ar}" \
  MRUBY_FUZZ_CC="$CC_BIN" \
  MRUBY_FUZZ_CFLAGS="$CFLAGS_STR" \
  rake -m "$MRUBY_BUILD_ROOT/lib/libmruby.a" "$MRUBY_BUILD_ROOT/lib/libmruby.flags.mak"
)

if [ -n "$ARCH" ] && [ -f "$MRUBY_BUILD_ROOT/mrbgems/gem_init.c" ]; then
  if grep -qE 'mruby_(process|signal|io|socket|dir)_gem_init' "$MRUBY_BUILD_ROOT/mrbgems/gem_init.c"; then
    echo "ERROR: Cross build ($ARCH) unexpectedly pulled in side-effectful mrbgems:" >&2
    grep -E 'mruby_(process|signal|io|socket|dir)_gem_init' "$MRUBY_BUILD_ROOT/mrbgems/gem_init.c" >&2
    exit 1
  fi
fi

if [ -f "$MRUBY_BUILD_ROOT/lib/libmruby.a" ]; then
  LIBMRUBY="$MRUBY_BUILD_ROOT/lib/libmruby.a"
  MRUBY_GEN_INC="$MRUBY_BUILD_ROOT/include"
else
  LIBMRUBY="$MRUBY_BUILD_ROOT/host/lib/libmruby.a"
  MRUBY_GEN_INC="$MRUBY_BUILD_ROOT/host/include"
fi
MRUBY_INC="$MRUBY_DIR/include"
# Propagate every -D* define libmruby.a was built with (e.g. -DMRB_USE_GC_WEAK,
# -DMRB_SYMBOL_MAX=128) so struct mrb_state / mrb_gc offsets match libmruby.a.
FLAGS_MAK="$(dirname "$LIBMRUBY")/libmruby.flags.mak"
if [ ! -f "$FLAGS_MAK" ]; then
  echo "[mruby] ERROR: missing $FLAGS_MAK (needed for mrb_state ABI defines)" >&2
  exit 1
fi
MRUBY_LIB_DEFINES="$(awk '/^MRUBY_CFLAGS[[:space:]]*=/ { for (i = 1; i <= NF; i++) if ($i ~ /^-D/) printf "%s ", $i }' "$FLAGS_MAK")"
MRUBY_LIB_LIBS="$(awk '/^MRUBY_LIBS[[:space:]]*=/ { for (i = 1; i <= NF; i++) if ($i ~ /^-l/ && $i != "-lmruby") printf "%s ", $i }' "$FLAGS_MAK")"

echo "[mruby] Linking $OUTPUT ..."
if [ -n "$ARCH" ]; then
  HARNESS_OBJ="$MRUBY_BUILD_ROOT/mruby_exec.o"
  DRIVER_FLAG=""
  AFL_OBJS=()
  if [ "$MODE" = "fuzz" ]; then
    DRIVER_FLAG="-DMRUBY_FUZZ_LIBFUZZER_DRIVER"
    AFL_OBJS=("$AFL_PATH_DIR/aflpp_driver-${CROSS_RT_SUFFIX}.o" "$AFL_PATH_DIR/afl-compiler-rt-${CROSS_RT_SUFFIX}.o")
  fi
  # shellcheck disable=SC2086
  "$CC_BIN" $CFLAGS_STR $DRIVER_FLAG $MRUBY_LIB_DEFINES \
    -DMRB_USE_DEBUG_HOOK -DMRB_UTF8_STRING \
    -DFUZZ_DEFAULT_MAX_INPUT_SIZE="$MAX_INPUT_SIZE" \
    -I"$MRUBY_INC" -I"$MRUBY_GEN_INC" \
    -c "$SCRIPT_DIR/mruby_exec.c" -o "$HARNESS_OBJ"
  # shellcheck disable=SC2086
  "${CROSS_TRIPLE}-gcc" -no-pie $SAN_FLAGS \
    "$HARNESS_OBJ" "$LIBMRUBY" "${AFL_OBJS[@]}" \
    $CROSS_LDFLAGS $MRUBY_LIB_LIBS -lm -ldl -lpthread \
    -o "$OUTPUT"
elif [ "$MODE" = "coverage" ]; then
  # Compile the harness driver without coverage instrumentation so only libmruby.a
  # contributes to the covmap (avoids duplicate absolute-path mruby/*.h entries).
  HARNESS_OBJ="$MRUBY_BUILD_ROOT/mruby_exec.o"
  HARNESS_CFLAGS="$OPT_FLAG -g -fno-omit-frame-pointer"
  if [ "${#EXTRA_CFLAGS[@]}" -gt 0 ]; then
    HARNESS_CFLAGS="$HARNESS_CFLAGS ${EXTRA_CFLAGS[*]}"
  fi
  # shellcheck disable=SC2086
  "$CC_BIN" $HARNESS_CFLAGS $MRUBY_LIB_DEFINES \
    -DMRB_USE_DEBUG_HOOK -DMRB_UTF8_STRING \
    -DFUZZ_MRUBY_COVERAGE=1 \
    -DFUZZ_DEFAULT_MAX_INPUT_SIZE="$MAX_INPUT_SIZE" \
    -I"$MRUBY_INC" -I"$MRUBY_GEN_INC" \
    -c "$SCRIPT_DIR/mruby_exec.c" -o "$HARNESS_OBJ"
  # shellcheck disable=SC2086
  "$CC_BIN" $CFLAGS_STR "$HARNESS_OBJ" "$LIBMRUBY" $MRUBY_LIB_LIBS -lm -o "$OUTPUT"
else
  # shellcheck disable=SC2086
  "$CC_BIN" $CFLAGS_STR $MRUBY_LIB_DEFINES \
    -DMRB_USE_DEBUG_HOOK -DMRB_UTF8_STRING \
    -DFUZZ_DEFAULT_MAX_INPUT_SIZE="$MAX_INPUT_SIZE" \
    -I"$MRUBY_INC" -I"$MRUBY_GEN_INC" \
    "$SCRIPT_DIR/mruby_exec.c" "$LIBMRUBY" $MRUBY_LIB_LIBS -lm \
    -o "$OUTPUT"
fi
