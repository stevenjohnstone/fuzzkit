#!/usr/bin/env bash
# Builds an AFL++ persistent-mode fuzzing binary for tenderlove/zruby.
#
# Usage:
#   build_zruby.sh --src DIR --output PATH
#                  [--optimize ReleaseSafe|Debug|ReleaseFast]
#                  [--gc zig|mmtk]
#                  [--gc-stress] [--gc-verify-barriers] [--lift-round-trip]
#                  [--zig-version VER]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SRC_DIR=""
OUTPUT=""
OPTIMIZE="ReleaseSafe"
GC_BACKEND="zig"
GC_STRESS="false"
GC_VERIFY_BARRIERS="false"
LIFT_ROUND_TRIP="false"
ZIG_VERSION="${ZIG_VERSION:-0.18.0-dev.1813+f034c7617}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --src) SRC_DIR="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --optimize) OPTIMIZE="$2"; shift 2 ;;
    --gc) GC_BACKEND="$2"; shift 2 ;;
    --gc-stress) GC_STRESS="true"; shift ;;
    --gc-verify-barriers) GC_VERIFY_BARRIERS="true"; shift ;;
    --lift-round-trip) LIFT_ROUND_TRIP="true"; shift ;;
    --zig-version) ZIG_VERSION="$2"; shift 2 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [ -z "$SRC_DIR" ] || [ -z "$OUTPUT" ]; then
  echo "Usage: $0 --src DIR --output PATH [options]" >&2
  exit 2
fi

# 1. Locate or bootstrap pinned Zig toolchain into persistent /cache/zig (or $HOME/.cache/zig)
ensure_zig() {
  if [ -n "${ZIG_BIN:-}" ] && [ -x "$ZIG_BIN" ]; then
    echo "$ZIG_BIN"
    return 0
  fi
  local cache_root="${ZIG_TOOLCHAIN_CACHE:-/cache/zig}"
  mkdir -p "$cache_root" 2>/dev/null || cache_root="${HOME:-/tmp}/.cache/zig"
  mkdir -p "$cache_root"

  local arch
  case "$(uname -m)" in
    aarch64|arm64) arch="aarch64" ;;
    x86_64|amd64)  arch="x86_64" ;;
    *) echo "Unsupported arch: $(uname -m)" >&2; exit 1 ;;
  esac
  local os
  case "$(uname -s)" in
    Linux)  os="linux" ;;
    Darwin) os="macos" ;;
    *) echo "Unsupported OS: $(uname -s)" >&2; exit 1 ;;
  esac

  local folder="zig-${arch}-${os}-${ZIG_VERSION}"
  local dest="$cache_root/$folder"
  if [ ! -x "$dest/zig" ]; then
    local url="https://ziglang.org/builds/${folder}.tar.xz"
    echo "[zruby] Downloading Zig ${ZIG_VERSION} (${arch}-${os}) into ${dest} ..." >&2
    local tmp="${dest}.tmp.$$"
    mkdir -p "$tmp"
    curl -fsSL "$url" | tar -xJ --strip-components=1 -C "$tmp"
    mv "$tmp" "$dest"
  fi
  echo "$dest/zig"
}

ZIG="$(ensure_zig)"
echo "[zruby] Using Zig: $("$ZIG" version) ($ZIG)"

# 2. Prepare isolated build copy so parallel zruby variants don't clobber each other
OUT_DIR="$(dirname "$OUTPUT")"
OUT_BASE="$(basename "$OUTPUT")"
WORK_DIR="$OUT_DIR/.zruby-work-${OUT_BASE}"
mkdir -p "$OUT_DIR"
rm -rf "$WORK_DIR"
cp -a "$SRC_DIR" "$WORK_DIR"

cp "$SCRIPT_DIR/zruby_fuzz.zig" "$WORK_DIR/src/zruby_fuzz.zig"

# 3. Inject a `fuzz-lib` static-library step into build.zig reusing exe_mod's exact imports & C deps
ruby -e '
path = ARGV[0]
src = File.read(path)
anchor = "    b.installArtifact(exe);"
raise "anchor not found in build.zig" unless src.include?(anchor)

inject = <<~'\''ZIG'\''
    b.installArtifact(exe);

    // Static library for AFL++ persistent-mode fuzzing (reuses exe_mod imports & C sources)
    const fuzz_mod = b.createModule(.{
        .root_source_file = b.path("src/zruby_fuzz.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .fuzz = true,
        .imports = &.{
            .{ .name = "zigtest", .module = mod },
            .{ .name = "prism_c", .module = prism_c },
            .{ .name = "onigmo_c", .module = onigmo_c },
            .{ .name = "rbs_c", .module = rbs_c },
            .{ .name = "build_options", .module = build_options_mod },
            .{ .name = "rbs_signatures", .module = rbs_signatures_mod },
            .{ .name = "builtins_data", .module = builtins_data_mod },
            .{ .name = "transcode_data", .module = transcode_data_mod },
        },
    });
    addPrismGenerated(b, fuzz_mod, prism_gen);
    fuzz_mod.addIncludePath(b.path("prism/include"));
    addPrismSource(b, fuzz_mod, prism_src);
    addOnigmoSource(b, fuzz_mod);
    addRbsSource(b, fuzz_mod);
    fuzz_mod.addCSourceFile(.{ .file = b.path("src/capi/c_bridge.c") });

    const fuzz_lib = b.addLibrary(.{
        .name = "zruby_fuzz",
        .linkage = .static,
        .root_module = fuzz_mod,
        .use_llvm = true,
    });
    const fuzz_step = b.step("fuzz-lib", "Build libzruby_fuzz.a for AFL++");
    fuzz_step.dependOn(&b.addInstallArtifact(fuzz_lib, .{}).step);
ZIG

File.write(path, src.sub(anchor, inject))
' "$WORK_DIR/build.zig"

# 4. Build libzruby_fuzz.a with Zig (ReleaseSafe + PCGUARD fuzz instrumentation)
export ZIG_GLOBAL_CACHE_DIR="${ZIG_GLOBAL_CACHE_DIR:-/cache/zig-global}"
mkdir -p "$ZIG_GLOBAL_CACHE_DIR" 2>/dev/null || export ZIG_GLOBAL_CACHE_DIR="/tmp/zig-global"
mkdir -p "$ZIG_GLOBAL_CACHE_DIR"

(
  cd "$WORK_DIR"
  "$ZIG" build fuzz-lib \
    "-Doptimize=${OPTIMIZE}" \
    "-Dgc=${GC_BACKEND}" \
    "-Dgc-stress=${GC_STRESS}" \
    "-Dgc-verify-barriers=${GC_VERIFY_BARRIERS}" \
    "-Dlift-round-trip=${LIFT_ROUND_TRIP}" \
    --prefix "$WORK_DIR/zig-out"
)

LIB_A="$WORK_DIR/zig-out/lib/libzruby_fuzz.a"
if [ ! -f "$LIB_A" ]; then
  echo "[zruby] Error: expected $LIB_A not produced" >&2
  exit 1
fi

# 5. Link libzruby_fuzz.a with our AFL++ persistent-mode C shim
CC_BIN="${AFL_CC_BIN:-afl-clang-fast}"
EXTRA_LINK_LIBS=()
if [ "$GC_BACKEND" = "mmtk" ]; then
  MMTK_LIB="$WORK_DIR/mmtk-zruby/target/release/libmmtk_zruby.a"
  if [ ! -f "$MMTK_LIB" ]; then
    echo "[zruby] Error: expected $MMTK_LIB not produced" >&2
    exit 1
  fi
  EXTRA_LINK_LIBS+=("$MMTK_LIB" -lgcc_s -lutil -lrt)
fi
echo "[zruby] Linking $OUTPUT with $CC_BIN ..."
"$CC_BIN" -O2 -fno-omit-frame-pointer \
  "$SCRIPT_DIR/zruby_afl_shim.c" \
  -Wl,--start-group "$LIB_A" "${EXTRA_LINK_LIBS[@]}" -Wl,--end-group \
  -lpthread -ldl -lm -lz -lssl -lcrypto \
  -o "$OUTPUT"

echo "[zruby] Built $OUTPUT ($(du -h "$OUTPUT" | awk '{print $1}'))"
