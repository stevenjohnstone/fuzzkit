FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
ENV LC_CTYPE=C.UTF-8

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        git \
        ruby \
        rake \
        bison \
        make \
        gcc \
        clang \
        libclang-rt-dev \
        llvm \
        gdb \
        gdb-multiarch \
        qemu-user \
        gcc-arm-linux-gnueabihf \
        libc6-dev-armhf-cross \
        libubsan1-armhf-cross \
        libasan8-armhf-cross \
        gcc-powerpc-linux-gnu \
        libc6-dev-powerpc-cross \
        libubsan1-powerpc-cross \
        libasan8-powerpc-cross \
    && rm -rf /var/lib/apt/lists/*

ARG MRUBY_GIT_REF=master
RUN git clone --depth=1 https://github.com/mruby/mruby.git /opt/mruby \
    && if [ "${MRUBY_GIT_REF}" != "master" ]; then \
         git -C /opt/mruby fetch --depth=1 origin "${MRUBY_GIT_REF}" \
         && git -C /opt/mruby checkout FETCH_HEAD; \
       fi

WORKDIR /opt/mruby-repro
COPY mruby_oom.c build_config.rb /opt/mruby-repro/

RUN mkdir -p /opt/mruby-repro/bin /opt/mruby-repro/build

# Helper script to build libmruby.a + mruby_oom.c for a given flavor.
RUN cat <<'EOF' > /opt/mruby-repro/build_flavor.sh
#!/usr/bin/env bash
set -euo pipefail

NAME="$1"
CROSS_ARCH="$2"   # "" | arm32 | ppc
CC_BIN="$3"
AR_BIN="$4"
CFLAGS_STR="$5"
LDFLAGS_STR="$6"
QEMU_PREFIX="$7"  # "" | "qemu-arm -L /usr/arm-linux-gnueabihf" | ...

BDIR="/opt/mruby-repro/build/${NAME}"
mkdir -p "$BDIR"

if [ -z "$CROSS_ARCH" ]; then
  TARGET_DIR="$BDIR"
  RAKE_TARGET="$BDIR/lib/libmruby.a"
else
  TARGET_DIR="$BDIR/$CROSS_ARCH"
  RAKE_TARGET="$TARGET_DIR/lib/libmruby.a"
fi

echo "=== Building ${NAME} (${CROSS_ARCH:-native}) ==="
(
  cd /opt/mruby
  MRUBY_CONFIG=/opt/mruby-repro/build_config.rb \
  MRUBY_BUILD_DIR="$BDIR" \
  MRUBY_CROSS_ARCH="$CROSS_ARCH" \
  MRUBY_CC="$CC_BIN" \
  MRUBY_AR="$AR_BIN" \
  MRUBY_CFLAGS="$CFLAGS_STR" \
  MRUBY_LDFLAGS="$LDFLAGS_STR" \
  rake -m "$RAKE_TARGET" "$TARGET_DIR/lib/libmruby.flags.mak"
)

# Extract exact MRB_* defines from libmruby.flags.mak so mruby_oom.c matches ABI.
MRB_DEFINES="$(grep -E '^MRUBY_CFLAGS\s*=' "$TARGET_DIR/lib/libmruby.flags.mak" \
  | sed 's/^MRUBY_CFLAGS[[:space:]]*=[[:space:]]*//' \
  | tr ' ' '\n' | grep '^-D' | tr '\n' ' ' || true)"

OUT_BIN="/opt/mruby-repro/bin/${NAME}"
# shellcheck disable=SC2086
"$CC_BIN" $CFLAGS_STR $MRB_DEFINES \
  -I/opt/mruby/include -I"$TARGET_DIR/include" \
  /opt/mruby-repro/mruby_oom.c "$RAKE_TARGET" \
  $LDFLAGS_STR -lm -o "$OUT_BIN"

WRAPPER="/usr/local/bin/${NAME}"
if [ -n "$QEMU_PREFIX" ]; then
  cat <<WRAP > "$WRAPPER"
#!/usr/bin/env bash
exec ${QEMU_PREFIX} "${OUT_BIN}" "\$@"
WRAP
else
  cat <<WRAP > "$WRAPPER"
#!/usr/bin/env bash
exec "${OUT_BIN}" "\$@"
WRAP
fi
chmod +x "$WRAPPER"
EOF
RUN chmod +x /opt/mruby-repro/build_flavor.sh

# 1. Native 64-bit: stock, ASan+UBSan, and NaN-boxed (MRB_INT32) ASan+UBSan
RUN /opt/mruby-repro/build_flavor.sh mruby-native "" gcc ar \
      "-O2 -g -fno-omit-frame-pointer" "" "" \
 && /opt/mruby-repro/build_flavor.sh mruby-native-san "" clang ar \
      "-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined" \
      "-fsanitize=address,undefined" "" \
 && /opt/mruby-repro/build_flavor.sh mruby-native-nanbox "" clang ar \
      "-O1 -g -fno-omit-frame-pointer -DMRB_NAN_BOXING -fsanitize=address,undefined" \
      "-fsanitize=address,undefined" ""

# 2. ARM32 (arm-linux-gnueabihf, 32-bit LE): stock + UBSan
RUN /opt/mruby-repro/build_flavor.sh mruby-arm32 arm32 \
      arm-linux-gnueabihf-gcc arm-linux-gnueabihf-ar \
      "-O1 -g -fno-omit-frame-pointer -DMRB_32BIT" \
      "" \
      "qemu-arm -L /usr/arm-linux-gnueabihf" \
 && /opt/mruby-repro/build_flavor.sh mruby-arm32-san arm32 \
      arm-linux-gnueabihf-gcc arm-linux-gnueabihf-ar \
      "-O1 -g -fno-omit-frame-pointer -DMRB_32BIT -fsanitize=address,undefined" \
      "-fsanitize=address,undefined" \
      "qemu-arm -L /usr/arm-linux-gnueabihf"

# 3. PowerPC (powerpc-linux-gnu, 32-bit BE): stock + UBSan
RUN /opt/mruby-repro/build_flavor.sh mruby-ppc ppc \
      powerpc-linux-gnu-gcc powerpc-linux-gnu-ar \
      "-O1 -g -fno-omit-frame-pointer -DMRB_32BIT -DMRB_ENDIAN_BIG" \
      "-latomic" \
      "qemu-ppc -L /usr/powerpc-linux-gnu" \
 && /opt/mruby-repro/build_flavor.sh mruby-ppc-san ppc \
      powerpc-linux-gnu-gcc powerpc-linux-gnu-ar \
      "-O1 -g -fno-omit-frame-pointer -DMRB_32BIT -DMRB_ENDIAN_BIG -fsanitize=address,undefined" \
      "-fsanitize=address,undefined -latomic" \
      "qemu-ppc -L /usr/powerpc-linux-gnu"

ENV ASAN_OPTIONS="detect_leaks=1:symbolize=1"
ENV UBSAN_OPTIONS="print_stacktrace=1"

WORKDIR /work
CMD ["bash"]
