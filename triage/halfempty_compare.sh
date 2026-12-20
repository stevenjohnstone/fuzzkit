#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)

: "${FUZZ_SIG:?halfempty_compare.sh requires FUZZ_SIG}"
: "${FUZZ_EXE:?halfempty_compare.sh requires FUZZ_EXE}"
: "${FUZZ_HEADER_FILE:?halfempty_compare.sh requires FUZZ_HEADER_FILE}"

# FUZZ_SIG, FUZZ_FAST_INV_EXACT, FUZZ_EXE, FUZZ_HEADER_FILE, and FUZZ_WORKDIR
# are passed via environment variables.
tmpfile="${FUZZ_WORKDIR:-${TMPDIR:-/tmp}}/he_cand.$$"
cleanup() {
  rm -f "$tmpfile"
}
trap cleanup EXIT
trap 'cleanup; exit 143' TERM INT

cat "$FUZZ_HEADER_FILE" - > "$tmpfile" || exit 1

max_retries="${HALFEMPTY_RETRIES:-1}"
attempt=1
rc=0
out=""
while [ "$attempt" -le "$max_retries" ]; do
  rc=0
  if [ -n "${FUZZ_QEMU_BIN:-}" ]; then
    out=$("$FUZZ_QEMU_BIN" -L "${FUZZ_QEMU_SYSROOT:-/}" "$FUZZ_EXE" "$tmpfile" 2>&1) || rc=$?
  else
    out=$("$FUZZ_EXE" "$tmpfile" 2>&1) || rc=$?
  fi
  if [ "$rc" -ne 0 ] && [ "$rc" -ne 126 ] && [ "$rc" -ne 127 ]; then
    break
  fi
  attempt=$((attempt + 1))
done

if [ "$rc" -eq 0 ] || [ "$rc" -eq 126 ] || [ "$rc" -eq 127 ]; then
  exit 1
fi

# Zero-fork fast path for digit-free INVARIANT[...] lines (avoids spawning
# bash + sed + awk + xxh64sum + cut on every candidate probe).
if [ -n "${FUZZ_FAST_INV_EXACT:-}" ]; then
  NL='
'
  nl_out="${NL}${out}${NL}"
  case "$nl_out" in
    *"${NL}INVARIANT["*)
      first_inv="INVARIANT[${nl_out#*${NL}INVARIANT\[}"
      first_inv="${first_inv%%"${NL}"*}"
      first_inv="${first_inv% \[detail: *}"
      case "$first_inv" in
        *[0-9]*) ;;
        *)
          [ "$first_inv" = "$FUZZ_FAST_INV_EXACT" ]
          exit $?
          ;;
      esac
      ;;
  esac
fi

sig=$(printf '%s\n' "$out" | "$SCRIPT_DIR/signature.sh")
[ "$sig" = "$FUZZ_SIG" ]
