#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

: "${SIGLINES:=10}"

sed -E \
  -e '/^Reading [0-9]+ bytes from /d' \
  -e '/^Execution successful\.$/d' \
  -e '/\((rb_print_backtrace|rb_vm_bugreport|rb_bug_without_die_internal|rb_bug_context|rb_bug_for_fatal_signal|rb_bug)(\+0x[0-9a-fA-F]+)?\)/d' \
  -e '/^ruby [0-9]+\.[0-9]+.* \[[^]]+\]$/d' \
  -e '/^-- (Control frame|Ruby level backtrace|Threading|C level backtrace|Machine register|Other runtime) information -+$/d' \
  -e '/^c:[0-9]{4} p:/d' \
  -e '/^(-e|<compiled>|fuzz\.rb|<internal:[^>]+>):[0-9]+:in /d' \
  -e '/^(-e|<compiled>|fuzz\.rb|[^:]+:[0-9]+): warning: /d' \
  -e '/^==[0-9]+==WARNING: (failed to fork|Failed to use and restart external symbolizer)/d' \
  -e '/^(Total ractor count|Ruby thread count for this ractor): [0-9]+$/d' \
  -e '/diff_fatal_signal_handler/d' \
  -e '/compile_fatal_signal_handler/d' \
  -e '/__kernel_rt_sigreturn/d' \
  -e '/__restore_rt/d' \
  -e 's/^[^:]+(:[0-9]+)?: \[BUG\] /[BUG] /' \
  -e 's/^thread [0-9]+ panic: /panic: /' \
  -e 's/^([[:space:]]*#[0-9]+[[:space:]][^()]*) \(.*\) (at|from) /\1 () \2 /' \
  -e 's#^([^ :]+/)?fuzz(\.[A-Za-z0-9_.-]+)*:#fuzz_bin:#g' \
  -e 's#(/?[^ ("'\'']+/)?(build|bin)/fuzz(\.[A-Za-z0-9_.-]+)*#fuzz_bin#g' \
  -e 's#\.[A-Za-z0-9_]+-work-[A-Za-z0-9_.-]+#.work#g' \
  -e 's#(/[^ ("'\'']+)?/lib/std/#zig/std/#g' \
  -e 's#(/?[^ ("'\'']+/)?build/[A-Za-z0-9_.-]+#fuzz_bin#g' \
  -e 's/__func_[0-9]+/__func_N/g' \
  -e 's/index [0-9]+, len [0-9]+/index N, len N/g' \
  -e 's/start [0-9]+, end [0-9]+/start N, end N/g' \
  -e 's#(fuzz_bin/\.\./(cruby|mruby)-src/|\.\./(cruby|mruby)-src/|/opt/ruby/)#src/#g' \
  -e 's/ \[detail: .*\]$//' \
  -e 's/^(INVARIANT\[[^]]+\]:[[:space:]]+expat_blame=[A-Za-z0-9_.-]+ \([^)]+\))[[:space:]]+ev#[0-9]+:.*$/\1/' \
  -e '/^[[:space:]]*#[0-9]+[[:space:]]+0x[0-9a-fA-F]+[[:space:]]+\(/s/\+0x([0-9a-fA-F]+)\)/+OFF_\1)/' \
  -e 's/0x[0-9a-fA-F]+//g' \
  -e 's/\+OFF_/+0x/g' \
  -e ':u' \
  -e 's/(: runtime error: .*[^A-Za-z0-9_])-?[0-9]+/\1/' \
  -e 't u' \
  -e 's/(READ|WRITE) of size [0-9]+/\1 of size N/g' \
  -e 's/==[0-9]+==//g' \
  -e 's/T[0-9]+//g' \
  -e 's/[0-9]+ byte\(s\)//g' \
  -e 's/[0-9]+ object\(s\)//g' \
  -e 's/[0-9]+ bytes//g' \
  -e 's/[0-9]+-byte//g' \
  | awk -v n="$SIGLINES" '
      function jit_cls(s,   a, nparts, t) {
        sub(/^[ \t]+/, "", s); sub(/[ \t\r]+$/, "", s)
        if (s == "") return "UNKNOWN"
        if (s ~ /^EXC\|/) {
          split(s, a, "|")
          return "EXC:" a[2]
        }
        if (s ~ /^OK\|/) {
          nparts = split(s, a, "|")
          if (nparts >= 2 && a[2] ~ /^CERR:/) {
            t = a[2]; sub(/^CERR:/, "", t); sub(/[|,\] ].*$/, "", t)
            return "CERR:" t
          }
          if (nparts >= 3 && a[3] ~ /^CERR:/) {
            t = a[3]; sub(/^CERR:/, "", t); sub(/[|,\] ].*$/, "", t)
            return "CERR:" t
          }
          t = a[2]; sub(/[^A-Za-z0-9_].*$/, "", t)
          return "OK:" (t != "" ? t : "VAL")
        }
        t = s; sub(/[^A-Za-z0-9_].*$/, "", t)
        return (t != "" ? t : "UNKNOWN")
      }
      !inv && !jd_mode && /\[BUG\] \[jit-diff\] interp vs [A-Za-z0-9_]+ mismatch:/ {
        t = $0
        sub(/^.*\[BUG\] \[jit-diff\] interp vs /, "", t)
        sub(/ mismatch:.*$/, "", t)
        jd_mode = t
        next
      }
      !inv && jd_mode && !jd_a && /^[ \t]*interp:[ \t]*/ {
        t = $0; sub(/^[ \t]*interp:[ \t]*/, "", t); jd_a = t
        next
      }
      !inv && jd_mode && jd_a && !jd_b && $0 ~ ("^[ \t]*" jd_mode ":[ \t]*") {
        t = $0; sub("^[ \t]*" jd_mode ":[ \t]*", "", t); jd_b = t
        inv = "INVARIANT[jit_diff]: mode=" jd_mode " interp=" jit_cls(jd_a) " other=" jit_cls(jd_b)
        next
      }
      /^INVARIANT\[|^HANG\[stack\]: / && !inv { inv = $0 }
      /^panic: / && !inv && !seen_panic { seen_panic = 1; c = 0; delete lines }
      !inv && c < n { lines[++c] = $0 }
      END {
        if (inv) {
          print inv
        } else {
          for (i = 1; i <= c; i++) print lines[i]
        }
      }
    ' | xxh64sum - | cut -d' ' -f 1
