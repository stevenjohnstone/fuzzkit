#!/usr/bin/env bash
set -euo pipefail

if [ -n "${FUZZ_DEBUG_RUN:-}" ]; then
    set -x
fi

paths_env=$(ruby ./bin/topology.rb paths --relative --shell) || exit $?
while IFS= read -r -d '' k && IFS= read -r -d '' v; do
    if [[ "$k" =~ ^WORKSPACE_[A-Z0-9_]+$ ]]; then
        printf -v "$k" '%s' "$v"
    fi
done < <(ruby -rshellwords -e '
  ARGV[0].to_s.each_line do |line|
    line = line.chomp
    next if line.empty?
    key, raw_val = line.split("=", 2)
    abort "run.sh: invalid paths line: #{line.inspect}" unless key&.match?(/\AWORKSPACE_[A-Z0-9_]+\z/)
    tokens = Shellwords.split(raw_val.to_s)
    abort "run.sh: unexpected multi-token path for #{key}: #{raw_val.inspect}" if tokens.size > 1
    $stdout.write("#{key}\0#{tokens.empty? ? "" : tokens[0]}\0")
  end
' "$paths_env")
wait "$!" || exit $?
AFL_DIR=${1:-${WORKSPACE_AFL_DIR:-./tmp/fuzz/afl}}
CORPUS_DIR=${2:-${WORKSPACE_CORPUS_DIR:-./tmp/fuzz/corpus}}
BUILD_DIR=${FUZZ_BUILD_DIR:-${WORKSPACE_BUILD_DIR:-./tmp/fuzz/build}}
if [ -n "${1:-}" ]; then
    FUZZ_DIR=${FUZZ_DIR:-$(dirname "$1")}
    LOGS_DIR="$FUZZ_DIR/logs"
    SEEDS_BACKUP_DIR="$FUZZ_DIR/seeds"
    BIN_DIR="$FUZZ_DIR/bin"
    SNAPSHOT_DIR="$FUZZ_DIR/snapshot"
else
    FUZZ_DIR=${FUZZ_DIR:-${WORKSPACE_DIR:-$(dirname "$AFL_DIR")}}
    LOGS_DIR="${WORKSPACE_LOGS_DIR:-$FUZZ_DIR/logs}"
    SEEDS_BACKUP_DIR="${WORKSPACE_SEEDS_DIR:-$FUZZ_DIR/seeds}"
    BIN_DIR="${WORKSPACE_BIN_DIR:-$FUZZ_DIR/bin}"
    SNAPSHOT_DIR="${WORKSPACE_SNAPSHOT_DIR:-$FUZZ_DIR/snapshot}"
fi
WORKER_LOGS_DIR="$LOGS_DIR/workers"
RUN_LOG="$LOGS_DIR/run.log"
SESSION="fuzzer"
KILL_SH="./runtime/kill.sh"
STATUS_RB="./runtime/status.rb"
TOPOLOGY_RB="./bin/topology.rb"

mkdir -p "$AFL_DIR" "$LOGS_DIR" "$WORKER_LOGS_DIR"
if [ -n "${FUZZ_DAEMON:-}" ] || [ ! -t 1 ]; then
    printf '# [%s] Campaign container run.sh starting\n' "$(date -u +%FT%TZ)" > "$RUN_LOG"
    exec > >(tee -a "$RUN_LOG") 2>&1
fi

cleanup() {
    local -i rc=$?
    local reason=${1:-EXIT}
    trap '' TERM INT
    trap - EXIT
    if [ -n "${LIBAFL_PID:-}" ]; then
        kill -TERM "$LIBAFL_PID" 2>/dev/null || true
        wait "$LIBAFL_PID" 2>/dev/null || true
    fi
    if [ -n "${MONITOR_PID:-}" ]; then
        kill "$MONITOR_PID" 2>/dev/null || true
    fi
    if [ -n "${SYS_SAMPLER_PID:-}" ]; then
        kill "$SYS_SAMPLER_PID" 2>/dev/null || true
    fi
    if [ -n "${LIVE_TRIAGE_PID:-}" ]; then
        kill "$LIVE_TRIAGE_PID" 2>/dev/null || true
        wait "$LIVE_TRIAGE_PID" 2>/dev/null || true
    fi
    rm -f /tmp/.fuzzer.tmux.ready "${LAUNCH_JSON:-}"
    if tmux has-session -t "$SESSION" 2>/dev/null; then
        bash "$KILL_SH" "$SESSION" || true
    fi
    rm -rf "$SEEDS_BACKUP_DIR"
    if [ -n "${GEN_SEEDS_MAP:-}" ] || [ -n "${GEN_SEEDS_DIRS:-}" ]; then
        ruby -rfileutils -rjson -e '
          dst = ARGV[0]
          raw = ARGV[1].to_s
          parsed = raw.empty? ? nil : JSON.parse(raw)
          if parsed.is_a?(Hash) && !parsed.empty?
            parsed.each do |gid, src|
              gid_s = gid.to_s
              next if gid_s.empty? || gid_s.include?("/") || gid_s == "." || gid_s == ".." || !Dir.exist?(src.to_s)
              unread = []
              Dir.children(src).each do |f|
                next if f.start_with?(".")
                p = File.join(src, f)
                st = begin
                  File.stat(p)
                rescue SystemCallError
                  next
                end
                unread << p if st.file? && (st.atime.to_i <= 1 || st.atime == st.mtime)
                break if unread.size >= 5000
              end
              next if unread.empty?
              gen_dst = File.join(dst, gid_s)
              FileUtils.mkdir_p(gen_dst)
              unread.each_with_index { |p, idx| FileUtils.cp(p, File.join(gen_dst, "#{idx}_#{File.basename(p)}")) }
            end
          else
            dirs = JSON.parse(ARGV[2].to_s.empty? ? "[]" : ARGV[2])
            unread = []
            dirs.each do |src|
              next unless Dir.exist?(src)
              Dir.children(src).each do |f|
                next if f.start_with?(".")
                p = File.join(src, f)
                st = begin
                  File.stat(p)
                rescue SystemCallError
                  next
                end
                unread << p if st.file? && (st.atime.to_i <= 1 || st.atime == st.mtime)
                break if unread.size >= 5000
              end
              break if unread.size >= 5000
            end
            if unread.any?
              FileUtils.mkdir_p(dst)
              unread.each_with_index { |p, idx| FileUtils.cp(p, File.join(dst, "#{idx}_#{File.basename(p)}")) }
            end
          end
        ' "$SEEDS_BACKUP_DIR" "${GEN_SEEDS_MAP:-}" "${GEN_SEEDS_DIRS:-}" || true
    fi
    case "$reason" in
        TERM|INT) exit 0 ;;
        *) exit "$rc" ;;
    esac
}

mkdir -p "$AFL_DIR"

# Snapshot compiled fuzzer binaries and script/lib/harness dependencies into
# $BIN_DIR and $SNAPSHOT_DIR so later edits to harnesses/, triage/, or $BUILD_DIR
# do not impact a currently running fuzz campaign or its initial triage.
ruby ./runtime/provenance.rb snapshot "$BUILD_DIR" "$BIN_DIR" "$SNAPSHOT_DIR" || exit 1
if [ -e "$SNAPSHOT_DIR/runtime/kill.sh" ]; then
    KILL_SH="$SNAPSHOT_DIR/runtime/kill.sh"
fi
if [ -f "$SNAPSHOT_DIR/runtime/status.rb" ]; then
    STATUS_RB="$SNAPSHOT_DIR/runtime/status.rb"
fi
if [ -f "$SNAPSHOT_DIR/bin/topology.rb" ]; then
    TOPOLOGY_RB="$SNAPSHOT_DIR/bin/topology.rb"
fi

# --- Trap Signals ---
# Trap SIGINT (Ctrl+C) and SIGTERM (docker stop)
trap 'cleanup TERM' TERM
trap 'cleanup INT' INT
trap 'cleanup EXIT' EXIT

LAUNCH_JSON="$FUZZ_DIR/.launch.plan.json"
ruby "$TOPOLOGY_RB" plan-launch --build-dir "$BUILD_DIR" --fuzz-dir "$FUZZ_DIR" --corpus-dir "$CORPUS_DIR" --bin-dir "$BIN_DIR" > "$LAUNCH_JSON" || exit $?

PRIMARY_AFL_DIR="$(ruby -rjson -e 'puts JSON.parse(File.read(ARGV[0])).fetch("primary_afl_dir")' "$LAUNCH_JSON")" || exit $?
GEN_SEEDS_DIRS="$(ruby -rjson -e 'puts JSON.generate(JSON.parse(File.read(ARGV[0])).fetch("generator_seeds_dirs", []))' "$LAUNCH_JSON")" || exit $?
GEN_SEEDS_MAP="$(ruby -rjson -e 'puts JSON.generate(JSON.parse(File.read(ARGV[0])).fetch("generator_seeds_map", {}))' "$LAUNCH_JSON")" || exit $?
LIVE_TRIAGE_ENABLED="$(ruby -rjson -e 'lt = JSON.parse(File.read(ARGV[0]))["live_triage"] || {}; puts(lt["enabled"] ? "1" : "0")' "$LAUNCH_JSON")" || exit $?
LIVE_TRIAGE_INTERVAL="$(ruby -rjson -e 'lt = JSON.parse(File.read(ARGV[0]))["live_triage"] || {}; puts(lt["interval"] || 300)' "$LAUNCH_JSON")" || exit $?
LIVE_TRIAGE_THREADS="$(ruby -rjson -e 'lt = JSON.parse(File.read(ARGV[0]))["live_triage"] || {}; puts(lt["threads"] || 2)' "$LAUNCH_JSON")" || exit $?
LIVE_TRIAGE_MINIMIZE="$(ruby -rjson -e 'lt = JSON.parse(File.read(ARGV[0]))["live_triage"] || {}; puts(lt["minimize"] ? "1" : "0")' "$LAUNCH_JSON")" || exit $?

mapfile -t WORKER_NAMES < <(ruby -rjson -e 'JSON.parse(File.read(ARGV[0])).fetch("workers").each { |w| puts w.fetch("id") }' "$LAUNCH_JSON")
wait "$!" || exit $?

if (( ${#WORKER_NAMES[@]} == 0 )); then
    echo "run.sh: topology produced zero active workers" >&2
    exit 1
fi

LIBAFL_BIN="${FUZZ_LIBAFL_BIN:-}"
if [ -z "$LIBAFL_BIN" ] || [ ! -x "$LIBAFL_BIN" ]; then
    for cand in \
        "/cache/libafl-target/release/fuzzkit-libafl" \
        "$BIN_DIR/fuzzkit-libafl" \
        "$BUILD_DIR/fuzzkit-libafl" \
        "./engine/libafl/target/release/fuzzkit-libafl" \
        "/usr/local/bin/fuzzkit-libafl"; do
        if [ -x "$cand" ]; then
            LIBAFL_BIN="$cand"
            break
        fi
    done
fi
if [ -z "$LIBAFL_BIN" ] || [ ! -x "$LIBAFL_BIN" ]; then
    echo "Building fuzzkit-libafl..."
    export PATH="/usr/local/cargo/bin:$PATH"
    (cd ./engine/libafl && cargo build --release) || exit 1
    LIBAFL_BIN="./engine/libafl/target/release/fuzzkit-libafl"
fi

mkdir -p "$FUZZ_DIR/report"
ruby ./runtime/sys_sampler.rb \
    --output "$FUZZ_DIR/report/sys_metrics.jsonl" \
    --workspace "$FUZZ_DIR" \
    --interval "${FUZZ_SYS_SAMPLE_INTERVAL:-30}" >/dev/null 2>&1 &
SYS_SAMPLER_PID=$!
if [ "${LIVE_TRIAGE_ENABLED:-1}" = "1" ]; then
    ruby ./runtime/live_triage.rb \
        --workspace "$FUZZ_DIR" \
        --triage-dir "${WORKSPACE_TRIAGE_DIR:-$FUZZ_DIR/report/triage}" \
        --corpus-dir "$CORPUS_DIR" \
        --snapshot-dir "$SNAPSHOT_DIR" \
        --log "$LOGS_DIR/live_triage.log" \
        --interval "${LIVE_TRIAGE_INTERVAL:-300}" \
        --threads "${LIVE_TRIAGE_THREADS:-2}" \
        --minimize "${LIVE_TRIAGE_MINIMIZE:-0}" >/dev/null 2>&1 &
    LIVE_TRIAGE_PID=$!
fi
if [ -n "${FUZZ_MONITOR_PORT:-}" ] && [ -f "./bin/monitor.rb" ]; then
    ruby ./bin/monitor.rb "$FUZZ_DIR" --host 0.0.0.0 --port "$FUZZ_MONITOR_PORT" >"$LOGS_DIR/monitor.log" 2>&1 &
    MONITOR_PID=$!
fi

echo "Starting fuzzkit-libafl with ${#WORKER_NAMES[@]} workers (db=$FUZZ_DIR/corpus.db)..."
"$LIBAFL_BIN" run \
    --plan "$LAUNCH_JSON" \
    --db "$FUZZ_DIR/corpus.db" \
    --bin-dir "$BIN_DIR" \
    --stdout-log "$LOGS_DIR/libafl.log" &
LIBAFL_PID=$!
: > /tmp/.fuzzer.tmux.ready
wait "$LIBAFL_PID" || true
exit 0
