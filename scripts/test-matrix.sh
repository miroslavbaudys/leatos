#!/usr/bin/env bash
# Run a list of test cases (docs/lab-tests.md), several at once in lanes.
#
#   scripts/test-matrix.sh [-j N] [-o DIR] [-t SECS] [-n] [CASES]   # CASES file, default stdin
#   scripts/test-matrix.sh -j 4 scripts/matrix/kexec.txt
#
# One case per line, shell words (quote values with spaces); # starts a comment:
#
#   NAME [solo] [fails=REGEX] [VAR=value ...] SCRIPT [ARGS ...]
#   persist-ahci       QEMU_STORE_BUS=ahci scripts/persist-test.sh
#   lab-shaping  solo  scripts/lab-test.sh
#   upgrade-off  fails='no bus master' UPGRADE_QUIESCE=0 scripts/upgrade-test.sh
#
# Lanes: -j N (default 4) run at once. Each lane has
#   - its own cargo output, CARGO_TARGET_DIR=target/lane-<n> (the scripts build into it:
#     one lane's build never replaces the kernel another lane is about to boot; the first
#     case of each lane builds from scratch; remove target/lane-* to reclaim the space;
#     no incremental caches, which only grow: scripts/target-clean.sh),
#   - its own ports, 20000 + 100 * lane + : LAB_LAN_PORT 10 (lab-test uses up to +12),
#     LAB_WAN_PORT 30, LAB_LAN1_PORT 40 (up to +5), UPGRADE_TEST_PORT 80,
#     STORE_TEST_PORT 81, PERSIST_TEST_PORT 82, DATA_TEST_PORT 83,
#     UNIFI_TEST_PORT 84.
# A case's own VAR=value wins over the lane's.
#
# solo: runs after the others, alone (lane 0): timing-sensitive cases (lab-test's shaping and
# latency phases, LAB_SWARM, LAB_FLOOD, bufferbloat) give wrong answers under CPU contention.
#
# Result, from the log, never from the exit code alone:
#   OK         exit 0 and the script's verdict line (`... TEST ...: PASS`)
#   FAIL       anything else: exit != 0, a FAIL verdict, or no verdict line (NO VERDICT)
#   TIMEOUT    killed after -t SECS (default 3600) with everything it started
# A negative control (fails=REGEX) is OK only with a FAIL verdict, at least one failed check
# (`[FAIL]` / `LAB FAIL:`) and every failed check matching REGEX (grep -E): it failed, and
# for the reason it controls.
#
# Output: DIR (default target/matrix/<date-time>): NN-NAME.log per case, summary.txt.
# -n: print the parsed cases and lanes, run nothing. Exit status 0 iff every case is OK.
set -uo pipefail
cd "$(dirname "$0")/.."
ROOT=$(pwd)

JOBS=4 OUT="" TLIMIT=3600 DRY=0
while getopts "j:o:t:n" opt; do
  case "$opt" in
    j) JOBS="$OPTARG" ;;
    o) OUT="$OPTARG" ;;
    t) TLIMIT="$OPTARG" ;;
    n) DRY=1 ;;
    *) sed -n '2,5p' "$0" >&2; exit 2 ;;
  esac
done
shift $((OPTIND - 1))
CASES="${1:--}"
[[ "$JOBS" =~ ^[1-9][0-9]?$ ]] || { echo "test-matrix: -j wants 1-99" >&2; exit 2; }
[[ "$TLIMIT" =~ ^[0-9]+$ ]] || { echo "test-matrix: -t wants seconds" >&2; exit 2; }
[[ -n "$OUT" ]] || OUT="target/matrix/$(date +%Y%m%d-%H%M%S)"
case "$OUT" in /*) ;; *) OUT="$ROOT/$OUT" ;; esac

lane_env() { # lane -> VAR=value words
  local b=$((20000 + 100 * $1))
  echo "CARGO_TARGET_DIR=$ROOT/target/lane-$1 CARGO_INCREMENTAL=0 LAB_LAN_PORT=$((b + 10)) LAB_WAN_PORT=$((b + 30))" \
    "LAB_LAN1_PORT=$((b + 40)) UPGRADE_TEST_PORT=$((b + 80)) STORE_TEST_PORT=$((b + 81))" \
    "PERSIST_TEST_PORT=$((b + 82)) DATA_TEST_PORT=$((b + 83)) UNIFI_TEST_PORT=$((b + 84))"
}

# Parse one case line into NAME SOLO FAILS ENVS[] CMD[]; returns 1 on a malformed line.
parse() {
  NAME="" SOLO=0 FAILS="" ENVS=() CMD=()
  eval "set -- $1" 2>/dev/null || return 1
  NAME="${1:-}"; [[ -n "$NAME" ]] || return 1; shift
  while [[ $# -gt 0 ]]; do
    case "$1" in
      solo) SOLO=1 ;;
      fails=*) FAILS="${1#fails=}" ;;
      [A-Za-z_]*=*) ENVS+=("$1") ;;
      *) break ;;
    esac
    shift
  done
  [[ $# -gt 0 && -f "$1" ]] || return 1
  CMD=("$@")
}

mkdir -p "$OUT/queue" "$OUT/solo" "$OUT/claimed" "$OUT/result"
n=0 bad=0 labs=0
if [[ "$CASES" == - ]]; then exec 3<&0; else exec 3<"$CASES" || exit 2; fi
while IFS= read -r line <&3 || [[ -n "$line" ]]; do
  line="${line%%#*}"
  [[ "$line" =~ [^[:space:]] ]] || continue
  if ! parse "$line"; then echo "test-matrix: bad case: $line" >&2; bad=1; continue; fi
  n=$((n + 1)); id=$(printf %02d "$n")
  if [[ "$SOLO" == 1 ]]; then echo "$line" >"$OUT/solo/$id"; else echo "$line" >"$OUT/queue/$id"; fi
  case "${CMD[0]}" in *lab-test.sh|*lease-test.sh|*holdover-test.sh|*pppoe-test.sh) labs=1 ;; esac
  if [[ "$DRY" == 1 ]]; then
    printf '%s %-24s %s%s%s\n' "$id" "$NAME" "$([[ $SOLO == 1 ]] && echo 'solo ')" \
      "${FAILS:+fails=$FAILS }" "${ENVS[*]+${ENVS[*]} }${CMD[*]}"
  fi
done
exec 3<&-
[[ "$bad" == 0 ]] || exit 2
[[ "$n" -gt 0 ]] || { echo "test-matrix: no cases" >&2; exit 2; }
if [[ "$DRY" == 1 ]]; then
  for ((l = 0; l < JOBS; l++)); do echo "lane $l: $(lane_env "$l")"; done
  rm -rf "$OUT"; exit 0
fi

kill_tree() { # pid: the process and everything it started, children first
  local c
  for c in $(pgrep -P "$1" 2>/dev/null); do kill_tree "$c"; done
  kill -TERM "$1" 2>/dev/null
}

run_case() { # lane file
  local lane=$1 f=$2 id rc t0 secs pid verdict res failed le
  id=$(basename "$f")
  parse "$(cat "$f")"
  local log="$OUT/$id-$NAME.log"
  read -r -a le <<<"$(lane_env "$lane")"
  t0=$(date +%s)
  echo "$(date +%T) lane $lane: start $id $NAME"
  env "${le[@]}" ${ENVS[@]+"${ENVS[@]}"} bash "${CMD[@]}" </dev/null >"$log" 2>&1 &
  pid=$!
  while kill -0 "$pid" 2>/dev/null; do
    if [[ "$TLIMIT" -gt 0 && $(( $(date +%s) - t0 )) -ge "$TLIMIT" ]]; then
      echo "test-matrix: TIMEOUT after $TLIMIT s" >>"$log"
      kill_tree "$pid"; sleep 2; kill_tree "$pid"
      touch "$f.timeout"
      break
    fi
    sleep 2
  done
  wait "$pid"; rc=$?
  secs=$(( $(date +%s) - t0 ))
  verdict=$(grep -aE '^[A-Z0-9]+ TEST( \([^)]*\))?: ' "$log" | tail -1)
  failed=$(grep -acE '^ *(\[FAIL\]|LAB FAIL:)' "$log")
  if [[ -f "$f.timeout" ]]; then
    res=TIMEOUT
  elif [[ -n "$FAILS" ]]; then
    res=FAIL
    if [[ "$verdict" == *": FAIL"* && "$failed" -gt 0 ]] \
      && ! grep -aE '^ *(\[FAIL\]|LAB FAIL:)' "$log" | grep -qvE -- "$FAILS"; then
      res=OK
    fi
  elif [[ "$rc" == 0 && "$verdict" == *": PASS"* ]]; then
    res=OK
  else
    res=FAIL
  fi
  [[ -n "$verdict" ]] || verdict="NO VERDICT"
  printf '%s %-24s %-7s lane %s  rc %-3s %5ss  %s%s\n' "$id" "$NAME" "$res" "$lane" "$rc" \
    "$secs" "$verdict" "$([[ -n $FAILS ]] && echo "  (control, $failed failed check(s))")" \
    >"$OUT/result/$id"
  echo "$(date +%T) lane $lane: $res $id $NAME (${secs}s)"
}

lane_loop() { # lane dir: claim cases one by one (mv is atomic) until none is left
  local lane=$1 dir=$2 f
  while :; do
    f=$(ls "$dir" | head -1)
    [[ -n "$f" ]] || return 0
    mv "$dir/$f" "$OUT/claimed/$f" 2>/dev/null || continue
    run_case "$lane" "$OUT/claimed/$f"
  done
}

echo "test-matrix: $n case(s), $JOBS lane(s), output $OUT"
# Downloads once, before the lanes (fetch-alpine.sh checks the pinned hashes).
if [[ "$labs" == 1 ]]; then
  scripts/lab/fetch-alpine.sh modloop kea >/dev/null \
    || echo "test-matrix: fetch-alpine.sh failed" >&2
fi
T0=$(date +%s)
pids=()
for ((l = 0; l < JOBS; l++)); do lane_loop "$l" "$OUT/queue" & pids+=($!); done
trap 'for p in "${pids[@]}"; do kill_tree "$p"; done; exit 130' INT TERM
wait
lane_loop 0 "$OUT/solo"

cat "$OUT"/result/* >"$OUT/summary.txt"
ok=$(grep -c ' OK ' "$OUT/summary.txt")
echo "test-matrix: $ok of $n OK in $(( $(date +%s) - T0 )) s" >>"$OUT/summary.txt"
echo; cat "$OUT/summary.txt"; echo "logs: $OUT"
[[ "$ok" == "$n" ]]
