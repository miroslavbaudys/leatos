#!/usr/bin/env bash
# Connection quality (docs/connection-quality.md) on a line whose pings are delayed on
# purpose: the router in QEMU with only its WAN, scripts/lab/connection-isp.py as the
# ISP. Read from the router's log, about 50 s:
#   - nothing while the line is calm, and nothing for one slow ping
#   - only the internet slow: "beyond"; the gateway too: "isp"; IPv6 alone
#     without replies: "beyond", IPv4 not in it; no other event
#   - each event's length and usual ping
#
#   scripts/connection-test.sh (also LEATOS_ARCH=x86_64, QEMU_ACCEL=tcg,
#                               QEMU_SMP=4, QEMU_NIC=igb)
#   LAB_KEEP_LOGS=1 keeps the console log
# Negative controls, each must fail:
#   CONNECTION_CONTROL=calm    the ISP delays nothing: every event missing
#   CONNECTION_CONTROL=gateway the gateway is slow with the internet: "beyond" missing
#   CONNECTION_CONTROL=v4      the router has no IPv6: every check of it fails
#   CONNECTION_CONTROL=off     connection_quality=0: INVALID, no ping was sent
set -euo pipefail
cd "$(dirname "$0")/.."
CARGO_OUT="${CARGO_TARGET_DIR:-target}" # cargo's output (scripts/test-matrix.sh: one per lane)
export LC_ALL=C
ARCH="${LEATOS_ARCH:-aarch64}"
WAN_PORT="${LAB_WAN_PORT:-10055}"
CONTROL="${CONNECTION_CONTROL:-}"
ON=1 V6=" wan6_ip=2001:db8:ffff::2/64 wan6_gw=2001:db8:ffff::1"
SCHEDULE="14:3:10,1:3:90,4:3:10,5:3:90,5:3:10,5:80:90,5:3:10,5:3:10:x,5:3:10"
case "$CONTROL" in
  "") ;;
  calm) SCHEDULE="1:3:10" ;;
  gateway) SCHEDULE="14:3:10,1:3:90,4:3:10,5:80:90,5:3:10,5:80:90,5:3:10,5:3:10:x,5:3:10" ;;
  v4) V6="" ;;
  off) ON=0 ;;
  *) echo "CONNECTION_CONTROL must be calm, gateway, v4 or off" >&2; exit 2 ;;
esac
WORK=$(mktemp -d "${TMPDIR:-/tmp}/leatos-connection.XXXXXX")
PIDS=()
cleanup() {
  for p in "${PIDS[@]:-}"; do [[ -n "$p" ]] && kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [[ "${LAB_KEEP_LOGS:-0}" == "1" ]]; then echo "logs: $WORK"; else rm -rf "$WORK"; fi
}
trap cleanup EXIT

echo "== build"
cargo build -q -p leatos-kernel --target "$ARCH-unknown-none"
cp "$CARGO_OUT/$ARCH-unknown-none/debug/leatos" "$WORK/leatos.elf"

echo "== run${CONTROL:+ (control: $CONTROL)}"
python3 -I scripts/lab/connection-isp.py "$WAN_PORT" "$SCHEDULE" >"$WORK/isp.log" 2>&1 &
PIDS+=($!)
QEMU_NET=wan LAB_WAN_PORT="$WAN_PORT" \
  QEMU_APPEND="wan_mode=static wan_ip=203.0.113.50/24 wan_gw=203.0.113.1 ntp= connection_quality=$ON connection_target=198.51.100.1 connection_target6=2001:db8:1::1$V6 ${QEMU_APPEND:-}" \
  scripts/qemu-run.sh "$WORK/leatos.elf" </dev/null >"$WORK/router.log" 2>&1 &
PIDS+=($!)

# The console's prompt may stand before a line.
lines() { tr -d '\r' <"$WORK/router.log" | sed -n 's/^.*  connection   *: /connection: /p'; }
# The schedule is 49 s; an event is logged 3 s after its last slow ping.
i=0
while [[ $(lines | grep -c ' ping ') -lt 3 && $i -lt 70 ]]; do sleep 1; i=$((i + 1)); done
sleep 4 # an event too many
lines

FAILED=0
pass() { echo "[ OK ] $*"; }
fail() { echo "[FAIL] $*"; FAILED=1; }
grep -q 'net ping .*rtt=' "$WORK/router.log" || fail "INVALID: the gateway never answered the boot check"
lines | grep -q 'watching' || fail "INVALID: the monitor is off"
# "WORST USUAL LOST" of a family in event line $1; nothing if it is not in it.
family() { sed -n "s/.*$2 ping \([0-9]*\) ms, usually \([0-9]*\) ms, \([0-9]*\) lost;.*/\1 \2 \3/p" <<<"$1"; }
# One family's figures: slow (about 90 ms, none lost), dead (no reply), not there.
is() { # figures want
  local w u l
  read -r w u l <<<"$1" || true
  case "$2" in
    none) [[ -z "$1" ]] ;;
    slow) [[ -n "$1" && $w -ge 89 && $w -le 200 && $u -ge 9 && $u -le 20 && $l == 0 ]] ;;
    dead) [[ -n "$1" && $w == 0 && $u -ge 9 && $u -le 20 && $l -ge 4 && $l -le 6 ]] ;;
  esac
}
check() { # n name ipv4 ipv6 cause
  local l secs
  l=$(lines | grep ' ping ' | sed -n "$1p" || true)
  secs=$(sed -n 's/.*for \([0-9]*\) s: .*/\1/p' <<<"$l")
  if [[ -z "$secs" ]]; then fail "$2: no event"; return; fi
  # A round more or less: the schedule and the router's rounds are not in step.
  if [[ $secs -ge 4 && $secs -le 6 && "${l##*; }" == "$5" ]] && is "$(family "$l" IPv4)" "$3" && is "$(family "$l" IPv6)" "$4"; then
    pass "$2: $l"
  else
    fail "$2: $l"
  fi
}
check 1 "only the internet slow" slow slow beyond
check 2 "the gateway slow too" slow slow isp
check 3 "IPv6 alone dead" none dead beyond
n=$(lines | grep -c ' ping ' || true)
if [[ "$n" == 3 ]]; then pass "no other event"; else fail "$n events, not 3"; fi
if [[ "$FAILED" == 0 ]]; then echo "CONNECTION TEST ($ARCH): PASS"; else echo "CONNECTION TEST ($ARCH): FAIL"; exit 1; fi
