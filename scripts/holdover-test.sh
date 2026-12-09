#!/usr/bin/env bash
# The RTC's time before SNTP (docs/watchdog-and-time.md, wallclock::RtcSync):
# the x86_64 router (QEMU's CMOS RTC = the host's clock) boots without NTP
# servers on a store whose lease record (proto_dhcp persist version 3, made
# here with leatstore) carries an RTC mark: checked against a stratum 2
# SNTP source an hour ago. It must take the time from the RTC, log it, and
# serve it to the lab client (lab_holdover=1 in lab/client/init: stratum 4,
# reference LOCL, dispersion >= 100 ms, within 5 s of the client's clock;
# /api/status time.rtc_hold).
# Negative controls (every check fails):
#   HOLDOVER_TEST_MARK=old     the mark is 8 days old (past MAX_HOLD_SECS)
#   HOLDOVER_TEST_MARK=future  the mark is a day ahead of the RTC (a reset RTC)
#   HOLDOVER_TEST_MARK=none    no record in the store
#   scripts/holdover-test.sh             (LAB_VERBOSE=1 prints the consoles)
set -euo pipefail
cd "$(dirname "$0")/.."
CARGO_OUT="${CARGO_TARGET_DIR:-target}" # cargo's output (scripts/test-matrix.sh: one per lane)

MODE="${HOLDOVER_TEST_MARK:-recent}"
LAN_PORT="${LAB_LAN_PORT:-10033}"
WAN_PORT="${LAB_WAN_PORT:-10035}"
ARCH=x86_64
WORK=$(mktemp -d "${TMPDIR:-/tmp}/leatos-holdover.XXXXXX")
PIDS=()
ROUTER_PID=""
cleanup() {
  for p in "${PIDS[@]:-}" $ROUTER_PID; do [[ -n "$p" ]] && kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [[ "${LAB_KEEP_LOGS:-0}" == "1" ]]; then echo "logs: $WORK"; else rm -rf "$WORK"; fi
}
trap cleanup EXIT

source scripts/lab/common.sh
lab_cpu_flags

echo "== build"
cargo build -q -p leatos-kernel --target "$ARCH-unknown-none"
cargo build -q -p leatstore --release
ALPINE_DIR=$(scripts/lab/fetch-alpine.sh | tail -1)
CLIENT_INITRD=$(scripts/lab/build-initrd.sh client | tail -1)

"$CARGO_OUT"/release/leatstore create "$WORK/store.img" --mib 32 >/dev/null
now=$(date -u +%s)
case "$MODE" in
  recent) mark=$((now - 3600)) ;;
  old) mark=$((now - 8 * 86400)) ;;
  future) mark=$((now + 86400)) ;;
  none) mark="" ;;
  *) echo "HOLDOVER_TEST_MARK=$MODE: recent, old, future or none"; exit 2 ;;
esac
if [[ -n "$mark" ]]; then
  # No networks, no prefix, then the mark: u8 1, i64 seconds, u8 stratum.
  perl -e 'print pack("CCCq>C", 0, 0, 1, $ARGV[0], 2)' "$mark" >"$WORK/leases.bin"
  "$CARGO_OUT"/release/leatstore put "$WORK/store.img" leases "$WORK/leases.bin" --raw --version 3 >/dev/null
fi

echo "== start leatos (mark: $MODE${mark:+, $(date -u -r "$mark" +%FT%TZ)})"
QEMU_STORE="$WORK/store.img" QEMU_NET=lab LAB_LAN_PORT="$LAN_PORT" LAB_WAN_PORT="$WAN_PORT" QEMU_ACCEL="$QEMU_ACCEL" \
  QEMU_APPEND="mgmt_pass=lab-pass ntp=" scripts/qemu-run.sh "$CARGO_OUT/$ARCH-unknown-none/debug/leatos" >"$WORK/router.log" 2>&1 &
ROUTER_PID=$!
wait_for "$WORK/router.log" "leatos: boot ok" 60 || { echo "router did not boot:"; cat "$WORK/router.log"; exit 1; }
echo "== start client"
linux_vm "$CLIENT_INITRD" 52:54:00:00:00:10 $((LAN_PORT + 1)) "$LAN_PORT" "$WORK/client.log" "lab_holdover=1"
wait_for "$WORK/client.log" "LAB DONE" 180 || echo "client did not finish"

rtc_line=$(tr -d '\r' <"$WORK/router.log" | grep -a "rtc             : \(holding\|not taken\)" | head -1 || true)
echo "  router: ${rtc_line# }"
if [[ "${LAB_VERBOSE:-0}" == "1" ]]; then
  for f in router client; do echo "== $f"; tr -d '\r' <"$WORK/$f.log" | sed "s/^/  ${f:0:1}| /"; done
fi
echo "== results"
fails=0
if [[ "$rtc_line" == *holding* ]]; then
  echo "  LAB PASS: rtc holdover: the router logged it holds the RTC's time"
else
  echo "  LAB FAIL: rtc holdover: no 'holding' line in the router log"; fails=1
fi
tr -d '\r' <"$WORK/client.log" | grep -a "LAB \(PASS\|FAIL\)" | sed 's/^/  /' || true
if [[ $fails == 0 ]] && tr -d '\r' <"$WORK/client.log" | grep -q "LAB DONE fails=0"; then
  echo "HOLDOVER TEST ($MODE): PASS"
else
  echo "HOLDOVER TEST ($MODE): FAIL"
  exit 1
fi
