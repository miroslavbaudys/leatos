#!/usr/bin/env bash
# The router's clock when something is broken (docs/watchdog-and-time.md): no WAN
# address, a dead member of an NTP pool, a new server that does not answer, forged
# echo replies, an RTC that is ahead, dead, or fails once. A small x86_64 router per
# case, four at a time (scripts/lab/ntp-cases.py says what each checks); about a minute.
#
#   scripts/ntp-test.sh
#   NTP_CASES="rtc_dead late_reply"  # only these
#   SMALL_LAB_JOBS=N                 # N routers at a time
#   NTP_KEEP=dir                     # keep images and console logs there
# Control: the kernel before 2026-12-30 fails every case.
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C LEATOS_ARCH=x86_64
unset LAB_LAN1_PORT LAB_LAN_PORTS # test-matrix.sh sets one: a third NIC here
CARGO_OUT="${CARGO_TARGET_DIR:-target}" # cargo's output (scripts/test-matrix.sh: one per lane)
WORK="${NTP_KEEP:-$(mktemp -d -t leatos-ntp.XXXXXX)}"
mkdir -p "$WORK"
cleanup() { [[ -n "${NTP_KEEP:-}" ]] || rm -rf "$WORK"; }
trap cleanup EXIT
cargo build -p leatos-kernel --target x86_64-unknown-none --quiet
cargo build -p leatstore --release --quiet
cp "$CARGO_OUT/x86_64-unknown-none/debug/leatos" "$WORK/leatos.elf"
# shellcheck disable=SC2086 # a list of cases
if PYTHONDONTWRITEBYTECODE=1 python3 scripts/lab/ntp-cases.py "$WORK/leatos.elf" "$CARGO_OUT/release/leatstore" "$WORK" \
  "${LAB_LAN_PORT:-10310}" "${LAB_WAN_PORT:-10350}" ${NTP_CASES:-}; then
  echo "NTP TEST (x86_64): PASS"
else
  echo "NTP TEST (x86_64): FAIL"; exit 1
fi
