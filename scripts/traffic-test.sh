#!/usr/bin/env bash
# The saved traffic history (docs/traffic.md, "Saving"): one of a newer kernel or
# a broken one stays on the disk; what was counted before counting was switched off
# survives a restart. A small router per case (scripts/lab/traffic-cases.py says
# what each checks); under a minute. Amounts and names: LAB_TRAFFIC=1 lab-test.sh.
#
#   scripts/traffic-test.sh                    # LEATOS_ARCH=x86_64: the same
#   TRAFFIC_CASES="newer_version"  # only these
#   SMALL_LAB_JOBS=N               # N routers at a time
#   TRAFFIC_KEEP=dir               # keep images and console logs there
# Control: the kernel before the fixes of 2026-12-30 (7229cd7) fails every case.
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C LEATOS_ARCH="${LEATOS_ARCH:-aarch64}"
unset LAB_LAN1_PORT LAB_LAN_PORTS # test-matrix.sh sets one: a third NIC here
CARGO_OUT="${CARGO_TARGET_DIR:-target}" # cargo's output (scripts/test-matrix.sh: one per lane)
WORK="${TRAFFIC_KEEP:-$(mktemp -d -t leatos-traffic.XXXXXX)}"
mkdir -p "$WORK"
cleanup() { [[ -n "${TRAFFIC_KEEP:-}" ]] || rm -rf "$WORK"; }
trap cleanup EXIT
cargo build -p leatos-kernel --target "$LEATOS_ARCH-unknown-none" --quiet
cargo build -p leatstore --release --quiet
cp "$CARGO_OUT/$LEATOS_ARCH-unknown-none/debug/leatos" "$WORK/leatos.elf"
# shellcheck disable=SC2086 # a list of cases
if PYTHONDONTWRITEBYTECODE=1 python3 scripts/lab/traffic-cases.py "$WORK/leatos.elf" "$CARGO_OUT/release/leatstore" "$WORK" \
  "${LAB_LAN_PORT:-10610}" "${LAB_WAN_PORT:-10650}" ${TRAFFIC_CASES:-}; then
  echo "TRAFFIC TEST ($LEATOS_ARCH): PASS"
else
  echo "TRAFFIC TEST ($LEATOS_ARCH): FAIL"; exit 1
fi
