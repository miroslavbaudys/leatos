#!/usr/bin/env bash
# The installer (docs/install.md) on a target disk that fails or holds something odd:
# errors injected by QEMU's blkdebug (QEMU_STORE_FAULTS), configs this kernel cannot
# read, leftovers of the installer ISO. A small install image through QEMU's
# -kernel / -initrd, so a case takes seconds (scripts/lab/install-errors.py says what
# each checks); the whole way from the ISO on: scripts/install-test.sh. x86_64 only.
#
#   scripts/install-error-test.sh
#   INSTALL_ERROR_CASES="slot_unreadable healthy"  # only these
#   SMALL_LAB_JOBS=N                               # N machines at a time
#   INSTALL_ERROR_KEEP=dir                         # keep images and console logs there
# Controls: healthy, keep_0, iso_disk. The installer before 2026-12-30 fails the others.
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C LEATOS_ARCH=x86_64
unset LAB_LAN1_PORT LAB_LAN_PORTS QEMU_STORE_BUS
CARGO_OUT="${CARGO_TARGET_DIR:-target}" # cargo's output (scripts/test-matrix.sh: one per lane)
WORK="${INSTALL_ERROR_KEEP:-$(mktemp -d -t leatos-insterr.XXXXXX)}"
mkdir -p "$WORK"
cleanup() { [[ -n "${INSTALL_ERROR_KEEP:-}" ]] || rm -rf "$WORK"; }
trap cleanup EXIT
cargo build -p leatos-kernel --target x86_64-unknown-none --quiet
cargo build -p leatstore --release --quiet
cp "$CARGO_OUT/x86_64-unknown-none/debug/leatos" "$WORK/leatos.elf"
# shellcheck disable=SC2086 # a list of cases
if PYTHONDONTWRITEBYTECODE=1 python3 scripts/lab/install-errors.py "$WORK/leatos.elf" "$CARGO_OUT/release/leatstore" "$WORK" \
  "${LAB_LAN_PORT:-10210}" "${LAB_WAN_PORT:-10250}" ${INSTALL_ERROR_CASES:-}; then
  echo "INSTALLERROR TEST (x86_64): PASS"
else
  echo "INSTALLERROR TEST (x86_64): FAIL"; exit 1
fi
