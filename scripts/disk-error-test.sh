#!/usr/bin/env bash
# The store and the data partition on a disk that fails (docs/config-and-storage.md):
# read and write errors injected by QEMU's blkdebug (QEMU_STORE_FAULTS), a
# write-protected disk (QEMU_STORE_READONLY), a slow one (QEMU_STORE_WRITES). One small
# router per case, four at a time (scripts/lab/disk-errors.py says what each
# checks); under a minute.
#
#   scripts/disk-error-test.sh
#   LEATOS_ARCH=x86_64 scripts/disk-error-test.sh
#   QEMU_STORE_BUS=ahci|scsi|nvme ...          # not sd: QEMU's card hides the host's errors
#   DISK_ERROR_CASES="failed_save header_copy" # only these
#   SMALL_LAB_JOBS=N                           # N routers at a time
#   DISK_ERROR_KEEP=dir                        # keep images and console logs there
# Control: the kernel before 2026-12-30 fails every case but `both_unreadable`.
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C
unset LAB_LAN1_PORT LAB_LAN_PORTS # test-matrix.sh sets one: a third NIC here
CARGO_OUT="${CARGO_TARGET_DIR:-target}" # cargo's output (scripts/test-matrix.sh: one per lane)
ARCH="${LEATOS_ARCH:-aarch64}"
case "$ARCH" in aarch64 | x86_64) ;; *) echo "LEATOS_ARCH must be aarch64 or x86_64" >&2; exit 2 ;; esac
WORK="${DISK_ERROR_KEEP:-$(mktemp -d -t leatos-diskerr.XXXXXX)}"
mkdir -p "$WORK"
cleanup() { [[ -n "${DISK_ERROR_KEEP:-}" ]] || rm -rf "$WORK"; }
trap cleanup EXIT
cargo build -p leatos-kernel --target "$ARCH-unknown-none" --quiet
cargo build -p leatstore --release --quiet
cp "$CARGO_OUT/$ARCH-unknown-none/debug/leatos" "$WORK/leatos.elf"
# shellcheck disable=SC2086 # a list of cases
if PYTHONDONTWRITEBYTECODE=1 python3 scripts/lab/disk-errors.py "$WORK/leatos.elf" "$CARGO_OUT/release/leatstore" "$WORK" \
  "${LAB_LAN_PORT:-10210}" "${LAB_WAN_PORT:-10250}" ${DISK_ERROR_CASES:-}; then
  echo "DISKERROR TEST ($ARCH, ${QEMU_STORE_BUS:-virtio}): PASS"
else
  echo "DISKERROR TEST ($ARCH, ${QEMU_STORE_BUS:-virtio}): FAIL"; exit 1
fi
