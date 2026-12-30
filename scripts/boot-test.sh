#!/usr/bin/env bash
# Machines whose memory or cores are not as usual (docs/boot-and-memory.md):
# PCIe registers in the first GiB, RAM reserved near its top (aarch64); no
# 1 GiB pages, a boot module at the top of a small RAM (x86_64); a core that
# hangs while it starts, before an in-RAM upgrade (both). A small router per
# case, scripts/lab/boot-cases.py says what each checks; under a minute.
#
#   scripts/boot-test.sh                       # LEATOS_ARCH=x86_64: its cases
#   BOOT_CASES="hung_core"  # only these
#   SMALL_LAB_JOBS=N        # N routers at a time
#   BOOT_KEEP=dir           # keep images and console logs there
# Control: the kernel before 2026-12-30 fails every case.
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C LEATOS_ARCH="${LEATOS_ARCH:-aarch64}"
unset LAB_LAN1_PORT LAB_LAN_PORTS # test-matrix.sh sets one: a third NIC here
CARGO_OUT="${CARGO_TARGET_DIR:-target}" # cargo's output (scripts/test-matrix.sh: one per lane)
WORK="${BOOT_KEEP:-$(mktemp -d -t leatos-boot.XXXXXX)}"
mkdir -p "$WORK"
cleanup() { [[ -n "${BOOT_KEEP:-}" ]] || rm -rf "$WORK"; }
trap cleanup EXIT
cargo build -p leatos-kernel --target "$LEATOS_ARCH-unknown-none" --quiet
cargo build -p leatos-kernel --target "$LEATOS_ARCH-unknown-none" --release --quiet # hung_core
cargo build -p leatstore --release --quiet
cp "$CARGO_OUT/$LEATOS_ARCH-unknown-none/debug/leatos" "$WORK/leatos.elf"
cp "$CARGO_OUT/$LEATOS_ARCH-unknown-none/release/leatos" "$WORK/release.elf"
"$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-objcopy" --strip-all \
  "$WORK/release.elf" "$WORK/release.elf.stripped"
# shellcheck disable=SC2086 # a list of cases
if PYTHONDONTWRITEBYTECODE=1 python3 scripts/lab/boot-cases.py "$WORK/leatos.elf" "$CARGO_OUT/release/leatstore" "$WORK" \
  "${LAB_LAN_PORT:-10510}" "${LAB_WAN_PORT:-10550}" ${BOOT_CASES:-}; then
  echo "BOOT TEST ($LEATOS_ARCH): PASS"
else
  echo "BOOT TEST ($LEATOS_ARCH): FAIL"; exit 1
fi
