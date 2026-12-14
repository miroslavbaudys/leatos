#!/usr/bin/env bash
# Download the Raspberry Pi Compute Module 4's device tree (bcm2711-rpi-cm4.dtb)
# from the Raspberry Pi firmware repository, pinned by commit and SHA-256, into
# lab/cache/pi/ (gitignored), and print its path. QEMU's raspi4b machine needs a
# DTB (scripts/qemu-run.sh QEMU_MACHINE=raspi4b): this is the one the CM4's own
# firmware starts from (docs/raspberry-pi.md).
# Update deliberately: a new commit and its hash, after looking at the change.
set -euo pipefail
cd "$(dirname "$0")/../.."

COMMIT=12de368723b8825d0b06e2227ada0fa5680b55b0
SHA256=e8af8e2278bb4a64d41acc8dac886bdc3527ba22fa6ed89d07dea0d2aca0b19e
URL="https://raw.githubusercontent.com/raspberrypi/firmware/$COMMIT/boot/bcm2711-rpi-cm4.dtb"
DIR=lab/cache/pi
OUT="$DIR/bcm2711-rpi-cm4-${COMMIT:0:12}.dtb"

if [[ ! -f "$OUT" ]] || [[ "$(shasum -a 256 "$OUT" | cut -d' ' -f1)" != "$SHA256" ]]; then
  mkdir -p "$DIR"
  curl -sSfL -o "$OUT.part" "$URL" >&2
  got="$(shasum -a 256 "$OUT.part" | cut -d' ' -f1)"
  if [[ "$got" != "$SHA256" ]]; then
    rm -f "$OUT.part"
    echo "fetch-pi-dtb: SHA-256 mismatch for $URL: $got" >&2
    exit 1
  fi
  mv "$OUT.part" "$OUT"
fi
echo "$OUT"
