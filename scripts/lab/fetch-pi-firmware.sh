#!/usr/bin/env bash
# Download what a Raspberry Pi CM4's boot partition needs besides leatos, from the Raspberry Pi
# firmware repository, pinned by commit and SHA-256, into lab/cache/pi/firmware-<commit>/
# (gitignored), and print that directory: the firmware (start4.elf, fixup4.dat), its license,
# the CM4's device tree and the disable-bt overlay (the PL011 UART on the header's pins).
# Used by scripts/pi-image.sh (docs/raspberry-pi.md §4). QEMU's raspi4b needs only the device
# tree: scripts/lab/fetch-pi-dtb.sh (the same commit).
# Update deliberately: a new commit and its hashes, then a boot on the board.
set -euo pipefail
cd "$(dirname "$0")/../.."

COMMIT=12de368723b8825d0b06e2227ada0fa5680b55b0
DIR="lab/cache/pi/firmware-${COMMIT:0:12}"
mkdir -p "$DIR"
while read -r sha path; do
  out="$DIR/${path##*/}"
  if [[ ! -f "$out" ]] || [[ "$(shasum -a 256 "$out" | cut -d' ' -f1)" != "$sha" ]]; then
    url="https://raw.githubusercontent.com/raspberrypi/firmware/$COMMIT/boot/$path"
    curl -sSfL -o "$out.part" "$url" >&2
    got="$(shasum -a 256 "$out.part" | cut -d' ' -f1)"
    if [[ "$got" != "$sha" ]]; then
      rm -f "$out.part"
      echo "fetch-pi-firmware: SHA-256 mismatch for $url: $got" >&2
      exit 1
    fi
    mv "$out.part" "$out"
  fi
done <<'LIST'
b9c512d0dd89c294a019e648ae9d6c7651177de151e0a72be5ffb157a6cbdcd7 start4.elf
c7ef88436750a443456256b3565341032969dfc985e141def01c87db3821beea fixup4.dat
c7283ff51f863d93a275c66e3b4cb08021a5dd4d8c1e7acc47d872fbe52d3d6b LICENCE.broadcom
e8af8e2278bb4a64d41acc8dac886bdc3527ba22fa6ed89d07dea0d2aca0b19e bcm2711-rpi-cm4.dtb
ea69d22dedc607fee75eec57d8a4cc0f0eab93cd75393e61a64c49fbac912d02 overlays/disable-bt.dtbo
LIST
echo "$DIR"
