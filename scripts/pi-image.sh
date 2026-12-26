#!/usr/bin/env bash
# Build a bootable image for a Raspberry Pi Compute Module 4 (docs/raspberry-pi.md §4):
# MBR + a FAT32 partition with the Pi's firmware, config.txt and the aarch64 kernel as a flat
# Image, and the leatos store (p2, type 0xda, 64 MiB), as on the apu4. It only writes a file:
# flash it with Raspberry Pi Imager ("Use custom") or dd. That replaces everything on the eMMC.
#
#   scripts/pi-image.sh                        # release kernel -> target/cm4/leatos-cm4.img
#   scripts/pi-image.sh --mgmt-wan             # web interface on the WAN too, password in
#                                              # target/cm4/mgmt-pass: a CM4 without a PCIe NIC
#                                              # has only the WAN port, so this (or [mgmt] on_wan
#                                              # in --config) is the way in besides the serial
#                                              # console
#   scripts/pi-image.sh --config FILE          # seed the store with FILE (config.toml, validated)
#   scripts/pi-image.sh --backup FILE          # ... or with a full backup (docs/backup.md)
#   scripts/pi-image.sh --debug | --cmdline "..." | --mgmt-pass | --carry BACKUP | --out FILE
#                                              # as scripts/build-image.sh, which does the work
#
# Later kernels go over the network: scripts/upload.sh --pi --host H --persist.
# Needs: mtools (brew install mtools). Serial console: GPIO 14/15, 115200 8N1.
set -euo pipefail
case "${1:-}" in -h | --help) sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;; esac
exec "$(dirname "$0")/build-image.sh" --pi "$@"
