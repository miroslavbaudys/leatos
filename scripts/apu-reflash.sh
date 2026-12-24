#!/usr/bin/env bash
# Reflash the apu4's SD card and keep its config and DHCP leases: needed
# when the boot partition's kernel (the loader, docs/upgrades.md §1) must
# change, which `upload.sh --persist` cannot do, e.g. the first
# position-independent kernel (docs/uefi-and-pie.md §6). A new image has a
# new store, so the records are copied from the old card. Stored kernels
# (the `images` area) are not: the new card boots its own kernel.
# The config is read from the card, not from GET /api/config, which leaves
# out secrets (WireGuard private key, mgmt.password_hash).
#
#   scripts/build-image.sh --mgmt-pass          # first: the new image (router still running)
#   scripts/apu-reflash.sh backup diskN [OUT]   # copy the old card's MBR, boot partition and
#                                               # store (default target/apu4/card-<time>.img);
#                                               # flashing it back is the rollback
#   scripts/apu-reflash.sh carry BACKUP [--image IMG] [--out OUT] [--config FILE]
#                                               # IMG (default target/apu4/leatos-apu4.img) +
#                                               # the backup's config and leases -> OUT (default
#                                               # target/apu4/leatos-apu4-carried.img); --config:
#                                               # use FILE instead of the card's config. The
#                                               # card's records are kept as BACKUP.config.toml
#                                               # and BACKUP.leases.bin (they hold secrets)
#   scripts/apu-reflash.sh flash IMG diskN      # write IMG to the card, read it back, eject
#
# backup and flash take only a removable or external whole disk of at most
# 64 GiB that already carries a leatos store partition (type 0xda), and
# flash asks for the disk name first. They use sudo (raw device access).
# Find the card with `diskutil list` (the apu4's is an 8 GB SDHC). Run it as
# yourself, not with sudo: it calls sudo itself. Paths are taken from the
# directory you run it in.
set -euo pipefail
CALLER_PWD="$PWD"
cd "$(dirname "$0")/.."

usage() { sed -n '2,29p' "$0" | sed 's/^# \{0,1\}//'; }
die() { echo "apu-reflash: $*" >&2; exit 1; }
[[ "$(id -u)" != 0 ]] || die "run it without sudo: it calls sudo itself (files stay yours)"

# A path argument as given in the caller's directory.
arg_path() { case "$1" in /*) echo "$1" ;; *) echo "$CALLER_PWD/$1" ;; esac; }

LEATSTORE=target/release/leatstore
leatstore() {
  [[ -n "${BUILT:-}" ]] || { cargo build -p leatstore --release --quiet; BUILT=1; }
  "$LEATSTORE" "$@"
}

# A disk identifier (disk4, /dev/disk4) as "diskN", after checking that it
# is a card we may touch.
check_disk() {
  local d="${1#/dev/}" info size
  [[ "$d" =~ ^disk[0-9]+$ ]] || die "$1: give a whole disk (diskN), not a partition"
  info="$(diskutil info "$d" 2>/dev/null)" || die "$d: no such disk"
  grep -Eq '^ *Whole: +Yes' <<<"$info" || die "$d: not a whole disk"
  grep -Eq '^ *Protocol: +Disk Image' <<<"$info" && die "$d: a disk image"
  grep -Eq '^ *(Removable Media: +Removable|Device Location: +External)' <<<"$info" \
    || die "$d: neither removable nor external"
  size="$(sed -n 's/^ *Disk Size:.*(\([0-9]*\) Bytes).*/\1/p' <<<"$info")"
  [[ -n "$size" && "$size" -gt 0 && "$size" -le $((64 << 30)) ]] \
    || die "$d: size ${size:-unknown} bytes, expected a card of at most 64 GiB"
  echo "$d"
}

# Little-endian u32 at byte offset $2 of file $1 (od reads host order,
# which is little-endian on every Mac).
u32() { od -An -tu4 -j "$2" -N4 "$1" | tr -d ' '; }

# End (in sectors) of the 0xda store partition in the MBR file $1, or fail.
store_end() {
  local i off
  [[ "$(od -An -tx1 -j 510 -N2 "$1" | tr -d ' ')" == 55aa ]] || return 1
  for i in 0 1 2 3; do
    off=$((446 + 16 * i))
    if [[ "$(od -An -tx1 -j $((off + 4)) -N1 "$1" | tr -d ' ')" == da ]]; then
      echo $(($(u32 "$1" $((off + 8))) + $(u32 "$1" $((off + 12)))))
      return 0
    fi
  done
  return 1
}

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
umask 077

read_mbr() {
  # dd as root writes to our stdout, so the files stay ours.
  sudo dd if="/dev/r$1" bs=512 count=1 2>/dev/null >"$TMP/mbr" || die "$1: cannot read the MBR"
  store_end "$TMP/mbr" || die "$1: no leatos store partition (0xda) on it: not the apu4's card?"
}

cmd_backup() {
  [[ $# -ge 1 && $# -le 2 ]] || { usage; exit 2; }
  local d end mib out
  d="$(check_disk "$1")"
  out="target/apu4/card-$(date +%Y%m%d-%H%M%S).img"
  [[ $# -lt 2 ]] || out="$(arg_path "$2")"
  [[ -e "$out" ]] && die "$out exists"
  end="$(read_mbr "$d")"
  mib=$(((end * 512 + 1048575) / 1048576))
  diskutil unmountDisk "$d" >/dev/null
  echo "reading the first $mib MiB of $d (MBR, boot partition, store) -> $out"
  mkdir -p "$(dirname "$out")"
  sudo dd if="/dev/r$d" bs=1m count="$mib" 2>/dev/null >"$out"
  chmod 600 "$out"
  leatstore show "$out" || die "$out: the store does not read back"
  echo "backup: $out (holds mgmt_pass, the config's secrets and client MACs: keep it private)"
}

# Copy area $2's current record of image $1 to file $3; print its version.
extract() {
  local meta
  leatstore get "$1" "$2" >"$3" 2>"$TMP/meta" || { cat "$TMP/meta" >&2; return 1; }
  meta="$(cat "$TMP/meta")"
  echo "  $meta" >&2
  case "$meta" in
    *"flags "[13579]*) echo "  warning: the $2 record is an unconfirmed trial" >&2 ;;
  esac
  sed -n 's/.*version \([0-9]*\).*/\1/p' <<<"$meta"
}

cmd_carry() {
  [[ $# -ge 1 ]] || { usage; exit 2; }
  local backup image=target/apu4/leatos-apu4.img out=target/apu4/leatos-apu4-carried.img
  local config= v
  backup="$(arg_path "$1")"
  shift
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --image) image="$(arg_path "$2")"; shift ;;
      --out) out="$(arg_path "$2")"; shift ;;
      --config) config="$(arg_path "$2")"; shift ;;
      *) die "unknown option: $1" ;;
    esac
    shift
  done
  [[ -f "$backup" ]] || die "$backup: no such file"
  [[ -f "$image" ]] || die "$image: no such file (build it: scripts/build-image.sh --mgmt-pass)"
  [[ -z "$config" || -f "$config" ]] || die "--config: no such file: $config"
  [[ "$(cd "$(dirname "$out")" && pwd)/$(basename "$out")" != "$(cd "$(dirname "$image")" && pwd)/$(basename "$image")" ]] \
    || die "--out must differ from --image"
  echo "old card $backup:"
  v="$(extract "$backup" config "$backup.config.toml")" || die "$backup: no config record"
  if [[ -z "$config" ]]; then config="$backup.config.toml"; fi
  cp "$image" "$TMP/new.img"
  # Validated as the new kernel would: a config it rejects never reaches the card.
  # An old card whose password was on its command line has none in its config:
  # the new image's (--mgmt-pass) stays then.
  leatstore put "$TMP/new.img" config "$config" --keep-password || die "$config: refused by the new schema (fix it and pass --config)"
  if v="$(extract "$backup" leases "$backup.leases.bin")"; then
    # The payload as is, with its schema version: the kernel decodes it.
    leatstore put "$TMP/new.img" leases "$backup.leases.bin" --raw --version "$v"
  else
    echo "  warning: no leases record on the old card: the new one starts without leases" >&2
  fi
  # The UniFi devices' keys (docs/unifi-devices.md); most cards have none.
  if leatstore show "$backup" | grep -q '^  unifi .*seq'; then
    (umask 077; : >"$backup.unifi.bin")
    v="$(extract "$backup" unifi "$backup.unifi.bin")" || die "$backup: the UniFi devices' keys do not read back"
    leatstore put "$TMP/new.img" unifi "$backup.unifi.bin" --raw --version "$v"
  fi
  mv "$TMP/new.img" "$out"
  chmod 600 "$out"
  leatstore show "$out"
  echo "image: $out (config + leases of $backup; no stored kernels)"
}

cmd_flash() {
  [[ $# -eq 2 ]] || { usage; exit 2; }
  local img d answer bytes
  img="$(arg_path "$1")"
  [[ -f "$img" ]] || die "$img: no such file"
  store_end "$img" >/dev/null || die "$img: no leatos store partition: not an apu4 image"
  d="$(check_disk "$2")"
  read_mbr "$d" >/dev/null
  bytes="$(wc -c <"$img" | tr -d ' ')"
  diskutil list "$d"
  printf 'Overwrite the first %s MiB of %s with %s? Type the disk name (%s) to go on: ' \
    $((bytes >> 20)) "$d" "$img" "$d"
  read -r answer
  [[ "$answer" == "$d" ]] || die "not confirmed: nothing written"
  diskutil unmountDisk "$d" >/dev/null
  sudo dd if="$img" of="/dev/r$d" bs=1m 2>/dev/null
  sync
  sudo dd if="/dev/r$d" bs=1m count=$(((bytes + 1048575) >> 20)) 2>/dev/null >"$TMP/readback"
  cmp -n "$bytes" "$img" "$TMP/readback" >/dev/null || die "$d: read-back differs from $img"
  echo "flashed and read back: $d = $img"
  diskutil eject "$d" >/dev/null && echo "$d ejected: put the card into the apu4"
}

[[ $# -ge 1 ]] || { usage; exit 2; }
sub="$1"
shift
case "$sub" in
  backup) cmd_backup "$@" ;;
  carry) cmd_carry "$@" ;;
  flash) cmd_flash "$@" ;;
  -h | --help) usage ;;
  *) usage; exit 2 ;;
esac
