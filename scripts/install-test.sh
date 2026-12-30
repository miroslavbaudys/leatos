#!/usr/bin/env bash
# The installer end to end (docs/install.md): build the installer ISO
# (scripts/build-image.sh --iso, seeded with a config), boot it in QEMU q35
# as a CD (as Proxmox attaches it) with a target disk, answer its prompt
# on the serial console, and check the target. x86_64 only (SeaBIOS +
# Limine), TCG on Apple Silicon.
#   LEATOS_BOOT=uefi: every machine boots through OVMF instead: the ISO built
#   with --uefi (El Torito EFI, leatos-efi with the install image as its
#   module), the installed disk through its own leatos-efi; the fresh case
#   and the installed disk must come up through leatos-efi.
#
#   scripts/install-test.sh
#   QEMU_STORE_BUS=sd scripts/install-test.sh    # the target is an SD card
#   QEMU_STORE_BUS=ahci scripts/install-test.sh  # a SATA disk (Proxmox sata0, apu4 mSATA)
#   QEMU_STORE_BUS=nvme scripts/install-test.sh  # an NVMe SSD (M20)
#   INSTALL_TEST_VERBOSE=1 ...                   # print each console
#
# Cases (each negative control must leave the target unchanged):
#   fresh       target full of 0xff: installed and verified, the image's
#               config stored, the image's gaps zero, the last 33 (backup
#               GPT) zero; the data partition p3 in the rest (from 128 MiB on,
#               docs/data-partition.md §5.1): header bound to the store,
#               its unused sectors untouched; it boots and uses p3
#   wrong       a disk that was not listed is typed: nothing written
#   twice       the same ISO onto a second disk of the same machine: refused
#               (both would carry one store ID, docs/install.md §3.5)
#   keep        target with another config and a stale leases record:
#               that config carried over, the stale record gone; it has no web
#               password, so the image's (--pass-file) is added; control: a
#               target with its own keeps that
#   trial       the target's config is an unconfirmed trial: nothing written
#   unattended  install_target= + install_keep=0: no prompt, the image's
#               config wins over the target's; install_data=0 (control):
#               no data partition, the earlier one's MBR entry gone
#   carry       an ISO built with --carry BACKUP (a disk moving to another
#               one, SD card -> mSATA) onto a blank disk: BACKUP's config
#               and leases installed (control: the fresh case has no leases)
#   corrupt     one byte of the ISO's install image flipped: nothing written
#   stick       the ISO booted as a disk (a USB stick dd'ed from it; on q35
#               that disk is on the built-in AHCI controller, so leatos sees
#               it): the installer runs and does not offer its own medium
set -euo pipefail
cd "$(dirname "$0")/.."
CARGO_OUT="${CARGO_TARGET_DIR:-target}" # cargo's output (scripts/test-matrix.sh: one per lane)
export LC_ALL=C

T=180 # seconds for one installer run (TCG, debug kernel)
ISO_ARGS=()
if [[ "${LEATOS_BOOT:-kernel}" == uefi ]]; then
  export QEMU_FIRMWARE=uefi
  ISO_ARGS=(--uefi)
  T=240 # OVMF first
fi
WORK="$(mktemp -d -t leatos-install.XXXXXX)"
TGT="$WORK/target.img"
LOG="$WORK/console.log"
FIFO="$WORK/stdin"
QPID=
stop_qemu() {
  exec 3>&- 2>/dev/null || true
  if [[ -n "$QPID" ]]; then kill "$QPID" 2>/dev/null || true; wait "$QPID" 2>/dev/null || true; fi
  QPID=
  if [[ "${INSTALL_TEST_VERBOSE:-0}" == 1 && -f "$LOG" ]]; then tr -d '\r' <"$LOG" | sed 's/^/  | /'; fi
}
cleanup() { stop_qemu; rm -rf "$WORK"; }
trap cleanup EXIT
FAILED=0
pass() { echo "  [PASS] $1"; }
fail() { echo "  [FAIL] $1"; FAILED=1; }
check() { # name expected actual
  if [[ "$2" == "$3" ]]; then pass "$1"; else fail "$1 (expected '$2', got '$3')"; fi
}
has() { tr -d '\r' <"$LOG" | grep -aq -- "$1"; }
wait_for() { # pattern seconds
  local i
  for i in $(seq 1 $(($2 * 5))); do
    has "$1" && return 0
    if [[ -n "$QPID" ]] && ! kill -0 "$QPID" 2>/dev/null; then return 1; fi
    sleep 0.2
  done
  return 1
}
LEATSTORE="$CARGO_OUT"/release/leatstore
sum() { shasum -a 256 "$1" | cut -d' ' -f1; }
cfg_ip() { "$LEATSTORE" get "$TGT" config 2>/dev/null | sed -n 's/^ipv4 = "\(.*\)"$/\1/p' | head -1; }

# boot ISO: the installer on the target; the console in $LOG, input on fd 3.
boot() {
  rm -f "$LOG" "$FIFO"
  mkfifo "$FIFO"
  QEMU_CDROM="$1" QEMU_STORE="$TGT" QEMU_ACCEL=tcg scripts/qemu-run.sh <"$FIFO" >"$LOG" 2>&1 &
  QPID=$!
  exec 3>"$FIFO"
}
# run ISO ANSWER: boot, answer the prompt (if ANSWER is set), wait for the
# installer's last word.
run() {
  boot "$1"
  if [[ -n "$2" ]]; then
    wait_for "type the PCI address" "$T" || { fail "installer prompt"; stop_qemu; return; }
    sleep 0.5
    printf '%s\r' "$2" >&3
  fi
  wait_for 'install: done\|nothing written\|install: FAILED' "$T" || fail "installer finished"
  stop_qemu
}

printf 'version = 2\n\n[[network]]\nname = "lan"\nipv4 = "%s"\n' 10.31.0.1/24 >"$WORK/a.toml"
printf 'version = 2\n\n[[network]]\nname = "lan"\nipv4 = "%s"\n' 10.32.0.1/24 >"$WORK/b.toml"
printf 'version = 2\n\n[[network]]\nname = "lan"\nipv4 = "%s"\n' 10.33.0.1/24 >"$WORK/c.toml"
cfg_hash() { "$LEATSTORE" get "$1" config 2>/dev/null | sed -n 's/^password_hash = "\(.*\)"$/\1/p'; }
echo 'inst-s3cret-pass' >"$WORK/pass"
cargo build -p leatstore --release --quiet
scripts/build-image.sh --debug --iso ${ISO_ARGS[@]+"${ISO_ARGS[@]}"} --config "$WORK/a.toml" --pass-file "$WORK/pass" --out "$WORK/install.iso" 2>/dev/null
IMG_SECTORS=$((128 << 11))
TGT_MIB=176 # the 128 MiB image and 48 MiB
[[ "${QEMU_STORE_BUS:-virtio}" == sd ]] && TGT_MIB=256 # QEMU's cards: a power of 2
TGT_SECTORS=$((TGT_MIB << 11))
P3_MIB=$((TGT_MIB - 128 - 1))

echo "== fresh"
# 0xff everywhere: every sector the installer leaves alone stays 0xff.
dd if=/dev/zero bs=1048576 count="$TGT_MIB" 2>/dev/null | tr '\000' '\377' >"$TGT"
check "target prepared" "$((TGT_SECTORS * 512))" "$(wc -c <"$TGT" | tr -d ' ')"
boot "$WORK/install.iso"
wait_for "type the PCI address" "$T" || fail "installer prompt"
if [[ "${LEATOS_BOOT:-kernel}" == uefi ]]; then
  if has "leatos-efi: kernel"; then pass "installer came up through leatos-efi"; else fail "installer came up through leatos-efi"; fi
fi
# The target's PCI address, as the installer lists it.
# (An ATAPI CD on the same controller is listed as "not used": skipped.)
DF="$(tr -d '\r' <"$LOG" | grep -a ' MiB' | grep -av 'not offered' \
  | sed -n 's/^  \([0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]\.[0-7]\(\/[0-9]*\)\{0,1\}\)  .*/\1/p' | head -1)"
[[ -n "$DF" ]] && pass "target listed ($DF)" || fail "target listed"
printf '%s\r' "$DF" >&3
wait_for 'install: done\|nothing written\|install: FAILED' "$T" || true
if has "MiB written and verified"; then pass "written and verified"; else fail "written and verified"; fi
if has "install: done"; then pass "installer done"; else fail "installer done"; fi
if has "config: none to keep"; then pass "blank target: no config to keep"; else fail "blank target: no config to keep"; fi
stop_qemu
check "image's config stored" "10.31.0.1/24" "$(cfg_ip)"
HASH="$(cfg_hash "$TGT")"
check "the web password stored as a hash" "pbkdf2-sha256" "${HASH%%\$*}"
check "  ... not in clear anywhere (command line)" "0" "$(grep -ac inst-s3cret-pass "$TGT" || true)"
check "no leases record (control for carry)" "0" "$("$LEATSTORE" show "$TGT" | grep -c '^  leases .*seq')"
sector_bytes() { dd if="$TGT" bs=512 skip="$1" count="$2" 2>/dev/null | od -An -tx1 -v | tr -s ' \n' '\n\n' | sort -u | tr -d '\n'; }
check "a gap in the image is zero (store slot area)" "00" "$(sector_bytes $(((64 << 11) + 2048 + 600)) 8)"
if has "install: data partition p3 made and verified"; then pass "data partition made"; else fail "data partition made"; fi
DATA_SHOW="$("$LEATSTORE" data show "$TGT" 2>&1 || true)"
if echo "$DATA_SHOW" | grep -q "^data: LBA $IMG_SECTORS, $((P3_MIB << 11)) sectors, header copy 0 generation 1, store $("$LEATSTORE" id "$TGT"), "; then
  pass "  ... p3 from the image's end to the disk's, bound to the store"
else
  fail "  ... p3 from the image's end to the disk's, bound to the store ($(echo "$DATA_SHOW" | head -1))"
fi
check "  ... its header sectors only (the rest untouched)" "ff" "$(sector_bytes $((IMG_SECTORS + 2)) 8)"
check "sector before the GPT backup untouched" "ff" "$(sector_bytes $((TGT_SECTORS - 34)) 1)"
check "last 33 sectors zero (backup GPT)" "00" "$(sector_bytes $((TGT_SECTORS - 33)) 33)"
# The installed disk boots (SeaBIOS -> its own Limine) and uses its store;
# SeaBIOS boots no SD card, so virtio, ahci, scsi and nvme only. On a copy: booting writes.
if [[ "${QEMU_STORE_BUS:-virtio}" != sd ]]; then
  cp "$TGT" "$WORK/boot.img"
  # NICs: the services task (which records the boot in p3) runs with them.
  QEMU_NET=user QEMU_DISK=store QEMU_STORE="$WORK/boot.img" QEMU_ACCEL=tcg scripts/qemu-run.sh </dev/null >"$LOG" 2>&1 &
  QPID=$!
  if wait_for "store config" "$T"; then pass "installed disk boots"; else fail "installed disk boots"; fi
  if [[ "${LEATOS_BOOT:-kernel}" == uefi ]]; then
    if has "leatos-efi: kernel"; then pass "  ... through its own leatos-efi"; else fail "  ... through its own leatos-efi"; fi
  fi
  sleep 2
  if has "10.31.0.1"; then pass "installed disk uses the image's config"; else fail "installed disk uses the image's config"; fi
  if has "(store_id=$("$LEATSTORE" id "$TGT"))"; then pass "  ... chosen by its store_id="; else fail "  ... chosen by its store_id="; fi
  if has "data partition p3 at LBA $IMG_SECTORS, $P3_MIB MiB"; then pass "  ... finds the data partition"; else fail "  ... finds the data partition"; fi
  # The boot batch is written once boot is over (its console line goes to
  # the RAM log only): look on the disk.
  BATCH=
  for _ in $(seq 1 $((T * 2))); do
    BATCH=$("$LEATSTORE" data batches "$WORK/boot.img" 2>/dev/null | grep -a "^seq 1 .*kind=boot boot=1 " || true)
    [[ -n "$BATCH" ]] && break
    sleep 0.5
  done
  if [[ -n "$BATCH" ]]; then pass "  ... and saves its boot log in it (batch 1)"; else fail "  ... and saves its boot log in it (batch 1)"; fi
  stop_qemu
  rm -f "$WORK/boot.img"
fi

echo "== wrong (negative control)"
before="$(sum "$TGT")"
run "$WORK/install.iso" "99:99.9"
if has "'99:99.9' is not one of the disks listed: nothing written"; then pass "refused"; else fail "refused"; fi
check "target unchanged" "$before" "$(sum "$TGT")"

echo "== twice (negative control)"
# A blank second disk (64 MiB, virtio) next to the installed one.
SECOND="$WORK/second.img"
dd if=/dev/zero of="$SECOND" bs=1048576 count=64 2>/dev/null
before="$(sum "$TGT") $(sum "$SECOND")"
rm -f "$LOG" "$FIFO"; mkfifo "$FIFO"
QEMU_CDROM="$WORK/install.iso" QEMU_STORE="$TGT" QEMU_ACCEL=tcg \
  QEMU_EXTRA="-drive file=$SECOND,format=raw,if=none,id=second -device virtio-blk-pci,drive=second" \
  scripts/qemu-run.sh <"$FIFO" >"$LOG" 2>&1 &
QPID=$!
exec 3>"$FIFO"
wait_for "type the PCI address" "$T" || fail "installer prompt"
DF2="$(tr -d '\r' <"$LOG" | grep -a 'virtio-blk 64 MiB' | sed -n 's/^  \([0-9a-f:.]*\)  .*/\1/p' | head -1)"
[[ -n "$DF2" ]] && pass "second disk listed ($DF2)" || fail "second disk listed"
printf '%s\r' "$DF2" >&3
wait_for 'install: done\|nothing written\|install: FAILED' "$T" || true
stop_qemu
if has "already holds a store with this image's ID.*nothing written"; then pass "refused"; else fail "refused"; fi
check "both disks unchanged" "$before" "$(sum "$TGT") $(sum "$SECOND")"

echo "== keep"
"$LEATSTORE" put "$TGT" config "$WORK/b.toml" >/dev/null
head -c 3000 /dev/urandom >"$WORK/junk"
"$LEATSTORE" put "$TGT" leases "$WORK/junk" --raw >/dev/null
# A UniFi device's key (docs/unifi-devices.md): count, MAC, confirmed, key.
printf '\001\002\000\000\000\000\010\001ABCDEFGHIJKLMNOP' >"$WORK/unifi"
unifi_key() { "$LEATSTORE" get "$1" unifi 2>/dev/null | cmp -s - "$WORK/unifi" && echo kept || echo none; }
"$LEATSTORE" put "$TGT" unifi "$WORK/unifi" --raw --version 1 >/dev/null
check "stale leases record planted" "1" "$("$LEATSTORE" show "$TGT" | grep -c '^  leases .*A: seq')"
run "$WORK/install.iso" "$DF"
if has "config carried over"; then pass "config carried over"; else fail "config carried over"; fi
check "the target's config kept" "10.32.0.1/24" "$(cfg_ip)"
check "  ... with the image's web password added" "$HASH" "$(cfg_hash "$TGT")"
if has "the keys of 1 devices carried over"; then pass "UniFi keys carried over"; else fail "UniFi keys carried over"; fi
check "  ... the same" kept "$(unifi_key "$TGT")"
check "stale leases record gone" "0" "$("$LEATSTORE" show "$TGT" | grep -c '^  leases .*seq')"

echo "== keep, with a password of its own (control)"
OWN="$("$LEATSTORE" hash own-s3cret-pass)"
{ cat "$WORK/b.toml"; printf '\n[mgmt]\npassword_hash = "%s"\n' "$OWN"; } >"$WORK/own.toml"
"$LEATSTORE" put "$TGT" config "$WORK/own.toml" >/dev/null
run "$WORK/install.iso" "$DF"
check "the target's config and password kept" "10.32.0.1/24 $OWN" "$(cfg_ip) $(cfg_hash "$TGT")"

echo "== trial (negative control)"
"$LEATSTORE" put "$TGT" config "$WORK/c.toml" --trial >/dev/null
before="$(sum "$TGT")"
run "$WORK/install.iso" "$DF"
if has "unconfirmed trial.*nothing written"; then pass "refused"; else fail "refused"; fi
check "target unchanged" "$before" "$(sum "$TGT")"

echo "== unattended"
scripts/build-image.sh --debug --iso ${ISO_ARGS[@]+"${ISO_ARGS[@]}"} --config "$WORK/a.toml" \
  --install-args "install_target=$DF install_keep=0 install_data=0" --out "$WORK/unattended.iso" 2>/dev/null
run "$WORK/unattended.iso" ""
if has "install: target $DF (install_target=)"; then pass "no prompt"; else fail "no prompt"; fi
if has "not kept (install_keep=0)"; then pass "config not kept"; else fail "config not kept"; fi
if has "install: done"; then pass "installer done"; else fail "installer done"; fi
check "install_keep=0: no UniFi keys (control)" none "$(unifi_key "$TGT")"
check "the image's config wins" "10.31.0.1/24" "$(cfg_ip)"
if has "data partition: not made (install_data=0)"; then pass "install_data=0: no data partition"; else fail "install_data=0: no data partition"; fi
DATA_SHOW="$("$LEATSTORE" data show "$TGT" 2>&1 || true)"
if echo "$DATA_SHOW" | grep -q "no data partition"; then pass "  ... the earlier one's MBR entry gone"; else fail "  ... the earlier one's MBR entry gone"; fi

echo "== carry"
# The old disk: another config and a leases record (raw, as the kernel
# wrote it), each in a newer slot than the first.
cp "$TGT" "$WORK/backup.img"
"$LEATSTORE" put "$WORK/backup.img" config "$WORK/b.toml" >/dev/null
head -c 900 /dev/urandom >"$WORK/leases"
"$LEATSTORE" put "$WORK/backup.img" leases "$WORK/leases" --raw --version 2 >/dev/null
"$LEATSTORE" put "$WORK/backup.img" unifi "$WORK/unifi" --raw --version 1 >/dev/null
scripts/build-image.sh --debug --iso ${ISO_ARGS[@]+"${ISO_ARGS[@]}"} --carry "$WORK/backup.img" \
  --out "$WORK/carry.iso" 2>/dev/null
dd if=/dev/zero of="$TGT" bs=1048576 count="$TGT_MIB" 2>/dev/null
run "$WORK/carry.iso" "$DF"
if has "config: none to keep" && has "install: done"; then pass "blank target installed"; else fail "blank target installed"; fi
check "the backup's config installed" "10.32.0.1/24" "$(cfg_ip)"
"$LEATSTORE" get "$TGT" leases >"$WORK/leases.got" 2>"$WORK/leases.meta" || true
check "the backup's UniFi keys installed" kept "$(unifi_key "$TGT")"
check "the backup's leases installed" "$(sum "$WORK/leases")" "$(sum "$WORK/leases.got")"
if grep -q 'version 2' "$WORK/leases.meta"; then pass "  ... with their version"; else fail "  ... with their version ($(cat "$WORK/leases.meta"))"; fi

echo "== corrupt (negative control)"
cp "$WORK/install.iso" "$WORK/corrupt.iso"
# Every copy of the install image (a --uefi ISO has two: the ISO 9660 file
# Limine loads and the one in the EFI FAT image leatos-efi loads). Only
# headers that start a file (512-byte aligned): the kernels hold the magic
# as a constant too.
for off in $(grep -obUa LEATINST "$WORK/corrupt.iso" | cut -d: -f1); do
  [[ $((off % 512)) == 0 ]] || continue
  at=$((off + 100000))
  byte="$(dd if="$WORK/corrupt.iso" bs=1 skip="$at" count=1 2>/dev/null | od -An -tu1 | tr -d ' ')"
  printf "$(printf '\\%03o' $(((byte ^ 1) & 255)))" | dd of="$WORK/corrupt.iso" bs=1 seek="$at" conv=notrunc 2>/dev/null
done
before="$(sum "$TGT")"
run "$WORK/corrupt.iso" ""
if has "install image invalid (SHA-256 mismatch): nothing written"; then pass "refused"; else fail "refused"; fi
check "target unchanged" "$before" "$(sum "$TGT")"

echo "== stick"
QEMU_DISK="$WORK/install.iso" QEMU_ACCEL=tcg scripts/qemu-run.sh </dev/null >"$LOG" 2>&1 &
QPID=$!
wait_for 'nothing written' "$T" || true
if has "install image   : ok"; then pass "boots as a disk"; else fail "boots as a disk"; fi
if has "the install medium, not offered" && has "no disk to install to: nothing written"; then pass "its own medium is not offered"; else fail "its own medium is not offered"; fi
stop_qemu

if [[ "$FAILED" == 0 ]]; then echo "INSTALL TEST: PASS"; else echo "INSTALL TEST: FAIL"; exit 1; fi
