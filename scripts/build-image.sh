#!/usr/bin/env bash
# Build a bootable leatos image: for the apu4 (coreboot + SeaBIOS) by default,
# also for VMs, UEFI, the installer (--iso) and the CM4 (--pi). The default:
# MBR + a FAT32 partition holding Limine (BIOS) and the x86_64 kernel,
# which Limine starts via Multiboot2, and the leatos store (p2, type 0xda,
# 64 MiB, formatted by tools/leatstore: the config saved from the web
# interface and kernels from persistent upgrades live there;
# docs/config-and-storage.md, docs/upgrades.md). Write it to the SD card
# (the kernel reads and writes the store through the SD slot).
# The boot partition's kernel is the loader and the last fallback: it
# enters the kernel stored by `scripts/upload.sh --persist` if there is
# one. The second Limine entry ("boot partition kernel") skips that.
# Both entries pass store_id=<the store's random ID>, so the kernel uses
# this disk's store even when the machine has another leatos disk.
#
#   scripts/build-image.sh                     # release kernel -> target/apu4/leatos-apu4.img
#   scripts/build-image.sh --debug             # debug kernel (slower, more checks)
#   scripts/build-image.sh --cmdline "shape_up=20000 shape_down=100000"
#   scripts/build-image.sh --mgmt-pass         # web password (upgrades, saves): the one in
#                                              # target/apu4/mgmt-pass (made if missing), used by
#                                              # scripts/upload.sh. Its hash goes into the
#                                              # store's config, in place of one that --config,
#                                              # --carry or --backup brings: the System page
#                                              # can change it later
#   scripts/build-image.sh --pass-file FILE    # --mgmt-pass with the password in FILE
#   scripts/build-image.sh --mgmt-wan          # --mgmt-pass plus mgmt=wan (web interface on the
#                                              # WAN too; development: the Mac reaches the apu4
#                                              # via its WAN). Prefer [mgmt] on_wan in --config
#   scripts/build-image.sh --config FILE       # seed the store with FILE (config.toml, validated):
#                                              # the router boots with it, no boot arguments needed
#   scripts/build-image.sh --carry BACKUP      # the store gets BACKUP's config and DHCP leases (an
#                                              # old card read by `apu-reflash.sh backup`; --config
#                                              # FILE overrides its config). With --iso: move a
#                                              # router to another disk (SD card -> mSATA) and keep
#                                              # them. The output then holds secrets (mode 600)
#   scripts/build-image.sh --backup FILE       # the store gets the config and leases of a full
#                                              # backup (web interface, docs/backup.md); mode 600
#   scripts/build-image.sh --features smoke-test --out FILE  # used by smoke-test.sh
#   scripts/build-image.sh --uefi              # also bootable by UEFI firmware: leatos-efi as
#                                              # \EFI\BOOT\BOOTX64.EFI next to Limine, the kernel
#                                              # command line in \boot\cmdline (docs/uefi-and-pie.md
#                                              # §3); BIOS still boots it through Limine
#   scripts/build-image.sh --arch aarch64      # the aarch64 kernel, UEFI only (implies --uefi):
#                                              # leatos-efi as \EFI\BOOT\BOOTAA64.EFI, no Limine
#                                              # (QEMU virt + AAVMF: QEMU_FIRMWARE=uefi
#                                              # LEATOS_ARCH=aarch64 QEMU_DISK=...)
#   scripts/build-image.sh --pi                # for a Raspberry Pi CM4: call scripts/pi-image.sh
#   scripts/build-image.sh --iso [--install-args "..."]  # installer ISO -> target/apu4/leatos-install.iso
#                                              # (docs/install.md): a CD for a VM, or dd it to a
#                                              # USB stick; boots leatos with install=1 and this
#                                              # image (all options above apply to it) as the
#                                              # module it writes to the chosen disk.
#                                              # --install-args: more installer boot arguments
#                                              # (install_target=00:04.0, install_keep=0)
#                                              # With --uefi the ISO boots on UEFI too (a FAT
#                                              # image boot/efi.img: El Torito EFI for a CD,
#                                              # a partition for a USB stick) and the image it
#                                              # installs carries leatos-efi
#
# Test the image in QEMU exactly as SeaBIOS boots it on the apu4:
#   QEMU_DISK=target/apu4/leatos-apu4.img QEMU_NET=user QEMU_NIC=igb scripts/qemu-run.sh
# and through UEFI (an image built with --uefi): add QEMU_FIRMWARE=uefi.
#
# Needs: limine and mtools (brew install limine mtools); --iso also xorriso.
# Serial console: 115200 8N1 (SeaBIOS, Limine and leatos).
set -euo pipefail
cd "$(dirname "$0")/.."
CARGO_OUT="${CARGO_TARGET_DIR:-target}" # cargo's output (scripts/test-matrix.sh: one per lane)

PROFILE=release
FEATURES=
CMDLINE=
OUT=target/apu4/leatos-apu4.img
MGMT_WAN=0
MGMT_PASS=0
PASSFILE=
CONFIG=
CARRY=
BACKUP=
ISO=0
INSTALL_ARGS=
OUT_SET=0
UEFI=0
ARCH=x86_64
PI=0
BOARD_DIR=target/apu4
while [[ $# -gt 0 ]]; do
  case "$1" in
    --debug) PROFILE=debug ;;
    --release) PROFILE=release ;;
    --features) FEATURES="$2"; shift ;;
    --cmdline) CMDLINE="$2"; shift ;;
    --out) OUT="$2"; OUT_SET=1; shift ;;
    --iso) ISO=1 ;;
    --uefi) UEFI=1 ;;
    --pi) PI=1 ;;
    --arch) ARCH="$2"; shift ;;
    --install-args) INSTALL_ARGS="$2"; shift ;;
    --mgmt-wan) MGMT_WAN=1 MGMT_PASS=1 ;;
    --mgmt-pass) MGMT_PASS=1 ;;
    --pass-file) PASSFILE="$2"; MGMT_PASS=1; shift ;;
    --config) CONFIG="$2"; shift ;;
    --carry) CARRY="$2"; shift ;;
    --backup) BACKUP="$2"; shift ;;
    -h | --help) sed -n '2,65p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done
if [[ "$PI" == 1 ]]; then
  [[ "$ISO$UEFI" == 00 ]] || { echo "--pi: not with --iso or --uefi" >&2; exit 2; }
  ARCH=aarch64 BOARD_DIR=target/cm4
  [[ "$OUT_SET" == 1 ]] || OUT=target/cm4/leatos-cm4.img
fi

if [[ "$MGMT_PASS" == 1 ]]; then
  [[ -z "$PASSFILE" || -s "$PASSFILE" ]] || { echo "--pass-file: no password in $PASSFILE" >&2; exit 2; }
  PASSFILE="${PASSFILE:-$BOARD_DIR/mgmt-pass}"
  if [[ ! -s "$PASSFILE" ]]; then
    mkdir -p "$BOARD_DIR"
    # Finite input: no SIGPIPE under pipefail.
    pw="$(head -c 512 /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9')"
    (umask 077; printf '%s' "${pw:0:16}" >"$PASSFILE")
  fi
fi
[[ "$MGMT_WAN" == 1 ]] && CMDLINE="mgmt=wan${CMDLINE:+ $CMDLINE}"
[[ -z "$CONFIG" || -f "$CONFIG" ]] || { echo "--config: no such file: $CONFIG" >&2; exit 2; }
[[ -z "$BACKUP" || -f "$BACKUP" ]] || { echo "--backup: no such file: $BACKUP" >&2; exit 2; }
[[ -z "$BACKUP" || -z "$CONFIG$CARRY" ]] || { echo "--backup has the config: not with --config or --carry" >&2; exit 2; }
[[ -z "$CARRY" || -f "$CARRY" ]] || { echo "--carry: no such file: $CARRY" >&2; exit 2; }

[[ "$ISO" == 1 && "$OUT_SET" == 0 ]] && OUT=target/apu4/leatos-install.iso
case "$ARCH" in
  x86_64) EFI_TARGET=x86_64-unknown-uefi EFI_NAME=BOOTX64.EFI ;;
  aarch64) UEFI=$((1 - PI)) EFI_TARGET=aarch64-unknown-uefi EFI_NAME=BOOTAA64.EFI
    [[ "$ISO" == 1 ]] && { echo "--arch aarch64 with --iso: not yet" >&2; exit 2; } ;;
  *) echo "--arch must be x86_64 or aarch64" >&2; exit 2 ;;
esac
TOOLS="mformat mcopy mmd"
[[ "$ARCH" == x86_64 ]] && TOOLS="limine $TOOLS"
[[ "$ISO" == 1 ]] && TOOLS="$TOOLS xorriso"
for tool in $TOOLS; do
  command -v "$tool" >/dev/null || { echo "missing $tool: brew install limine mtools xorriso" >&2; exit 1; }
done
if [[ "$ARCH" == x86_64 ]]; then
  LIMINE_SHARE="$(cd "$(dirname "$(command -v limine)")/../share/limine" && pwd)"
  [[ -f "$LIMINE_SHARE/limine-bios.sys" ]] || { echo "no limine-bios.sys in $LIMINE_SHARE" >&2; exit 1; }
fi

args=(build -p leatos-kernel --target "$ARCH-unknown-none" --quiet)
[[ "$PROFILE" == release ]] && args+=(--release)
[[ -n "$FEATURES" ]] && args+=(--features "$FEATURES")
cargo "${args[@]}"
KERNEL="$CARGO_OUT/$ARCH-unknown-none/$PROFILE/leatos"
if [[ "$UEFI" == 1 ]]; then
  efi_args=(build -p leatos-efi --target "$EFI_TARGET" --quiet)
  [[ "$PROFILE" == release ]] && efi_args+=(--release)
  cargo "${efi_args[@]}"
  EFI="$CARGO_OUT/$EFI_TARGET/$PROFILE/leatos-efi.efi"
fi

IMG_MIB=128 # a power of two: QEMU takes it as an SD card
PART_LBA=2048 # boot partition at 1 MiB, up to 64 MiB
PART_SECTORS=$(((64 << 11) - PART_LBA))
STORE_LBA=$((64 << 11)) # store partition: the last 64 MiB, two kernels of up to 31 MiB
STORE_SECTORS=$(((IMG_MIB << 11) - STORE_LBA))

mkdir -p "$(dirname "$OUT")"
WORK="$(mktemp -d -t leatos-img.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT
IMG="$WORK/disk.img"
dd if=/dev/zero of="$IMG" bs=1048576 count="$IMG_MIB" 2>/dev/null

# 32-bit little endian as printf escapes.
le32() { printf '\\x%02x\\x%02x\\x%02x\\x%02x' $(($1 & 255)) $((($1 >> 8) & 255)) $((($1 >> 16) & 255)) $((($1 >> 24) & 255)); }
# MBR partition 1: active, type 0x0c (FAT32 LBA), CHS fields unused (0xfe/0xff).
entry="\\x80\\xfe\\xff\\xff\\x0c\\xfe\\xff\\xff$(le32 $PART_LBA)$(le32 $PART_SECTORS)"
printf "$entry" | dd of="$IMG" bs=1 seek=446 conv=notrunc 2>/dev/null
# MBR partition 2: type 0xda (non-FS data), the leatos store.
entry="\\x00\\xfe\\xff\\xff\\xda\\xfe\\xff\\xff$(le32 $STORE_LBA)$(le32 $STORE_SECTORS)"
printf "$entry" | dd of="$IMG" bs=1 seek=462 conv=notrunc 2>/dev/null
printf '\x55\xaa' | dd of="$IMG" bs=1 seek=510 conv=notrunc 2>/dev/null
# The store first: its random ID goes on the kernel command line, so a
# machine with two leatos disks uses the store of the one it booted from
# (store_id=, docs/install.md §3.5).
cargo build -p leatstore --release --quiet
"$CARGO_OUT"/release/leatstore format "$IMG" >/dev/null
STORE_ID="$("$CARGO_OUT"/release/leatstore id "$IMG")"
KARGS="${CMDLINE:+$CMDLINE }store_id=$STORE_ID"
# boot_image::MAX_CMDLINE: the kernel ignores the rest, store_id= first. The
# second boot entry adds image=golden.
for a in "$KARGS image=golden" "install=1 $INSTALL_ARGS"; do
  [[ ${#a} -le 1024 ]] || { echo "--cmdline / --install-args: ${#a} bytes with what this script adds, at most 1024" >&2; exit 2; }
done

if [[ "$ARCH" == x86_64 ]]; then cat >"$WORK/limine.conf" <<EOF
# leatos on the PC Engines apu4 (generated by scripts/build-image.sh)
timeout: 3
serial: yes
serial_baudrate: 115200

/leatos
    protocol: multiboot2
    path: boot():/boot/leatos
    cmdline: $KARGS

/leatos (boot partition kernel, ignore stored kernels)
    protocol: multiboot2
    path: boot():/boot/leatos
    cmdline: $KARGS image=golden
EOF
fi

P="$IMG@@$((PART_LBA * 512))"
mformat -i "$P" -F -v LEATOS -T "$PART_SECTORS" -h 64 -s 32 -H "$PART_LBA" ::
[[ "$PI" == 1 ]] || mmd -i "$P" ::/boot
if [[ "$ARCH" == x86_64 ]]; then
  mmd -i "$P" ::/boot/limine
  mcopy -i "$P" "$LIMINE_SHARE/limine-bios.sys" "$WORK/limine.conf" ::/boot/limine/
fi
# Without debug info (gdb uses the ELF in target/): the boot partition
# holds at most 63 MiB, and a debug kernel with DNS over TLS is ~80 MB.
OBJCOPY="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-objcopy"
if [[ -x "$OBJCOPY" ]]; then "$OBJCOPY" --strip-debug "$KERNEL" "$WORK/leatos"; else cp "$KERNEL" "$WORK/leatos"; fi
if [[ "$PI" == 1 ]]; then
  # The Pi's firmware loads a flat arm64 Image named in config.txt. It puts
  # its own Linux arguments before cmdline.txt's; leatos ignores those.
  "$OBJCOPY" -O binary "$KERNEL" "$WORK/leatos.img"
  FW="$(scripts/lab/fetch-pi-firmware.sh)"
  cat >"$WORK/config.txt" <<EOF
# leatos on a Raspberry Pi CM4 (generated by scripts/pi-image.sh)
arm_64bit=1
kernel=leatos.img
cmdline=cmdline.txt
auto_initramfs=0
os_check=0
# The console: the PL011 on GPIO 14/15 (Bluetooth would take it), 115200 8N1.
enable_uart=1
dtoverlay=disable-bt
EOF
  printf '%s\n' "$KARGS" >"$WORK/cmdline.txt"
  mmd -i "$P" ::/overlays
  mcopy -i "$P" "$FW/start4.elf" "$FW/fixup4.dat" "$FW/LICENCE.broadcom" "$FW/bcm2711-rpi-cm4.dtb" \
    "$WORK/config.txt" "$WORK/cmdline.txt" "$WORK/leatos.img" ::/
  mcopy -i "$P" "$FW/disable-bt.dtbo" ::/overlays/
else
  mcopy -i "$P" "$WORK/leatos" ::/boot/leatos
fi
if [[ "$UEFI" == 1 ]]; then
  # UEFI firmware starts \EFI\BOOT\BOOTX64.EFI from a FAT partition (MBR
  # type 0x0c is enough); it reads the same kernel and this command line.
  printf '%s\n' "$KARGS" >"$WORK/cmdline"
  mmd -i "$P" ::/EFI ::/EFI/BOOT
  mcopy -i "$P" "$EFI" "::/EFI/BOOT/$EFI_NAME"
  mcopy -i "$P" "$WORK/cmdline" ::/boot/cmdline
fi
# Validated by leatstore (the same checks as the kernel's): a config the
# router would reject never reaches the card.
STORE_DESC="${CONFIG:+ with $CONFIG}"
if [[ -n "$CARRY" ]]; then
  # The backup's current records (the newest of its two slots), as
  # apu-reflash.sh carry takes them: config validated, leases as they are.
  carry_get() {
    "$CARGO_OUT"/release/leatstore get "$CARRY" "$1" >"$2" 2>"$WORK/meta" || { cat "$WORK/meta" >&2; return 1; }
    case "$(cat "$WORK/meta")" in
      *"flags "[13579]*) echo "warning: $CARRY: the $1 record is an unconfirmed trial" >&2 ;;
    esac
    sed -n 's/.*version \([0-9]*\).*/\1/p' "$WORK/meta"
  }
  (umask 077; : >"$WORK/carry.toml"; : >"$WORK/carry.leases")
  carry_get config "$WORK/carry.toml" >/dev/null || { echo "$CARRY: no config record" >&2; exit 1; }
  if [[ -z "$CONFIG" ]]; then
    CONFIG="$WORK/carry.toml"
    STORE_DESC=" with the config"
  else
    STORE_DESC=" with $CONFIG"
  fi
  if v="$(carry_get leases "$WORK/carry.leases")"; then
    "$CARGO_OUT"/release/leatstore put "$IMG" leases "$WORK/carry.leases" --raw --version "$v" >/dev/null
    STORE_DESC="$STORE_DESC + the leases"
  else
    echo "warning: $CARRY: no leases record: the new disk starts without leases" >&2
  fi
  # The UniFi devices' keys (docs/unifi-devices.md); most stores have none.
  if "$CARGO_OUT"/release/leatstore show "$CARRY" | grep -q '^  unifi .*seq'; then
    (umask 077; : >"$WORK/carry.unifi")
    v="$(carry_get unifi "$WORK/carry.unifi")" || { echo "$CARRY: the UniFi devices' keys do not read back" >&2; exit 1; }
    "$CARGO_OUT"/release/leatstore put "$IMG" unifi "$WORK/carry.unifi" --raw --version "$v" >/dev/null
    STORE_DESC="$STORE_DESC + the UniFi keys"
  fi
  STORE_DESC="$STORE_DESC of $CARRY"
fi
if [[ -n "$BACKUP" ]]; then
  "$CARGO_OUT"/release/leatstore restore "$IMG" "$BACKUP" >/dev/null \
    || { echo "$BACKUP: refused" >&2; exit 1; }
  STORE_DESC=" with the config and leases of $BACKUP"
fi
if [[ -n "$CONFIG" ]]; then
  "$CARGO_OUT"/release/leatstore put "$IMG" config "$CONFIG" >/dev/null \
    || { echo "$CONFIG: refused by this kernel's config schema" >&2; exit 1; }
fi
if [[ "$MGMT_PASS" == 1 ]]; then
  # In the config, not mgmt_pass= on the command line: that would win over
  # every password set on the web page.
  "$CARGO_OUT"/release/leatstore set-password "$IMG" "$PASSFILE" >/dev/null \
    || { echo "$PASSFILE: password refused" >&2; exit 1; }
  STORE_DESC="$STORE_DESC, web password of $PASSFILE"
fi
if [[ "$ARCH" == x86_64 ]]; then
  out="$(limine bios-install "$IMG" 2>&1)" || { echo "$out" >&2; exit 1; }
fi

SHOWN="$(printf '%s' "$CMDLINE" | sed 's/mgmt_pass=[^ ]*/mgmt_pass=***/')"
if [[ "$ISO" == 1 ]]; then
  # The installer ISO: Limine BIOS (El Torito, hybrid MBR for USB sticks)
  # starts the same kernel with install=1 and the image above as its module.
  ROOT="$WORK/iso"
  mkdir -p "$ROOT/boot/limine"
  cp "$WORK/leatos" "$ROOT/boot/leatos"
  "$CARGO_OUT"/release/leatstore install-image "$IMG" "$ROOT/boot/install.lin" >/dev/null
  cp "$LIMINE_SHARE/limine-bios.sys" "$LIMINE_SHARE/limine-bios-cd.bin" "$ROOT/boot/limine/"
  cat >"$ROOT/boot/limine/limine.conf" <<EOF
# leatos installer (generated by scripts/build-image.sh --iso; docs/install.md)
timeout: 5
serial: yes
serial_baudrate: 115200

/LeatOS installer
    protocol: multiboot2
    path: boot():/boot/leatos
    module_path: boot():/boot/install.lin
    cmdline: install=1${INSTALL_ARGS:+ $INSTALL_ARGS}
EOF
  efi_boot=()
  if [[ "$UEFI" == 1 ]]; then
    # UEFI firmware reads FAT, not ISO 9660: leatos-efi, the kernel, its
    # command line and the install image (\boot\module) in a FAT image,
    # which xorriso makes the El Torito EFI entry (CD) and a partition
    # (USB stick), as Limine's own hybrid ISOs do.
    printf '%s\n' "install=1${INSTALL_ARGS:+ $INSTALL_ARGS}" >"$WORK/install-cmdline"
    need=$(( ( $(wc -c <"$WORK/leatos") + $(wc -c <"$ROOT/boot/install.lin") + $(wc -c <"$EFI") ) / 1048576 + 8 ))
    dd if=/dev/zero of="$ROOT/boot/efi.img" bs=1048576 count="$need" 2>/dev/null
    mformat -i "$ROOT/boot/efi.img" -v LEATOS_EFI ::
    mmd -i "$ROOT/boot/efi.img" ::/EFI ::/EFI/BOOT ::/boot
    mcopy -i "$ROOT/boot/efi.img" "$EFI" ::/EFI/BOOT/BOOTX64.EFI
    mcopy -i "$ROOT/boot/efi.img" "$WORK/leatos" ::/boot/leatos
    mcopy -i "$ROOT/boot/efi.img" "$ROOT/boot/install.lin" ::/boot/module
    mcopy -i "$ROOT/boot/efi.img" "$WORK/install-cmdline" ::/boot/cmdline
    efi_boot=(--efi-boot boot/efi.img -efi-boot-part --efi-boot-image)
  fi
  xorriso -as mkisofs -quiet -R -J -V LEATOS_INSTALL \
    -b boot/limine/limine-bios-cd.bin -no-emul-boot -boot-load-size 4 -boot-info-table \
    ${efi_boot[@]+"${efi_boot[@]}"} \
    --protective-msdos-label -partition_offset 16 "$ROOT" -o "$WORK/install.iso" >&2 || { echo "xorriso failed" >&2; exit 1; }
  out="$(limine bios-install "$WORK/install.iso" 2>&1)" || { echo "$out" >&2; exit 1; }
  [[ -n "$CARRY$BACKUP" || "$MGMT_PASS" == 1 ]] && chmod 600 "$WORK/install.iso"
  mv "$WORK/install.iso" "$OUT"
  echo "installer: $OUT ($(($(wc -c <"$OUT") >> 20)) MiB; installs a $IMG_MIB MiB image, store $STORE_ID$STORE_DESC, $PROFILE kernel${FEATURES:+, features $FEATURES}${CMDLINE:+, cmdline \"$SHOWN\"}${INSTALL_ARGS:+; installer args \"$INSTALL_ARGS\"}$([[ "$UEFI" == 1 ]] && printf '; BIOS + UEFI'))"
  exit 0
fi
[[ -n "$CARRY$BACKUP" || "$MGMT_PASS" == 1 ]] && chmod 600 "$IMG"
mv "$IMG" "$OUT"
echo "image: $OUT ($IMG_MIB MiB: boot + 64 MiB store $STORE_ID$STORE_DESC, $PROFILE kernel${FEATURES:+, features $FEATURES}${CMDLINE:+, cmdline \"$SHOWN\"}$([[ "$UEFI" == 1 ]] && { [[ "$ARCH" == x86_64 ]] && printf '; BIOS + UEFI' || printf '; UEFI, aarch64'; }; [[ "$PI" == 1 ]] && printf '; Raspberry Pi CM4'; true))"
