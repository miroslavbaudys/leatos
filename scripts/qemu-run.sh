#!/usr/bin/env bash
# Boot a leatos kernel ELF in QEMU: aarch64 `virt`, or x86_64 `q35` when
# the ELF is an x86-64 build (PVH entry via -kernel; SeaBIOS assigns BARs).
# Used as the cargo runner for both targets (`cargo krun`, `cargo krun-x86`).
#
# Environment:
#   QEMU_ACCEL=hvf|tcg   default: hvf on Apple Silicon macOS, tcg elsewhere
#                        (x86_64 guests on Apple Silicon: always tcg)
#   QEMU_MEM=256M        guest RAM (aarch64: 4G checked; the boot map follows the DTB's RAM)
#   QEMU_SMP=1
#   QEMU_GIC=3|2         aarch64 virt's interrupt controller; default 3 with HVF (which
#                        emulates no GICv2), 2 with TCG (GIC-400 as in the Raspberry Pi 4 /
#                        CM4, at most 8 cores): TCG's GICv3 has only an ITS for MSI-X,
#                        which leatos does not drive, so its NICs are polled
#   QEMU_GDB=1           start paused with a gdb stub on :1234
#   QEMU_BIN=path        QEMU binary (default: qemu-system-aarch64 from PATH;
#                        set it when running under sudo, whose PATH lacks Homebrew)
#   QEMU_NET=none|user|lab|wan|mac
#                        none (default); user = WAN + LAN on QEMU user-mode
#                        networking; lab = WAN and LAN on UDP socket links to
#                        the ISP and client VMs (scripts/lab-test.sh)
#   LAB_LAN_PORT=10003   lab mode: router's LAN link port (client uses +1)
#   LAB_LAN_PEER=port    lab mode: where the router's LAN frames go (default
#                        LAB_LAN_PORT + 1; LAB_TCP_LOSS: the relay)
#   LAB_LAN1_PORT=10007  lab mode: a third NIC, the LAN port lan1 (client's
#                        second NIC uses +1); unset = no lan1
#   QEMU_NIC_SWAP=1      user or lab mode: the LAN NIC (mac :02) before the WAN NIC
#                        (:01) in PCI order, for ports by MAC (the lab's LAB_NIC_SWAP)
#   LAB_LAN_PORTS="10007 10009 10011"
#                        lab or user mode, instead of LAB_LAN1_PORT: more NICs after
#                        lan0, one per UDP link port (peer +1): lan1, lan2, ..
#                        and past the 4-port cap one the kernel reports
#                        unused (docs/dynamic-ports.md); at most 3
#   LAB_WAN_PORT=10005   lab mode: router's WAN link port (ISP uses +1)
#                        mac = WAN to the ISP VM like lab, LAN on macOS
#                        vmnet-host (the Mac itself joins the LAN; needs root,
#                        see scripts/mac-lab.sh)
#                        mac-internet = like mac, but the WAN is vmnet-bridged
#                        onto the physical interface MAC_WAN_IF (real upstream;
#                        see scripts/mac-internet.sh)
#   MAC_WAN_IF=en0       mac-internet mode: interface to bridge the WAN onto
#   MAC_LAN_RANGE=192.168.1.2,192.168.1.9   mac modes: vmnet's own address range
#                        (its first address goes to the Mac's bridge interface)
#   QEMU_WAN_HOSTFWD=tcp:127.0.0.1:8080-:80
#                        with QEMU_NET=user: forward a host port to the router's
#                        WAN address (management tests; boot with mgmt=wan)
#   QEMU_WAN_MAC=52:54:00:00:00:01
#                        with QEMU_NET=user: the WAN NIC's MAC (another board's, backup-test.sh)
#   QEMU_LAN_USER=opts   with QEMU_NET=user: more options of the LAN's netdev (unifi-test.sh)
#   QEMU_LAN_HUB=port    with QEMU_NET=user: raw frames by UDP on the LAN as well: QEMU has this
#                        port on 127.0.0.1, the other side (scripts/lab/vlan-client.py) the next one
#   QEMU_PCAP_DIR=dir    with QEMU_NET=user: dump WAN/LAN traffic to pcap files
#   QEMU_DISK=img        boot a disk image via SeaBIOS + Limine instead of -kernel
#                        (x86_64; scripts/build-image.sh); QEMU_APPEND is ignored
#   QEMU_DISK=store      boot QEMU_STORE itself through the firmware (virtio, ahci, scsi or
#                        nvme, as Proxmox boots virtio0 / sata0): a disk the installer
#                        wrote, or an build-image.sh image (written in place: a copy);
#                        with LEATOS_ARCH=aarch64 needs QEMU_FIRMWARE=uefi (AAVMF)
#   QEMU_CDROM=iso       boot an ISO as a CD via SeaBIOS + Limine (x86_64; the
#                        installer, scripts/build-image.sh --iso), as Proxmox attaches it
#   QEMU_FIRMWARE=uefi   x86_64 with QEMU_DISK / QEMU_CDROM: OVMF instead of SeaBIOS
#                        (Homebrew QEMU's edk2-x86_64-code.fd, its variable store
#                        edk2-i386-vars.fd or an empty one, in snapshot mode: never
#                        written), so the disk boots through leatos-efi (build-image.sh --uefi,
#                        docs/uefi-and-pie.md); QEMU_OVMF_CODE / QEMU_OVMF_VARS override.
#                        With LEATOS_ARCH=aarch64 and QEMU_DISK: QEMU virt with AAVMF
#                        (edk2-aarch64-code.fd + -vars.fd) and acpi=off, so the
#                        firmware hands over the device tree (build-image.sh --arch aarch64)
#   QEMU_STORE=img       attach img as a virtio-blk disk (the router's store; create
#                        one with `cargo run -q -p leatstore -- create img`). Written
#                        in place: pass a copy to keep the original
#   QEMU_STORE_WRITES=N  at most N writes a second to it: a slow disk
#   QEMU_STORE_FAULTS=conf  read and write errors on it as this blkdebug config says
#                        (scripts/disk-error-test.sh; not sd, emmc: the card hides them)
#   QEMU_STORE_READONLY=1  write-protected
#   QEMU_STORE_BUS=virtio|sd|emmc|ahci|scsi|nvme   how QEMU_STORE is attached: virtio-blk
#                        (default), an SD card behind QEMU's sdhci-pci (the apu4's SD driver),
#                        an eMMC behind it (emmc: the same driver's eMMC path, the CM4's), a
#                        SATA disk on port 0 of an AHCI controller of its own (-device ahci,
#                        as Proxmox attaches sata0; the apu4's mSATA driver), or a scsi-hd
#                        on a virtio-scsi controller (Proxmox scsi0 with its web interface's
#                        default virtio-scsi-single; QEMU_SCSI_LUN=N puts it at LUN N, as
#                        qemu-server numbers scsiN, default 0), or an NVMe SSD (-device
#                        nvme, id nvme0, 512-byte LBAs; M20)
#                        SD images must be a power of two in size (leatstore create --mib 32)
#   QEMU_NIC=virtio|igb  NIC model for WAN and LAN (default virtio): igb = QEMU's
#                        Intel 82576, driven by the same igb driver as the apu4's i211
#   QEMU_WDT=1|0         attach QEMU's i6300esb PCI watchdog (default 1; the
#                        router's hardware watchdog in the lab, both arches)
#   QEMU_MACHINE=raspi4b aarch64 kernels: QEMU's Raspberry Pi 4B (BCM2711: GIC-400, PL011,
#                        spin table, PM watchdog; no PCIe, no Ethernet, no disks) with the
#                        CM4's device tree (scripts/lab/fetch-pi-dtb.sh), the kernel as a
#                        flat arm64 Image through QEMU's Linux loader; TCG, 4 cores, 2 GiB
#                        (docs/raspberry-pi.md). Only QEMU_APPEND, QEMU_EXTRA, QEMU_BIN apply.
#                        Before QEMU 11.2 the PM block resets at once when its watchdog is
#                        armed (no countdown): hw_watchdog=0 is added unless QEMU_APPEND sets it
#   QEMU_MACHINE=q35|pc  x86_64 machine (default q35); pc = i440fx, Proxmox's default type: no
#                        ECAM (no ACPI MCFG), PCI through the legacy config ports
#                        (docs/proxmox.md step 5). Not with QEMU_PROXMOX=1 (its q35 layout)
#   QEMU_RNG=1|0         attach a virtio entropy device (default 0; Proxmox rng0,
#                        docs/proxmox.md step 1); with QEMU_PROXMOX=1 at its address
#                        (pci.1 0x1d) and with its default limit, 1 KiB/s
#   QEMU_QGA=path        the QEMU guest agent's channel on that Unix socket, as Proxmox's
#                        `agent: 1,type=isa` adds it (an isa-serial: COM2 after the console's
#                        COM1; docs/proxmox.md step 4). x86_64 only
#   QEMU_QGA_TYPE=isa|virtio  the channel QEMU_QGA uses (default isa); virtio = Proxmox's
#                        default `agent: 1`: a virtio-serial device with a virtserialport
#                        org.qemu.guest_agent.0 (with QEMU_PROXMOX=1 at pci.0 0x8)
#   QEMU_MONITOR=path    a QEMU monitor on that Unix socket (e.g. `echo system_powerdown |
#                        nc -U path`: the ACPI power button, as Proxmox's "Shutdown")
#   QEMU_APPEND="..."    kernel command line (DTB /chosen/bootargs), e.g.
#                        "shape_up=42000 shape_down=50000 idle_spin_us=0"
#                        log=console is added unless it sets log= (the
#                        scripts read log messages from the console; the
#                        kernel's default is its RAM log once booted)
#   QEMU_EXTRA="..."     extra QEMU arguments
#   QEMU_PROXMOX=1       x86_64: the device layout of a Proxmox VE q35 VM (from qemu-server's
#                        PCI.pm address map and pve-q35-4.0.cfg, docs/proxmox.md §1):
#                        -nodefaults, pci-bridges pci.0..pci.3 behind a DMI-to-PCI bridge,
#                        four PCIe root ports, ICH9 USB + audio on pcie.0; on pci.0: balloon
#                        (0x3), watchdog (0x4), ahci0 (0x7), virtio0 (0xa), net0..net2
#                        (0x12..0x14); the CD as ide2 (ide.1); boot by bootindex, strict.
#                        QEMU_STORE is virtio0 or sata0 (QEMU_STORE_BUS=ahci); QEMU_NIC=igb
#                        puts the NICs on the root ports (hostpci, pcie=1). Not Proxmox's
#                        QEMU (no +pveN machine) and no KVM here: a layout test.
set -euo pipefail

PVE="${QEMU_PROXMOX:-0}"
# Proxmox boots by bootindex (100, 101, ... in its boot order) with
# `-boot strict=on`: the CD first when there is one, then the disk.
STORE_BOOT=100
# QEMU_DISK=img: boot a disk image through the firmware (x86_64 only; built
# by scripts/build-image.sh: SeaBIOS -> Limine -> Multiboot2), as on the apu4.
if [[ -n "${QEMU_CDROM:-}" ]]; then
  KERNEL=
  ARCH=x86_64
  BOOT=(-drive "file=$QEMU_CDROM,media=cdrom,readonly=on" -boot d)
  if [[ "$PVE" == 1 ]]; then
    BOOT=(-drive "file=$QEMU_CDROM,if=none,id=drive-ide2,media=cdrom,readonly=on"
      -device "ide-cd,bus=ide.1,unit=0,drive=drive-ide2,id=ide2,bootindex=100")
    STORE_BOOT=101
  fi
elif [[ "${QEMU_DISK:-}" == store ]]; then
  KERNEL=
  ARCH=x86_64
  BOOT=(-boot c) # not empty: bash 3.2 calls an empty array unbound under set -u
  if [[ "${LEATOS_ARCH:-}" == aarch64 ]]; then
    [[ "${QEMU_FIRMWARE:-}" == uefi ]] || { echo "QEMU_DISK=store on aarch64 needs QEMU_FIRMWARE=uefi" >&2; exit 2; }
    ARCH=aarch64
    BOOT=(-name leatos) # AAVMF boots by bootindex; -boot is x86 only
  fi
  [[ -n "${QEMU_STORE:-}" && "${QEMU_STORE_BUS:-virtio}" != sd && "${QEMU_STORE_BUS:-virtio}" != emmc ]] \
    || { echo "QEMU_DISK=store needs QEMU_STORE on virtio, ahci, scsi or nvme" >&2; exit 2; }
elif [[ -n "${QEMU_DISK:-}" ]]; then
  KERNEL=
  ARCH=x86_64
  if [[ "${LEATOS_ARCH:-}" == aarch64 ]]; then
    [[ "${QEMU_FIRMWARE:-}" == uefi ]] || { echo "QEMU_DISK on aarch64 needs QEMU_FIRMWARE=uefi" >&2; exit 2; }
    ARCH=aarch64
  fi
  BOOT=(-drive "file=$QEMU_DISK,format=raw,snapshot=on")
  if [[ "$PVE" == 1 ]]; then
    BOOT=(-drive "file=$QEMU_DISK,format=raw,snapshot=on,if=none,id=drive-ide0"
      -device "ide-hd,bus=ide.0,unit=0,drive=drive-ide0,id=ide0,bootindex=100")
    STORE_BOOT=101
  fi
else
  KERNEL="${1:?usage: qemu-run.sh <kernel-elf or arm64 Image> (or QEMU_DISK=image)}"
  shift || true
  BOOT=(-kernel "$KERNEL")
  # ELF e_machine (bytes 18-19): 0xb7 = aarch64, 0x3e = x86-64. Anything
  # that is not an ELF (an arm64 Image, docs/uefi-and-pie.md) is aarch64.
  ARCH=aarch64
  if [[ "$(od -An -tx1 -N4 "$KERNEL" | tr -d ' ')" == "7f454c46" &&
    "$(od -An -tx1 -j18 -N1 "$KERNEL" | tr -d ' ')" == "3e" ]]; then ARCH=x86_64; fi
fi

if [[ -z "${QEMU_ACCEL:-}" ]]; then
  if [[ "$ARCH" == aarch64 && "$(uname -s)" == "Darwin" && "$(uname -m)" == "arm64" ]]; then
    QEMU_ACCEL=hvf
  elif [[ "$ARCH" == x86_64 && "$(uname -m)" == "x86_64" && -e /dev/kvm ]]; then
    QEMU_ACCEL=kvm
  else
    QEMU_ACCEL=tcg
  fi
fi

if [[ "${QEMU_MACHINE:-}" == raspi4b ]]; then
  if [[ "$ARCH" != aarch64 || -z "$KERNEL" ]]; then
    echo "QEMU_MACHINE=raspi4b: an aarch64 kernel given as the argument only" >&2; exit 2
  fi
  # No -accel: QEMU runs this machine under TCG (QEMU_ACCEL is ignored).
  DTB="$(scripts/lab/fetch-pi-dtb.sh)"
  IMAGE="$KERNEL"
  if [[ "$(od -An -tx1 -N4 "$KERNEL" | tr -d ' ')" == "7f454c46" ]]; then
    IMAGE="$KERNEL.raspi.img"
    host="$(rustc -vV | sed -n 's/^host: //p')"
    "$(rustc --print sysroot)/lib/rustlib/$host/bin/llvm-objcopy" -O binary "$KERNEL" "$IMAGE"
  fi
  APPEND="${QEMU_APPEND:-}"
  case " $APPEND" in *" log="*) ;; *) APPEND="log=console${APPEND:+ $APPEND}" ;; esac
  # QEMU before 11.2 (commit 21fcfb6): an armed PM watchdog resets at once.
  qv="$("${QEMU_BIN:-qemu-system-aarch64}" --version | sed -n '1s/.*version \([0-9]*\)\.\([0-9]*\).*/\1 \2/p')"
  qmaj="${qv% *}"; qmin="${qv#* }"
  if [[ -z "$qv" || "$qmaj" -lt 11 || ( "$qmaj" -eq 11 && "$qmin" -lt 2 ) ]]; then
    case " $APPEND" in *" hw_watchdog="*) ;; *) APPEND="$APPEND hw_watchdog=0" ;; esac
  fi
  # shellcheck disable=SC2206
  EXTRA=(${QEMU_EXTRA:-})
  # QEMU warns that it disabled the nodes of devices it lacks (PCIe, GENET, RNG).
  exec "${QEMU_BIN:-qemu-system-aarch64}" -machine raspi4b -dtb "$DTB" -kernel "$IMAGE" \
    -append "$APPEND" -nographic ${EXTRA[@]+"${EXTRA[@]}"} "$@"
fi

# An x86_64 guest can only use hardware acceleration on an x86_64 host.
if [[ "$ARCH" == x86_64 && "$(uname -m)" != x86_64 && "$QEMU_ACCEL" != tcg ]]; then QEMU_ACCEL=tcg; fi
if [[ "$PVE" == 1 && "$ARCH" != x86_64 ]]; then echo "QEMU_PROXMOX=1 is x86_64 only" >&2; exit 2; fi
XMACHINE="${QEMU_MACHINE:-q35}"
case "$XMACHINE" in q35 | pc) ;; *) echo "QEMU_MACHINE must be q35 or pc" >&2; exit 2 ;; esac
if [[ "$XMACHINE" == pc && ( "$PVE" == 1 || "$ARCH" != x86_64 ) ]]; then
  echo "QEMU_MACHINE=pc: x86_64 only, not with QEMU_PROXMOX=1" >&2; exit 2
fi

if [[ "$ARCH" == x86_64 ]]; then
  MACHINE=(-machine "$XMACHINE" -vga none)
  if [[ "$PVE" == 1 ]]; then
    # pve-q35-4.0.cfg as -device lines; the S3/S4 globals of machines >= 9.2.
    MACHINE=(-machine q35 -nodefaults -serial mon:stdio -boot menu=on,strict=on
      -global ICH9-LPC.disable_s3=1 -global ICH9-LPC.disable_s4=1
      -device ich9-usb-ehci1,id=ehci,multifunction=on,bus=pcie.0,addr=1d.7
      -device ich9-usb-uhci1,id=uhci-1,multifunction=on,bus=pcie.0,addr=1d.0,masterbus=ehci.0,firstport=0
      -device ich9-usb-uhci2,id=uhci-2,multifunction=on,bus=pcie.0,addr=1d.1,masterbus=ehci.0,firstport=2
      -device ich9-usb-uhci3,id=uhci-3,multifunction=on,bus=pcie.0,addr=1d.2,masterbus=ehci.0,firstport=4
      -device ich9-usb-ehci2,id=ehci-2,multifunction=on,bus=pcie.0,addr=1a.7
      -device ich9-usb-uhci4,id=uhci-4,multifunction=on,bus=pcie.0,addr=1a.0,masterbus=ehci-2.0,firstport=0
      -device ich9-usb-uhci5,id=uhci-5,multifunction=on,bus=pcie.0,addr=1a.1,masterbus=ehci-2.0,firstport=2
      -device ich9-usb-uhci6,id=uhci-6,multifunction=on,bus=pcie.0,addr=1a.2,masterbus=ehci-2.0,firstport=4
      -device ich9-intel-hda,id=audio0,bus=pcie.0,addr=1b.0)
    # QEMU 11.2 renamed x-speed / x-width.
    link="speed=16,width=32"
    if "${QEMU_BIN:-qemu-system-x86_64}" -device pcie-root-port,help | grep x-width >/dev/null; then link="x-speed=16,x-width=32"; fi
    for i in 1 2 3 4; do
      MACHINE+=(-device "pcie-root-port,id=ich9-pcie-port-$i,$link,multifunction=on,bus=pcie.0,addr=1c.$((i - 1)),port=$i,chassis=$i")
    done
    MACHINE+=(-device i82801b11-bridge,id=pcidmi,bus=pcie.0,addr=1e.0)
    for i in 0 1 2 3; do
      MACHINE+=(-device "pci-bridge,id=pci.$i,bus=pcidmi,addr=$((i + 1)).0,chassis_nr=$((i + 1))")
    done
    MACHINE+=(-device virtio-balloon-pci,id=balloon0,bus=pci.0,addr=0x3)
  fi
  if [[ "${QEMU_FIRMWARE:-bios}" == uefi ]]; then
    share="$(cd "$(dirname "$(command -v qemu-system-x86_64)")/../share/qemu" 2>/dev/null && pwd || true)"
    code="${QEMU_OVMF_CODE:-$share/edk2-x86_64-code.fd}"
    vars="${QEMU_OVMF_VARS:-$share/edk2-i386-vars.fd}"
    # Homebrew's QEMU 11.2 has no x86 variable store: write the empty one QEMU shipped
    # until then (edk2-i386-vars.fd, byte for byte): erased flash (0xff) with the headers of the
    # firmware volume, its variable store and the spare area. Without the headers OVMF hangs
    # (0xff) or keeps its variables in a file on the boot disk (zeros).
    if [[ -z "${QEMU_OVMF_VARS:-}" && ! -f "$vars" && -f "$code" ]]; then
      vars="${CARGO_TARGET_DIR:-target}/ovmf-vars-empty.fd"
      mkdir -p "$(dirname "$vars")"
      python3 -I -c '
import sys
d = bytearray(b"\xff" * 0x84000)
for at, h in (
    (0, "00000000000000000000000000000000" "8d2bf1ff96768b4ca9852747075b4f50"
        "0040080000000000" "5f465648fffe0400" "4800afb800000002" "8400000000100000" "0000000000000000"
        "782cf3aa7b949a43a1802e144ec37792" "b8ff03005afe0000" "00000000"),
    (0x41000, "2b29589e687c7d49a0ce6500fd9f1b95" "2caf2c64feffffff" "e00f000000000000"),
):
    b = bytes.fromhex(h)
    d[at:at + len(b)] = b
open(sys.argv[1], "wb").write(d)' "$vars.$$"
      mv "$vars.$$" "$vars"
    fi
    [[ -f "$code" && -f "$vars" ]] || { echo "QEMU_FIRMWARE=uefi: no OVMF at $code / $vars" >&2; exit 2; }
    MACHINE+=(-drive "if=pflash,format=raw,unit=0,readonly=on,file=$code"
      -drive "if=pflash,format=raw,unit=1,snapshot=on,file=$vars")
  fi
  # `max` gives TCG every feature it emulates (NX, x2APIC, invariant TSC).
  if [[ "$QEMU_ACCEL" == tcg ]]; then CPU=(-accel tcg -cpu max); else CPU=(-accel "$QEMU_ACCEL" -cpu host); fi
  DEFAULT_BIN=qemu-system-x86_64
elif [[ "$QEMU_ACCEL" == "hvf" ]]; then
  if [[ "${QEMU_GIC:-3}" == 2 ]]; then
    echo "QEMU_GIC=2 needs QEMU_ACCEL=tcg (HVF emulates no GICv2)" >&2
    exit 2
  fi
  MACHINE=(-machine virt,gic-version=${QEMU_GIC:-3})
  CPU=(-accel hvf -cpu host)
  DEFAULT_BIN=qemu-system-aarch64
else
  MACHINE=(-machine virt,gic-version=${QEMU_GIC:-2})
  CPU=(-accel tcg -cpu cortex-a76)
  DEFAULT_BIN=qemu-system-aarch64
fi
if [[ "$ARCH" == aarch64 && "${QEMU_FIRMWARE:-}" == uefi ]]; then
  share="$(cd "$(dirname "$(command -v qemu-system-aarch64)")/../share/qemu" 2>/dev/null && pwd || true)"
  code="${QEMU_OVMF_CODE:-$share/edk2-aarch64-code.fd}"
  # edk2-arm-vars.fd before QEMU 11.2, the same file.
  vars="$share/edk2-aarch64-vars.fd"
  [[ -f "$vars" ]] || vars="$share/edk2-arm-vars.fd"
  vars="${QEMU_OVMF_VARS:-$vars}"
  [[ -f "$code" && -f "$vars" ]] || { echo "QEMU_FIRMWARE=uefi: no AAVMF at $code / $vars" >&2; exit 2; }
  # acpi=off: the firmware then installs the device tree for the loader.
  MACHINE=(-machine virt,gic-version=${QEMU_GIC:-$([[ "$QEMU_ACCEL" == tcg ]] && echo 2 || echo 3)},acpi=off
    -drive "if=pflash,format=raw,unit=0,readonly=on,file=$code"
    -drive "if=pflash,format=raw,unit=1,snapshot=on,file=$vars")
fi

# Fixed slots for igb: each one reserves its SR-IOV VF functions at
# devfn + 0x80, which collide when QEMU places two igbs next to each other.
# The NICs after lan0 (LAB_LAN_PORTS) take LANX_ADDR[0], [1], ..
WAN_ADDR=
LAN_ADDR=
LANX_ADDR=("" "" "")
case "${QEMU_NIC:-virtio}" in
  virtio) NIC=virtio-net-pci ;;
  igb) NIC=igb WAN_ADDR=,addr=0x4 LAN_ADDR=,addr=0x6 LANX_ADDR=(,addr=0x8 ,addr=0xa ,addr=0xc) ;;
  *) echo "QEMU_NIC must be virtio or igb" >&2; exit 2 ;;
esac
if [[ "$PVE" == 1 ]]; then
  case "$NIC" in
    # net0..net4 (PCI.pm get_pci_addr_map: 0x12..0x16); igb as passthrough
    # (hostpci0..4: ich9-pcie-port-1..5; qemu-server adds port 5 at
    # pcie.0 10.0 itself, print_pcie_root_port, when hostpci4 is used).
    virtio-net-pci)
      WAN_ADDR=,bus=pci.0,addr=0x12,id=net0 LAN_ADDR=,bus=pci.0,addr=0x13,id=net1
      LANX_ADDR=(,bus=pci.0,addr=0x14,id=net2 ,bus=pci.0,addr=0x15,id=net3 ,bus=pci.0,addr=0x16,id=net4) ;;
    igb)
      WAN_ADDR=,bus=ich9-pcie-port-1,addr=0x0 LAN_ADDR=,bus=ich9-pcie-port-2,addr=0x0
      LANX_ADDR=(,bus=ich9-pcie-port-3,addr=0x0 ,bus=ich9-pcie-port-4,addr=0x0 ,bus=ich9-pcie-port-5,addr=0x0) ;;
  esac
fi

# QEMU_NIC_SWAP: the LAN NIC takes the WAN NIC's slot and vice versa.
if [[ "${QEMU_NIC_SWAP:-0}" == 1 ]]; then t="$WAN_ADDR"; WAN_ADDR="$LAN_ADDR"; LAN_ADDR="$t"; fi

NET=(-nic none)
if [[ "${QEMU_NET:-none}" == "user" ]]; then
  NET=(
    -netdev "user,id=wan${QEMU_WAN_HOSTFWD:+,hostfwd=$QEMU_WAN_HOSTFWD}" -device "$NIC,netdev=wan,mac=${QEMU_WAN_MAC:-52:54:00:00:00:01}$WAN_ADDR"
    -netdev "user,id=lan${QEMU_LAN_USER:+,$QEMU_LAN_USER}" -device "$NIC,netdev=lan,mac=52:54:00:00:00:02$LAN_ADDR"
  )
  # The user mode network and raw frames of a script on one wire.
  if [[ -n "${QEMU_LAN_HUB:-}" ]]; then
    NET[5]="user,id=lanuser${QEMU_LAN_USER:+,$QEMU_LAN_USER}"
    NET=("${NET[@]:0:6}"
      -netdev "dgram,id=lanraw,local.type=inet,local.host=127.0.0.1,local.port=$QEMU_LAN_HUB,remote.type=inet,remote.host=127.0.0.1,remote.port=$((QEMU_LAN_HUB + 1))"
      -netdev "hubport,id=lanhub1,hubid=1,netdev=lanuser" -netdev "hubport,id=lanhub2,hubid=1,netdev=lanraw" -netdev "hubport,id=lan,hubid=1"
      "${NET[@]:6}")
  fi
fi
if [[ "${QEMU_NET:-none}" == "lab" ]]; then
  lp="${LAB_LAN_PORT:-10003}"
  wp="${LAB_WAN_PORT:-10005}"
  NET=(
    -netdev "dgram,id=wan,local.type=inet,local.host=127.0.0.1,local.port=$wp,remote.type=inet,remote.host=127.0.0.1,remote.port=$((wp + 1))"
    -device "$NIC,netdev=wan,mac=52:54:00:00:00:01$WAN_ADDR"
    -netdev "dgram,id=lan,local.type=inet,local.host=127.0.0.1,local.port=$lp,remote.type=inet,remote.host=127.0.0.1,remote.port=${LAB_LAN_PEER:-$((lp + 1))}"
    -device "$NIC,netdev=lan,mac=52:54:00:00:00:02$LAN_ADDR"
  )
fi
# The WAN link alone, as a VPS with one NIC (scripts/wan-only-test.sh).
if [[ "${QEMU_NET:-none}" == "wan" ]]; then
  wp="${LAB_WAN_PORT:-10005}"
  NET=(
    -netdev "dgram,id=wan,local.type=inet,local.host=127.0.0.1,local.port=$wp,remote.type=inet,remote.host=127.0.0.1,remote.port=$((wp + 1))"
    -device "$NIC,netdev=wan,mac=52:54:00:00:00:01$WAN_ADDR"
  )
  [[ -n "${QEMU_PCAP_DIR:-}" ]] && mkdir -p "$QEMU_PCAP_DIR" && NET+=(-object "filter-dump,id=dwan,netdev=wan,file=$QEMU_PCAP_DIR/wan.pcap")
fi
# QEMU_NIC_SWAP: the LAN pair first on the command line (automatic slots).
if [[ "${QEMU_NIC_SWAP:-0}" == 1 && "${QEMU_NET:-none}" =~ ^(user|lab)$ ]]; then
  NET=("${NET[@]:4:4}" "${NET[@]:0:4}") # -netdev X -device Y per NIC
fi
# lan1, lan2, ..: MACs 52:54:00:00:00:03, :04, .. (user mode too: dangling links, so the
# web page shows more ports; lab mode: links to the client).
if [[ "${QEMU_NET:-none}" =~ ^(user|lab)$ ]]; then
  n=0
  for lx in ${LAB_LAN_PORTS:-${LAB_LAN1_PORT:-}}; do
    [[ $n -lt ${#LANX_ADDR[@]} ]] || { echo "LAB_LAN_PORTS: at most ${#LANX_ADDR[@]} ports" >&2; exit 2; }
    if [[ "$PVE" == 1 && "$NIC" == igb && $n == 2 ]]; then
      MACHINE+=(-device "pcie-root-port,id=ich9-pcie-port-5,addr=10.0,x-speed=16,x-width=32,multifunction=on,bus=pcie.0,port=5,chassis=5")
    fi
    NET+=(
      -netdev "dgram,id=lanx$n,local.type=inet,local.host=127.0.0.1,local.port=$lx,remote.type=inet,remote.host=127.0.0.1,remote.port=$((lx + 1))"
      -device "$NIC,netdev=lanx$n,mac=52:54:00:00:00:0$((3 + n))${LANX_ADDR[$n]}"
    )
    n=$((n + 1))
  done
fi
if [[ "${QEMU_NET:-none}" == "mac" || "${QEMU_NET:-none}" == "mac-internet" ]]; then
  wp="${LAB_WAN_PORT:-10005}"
  IFS=, read -r vstart vend <<<"${MAC_LAN_RANGE:-192.168.1.2,192.168.1.9}"
  if [[ "$QEMU_NET" == "mac-internet" ]]; then
    WAN_NETDEV="vmnet-bridged,id=wan,ifname=${MAC_WAN_IF:?MAC_WAN_IF required}"
  else
    WAN_NETDEV="dgram,id=wan,local.type=inet,local.host=127.0.0.1,local.port=$wp,remote.type=inet,remote.host=127.0.0.1,remote.port=$((wp + 1))"
  fi
  NET=(
    -netdev "$WAN_NETDEV"
    -device "$NIC,netdev=wan,mac=52:54:00:00:00:01$WAN_ADDR"
    -netdev "vmnet-host,id=lan,start-address=$vstart,end-address=$vend,subnet-mask=255.255.255.0"
    -device "$NIC,netdev=lan,mac=52:54:00:00:00:02$LAN_ADDR"
  )
fi
if [[ "${QEMU_NET:-none}" =~ ^(user|lab|mac|mac-internet)$ ]]; then
  if [[ -n "${QEMU_PCAP_DIR:-}" ]]; then
    mkdir -p "$QEMU_PCAP_DIR"
    NET+=(
      -object "filter-dump,id=dwan,netdev=wan,file=$QEMU_PCAP_DIR/wan.pcap"
      -object "filter-dump,id=dlan,netdev=lan,file=$QEMU_PCAP_DIR/lan.pcap"
    )
  fi
fi

# After the NICs, so their PCI slots (and the WAN/LAN order) stay the same.
STORE=()
if [[ -n "${QEMU_STORE:-}" && "$PVE" == 1 ]]; then
  # virtio0 / sata0 (PCI.pm, DriveDevice.pm), always in the boot order.
  case "${QEMU_STORE_BUS:-virtio}" in
    virtio) STORE=(-drive "file=$QEMU_STORE,format=raw,if=none,id=drive-virtio0,cache=writethrough"
      -device "virtio-blk-pci,drive=drive-virtio0,id=virtio0,bus=pci.0,addr=0xa,bootindex=$STORE_BOOT") ;;
    ahci) STORE=(-drive "file=$QEMU_STORE,format=raw,if=none,id=drive-sata0,cache=writethrough"
      -device ahci,id=ahci0,multifunction=on,bus=pci.0,addr=0x7
      -device "ide-hd,bus=ahci0.0,drive=drive-sata0,id=sata0,bootindex=$STORE_BOOT") ;;
    # scsihw: virtio-scsi-single (read with `qm showcmd`, 2026-12-03).
    scsi) STORE=(-drive "file=$QEMU_STORE,format=raw,if=none,id=drive-scsi0,cache=writethrough"
      -device virtio-scsi-pci,id=virtioscsi0,bus=pci.3,addr=0x1
      -device "scsi-hd,bus=virtioscsi0.0,channel=0,scsi-id=0,lun=${QEMU_SCSI_LUN:-0},drive=drive-scsi0,id=scsi0,bootindex=$STORE_BOOT,write-cache=on") ;;
    *) echo "QEMU_PROXMOX=1: QEMU_STORE_BUS must be virtio, ahci or scsi" >&2; exit 2 ;;
  esac
elif [[ -n "${QEMU_STORE:-}" ]]; then
  [[ "${QEMU_DISK:-}" == store ]] && BOOTIDX=",bootindex=0"
  SFILE="${QEMU_STORE_FAULTS:+blkdebug:$QEMU_STORE_FAULTS:}$QEMU_STORE" SOPT="cache=writethrough${QEMU_STORE_READONLY:+,readonly=on}${QEMU_STORE_WRITES:+,throttling.iops-write=$QEMU_STORE_WRITES}"
  case "${QEMU_STORE_BUS:-virtio}" in
    virtio) STORE=(-drive "file=$SFILE,format=raw,if=none,id=store,$SOPT" -device "virtio-blk-pci,drive=store${BOOTIDX:-}") ;;
    sd) STORE=(-drive "file=$SFILE,format=raw,if=none,id=store,$SOPT" -device sdhci-pci,id=sdhci -device sd-card,drive=store,bus=sd-bus) ;;
    emmc) STORE=(-drive "file=$SFILE,format=raw,if=none,id=store,$SOPT" -device sdhci-pci,id=sdhci -device emmc,drive=store,bus=sd-bus) ;;
    ahci) STORE=(-drive "file=$SFILE,format=raw,if=none,id=store,$SOPT" -device ahci,id=ahci0 -device "ide-hd,drive=store,bus=ahci0.0${BOOTIDX:-}") ;;
    scsi) STORE=(-drive "file=$SFILE,format=raw,if=none,id=store,$SOPT" -device virtio-scsi-pci,id=scsihw0
      -device "scsi-hd,bus=scsihw0.0,channel=0,scsi-id=0,lun=${QEMU_SCSI_LUN:-0},drive=store${BOOTIDX:-}") ;;
    nvme) STORE=(-drive "file=$SFILE,format=raw,if=none,id=store,$SOPT"
      -device "nvme,id=nvme0,serial=leatos-nvme,drive=store${BOOTIDX:-}") ;;
    *) echo "QEMU_STORE_BUS must be virtio, sd, emmc, ahci, scsi or nvme" >&2; exit 2 ;;
  esac
fi

# Last, so the slots of the NICs and the store stay the same. A watchdog
# timeout resets the guest (QEMU's default action).
WDT=()
if [[ "${QEMU_WDT:-1}" == "1" ]]; then WDT=(-device i6300esb); fi
if [[ "${QEMU_WDT:-1}" == "1" && "$PVE" == 1 ]]; then WDT=(-device i6300esb,bus=pci.0,addr=0x4); fi
# After the watchdog, for the same reason. qemu-server's rng0 line: RNG.pm, PCI.pm.
RNG=()
if [[ "${QEMU_RNG:-0}" == "1" ]]; then
  RNG=(-object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0)
  if [[ "$PVE" == 1 ]]; then RNG[3]="virtio-rng-pci,rng=rng0,max-bytes=1024,period=1000,bus=pci.1,addr=0x1d"; fi
fi

MON=()
if [[ -n "${QEMU_MONITOR:-}" ]]; then MON=(-monitor "unix:$QEMU_MONITOR,server,nowait"); fi
# qemu-server's agent block for type=isa (after the serial ports, so COM2).
if [[ -n "${QEMU_QGA:-}" ]]; then
  [[ "$ARCH" == x86_64 ]] || { echo "QEMU_QGA is x86_64 only" >&2; exit 2; }
  MON+=(-chardev "socket,path=$QEMU_QGA,server=on,wait=off,id=qga0")
  case "${QEMU_QGA_TYPE:-isa}" in
    isa)
      # An -device isa-serial turns off QEMU's default serial port: name the
      # console explicitly (COM1, realized with the machine), as the Proxmox
      # layout does, so the agent's port is COM2.
      [[ "$PVE" == 1 ]] || MON+=(-serial mon:stdio)
      MON+=(-device isa-serial,chardev=qga0) ;;
    virtio)
      # qemu-server's block for agent: 1 (read with `qm showcmd`, 2026-12-03).
      if [[ "$PVE" == 1 ]]; then MON+=(-device virtio-serial,id=qga0,bus=pci.0,addr=0x8)
      else MON+=(-device virtio-serial-pci,id=qga0); fi
      MON+=(-device virtserialport,chardev=qga0,name=org.qemu.guest_agent.0) ;;
    *) echo "QEMU_QGA_TYPE must be isa or virtio" >&2; exit 2 ;;
  esac
fi

GDB=()
if [[ "${QEMU_GDB:-0}" == "1" ]]; then
  GDB=(-s -S)
  echo "qemu: waiting for gdb on :1234 (e.g. 'gdb $KERNEL -ex \"target remote :1234\"')" >&2
fi

# shellcheck disable=SC2206
EXTRA=(${QEMU_EXTRA:-})
APPEND="${QEMU_APPEND:-}"
case " $APPEND" in *" log="*) ;; *) APPEND="log=console${APPEND:+ $APPEND}" ;; esac
if [[ -z "${QEMU_DISK:-}${QEMU_CDROM:-}" ]]; then EXTRA+=(-append "$APPEND"); fi

# QEMU_BIN (sudo callers) names the aarch64 binary; derive the x86 one from it.
BIN="${QEMU_BIN:-$DEFAULT_BIN}"
if [[ "$ARCH" == x86_64 ]]; then BIN="${BIN%qemu-system-aarch64}"; [[ "$BIN" == */ || -z "$BIN" ]] && BIN="${BIN}qemu-system-x86_64"; fi

exec "$BIN" \
  "${MACHINE[@]}" \
  "${CPU[@]}" \
  -smp "${QEMU_SMP:-1}" \
  -m "${QEMU_MEM:-256M}" \
  -nographic \
  "${BOOT[@]}" \
  "${NET[@]}" \
  ${STORE[@]+"${STORE[@]}"} \
  ${WDT[@]+"${WDT[@]}"} \
  ${RNG[@]+"${RNG[@]}"} \
  ${MON[@]+"${MON[@]}"} \
  ${GDB[@]+"${GDB[@]}"} \
  ${EXTRA[@]+"${EXTRA[@]}"} \
  "$@"
