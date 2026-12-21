#!/usr/bin/env bash
# Print the `qm` commands that create a leatos VM on a Proxmox VE host
# (docs/proxmox.md §3). Prints only: review them, then run them on the host
# (or pipe them: `scripts/proxmox-create.sh ... | ssh root@pve bash`).
#
#   scripts/proxmox-create.sh --vmid 120 --iso local:iso/leatos-install.iso
#   scripts/proxmox-create.sh --vmid 120 --image /root/leatos-apu4.img --uefi
#
# Options (defaults in brackets):
#   --vmid N              VM ID (required)
#   --name NAME           [leatos]
#   --iso STORAGE:iso/F   install from the installer ISO (build-image.sh --iso [--uefi]),
#                         attached as the CD behind an empty disk: the firmware boots
#                         the installer while the disk is empty, the disk afterwards
#   --image PATH          or import a disk image (build-image.sh [--uefi]) already on the host
#   --storage NAME        disk storage [local-lvm]
#   --disk-gib N          disk size with --iso [1]
#   --wan BRIDGE          wan0's bridge, no host IP on it [vmbr1]
#   --wan-tag N           VLAN tag on the WAN NIC (e.g. 848 for PPPoE on a VLAN)
#   --lan BRIDGE          a LAN port's bridge; repeat for lan1, lan2 [vmbr0]
#   --wan-only            no LAN port: a WireGuard gateway, as on a VPS
#   --uefi                OVMF with Secure Boot off (pre-enrolled-keys=0: leatos-efi is
#                         unsigned); needs an image or ISO built with --uefi
#   --machine q35|pc      q35 [q35]; pc = Proxmox's default i440fx (virtio only: NIC
#                         passthrough with pcie=1 needs q35)
#   --cores N             [3]: download, upload, services on their own core
#   --memory MIB          [1024]
#   --affinity LIST       pin the vCPUs to host cores (e.g. 1-3; docs/proxmox.md §2)
#   --invtsc              invariant TSC (via `args`; blocks live migration); the exact
#                         TSC frequency comes from kvmclock without it
#   --screen              also a VGA screen (noVNC shows the console, its keyboard types
#                         into the CLI); the serial console stays
#   --nvme                the disk as an NVMe SSD (M20): Proxmox offers none, so a raw file
#                         /var/lib/vz/images/VMID/nvme.raw attached through `args`
#                         (bootindex 50, before Proxmox's 100+); not managed by Proxmox: no
#                         backups, `qm destroy` leaves it (docs/proxmox.md §3.6)
set -euo pipefail

usage() { sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

VMID="" NAME=leatos ISO="" IMAGE="" STORAGE=local-lvm DISK_GIB=1 WAN=vmbr1 WAN_TAG=""
LANS=() WAN_ONLY=0 UEFI=0 MACHINE=q35 CORES=3 MEMORY=1024 AFFINITY="" INVTSC=0 SCREEN=0 NVME=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --vmid) VMID="$2"; shift ;;
    --name) NAME="$2"; shift ;;
    --iso) ISO="$2"; shift ;;
    --image) IMAGE="$2"; shift ;;
    --storage) STORAGE="$2"; shift ;;
    --disk-gib) DISK_GIB="$2"; shift ;;
    --wan) WAN="$2"; shift ;;
    --wan-tag) WAN_TAG="$2"; shift ;;
    --lan) LANS+=("$2"); shift ;;
    --wan-only) WAN_ONLY=1 ;;
    --uefi) UEFI=1 ;;
    --machine) MACHINE="$2"; shift ;;
    --cores) CORES="$2"; shift ;;
    --memory) MEMORY="$2"; shift ;;
    --affinity) AFFINITY="$2"; shift ;;
    --invtsc) INVTSC=1 ;;
    --screen) SCREEN=1 ;;
    --nvme) NVME=1 ;;
    -h|--help) usage ;;
    *) echo "unknown option: $1" >&2; usage 1 >&2 ;;
  esac
  shift
done

die() { echo "proxmox-create: $*" >&2; exit 1; }
num() { [[ "$2" =~ ^[0-9]+$ ]] || die "$1 must be a number, not '$2'"; }
num --vmid "$VMID"; num --disk-gib "$DISK_GIB"; num --cores "$CORES"; num --memory "$MEMORY"
[[ -z "$WAN_TAG" ]] || num --wan-tag "$WAN_TAG"
[[ -n "$ISO" || -n "$IMAGE" ]] || die "give --iso or --image"
[[ -z "$ISO" || -z "$IMAGE" ]] || die "give --iso or --image, not both"
[[ "$MACHINE" == q35 || "$MACHINE" == pc ]] || die "--machine is q35 or pc"
[[ "$NAME" =~ ^[A-Za-z0-9.-]+$ ]] || die "--name: letters, digits, '.', '-' only"
[[ "$WAN_ONLY" == 0 || ${#LANS[@]} -eq 0 ]] || die "--wan-only or --lan, not both"
[[ "$WAN_ONLY" == 1 || ${#LANS[@]} -gt 0 ]] || LANS=(vmbr0)
[[ ${#LANS[@]} -le 3 ]] || die "at most 3 --lan (lan0-lan2; leatos uses up to 4 ports)"
[[ "$CORES" -ge 1 ]] || die "--cores must be at least 1"

# The VM: Proxmox's firewall off on the NICs (it adds a bridge and veth pair
# per NIC: more queues, host conntrack), no balloon, the store on VirtIO
# Block, the serial console, the i6300esb watchdog, the entropy device and
# the guest agent (Proxmox's default virtio type; type=isa, COM2, works too).
args=(--name "$NAME" --ostype other --cpu host --sockets 1 --cores "$CORES" --numa 0
  --memory "$MEMORY" --balloon 0 --serial0 socket --watchdog model=i6300esb,action=reset
  --rng0 source=/dev/urandom --agent 1 --tablet 0 --onboot 1
  --startup order=1,down=30)
[[ "$MACHINE" == q35 ]] && args+=(--machine q35)
if [[ "$UEFI" == 1 ]]; then
  args+=(--bios ovmf --efidisk0 "$STORAGE:1,efitype=4m,pre-enrolled-keys=0")
else
  args+=(--bios seabios)
fi
if [[ "$SCREEN" == 1 ]]; then args+=(--vga std); else args+=(--vga serial0); fi
args+=(--net0 "virtio,bridge=$WAN,firewall=0${WAN_TAG:+,tag=$WAN_TAG}")
i=1
for b in ${LANS[@]+"${LANS[@]}"}; do args+=(--net$i "virtio,bridge=$b,firewall=0"); i=$((i + 1)); done
[[ -n "$AFFINITY" ]] && args+=(--affinity "$AFFINITY")
QARGS=""
[[ "$INVTSC" == 1 ]] && QARGS="-cpu host,+invtsc,+kvm_pv_eoi,+kvm_pv_unhalt"
NVME_FILE="/var/lib/vz/images/$VMID/nvme.raw"
if [[ "$NVME" == 1 ]]; then
  QARGS="${QARGS:+$QARGS }-drive file=$NVME_FILE,if=none,id=drive-nvme0,format=raw,cache=none,aio=io_uring"
  QARGS+=" -device nvme,drive=drive-nvme0,id=nvme0,serial=leatos-$VMID,bootindex=50"
fi
[[ -n "$QARGS" ]] && args+=(--args "$QARGS")

q() { # print one shell word, quoted only when needed
  if [[ "$1" =~ ^[A-Za-z0-9_.,:=/+@%-]+$ ]]; then printf '%s' "$1"; else printf "'%s'" "${1//\'/\'\\\'\'}"; fi
}
line() { # print a command, continued over lines of at most ~90 columns,
  # never between an option and its value
  local w out="" len=0
  while [[ $# -gt 0 ]]; do
    w="$(q "$1")"; shift
    if [[ "$w" == --* && $# -gt 0 && "$1" != --* ]]; then w="$w $(q "$1")"; shift; fi
    if [[ $len -eq 0 ]]; then
      out="$w"; len=${#w}
    elif [[ $((len + 1 + ${#w})) -gt 88 ]]; then
      out+=" \\"$'\n'"  $w"; len=$((2 + ${#w}))
    else
      out+=" $w"; len=$((len + 1 + ${#w}))
    fi
  done
  printf '%s\n' "$out"
}

echo "# leatos VM $VMID ($NAME): run on the Proxmox host (docs/proxmox.md §3)"
echo "set -e"
if [[ "$NVME" == 1 ]]; then
  line mkdir -p "/var/lib/vz/images/$VMID"
  if [[ -n "$IMAGE" ]]; then line cp "$IMAGE" "$NVME_FILE"; else line truncate -s "${DISK_GIB}G" "$NVME_FILE"; fi
fi
line qm create "$VMID" "${args[@]}"
# The boot order in a call of its own, once the disk exists: given with the
# disk, Proxmox VE 9.3 replaced it (i440fx: `order=net0;ide2`, the disk never
# tried, so the installer ran again after installing).
if [[ "$NVME" == 1 ]]; then
  # The NVMe disk comes first by its bootindex: an empty one is skipped.
  [[ -n "$ISO" ]] && line qm set "$VMID" --ide2 "$ISO,media=cdrom" && line qm set "$VMID" --boot order=ide2
elif [[ -n "$IMAGE" ]]; then
  line qm set "$VMID" --virtio0 "$STORAGE:0,import-from=$IMAGE"
  line qm set "$VMID" --boot order=virtio0
else
  # The empty disk first: the firmware skips it and starts the installer;
  # once installed, the disk boots and the CD is never reached.
  line qm set "$VMID" --virtio0 "$STORAGE:$DISK_GIB" --ide2 "$ISO,media=cdrom"
  line qm set "$VMID" --boot "order=virtio0;ide2"
fi
line qm start "$VMID"
echo "# Console: qm terminal $VMID (Ctrl-O leaves)."
if [[ -n "$ISO" ]]; then
  echo "# The installer lists the disks: type the $([[ "$NVME" == 1 ]] && echo NVMe || echo virtio-blk) disk's PCI address. It installs and"
  echo "# resets; the disk then boots. Eject the CD: qm set $VMID --ide2 none,media=cdrom"
fi
