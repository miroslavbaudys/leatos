# leatos as a KVM / Proxmox VE guest (plan)

Status (2026-12-02): planned 2026-11-24; done in QEMU since: Proxmox's device layout (§1.1), ports
by MAC (step 6), the screen console (step 8), install from the ISO, and UEFI boot (M18,
docs/uefi-and-pie.md), entropy in a VM (step 1), the power button (step 3), the guest agent (step
4), PCI on i440fx (step 5). First real Proxmox VE host 2026-12-02 (§1.2): leatos boots as a VM
(SeaBIOS and OVMF), agent and shutdown work, smoke and lab pass under KVM; the spin window is 0
under KVM (step 2, first part). The apu4 stays the home router; a VM is a second instance or a
test bed until the steps below are done.

## 1. Where things stand

What already works for a q35 guest (QEMU supplies it all, leatos has the drivers):

- `scripts/qemu-run.sh` picks `-accel kvm -cpu host` on an x86_64 Linux host with `/dev/kvm`.
- Boot: SeaBIOS → Limine BIOS → Multiboot2, the apu4 image path (`LEATOS_BOOT=limine`); OVMF
  (`bios: ovmf`) → `leatos-efi` (`apu-image.sh --uefi`, `LEATOS_BOOT=uefi`, M18): smoke, lab,
  upgrade and install tests pass under OVMF; PVH direct boot with `-kernel`.
- Console: COM1 16550. Store: virtio-blk or SATA (AHCI). NICs: virtio-net (MSI-X), igb for
  passthrough of i210/i211/82576. Watchdog: `i6300esb`. Persistent and in-RAM upgrades over HTTP.
- PCI: every bus in the ECAM window is scanned and firmware-assigned BARs are kept, so devices
  behind Proxmox's q35 PCI bridges should be found.

Gaps found (2026-11-24, by reading the code):

| Gap | Where | Effect on Proxmox |
|---|---|---|
| PCI only over ECAM (ACPI MCFG) (fixed: step 5) | `kernel/src/pci.rs:1` | default machine `i440fx` has no MCFG: found no devices; now the legacy config ports |
| Disk: virtio-blk and SATA (AHCI, since 2026-11-28) | `kernel/src/drivers/mod.rs` `Disk` | default bus VirtIO SCSI boots (SeaBIOS) but the store is not found |
| Entropy: CCP TRNG or timing only (fixed: step 1) | `kernel/src/entropy.rs` | VM pool was timing only (DNS ports, DoT, mgmt secrets); now virtio-rng (`rng0`) and RDSEED / RDRAND |
| Spin window 4 ms on any hypervisor (fixed: step 2) | `kernel/src/config.rs` `idle_spin_window` | tuned for HVF; under KVM it cost 9 % of a host core idle for no gain (§1.2); now 0 under KVM |
| TSC calibrated against the PIT (10 ms) (fixed where CPUID states it: step 2) | `kernel/src/arch/x86_64/timer.rs` | a descheduled vCPU skews it, and with it the shaper rates (min of 3 runs mitigates); Proxmox's default CPU states no frequency: PIT, +0.01–0.05 % (§1.2) |
| Raw TSC on every core, never checked for agreement (fixed: step 2) | `kernel/src/arch/x86_64/timer.rs` (`ticks`) | on a KVM host whose vCPUs' TSCs differ (seen on a cloud VPS, 2026-11-30) cores disagree on the time: cross-core deadlines, the watchdog's 5 s check |
| ACPI power button ignored (fixed: step 3) | `kernel/src/arch/x86_64/power.rs` | "Shutdown" timed out, Proxmox killed the VM (no PPPoE PADT); now a clean shutdown |
| Ports named in PCI order, at most 4 | docs/config-v2.md (`ports`), docs/dynamic-ports.md | without `[port.<name>] mac` pins (step 6, done) adding a NIC can swap WAN and LAN, and a 5th passthrough NIC (`hostpci4`, scanned first) becomes `wan0`; a 5th NIC is logged unused |
| Secure Boot: `leatos-efi` is unsigned | `efi/`, docs/uefi-and-pie.md §6 | with pre-enrolled keys (`efidisk0 … pre-enrolled-keys=1`, which the GUI ticks by default) OVMF refuses the loader; untick "Pre-Enroll keys" (confirmed on Proxmox VE 9.3, 2026-12-02: "Access Denied") |
| Console on the screen: US layout only | `kernel/src/drivers/screen.rs`, `arch/x86_64/kbd.rs` | noVNC (`vga: std`) shows the console (182x50) and types into the CLI through the PS/2 keyboard (2026-11-28); other layouts type US keys |

### 1.1 Proxmox's device layout in QEMU (`QEMU_PROXMOX=1`, 2026-11-28)

There is no Proxmox host to test on, and Proxmox VE is x86_64 only, so on an Apple Silicon Mac it
would run fully emulated, with its guests emulated again inside it. Instead, `scripts/qemu-run.sh`
reproduces the device layout Proxmox gives a q35 VM. It is taken from qemu-server's source at
HEAD (2026-11-28): the `get_pci_addr_map` in `src/PVE/QemuServer/PCI.pm`,
`src/usr/pve-q35-4.0.cfg`, `print_drivedevice_full` in `src/PVE/QemuServer/DriveDevice.pm`, and
`config_to_command` / `Machine.pm`:

- `-nodefaults`. `pcie.0` holds the ICH9 USB controllers (1d.x, 1a.x), audio (1b.0), four
  `pcie-root-port`s `ich9-pcie-port-1..4` (1c.0–1c.3), and the DMI-to-PCI bridge `pcidmi`
  (1e.0). Behind `pcidmi` sit four `pci-bridge`s `pci.0`–`pci.3`, so **every VM device is two
  bridges down** (bus 06 in QEMU's numbering).
- On `pci.0`: balloon 0x3 (on by default in Proxmox), watchdog i6300esb 0x4, `ahci0` 0x7,
  `virtio0` 0xa, `net0`–`net2` 0x12–0x14 (`net3`, `net4` 0x15, 0x16 with `LAB_LAN_PORTS`).
  `QEMU_NIC=igb` puts the NICs on the root ports, as passthrough with `pcie=1` does (a 5th on
  `ich9-pcie-port-5` at `pcie.0` 10.0, which qemu-server adds for `hostpci4`).
- The CD is `ide2`, which on q35 is `ide-cd,bus=ide.1,unit=0` on the built-in controller. Disks
  are `virtio0` (`virtio-blk-pci,...,id=virtio0,bus=pci.0,addr=0xa`) or `sata0`
  (`ide-hd,bus=ahci0.0`). Boot is by `bootindex` (CD 100, disk 101) with `-boot strict=on`.
- `ICH9-LPC.disable_s3=1` / `disable_s4=1`, as Proxmox sets for machines ≥ 9.2.
- **Not reproduced:** Proxmox's own QEMU build (the `q35+pveN` machine types, its patches),
  KVM, the `-global` lines from `Cfg2Cmd.pm` and the exact boot-order code (both unread),
  Proxmox's OVMF build and its `efidisk0` (enrolled keys, Secure Boot). OVMF itself is covered
  since M18 (Homebrew QEMU's `edk2-x86_64-code.fd`, no Secure Boot).

Results with it (2026-11-28, TCG):

- The kernel finds everything behind the bridges: virtio-net at 06:12.0 / 06:13.0 on MSI-X,
  the store on `virtio0` (06:0a.0), the watchdog, and a DHCP lease. igb on the root ports
  (01:00.0, 02:00.0) works too.
- `QEMU_PROXMOX=1 scripts/install-test.sh` passes for `virtio0` and `sata0` (06:07.0/0): the
  ISO on `ide2`, installed, the disk boots by `bootindex`.
- `QEMU_PROXMOX=1 LEATOS_ARCH=x86_64 scripts/lab-test.sh` passes.
- With OVMF (2026-11-30, M18): `QEMU_PROXMOX=1 LEATOS_BOOT=uefi scripts/smoke-test.sh` passes
  (the NIC behind the bridges, the store on `sata0`), and the GOP framebuffer carries the
  screen console.

### 1.2 First real Proxmox run (2026-12-02)

Host: Proxmox VE 9.3.1 (kernel 7.0.14-30-pve, QEMU 11.1), Intel N100 (4 cores, no SMT, VT-x,
VT-d), 16 GB, two Realtek RTL8111 (no leatos driver: virtio only, no passthrough). Test
bridges without ports: `vmbr8` (test ISP), `vmbr9` (test LAN). Build 2224d43.

- **VM per §3** (q35, SeaBIOS, `virtio0` from an `apu-image.sh --uefi` image via `qm
  importdisk`, 3 cores pinned, `net0` on `vmbr8`, `net1` on `vmbr9`): boots on the first try.
  Devices two bridges down as §1.1 predicted (virtio-net 06:12.0 / 06:13.0 on MSI-X, the store
  on 06:0a.0, i6300esb 06:04.0, `rng0` 07:1d.0); `net0` = `wan0`, `net1` = `lan0`; 3 cores,
  datapath split download 0 / upload 1 / services 2; heap, ECN, relro self-tests ok.
- **Agent** (`agent: 1,type=isa`): `qm agent <vmid> ping` answers, `get-osinfo` gives the
  build. **Shutdown:** `qm shutdown` stops it cleanly in 1.2 s (SeaBIOS and OVMF).
- **OVMF:** Proxmox's default `efidisk0` (`pre-enrolled-keys=1`, `ms-cert=2023k`) has Secure
  Boot on: OVMF refuses `leatos-efi` ("Access Denied -- rejected probably by Secure Boot").
  With `pre-enrolled-keys=0` it boots (PIE offset +0x1700000); OVMF puts the 64-bit BARs at
  ~448 GiB (0x70_xxxx_xxxx), which leatos maps and uses.
- **Tests on the host** (repo copy, Rust installed; `LEATOS_ARCH=x86_64 QEMU_ACCEL=kvm`; the
  Alpine lab VMs are aarch64, so they run under TCG): `smoke-test.sh` passes every case;
  `lab-test.sh` passes with `QEMU_SMP=1` and `=3` (63 checks; 3 cores: download on core 0,
  upload on core 1, device interrupts [11367, 11858, 0]). Three script assumptions held only
  on macOS and were fixed (2253f7d): GNU `mktemp`, GNU `date`, the agent client closing its
  socket before QEMU had read `guest-shutdown`. Needs `netcat-openbsd` (`nc -U`).
- **Spin window** (step 2): a VM per `idle_spin_us=` value; test ISP and client as network
  namespaces on `vmbr8` / `vmbr9`, iperf3 pinned to host core 0; host CPU of the VM's QEMU
  process in % of one core (total; vCPUs 0 / 1 / 2), ping RTT through the router (avg):

  | Window | Idle | 100 Mbit/s UDP down | TCP down, max | TCP up, max | Ping avg loaded down / up |
  |---|---|---|---|---|---|
  | 4000 µs | 9 % (0 / 0 / 8) | 119 % | 142 % | 147 % | 0.96 / 1.06 ms |
  | 1000 µs | 2 % (0 / 0 / 1) | 114 % | 136 % | 137 % | 0.85 / 0.83 ms |
  | 0 | 0 % | 113 % | 136 % | 140 % | 0.72 / 0.84 ms |

  Every loaded phase carried its load (100 Mbit/s UDP; 194–241 Mbit/s TCP). KVM wakes a
  halted vCPU fast enough: 0 costs no latency and saves the idle spin, so 0 is now the default
  under KVM. The TCP ceiling is the load generator (both iperf3 ends on host core 0, the
  router's vCPUs at ~50 %), not a forwarding capacity.
- **TSC across cores** (the boot-time counter check, docs/smp.md): the host itself has an
  invariant TSC (`constant_tsc`, `nonstop_tsc`, `tsc_known_freq`, 806.4 MHz; Linux's
  clocksource `tsc`). In the guest every core agrees with core 0 within the round trip: a VM
  with 3 pinned vCPUs and one with 4 unpinned vCPUs, 3 boots each, bounds about −99..+95 ns;
  the smoke boot case with `QEMU_SMP=4` under KVM likewise; the control
  (`counter_skew_ns=1000000`) is reported as +999.9 µs AHEAD.
- **TSC frequency** (step 2): Proxmox's `-cpu host,+kvm_pv_eoi,+kvm_pv_unhalt` states it in no
  CPUID leaf, so the PIT measures it: 806.58–806.81 MHz over 4 boots against the host's 806.400
  (+0.02–0.05 %). With `args: -cpu host,+invtsc,…` the guest reads 806400000 Hz from CPUID
  0x40000010 (PIT beside it +0.04 %). The host's own Linux reads 806.400 MHz (`tsc_known_freq`).

## 2. Performance and latency rules for any VM

- **KVM only.** TCG is for tests (docs/qemu.md: "functional, not performance").
- **Always shape below the line rate.** virtio-net's ring empties into the host at once; the
  queue then builds in the host (tap `txqueuelen` 1000, bridge, physical NIC qdisc), which
  leatos cannot see. Shaping keeps those queues empty (docs/bufferbloat-cake.md §3.1).
- **Pin the vCPUs** (Proxmox `affinity:`), ≥ 3 cores to keep the M11 split (download, upload,
  services) on their own host cores; nothing else on them.
- **Passthrough beats virtio** for latency and keeps raw WAN frames off the host, but only for a
  NIC leatos has a driver for.
- **WAN bridge without a host IP**; Proxmox management on the LAN bridge with a static address.
- Proof is `scripts/bufferbloat.sh` on the real line in the VM, compared with the apu4 (A+ at
  90/18), with its validity checks.

## 3. Proxmox VM configuration (until the steps below land)

`/etc/pve/qemu-server/<vmid>.conf`:

```
machine: q35
bios: seabios
cpu: host
sockets: 1
cores: 4
numa: 0
memory: 1024
balloon: 0
affinity: 2-5
virtio0: local-lvm:vm-<vmid>-disk-0
boot: order=virtio0
net0: virtio=<mac>,bridge=vmbr1,firewall=0
net1: virtio=<mac>,bridge=vmbr0,firewall=0
serial0: socket
vga: serial0
watchdog: model=i6300esb,action=reset
rng0: source=/dev/urandom
agent: 1,type=isa
tablet: 0
onboot: 1
startup: order=1,down=10
```

- `q35` (ECAM) or the default `i440fx` (no ECAM: the legacy config ports, step 5), SeaBIOS or
  OVMF, VirtIO Block (the store), virtio NICs with
  the Proxmox firewall off (it adds a bridge + veth pair per NIC: more queues, host conntrack).
- UEFI instead: `bios: ovmf` with `efidisk0: local-lvm:1,efitype=4m,pre-enrolled-keys=0`
  ("Pre-Enroll keys" unticked: `leatos-efi` is unsigned, Secure Boot would refuse it), and an
  image or ISO built with `--uefi` (it boots on both firmwares).
- `net0` is `wan0` if PCI order follows the config: check the MACs in the boot log, or pin
  the ports by MAC (`[port.<name>] mac`, step 6).
- Image: `scripts/apu-image.sh --config … --cmdline "mgmt_pass=…"`, then
  `qm importdisk <vmid> leatos-apu4.img local-lvm` and `qm set <vmid> --virtio0 …`.
- Console: `qm terminal <vmid>` (or xterm.js in the GUI). With `vga: std` instead of
  `vga: serial0`, noVNC shows the same console (boot log, CLI) and its keyboard types into the
  CLI (US layout); both work at once with `serial0` kept.
- PPPoE on VLAN 848: tagged in leatos through a non-VLAN-aware bridge, or `tag=848` on `net0`.
- Passthrough instead of `net0`: `hostpci0: 0000:xx:00.0,pcie=1` (IOMMU on, i210/i211 only).
- Live migration (virtio only): use a common CPU type instead of `host`.
- Checked on the first real host (§1.2): OVMF places 64-bit BARs above 4 GiB (~448 GiB) and
  leatos uses them; port order follows `net0`, `net1`; Proxmox's OVMF default turns Secure Boot
  on (untick "Pre-Enroll keys").

## 4. Steps

### Tier 1: needed for production use

1. ✅ in QEMU (2026-11-30) **Entropy** (small). `drivers/virtio_rng.rs` on virtio-drivers'
   `VirtQueue` (its `VirtIORng` only offers a read that spins until the host answers, and
   Proxmox limits `rng0` to 1 KiB/s by default: `max-bytes=1024,period=1000`): one
   driver-owned request in flight, collected at use time, never waited for; health-checked,
   one input among several. RDSEED, else RDRAND (`arch::cpu::hw_random`) when the CPU is not
   AMD family 15h/16h: 8 words at boot, 2 per use, 0 / all ones / repeats switch it off.
   `QEMU_RNG=1` attaches the device (with `QEMU_PROXMOX=1` at qemu-server's `pci.1` 0x1d, with
   its limit). Smoke case `rng`: found behind the bridges (07:1d.0), the entropy self-test sees
   fills arrive at use time with no use slower than 10 ms (2 ms under TCG with the limit, after
   the boot had used up the second's 1 KiB); controls `SMOKE_RNG=0`, `QEMU_EXTRA="-cpu
   max,-rdrand,-rdseed"`. In a VM set `rng0: source=/dev/urandom` (§3).
2. **KVM timer defaults** (small + a measurement). Spin window ✅ (2026-12-02): KVM detected
   by the CPUID hypervisor leaf `KVMKVMKVM` at 0x40000000 or 0x40000100 (with Hyper-V
   enlightenments) (`arch::x86_64::cpu::kvm`, `BootInfo::kvm`, boot line `virtual machine
   (KVM)`), window 0 under KVM: measured on Proxmox (§1.2), no latency cost, 9 % of a host core
   saved idle; `idle_spin_us=` still overrides. aarch64 cannot tell KVM from HVF through
   `virt`'s DTB and keeps 4 ms.
   **TSC agreement across cores** ✅ (2026-12-02): leatos reads the raw TSC on every core, and a
   KVM guest is not guaranteed synchronized TSCs: an x86_64 cloud VPS (AMD EPYC, KVM, Ubuntu
   22.04, 2026-11-30) logs `tsc: Marking TSC unstable due to TSCs unsynchronized` and runs on
   kvm-clock. So at bring-up core 0 now bounds each core's counter offset by ping-pong
   (docs/smp.md, boot line `counter sync`, logged and warned, not acted on); on the Proxmox host
   all cores agree within about ±90 ns (§1.2). If a real host shows skew, the fix is kvmclock
   (pvclock, MSR 0x4b564d01) as the clock, or a per-core offset. Invariant TSC (CPUID 0x80000007
   EDX bit 8) reaches the guest only when the VM's CPU model exposes it (QEMU `-cpu
   host,+invtsc`; which Proxmox setting does is to check), so it is a hint, not a guarantee.
   **TSC frequency from CPUID** ✅ (2026-12-02): the hypervisor timing leaf 0x40000010 (EAX =
   kHz), else leaf 0x15 (crystal × ratio), 100 MHz–10 GHz believed; else the PIT, which is
   measured anyway: boot line `timer : 806400000 Hz (CPUID 0x40000010; PIT 806.72 MHz, +0.04
   %)`, flagged `DIFFERS` beyond 2 %. No boot argument can choose: the clock starts before the
   command line is known. QEMU states the leaf only with invariant TSC, which Proxmox's `cpu:`
   flags refuse; `args: -cpu host,+invtsc,+kvm_pv_eoi,+kvm_pv_unhalt` gives it (QEMU takes the
   last `-cpu`; invtsc blocks live migration). Without it the PIT stays, +0.01–0.05 % off on
   the N100 (4 boots), varying per boot. Not done: kvmclock's frequency (pvclock
   `tsc_to_system_mul`, MSR 0x4b564d01), which KVM offers without invtsc.
3. ✅ in QEMU (2026-11-30) **Orderly shutdown on the ACPI power button** (small–medium). The
   fixed ACPI event (FADT PM1 event block, flag `PWR_BUTTON` clear), no AML: `PWRBTN_EN` set at
   `svc` start, `PWRBTN_STS` polled by `svc` at most every 250 ms (no SCI routed). Answered: QEMU
   (`acpi_pm1_evt_power_down`, PIIX4 and ICH9) latches the bit whenever the enable bit is set,
   with `SCI_EN` clear (SeaBIOS leaves it clear, OVMF sets it), so `ACPI_ENABLE` is never written
   to `SMI_CMD`. A press → `mgmt::Action::PowerOff`: leases saved, PPPoE PADT, NICs reset,
   watchdog stopped, ACPI S5. `power_button=0` leaves it alone. Tests: smoke `power-button`
   (`system_powerdown` over `QEMU_MONITOR`; SeaBIOS, OVMF, Limine, the Proxmox layout),
   `pppoe-test.sh` step 5 on x86_64 (PADT, the ISP's hangup, S5, QEMU exits); controls
   `power_button=0`. Not on the apu4 (it has no ACPI power button; the arming is harmless there
   but unchecked). aarch64 (QEMU `virt`: PL061 GPIO line 3) not handled.

### Tier 2: Proxmox defaults and GUI integration

4. ✅ in QEMU (2026-11-30) **QEMU guest agent** (medium). Proxmox `agent: 1,type=isa` (schema:
   `virtio` (default) or `isa`) adds `-chardev socket,…,id=qga0 -device isa-serial,chardev=qga0`
   after the serial ports (qemu-server, read 2026-11-30; the socket path not read), so with
   `serial0` the agent is COM2 (0x2f8, ISA IRQ 3 via the MADT, `arch::serial2`), as QEMU showed
   with that order. `crates/proto-qga` (sans-IO, `serde_json`, fuzz target `qga`): JSON objects
   back to back, 0xFF resets the parser, `guest-sync-delimited` answers with a leading 0xFF.
   Commands: `guest-sync(-delimited)`, `guest-ping` (Proxmox's "agent running" check, 3 s
   timeout), `guest-info`, `guest-get-osinfo`, `guest-get-host-name` (`router.<domain>`),
   `guest-get-time`, `guest-get-timezone` (UTC), `guest-network-get-interfaces` (per port: name,
   MAC, counters, the addresses of its links; `wg0` while active), `guest-shutdown` (no answer;
   step 3's clean path, `reboot` mode reboots), `guest-fsfreeze-status` / `-freeze` / `-thaw`
   (Proxmox calls them around every backup: "thawed", 0 filesystems). Refused ("disabled"):
   `guest-exec*`, `guest-file-*`, `guest-ssh-*`, `guest-set-user-password`, `guest-set-time`
   (SNTP owns the clock); anything else `CommandNotFound`. `net::qga` in `svc` (VMs only,
   `qga=0` off). Lab: `QEMU_QGA=<socket>`, smoke case `qga` with `scripts/qga-client.py`
   (q35, the Proxmox layout, `pc`, OVMF); control `qga=0`. Not done: the default
   `type=virtio` (virtio-serial with a named port: a driver of its own), commands Proxmox's
   GUI may call beyond these (`guest-get-fsinfo`, `-users`, ...: `CommandNotFound`).
5. ✅ in QEMU (2026-11-30) **PCI without MCFG** (small–medium): config mechanism #1 (ports
   0xCF8/0xCFC) as `arch::pci::PortCam` behind `virtio-drivers`' `ConfigurationAccess`, one lock
   per address/data pair; `pci::Cfg` (ECAM or ports) and `pci::ConfigDword` (drivers' narrow
   config registers: the i6300esb lock, the temperature sensor). Used when ACPI has no MCFG
   and the address register reads back (`PcieInfo::ports`, buses 0–255). `QEMU_MACHINE=pc`:
   the smoke suite (also 4 cores), lab and store-test (virtio, AHCI) pass; control
   `pci_ports=0` (no devices: boot fails). The Proxmox i440fx device layout itself is not
   reproduced (`QEMU_PROXMOX=1` is q35).
6. ✅ in QEMU (2026-11-28) **Ports by MAC** (medium): `[port.<name>] mac = "bc:24:11:…"`
   (config-v2), validated (unicast, each once), applied at boot as a trial; pinned NICs get
   their names, the rest PCI order (`config::assign_ports`); a pinned MAC no NIC has is logged
   and its name goes by PCI order. Done: `LAB_PORT_PINS=1` with `LAB_NIC_SWAP=1` passes the whole
   lab on aarch64 virtio and x86_64 igb; control `LAB_NIC_SWAP=1` alone fails (wan0 = the LAN
   NIC). Web: a "Pinned to MAC" column on the Network cards card. Planned as: optional mapping,
   validated; PCI order stays the default. Helps bare metal too. Lab: NIC order swapped in
   QEMU, mapping holds; negative control: without it the ports swap. Seen in the lab
   (2026-11-28, docs/dynamic-ports.md): with igb passthrough, `hostpci4` and up sit on root
   ports qemu-server adds at `pcie.0` 10.x, which a PCI scan reaches before `hostpci0`–`3` at
   1c.x, so a 5th passthrough NIC becomes `wan0` and the others shift. `net0`–`net4` (virtio,
   0x12–0x16 on `pci.0`) keep their order.
7. **VM image and docs** (small): install from the ISO (docs/install.md, M16 step 2, done in
   QEMU: `apu-image.sh --iso`, CD + `virtio0` or `sata0`, no host shell; `--iso --uefi` boots
   on OVMF too, M18), or `apu-image.sh --target vm`, raw or qcow2 with a VM command line;
   optional `scripts/proxmox-create.sh` that only prints the `qm` commands. This file becomes
   the setup guide, including the Secure Boot setting (`pre-enrolled-keys=0`). Signing
   `leatos-efi` (shim or own keys) only if a real need shows up.

### Tier 3: comfort and performance

8. **Screen console** for noVNC: VGA text mode at 0xB8000 under SeaBIOS (`vga: std`,
   output-only log mirror, small) ✅ in QEMU (2026-11-28): `drivers::screen` +
   `crates/text-screen`. The Multiboot2 header asks for a framebuffer (optional, 32 bpp, the
   display's preferred mode: 1280x800 in QEMU), drawn with 7x16 Noto Sans Mono glyphs =
   182x50 characters (under OVMF: the GOP framebuffer, M18); VGA text 80x25 when the loader
   left text mode (PVH). On only with a PCI display controller (class 03), `screen=0` off;
   kexec passes the framebuffer on.
   `QEMU_EXTRA="-device VGA,bus=pcie.0,addr=0x1 -display cocoa"` with `QEMU_PROXMOX=1` and a
   disk image shows it. Cost under TCG: ~120 ms of boot, ~11 ms per scrolled line (a redraw of
   the changed cells); KVM writes video memory at memory speed. Input: the PS/2 keyboard
   (i8042, ISA IRQ 1 via the MADT, `arch::kbd` + `crates/ps2-kbd`, scan code set 1, US layout)
   types into the CLI like the serial port; `kbd=0` off. No USB keyboard or `VirtIOInput`
   (Proxmox's keyboard is PS/2).
9. **virtio-scsi** (medium, own driver: INQUIRY, READ CAPACITY(16), READ/WRITE(16), SYNCHRONIZE
   CACHE): only if "use VirtIO Block" proves not enough.
10. **`VIRTIO_F_EVENT_IDX`** on virtio-net (small): fewer kicks and interrupts; measure CPU per
    Mbit/s under KVM before and after. No multiqueue (one queue pair per NIC, docs/smp.md).
11. **NIC drivers for passthrough** (large): i350 (igb family: check how far IDs and small
    register differences go), i225/i226 (igc, common in Proxmox mini PCs). Useful on bare
    metal too.

### Order

1, 3, 4, 5, 6 (done in QEMU), 2 → 7 and a first real Proxmox run (`bufferbloat.sh`, boot log
checks) → tier 3 as needed. Each step runs what CLAUDE.md's table asks for, plus smoke and lab
with `QEMU_ACCEL=kvm` (also `LEATOS_BOOT=limine`, `QEMU_SMP=4`, `QEMU_NIC=igb`) on an x86_64
Linux host.

## 5. Open questions

- Answered 2026-12-02 (§1.2): a Proxmox host exists (N100, KVM); Proxmox's default OVMF VM
  has Secure Boot on, so the guide says `pre-enrolled-keys=0`.
- NIC passthrough: this host's NICs are Realtek RTL8111 (no driver); VT-d is present but
  passthrough is untested until a host with an i210/i211/82576 (or step 11's drivers).
- TSC agreement on this host: checked at boot only (§1.2); whether it holds over days (vCPUs
  moving between host cores, host suspend) is unchecked: the boot check could become periodic.
- Is leatos on Proxmox ever the main router? The router's uptime becomes the host's (Proxmox
  updates, reboots); until then the apu4 stays it.
