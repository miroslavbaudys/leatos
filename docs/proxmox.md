# LeatOS as a KVM / Proxmox VE guest (plan)

Status (2026-12-04): **done** (roadmap M13 closed 2026-12-04; step 10's `EVENT_IDX` and step 11
are Later). Planned 2026-11-24; done in QEMU since: Proxmox's device layout (§1.1), ports
by MAC (step 6), the screen console (step 8), install from the ISO, and UEFI boot (M18,
docs/uefi-and-pie.md), entropy in a VM (step 1), the power button (step 3), the guest agent (step
4), PCI on i440fx (step 5). First real Proxmox VE host 2026-12-02 (§1.2): LeatOS boots as a VM
(SeaBIOS and OVMF), agent and shutdown work, smoke and lab pass under KVM; the spin window is 0
under KVM, the cores' counters agree, the TSC frequency comes from CPUID when stated (step 2);
the setup guide (§3, step 7) was followed there end to end. 2026-12-03 (§1.3): virtio-net
forwards ~2.3 Gbit/s under KVM (was ~0.2, step 10), and bufferbloat was checked without moving
the WAN cable, on an emulated bloated line and on the real ISP behind the apu4. The apu4 stays
the home router; a VM is a second instance or a test bed.

## 1. Where things stand

What already works for a q35 guest (QEMU supplies it all, LeatOS has the drivers):

- `scripts/qemu-run.sh` picks `-accel kvm -cpu host` on an x86_64 Linux host with `/dev/kvm`.
- Boot: SeaBIOS → Limine BIOS → Multiboot2, the apu4 image path (`LEATOS_BOOT=limine`); OVMF
  (`bios: ovmf`) → `leatos-efi` (`build-image.sh --uefi`, `LEATOS_BOOT=uefi`, M18): smoke, lab,
  upgrade and install tests pass under OVMF; PVH direct boot with `-kernel`.
- Console: COM1 16550. Store: virtio-blk or SATA (AHCI). NICs: virtio-net (MSI-X), igb for
  passthrough of i210/i211/82576. Watchdog: `i6300esb`. Persistent and in-RAM upgrades over HTTP.
- PCI: every bus in the ECAM window is scanned and firmware-assigned BARs are kept, so devices
  behind Proxmox's q35 PCI bridges should be found.

Gaps found (2026-11-24, by reading the code):

| Gap | Where | Effect on Proxmox |
|---|---|---|
| PCI only over ECAM (ACPI MCFG) (fixed: step 5) | `kernel/src/pci.rs:1` | default machine `i440fx` has no MCFG: found no devices; now the legacy config ports |
| Disk: virtio-blk and SATA (AHCI, since 2026-11-28) (fixed: step 9) | `kernel/src/drivers/mod.rs` `Disk` | default bus VirtIO SCSI booted (SeaBIOS) but the store was not found; now `drivers/virtio_scsi.rs` (the LSI controller `qm create` picks without `--scsihw` is not supported) |
| Entropy: CCP TRNG or timing only (fixed: step 1) | `kernel/src/entropy.rs` | VM pool was timing only (DNS ports, DoT, mgmt secrets); now virtio-rng (`rng0`) and RDSEED / RDRAND |
| Spin window 4 ms on any hypervisor (fixed: step 2) | `kernel/src/config.rs` `idle_spin_window` | tuned for HVF; under KVM it cost 9 % of a host core idle for no gain (§1.2); now 0 under KVM |
| TSC calibrated against the PIT (10 ms) (fixed under KVM: step 2) | `kernel/src/arch/x86_64/timer.rs` | a descheduled vCPU skews it, and with it the shaper rates (since 2026-12-03 each window is bracketed at both edges, the tightest of 5 is used); Proxmox's default CPU states it in no CPUID leaf, but kvmclock does (since 2026-12-03, §1.2) |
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
VT-d), 16 GB, two Realtek RTL8111 (no LeatOS driver: virtio only, no passthrough). Test
bridges without ports: `vmbr8` (test ISP), `vmbr9` (test LAN). Build 2224d43.

- **VM per §3** (q35, SeaBIOS, `virtio0` from an `build-image.sh --uefi` image via `qm
  importdisk`, 3 cores pinned, `net0` on `vmbr8`, `net1` on `vmbr9`): boots on the first try.
  Devices two bridges down as §1.1 predicted (virtio-net 06:12.0 / 06:13.0 on MSI-X, the store
  on 06:0a.0, i6300esb 06:04.0, `rng0` 07:1d.0); `net0` = `wan0`, `net1` = `lan0`; 3 cores,
  datapath split download 0 / upload 1 / services 2; heap, ECN, relro self-tests ok.
- **Agent** (`agent: 1,type=isa`; the default virtio type since 2026-12-03, step 4): `qm agent
  <vmid> ping` answers, `get-osinfo` gives the build. **Shutdown:** `qm shutdown` stops it
  cleanly in 1.2 s (SeaBIOS and OVMF).
- **OVMF:** Proxmox's default `efidisk0` (`pre-enrolled-keys=1`, `ms-cert=2023k`) has Secure
  Boot on: OVMF refuses `leatos-efi` ("Access Denied -- rejected probably by Secure Boot").
  With `pre-enrolled-keys=0` it boots (PIE offset +0x1700000); OVMF puts the 64-bit BARs at
  ~448 GiB (0x70_xxxx_xxxx), which LeatOS maps and uses.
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
  under KVM. The TCP ceiling of ~220 Mbit/s was not the load generator, as first written here,
  but LeatOS's virtio-net driver (§1.3).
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
  2026-12-03: the PIT windows are now bracketed at both edges (the old "shortest of 3" picked
  windows whose start was read late; under TCG with 4 cores that made the clock run up to
  0.17 % fast and failed the lab's NTP-server check): PIT 806.51–806.54 MHz over 3 boots
  (+0.014–0.017 %).
  2026-12-03 later: kvmclock's frequency (step 2) gives the exact 806400000 Hz with
  Proxmox's default CPU (VM 941, `cpu: host`, no `args`, 3 boots; PIT beside it −0.01..+0.02
  %), and every kernel after an in-RAM upgrade (kexec) reads it again (`upgrade-test.sh`,
  `QEMU_ACCEL=kvm QEMU_SMP=4`). With `+invtsc` CPUID 0x40000010 still comes first (VM 940).
  Control: `args: -cpu host,-kvmclock,…` falls back to the PIT (806430320 Hz).

### 1.3 Throughput and bufferbloat on the host (2026-12-03)

Moving the WAN cable to the host was not an option, so: test VMs and network namespaces on the
isolated bridges, plus one LeatOS VM behind the apu4. `scripts/proxmox-bench.sh` (run on the
host) repeats the first two: `forward` (throughput) and `bloat` (the emulated line and its
negative control).

- **virtio-net throughput.** Router VM with 3 pinned vCPUs; `net0` on `vmbr8` to a test ISP
  namespace (iperf3 server), `net1` on `vmbr9` to a client namespace; 4 TCP streams, UDP with
  1400 B datagrams; the router answered after every run:

  | Kernel | TCP down / up | UDP delivered of 2 Gbit/s offered |
  |---|---|---|
  | 59ee440 | 197 / 197 | 69 / 56 |
  | doorbells per batch | 637 / 637 | 808 / 784 |
  | + ring interrupts off instead of MSI-X masking | 1083 / 1090 | 1514 / 1492 |
  | + TX limit 32 frames (now) | 2362 / 2347 | 1994 / 2000 |

  Debian 13 forwarding in the same VM layout delivered all of 900 Mbit/s UDP while LeatOS
  delivered 63, so the host was never the limit. `perf kvm stat` showed why: every kick ran
  virtio-drivers' `notify`, which writes `queue_select` and reads `queue_notify_off` (two
  exits to QEMU's userspace, 7–10 µs each, ~60k/s per NIC), and every poll masked and unmasked
  the MSI-X vector (MSI-X table writes, ~20 µs each, also in QEMU's userspace). Fixed in
  `drivers/virtio_net.rs` (step 10). With 8 frames in flight, KVM's completion latency still
  capped ~1.1 Gbit/s; the ring empties into host memory, so 32 frames add no queue there.
- **Bufferbloat on an emulated line** (`vmbloat.sh`): the test ISP behind `tbf` with a 200 ms
  FIFO (a bloated modem), the VM shaped at 90 % of the line or unshaped (the negative
  control), 3 runs each, ping every 0.1 s, the line's queue sampled every 0.2 s:

  | Line | Shaped: added p90 down / up | Shaped: throughput | Unshaped: added p50 down / up |
  |---|---|---|---|
  | 100/20 Mbit/s | ≤ 0.3 / ≤ 0.3 ms | 85.6 / 17.1 Mbit/s | +42 / +172–177 ms |
  | 900/900 Mbit/s | ≤ 0.3 / ≤ 0.1 ms | 812 / 812 Mbit/s | +4.3 / +64–100 ms |

  Shaped, the line's queue averaged ≤ 3 kB (the VM's CAKE held it); unshaped it filled
  (download bounded by TCP's window at ~0.6 MB, upload 12 MB). The 900/900 line was out of
  reach before step 10.
- **The real ISP** (double NAT): the LeatOS VM's WAN on `vmbr0` behind the apu4, its LAN on
  `vmbr9` (10.77.0.1/24), shaped 80/15 below the apu4's 98/18; a Debian 13 VM on `vmbr9` ran
  `scripts/bufferbloat.sh` (made Linux-ready for this). 3 runs: A+ / A+, added ≤ 0.3 ms, 72 /
  14.5 Mbit/s. The apu4's and the VM's shaper counters per run proved where the queue was:
  in the VM's CAKE (average 13 ms down, 2.6 ms up) while the apu4's stayed idle. Unshaped,
  the queue moved to the apu4's CAKE (still A+, as the apu4 shapes too). Kernel 59ee440.
- With step 10, `LEATOS_ARCH=x86_64 QEMU_ACCEL=kvm QEMU_SMP=4` smoke and lab pass on the host.

### 1.4 NVMe disks (2026-12-04, M20)

Proxmox VE 9.3 offers no NVMe in its GUI or `qm set`; QEMU's `-device nvme` goes in through
`args` (§3.6). Build 5729cb8, all under KVM on the host:

- **Tests on the host** (`LEATOS_ARCH=x86_64 QEMU_ACCEL=kvm QEMU_STORE_BUS=nvme`): store-test
  (also `nvme.mdts=1`, `QEMU_SMP=4`; the QMP critical-warning check included), persist-, lease-,
  cli-test, smoke `power-disk` and `power-disk-nvme`: all pass.
- **VMs** with the NVMe disk only through `args` (`bootindex=50`: Proxmox numbers its own boot
  devices from 100, `net0` included when the VM has no Proxmox disk, and two equal indexes stop
  QEMU):
  - SeaBIOS → Limine from NVMe (VM 980, q35) and OVMF → `leatos-efi` from NVMe (VM 981,
    `Boot0002 "UEFI QEMU NVMe Ctrl …"`): the driver takes over the controller the firmware used;
    health passed, the store on the NVMe disk at `00:01.0`; `qm agent ping` answers; `qm
    shutdown` takes 1.2 s and logs `store disk : cache flushed, shutdown notification` before S5.
  - The installer ISO onto an empty 1 GiB NVMe disk (VM 982, unattended `install_target=00:01.0`;
    VM 983 as `proxmox-create.sh --nvme --iso … --invtsc` prints it): listed, 80 MiB written and
    verified, reset, the NVMe disk boots the router (the CD stays an unused ATAPI device).
  - `--machine pc` (i440fx, VM 984, `--nvme --image`): the disk at `00:02.0` instead (an
    unattended install must name that address), boots, shuts down the same way.

## 2. Performance and latency rules for any VM

- **KVM only.** TCG is for tests (docs/qemu.md: "functional, not performance").
- **Always shape below the line rate.** virtio-net's ring empties into the host at once; the
  queue then builds in the host (tap `txqueuelen` 1000, bridge, physical NIC qdisc), which
  LeatOS cannot see. Shaping keeps those queues empty (docs/bufferbloat-cake.md §3.1).
- **Pin the vCPUs** (Proxmox `affinity:`), ≥ 3 cores to keep the M11 split (download, upload,
  services) on their own host cores; nothing else on them.
- **Passthrough beats virtio** for latency and keeps raw WAN frames off the host, but only for a
  NIC LeatOS has a driver for.
- **WAN bridge without a host IP**; Proxmox management on the LAN bridge with a static address.
- Proof is `scripts/bufferbloat.sh` on the real line in the VM, compared with the apu4 (A+ at
  90/18), with its validity checks.

## 3. Setup guide

Checked end to end on Proxmox VE 9.3 (2026-12-02, step 7): the ISO on q35 + OVMF and on
i440fx + SeaBIOS, the disk image on q35 + SeaBIOS; each VM booted from its disk, took a DHCP
lease on its WAN, routed a LAN client to the WAN through NAT, answered the guest agent and
stopped on `qm shutdown` in 1.2 s.

### 3.1 Before: bridges

- **WAN:** a bridge on the NIC that goes to the modem / ONT, **without a host address** (the
  host must not answer on the internet side), e.g. `vmbr1` in `/etc/network/interfaces`:

  ```
  auto vmbr1
  iface vmbr1 inet manual
          bridge-ports nic1
          bridge-stp off
          bridge-fd 0
  ```

  PPPoE on a VLAN: `--wan-tag 848` (`tag=848` on `net0`), or tag inside LeatOS
  (`wan.vlan`) on an untagged bridge.
- **LAN:** a bridge to the LAN switch, usually the host's own `vmbr0`. Give the host a static
  address there (outside LeatOS's DHCP pool), so it does not depend on the router it runs.
- Up to three LAN bridges (`lan0`–`lan2`); LeatOS uses at most 4 ports.
- **None** with `--wan-only`: a WireGuard gateway with one NIC, as on a VPS
  (docs/wireguard.md §12). Seed its `[wireguard]` section with `--config`.

### 3.2 Get LeatOS

- **Installer ISO** (from the GUI, no host shell needed):
  `scripts/build-image.sh --iso --uefi --out leatos-install.iso`, uploaded to the host's ISO
  storage (GUI: *local → ISO Images → Upload*, or copy it to `/var/lib/vz/template/iso/`).
  `--config FILE` seeds a config; `--uefi` makes it boot on SeaBIOS and OVMF.
- **Or a disk image** for `qm`: `scripts/build-image.sh --uefi --out leatos.img`, copied to the
  host.

### 3.3 Create the VM

`scripts/proxmox-create.sh` prints the `qm` commands (it runs nothing; review, then run them on
the host, or pipe them: `… | ssh root@pve bash`):

```
scripts/proxmox-create.sh --vmid 120 --iso local:iso/leatos-install.iso --wan vmbr1 \
  --lan vmbr0 [--uefi] [--machine pc] [--affinity 1-3] [--invtsc] [--screen]
scripts/proxmox-create.sh --vmid 120 --image /root/leatos.img --wan vmbr1 --lan vmbr0
```

What it sets, and the same in the GUI:

| Setting | Value | Why |
|---|---|---|
| OS | Other | |
| Machine | `q35`; `--machine pc` = i440fx (Proxmox's default) | q35 only needed for NIC passthrough (`pcie=1`); both tested |
| BIOS | SeaBIOS, or OVMF with an EFI disk, **"Pre-Enroll keys" unticked** | `leatos-efi` is unsigned: with the default keys Secure Boot refuses it ("Access Denied") |
| Disk | VirtIO Block, 1 GiB for the ISO path | the store lives on it (virtio-blk; SATA and VirtIO SCSI (single) also work, not the LSI controllers) |
| CPU | type `host`, 3 cores (1 socket) | download, upload, services each on a core |
| Memory | 1024 MiB, ballooning off | |
| Network | VirtIO, WAN bridge first (`net0` = `wan0`), then the LAN bridges; **Firewall unticked** | the Proxmox firewall adds a bridge + veth pair per NIC: more queues, host conntrack |
| Serial port | `serial0: socket`; Display: *Serial terminal 0* (`vga: serial0`), or default VGA for noVNC (`--screen`, the console on screen, US keyboard) | the console and its CLI |
| QEMU Guest Agent | on (`agent: 1`, the default VirtIO type; ISA works too) | IP addresses in the GUI, clean shutdown, fs-freeze around backups |
| VirtIO RNG | `rng0: source=/dev/urandom` | entropy |
| Watchdog | `watchdog: model=i6300esb,action=reset` (CLI only) | a hung VM resets |
| Boot order | the disk, then the CD (set **after** the disk exists: given in the same `qm set`, Proxmox replaced it with `net0;ide2`) | an empty disk is skipped, so the installer starts; afterwards the disk boots |
| Start at boot | on, order 1, shutdown timeout 30 s | LeatOS stops in ~1 s (ACPI button or agent) |
| Optional | `affinity: 1-3` (pin the vCPUs, §2); `args: -cpu host,+invtsc,+kvm_pv_eoi,+kvm_pv_unhalt` (invariant TSC; not needed for the exact TSC frequency since kvmclock gives it; blocks live migration; Proxmox's `cpu: flags=` refuses `invtsc`) | |

### 3.4 Install and first steps

1. Start the VM and open its console (*Console* → xterm.js, or `qm terminal <vmid>`). The
   installer lists the disks (`00:0a.0  virtio-blk 1024 MiB` on i440fx, `06:0a.0` on q35):
   type that PCI address. It writes, verifies, resets; the disk boots. Eject the CD
   (`qm set <vmid> --ide2 none,media=cdrom`).
2. The first password, on the console (the serial port is physical access, no login):
   `config set mgmt.password = "…"` (≥ 8 characters), then `config save`. Without one the
   web interface shows everything but changes nothing.
3. Pin the ports to their MACs (*Hardware* lists them), so a NIC added later cannot swap
   WAN and LAN: `config set port.wan0.mac = "bc:24:11:…"`, the same for `lan0`, `config save`
   (it reboots). The boot log's `net wan0 : virtio-net … mac …` lines show the result.
4. The web interface: `http://192.168.1.1` (the default LAN) from the LAN bridge; the rest
   of the configuration there (docs/config-v2.md), shaping included (§2: always shape below
   the line rate in a VM).
5. Checks: *Summary* shows the agent's IP addresses; *Shutdown* stops it cleanly (PPPoE
   PADT, leases saved).

Upgrades as on the apu4: `scripts/upload.sh --host <LAN address> [--persist]`, from a
machine on the LAN. Checked on the host (2026-12-02, the VM from the image, its store on
`virtio0`): in RAM (`in-RAM upgrade`); `--persist` (trial slot A seq 1, confirmed after 30 s
stable), then still the stored kernel after `qm stop` / `qm start` and after `qm reboot`; an
unconfirmed trial (`--no-confirm`) rolled back by itself 127 s after it booted (window 120 s);
`--revert` went back at once.

### 3.5 Reference: the VM's config

`/etc/pve/qemu-server/<vmid>.conf` as `proxmox-create.sh --uefi --affinity 1-3` makes it (MACs
and disk names vary):

```
affinity: 1-3
agent: 1
balloon: 0
bios: ovmf
boot: order=virtio0;ide2
cores: 3
cpu: host
efidisk0: local-lvm:vm-120-disk-0,efitype=4m,pre-enrolled-keys=0,size=4M
ide2: none,media=cdrom
machine: q35
memory: 1024
net0: virtio=BC:24:11:…,bridge=vmbr1,firewall=0
net1: virtio=BC:24:11:…,bridge=vmbr0,firewall=0
numa: 0
onboot: 1
ostype: other
rng0: source=/dev/urandom
serial0: socket
sockets: 1
startup: order=1,down=30
tablet: 0
vga: serial0
virtio0: local-lvm:vm-120-disk-1,size=1G
watchdog: model=i6300esb,action=reset
```

- Passthrough instead of `net0`: `hostpci0: 0000:xx:00.0,pcie=1` (q35, IOMMU on, i210/i211
  only: LeatOS's NIC drivers are virtio-net and igb).
- Live migration (virtio only): a common CPU type instead of `host`, no `invtsc`.
- Checked on the first real host (§1.2): OVMF places 64-bit BARs above 4 GiB (~448 GiB) and
  LeatOS uses them; port order follows `net0`, `net1`.

### 3.6 An NVMe disk

The GUI has no NVMe controller. `proxmox-create.sh --nvme` prints the commands: a raw file
`/var/lib/vz/images/<vmid>/nvme.raw` (the image copied there, or an empty one of `--disk-gib`
for the installer) and

```
args: -drive file=/var/lib/vz/images/120/nvme.raw,if=none,id=drive-nvme0,format=raw,cache=none,
  aio=io_uring -device nvme,drive=drive-nvme0,id=nvme0,serial=leatos-120,bootindex=50
```

(one line in the config). `bootindex=50` puts it before Proxmox's own boot devices (100 and up;
an empty disk is skipped, so the installer CD starts). Proxmox does not manage the file: it is in
no backup, `qm destroy` leaves it, and `qm move-disk` / migration do not know it. Use it to try
LeatOS on NVMe or to mirror a box that has only NVMe; for a production VM a VirtIO Block disk is
the managed choice. The NVMe disk's PCI address is `00:01.0` on q35 and `00:02.0` on i440fx
(`install_target=`). Checked on the host: §1.4.

## 4. Steps

### Tier 1: needed for production use

1. ✅ in QEMU (2026-11-30) **Entropy** (small). `drivers/virtio_rng.rs` on virtio-drivers'
   `VirtQueue` (its `VirtIORng` only offers a read that spins until the host answers, and
   Proxmox limits `rng0` to 1 KiB/s by default: `max-bytes=1024,period=1000`): one
   driver-owned request in flight, collected at use time, never waited for; health-checked,
   one input among several. RDSEED, else RDRAND (`arch::cpu::hw_random`) when the CPU is not
   AMD family 15h/16h: 8 words at boot, 2 per use, 0 / all ones / repeats switch it off, and
   so do 1000 empty reads in a row (fewer are normal: all of a host's VMs share RDSEED).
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
   **TSC agreement across cores** ✅ (2026-12-02): LeatOS reads the raw TSC on every core, and a
   KVM guest is not guaranteed synchronized TSCs: an x86_64 cloud VPS (AMD EPYC, KVM, Ubuntu
   22.04, 2026-11-30) logs `tsc: Marking TSC unstable due to TSCs unsynchronized` and runs on
   kvm-clock. So at bring-up core 0 now bounds each core's counter offset by ping-pong
   (docs/smp.md, boot line `counter sync`, logged and warned, not acted on); on the Proxmox host
   all cores agree within about ±90 ns (§1.2). Since 2026-12-04 core 0 repeats the check hourly
   at run time (`smp::recheck_counters`: a short answer task on each other core, the same
   ping-pong, about 0.1 ms of spinning on both; `counter_check_s=`, 0 = boot only), logged
   when its verdict changes; the boot selftest runs it once (`counter sync : recheck: …`, the
   smoke boot case's requirement with `QEMU_SMP` > 1; control `counter_skew_ns=`). If a real
   host shows skew, the fix is kvmclock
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
   the N100 (4 boots), varying per boot; +0.014–0.017 % with bracketed PIT windows (§1.2).
   **kvmclock's frequency** ✅ (2026-12-03): after the CPUID leaves, under KVM with
   `KVM_FEATURE_CLOCKSOURCE2` (CPUID 0x40000001 EAX bit 3, at the KVM leaves' base 0x40000000
   or 0x40000100), the boot core points MSR 0x4b564d01 at a static `pvclock_vcpu_time_info`,
   reads `tsc_to_system_mul` and `tsc_shift` under the version check, and switches it off at
   once: left on, KVM would keep writing into memory that belongs to the next kernel after a
   kexec upgrade. Hz = 10⁹ × 2³² / mul, shifted back (Linux's `pvclock_tsc_khz`), rounded to
   kHz (KVM's source). QEMU offers kvmclock under KVM by default, without invtsc, so
   Proxmox's default CPU gets the exact frequency (boot line `(kvmclock; PIT …)`, §1.2) and
   the `args:` line is no longer needed for it. kvmclock as the clock itself (pvclock read per
   `ticks()`) is not used: it costs the hot path and only helps if the cores' TSCs disagreed.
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
   (q35, the Proxmox layout, `pc`, OVMF); control `qga=0`. Not done: commands Proxmox's GUI
   may call beyond these (`guest-get-fsinfo`, `-users`, ...: `CommandNotFound`).
   **The default `type=virtio`** ✅ (2026-12-03): qemu-server adds `-device
   virtio-serial,id=qga0,bus=pci.0,addr=0x8 -device
   virtserialport,chardev=qga0,name=org.qemu.guest_agent.0` (`qm showcmd`). virtio-drivers
   0.13's console offers port 0 only, so `drivers/virtio_serial.rs` speaks the multiport
   control protocol (virtio 1.x §5.3.6): `DEVICE_READY`, `PORT_READY` for each announced port,
   `PORT_OPEN` for the one named `org.qemu.guest_agent.0` (QEMU passes the host's bytes only to
   a port the guest opened; it is port 1, the lowest free id). Queues for ports 1–3; MSI-X on
   every queue (`net::qga::MSI_INDEX`, after the NICs' vectors) to `svc`'s core, else polled.
   `net::qga::probe` runs after the NICs; the virtio channel wins over COM2. Reset before a
   kexec, reboot or power-off (`net::qga::stop`, with `entropy::stop_virtio`: the virtio-rng
   request in flight had the same gap): buffers the host still owns must not land in the next
   kernel. Smoke case `qga-virtio` (`QEMU_QGA_TYPE=virtio`; q35, the Proxmox layout, `pc`,
   OVMF; control `qga=0`). On the Proxmox host (VM 941, `agent: 1`): `qm guest cmd` ping,
   get-osinfo, get-host-name, network-get-interfaces, fsfreeze-status answer; `vzdump
   --mode snapshot` issues fs-freeze / fs-thaw and finishes; `qm shutdown` stops it in 1.2 s;
   `upgrade-test.sh` under KVM with the virtio agent: each kexec'd kernel finds it again.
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
7. ✅ (2026-12-02) **VM image and docs** (small): §3 is the setup guide (bridges, ISO or
   image, every VM setting with its reason, install, first password, port pins, checks).
   `scripts/proxmox-create.sh` prints the `qm` commands (ISO or image, `--uefi`, `--machine
   pc`, `--affinity`, `--invtsc`, `--screen`, `--wan-tag`). The existing `build-image.sh` image
   and ISO serve VMs as they are (`--uefi` boots both firmwares), so no `--target vm`. Followed
   on the real host: ISO on q35 + OVMF and i440fx + SeaBIOS, image on q35 + SeaBIOS: lease,
   NAT, agent, shutdown; password and port pins set on the console, login checked (200, wrong
   password 401). Found: given with the disk in one `qm set`, Proxmox replaced the boot order
   (`net0;ide2`), so the installer ran again: the script sets it separately. Signing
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
9. ✅ (2026-12-03) **virtio-scsi** (medium, own driver, `drivers/virtio_scsi.rs`): Proxmox's web
   interface makes new VMs with `scsihw: virtio-scsi-single` and the disk on `scsi0`, so a
   default VM's store was not found. qemu-server (read with `qm showcmd`): every disk at
   `scsi-id=0`, `scsiN` at `lun=N`, either all on one `virtio-scsi-pci` (`scsihw0`, `pci.0`
   0x5) or each on its own controller (`virtioscsiN`, `pci.3`); without `--scsihw`, `qm create`
   picks `lsi` (LSI 53C895A, not supported). The driver asks targets 0–7 for their LUNs
   (REPORT LUNS), keeps direct-access LUNs with 512-byte blocks (INQUIRY, TEST UNIT READY, READ
   CAPACITY(16), MODE SENSE(6) for write protection) as disks `<address>/<lun>`, and reads /
   writes with READ/WRITE(16), flushes with SYNCHRONIZE CACHE(10); UNIT ATTENTION is retried.
   One request in flight per controller, its disks share it. Tests: `QEMU_STORE_BUS=scsi`
   (`QEMU_SCSI_LUN=N`) store- (aarch64 + x86_64, also LUN 3 without a LUN 0), lease-, cli-,
   persist-, install-test (also `QEMU_PROXMOX=1`: virtio-scsi-single at `pci.3`, and
   `LEATOS_BOOT=uefi`). On the Proxmox host: VM 991 (virtio-scsi-single, the image on `scsi0`)
   boots from it and uses its store (`01:01.0/0`); VM 992 (`virtio-scsi-pci`, an empty
   `scsi0`, the image on `scsi1`): LUN 0 listed without a store, the store used on LUN 1, a
   `config save` there still read back after `qm stop` / `qm start`.
10. ✅ (2026-12-03) **virtio-net under KVM** (§1.3): doorbells at addresses looked up once and
    rung once per batch (a `Transport` wrapper whose `notify` only records the queue), ring
    interrupts switched off with the ring's flag instead of masking the MSI-X vector (the
    driver is self-masking with MSI-X), no ISR read with MSI-X, TX limit 32 frames.
    `VIRTIO_F_EVENT_IDX` is deliberately not negotiated: with it virtio-drivers 0.13 cannot
    switch a ring's interrupts off. **`VIRTIO_F_EVENT_IDX`: Later** (decided 2026-12-04, read in
    virtio-drivers 0.13 `queue.rs`): with it `set_dev_notify` does nothing, `pop_used` re-arms
    `used_event` for the very next completion, and `should_notify` compares `avail_event` without
    the wrap-around rule (`vring_need_event`), so it needs an own virtqueue (unsafe ring code)
    first. The gain is small now: kicks are already one per batch and interrupts go off through
    the ring flag; 2.3 Gbit/s is beyond any line a VM router here shapes. Measure CPU per
    Mbit/s under KVM before and after if it is done. No multiqueue (one queue pair per NIC,
    docs/smp.md).
11. **NIC drivers for passthrough** (large, **Later**: needs hardware with those NICs): i350
    (igb family: check how far IDs and small register differences go), i225/i226 (igc, common
    in Proxmox mini PCs). Useful on bare metal too.

### Order

1, 3, 4, 5, 6 (done in QEMU), 2 → 7 and a first real Proxmox run (`bufferbloat.sh`, boot log
checks) → tier 3 as needed. Each step runs what CLAUDE.md's table asks for, plus smoke and lab
with `QEMU_ACCEL=kvm` (also `LEATOS_BOOT=limine`, `QEMU_SMP=4`, `QEMU_NIC=igb`) on an x86_64
Linux host.

## 5. Open questions

- Answered 2026-12-02 (§1.2): a Proxmox host exists (N100, KVM); Proxmox's default OVMF VM
  has Secure Boot on, so the guide says `pre-enrolled-keys=0`.
- NIC passthrough: this host's NICs are Realtek RTL8111 (no driver); VT-d is present but
  passthrough is untested until a host with an i210/i211/82576 (or step 11's drivers). A driver
  for the RTL8111H, tested by passing this host's free port through: docs/realtek-nic.md (M29).
- TSC agreement on this host: checked at boot (§1.2) and, since 2026-12-04, hourly at run time
  (step 2), logged on a change; a VM left running on the host for days would answer whether it
  holds (vCPUs moving between host cores, host suspend): not run yet.
- Is LeatOS on Proxmox ever the main router? The router's uptime becomes the host's (Proxmox
  updates, reboots); until then the apu4 stays it.
