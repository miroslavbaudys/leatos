# CLAUDE.md

leatos is a SOHO router OS in Rust: a **bare-metal unikernel** for aarch64 (QEMU `virt`, HVF on
Apple Silicon) and x86_64 (QEMU q35 via PVH, TCG; target hardware: PC Engines apu4, M10).
Formerly **rrouter** (renamed 2026-11-19). The old name stays where changing it would break
something deployed: the store magics `RRSTORE1`/`RREC` (crates/config-store), `/boot/rrouter` on
apu4 SD cards flashed before the rename (new images use `/boot/leatos`) and the `mac-lab.sh`
resolver marker (old one still recognised).
Goals: PPPoE, DHCP (v4 server/client, DHCPv6-PD, RA), a DNS forwarder, NAT, a firewall, IPv4 +
IPv6, and **bufferbloat mitigation with CAKE**, which is a core design driver
(`docs/bufferbloat-cake.md`).

## Where things are

Details live next to the code: `kernel/CLAUDE.md`, `kernel/src/net/CLAUDE.md`, `crates/CLAUDE.md`.
Keep them current when you change what they describe; keep this file to the map and the rules.

- `kernel/` (`leatos-kernel`, binary `leatos`): `src/main.rs` = boot order (`kmain`);
  `src/arch/{aarch64,x86_64}/` = **all** CPU-specific code (API in `arch/mod.rs`); `src/platform/` =
  DTB / PVH / Multiboot2 / ACPI discovery into `BootInfo`; `src/mm/` (stacks, heap = `talc`, page
  tables, DMA); `src/smp.rs`, `irq.rs`, `timer.rs` (tickless), `executor.rs` (priority async, pinned
  tasks); `src/drivers/` (virtio-net, igb, rtl8168 (Realtek RTL8111H),
  genet (the Pi's own port), bcm2711_pcie (the CM4's PCIe slot), virtio-blk, virtio-scsi,
  sdhci, ahci, nvme, watchdogs, CCP TRNG, the Pi's I2C (RTC), RNG and firmware mailbox,
  virtio-rng, virtio-serial, CPU temperature (apu4, the Pi), the console on the screen);
  `src/config.rs` (boot-time `Config`), `store.rs`,
  `upgrade.rs`, `install.rs`, `cli.rs`, `datapart.rs` (the data partition's users),
  `rtc.rs` (the RTC: CMOS or the CM4's PCF85063A), `i2c.rs` (the CM4's I2C bus), `fan.rs` (its fan),
  `console.rs`, `fatal.rs`, `watchdog.rs`, `entropy.rs`, `wallclock.rs`, `critical.rs` (the
  `critical-section` lock), `disk_health.rs` (SMART, NVMe health, docs/disk-health.md).
- `kernel/src/net/`: the datapath tasks `dp_down`/`dp_up` (`stack.rs`, `datapath.rs`), the services
  task `svc` (`svc.rs`: WAN, LAN services, mgmt; the router's own UDP / ICMP in `local.rs`, its
  TCP = `crates/proto-tcp` per link), `shared.rs` = the only coupling between them, `mgmt.rs` +
  `mgmt.html` = web interface and API on :80. No host stack (smoltcp is gone, docs/own-tcp.md).
- Ports: `wan0` + routed LAN ports `lan0`–`lan2` (NICs in PCI order, at most
  `config::MAX_PORTS` = 4, docs/dynamic-ports.md), no bridge; networks (VLANs) are link slots on a
  port.
- `crates/`: sans-IO protocol and policy crates: `fwd` (forwarder, conntrack/NAT, firewall, routes,
  fragments), `qdisc` (CoDel, fq_codel, CAKE),
  `proto-{dhcp,dns,dot,pppoe,sntp,mdns,http,tcp,wg,qga}`, `backup` (full backup file,
  docs/backup.md), `auth`, `cli`, `text-screen` (the console
  on a screen), `ps2-kbd` (its keyboard), `devtree` (the aarch64 device tree reader), `config` (`config.toml` schema v2, docs/config-v2.md),
  `config-store` (power-fail-safe store), `boot-image`, `install-image` (installer image format,
  docs/install.md), `disk-health` + `ata` (disk health, docs/disk-health.md), `nvme` (M20: NVMe
  commands, queues, Identify, health logs), `pcf85063` (the CM4 IO board's RTC),
  `emc2301` (its fan controller),
  `bcm2711-pcie` (the CM4's PCIe host controller, docs/raspberry-pi.md step 5), `rtl8168`
  (RTL8111H registers and descriptors, docs/realtek-nic.md), `connection-quality`
  (connection problems and their cause, docs/connection-quality.md), `traffic` (traffic per
  device, docs/traffic.md).
- `fuzz/`: cargo-fuzz targets (own workspace, nightly; fuzz/README.md): `fwd`, `pppoe`, `dns`,
  `dhcp6`, `sntp`, `http`, `dhcp`, `dhcp_client`, `mdns`, `qdisc`, `ack_filter`, `boot_image`,
  `install_image`, `cli`, `config` (seeds in `fuzz/seeds/config`), `store`, `data`, `dns_tcp`,
  `auth`, `dot`, `tcp`, `text_screen`, `ps2_kbd`, `wg`, `qga`, `ata`, `nvme`, `blocklist`,
  `http_client`, `json_patch` (seeds in `fuzz/seeds/json_patch`), `dtb`, `rtc`, `fan`, `rtl8168`,
  `traffic`, `backup` (seeds in `fuzz/seeds/backup`);
  shared builders in `fuzz/src/lib.rs`.
- `efi/`: `leatos-efi`, the UEFI loader for x86_64 and aarch64 (docs/uefi-and-pie.md §3): reads
  `\boot\leatos` + `\boot\cmdline`, places the kernel (`boot_image::efi`), exits boot services,
  enters it (x86_64 through `kexec.S`, aarch64 MMU off with x0 = DTB). Not a default member:
  `cargo kbuild-efi[-a64]`, `cargo kclippy-efi[-a64]`.
- `web/`: the web interface's sources (docs/web-ui.md §3): `src/index.html` (the shell),
  `style.css`, `main.ts` + TypeScript modules (`api`, `nav`, `status`, `config`, `types/` =
  `/api/status` and config types, `lib/`, `components/`, `pages/`), bundled by esbuild
  (`build.mjs`, Node >= 18, `npm ci` once) into `kernel/src/net/mgmt.html`, which stays committed
  so the kernel builds without Node. Edit `web/src`, never `mgmt.html`; then `cd web && npm run
  build` and `npm run check` (tsc + `test/`, node --test). A status or config field renamed in
  the router: rename it in `web/src/types`. Modules change each other's variables only through
  setters; start-up code goes in `main.ts`. Cards in Preact + signals (`.tsx`, docs/web-ui.md
  §3): lists in `components/edittable` (`List`, read back from rows, not the DOM). Outside the
  Cargo workspace.
- `tools/leatstore`: host tool for store images: `create`, `format` (random store ID), `show`, `id`,
  `put` (refuses a clear `mgmt.password`), `get`, `corrupt`, `hash <password>`, `wg-key`,
  `set-password <img> <file>`, `install-image <raw> <out>`,
  `backup <img> <out>` / `restore <img> <file>`
  (docs/backup.md); data partition: `create --data-mib M`, `data format`, `data show`.
- `lab/client/`, `lab/isp/`: overlays for the Alpine lab VMs (`/init`, configs, web/CGI);
  `lab/cache/` (gitignored) holds downloads and results.
- `scripts/`: `qemu-run.sh` (cargo runner), tests (docs/lab-tests.md), apu4 image + upload, Mac
  network helpers, `doc-check.sh`, `unsafe-report.sh`; `scripts/lab/`: fetch (`fetch-alpine.sh`),
  initrd build, `common.sh`.
- `docs/`: design and reference. Start with architecture.md and roadmap.md;
  **boot-arguments.md** (every kernel option), **lab-tests.md** (every test and its negative
  controls), safety-and-portability, smp, config-and-storage, config-v2, upgrades, ipv6,
  security-audit, lan-neighbors (done: one neighbor table, the datapath does ARP / ND),
  local-stack (done in QEMU: smoltcp for TCP only), own-tcp (done in QEMU: smoltcp removed),
  proxmox (leatos as a KVM / Proxmox guest), install (ISO / USB installer, AHCI),
  uefi-and-pie (position-independent kernel, own UEFI stub, groundwork for aarch64 boards),
  raspberry-pi (M27: the Pi 4 / CM4; runs on the board, also with a PCIe card),
  dns-upstreams (which upstream DNS server is asked: failover, speed),
  disk-health (SMART for ATA, NVMe health and NVMe storage), redirect-improvement
  (stage 0 done, rest planned: iptables-style redirects to the router, IPv6 redirects),
  realtek-nic (M29: RTL8111H driver, tested on the chip, also in the CM4),
  web-ui (the web interface from sources in `web/`, built into `mgmt.html`),
  connection-quality (whose fault a slow or lost connection was, by pings),
  traffic (per device, from conntrack; done in QEMU),
  msi-x-arm (M30: MSI-X on aarch64, its receivers, no INTx),
  …

## Rules

- **Never set `build.target` in `.cargo/config.toml`.** Use the `k*` aliases.
- aarch64 is built with `-strict-align` (unaligned loads; docs/boot-and-memory.md): Device memory
  only through `mmio::Region`, never a slice or `memcpy`. No `target-cpu=cortex-a72`. A
  later Rust will refuse the flag: then pin the last good version in `rust-toolchain.toml`.
- **Arch boundary:** outside `kernel/src/arch/`, nothing may use `asm!`, `core::arch` or arch
  crates (`aarch64-cpu`). Neutral code calls only the `arch::` API. Keep `cargo kcheck-x86`
  passing.
- **Unsafe policy** (docs/safety-and-portability.md):
  - `unsafe` is denied crate-wide. A module may opt in only via `#[allow(unsafe_code)] // reason` on
    its `mod` line.
  - Prefer building a safe abstraction (`mmio::Region`, slot ownership, `PciRoot`) over spreading
    `unsafe`.
  - Every block needs `// SAFETY:` (denied otherwise), with one unsafe op per block.
  - `crates/*` are `#![forbid(unsafe_code)]`.
- `crates/*` are `#![no_std]` + `alloc` and **sans-IO** (pass bytes and `now` in; return bytes and
  events). Protocol logic goes there, not in the kernel.
- Dependencies must be `no_std`. Prefer audited crates (virtio-drivers, safe-mmio, aarch64-cpu)
  over hand-written unsafe.
- Edition 2024: `#[unsafe(no_mangle)]`, `unsafe extern "C"`, `&raw const`.
- Kernel runtime options are **boot arguments**, parsed in `config.rs`; those with a config field
  override it. A new one gets a row in `docs/boot-arguments.md`, a new `LAB_*` variable a line in
  the header of `scripts/lab-test.sh` (`scripts/doc-check.sh` fails otherwise).
- No heap use before `heap::init` (platform discovery runs before it). On x86_64, firmware memory
  (`platform::phys` views) is only valid during discovery: copy what you need into `BootInfo` or
  statics.
- New MMIO must be mapped in `mm::mmu::init` (or `arch::mmu::PLATFORM_MMIO`), or at runtime with
  `mm::mmu::map_device` (PCI BARs). Writable memory is never executable.
- PCI devices interrupt by **MSI-X** (`Pci::enable_msix`, vectors from `arch::irqchip::msi_vector`)
  or are polled. No INTx: a board whose MSI receiver is missing needs a driver for that
  (`arch/aarch64/msi.rs`, docs/msi-x-arm.md).
- **Latency-first datapath (CAKE):** the qdisc is the only place packets may wait (no other
  FIFOs). TX is pull-based (`can_transmit` before `transmit`). Timers are tickless, so no periodic
  tick. Datapath tasks run at `Priority::Datapath`; router-local work (TCP, DHCP, DNS, mgmt,
  future services) runs in `Priority::Service` tasks and reaches the datapath only through
  `net::shared` (`spin::Mutex` + atomics, no `RefCell`, so tasks can move to other cores).
  Forwarded packets never leave the datapath task.
- **Ports:** NAT uses 10000–59999 (skipping forwarded ports and WireGuard's listen port).
  Router-local client sockets (SNTP 60000–60999, DNS upstream 61000–65535 with a fresh random port
  per query, DoT TCP 61000–64999, upstream DNS over TCP random in 61000–64999, future ones)
  must bind ≥ 60000 (`fwd::forwarder::ROUTER_CLIENT_PORTS`; TCP replies pass only from
  `Policy::router_tcp_peers` or to a port open in `net::shared::TCP_CLIENT_PORTS`) so
  replies are never mistaken for NAT or port-forward traffic. UDP from outside reaches only bound
  client ports (`net::shared::CLIENT_PORTS` → `fwd::forwarder::ClientPorts`; 68 only from 67, 546
  only from 547), the rest is dropped silently; UDP to any router port nobody bound is dropped
  silently by `net::local` too, and so is any other protocol but TCP, ICMP echo and IGMP / MLD
  queries (`local.other_dropped`), so the router answers no UDP or protocol scan; TCP to a closed
  port gets a RST (`proto_tcp`). Port forwards may use anything below 60000 (validated).
- **Packet buffers** come only from `net::packet` (bounded pool, no allocation per packet). On
  pool exhaustion, drop; never grow.
- **IRQ handlers** (`irq::register` actions) only acknowledge or mask hardware and touch atomics.
  No allocation, no `println!`, no locks except ones thread context takes with IRQs masked (the
  irqchip lock). Work runs in tasks awaiting an `IrqEvent`. Device interrupts follow NAPI: mask →
  poll until empty → unmask. One device per interrupt (`irq::register`).
- Timer precision under QEMU/HVF comes from **hybrid idle** (`timer::set_spin_window`, 4 ms on
  virtual machines, 0 under KVM and on hardware). Don't add other workarounds for `wfi` latency;
  `idle-poll` is only for experiments.
- Measurements must prove the load or condition actually happened (validity checks), or be
  reported as invalid.
- New lab checks need a **negative control** (show that the check fails when the feature is
  broken), as done for the firewall probe.
- Never edit a script in place while it may be running (bash reads scripts incrementally): write a
  temp file and rename it over the original.
- Shell scripts must run on macOS bash 3.2 (no associative arrays) and BSD tools (no `\s` in sed,
  no `timeout`).
- Network changes on the developer's Mac: mac-lab only adds lab-scoped routes and resolvers.
  mac-internet may change routing and DNS, but only after confirmation, with the original state
  saved first, `/1` routes (never the default route), a watchdog, and `--restore`. Keep these
  guarantees in any new script.
- Lab downloads are pinned by SHA-256 in `scripts/lab/fetch-alpine.sh`; never unpin. Update the
  hashes deliberately.
- Update the status column in `docs/roadmap.md` when a milestone is done.
- Keep markdown lines ≤ 100 columns, so a change shows up as a small diff.

## Commands

- `cargo kbuild [--release]` builds the kernel; `cargo krun` boots it (`Ctrl-A X` quits;
  `QEMU_NET=user` adds 2 NICs). x86_64: `cargo kbuild-x86` / `krun-x86`.
- `cargo kcheck-x86`: type-check neutral code for x86_64 (**must stay green**).
- `QEMU_MACHINE=raspi4b cargo krun`: the kernel on QEMU's Raspberry Pi 4B with the CM4's
  device tree (TCG, no network; docs/raspberry-pi.md).
- `cargo kbuild-efi [--release]`, `cargo kclippy-efi`: the UEFI loader (`BOOTX64.EFI`);
  `kbuild-efi-a64`, `kclippy-efi-a64`: `BOOTAA64.EFI`.
- `cargo kclippy [--features <f>]` and `cargo kclippy-x86 [--features <f>]`: run for each of
  `smoke-test`, `idle-poll`, `fault-wx`, `fault-stack`, `fault-hang`, `fault-panic`,
  `wg-replay-off` (the lab's WireGuard replay control; never in a router).
- `cargo test` (host tests for `crates/*` and `tools/*`), `cargo clippy --all-targets`.
- `scripts/doc-check.sh`: boot arguments and `LAB_*` variables documented.
- `scripts/web-check.sh`: the committed `mgmt.html` is what `web/src` builds; type check, tests.
- `scripts/unsafe-report.sh`: the unsafe audit surface.
- `scripts/target-clean.sh [-n]`: deletes cargo's incremental caches. Never `cargo clean`:
  `target/{apu4,cm4,proxmox,patches,kept}` hold configs, passwords and backups.
- Tests, their options and negative controls: **docs/lab-tests.md**.
  `scripts/test-matrix.sh -j N scripts/matrix/<list>.txt` runs a list of cases in parallel
  lanes (own `CARGO_TARGET_DIR` and ports each, `solo` for timing-sensitive cases). `scripts/smoke-test.sh`,
  `scripts/lab-test.sh` (+ `LAB_*` modes), feature tests `store-`, `lease-`, `cli-`, `pppoe-`,
  `vlan-`, `upgrade-`, `persist-`, `install-`, `data-`, `holdover-`, `backup-`,
  `wan-only-test.sh`, `connection-test.sh`; `bufferbloat.sh`,
  `soak-test.sh`; fuzzing `cd fuzz && cargo +nightly fuzz run <target> -- -max_total_time=600`.
- apu4:
  - `scripts/build-image.sh [--debug] [--mgmt-pass | --mgmt-wan] [--config FILE | --backup FILE]
    [--cmdline "..."]`:
    bootable SD image (`target/apu4/leatos-apu4.img`: MBR + FAT32 + Limine BIOS → Multiboot2, plus
    the 16 MiB store partition p2; needs `brew install limine mtools`). `--config` seeds the store
    (validated); the apu4's config lives in `target/apu4/config.toml`. `--mgmt-pass` puts the
    password's hash into the store's config (not `mgmt_pass=`, which would win over the web page).
    `--iso [--install-args "..."]`: the installer ISO
    (`target/apu4/leatos-install.iso`, docs/install.md; CD in a VM or `dd` to a USB stick, needs
    `brew install xorriso`): boots with `install=1` and writes this image to a chosen disk.
  - `scripts/apu-reflash.sh backup diskN | carry BACKUP | flash IMG diskN`: reflash the SD card
    and keep its config (with secrets) and leases: copy the old card (also the rollback), put its
    records into a new `build-image.sh` image, write it (removable leatos cards only); needed when
    the boot partition's kernel must change (first PIE kernel).
  - `scripts/upload.sh [--host H] [--tunnel CMD] [--cmdline "..."] [--debug] [--reboot]
    [--persist [--no-confirm]] [--confirm | --revert]`: build + strip the x86_64 kernel and upgrade
    a running leatos over HTTP, in RAM, or with `--persist` stored on the SD card as a trial,
    rebooted into and confirmed once that trial (its seq) has stayed up for `--stable-secs`
    (default 30; password from `target/apu4/mgmt-pass`). `--tunnel CMD` (or `LEATOS_TUNNEL`)
    re-runs CMD when nothing listens at the host (an SSH tunnel that dropped while the router
    rebooted). An upload cut off mid-way is checked (router kept running: nothing stored;
    restarted: its trial is confirmed only if it runs the uploaded build).
- Raspberry Pi CM4 (docs/raspberry-pi.md §4): `scripts/pi-image.sh [build-image.sh's options]` =
  `build-image.sh --pi`: `target/cm4/leatos-cm4.img` (firmware + flat Image + store);
  `scripts/upload.sh --pi --host H --persist` upgrades it (password `target/cm4/mgmt-pass`).
- Proxmox: `scripts/proxmox-bench.sh` (forwarding between VMs on the test host);
  `scripts/proxmox-create.sh --vmid N (--iso STORAGE:iso/F | --image PATH) [--uefi]
  [--machine pc] [--nvme] [--wan BR] [--lan BR]… [--wan-only]` prints the `qm` commands for a
  leatos VM (runs nothing; setup guide: docs/proxmox.md §3).
- Mac:
  - `scripts/mac-lab.sh [--check]`: put the Mac on leatos's LAN (vmnet-host, needs sudo, so run it
    in Terminal); only 203.0.113.0/24 and `*.home.arpa`/`*.example` DNS go via leatos; cleans up
    on exit.
  - `scripts/mac-internet.sh [--check] [--wan-if enX] [--ipv4-only] [--release] [--shape U:D]
    [--kernel-args "..."] | --restore`: route the Mac's real IPv4 internet + DNS through leatos
    (WAN vmnet-bridged); state saved before changes, watchdog + `--restore` undo.

## What to run after a change

Every QEMU test also takes `QEMU_ACCEL=tcg`, `QEMU_SMP=4`, `QEMU_NIC=igb`, `LEATOS_ARCH=x86_64`
where the table asks for them. Always: `cargo kcheck-x86`; for crates you changed, `cargo test`,
`cargo clippy` and their fuzz targets.

| Change | Run |
|---|---|
| any network code | `lab-test.sh`, also with TCG |
| boot, MMU, IRQ, timer, drivers | `smoke-test.sh`, also with TCG |
| arch, boot, IRQ, timer, PCI, drivers | smoke + lab with `LEATOS_ARCH=x86_64` |
| executor, timer, IRQ, smp, arch, datapath | smoke + lab with `QEMU_SMP=4` (HVF and TCG) |
| aarch64 GIC (`gicv2`, `gicv3`, `irqchip`), IRQ entry | smoke, lab and aarch64 upgrade-test with `QEMU_ACCEL=tcg QEMU_SMP=4` (GICv2), smoke with HVF (GICv3) |
| MSI receivers (`arch/aarch64/msi.rs`), MSI-X, `pci.rs` | the row above, lab with `QEMU_NIC=igb QEMU_SMP=4`; smoke control `QEMU_ACCEL=tcg QEMU_GIC=3` (no receiver) must fail; the BCM2711's only on the board |
| device tree (`crates/devtree`, `platform/dtb.rs`), aarch64 boot, spin table, PM power | smoke (HVF; TCG `QEMU_GIC=2`; `SMOKE_CASES=raspi` and its controls), `LEATOS_BOOT=uefi LEATOS_ARCH=aarch64` smoke, aarch64 upgrade-test; fuzz `dtb` |
| x86 boot, linker scripts | `LEATOS_BOOT=limine scripts/smoke-test.sh` |
| igb driver, datapath | smoke + lab with `QEMU_NIC=igb` |
| Realtek driver (`drivers/rtl8168.rs`, `crates/rtl8168`) | no QEMU model: the Proxmox host's free port passed through (docs/realtek-nic.md §7, §10); fuzz `rtl8168` |
| datapath, VLAN, zones, services | `LAB_GUEST=1` (also `QEMU_SMP=4`, `QEMU_NIC=igb`, x86_64, TCG) |
| datapath, ports, tasks, NICs | `LAB_PORTS=1` (also `QEMU_SMP=4`, `QEMU_NIC=igb`, x86_64) |
| neighbors, ARP, device, datapath | `LAB_NEIGH=1` (also `QEMU_SMP=4`, `QEMU_NIC=igb`, x86_64) |
| routes, DHCP, datapath | `LAB_ROUTES=1` |
| IPv6, DNS, services, device, datapath, zones | `LAB_IPV6=1` (also `QEMU_NIC=igb`, x86_64, `QEMU_SMP=4`, TCG) |
| DNS, DoT, TCP, firewall, `svc` | `LAB_DOT=1` (also x86_64, TCG) |
| WireGuard (`net/wg.rs`, `crates/proto-wg`), datapath, `svc` | `LAB_WG=1` (also `LAB_PPPOE=pap`, x86_64 + `QEMU_SMP=4` + igb, TCG) and its controls |
| `svc`, services, WireGuard, DNS, NTP on a router with one NIC | `wan-only-test.sh` (also x86_64, `QEMU_SMP=4`, `QEMU_NIC=igb`) and its controls |
| DNS, zones, services | `LAB_DNS_VIEWS=1` |
| upstream DNS servers (`proto_dns::upstream`, `resolver`, `net/dot.rs`) | `LAB_DNS_SERVERS=fail`, `=slow` and `=outage`, `LAB_DOT=1 LAB_DNS_SERVERS=fail` and `=outage`, `LAB_IPV6=1`, and their controls; fuzz `dns` |
| connection quality (`net/connection_quality.rs`, `crates/connection-quality`), the router's pings (`net::local`) | `connection-test.sh` (also x86_64, TCG) and its controls |
| traffic per device (`net/traffic.rs`, `crates/traffic`, `take_traffic`), housekeeping | `LAB_TRAFFIC=1` (also x86_64, `QEMU_SMP=4`, `LAB_PPPOE=pap`) and its controls: `scripts/matrix/traffic.txt`; fuzz `traffic` |
| mDNS, services, multicast | `LAB_MDNS=1` |
| qdisc, classification | `LAB_ACK=1` |
| qdisc, queue limits, packet pool | `LAB_SWARM=1` |
| ingress shaper (`qdisc::shaper`), datapath ingress | `LAB_FLOOD=1` (control `LAB_ROUTER_ARGS=ingress_failsafe=0`) |
| PPPoE, config apply, `svc` | `pppoe-test.sh` (also x86_64), `LAB_PPPOE=pap scripts/lab-test.sh` |
| VLAN, config apply, `svc` | `vlan-test.sh` (also x86_64), `LAB_VLAN=848 scripts/lab-test.sh` |
| store, virtio-blk, config loading, mgmt | `store-test.sh` (also x86_64, `QEMU_STORE_BUS=sd`, `=ahci`) |
| SD / eMMC driver (`drivers/sdhci.rs`) | `QEMU_STORE_BUS=sd scripts/store-test.sh` (and `STORE_MIB=4096`), `QEMU_STORE_BUS=emmc` store- (also `STORE_MIB=4096`), lease-, cli-test; smoke `raspi` (control `SMOKE_EMMC_BUS=/bcm2835-sdhost/sd-bus`) |
| `pi-image.sh`, `build-image.sh`, the Pi's boot files | smoke `raspi` (needs mtools), `LEATOS_BOOT=limine` smoke, `LEATOS_BOOT=uefi LEATOS_ARCH=aarch64` smoke |
| AHCI driver | `QEMU_STORE_BUS=ahci` store-, lease-, cli- (also x86_64), persist-, install-test |
| NVMe driver (`drivers/nvme.rs`, `crates/nvme`) | `QEMU_STORE_BUS=nvme` store- (also x86_64, `QEMU_EXTRA="-global nvme.mdts=1"`), lease-, cli-, persist- (also mdts=1), install-test (also `LEATOS_BOOT=uefi`), `LEATOS_BOOT=uefi` smoke (both arches); fuzz `nvme` |
| virtio-scsi driver | `QEMU_STORE_BUS=scsi` store- (also `QEMU_SCSI_LUN=3`), lease-, cli-, persist-, install-test (x86_64; also `QEMU_PROXMOX=1`, `LEATOS_BOOT=uefi`) |
| data partition (`config_store::data`, `datapart.rs`, the store probe) | `data-test.sh` (also x86_64, `QEMU_STORE_BUS=ahci`), `store-test.sh`; fuzz `data` |
| DHCP, store, `svc` | `lease-test.sh` (also x86_64, `QEMU_STORE_BUS=sd`) |
| full backup (`crates/backup`, `net/backup.rs`), `LeaseStore`, `StoreOp` | `backup-test.sh` (also `BACKUP_TEST_FROM=aarch64 BACKUP_TEST_TO=x86_64`); fuzz `backup` |
| RTC, `wallclock`, NTP, lease record | `holdover-test.sh` and its controls, `lab-test.sh` (x86_64) |
| the Pi's RTC (`rtc.rs`, `drivers/bcm2835_i2c.rs`, `crates/pcf85063`) | smoke `raspi` (TCG `QEMU_GIC=2`; control `SMOKE_RTC_BUS=1`), holdover-test; fuzz `rtc` |
| the Pi's fan and I2C bus (`fan.rs`, `i2c.rs`, `crates/emc2301`) | smoke `raspi` (TCG `QEMU_GIC=2`; controls `SMOKE_FAN_BUS=1`, `QEMU_APPEND=fan=0`); fuzz `fan`; the curve only on the board |
| the Pi's upgrades, mailbox, temperature (`upgrade.rs`, `smp` start order, `drivers/rpi_firmware.rs`, `cputemp.rs`, `boot-image`) | smoke `raspi` (control `QEMU_APPEND=image=golden`), smoke (HVF, TCG GICv2, x86, both UEFI), upgrade-test (both arches, UEFI), persist-, cli-test; on the board: a trial in the eMMC's store, its rollback, `reboot default` |
| PCIe host and non-coherent DMA (`drivers/bcm2711_pcie.rs`, `crates/bcm2711-pcie`, `mm/dma.rs`, `pci.rs`) | smoke + lab with `QEMU_ACCEL=tcg QEMU_NIC=igb` and `dma_uncached=1` (`QEMU_APPEND`, `LAB_ROUTER_ARGS`), smoke `raspi`, aarch64 upgrade-test; the controller only on the board |
| the Pi's watchdog and RNG (`arch/aarch64/watchdog.rs`, `drivers/rng200.rs`) | smoke `raspi` (its hang test needs QEMU ≥ 11.2; before it on the CM4: `fault-hang`, `cores=1 watchdog_secs=10`), smoke (both arches: `wdt-*`); the RNG only on the board |
| console, CLI, config, `svc`, keyboard | `cli-test.sh` (also x86_64, `QEMU_STORE_BUS=sd`) |
| screen, framebuffer, Multiboot2 header | `LEATOS_BOOT=limine` smoke; `QEMU_PROXMOX=1` + `-device VGA` and a disk image: screendump (docs/proxmox.md §8) |
| mgmt, upgrade, kexec, store, watchdog, boot, x86 NIC path | `upgrade-test.sh`, `persist-test.sh` (also `QEMU_STORE_BUS=sd`) |
| installer, boot module, heap layout, store probe, `build-image.sh` | `install-test.sh` (also `QEMU_STORE_BUS=sd`, `=ahci`, `=nvme`, `LEATOS_BOOT=uefi`) |
| `efi/`, `boot-image` (efi, multiboot2, x86), `kexec`, boot | `LEATOS_BOOT=uefi` smoke- and upgrade-test (also `LEATOS_ARCH=aarch64`), `LEATOS_BOOT=limine` smoke, `kclippy-efi[-a64]` |
| aarch64 kexec, smp, GIC | `LEATOS_ARCH=aarch64 scripts/upgrade-test.sh` (also `QEMU_ACCEL=tcg QEMU_SMP=4`: cores after upgrade) |
| PCI, bridges, Proxmox / VM layout | `QEMU_PROXMOX=1` install-test (virtio, ahci), lab with `LEATOS_ARCH=x86_64` |
| PCI config access, ACPI MCFG | smoke + lab + store-test with `LEATOS_ARCH=x86_64 QEMU_MACHINE=pc` (control `QEMU_APPEND=pci_ports=0`) |
| guest agent (`net/qga.rs`, `crates/proto-qga`, COM2) | smoke `qga` (`LEATOS_ARCH=x86_64`, also `QEMU_PROXMOX=1`, `QEMU_MACHINE=pc`, `LEATOS_BOOT=uefi`; control `QEMU_APPEND=qga=0`), fuzz `qga` |
| power button, ACPI, shutdown path | smoke `power-button` (`LEATOS_ARCH=x86_64`, also `LEATOS_BOOT=uefi`, `QEMU_PROXMOX=1`), `LEATOS_ARCH=x86_64 scripts/pppoe-test.sh` |
| disk health (`disk_health.rs`, AHCI SMART, `crates/ata`, `crates/nvme`, `crates/disk-health`) | `QEMU_STORE_BUS=ahci` and `=nvme` store-test (their controls run inside) and cli-test (also x86_64), store-test on virtio (the "no health data" control), fuzz `ata`, `nvme` |
| disk shutdown (`Disk::shutdown`, AHCI standby, NVMe shutdown notification, the action path in `svc`) | `LEATOS_ARCH=x86_64 SMOKE_CASES="power-disk power-disk-nvme"` smoke (control `QEMU_APPEND=disk_shutdown=0`), `QEMU_STORE_BUS=ahci` persist-test |
| boot arguments, `LAB_*` variables, their docs | `scripts/doc-check.sh` |
| web interface (`web/`, `mgmt.html`) | `scripts/web-check.sh`, `lab-test.sh` (page and CSP checks), the changed pages in a browser |
