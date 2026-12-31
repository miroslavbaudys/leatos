# kernel/ in detail

`leatos-kernel`, binary `leatos`. The networking code has its own file: `src/net/CLAUDE.md`.
Boot arguments: docs/boot-arguments.md.

## Boot, arch, platform

- `src/main.rs`: the arch-neutral boot order (`kmain`). `#![deny(unsafe_code)]` applies crate-wide.
- `src/arch/`: **all** CPU-specific code. `arch/mod.rs` documents the API every backend provides.
  - `aarch64/`: boot.S, cpu, exceptions + IRQ entry, irqchip = `gicv3` or `gicv2` (GIC-400,
    Raspberry Pi 4 / CM4; from the DTB; QEMU: TCG's default), `msi` = the MSI-X receivers: GICv2m,
    the BCM2711's PCIe controller (32 messages, one SPI; docs/msi-x-arm.md), timer, mmu descriptors,
    power = PSCI or, without it (the Pi's firmware), the BCM2711 PM watchdog (reset; power-off =
    reset into the firmware's halt), console = PL011 (nothing written before `init`: `kmain`
    sets it up from the DTB before its first line), smp = PSCI `CPU_ON` (and `CPU_OFF` from
    `park` before a kexec) or a spin table (`cpu-release-addr` ← `_secondary_spin`; then
    `kexec::unavailable` refuses in-RAM upgrades), kexec (+ kexec.S: MMU off, copy,
    enter with the DTB + Multiboot2 info); mem.S = the kernel's `memcpy` / `memmove` (NEON; the
    precompiled ones are strict-align); rtc is a stub (a board's RTC chip: `src/rtc.rs`); watchdog =
    the Pi's PM block, with or without PSCI (15 s at most; `hw_watchdog=0` on QEMU raspi4b before
    11.2, which resets at once), none on `virt`. Whichever core enters `boot.S` boots (after a
    kexec: the services core).
  - `x86_64/`: boot.S = PVH + Multiboot2 entry → long mode, AP trampoline; isr.S; exceptions =
    IDT/TSS/IST; irqchip = local APIC + MSI-X (+ IOAPIC entries for ISA IRQs from the MADT only:
    COM1's IRQ 4, the keyboard's IRQ 1); `init` undoes what the firmware left on: x2APIC mode (each
    core), unmasked entries of every IOAPIC (not SMIs); each of the 256 vectors has a gate, one
    nobody registered is only EOI'd;
    timer = TSC (frequency from CPUID 0x40000010 / 0x15 when stated, else kvmclock (read
    once, then switched off: kexec), else the PIT, which the boot line shows beside it; without
    a PIT CPUID 0x16, else a panic that says so) + LAPIC one-shot;
    power = ACPI S5 + the power button (fixed event: FADT PM1 event block, `PWRBTN_EN` set,
    `PWRBTN_STS` polled by `svc`, no SCI, `SMI_CMD` never
    written; `power_button=0`); console = 16550; port I/O; rtc = CMOS clock (time
    registers only); smp = INIT-SIPI-SIPI; kexec (+ kexec.S); watchdog = AMD FCH; kbd = PS/2 on
    the i8042 (ISA IRQ 1 → vector 35, decoded by `crates/ps2-kbd` into the console's receive
    ring: the screen's keyboard types into the CLI; none where port 0x64 reads 0xff; `kbd=0`);
    serial2 = COM2 (0x2f8, ISA IRQ 3 → vector 36, NAPI at the device: the IRQ clears IER) for
    the guest agent (`net::qga`), sends only what the transmitter takes; pci = config
    mechanism #1 (0xCF8/0xCFC, `PortCam`, one lock per address/data pair)
    when ACPI has no MCFG (QEMU `pc` / i440fx; `pci_ports=0` off).
- `src/platform/`: the neutral `BootInfo` (no allocation); `dtb.rs` (aarch64, through
  `crates/devtree`: addresses through `ranges`, console from `stdout-path`, `BootInfo::mmio` =
  device registers `mm::mmu` maps beyond `arch::mmu::platform_mmio` (virt's first GiB, only on
  virt), `BootInfo::reserved` = `/memreserve/` + every range of `/reserved-memory`, kept out of
  the heap (at most 16: the closest become one, `boot_image::ram::reserve`),
  `cpu_release` = spin-table addresses; docs/raspberry-pi.md); `pvh.rs` /
  `multiboot2.rs` + `acpi.rs` over `phys.rs` (x86_64: one unsafe byte-view constructor, safe
  parsers). `BootInfo.framebuffer`: Multiboot2 tag 8 (`drivers::screen`). `BootInfo.module`:
  the first boot module (Multiboot2 tag 3, PVH modlist = QEMU `-initrd`), the installer's image
  (docs/install.md; `src/install.rs` checks it at boot).
- `linker.ld` (aarch64, kernel at `0x4020_0000`) / `linker-x86_64.ld` (at 1 MiB, keeps the PVH
  note): page-aligned sections, guard pages, 16 KiB exception stack + 256 KiB kernel stack.
- Both kernels are static PIEs (docs/uefi-and-pie.md): `boot.S` applies `.rela.dyn` (`*_RELATIVE`
  only) before `kernel_main`; the patched data (`.data.rel.ro`, `.got`) lies inside the
  read-only range. No absolute addresses in assembly (except `ABSOLUTE` linker-script symbols);
  the offset is `arch::load_offset()` (boot log `kernel :`).
  - x86_64: load address by call/pop; the AP trampoline's kernel addresses filled in by `smp.rs`.
    `kexec` loads the next kernel where this one runs (else the link address, else the lowest
    free step, all checked against the memory map; `kexec_base=` elsewhere,
    `boot_image::place`). Entered by `leatos-efi` (efi/) under UEFI like a Multiboot2 loader.
  - aarch64: `adr_l`; relocation with the MMU off, then stale cache lines invalidated; `-z
    notext` (precompiled `core`), relocations into `.text` park; early map = the kernel's and
    the DTB's GiB, the RAM banks after discovery (`arch::mmu::boot_map_ram`). An arm64 Image
    header at `_start` (flat binary: QEMU, U-Boot `booti`, UEFI). `BootInfo::keep` (the DTB) is
    kept out of the heap and mapped read-only. Multiboot2 info in x1 / magic in x2 (leatos-efi,
    kexec): command line, RAM region and module from it, devices from the DTB.
- `src/pci.rs`: BARs firmware placed beyond the kernel's address space (`arch::mmu::VA_BITS`;
  AAVMF's 64-bit window at 512 GiB) move to the top of the 32-bit window; new addresses never on a
  BAR that stays (`crates/pci-window`). Bus mastering is off until the driver has reset its device
  (`Pci::enable_bus_master`, `Pci::virtio_transport`): a new driver must call it, or its DMA and
  MSI-X do nothing. What the firmware had on, and USB controllers, stay on.

## Ports

`wan0` + LAN ports `lan0`–`lan2` (the Pi's GENET first, then NICs in PCI order,
`config::PORT_NAMES`), at most `config::MAX_PORTS` = 4 (the cap in `crates/config`;
`shared::MAX_PORTS` and `Touched` follow it,
compile-time asserts in `stack.rs` for `PortSet` and `arch::irqchip::MSI_VECTOR_COUNT`;
raising it: docs/dynamic-ports.md §5). Ports by MAC: `bring_up` initialises every NIC first,
then `schema::assign_ports` gives pinned NICs (`[port.<name>] mac`) their names and the rest
the remaining ones in PCI order; a missing pinned MAC is logged. A NIC past the cap is logged
and dropped (igb resets, virtio unsets its queues). Routed ports, no
bridge: each network is on one port (`network.ports`), `LinkShared::port` is set live with the
VID; networks on a port the machine lacks are left out (`config::missing_networks`), and
`[port.<name>]` settings for one are logged unused (`config::missing_ports`, at boot and after a
save that changes them). `/api/status` `port_names` = the ports present plus those the stored
config has settings for (`config::port_names`); `igb_itr_us=` sets the present ports only.

## Cores, memory, interrupts

- `src/smp.rs`: multicore (docs/smp.md): `start` (secondary cores via `arch::smp::start`: aarch64
  PSCI `CPU_ON`, x86_64 INIT-SIPI-SIPI into the `boot.S` trampoline at 0x8000), `secondary_main`,
  `current()`, `wake(core)` (IPI), `stop_others`; boot argument `cores=N`. Where started cores
  cannot be stopped (`arch::smp::cores_stoppable`: the Pi's spin table) `kmain` starts them
  after `upgrade::boot`, so the loader can still enter a stored kernel. At bring-up each
  core's counter is checked against core 0's (ping-pong, `arch::timer::ticks_ordered`; boot line
  `counter sync`, logged only; `counter_skew_ns=` is the control); rechecked from core 0 at run
  time (`recheck_counters`: an answer task per core; hourly but on aarch64 hardware,
  `counter_check_s=`, logged on a verdict change; once by the boot selftest).
  - Tasks are pinned (`executor::spawn_on`; `net::stack::layout`): `dp_ctl` always on 0; with
    ≥ 4 cores alone there and `dp_down` on 1, `dp_up` on 2, `svc` on 3 (`ctl_core=0`: as with 3);
    with 3 `dp_down` on 0, `dp_up` on 1, `svc` on 2; with 2 both directions on 0 and `svc` on 1.
    Benchmarks go to `Layout::spare`, else the last core. Each task's longest poll:
    `/api/status` `cpu.tasks[].max_poll_us`, `cpu.dp_block_max_us`.
  - `dp_down` receives on wan0 and sends on every LAN port, `dp_up` the reverse
    (`stack::PortSet`).
- `src/mm/`:
  - `stacks`: secondary cores' stacks from `__ap_stacks`, guard pages.
  - `heap`: `talc`; boot argument `heap=list` = the old first-fit linked list, whose alloc/free walk
    every hole. Every alloc/free is timed: `/api/status` `heap.allocator`/`fragments`/`live`/
    `alloc`/`dealloc`/`lock_wait`, soak CSV columns. `heap::regions`: every gap of the kernel's
    RAM bank around the kernel image, the boot module (Limine puts it right after the kernel;
    `module_carve=0` is the negative control), `BootInfo::keep` and `BootInfo::reserved`, both
    sides of the kernel, then the other banks' (`BootInfo::ram_extra`: aarch64 DTB `/memory`
    only, the Pi's RAM above 1 GiB; none with Multiboot2 info); talc claims them all
    (`heap=list`: the largest), staging comes off the top of the kernel's bank's highest gap
    of 128 MiB or more above the kernel (the arithmetic: `boot_image::ram`); `mmu` maps
    the gaps RW, the module read-only, `heap::module` hands it out.
  - `mmu`: neutral page-table builder; arch supplies the encoding.
  - `dma`: virtio `Hal`. `sym`: linker symbols.
- `src/mmio.rs`: `Region` = safe, bounds-checked MMIO over `safe-mmio`.
- `src/irq.rs`: dispatch + `IrqEvent`; one device per interrupt.
- `src/timer.rs` (tickless, `sleep`), `src/executor.rs` (priority async; accounts idle,
  per-priority poll time and each task's longest poll; a finished task's slot goes to the next
  task of its name, core and priority, `task_reuse=0` the control), `src/cpuload.rs` (1 s CPU
  load samples, 5 min history, shown on the mgmt page), `src/cpuclock.rs` (each core's MHz while
  it works: APERF / MPERF once a second, on Arm the PMU's cycle counter around each task run;
  `/api/status` `cpu.mhz`, null in virtual machines).
- `src/pci.rs`: via `virtio-drivers` `PciRoot` over `pci::Cfg` (ECAM, or the legacy ports:
  `PcieInfo::ports`); drivers' narrow config registers through `pci::ConfigDword`. `kmain`
  keeps the `Pci` at the end of boot (`pci::keep`) for `stop_bus_masters` before a kexec
  (endpoints only; the loader calls it on its own `Pci`).
  `src/selftest.rs`.

## Robustness, entropy, time, console

- `src/fatal.rs`: every fatal path: stop the other cores (in `enter`, before the report, so no
  core's output interleaves with it; waits ≤ 10 ms for `smp::parked`), 3 s, reset; `panic=halt`
  halts, hardware watchdog off. Another fault of the reporting core: no more report, reset
  (`again`); test option `fatal_test=`.
- `src/watchdog.rs`: cross-core check: a `watchdog` task per core; a core unseen for 5 s is reported
  and reset. Pets the hardware watchdog `drivers::watchdog` = i6300esb in QEMU, AMD FCH on the apu4
  in `arch/x86_64/watchdog.rs`, the PM block on the Pi in `arch/aarch64/watchdog.rs`
  (probed with or without PCI; `watchdog_secs` cut to `HwWatchdog::max_secs`). It is in
  `watchdog::HW` from `arm_early` on, so `stop` works during the boot too.
- `src/entropy.rs`: SHA-256 pool from timing jitter, boot data, MACs, request arrival times, and
  every hardware source, each health-checked and an extra input only: the apu4's AMD CCP TRNG
  via `drivers/ccp.rs` (registers at BAR2 + 0x20000), virtio-rng (`drivers/virtio_rng.rs`),
  the Pi's `iproc-rng200` (`drivers/rng200.rs`: 16 words at boot, then only words already in its
  FIFO), and RDSEED / RDRAND (`arch::cpu::hw_random`, never on AMD family 15h/16h).
  The selftest task's entropy check (with virtio-rng) proves fills arrive at use time unwaited.
- `src/rtc.rs`: the RTC `wallclock` uses: a chip on I2C from the DTB (the CM4 IO board's
  PCF85063A: `drivers/bcm2835_i2c.rs` + `crates/pcf85063`; boot line `rtc chip`; its OS flag =
  no time), else `arch::rtc` (x86_64 CMOS). `write` with `divider_reset` = stop, set, start:
  the next second 500 ms later, as the CMOS clock's divider release.
- `src/fan.rs`: the CM4 IO board's fan (EMC2301, `crates/emc2301`): a task on the services core, one
  round a second (the chip's watchdog sets full speed after 4 s without one), duty by
  `cputemp::read` or `system.fan_percent`; CLI `status`, `/api/status` `fan`; `fan=0` = off
  (docs/raspberry-pi.md, "The fan").
- `src/wallclock.rs`: UTC from SNTP (a `proto_sntp::Clock`: rate-corrected, slewed); the RTC is
  read at boot as a hint only; `RtcSync` (driven by `net::ntp`) measures its phase by timed reads and rewrites it when > 100 ms off
  (`rtc::write` releases the divider last: next second 500 ms later; the apu4's FCH keeps
  its sub-second phase anyway: detected by the check after a write, then kept to the nearest
  second, tolerance 550 ms; at most 3 missed writes, then hourly). Marks (the RTC found
  right against SNTP) are stored with the leases; before SNTP it holds the RTC's time if the
  stored mark vouches for it (`holding`, served by `net::ntp`, `scripts/holdover-test.sh`).
- `src/disk_health.rs` (docs/disk-health.md): every disk's health read once in `store::open`
  (`read_at_boot`, `mark_store`), the store disk's again every 30 min by `svc` (`due` / `poll`;
  every minute while a self-test runs, 3 s after one starts; `disk_poll_s=` for the lab); parsed
  by `crates/ata` or `crates/nvme` (a `Report` per format) into `crates/disk-health`; a
  snapshot for `/api/status` `disk_health`, `GET /api/disk`, `/api/disk/raw` and the CLI's
  `disk`. Log lines at boot, then on a verdict change or a counter rise. A read fails on a
  timeout, a failed IDENTIFY, SMART on but status and data refused (`smart_sig=0`), or no NVMe
  health log; after 3 in a row it stops.
- `src/console.rs`: `println!`, `fatal_println!` (also drawn by `drivers::screen`). The CLI's input
  line is redrawn after other output; UART RX interrupt and the PS/2 keyboard (`arch::kbd`) → one
  lock-free ring. Boot log (like dmesg): every line from the first one in `kmain` until the CLI
  is up, with uptime stamps, in a fixed 32 KiB buffer (works before the heap; `boot_done`
  closes it; CLI `log boot`, `GET /api/log/boot`, `bootlog=0`). Then log messages go to a 64 KiB
  RAM log (`log=console`: on the UART too). Fatal reports go into whichever is open (`try_lock`,
  no allocation); fatal paths dump the RAM log's tail before the report.
- `src/pstore.rs`: the persistent log (like ramoops): 128 KiB at a fixed place, the RAM bank's
  start (2 MiB-aligned) + 64 MiB (`mm::heap::pstore_spot`: the same for every kernel; loaders
  and UEFI allocate from the top; `upgrade::choose_base` keeps kexec off it; none if the kernel
  sits there), mapped uncached (`map_device`), aligned accesses only. Every log line
  goes in as printed (header: boot number, bytes written, end, fatal report start, build).
  `init` after `upgrade::boot` (a loader entering a stored kernel leaves it alone) reads the
  previous boot's log, then starts afresh with the boot log; `end` records reboot / power off /
  upgrade / fatal. CLI `log prev`, `GET /api/log/prev`, boot line `pstore`; `pstore=0`.
  Survives a reset if the firmware keeps RAM: QEMU does (SeaBIOS, Limine, OVMF, AAVMF). The
  apu4 (2026-12-04): kexec keeps it; after a reboot the region is all zeros (coreboot / AGESA
  clears DRAM). With no valid log, the boot line says what the region holds (`diagnose`).
- `src/cli.rs`: the console CLI inside `svc` (serial, or the screen's keyboard; without a NIC,
  so without `svc`, in a `console` task of its own, `console_only`: no network output, no
  saves, `reboot` resets directly): reads `console`'s
  RX ring line by line. `status`, `leases`, `routes`, `disk`, `log [N|all|boot|prev|clear]`,
  `config show [running|stored|pending]`, `config set/unset/diff/save/discard` as TOML
  assignments on a pending copy (its save refused if the stored config changed since; long
  output goes through `stream`, never printed at once),
  `dns block [status|update|test <name> [network]]`
  (docs/dns-blocklists.md §6), `storage data [status|create [yes]|format [yes]]`
  (docs/data-partition.md), `reboot [default]` (`default`: a Pi started by tryboot boots the
  firmware's default next).

## Drivers (`src/drivers/`)

- `Nic`: the one NIC interface the stack uses. `Disk`: the one block interface the store uses
  (`open` gives every disk of a PCI function: one, or one per AHCI port; `flush` is async).
  `read` and `write` send a failed request again (3 times, 2 s; not what cannot pass).
- `virtio_net.rs`: slot-owned DMA buffers, pull-based TX with a byte limit (32 frames).
  - A `Transport` wrapper: `notify` does nothing; the driver rings the doorbell
    itself, reading the device's flag after a fence (as `drivers::virtio_kick` for the
    others), once per batch (`kick_tx`, RX refills when the ring is empty or every 16), at addresses
    looked up once. virtio-drivers' own `notify` costs two exits to QEMU's
    userspace per kick (docs/proxmox.md §1.3).
  - MSI-X: self-masking in the rings (`ack_interrupt` = ring interrupts off, `unmask_irq` =
    on, then reports completions that raced it), never at the MSI-X table; no ISR read.
    `RING_EVENT_IDX` is hidden from negotiation, as virtio-drivers 0.13 ignores
    `disable_interrupts` with it.
- `igb.rs`: i210/i211 + QEMU's 82576, same TX contract.
  - Own descriptor rings in `mm::dma::DmaRegion`, 256-entry RX ring; refills are handed over
    (`RDT`) 16 at a time, not when the ring is drained (GENET the same: about one packet comes per
    interrupt, and an i210 register write takes 427 ns on the CM4).
  - MSI-X (self-masking via `EIAM`, no `ICR` read). TX completions on vector 1 to the
    transmitting core, armed only while TX is blocked (`arm_tx_irq`). RX moderation
    per port `port.<name>.rx_moderation_us` / `igb_itr_us=` for all (`set_itr_us`), TX
    completions `tx_moderation_us` (`EITR1`, `set_tx_itr_us`, only with a TX vector); a save →
    `PortShared::rx_moderation_us` / `tx_moderation_us` → the link poll writes them within a
    second; `/api/status` `interfaces[].rx_moderation_us` / `tx_moderation_us`, `port_names`.
  - NIC drops `MPC` + `RQDPC0` → `/api/status` `rx_missed` (`RQDPC0` runs on on the i210 / i211,
    cleared by reading on the 82576: `nic_common::DropCounter`).
  - i210 / i211: the boot log says whether the PHY's clock (PLL) is set up (an erratum; no repair).
- All drivers: `receive` takes one descriptor per call, dropped or not (`nic_common::poll` bounds a
  round). igb, genet, rtl8168: `check_tx` once a second (`nic_common::TxWatch`), frames in flight and
  none sent with the link up → a line in the log and a restart (`Stats::tx_restarts`, whose change
  makes the link poll wake the sender). igb resets the card (link down for seconds), genet restarts
  only its TX DMA. A reset that does not finish: again after 2, 4 … 64 s (`nic_common::Retry`; igb,
  rtl8168). Test options `igb_reset_fails=`, `igb_tx_stall=`, `igb_tx_watch=0` (`scripts/nic-test.sh`).
- `rtl8168.rs`: Realtek RTL8111H (docs/realtek-nic.md; registers in `crates/rtl8168`), other chips
  of PCI ID 10ec:8168 refused by version. No tail register: `OWN` written last, one `TX_POLL`
  doorbell per batch, rung again by `reap_tx` while frames are left (it can be lost;
  `Nic::tx_look_in` brings the sender back). `TX_CONFIG`
  bit 7 must stay set, or the sender gets stuck under load; PCIe read requests set to 4096 (512
  after a reset: sending stops at 882 Mbit/s). One vector; MSI-X masked and cleared
  in one write (`ack_interrupt`); `unmask_irq` checks the rings, then unmasks (a latched cause
  fires then). The chip clears its enable bits after PHY mode changes: `keep_enabled` → `restart`
  (a reset keeps all other registers). Register reads take 6 µs: one per interrupt, none per packet.
  Missed frames from the counter block, read a second after it was asked for.
- `bcm2711_pcie.rs`: the CM4's PCIe slot (docs/raspberry-pi.md step 5), started by `pci::init`;
  config space through an index window under a lock. No link: back into reset, registers never
  touched again (a read would hang the SoC). Its cards' DMA is not coherent and at an offset:
  `mm::dma` (`bus_addr`, uncached `DmaRegion` pool, `to_device` / `from_device` around packets in
  igb and rtl8168; test option `dma_uncached=1`, TCG only). Devices on the SoC's own bus (GENET)
  use CPU addresses, never `bus_addr`.
- `genet.rs`: the Pi 4 / CM4's own Ethernet (GENET v5, docs/raspberry-pi.md step 4), from the
  DTB (`BootInfo::genet`), no PCI: `net::stack::bring_up` takes it after the PCI NICs.
  Descriptors in its registers (a write takes 120 ns, so the upper address word is written only
  when it changes); one RX / TX ring (16); packet buffers lent with
  `arch::cpu::dma_to_device` / `dma_from_device` (non-coherent DMA, on CPU addresses; the
  pool's slab is cache-line aligned, checked against `arch::cpu::dcache_line`); PHY over MDIO
  (BCM54210PE, RGMII delays as Linux sets them; `nic_common::bcm_link`: the speed the PHY reports, a
  failed read = asked again; while the link is up its check starts a read and the next one collects
  it, never waiting);
  RX interrupt level SPI (MBDONE), TX reaped by the next flush; while TX is blocked also on RX
  interrupts and every 1 ms (`Nic::irq_reports_tx`, `Port::tx_blocked`).
- `bcm2835_i2c.rs`: the BCM2711's BSC I2C master for the CM4 IO board's RTC (`src/rtc.rs`) and fan
  controller (`src/fan.rs`), shared through `src/i2c.rs` (one lock, held per register or block):
  polled, bounded waits, transfers within the 16-byte FIFO (started, then fed; reads drained as
  bytes arrive: QEMU's model needs both), the RTC bus's pins switched to it from the DTB.
- `virtio_blk.rs`: the store disk in QEMU: polled, one driver-owned request in flight, yields while
  waiting, also for a flush. It and virtio-scsi give a request up after 30 s (`VIRTIO_ANSWER`):
  the buffers stay the device's, later requests fail at once until it is back, no reset.
- Every disk driver polls. INTx is off at every PCI device (`pci::init`, command bit 10).
- `sdhci.rs`: SD card or eMMC behind a standard SDHCI: the apu4's slot at 00:14.7 (PCI), the
  CM4's eMMC on the BCM2711's `emmc2` (DTB: `BootInfo::emmc`, `Disk::open_platform`, named
  `emmc2`; base clock from the caps, else 100 MHz); PIO, polled, yields. eMMC when the card
  ignores CMD8 and CMD55: CMD1, RCA 1, EXT_CSD size, 4-bit by CMD6, 26 MHz. At ≤ 400 kHz a pause
  after each register write (the bcm2711's `emmc2` loses close writes). `store::open` probes
  the PCI disks, then this one.
- `virtio_scsi.rs`: disks behind virtio-scsi (Proxmox `scsi0`; own driver, `virtio-drivers` has
  none): SCSI commands on request queue 2 (REPORT LUNS per target 0–7, INQUIRY, TEST UNIT READY,
  READ CAPACITY(16), MODE SENSE(6) for write protection; READ/WRITE(16), SYNCHRONIZE CACHE(10)),
  UNIT ATTENTION retried; one disk per direct-access LUN with 512-byte blocks, named
  `<address>/<lun>` (qemu-server numbers `scsiN` by LUN at target 0); a controller's disks share
  it behind an `Arc<spin::Mutex>`, one request in flight, driver-owned buffers; polled, yields.
  **Keeps `virtio-drivers` at 0.13** (tried 2026-12-23): 0.14's `pop_used` refuses a used length
  above the device-writable bytes and leaves the entry in the ring, but QEMU's virtio-scsi counts
  the data of a write too (`virtio_scsi_complete_req`), so the first write fails and the disk
  hangs. Before a newer version: `scripts/matrix/virtio.txt`.
- `ahci.rs`: SATA disks on AHCI ports (apu4 mSATA, Proxmox `sata0`, QEMU `-device ahci`): BIOS
  hand-off, one `Ahci` per port with an ATA disk (ATAPI reported, not used), IDENTIFY, READ /
  WRITE DMA (EXT), FLUSH CACHE (EXT); polled, slot 0, yields; DMA only through driver-owned
  `DmaRegion`s (`copy_in` / `copy_out`); an abandoned command → port stop / restart (COMRESET if
  busy, with FIS reception on), before anything is copied into the buffer; so is a disk busy between
  commands. ERR or DF = failed. A port without a disk hands its memory to the next (`PortMem`).
  Test option `disk_fault=` (also NVMe, virtio-scsi).
  A disk still busy at set-up gets Linux's steps, each logged with the port's registers:
  COMRESET (SERR cleared after it), at 3 Gb/s, engine on, then an HBA reset (GHC.HR). `Disk::open` returns one disk per port, named `<PCI address>/<port>`.
  Health, read only (`health_raw`, docs/disk-health.md): CHECK POWER MODE, SMART RETURN STATUS
  (from the D2H register FIS) / READ DATA / THRESHOLDS / logs 01h, 06h, READ LOG EXT (directory,
  Device Statistics, Phy Event Counters), `self_test` (D4h, background short / extended only);
  `Disk::health_raw` is `None` for the disks other than ATA and NVMe. `smart_sig=0` drops the 4Fh/C2h signature
  (lab control). `standby` (E0h): `Disk::shutdown` = flush, plus STANDBY IMMEDIATE on ATA before
  a power-off, run by `svc` before every reboot / power-off / kexec (docs/disk-health.md §6.1;
  `disk_shutdown=0` skips it). `quiesce` (engines off without yielding) before a kexec and in
  `Drop`: the port's leaked `DmaRegion`s must not be written once the next kernel owns them.
- `nvme.rs` (M20, docs/disk-health.md §3): NVMe over `crates/nvme`: disable / enable with
  `CAP.TO`, admin + one I/O queue pair (32 entries, no IEN, INTMS masked), Identify, the first
  active namespace (512-byte LBAs without metadata only), READ / WRITE split at MDTS with PRP
  lists, FLUSH; polled, yields; DMA only through driver-owned `DmaRegion`s. A command
  abandoned or timed out leaves it `dirty`: the next operation resets the controller (CC.EN = 0)
  and creates the queues again. `shutdown` = CC.SHN normal, `Disk::shutdown` before a power-off.
  `quiesce` (CC.EN = 0 without yielding, at most 2 s: the watchdog) before a kexec and in `Drop`, as
  AHCI's; nothing after `shutdown` (a reset would start the disk again).
  Health, read only (`health_raw`): Identify Controller, SMART / Health log 02h (all
  namespaces), self-test log 06h if OACS has self-tests; `self_test` = Device Self-test (14h,
  short / extended; QEMU has none: refused).
- `ccp.rs`: AMD CCP TRNG, PCI 1022:1537.
- `rpi_firmware.rs`: the Raspberry Pi firmware's mailbox, the cores' full clock at boot (property channel 8, a static buffer
  cleaned / invalidated around the VideoCore's DMA, bus address from `dma-ranges`): revision at
  boot; `before_reset` (orderly reboots in `svc` and the console CLI) sets the tryboot flag
  again when the firmware started this boot by tryboot, unless `reboot default`.
- `rng200.rs`: the BCM2711's RNG from the DTB (`brcm,bcm2711-rng200`): soft resets set and
  cleared, 0x40000 warm-up bits, then FIFO words; lockout, repeats, 0 / all ones switch it off.
- `virtio_serial.rs`: virtio-serial (multiport console) as the guest agent's channel
  (Proxmox `agent: 1`): the control protocol (`DEVICE_READY`, `PORT_READY`, `PORT_NAME`,
  `PORT_OPEN`), queues for ports 1–3, the port named `org.qemu.guest_agent.0` opened; buffers
  driver-owned per token; MSI-X on every queue (`virtio_net::route_queues_msix`), else polled;
  dropped (reset) by `net::qga::stop` in the datapath's quiesce, as `entropy::stop_virtio`
  resets virtio-rng (a request in flight must not land in the next kernel).
- `virtio_rng.rs`: virtio entropy device (QEMU `QEMU_RNG=1`, Proxmox `rng0`, rate-limited to
  1 KiB/s by default): one driver-owned 32-byte request in flight, `take` collects a finished
  fill and resubmits, never waits (only `probe`, ≤ 200 ms at boot); INTx off, polled.
- `screen.rs`: the console mirrored on the screen through `crates/text-screen`: the loader's
  framebuffer (Multiboot2 tag 8, requested in `boot.S`, 32 bpp, 7x16 glyphs: 182x50 at
  1280x800; `BootInfo.framebuffer`, passed on by kexec) or VGA text 80x25
  (`arch::console::TEXT_SCREEN`, cursor via `text_cursor`). Collected from the first boot line
  (`early` sizes it), drawn once `init` (after PCI) finds a display controller (class 03), else
  off for good (the apu4); `screen=0`. Only changed cells are redrawn. Proxmox noVNC
  (docs/proxmox.md §8); its input is `arch::kbd`.
- `watchdog.rs` (`HwWatchdog` + probe), `i6300esb.rs` (QEMU's PCI watchdog).
- `cputemp.rs`: AMD family 16h die temperature from PCI 00:18.3 D18F3xA4 + HTC limit x64 (k10temp's
  decoding), or the BCM2711's AVS monitor (`BootInfo::avs_temp`, DTB coefficients); sampled
  with `cpuload`; `/api/status` `temp` (null without a sensor, e.g. QEMU),
  overview tile + chart, CLI `status`.

## Configuration, store, upgrades

- `src/config.rs`: one `config::Config` (`crates/config`) built at boot by `config::load(store)`
  (after PCI, so it can read the disk): defaults ← stored `config.toml` ← boot arguments
  (`config=defaults` ignores the store; `schema::bootargs::apply`).
  - `lan()`/`dns()`/`qos()`/`mgmt()` are views of it; `base()` is it without boot arguments;
    `overrides()` lists the fields boot arguments set (shown on the form).
  - Without a stored config, on virtual machines only, the lab's `nas` reservation (host .10) is
    added.
- `src/store.rs`: the store partition (MBR type 0xda + valid store header, never formatted by the
  kernel) on a block device: async record read/write via `crates/config-store`; boot reads go
  through `executor::block_on`; saves run in `svc`. `open` probes every disk; `store_id=` (from
  the boot partition's `limine.conf`) picks the store with that ID, none if no disk has it;
  without it the first, with a warning when there are several.
  - The data partition (docs/data-partition.md, M22) on the store's disk: `probe_data` (valid
    header copy, this store's ID, else unused and never written); blob records
    (`data_read_current` / `data_write_record`) and rings (`ring_open` / `ring_append` /
    `ring_read`) through `config_store::data`; `data_create` / `data_format` (re-planned and
    compared with the plan shown, format before the MBR, read back). `src/datapart.rs` (in
    `svc`): the kernel log into the `log` ring (boot batch, then the RAM log's new lines at
    32 KiB or 5 min, everything before reboot / upgrade / power-off; `log disk`,
    `/api/log/disk`), the status for `storage data` and `/api/status` `data`,
    `storage data create|format [yes]` (`yes` within 60 s of the plan shown), the same through
    `POST /api/storage/data/…` (`run`); refreshed after every store op.
  - DHCP leases live in the `leases` area (`net/svc.rs` `LeaseStore`): restored at boot, written
    when the bound set changes (checked every 60 s) and before reboot/upgrade; format
    `proto_dhcp::v4::persist` (version 3 also carries the RTC's mark, `wallclock`).
- `src/install.rs`: the installer (docs/install.md): `install=1` → `install::run` right after
  PCI, instead of the router: disks listed, target by PCI address (typed or `install_target=`),
  config kept (`store::probe` + `Store::into_disk`; an unconfirmed trial, one that
  does not read or that this kernel does not understand aborts, `install_keep=0`; a failure after
  the first write starts over while it is in RAM), `install_image::Image::plan` written and read
  back, then the data
  partition in the rest of the disk (`Store::data_create`, a failure only warns;
  `install_data=0`), reset. The only code that writes a whole disk. `check_module` logs the
  module's state on every boot.
- `src/upgrade.rs`: kernel upgrades (docs/upgrades.md; x86_64 and aarch64).
  - In RAM: validate + flatten an uploaded kernel in the staging area at the top of RAM
    (`mm::heap::take_staging`); `arch::kexec` copies it into place and enters it like a Multiboot2
    loader.
  - Persistent: kernels in the store's `images` area as trial records. `upgrade::boot` (in `kmain`
    after the store, before `config::load`) makes the boot partition's kernel the loader: it enters
    the current stored kernel (`image=<slot>:<seq>` added), marks trials booted and rolls back one
    found already booted. `image=golden` skips it, `image=ram` marks an in-RAM upgrade.
  - Confirm/revert via `/api/upgrade/confirm|revert`, else reverted after `trial_secs`: by `Mgmt`,
    or by `spawn_deadline` where that cannot (no NIC, the record not readable).
  - Jump: `arch::kexec::lay_out` (allocates, prints) runs before the other cores are stopped,
    `enter` after: a stopped core keeps the locks it holds, so nothing there may take one.
