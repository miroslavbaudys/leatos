# leatos on the Raspberry Pi 4 / Compute Module 4 (M27)

Status: **steps 1–3 done in QEMU** (2026-12-14); nothing has run on a real Pi yet. The goal is
a CM4 on its IO board with an Intel PCIe NIC: a cheap aarch64 board that reuses the aarch64
backend and the igb driver, and the first real aarch64 hardware (docs/uefi-and-pie.md step 7).

## 1. Target hardware

- **SoC:** BCM2711, 4× Cortex-A72. GIC-400 (GICv2), ARM generic timer, PL011 UARTs, the
  PM block (reset and watchdog). RAM from address 0.
- **PCIe:** one Gen2 x1 lane behind Broadcom's own host controller (`brcm,bcm2711-pcie`, not
  ECAM). The CM4 IO board has an open-ended x1 slot.
- **NIC:** an Intel 82576 dual-port card (Gigabit ET Dual Port, PCI ID 8086:10c9), which
  `drivers/igb.rs` drives today in QEMU. The CM4's own Ethernet (BCM GENET) is not planned.
- **Firmware:** the Pi's own (`config.txt`): no PSCI, cores in a spin table, the device tree
  edited by the firmware (with NOP tokens) and passed in x0. Alternatively the community UEFI
  firmware (pftf `rpi4-uefi`): PSCI through TF-A, boots `BOOTAA64.EFI` (leatos-efi).

## 2. What leatos does for it

- GICv2 beside GICv3, chosen from the DTB (`arch/aarch64/gicv2.rs`, `irqchip.rs`): tested with
  `QEMU_GIC=2` on virt and on raspi4b.
- Device tree reader (`crates/devtree`): NOPs, `ranges` to CPU addresses, aliases; host tests,
  fuzz target `dtb`, raspi4b.
- Console from `/chosen/stdout-path`, else the first enabled PL011 (`platform/dtb.rs`); nothing
  is written before it is known (`main.rs`, `arch/aarch64/console.rs`): virt's UART address is
  RAM on the Pi.
- Device registers mapped from the DTB (`BootInfo::mmio`, `mm/mmu.rs`); virt's blanket first
  GiB only on virt (`arch::mmu::platform_mmio`).
- `/memreserve/` and `/reserved-memory` kept out of the heap (`BootInfo::reserved`,
  `mm/heap.rs`): the firmware's spin table at 0..4 KiB.
- Spin-table SMP (`cpu-release-addr` ← `_secondary_spin`; `arch/aarch64/smp.rs`, `boot.S`).
- Reset and power-off without PSCI through the PM watchdog, Linux's `bcm2835_wdt` sequence
  (`arch/aarch64/power.rs`): QEMU exits on power-off, a panic reboots.
- In-RAM upgrades refused without PSCI once other cores run (`kexec::unavailable`; boot line
  `image :`).

Tests: `SMOKE_CASES=raspi scripts/smoke-test.sh` (docs/lab-tests.md), and every aarch64 case
with `QEMU_ACCEL=tcg QEMU_GIC=2`. QEMU's `raspi4b` (`QEMU_MACHINE=raspi4b`, TCG only) has the
BCM2711's GIC, UARTs, spin table and PM block but **no PCIe and no Ethernet**: the network
needs the real board.

## 3. Steps

1. ✅ GICv2 (QEMU virt `gic-version=2`; an in-RAM upgrade found the stale running priority).
2. ✅ Boot on the Pi's firmware in QEMU: device tree reader, console, MMIO, reserved memory,
   spin table, PM reset / power-off.
3. ✅ Test harness: `QEMU_MACHINE=raspi4b`, the CM4 DTB pinned (`scripts/lab/fetch-pi-dtb.sh`),
   smoke case `raspi` with negative controls.
4. Non-coherent DMA: cache clean / invalidate around descriptors and packet buffers
   (`mm/dma.rs` assumes coherent DMA, true for QEMU and the apu4, likely not for the BCM2711's
   PCIe). Needed before any NIC works on the Pi.
5. Broadcom PCIe host driver: link up, config space through its index window, the inbound
   window (`dma-ranges`) that limits where the NIC may DMA; INTx through the GIC.
6. The 82576 on real hardware (PHY, EEPROM, link), then routed traffic.
7. On the board: serial console (USB-TTL on GPIO 14/15), `config.txt`, first boot. Then the
   hardware watchdog (the PM block, `WDOG`), the RNG (`iproc-rng200`), the IO board's RTC
   (PCF85063A on I2C), storage (eMMC / SD through SDHCI).
8. In-RAM upgrades with the Pi's firmware: a holding pen for the cores (they cannot be turned
   off without PSCI), or boot through UEFI firmware, which has PSCI.

## 4. Booting on the board (planned, not tried)

`config.txt` on the boot partition: `arm_64bit=1`, `kernel=leatos.img` (the flat Image:
`llvm-objcopy -O binary`), `enable_uart=1`, and `dtoverlay=disable-bt` on a CM4 with
wireless so the PL011 is on GPIO 14/15 (else `/chosen/stdout-path` names the mini UART, which
leatos does not drive: it falls back to the first enabled PL011). The firmware loads the
kernel at 0x80000 or 0x200000; the kernel is position independent (docs/uefi-and-pie.md).
