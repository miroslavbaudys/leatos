# Boot flow, memory, interrupts (QEMU aarch64 `virt`)

This document covers aarch64. The x86_64 side (PVH / Multiboot2 entry,
ACPI, LAPIC, MSI-X) is in `docs/safety-and-portability.md` §3, secondary
cores in `docs/smp.md`.

## Physical memory map (relevant parts)

| Address | What | Mapped as |
|---|---|---|
| `0x0800_0000` | GICv3 distributor (GICD) | Device |
| `0x080a_0000` | GICv3 redistributors (GICR) | Device |
| `0x0900_0000` | PL011 UART (console) | Device |
| `0x0901_0000` | PL031 RTC (not mapped, not used) | — |
| `0x0a00_0000` | 32 × virtio-mmio slots | Device |
| `0x1000_0000` | PCIe 32-bit MMIO window (751 MiB), where we assign BARs | Device |
| `0x3eff_0000` | PCIe PIO window (unused) | Device |
| `0x4000_0000` | **RAM start**: QEMU puts the DTB here (reserves up to 1 MiB) | Normal RO |
| `0x4020_0000` | **kernel image** (`KERNEL_BASE` in `kernel/linker.ld`; link address, runs wherever loaded) | per section |
| RAM around the kernel, DTB and boot module | kernel heap | Normal RW |
| `0x40_1000_0000` | PCIe ECAM (256 MiB) | Device |
| `0x80_0000_0000` | PCIe 64-bit MMIO window: **not reachable** with a 39-bit VA; not used | — |

Always take addresses from the DTB (`kernel/src/platform/dtb.rs`) rather than
hard-coding them. The table above is for orientation only.

## Kernel image layout (`kernel/linker.ld`)
Every boundary is page-aligned so permissions can be applied per section:

```
.text (RX) | .rodata (RO) | .data .bss boot-L1-table (RW)
| guard | exception stack 16 KiB (SP_EL1) | guard | kernel stack 256 KiB (SP_EL0) |
__kernel_end → heap
```

## Boot sequence
`kernel/src/arch/aarch64/boot.S`:
1. QEMU (or `leatos-efi`, or kexec) jumps to `_start` on the boot core with the
   MMU off. Secondary cores stay off until PSCI `CPU_ON`.
2. If running at EL2 (TCG with `virtualization=on`, the Raspberry Pi), drop to EL1
   (macro `el2_to_el1`, also for the secondary cores). It sets every register EL1 depends on
   (`SCTLR_EL1`, `CPTR_EL2`, `VMPIDR_EL2`, `ICC_SRE_EL2`, ...) rather than trust what the
   firmware left. Under HVF the core already starts at EL1.
3. Enable FP/SIMD (rustc emits NEON instructions) and set SCTLR_EL1 to a known value.
4. **Two stacks:** SP_EL1 is the exception stack. Then `msr spsel, #0`, and SP_EL0
   becomes the kernel stack. The kernel runs in "EL1t" mode, so every
   exception switches to SP_EL1. That's why a kernel stack overflow can still be reported.
5. Zero `.bss`, apply the relocations (`R_AARCH64_RELATIVE`, docs/uefi-and-pie.md), then
   build a **coarse identity map** (one L1 table, 1 GiB blocks: the kernel's and the DTB's
   GiB Normal, everything else Device; the RAM banks after discovery),
   invalidate stale cache lines and turn on the MMU and caches. **This is
   required before running Rust code**: with the MMU off, all memory is Device,
   so unaligned accesses and atomic exclusives can fault on real cores (HVF).
6. Install `VBAR_EL1` and call `kernel_main(x0)`.

`kernel/src/main.rs` (`kmain`, called by `arch::aarch64::kernel_main`):
7. Start the clock, discover hardware from the DTB (**no heap use before `heap::init`**), print the report.
8. `heap::init`: the RAM bank's gaps around the kernel, the DTB, the boot module and the
   firmware's reserved RAM, then the DTB's other RAM banks (the Pi's RAM above 1 GiB). The
   upgrade staging area comes off the highest gap of 128 MiB or more above the kernel, and the
   persistent log keeps out if it would cost that gap (`boot_image::ram`, host tests).
9. `mmu::init`: build **4 KiB-granular** tables from the heap and switch TTBR0
   (MMU off → swap → TLB flush → MMU on, which avoids break-before-make
   conflicts). It also sets **SCTLR.WXN**. Permissions: `.text` RX, `.rodata` and
   DTB RO, everything writable is XN, guard pages unmapped, MMIO Device+XN.
10. `arch::irqchip::init` (GICv3 or GICv2), `timer::init_irq`, hybrid-idle spin
    window, unmask IRQs, console RX interrupt.
11. `smp::start`: secondary cores (docs/smp.md). One that does not come online within 500 ms
    ends it. It may still run, so a kexec stops it first (x86_64, INIT) or is refused (aarch64:
    `kexec::unavailable`; `smp::released` counts it, `smp::online` does not).
12. Packet pool, `pci::init`: scan ECAM and assign memory BARs from the
    32-bit window.
13. Store (`store::open`), hardware watchdog probe + early arm,
    `upgrade::boot` (the stored-kernel loader, docs/upgrades.md), `config::load`.
14. `net::stack::bring_up` (NICs, datapath and `svc` tasks), self-tests,
    `watchdog::start`, then `executor::run()`.

## Unaligned accesses (aarch64)
`aarch64-unknown-none` sets `+strict-align`: rustc then reads a `u32` of a packet as four bytes.
Only code running with the MMU off needs that, and here that is assembly (`boot.S`, `kexec.S`).
`.cargo/config.toml` turns it off: Rust code runs with the MMU on, RAM is Normal memory (cacheable,
or non-cacheable for the DMA pool), `SCTLR_EL1.A` is clear. **Device memory still faults on an
unaligned access**: go through `mmio::Region` (volatile, aligned), never a slice or `memcpy`.
The precompiled `memcpy` and `memmove` keep the old code (8 bytes a step, single bytes when
misaligned), so `arch/aarch64/mem.S` replaces them: NEON registers, 64 bytes a step; a frame of
1514 bytes takes 16 instead of 51 ns aligned, 17-20 instead of 130 misaligned (QEMU / HVF on an
M-series Mac). The forwarding path hardly copies: no change there. Checked at every boot
(`copy self-test`).

Release build at 8f5acf7, QEMU / HVF on an M-series Mac, `fwd_bench=10 wg_bench=10`, median of 4
alternating runs of each run's best round:

| | strict (before) | unaligned | |
|---|---|---|---|
| forwarder | 96 ns | 53 ns | −45 % |
| forwarder + CAKE, sparse | 216 ns | 148 ns | −32 % |
| VLAN push + pop | 7.5 ns | 3 ns | −60 % |
| WireGuard seal, 1420 B | 2315 ns | 1784 ns | −23 % |

On the Raspberry Pi CM4 (Cortex-A72, 1500 MHz, 2026-12-21, before `mem.S`), median of 3 passes:

| | strict (before) | unaligned | |
|---|---|---|---|
| forwarder | 941 ns | 663 ns | −30 % |
| forwarder + CAKE, sparse | 1714 ns | 1256 ns | −27 % |
| forwarder + CAKE, bulk | 1436 ns | 950 ns | −34 % |
| VLAN push + pop | 50 ns | 12 ns | −76 % |
| WireGuard seal, 1420 B | 17.7 µs | 12.5 µs | −29 % |

rustc calls the flag unstable and will refuse it in a later release (rust-lang/rust#162235). The
toolchain is not pinned: the build will fail then, and `rust-toolchain.toml` can name the last
good version (1.100.1 works) until there is another way. Never set `target-cpu=cortex-a72`
instead: it also enables the AES and SHA-2 instructions, which the Raspberry Pi's BCM2711 is not
known to have.

## Exceptions and interrupts
- **Vector table** (`boot.S`): entry 1 (IRQ, current EL, SP0) is the normal
  IRQ path. Every other entry is fatal and goes to `rust_exception`, which decodes
  ESR (exception class, data/instruction abort status, read/write) and names
  guard-page hits.
- **IRQ path** (`arch/aarch64/boot.S` → `arch/aarch64/exceptions.rs` → `irq::dispatch`): `irq_entry` saves x0–x18, x29, x30, ELR, SPSR, FPCR, FPSR and
  **all q0–q31** (720-byte frame on SP_EL1), calls `rust_irq`, and restores.
  `rust_irq` loops acknowledge (ICC_IAR1) → `irq::dispatch` (runs the
  registered action, then signals its `IrqEvent`) → EOI, until a spurious
  INTID is returned. An INTID with no handler is disabled.
- **Handler rules:** acknowledge the device and set an atomic flag. No
  allocation, no printing, no locks shared with thread context.
- **GICv3:** all interrupts are Group 1 NS at priority `0xa0`, PMR `0xff`,
  affinity routing; each SPI is routed to the core that unmasks it
  (`GICD_IROUTER`, so a NIC's interrupt lands on its RX core). The
  redistributor is found by walking GICR frames and matching affinity
  (one 64-bit `GICR_TYPER` read, see docs/smp.md "HVF note").
- **GICv2** (GIC-400: Raspberry Pi 4 / CM4; QEMU `gic-version=2`, TCG only, its default):
  `arch::irqchip` picks it when the DTB has no `arm,gic-v3` node. Groups as firmware left them
  (as Linux), priority `0xa0`, each SPI targeted (`GICD_ITARGETSR`) at the core that unmasks it,
  IPIs through `GICD_SGIR` with each core's CPU-interface bit, `ack` / `eoi` through the banked
  `GICC` without a lock. At most 8 cores. Each core's set-up first ends what a previous kernel
  left active (EOI, `GICC_APR` cleared): CPU_ON does not reset a GICv2 CPU interface, and a core
  parked inside the stop IPI's handler before a kexec kept that IPI's running priority.

## Timers
The EL1 **virtual** timer (INTID 27, read from the DTB) runs **tickless**:
`CNTV_CVAL_EL0` holds the earliest deadline from a `BTreeMap`, or the timer is
off. The IRQ only masks the timer and sets `FIRED`; `timer::process()`
(thread context) wakes expired `Sleep` futures and re-arms the comparator.
A dropped `Sleep` leaves the comparator as it is: the next one sets it, or it
fires once for nothing and `process()` sets it (self-test: `dropped sleeps`).
On virtual machines, **hybrid idle** arms the comparator 4 ms early and
spins out the rest of the wait (see bufferbloat-cake.md §3.2).

## Power off
`arch::power` uses PSCI `SYSTEM_OFF` (`0x8400_0008`) through the conduit
named in the DTB (`hvc` on QEMU virt), or without PSCI the BCM2711's PM
block (docs/raspberry-pi.md). The `smoke-test` feature uses it so automated
runs exit.

## Known limits
- The 64-bit PCIe window (512 GiB) is outside the 39-bit VA: BARs firmware put there move to
  the 32-bit window (`pci.rs`). RAM up to `-m 4G` is checked. Moving to a 48-bit VA (start at
  L0) is a small change once it's needed.
- PCI: bus 0 only in practice (bridges are listed but not configured), no
  I/O BARs. Devices interrupt by MSI-X (on aarch64 through a GICv2m or the
  CM4's PCIe controller, docs/msi-x-arm.md) or are polled.
- The stack was 64 KiB until M2: NIC bring-up in debug builds overflowed it.
  The guard page caught this cleanly.
