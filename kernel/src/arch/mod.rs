//! Architecture backends. Neutral code may only use the API below, never
//! `core::arch`, `asm!` or arch-specific crates (see
//! docs/safety-and-portability.md). Each backend provides:
//!
//! - `discover(boot_arg) -> Result<BootInfo, &str>`: firmware → platform info
//! - `cpu`: `privilege_level`, `core_id` (this core's `smp` index), `irq_enable`,
//!   `irq_disable`, `wait_for_interrupt`, `halt` (smoke builds: power off),
//!   `park` (stop this core only), `hw_random_source() -> Option<&str>` +
//!   `hw_random(source) -> Option<u64>` (a CPU random instruction we trust:
//!   x86_64 RDSEED / RDRAND, not on AMD family 15h/16h; aarch64: none),
//!   `dma_barrier` (order descriptor accesses against device DMA and MMIO),
//!   `dma_to_device` / `dma_from_device` (cache maintenance around
//!   non-coherent DMA on the CPU's address, the Pi's GENET; no-ops on
//!   x86_64), `dma_from_device_start` (the same without its barrier, for
//!   several buffers with one), `dcache_line` (the smallest data cache line),
//!   `cycle_counter_init() -> bool` (start this core's cycle counter, if it
//!   has one), `cycles`, and with `AWAKE_COUNTER` `awake_ticks` (the timer
//!   ticks the core was awake, counted by the CPU: x86_64)
//! - `console`: `init(base)`, `write_str`, `emergency_write_str`; receive:
//!   `rx_irq_setup(&BootInfo) -> Option<(intid, Trigger)>` (route the UART's
//!   RX interrupt, masked), `rx_irq_enable`, `rx_drain_irq(push)` (IRQ
//!   context: FIFO → `push`, try-lock only), `rx_drain_thread(push)` (the
//!   polled fallback, IRQs masked); `TEXT_SCREEN` (the legacy VGA text
//!   buffer's address, x86_64 only) and `text_cursor(pos)`
//! - `kbd`: the screen's keyboard (x86_64: PS/2 on the i8042; aarch64: none):
//!   `init() -> bool` (found), `irq_setup(&BootInfo)`, `irq_enable`,
//!   `drain_irq(push)` / `drain_thread(push)` (typed bytes → `push`, as the
//!   console's receive side)
//! - `irqchip`: `init(&BootInfo)`, `enable(intid, Trigger)`, `disable(intid)`;
//!   the backend's IRQ entry calls `crate::irq::dispatch(intid)`. MSI-X:
//!   `msi_vector(n)` (the n-th device vector, if the platform delivers
//!   MSI-X; `MSI_VECTOR_COUNT` of them, 0 without MSI-X),
//!   `msi_message(vector, core)` (address/data to program, delivered to
//!   `core`), and
//!   `attach_msix(vector, entry)` (the table entry that enable/disable
//!   unmask/mask). SMP: `IPI_INTID`, `init_secondary()` (this core's
//!   interface), `send_ipi(core)` (wake/stop IPI)
//! - `smp`: `start(core, hw_id, exc_stack_top, stack_top)` (start a
//!   secondary core, which then calls `crate::smp::secondary_main`;
//!   aarch64: PSCI `CPU_ON`, or the spin table of `BootInfo::cpu_release`),
//!   `cores_stoppable()` (false with a spin table: the other cores start
//!   after `upgrade::boot` then, so a stored kernel can be entered)
//! - `timer`: `ONE_COUNTER` (all cores read the same one), `frequency`,
//!   `frequency_source` (where it came from, and an independent
//!   measurement if there is one), `ticks`, `ticks_ordered` (after
//!   every earlier instruction: cross-core comparisons), `set_deadline`, `stop`,
//!   `mask_from_irq`
//! - `mmu`: descriptor encoding (`LEVELS`, `TOP_LEVEL_SHIFT`, `VA_BITS`,
//!   `block_allowed`, `is_valid`, `is_table`, `desc_addr`, `table_desc`,
//!   `leaf_desc`), `platform_mmio(&BootInfo)` (device ranges mapped whole:
//!   x86_64 the APICs, aarch64 QEMU virt's first GiB, boards none; the rest
//!   comes from `BootInfo::mmio`), `unsafe fn activate(root)`,
//!   `sync_tables` (after adding entries to the live tables)
//! - `serial2`: the guest agent's UART (x86_64: COM2 0x2f8, ISA IRQ 3;
//!   aarch64: none): `init() -> bool` (found), `irq_setup(&BootInfo)`,
//!   `mask_from_irq` / `unmask` (the receive interrupt at the device,
//!   NAPI-style), `read() -> Option<u8>`, `write(&[u8])`
//! - `pci`: legacy config ports (x86_64 mechanism #1, 0xCF8/0xCFC; aarch64:
//!   uninhabited stand-ins): `probe()`, `PortCam` (`ConfigurationAccess`),
//!   `PortDword::new(df, offset)` with `read32()` / `write8(i, v)`
//! - `power`: `init(PowerMethod, pm_block)` (aarch64: the Pi's PM block,
//!   its watchdog's, with or without PSCI; x86_64 ignores it), `off() -> !`, `reset() -> !`; the power
//!   button: `button_init() -> Result<&str, &str>` (armed: how; or why
//!   not), `button_pressed() -> bool` (polled, clears the press; x86_64:
//!   the ACPI fixed event; aarch64: none yet)
//! - `rtc`: `present() -> bool`, `read() -> Option<wallclock::DateTime>`,
//!   `write(&DateTime)` (its first second ends 500 ms after it returns): the
//!   battery-backed clock in UTC (x86_64: CMOS; aarch64: none). `wallclock`
//!   goes through `crate::rtc`, which prefers a board's chip from the DTB
//! - `watchdog`: `probe(smbus_rev) -> Option<Box<dyn HwWatchdog>>`: a
//!   chipset watchdog (x86_64: the AMD FCH's, given the revision of its
//!   SMBus function; aarch64: none)
//! - `kexec`: `SUPPORTED`, `unavailable() -> Option<&str>` (why not now:
//!   aarch64 without PSCI with cores started), `SCRATCH_SIZE`,
//!   `exec(flat, dst, entry, cmdline, scratch) -> !` (enter a new kernel in
//!   RAM), `is_free_ram(start, len)` (inside one region the firmware's
//!   memory map calls available RAM)
//! - `load_offset() -> isize`: where the kernel runs minus where it was
//!   linked (computed by `boot.S`'s relocation pass, docs/uefi-and-pie.md)
//!
//! `cargo kcheck-x86` type-checks neutral code against the x86_64 stubs.

#[cfg(target_arch = "aarch64")]
#[allow(unsafe_code)] // the arch backend is the main unsafe audit surface
mod aarch64;
#[cfg(target_arch = "aarch64")]
pub use aarch64::*;

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)] // the arch backend is the main unsafe audit surface
mod x86_64;
#[cfg(target_arch = "x86_64")]
pub use x86_64::*;
