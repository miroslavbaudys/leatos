//! Arch-neutral description of the machine, filled in by a firmware
//! backend: DTB (aarch64 QEMU virt; with Multiboot2 info beside it from
//! `leatos-efi` or kexec) or PVH start info / Multiboot2 info + ACPI
//! (x86_64).
//!
//! Discovery runs **before the heap exists**, so these types are plain
//! `Copy` data with fixed-size arrays and no allocation.

#[cfg(target_arch = "aarch64")]
#[allow(unsafe_code)] // reads the firmware DTB blob through a raw pointer
pub mod dtb;

#[cfg(target_arch = "x86_64")]
pub mod acpi;
#[allow(unsafe_code)] // the one constructor that views firmware memory as bytes
pub mod phys;
// Multiboot2 info: x86_64 from Limine / leatos-efi / kexec; aarch64 from
// leatos-efi and kexec in x1 (docs/uefi-and-pie.md §1.4).
pub mod multiboot2;
#[cfg_attr(target_arch = "aarch64", allow(dead_code))] // PVH itself is x86_64; its helpers are shared
pub mod pvh;

use crate::println;

/// Interrupt controller description.
#[derive(Clone, Copy, Debug)]
pub enum IrqChipInfo {
    GicV3 {
        gicd: usize,
        gicr: usize,
        gicr_size: usize,
    },
    /// GICv2 (GIC-400): distributor and CPU interface.
    GicV2 { gicd: usize, gicc: usize },
    /// x86: local APIC (xAPIC MMIO) and the first IOAPIC.
    #[allow(dead_code)] // fields are read by the x86_64 backend only
    Apic {
        lapic: usize,
        ioapic: Option<(usize, u32)>,
        /// COM1's IRQ: (GSI, MPS INTI flags), see `acpi::Acpi::com1`.
        com1: (u32, u16),
        /// The PS/2 keyboard's IRQ, the same way (`acpi::Acpi::kbd`).
        kbd: (u32, u16),
        /// COM2's IRQ (`acpi::Acpi::com2`).
        com2: (u32, u16),
    },
}

/// How to power the machine off.
#[derive(Clone, Copy, Debug)]
pub enum PowerMethod {
    PsciHvc,
    PsciSmc,
    /// No PSCI (the Raspberry Pi's own firmware): reset and power-off
    /// through the BCM2835/2711 power-management block's watchdog.
    #[allow(dead_code)] // read by the aarch64 backend only
    Bcm2835Pm { base: usize },
    /// ACPI S5 (soft off): write `SLP_TYP | SLP_EN` to the PM1 control
    /// register(s) (I/O ports from the FADT, `SLP_TYP` from the DSDT `\_S5`).
    #[allow(dead_code)] // fields are read by the x86_64 backend only
    AcpiS5 {
        pm1a_cnt: u16,
        pm1b_cnt: u16,
        slp_typ_a: u16,
        slp_typ_b: u16,
        /// PM1 event blocks and their length (the power button's status
        /// and enable bits), and whether the button is the fixed event.
        pm1a_evt: u16,
        pm1b_evt: u16,
        pm1_evt_len: u8,
        fixed_power_button: bool,
    },
}

/// A CPU-visible window that the PCIe host bridge forwards to the bus.
#[derive(Clone, Copy, Debug)]
pub struct PciWindow {
    /// Address as seen on the PCI bus (what goes into BARs).
    pub pci_addr: u64,
    /// Address as seen by the CPU.
    pub cpu_addr: u64,
    pub size: u64,
}

/// One legacy-INTx routing entry: (device address bits, pin) → interrupt.
#[derive(Clone, Copy, Debug, Default)]
pub struct IntxRoute {
    /// PCI `phys.hi` bits (bus/device/function), already masked.
    pub addr_hi: u32,
    /// INTA..INTD = 1..4, already masked.
    pub pin: u8,
    pub intid: u32,
}

pub const MAX_INTX_ROUTES: usize = 32;

#[derive(Clone, Copy, Debug)]
pub struct IntxMap {
    pub mask_hi: u32,
    pub mask_pin: u8,
    pub routes: [IntxRoute; MAX_INTX_ROUTES],
    pub len: usize,
}

impl IntxMap {
    pub const EMPTY: Self = Self {
        mask_hi: 0,
        mask_pin: 0,
        routes: [IntxRoute {
            addr_hi: 0,
            pin: 0,
            intid: 0,
        }; MAX_INTX_ROUTES],
        len: 0,
    };

    /// Interrupt for a function at `bus:dev.func` using `pin` (1 = INTA).
    pub fn lookup(&self, bus: u8, dev: u8, func: u8, pin: u8) -> Option<u32> {
        let hi = (bus as u32) << 16 | (dev as u32) << 11 | (func as u32) << 8;
        let (hi, pin) = (hi & self.mask_hi, pin & self.mask_pin);
        self.routes[..self.len]
            .iter()
            .find(|r| r.addr_hi == hi && r.pin == pin)
            .map(|r| r.intid)
    }
}

/// The BCM2711's GENET v5 Ethernet MAC (the Pi 4 / CM4's own port,
/// `drivers::genet`) from the DTB.
#[derive(Clone, Copy, Debug)]
pub struct GenetInfo {
    /// Registers (CPU address, length).
    pub regs: (usize, usize),
    /// GIC INTID of its first interrupt (`INTRL2_0`: the default ring).
    pub intid: u32,
    /// The PHY's MDIO address (`phy-handle`'s `reg`).
    pub phy_addr: u8,
    pub phy_mode: PhyMode,
    /// `local-mac-address` (the firmware fills it in).
    pub mac: Option<[u8; 6]>,
}

/// The I2C bus of the CM4 IO board's RTC (PCF85063A, `crate::rtc`): the
/// BSC controller and the GPIO pins its mux selects for the bus named
/// `i2c_csi_dsi` (GPIO 44/45), from the DTB.
#[derive(Clone, Copy, Debug)]
pub struct RtcI2cInfo {
    /// The BSC controller's registers (CPU address, length).
    pub bsc: (usize, usize),
    /// The GPIO block's registers (CPU address, length).
    pub gpio: (usize, usize),
    /// SDA, SCL and their pin function (`brcm,function`: the `GPFSEL` code).
    pub pins: [u8; 2],
    pub function: u8,
    /// The mux's other pins for the same controller (GPIO 0/1), set back
    /// to inputs so only the RTC's pins drive the bus.
    pub other_pins: Option<[u8; 2]>,
}

/// RGMII clock delays (`phy-mode`): who adds the 2 ns on RXC / TXC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PhyMode {
    /// Neither the PHY (the board does).
    Rgmii,
    /// The PHY on both clocks.
    RgmiiId,
    /// The PHY on RXC (the CM4).
    RgmiiRxid,
    /// The PHY on TXC.
    RgmiiTxid,
}

/// How PCI config space is reached.
#[derive(Clone, Copy, Debug)]
pub enum PcieAccess {
    /// The ECAM window (bus 0's address, size).
    Ecam { base: usize, size: usize },
    /// No ECAM: the legacy ports (x86 mechanism #1, `arch::pci::PortCam`;
    /// QEMU `pc` / i440fx, no ACPI MCFG).
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    Ports,
    /// The BCM2711's host controller (`drivers::bcm2711_pcie`): its
    /// registers, and the cards' window on RAM (`dma-ranges`), where DMA
    /// is not cache-coherent.
    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    Bcm2711 { regs: (usize, usize), dma: PciWindow },
}

#[derive(Clone, Copy, Debug)]
pub struct PcieInfo {
    pub access: PcieAccess,
    pub bus_start: u8,
    pub bus_end: u8,
    /// 32-bit non-prefetchable MMIO window, used for BAR assignment.
    pub mem32: Option<PciWindow>,
    pub intx: IntxMap,
}

impl PcieInfo {
    pub fn ports(&self) -> bool {
        matches!(self.access, PcieAccess::Ports)
    }

    /// The registers to map (start, length).
    pub fn mmio(&self) -> Option<(usize, usize)> {
        match self.access {
            PcieAccess::Ecam { base, size } => Some((base, size)),
            PcieAccess::Bcm2711 { regs, .. } => Some(regs),
            PcieAccess::Ports => None,
        }
    }
}

/// What the kernel needs to know about the machine.
#[derive(Clone, Copy, Debug)]
pub struct BootInfo {
    /// Human-readable firmware source, e.g. "dtb @ 0x40000000 (1048576 bytes)".
    pub firmware: (&'static str, usize, usize),
    pub cpus: usize,
    /// Hardware ID of each core (aarch64: MPIDR affinity from the DTB;
    /// x86_64: local APIC ID from the MADT), boot core first.
    pub cpu_ids: [u64; crate::smp::MAX_CORES],
    /// (start, size) of the RAM bank that contains the kernel.
    pub ram: (usize, usize),
    /// The other RAM banks (aarch64 DTB `/memory`: the Pi's RAM above its
    /// VideoCore hole), heap only (`mm::heap`); with a firmware memory
    /// map (Multiboot2 info) those it has as free RAM ([`free_banks`]);
    /// none on x86_64.
    pub ram_extra: [Option<(usize, usize)>; MAX_RAM_EXTRA],
    pub console_base: Option<usize>,
    /// The console UART's interrupt (aarch64: GIC INTID from the DTB;
    /// x86_64: `None`, COM1's comes with `IrqChipInfo::Apic`).
    pub console_irq: Option<u32>,
    pub power: PowerMethod,
    pub irqchip: Option<IrqChipInfo>,
    /// Interrupt ID of the per-CPU timer used for tickless deadlines.
    pub timer_intid: u32,
    pub pcie: Option<PcieInfo>,
    /// The Pi's own Ethernet (aarch64 DTB); `None` elsewhere.
    pub genet: Option<GenetInfo>,
    /// The CM4 IO board's RTC bus (aarch64 DTB); `None` elsewhere.
    pub rtc_i2c: Option<RtcI2cInfo>,
    /// The BCM2711's RNG registers (aarch64 DTB `brcm,bcm2711-rng200`).
    pub rng200: Option<(usize, usize)>,
    /// The Broadcom PM block (aarch64 DTB, the Pi), with or without PSCI:
    /// its watchdog is the hardware watchdog either way.
    pub pm_block: Option<usize>,
    /// The BCM2711's eMMC controller (`emmc2`, aarch64 DTB): the CM4's eMMC.
    pub emmc: Option<EmmcInfo>,
    /// The Raspberry Pi firmware's mailbox (aarch64 DTB).
    pub pi_firmware: Option<PiFirmware>,
    /// The BCM2711's temperature sensor (the AVS monitor, aarch64 DTB).
    pub avs_temp: Option<AvsTemp>,
    /// Running under a hypervisor (QEMU `virt`): enables hybrid idle.
    pub virtual_machine: bool,
    /// The hypervisor is KVM (x86_64: CPUID's hypervisor leaf; aarch64: not
    /// known, false). KVM wakes an idle vCPU in microseconds: no hybrid idle.
    pub kvm: bool,
    /// Kernel command line (DTB `/chosen/bootargs`; QEMU `-append`).
    pub bootargs: &'static str,
    /// The first boot module (start, length): the install image Limine or
    /// QEMU `-initrd` loaded (docs/install.md §3.2). Kept out of the heap
    /// (`mm::heap::regions`), mapped read-only, read via `mm::heap::module`.
    pub module: Option<(usize, usize)>,
    /// Firmware data the kernel still reads after discovery (start,
    /// length): aarch64 the DTB (`bootargs` points into it), which a loader
    /// may put after the kernel (QEMU with an arm64 Image, U-Boot). Kept out
    /// of the heap like the module and mapped read-only. x86_64: none (its
    /// firmware data is copied during discovery).
    pub keep: Option<(usize, usize)>,
    /// The screen the boot loader set up (x86_64 Multiboot2 tag 8: a
    /// linear framebuffer, or EGA text): `drivers::screen` draws the
    /// console there.
    pub framebuffer: Option<boot_image::multiboot2::Framebuffer>,
    /// Device registers the firmware tables name, at CPU addresses (start,
    /// length): the console, the interrupt controller, the reset block.
    /// `mm::mmu` maps those `arch::mmu::platform_mmio` does not cover.
    pub mmio: [Option<(usize, usize)>; MAX_MMIO],
    /// RAM the firmware keeps (start, length): DTB `/memreserve/` and
    /// `/reserved-memory`. Left out of the heap and unmapped.
    pub reserved: [Option<(usize, usize)>; MAX_RESERVED],
    /// Reserved regions that did not fit in `reserved` (reported).
    pub reserved_dropped: usize,
    /// Per core (as `cpu_ids`): the spin-table release address it polls
    /// for its entry point, 0 = started by PSCI (aarch64 DTB
    /// `enable-method = "spin-table"`; x86_64: unused).
    pub cpu_release: [u64; crate::smp::MAX_CORES],
}

/// An SDHCI the device tree names (the BCM2711's `emmc2`).
#[derive(Clone, Copy, Debug)]
pub struct EmmcInfo {
    /// Registers (CPU address, length).
    pub regs: (usize, usize),
    /// Its clock when the controller's capabilities state none: the Pi's
    /// firmware runs `emmc2` at 100 MHz (`vcgencmd measure_clock emmc2`).
    pub base_hz: u64,
}

/// The Raspberry Pi firmware's mailbox (DTB `brcm,bcm2835-mbox`).
#[derive(Clone, Copy, Debug)]
pub struct PiFirmware {
    /// Registers (CPU address, length).
    pub mbox: (usize, usize),
    /// How the VideoCore sees RAM (the mailbox bus's `dma-ranges`): bus
    /// address, CPU address, length.
    pub dma: (u64, u64, u64),
    /// `/chosen/bootloader/tryboot`: whether the firmware started this boot
    /// by tryboot (`None`: not stated, e.g. QEMU).
    pub tryboot: Option<bool>,
}

/// The BCM2711's temperature sensor (DTB `brcm,bcm2711-thermal`, in the
/// AVS monitor's registers): milli-°C = `slope` × code + `offset`.
#[derive(Clone, Copy, Debug)]
pub struct AvsTemp {
    /// The AVS monitor's registers (CPU address, length).
    pub regs: (usize, usize),
    pub slope: i32,
    pub offset: i32,
}

/// Entries of [`BootInfo::mmio`]: the Pi needs 11 (console, PM, the GIC's
/// two, GENET, the RTC's I2C controller and GPIO, RNG, eMMC, mailbox, AVS
/// monitor); more panics at boot (an unmapped device would fault later,
/// far from the cause).
pub const MAX_MMIO: usize = 16;
/// Entries of [`BootInfo::reserved`].
pub const MAX_RESERVED: usize = 4;
pub const MAX_RAM_EXTRA: usize = 3;

pub type Banks = [Option<(usize, usize)>; MAX_RAM_EXTRA];

/// The `banks` that lie whole in one available (type 1) entry of `mmap`.
pub fn free_banks(banks: Banks, mmap: &[pvh::MmapEntry]) -> Banks {
    banks.map(|b| {
        b.filter(|&(s, l)| {
            let (s, e) = (s as u64, (s + l) as u64);
            mmap.iter().any(|&(base, len, kind)| kind == 1 && base <= s && e <= base + len)
        })
    })
}

impl BootInfo {
    /// The end of the highest RAM bank.
    pub fn ram_end(&self) -> u64 {
        let banks = self.ram_extra.iter().flatten().chain([&self.ram]);
        banks.map(|&(s, len)| (s + len) as u64).max().unwrap_or(0)
    }

    pub fn print(&self) {
        let (kind, addr, size) = self.firmware;
        println!("  firmware        : {kind} @ {addr:#x} ({size} bytes)");
        println!("  cpus            : {}", self.cpus);
        println!(
            "  ram             : {:#x}..{:#x} ({} MiB)",
            self.ram.0,
            self.ram.0 + self.ram.1,
            self.ram.1 >> 20
        );
        for (s, l) in self.ram_extra.into_iter().flatten() {
            println!("  ram             : {s:#x}..{:#x} ({} MiB, heap only)", s + l, l >> 20);
        }
        let (start, end) = (crate::mm::sym::kernel_start(), crate::mm::sym::kernel_end());
        let offset = crate::arch::load_offset();
        println!(
            "  kernel          : {start:#x}..{end:#x} (linked at {:#x}, offset {}{:#x})",
            start.wrapping_sub(offset as usize),
            if offset < 0 { "-" } else { "+" },
            offset.unsigned_abs()
        );
        for (start, len) in self.reserved.iter().flatten() {
            println!("  reserved        : {start:#x}..{:#x} (firmware)", start + len);
        }
        if self.reserved_dropped > 0 {
            println!(
                "  reserved        : {} more region(s) NOT kept out of the heap",
                self.reserved_dropped
            );
        }
        if self.cpu_release.iter().any(|&r| r != 0) {
            println!("  smp method      : spin-table");
        }
        match self.console_base {
            Some(b) => println!("  console         : {b:#x}"),
            None => println!("  console         : default address"),
        }
        match self.power {
            PowerMethod::Bcm2835Pm { base } => {
                println!("  power           : BCM2835 PM watchdog {base:#x} (no PSCI)")
            }
            p => println!("  power           : {p:?}"),
        }
        if let (Some(base), PowerMethod::PsciHvc | PowerMethod::PsciSmc) = (self.pm_block, self.power) {
            println!("  pm block        : {base:#x} (its watchdog; resets through PSCI)");
        }
        println!(
            "  machine         : {}",
            if self.kvm {
                "virtual machine (KVM)"
            } else if self.virtual_machine {
                "virtual machine"
            } else {
                "physical"
            }
        );
        if let Some((s, l)) = self.module {
            println!("  boot module     : {s:#x}..{:#x} ({} KiB)", s + l, l >> 10);
        }
        if let Some(fb) = self.framebuffer {
            println!(
                "  framebuffer     : {:#x} {}x{} {} bpp, type {}",
                fb.addr, fb.width, fb.height, fb.bpp, fb.kind
            );
        }
        if !self.bootargs.is_empty() {
            println!("  bootargs        : {}", crate::config::Redacted(self.bootargs));
        }
        match self.irqchip {
            Some(IrqChipInfo::GicV3 { gicd, gicr, .. }) => {
                println!("  irqchip         : GICv3, gicd {gicd:#x}, gicr {gicr:#x}")
            }
            Some(IrqChipInfo::GicV2 { gicd, gicc }) => {
                println!("  irqchip         : GICv2, gicd {gicd:#x}, gicc {gicc:#x}")
            }
            Some(IrqChipInfo::Apic { lapic, ioapic, .. }) => match ioapic {
                Some((io, gsi)) => println!(
                    "  irqchip         : local APIC {lapic:#x}, IOAPIC {io:#x} (GSI {gsi}..)"
                ),
                None => println!("  irqchip         : local APIC {lapic:#x}"),
            },
            None => println!("  irqchip         : none"),
        }
        println!("  timer intid     : {}", self.timer_intid);
        match self.pcie {
            Some(p) => {
                match p.access {
                    PcieAccess::Bcm2711 { regs, dma } => println!(
                        "  pcie            : BCM2711 {:#x}, DMA window {:#x} ({} MiB), {} INTx routes",
                        regs.0,
                        dma.pci_addr,
                        dma.size >> 20,
                        p.intx.len
                    ),
                    PcieAccess::Ecam { .. } | PcieAccess::Ports => {
                        let (base, size) = p.mmio().unwrap_or((0, 0));
                        println!(
                            "  pcie ecam       : {base:#x} ({} MiB), buses {}..={}, {} INTx routes",
                            size >> 20,
                            p.bus_start,
                            p.bus_end,
                            p.intx.len
                        );
                    }
                }
                if let Some(w) = p.mem32 {
                    println!(
                        "  pcie mem32      : {:#x} ({} MiB)",
                        w.cpu_addr,
                        w.size >> 20
                    );
                }
            }
            None => println!("  pcie            : none"),
        }
        if let Some(g) = self.genet {
            // Before the heap: no String.
            let m = g.mac.unwrap_or([0; 6]);
            println!(
                "  genet           : {:#x}, intid {}, phy {} ({:?}), mac {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}{}",
                g.regs.0,
                g.intid,
                g.phy_addr,
                g.phy_mode,
                m[0], m[1], m[2], m[3], m[4], m[5],
                if g.mac.is_none() { " (none in the DTB)" } else { "" },
            );
        }
        if let Some(r) = self.rtc_i2c {
            println!(
                "  rtc i2c         : bsc {:#x}, gpio {}/{} function {} (CM4 IO board)",
                r.bsc.0, r.pins[0], r.pins[1], r.function
            );
        }
        if let Some(e) = self.emmc {
            println!("  emmc            : {:#x} (BCM2711 emmc2)", e.regs.0);
        }
        if let Some((base, _)) = self.rng200 {
            println!("  rng             : iproc-rng200 {base:#x}");
        }
    }
}
