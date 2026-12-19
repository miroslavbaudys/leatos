//! PCIe enumeration and BAR assignment (arch-neutral), over ECAM or, on PCs
//! without it (QEMU `pc` / i440fx: no ACPI MCFG), the legacy config ports
//! (`arch::pci::PortCam`, [`Cfg`]), or the Pi's own host controller
//! (`drivers::bcm2711_pcie`), where a card's addresses differ from the
//! CPU's: [`Bar`]s hold the CPU's, `mm::dma::bus_addr` gives the card's.
//!
//! Config-space access goes through `virtio-drivers`' `PciRoot`. The
//! `unsafe` here: creating the ECAM handle; two clones of it, one read-only
//! (Interrupt Pin) and one for the MSI-X capability, which `PciRoot` never
//! touches; and the MSI-X table entry region.
//!
//! Every memory BAR is mapped as device memory when found
//! (`mm::mmu::map_device`): on PCs, firmware may put BARs anywhere in the
//! PCI hole.
//!
//! **MSI-X** ([`Pci::enable_msix`]): a table entry per interrupt source
//! (entry 0; igb also entry 1 for TX), each pointing at a local-APIC vector
//! (`arch::irqchip`). Used where legacy INTx routing
//! would need ACPI AML (`_PRT`): x86_64.
//!
//! With `-kernel` on QEMU aarch64 no firmware assigns BARs, so we size every
//! memory BAR and place it in the host bridge's 32-bit MMIO window. BARs that
//! firmware already assigned (x86 with SeaBIOS/OVMF) are kept, unless they
//! lie beyond what this kernel can map (`arch::mmu::VA_BITS`: AAVMF puts
//! 64-bit BARs in QEMU virt's window at 512 GiB, past aarch64's 39 bits):
//! those move to the top of the 32-bit window (firmware fills it from the
//! bottom). I/O BARs are skipped: virtio "modern" devices and real NICs use
//! memory BARs.

use crate::mm::{dma, mmu};
use crate::mmio::Region;
use crate::platform::{PciWindow, PcieAccess, PcieInfo};
use crate::drivers::bcm2711_pcie;
use crate::{arch, println};
use alloc::vec::Vec;
use virtio_drivers::transport::pci::bus::{
    BarInfo, Cam, Command, ConfigurationAccess, DeviceFunction, DeviceFunctionInfo, HeaderType,
    MemoryBarType, MmioCam, PciRoot,
};

const INTERRUPT_LINE_PIN: u8 = 0x3c;

/// How config space is reached: the ECAM window, or the legacy ports.
pub enum Cfg {
    Ecam(MmioCam<'static>),
    Ports(arch::pci::PortCam),
    Bcm2711(bcm2711_pcie::Cam),
}

impl ConfigurationAccess for Cfg {
    fn read_word(&self, df: DeviceFunction, offset: u8) -> u32 {
        match self {
            Self::Ecam(c) => c.read_word(df, offset),
            Self::Ports(c) => c.read_word(df, offset),
            Self::Bcm2711(c) => c.read_word(df, offset),
        }
    }

    fn write_word(&mut self, df: DeviceFunction, offset: u8, data: u32) {
        match self {
            Self::Ecam(c) => c.write_word(df, offset, data),
            Self::Ports(c) => c.write_word(df, offset, data),
            Self::Bcm2711(c) => c.write_word(df, offset, data),
        }
    }

    unsafe fn unsafe_clone(&self) -> Self {
        match self {
            // SAFETY: passed on to the caller, who has the same obligation.
            Self::Ecam(c) => Self::Ecam(unsafe { c.unsafe_clone() }),
            // SAFETY: as above.
            Self::Ports(c) => Self::Ports(unsafe { c.unsafe_clone() }),
            Self::Bcm2711(c) => Self::Bcm2711(*c), // a lock around the registers
        }
    }
}

/// One dword of a function's device-specific config space, handed to a
/// driver ([`Pci::config_dword`]): in the ECAM window, or through the ports.
pub enum ConfigDword {
    Ecam(Region),
    Ports(arch::pci::PortDword),
    Bcm2711(DeviceFunction, u8),
}

impl ConfigDword {
    /// The dword (`offset` must be 0: it is one register).
    pub fn read32(&mut self, offset: usize) -> u32 {
        debug_assert_eq!(offset, 0);
        match self {
            Self::Ecam(r) => r.read32(0),
            Self::Ports(p) => p.read32(),
            Self::Bcm2711(df, at) => bcm2711_pcie::read32(*df, *at),
        }
    }

    /// Byte `i` (0..4) of the dword.
    pub fn write8(&mut self, i: usize, v: u8) {
        match self {
            Self::Ecam(r) => r.write8(i & 3, v),
            Self::Ports(p) => p.write8(i, v),
            Self::Bcm2711(df, at) => bcm2711_pcie::write8(*df, *at | (i & 3) as u8, v),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Bar {
    /// The CPU's address (on the CM4 not what the BAR register holds).
    pub addr: u64,
    pub size: u64,
    pub is_64bit: bool,
}

#[derive(Clone, Debug)]
pub struct PciDevice {
    pub df: DeviceFunction,
    pub info: DeviceFunctionInfo,
    pub bars: [Option<Bar>; 6],
    /// Legacy INTx interrupt ID (from the platform's routing table), if any.
    pub intx: Option<u32>,
}

impl PciDevice {
    pub fn name(&self) -> &'static str {
        match (self.info.vendor_id, self.info.device_id) {
            (0x1af4, 0x1000 | 0x1041) => "virtio-net",
            (0x1af4, 0x1001 | 0x1042) => "virtio-blk",
            (0x1af4, _) => "virtio (other)",
            (0x1b36, 0x0008) => "host bridge",
            (0x8086, 0x10c9) => "Intel 82576 (igb)",
            (0x8086, 0x1533 | 0x1536 | 0x1537 | 0x1538 | 0x157b) => "Intel i210 (igb)",
            (0x8086, 0x1539) => "Intel i211 (igb)",
            (0x10ec, 0x8168) => "Realtek RTL8111/8168",
            (0x8086, 0x25ab) => "i6300esb watchdog",
            (0x1022, 0x780b) => "AMD FCH SMBus (watchdog)",
            (0x1022, 0x1537) => "AMD crypto coprocessor (TRNG)",
            (0x1022, 0x1533 | 0x1583) => "AMD NB misc (temperature)",
            (0x8086, _) if self.info.class == 0x02 => "Intel NIC",
            _ if (self.info.class, self.info.subclass) == (0x08, 0x05) => "SD host (SDHCI)",
            _ if (self.info.class, self.info.subclass, self.info.prog_if) == (0x01, 0x08, 0x02) => "NVMe",
            _ => match self.info.class {
                0x01 => "storage",
                0x02 => "network",
                0x06 => "bridge",
                _ => "unknown",
            },
        }
    }

    pub fn is_virtio_blk(&self) -> bool {
        matches!(
            (self.info.vendor_id, self.info.device_id),
            (0x1af4, 0x1001 | 0x1042)
        )
    }

    /// virtio-scsi host adapter (transitional 0x1004, modern 0x1048).
    pub fn is_virtio_scsi(&self) -> bool {
        matches!(
            (self.info.vendor_id, self.info.device_id),
            (0x1af4, 0x1004 | 0x1048)
        )
    }

    /// virtio entropy source (transitional 0x1005, modern 0x1044).
    pub fn is_virtio_rng(&self) -> bool {
        matches!(
            (self.info.vendor_id, self.info.device_id),
            (0x1af4, 0x1005 | 0x1044)
        )
    }

    /// virtio console / virtio-serial (transitional 0x1003, modern 0x1043).
    pub fn is_virtio_console(&self) -> bool {
        matches!(
            (self.info.vendor_id, self.info.device_id),
            (0x1af4, 0x1003 | 0x1043)
        )
    }

    pub fn is_virtio_net(&self) -> bool {
        matches!(
            (self.info.vendor_id, self.info.device_id),
            (0x1af4, 0x1000 | 0x1041)
        )
    }
}

pub struct Pci {
    pub root: PciRoot<Cfg>,
    /// Config access for registers `PciRoot` doesn't handle (capabilities).
    cfg: Cfg,
    access: PcieAccess,
    pub devices: Vec<PciDevice>,
    /// Endpoints found with Bus Master Enable already on, before [`init`]
    /// changed anything, and how many endpoints there are. After a kexec it
    /// must be 0 (`stop_bus_masters`; docs/upgrades.md §6); firmware may
    /// leave some on.
    pub bus_masters_at_entry: (usize, usize),
}

const CAP_MSIX: u8 = 0x11;
const MSIX_ENABLE: u32 = 1 << 15;
const MSIX_FUNCTION_MASK: u32 = 1 << 14;

impl Pci {
    /// A device we poll: INTx off at the device (command register bit
    /// 10, Interrupt Disable), so it never asserts a line it may share
    /// with a NIC (aarch64 `virt`: four lines for every slot). Needed
    /// because virtio-blk interrupts anyway: with `RING_EVENT_IDX`
    /// negotiated, virtio-drivers' `disable_interrupts` does nothing,
    /// and an interrupt nobody acknowledges keeps a shared level line
    /// asserted, so the NIC's datapath task never stops running.
    pub fn disable_intx(&mut self, dev: &PciDevice) {
        let (_, cmd) = self.root.get_status_command(dev.df);
        self.root.set_command(dev.df, cmd | Command::INTERRUPT_DISABLE);
    }

    /// Before a kexec: Bus Master Enable off on every function [`init`]
    /// turned it on for (the endpoints, `HeaderType::Standard`; bridges
    /// keep what the firmware set), so no device's DMA or MSI write can
    /// land in the memory the next kernel is copied into or allocates
    /// before its drivers reset the devices. The drivers stop their own
    /// DMA first (`Nic` drop, `Disk::quiesce`); this covers a device that
    /// did not stop in time. The next kernel's [`init`] turns it back on.
    pub fn stop_bus_masters(&mut self) {
        for dev in self.devices.iter().filter(|d| d.info.header_type == HeaderType::Standard) {
            let (_, cmd) = self.root.get_status_command(dev.df);
            if cmd.contains(Command::BUS_MASTER) {
                self.root.set_command(dev.df, cmd - Command::BUS_MASTER);
            }
        }
    }

    pub fn config_read(&self, df: DeviceFunction, offset: u8) -> u32 {
        self.cfg.read_word(df, offset)
    }

    /// Hand one dword of a function's device-specific config space
    /// (offset ≥ 0x40) to a driver as a [`Region`], for registers that
    /// need narrow accesses (the i6300esb's lock register only reacts to
    /// byte writes; `PciRoot` does 32-bit ones). The caller must take each
    /// dword once and is then its only user.
    pub fn config_dword(&mut self, df: DeviceFunction, offset: u8) -> ConfigDword {
        assert!(offset >= 0x40, "pci: config header is PciRoot's");
        let ecam = match self.access {
            PcieAccess::Ecam { base, .. } => base,
            PcieAccess::Ports => return ConfigDword::Ports(arch::pci::PortDword::new(df, offset & !3)),
            PcieAccess::Bcm2711 { .. } => return ConfigDword::Bcm2711(df, offset & !3),
        };
        let func = (df.bus as usize) << 20 | (df.device as usize) << 15 | (df.function as usize) << 12;
        let dword = ecam + func + (offset as usize & !3);
        // SAFETY: one dword of this function's device-specific config
        // space inside the ECAM window (mapped as device memory, see
        // `init`). PciRoot and `cfg` only access the header and
        // capabilities, never this register; callers take it once.
        ConfigDword::Ecam(unsafe { Region::new(dword, 4) })
    }

    /// Offset of the first capability with `id`.
    pub fn capability(&self, df: DeviceFunction, id: u8) -> Option<u8> {
        self.root
            .capabilities(df)
            .find(|c| c.id == id)
            .map(|c| c.offset)
    }

    /// Route the device's MSI-X table entry `entry` to `vector` (masked
    /// until `arch::irqchip::enable`) and switch the function from INTx to
    /// MSI-X. `None` if the device or the platform lacks MSI-X, or the
    /// table has no such entry. `core`: the core the interrupt is delivered to.
    pub fn enable_msix(&mut self, dev: &PciDevice, entry: u16, vector: u32, core: usize) -> Option<()> {
        let (addr, data) = arch::irqchip::msi_message(vector, core)?;
        let cap = self.capability(dev.df, CAP_MSIX)?;
        let header = self.cfg.read_word(dev.df, cap);
        if entry > (header >> 16) as u16 & 0x7ff {
            return None; // the field is the table size - 1
        }
        let table = self.cfg.read_word(dev.df, cap + 4);
        let bar = dev.bars.get((table & 7) as usize).copied().flatten()?;
        let entry_addr = bar.addr + (table & !7) as u64 + 16 * entry as u64;
        if entry_addr + 16 > bar.addr + bar.size {
            return None;
        }
        // SAFETY: MSI-X table entry `entry` inside a memory BAR that init()
        // mapped as device memory; nothing else accesses the MSI-X table.
        let mut entry = unsafe { Region::new(entry_addr as usize, 16) };
        entry.write32(12, 1); // vector control: masked
        entry.write32(0, addr as u32);
        entry.write32(4, (addr >> 32) as u32);
        entry.write32(8, data);
        arch::irqchip::attach_msix(vector, entry);
        let ctrl = (header >> 16 | MSIX_ENABLE) & !MSIX_FUNCTION_MASK;
        self.cfg
            .write_word(dev.df, cap, ctrl << 16 | (header & 0xffff));
        Some(())
    }
}

/// Bump allocator over the 32-bit MMIO window, in PCI bus addresses.
struct MmioAlloc {
    window: PciWindow,
    next: u64,
    /// Lowest address handed out from the top (`alloc_top`).
    top: u64,
}

impl MmioAlloc {
    /// Returns a PCI bus address for a BAR of `size` bytes.
    fn alloc(&mut self, size: u64) -> Option<u64> {
        let pci = self.next.next_multiple_of(size.max(4096));
        let end = pci.checked_add(size)?;
        if end > self.window.pci_addr + self.window.size {
            return None;
        }
        self.next = end;
        Some(pci)
    }

    /// Like `alloc`, from the top of the window down (for BARs firmware
    /// placed where we cannot map them: its own fill the bottom).
    fn alloc_top(&mut self, size: u64) -> Option<u64> {
        let align = size.max(4096);
        let pci = self.top.checked_sub(size)? / align * align;
        if pci < self.next.max(self.window.pci_addr) {
            return None;
        }
        self.top = pci;
        Some(pci)
    }
}

fn assign_bars(
    root: &mut PciRoot<Cfg>,
    df: DeviceFunction,
    mmio: &mut Option<MmioAlloc>,
) -> [Option<Bar>; 6] {
    let mut bars = [None; 6];
    // The CPU's address of a bus address inside the window.
    let window = mmio.as_ref().map(|m| m.window);
    let to_cpu = |pci: u64| match window {
        Some(w) if (w.pci_addr..w.pci_addr + w.size).contains(&pci) => pci - w.pci_addr + w.cpu_addr,
        _ => pci,
    };
    let Ok(infos) = root.bars(df) else {
        return bars;
    };
    for (i, info) in infos.iter().enumerate() {
        let Some(BarInfo::Memory {
            address_type,
            address,
            size,
            ..
        }) = *info
        else {
            continue; // I/O BAR or unused
        };
        if size == 0 {
            continue;
        }
        let is_64bit = address_type == MemoryBarType::Width64;
        let mappable = address.checked_add(size).is_some_and(|e| e <= 1 << arch::mmu::VA_BITS);
        let addr = if address != 0 && mappable {
            address // already assigned by firmware
        } else {
            let pci = if address == 0 {
                mmio.as_mut().and_then(|m| m.alloc(size))
            } else {
                mmio.as_mut().and_then(|m| m.alloc_top(size))
            };
            let Some(pci) = pci else {
                println!("  pci: no MMIO space for {df} BAR{i} ({size} bytes)");
                continue;
            };
            if address != 0 {
                println!("  pci: {df} BAR{i} moved from {address:#x} (beyond the kernel's address space) to {pci:#x}");
                // No decoding while the BAR moves; set again below.
                root.set_command(df, Command::empty());
            }
            if is_64bit {
                root.set_bar_64(df, i as u8, pci);
            } else {
                root.set_bar_32(df, i as u8, pci as u32);
            }
            pci
        };
        let addr = to_cpu(addr);
        mmu::map_device(addr as usize, (addr + size) as usize);
        dma::add_mmio_range(addr as usize, (addr + size) as usize);
        bars[i] = Some(Bar {
            addr,
            size,
            is_64bit,
        });
    }
    root.set_command(df, Command::MEMORY_SPACE | Command::BUS_MASTER);
    bars
}

/// The PCI view after boot: kept by `kmain` once the drivers are set up,
/// for [`stop_bus_masters`] before an in-RAM upgrade.
static KEPT: spin::Mutex<Option<Pci>> = spin::Mutex::new(None);

/// Keep `pci` for the rest of the kernel's life (end of boot).
pub fn keep(pci: Option<Pci>) {
    *KEPT.lock() = pci;
}

/// [`Pci::stop_bus_masters`] on the kept PCI view, if there is one.
pub fn stop_bus_masters() {
    if let Some(pci) = KEPT.lock().as_mut() {
        pci.stop_bus_masters();
    }
}

/// The config access `info` describes.
fn config_access(info: &PcieInfo) -> Cfg {
    let (base, size) = match info.access {
        PcieAccess::Ecam { base, size } => (base, size),
        PcieAccess::Ports => return Cfg::Ports(arch::pci::PortCam::new()),
        PcieAccess::Bcm2711 { .. } => return Cfg::Bcm2711(bcm2711_pcie::Cam),
    };
    // Firmware may describe fewer than 256 buses (coreboot: often 64).
    // Only buses inside the window are ever accessed (the loop in `init`).
    assert!(
        size >= ((info.bus_end as usize) + 1) << 20,
        "pci: ECAM window smaller than its bus range"
    );
    // SAFETY: the ECAM window comes from firmware, is mapped as device
    // memory by mm::mmu, and is accessed only through this PciRoot (and
    // the clones `init` documents), for buses bus_start..=bus_end, which
    // lie inside the window.
    Cfg::Ecam(unsafe { MmioCam::new(base as *mut u8, Cam::Ecam) })
}

/// Start the BCM2711's controller; `false`: no PCI.
fn start_bcm2711(info: &PcieInfo, regs: (usize, usize), dma: PciWindow, ram_end: u64) -> bool {
    // Any buffer may be lent to a card: all RAM must be in its window.
    if dma.cpu_addr != 0 || ram_end > dma.size {
        println!("  pcie            : RAM up to {ram_end:#x} is not all in the cards' DMA window, off");
        return false;
    }
    let Some(out) = info.mem32.filter(|_| regs.1 >= ::bcm2711_pcie::reg::LEN) else {
        println!("  pcie            : no 32-bit memory window, off");
        return false;
    };
    if !bcm2711_pcie::init(regs.0, &out, &dma) {
        return false;
    }
    dma::set_pci_offset(dma.pci_addr);
    true
}

/// Enumerate every function on every bus in the ECAM window (with the
/// ports: buses 0..=255). `ram_end`: the end of the machine's RAM. `None`:
/// the platform's host controller has no card.
pub fn init(info: &PcieInfo, ram_end: u64) -> Option<Pci> {
    if let PcieAccess::Bcm2711 { regs, dma } = info.access
        && !start_bcm2711(info, regs, dma, ram_end)
    {
        return None;
    }
    let cam = config_access(info);
    if info.ports() {
        println!("  pci             : no ECAM (no ACPI MCFG): config space through ports 0xcf8/0xcfc");
    }
    // SAFETY: `ro` is used only to read the read-only Interrupt Pin register.
    let ro = unsafe { cam.unsafe_clone() };
    // SAFETY: `cfg` only accesses capability registers (MSI-X), which
    // PciRoot never reads or writes.
    let cfg = unsafe { cam.unsafe_clone() };
    let mut root = PciRoot::new(cam);

    let mut mmio = info.mem32.map(|w| MmioAlloc {
        window: w,
        next: w.pci_addr,
        top: w.pci_addr + w.size,
    });

    let mut devices = Vec::new();
    let mut at_entry = (0, 0);
    for bus in info.bus_start..=info.bus_end {
        let found: Vec<_> = root.enumerate_bus(bus).collect();
        for (df, dinfo) in found {
            let bars = if dinfo.header_type == HeaderType::Standard {
                let (_, cmd) = root.get_status_command(df);
                at_entry.0 += usize::from(cmd.contains(Command::BUS_MASTER));
                at_entry.1 += 1;
                assign_bars(&mut root, df, &mut mmio)
            } else {
                [None; 6]
            };
            let pin = (ro.read_word(df, INTERRUPT_LINE_PIN) >> 8) as u8;
            let intx = (pin != 0)
                .then(|| info.intx.lookup(df.bus, df.device, df.function, pin))
                .flatten();
            devices.push(PciDevice {
                df,
                info: dinfo,
                bars,
                intx,
            });
        }
    }
    Some(Pci {
        root,
        cfg,
        access: info.access,
        devices,
        bus_masters_at_entry: at_entry,
    })
}

pub fn print(pci: &Pci) {
    let (on, of) = pci.bus_masters_at_entry;
    println!(
        "  pci             : {} function(s); bus mastering on at entry: {on} of {of} endpoint(s)",
        pci.devices.len()
    );
    for d in &pci.devices {
        let irq = d
            .intx
            .map(|i| alloc::format!(", INTx -> intid {i}"))
            .unwrap_or_default();
        println!(
            "    {} {:04x}:{:04x} class {:02x}.{:02x}  {}{irq}",
            d.df,
            d.info.vendor_id,
            d.info.device_id,
            d.info.class,
            d.info.subclass,
            d.name()
        );
        for (i, b) in d.bars.iter().enumerate() {
            if let Some(b) = b {
                println!(
                    "        BAR{i}: {:#x} ({} KiB{})",
                    b.addr,
                    b.size >> 10,
                    if b.is_64bit { ", 64-bit" } else { "" }
                );
            }
        }
    }
}
