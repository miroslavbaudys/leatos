//! PCIe enumeration and BAR assignment (arch-neutral), over ECAM or, on PCs
//! without it (QEMU `pc` / i440fx: no ACPI MCFG), the legacy config ports
//! (`arch::pci::PortCam`, [`Cfg`]), or the Pi's own host controller
//! (`drivers::bcm2711_pcie`), where a card's addresses differ from the
//! CPU's: [`Bar`]s hold the CPU's, `mm::dma::bus_addr` gives the card's.
//!
//! Config-space access goes through `virtio-drivers`' `PciRoot`. The
//! `unsafe` here: creating the ECAM handle; a clone of it for the MSI-X capability, which
//! `PciRoot` never touches; and the MSI-X table entry region.
//!
//! Every memory BAR is mapped as device memory when found
//! (`mm::mmu::map_device`): on PCs, firmware may put BARs anywhere in the
//! PCI hole.
//!
//! **MSI-X** ([`Pci::enable_msix`]): a table entry per interrupt source
//! (entry 0; igb also entry 1 for TX), each raising a vector of
//! `arch::irqchip`. The only interrupts PCI devices have here: INTx is off
//! at every device ([`init`]), and one without MSI-X is polled.
//!
//! With `-kernel` on QEMU aarch64 no firmware assigns BARs, so we size every
//! memory BAR and place it in the host bridge's 32-bit MMIO window. BARs that
//! firmware already assigned (x86 with SeaBIOS/OVMF) are kept, unless they
//! lie beyond what this kernel can map (`arch::mmu::VA_BITS`: AAVMF puts
//! 64-bit BARs in QEMU virt's window at 512 GiB, past aarch64's 39 bits):
//! those move to the top of the 32-bit window (firmware fills it from the
//! bottom). BARs that keep their address are collected before the first new
//! one is placed (`crates/pci-window`). I/O BARs are skipped: virtio "modern"
//! devices and real NICs use memory BARs.
//!
//! **Bus mastering** (DMA, MSI-X) is off until the driver has reset its
//! device and turns it on ([`Pci::enable_bus_master`]): a device the kernel
//! before a kexec could not stop would go on writing where that kernel had
//! its buffers. What the firmware left on stays on (after a kexec: nothing,
//! `stop_bus_masters`), and so do USB controllers, always: no driver here,
//! and the firmware's keyboard emulation works through them.

use crate::mm::{dma, mmu};
use crate::mmio::Region;
use crate::platform::{PciWindow, PcieAccess, PcieInfo};
use crate::drivers::bcm2711_pcie;
use crate::{arch, println};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::time::Duration;
use pci_window::Window;
use virtio_drivers::transport::DeviceStatus;
use virtio_drivers::transport::Transport;
use virtio_drivers::transport::pci::PciTransport;
use virtio_drivers::transport::pci::bus::{
    BarInfo, Cam, Command, ConfigurationAccess, DeviceFunction, DeviceFunctionInfo, HeaderType,
    MemoryBarType, MmioCam, PciRoot,
};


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

/// How long a virtio device may take to reset.
const VIRTIO_RESET: Duration = Duration::from_secs(1);

const CAP_MSIX: u8 = 0x11;
const MSIX_ENABLE: u32 = 1 << 15;
const MSIX_FUNCTION_MASK: u32 = 1 << 14;

impl Pci {
    /// Let `dev` do DMA and raise MSI-X. Only once it is reset, so it knows
    /// no address of an earlier kernel, and before it is told of a buffer.
    pub fn enable_bus_master(&mut self, dev: &PciDevice) {
        let (_, cmd) = self.root.get_status_command(dev.df);
        self.root.set_command(dev.df, cmd | Command::BUS_MASTER);
    }

    /// The transport of a virtio device, reset and then allowed to do DMA.
    pub fn virtio_transport(&mut self, dev: &PciDevice) -> Result<PciTransport, String> {
        let mut t = PciTransport::new::<dma::DmaHal, _>(&mut self.root, dev.df).map_err(|e| format!("transport: {e:?}"))?;
        t.set_status(DeviceStatus::empty());
        // Reset once it reads 0 (virtio 1.x §4.1.4.3.2).
        let t0 = crate::timer::Instant::now();
        while !t.get_status().is_empty() {
            if t0.elapsed() > VIRTIO_RESET {
                return Err(String::from("transport: the reset did not finish"));
            }
            core::hint::spin_loop();
        }
        self.enable_bus_master(dev);
        Ok(t)
    }

    /// Before a kexec: Bus Master Enable off on every endpoint
    /// (`HeaderType::Standard`; bridges keep what the firmware set), so no device's DMA or MSI write can
    /// land in the memory the next kernel is copied into or allocates
    /// before its drivers reset the devices. The drivers stop their own
    /// DMA first (`Nic` drop, `Disk::quiesce`); this covers a device that
    /// did not stop in time. The next kernel's drivers turn it back on.
    /// MSI-X goes off too: a next kernel from before M30 knows only INTx on
    /// aarch64, which a function never asserts while its MSI-X is on.
    pub fn stop_bus_masters(&mut self) {
        for dev in self.devices.iter().filter(|d| d.info.header_type == HeaderType::Standard) {
            if let Some(cap) = self.capability(dev.df, CAP_MSIX) {
                let header = self.cfg.read_word(dev.df, cap);
                self.cfg.write_word(dev.df, cap, header & !(MSIX_ENABLE << 16));
            }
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
    /// until `arch::irqchip::enable`) and switch the function's MSI-X on.
    /// `None` if the device or the platform lacks MSI-X, or the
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

/// Does a memory BAR of `size` bytes at `address` stay there: assigned, and
/// where the kernel can map it.
fn stays(address: u64, size: u64) -> bool {
    address != 0 && address.checked_add(size).is_some_and(|e| e <= 1 << arch::mmu::VA_BITS)
}

/// The host bridge's window minus every BAR of `found` that stays where it
/// is, and what bridges forward to the buses behind them.
fn free_window(root: &mut PciRoot<Cfg>, cfg: &Cfg, w: PciWindow, found: &[(DeviceFunction, DeviceFunctionInfo)]) -> Window {
    let mut window = Window::new(w.pci_addr, w.size);
    for (df, info) in found {
        match info.header_type {
            HeaderType::Standard => {
                for bar in root.bars(*df).into_iter().flatten().flatten() {
                    if let BarInfo::Memory { address, size, .. } = bar
                        && size > 0
                        && stays(address, size)
                    {
                        window.reserve(address, size);
                    }
                }
            }
            // Memory and prefetchable base / limit, 1 MiB steps (a 64-bit
            // prefetchable window above 4 GiB is not in ours).
            HeaderType::PciPciBridge => {
                let upper = cfg.read_word(*df, 0x28);
                for (at, upper) in [(0x20, 0), (0x24, upper)] {
                    let v = u64::from(cfg.read_word(*df, at));
                    let (base, limit) = ((v & 0xfff0) << 16, (v >> 16 & 0xfff0) << 16 | 0xf_ffff);
                    if upper == 0 && base != 0 && limit > base {
                        window.reserve_bridge(base, limit + 1 - base, df.bus);
                    }
                }
            }
            _ => {}
        }
    }
    window
}

fn assign_bars(
    root: &mut PciRoot<Cfg>,
    df: DeviceFunction,
    mmio: &mut Option<(PciWindow, Window)>,
    keep: Command,
) -> [Option<Bar>; 6] {
    let mut bars = [None; 6];
    // The CPU's address of a bus address inside the window.
    let window = mmio.as_ref().map(|m| m.0);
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
        let addr = if stays(address, size) {
            address // already assigned by firmware
        } else {
            let pci = if address == 0 {
                mmio.as_mut().and_then(|m| m.1.alloc(size, df.bus))
            } else {
                mmio.as_mut().and_then(|m| m.1.alloc_top(size, df.bus))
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
    // No INTx: a device interrupts by MSI-X (`Pci::enable_msix`) or is
    // polled. Bus mastering: the module's docs.
    root.set_command(df, Command::MEMORY_SPACE | Command::INTERRUPT_DISABLE | keep);
    bars
}

/// The PCI view after boot: kept by `kmain` once the drivers are set up,
/// for [`stop_bus_masters`] before an in-RAM upgrade.
static KEPT: spin::Mutex<Option<Pci>> = spin::Mutex::new(None);

/// Keep `pci` for the rest of the kernel's life (end of boot).
pub fn keep(pci: Option<Pci>) {
    if let Some(pci) = &pci {
        let ends = || pci.devices.iter().filter(|d| d.info.header_type == HeaderType::Standard);
        let on = ends().filter(|d| pci.root.get_status_command(d.df).1.contains(Command::BUS_MASTER));
        println!("  pci             : bus mastering on for {} of {} endpoint(s)", on.count(), ends().count());
    }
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
    if let PcieAccess::Bcm2711 { regs, dma, .. } = info.access {
        if !start_bcm2711(info, regs, dma, ram_end) {
            return None;
        }
        arch::irqchip::pcie_started(info);
    }
    let cam = config_access(info);
    if info.ports() {
        println!("  pci             : no ECAM (no ACPI MCFG): config space through ports 0xcf8/0xcfc");
    }
    // SAFETY: `cfg` only accesses capability registers (MSI-X), which
    // PciRoot never reads or writes.
    let cfg = unsafe { cam.unsafe_clone() };
    let mut root = PciRoot::new(cam);

    let found: Vec<_> = (info.bus_start..=info.bus_end).flat_map(|bus| root.enumerate_bus(bus)).collect();
    let mut mmio = info.mem32.map(|w| (w, free_window(&mut root, &cfg, w, &found)));

    let mut devices = Vec::new();
    let mut at_entry = (0, 0);
    for (df, dinfo) in found {
        let bars = if dinfo.header_type == HeaderType::Standard {
            let (_, cmd) = root.get_status_command(df);
            at_entry.0 += usize::from(cmd.contains(Command::BUS_MASTER));
            at_entry.1 += 1;
            let usb = (dinfo.class, dinfo.subclass) == (0x0c, 0x03);
            let keep = if usb { Command::BUS_MASTER } else { cmd & Command::BUS_MASTER };
            assign_bars(&mut root, df, &mut mmio, keep)
        } else {
            [None; 6]
        };
        devices.push(PciDevice {
            df,
            info: dinfo,
            bars,
        });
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
        println!(
            "    {} {:04x}:{:04x} class {:02x}.{:02x}  {}",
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
