//! Device-tree backend: QEMU `virt`, the Raspberry Pi 4 / CM4 (and other
//! DTB platforms) → [`BootInfo`], through `crates/devtree` (tolerates the
//! NOPs firmware edits leave, translates bus addresses through `ranges`).
//!
//! Runs before the heap exists: no allocation anywhere in this file.

use super::{
    AvsTemp, BootInfo, EmmcInfo, GenetInfo, PiFirmware, IntxMap, PhyMode, IntxRoute, IrqChipInfo, MAX_MMIO, MAX_RAM_EXTRA, MAX_RESERVED, PciWindow, PcieAccess, PcieInfo,
    PowerMethod, RtcI2cInfo,
};
use devtree::{Node, Tree};

/// QEMU places the DTB at the start of RAM for bare-metal ELF boots.
const QEMU_VIRT_DTB: usize = 0x4000_0000;
const FDT_MAGIC: u32 = 0xd00d_feed;

/// GICv2 nodes (the GIC-400 of the Raspberry Pi 4 / CM4, QEMU `virt` with
/// `gic-version=2`), as Linux's irq-gic matches them.
const GICV2_COMPATIBLE: &[&str] = &[
    "arm,gic-400",
    "arm,cortex-a15-gic",
    "arm,cortex-a9-gic",
    "arm,cortex-a7-gic",
];
const PL011: &[&str] = &["arm,pl011"];
/// The Raspberry Pi 4's power-management block: reset and watchdog.
const GENET: &[&str] = &["brcm,bcm2711-genet-v5"];
/// The board whose RTC bus `rtc_i2c` finds (the CM4 on its IO board).
const CM4: &[&str] = &["raspberrypi,4-compute-module"];
const RNG200: &[&str] = &["brcm,bcm2711-rng200"];
const EMMC2: &[&str] = &["brcm,bcm2711-emmc2"];
const MBOX: &[&str] = &["brcm,bcm2835-mbox"];
const AVS_THERMAL: &[&str] = &["brcm,bcm2711-thermal"];
/// The VideoCore's view of RAM when the mailbox bus states none: bus
/// 0xc000_0000 = RAM from 0, 1 GiB (the BCM2711's `/soc` `dma-ranges`).
const VC_DMA: (u64, u64, u64) = (0xc000_0000, 0, 0x4000_0000);
/// The CPU sensor's coefficients when `/thermal-zones/cpu-thermal` states
/// none (the BCM2711's: Linux `bcm2711-rpi.dtsi`).
const AVS_COEFFICIENTS: (i32, i32) = (-487, 410_040);
/// `emmc2`'s clock as the Pi's firmware sets it (the DTB names a firmware
/// clock, not a rate).
const EMMC2_HZ: u64 = 100_000_000;
const BSC: &[&str] = &["brcm,bcm2711-i2c", "brcm,bcm2835-i2c"];
const BCM_GPIO: &[&str] = &["brcm,bcm2711-gpio", "brcm,bcm2835-gpio"];
/// The pin group of I2C0's mux that reaches the IO board's RTC.
const RTC_BUS: &str = "i2c_csi_dsi";
const BCM2835_PM: &[&str] = &["brcm,bcm2835-pm-wdt", "brcm,bcm2835-pm", "brcm,bcm2711-pm"];

/// Fallback: ARM generic virtual timer PPI 11 = INTID 27.
const DEFAULT_VTIMER_INTID: u32 = 27;

/// Locate and parse the DTB. `x0` is the boot register (0 or the DTB address).
///
/// # Safety
/// `x0` must be 0 or point to readable memory, and the DTB must stay mapped
/// and unmodified for the kernel's lifetime.
pub unsafe fn discover(x0: usize, kernel_start: usize) -> Result<BootInfo, &'static str> {
    let addr = [x0, QEMU_VIRT_DTB]
        .into_iter()
        // SAFETY: candidates are non-zero RAM addresses, identity-mapped.
        .find(|&a| a != 0 && unsafe { has_magic(a) })
        .ok_or("no FDT magic at x0 or 0x4000_0000")?;
    // SAFETY: the magic at `addr` was read above, so its 8-byte header
    // (magic, totalsize) is readable too.
    let header = unsafe { core::slice::from_raw_parts(addr as *const u8, 8) };
    let size = devtree::total_size(header).ok_or("invalid FDT")?;
    // SAFETY: the caller guarantees the DTB (totalsize bytes from its
    // header) stays mapped and unmodified for the kernel's lifetime.
    let blob: &'static [u8] = unsafe { core::slice::from_raw_parts(addr as *const u8, size) };
    let fdt = Tree::parse(blob).map_err(|_| "invalid FDT")?;

    // The bank holding the kernel, from every `memory` node's `reg`; the
    // others (the Pi: RAM above the VideoCore's hole) for the heap.
    let banks = || {
        fdt.nodes()
            .filter(|n| n.prop_str("device_type") == Some("memory") && n.enabled())
            .filter_map(|n| n.reg())
            .flatten()
            .map(|(s, len)| (s as usize, len as usize))
            .filter(|&(_, len)| len > 0)
    };
    let ram = banks()
        .find(|&(s, len)| kernel_start >= s && kernel_start < s + len)
        .ok_or("no memory region contains the kernel")?;
    let mut ram_extra = [None; MAX_RAM_EXTRA];
    for (slot, b) in ram_extra.iter_mut().zip(banks().filter(|&b| b != ram)) {
        *slot = Some(b);
    }

    // Device registers to map (mm::mmu), at CPU addresses.
    let mut mmio = [None; MAX_MMIO];
    let mut add_mmio = |r: Option<(usize, usize)>| {
        if let Some(r) = r {
            let slot = mmio.iter_mut().find(|m| m.is_none());
            *slot.expect("dtb: more device regions than platform::MAX_MMIO") = Some(r);
        }
    };

    // The console: `/chosen/stdout-path` if it names a PL011 (the Pi's
    // firmware points it at whichever UART is on GPIO 14/15), else the
    // first enabled PL011.
    let uart = fdt
        .stdout()
        .filter(|n| n.compatible(PL011) && n.enabled())
        .or_else(|| fdt.find_compatible(PL011));
    let console = uart.and_then(|n| reg_cpu(&n, 0));
    add_mmio(console);
    let console_base = console.map(|(base, _)| base);
    // `interrupts = <type num flags>` (GIC, 3 cells).
    let console_irq = uart.and_then(|n| {
        let mut cells = n.cells("interrupts")?;
        Some(gic_intid(cells.next()?, cells.next()?))
    });

    // The Broadcom PM block (the Pi): its watchdog whatever resets the
    // machine (`arch::watchdog`).
    let pm = fdt.find_compatible(BCM2835_PM).and_then(|n| reg_cpu(&n, 0));
    add_mmio(pm);
    let pm_block = pm.map(|(base, _)| base);
    // PSCI if the firmware offers it (QEMU, TF-A, UEFI on the Pi), else
    // the PM block (the Pi's own firmware: no PSCI).
    let power = match fdt.find_path("/psci").and_then(|n| n.prop_str("method")) {
        Some("smc") => PowerMethod::PsciSmc,
        Some(_) => PowerMethod::PsciHvc,
        None => match pm_block {
            Some(base) => PowerMethod::Bcm2835Pm { base },
            None => PowerMethod::PsciHvc,
        },
    };

    let gic3 = fdt.find_compatible(&["arm,gic-v3"]);
    let gic_node = gic3.or_else(|| fdt.find_compatible(GICV2_COMPATIBLE));
    let irqchip = gic_node.and_then(|n| {
        let d = reg_cpu(&n, 0)?;
        let r = reg_cpu(&n, 1)?;
        add_mmio(Some(d));
        add_mmio(Some(r));
        Some(if gic3.is_some() {
            IrqChipInfo::GicV3 {
                gicd: d.0,
                gicr: r.0,
                gicr_size: r.1,
            }
        } else {
            IrqChipInfo::GicV2 { gicd: d.0, gicc: r.0 }
        })
    });

    let timer_intid = fdt
        .find_compatible(&["arm,armv8-timer"])
        .and_then(|n| vtimer_intid(&n))
        .unwrap_or(DEFAULT_VTIMER_INTID);

    let gic_addr_cells = gic_node.and_then(|n| n.prop_u32("#address-cells")).unwrap_or(0);
    let pcie = fdt
        .find_compatible(&["pci-host-ecam-generic", "brcm,bcm2711-pcie"])
        .and_then(|n| pcie_info(&n, gic_addr_cells as usize));

    // QEMU's `virt` machine identifies itself in the root node.
    let virtual_machine = fdt
        .root()
        .is_some_and(|n| n.compatible(&["linux,dummy-virt"]));

    // The DTB stays mapped for the kernel's lifetime (caller contract), so
    // borrowing its strings as 'static is sound.
    let bootargs: &'static str =
        fdt.find_path("/chosen").and_then(|n| n.prop_str("bootargs")).unwrap_or("");

    // Core IDs (MPIDR affinity, `reg`), the boot core (ours) first, and
    // where a spin-table core waits for its entry address (0: PSCI).
    let mut cpu_ids = [0u64; crate::smp::MAX_CORES];
    let mut cpu_release = [0u64; crate::smp::MAX_CORES];
    let boot = crate::arch::cpu::hw_core_id();
    let mut n = 1;
    let mut cpus = 0;
    cpu_ids[0] = boot;
    let cpu_nodes = fdt
        .find_path("/cpus")
        .into_iter()
        .flat_map(|c| c.children())
        .filter(|c| c.prop_str("device_type") == Some("cpu") && c.enabled());
    for c in cpu_nodes {
        let Some((id, _)) = c.reg().and_then(|mut r| r.next()) else { continue };
        cpus += 1;
        let release = if c.prop_str("enable-method") == Some("spin-table") {
            c.cells("cpu-release-addr")
                .map_or(0, |w| w.fold(0u64, |a, w| a << 32 | w as u64))
        } else {
            0
        };
        if id == boot {
            cpu_release[0] = release;
        } else if n < cpu_ids.len() {
            cpu_ids[n] = id;
            cpu_release[n] = release;
            n += 1;
        }
    }

    // RAM the firmware still uses: /memreserve/ (the Pi's spin table at
    // 0..4 KiB) and /reserved-memory nodes with a fixed `reg`.
    let mut reserved = [None; MAX_RESERVED];
    let mut reserved_dropped = 0;
    let rmem = fdt
        .find_path("/reserved-memory")
        .into_iter()
        .flat_map(|n| n.children())
        .filter(|n| n.enabled())
        .filter_map(|n| reg_cpu(&n, 0));
    let memreserve = fdt.memreserve().map(|(a, s)| (a as usize, s as usize));
    for r in memreserve.chain(rmem).filter(|r| r.1 > 0) {
        match reserved.iter_mut().find(|s| s.is_none()) {
            Some(slot) => *slot = Some(r),
            None => reserved_dropped += 1,
        }
    }

    // The Pi 4 / CM4's own Ethernet (drivers::genet): registers, the first
    // interrupt, the PHY on its MDIO bus (`phy-handle`, else the first
    // `ethernet-phy` below it) and the clock delays.
    let genet = fdt.find_compatible(GENET).and_then(|n| {
        let regs = reg_cpu(&n, 0)?;
        let mut cells = n.cells("interrupts")?;
        let intid = gic_intid(cells.next()?, cells.next()?);
        let phandle = n.prop_u32("phy-handle");
        let phy = fdt
            .nodes()
            .filter(|p| p.name.starts_with("ethernet-phy"))
            .find(|p| phandle.is_none() || p.prop_u32("phandle") == phandle)?;
        let phy_mode = match n.prop_str("phy-mode")? {
            "rgmii" => PhyMode::Rgmii,
            "rgmii-id" => PhyMode::RgmiiId,
            "rgmii-rxid" => PhyMode::RgmiiRxid,
            "rgmii-txid" => PhyMode::RgmiiTxid,
            _ => return None, // the internal PHY / MII of other GENETs: not driven
        };
        let mac = n.prop("local-mac-address").and_then(|m| <[u8; 6]>::try_from(m).ok());
        Some(GenetInfo { regs, intid, phy_addr: phy.prop_u32("reg")? as u8, phy_mode, mac })
    });
    add_mmio(genet.map(|g| g.regs));

    let rtc_i2c = rtc_i2c(&fdt);
    add_mmio(rtc_i2c.map(|r| r.bsc));
    add_mmio(rtc_i2c.map(|r| r.gpio));
    let rng200 = fdt.find_compatible(RNG200).and_then(|n| reg_cpu(&n, 0));
    add_mmio(rng200);
    let emmc = fdt.find_compatible(EMMC2).and_then(|n| reg_cpu(&n, 0)).map(|regs| EmmcInfo {
        regs,
        base_hz: EMMC2_HZ,
    });
    add_mmio(emmc.map(|e| e.regs));
    let pi_firmware = fdt.find_compatible(MBOX).and_then(|n| {
        Some(PiFirmware {
            mbox: reg_cpu(&n, 0)?,
            dma: n.parent().and_then(|bus| dma_window(&bus)).unwrap_or(VC_DMA),
            tryboot: fdt.find_path("/chosen/bootloader").and_then(|b| b.prop_u32("tryboot")).map(|v| v != 0),
        })
    });
    add_mmio(pi_firmware.map(|f| f.mbox));
    let avs_temp = fdt.find_compatible(AVS_THERMAL).and_then(|n| {
        let mut c = fdt.find_path("/thermal-zones/cpu-thermal").and_then(|z| z.cells("coefficients"));
        let (slope, offset) = match (c.as_mut().and_then(|c| c.next()), c.as_mut().and_then(|c| c.next())) {
            (Some(s), Some(o)) => (s as i32, o as i32),
            _ => AVS_COEFFICIENTS,
        };
        Some(AvsTemp { regs: reg_cpu(&n.parent()?, 0)?, slope, offset })
    });
    add_mmio(avs_temp.map(|t| t.regs));

    Ok(BootInfo {
        firmware: ("dtb", addr, fdt.total_size()),
        cpus,
        cpu_ids,
        ram,
        ram_extra,
        console_base,
        console_irq,
        power,
        irqchip,
        timer_intid,
        pcie,
        genet,
        rtc_i2c,
        rng200,
        pm_block,
        emmc,
        pi_firmware,
        avs_temp,
        virtual_machine,
        // `virt`'s DTB is the same under HVF, KVM and TCG.
        kvm: false,
        bootargs,
        module: None,
        keep: Some((addr, fdt.total_size())),
        framebuffer: None,
        mmio,
        reserved,
        reserved_dropped,
        cpu_release,
    })
}

/// The CM4 IO board's RTC bus (`crate::rtc`): I2C0's pin mux
/// (`i2c-mux-pinctrl`), its parent controller and the pin group named
/// [`RTC_BUS`]. Only on a CM4; the nodes' status is ignored: the base DTB
/// disables them and the firmware enables them only with
/// `dtparam=i2c_vc=on`, which tells Linux, not which pins are wired.
fn rtc_i2c(fdt: &Tree) -> Option<RtcI2cInfo> {
    if !fdt.root()?.compatible(CM4) {
        return None;
    }
    let by_phandle = |ph: u32| fdt.nodes().find(|n| n.prop_u32("phandle") == Some(ph));
    // A two-pin group: its pins and function.
    let group = |ph: u32| {
        let g = by_phandle(ph)?;
        let mut pins = g.cells("brcm,pins")?;
        let p = [pins.next()?, pins.next()?];
        if pins.next().is_some() || p.iter().any(|&x| x > 57) {
            return None;
        }
        Some(([p[0] as u8, p[1] as u8], g.prop_u32("brcm,function")? as u8))
    };
    let pinctrl = |mux: &Node, i: usize| {
        let name = ["pinctrl-0", "pinctrl-1", "pinctrl-2", "pinctrl-3"].get(i)?;
        group(mux.prop_u32(name)?)
    };
    for mux in fdt.nodes().filter(|n| n.compatible(&["i2c-mux-pinctrl"])) {
        let Some(bsc) = mux.prop_u32("i2c-parent").and_then(by_phandle) else { continue };
        if !bsc.compatible(BSC) {
            continue;
        }
        let Some(i) = mux.strings("pinctrl-names").and_then(|mut n| n.position(|s| s == RTC_BUS)) else {
            continue;
        };
        let (pins, function) = pinctrl(&mux, i)?;
        let other_pins = (0..4).filter(|&j| j != i).find_map(|j| pinctrl(&mux, j)).map(|(p, _)| p);
        let gpio = fdt.nodes().find(|n| n.compatible(BCM_GPIO))?;
        return Some(RtcI2cInfo { bsc: reg_cpu(&bsc, 0)?, gpio: reg_cpu(&gpio, 0)?, pins, function, other_pins });
    }
    None
}

/// `reg` entry `i` at its CPU address, as (address, size).
/// The first window of a bus's `dma-ranges` that maps RAM from 0 (bus
/// address, CPU address, length): `<child parent size>` with the bus's
/// cells for the child address and size, its parent's for the CPU address.
fn dma_window(bus: &Node) -> Option<(u64, u64, u64)> {
    let (ca, sa) = (bus.address_cells(), bus.size_cells());
    let pa = bus.parent()?.address_cells();
    if ![ca, pa, sa].iter().all(|c| (1..=2).contains(c)) {
        return None;
    }
    let mut entry = [0u32; 6];
    let mut have = 0;
    for w in bus.cells("dma-ranges")? {
        entry[have] = w;
        have += 1;
        if have == ca + pa + sa {
            have = 0;
            let take = |c: &[u32]| c.iter().fold(0u64, |v, &w| v << 32 | w as u64);
            let (bus_addr, cpu, len) = (take(&entry[..ca]), take(&entry[ca..ca + pa]), take(&entry[ca + pa..ca + pa + sa]));
            if cpu == 0 {
                return Some((bus_addr, cpu, len));
            }
        }
    }
    None
}

fn reg_cpu(node: &Node, i: usize) -> Option<(usize, usize)> {
    node.reg_cpu(i).map(|(a, s)| (a as usize, s as usize))
}

/// GIC interrupt specifier `<type num flags>` → INTID.
fn gic_intid(kind: u32, num: u32) -> u32 {
    // type 1 = PPI (INTID = 16 + n), type 0 = SPI (INTID = 32 + n)
    if kind == 1 { 16 + num } else { 32 + num }
}

/// The armv8-timer `interrupts` property holds four `<type num flags>`
/// triples: secure phys, non-secure phys, **virtual**, hypervisor.
fn vtimer_intid(node: &Node) -> Option<u32> {
    let mut cells = node.cells("interrupts")?.skip(6);
    Some(gic_intid(cells.next()?, cells.next()?))
}

fn pcie_info(node: &Node, gic_addr_cells: usize) -> Option<PcieInfo> {
    let regs = reg_cpu(node, 0)?;
    let bcm2711 = node.compatible(&["brcm,bcm2711-pcie"]);
    let access = if bcm2711 {
        // One window over all the RAM a card can reach.
        PcieAccess::Bcm2711 { regs, dma: pci_window(node, "dma-ranges")? }
    } else {
        PcieAccess::Ecam { base: regs.0, size: regs.1 }
    };
    let (bus_start, bus_end) = node
        .cells("bus-range")
        .map(|mut it| {
            (
                it.next().unwrap_or(0) as u8,
                it.next().unwrap_or(0xff) as u8,
            )
        })
        .unwrap_or((0, 0xff));

    Some(PcieInfo {
        access,
        bus_start,
        // The BCM2711 has one lane: the root port and the card behind it.
        bus_end: if bcm2711 { 1 } else { bus_end },
        mem32: pci_window(node, "ranges"),
        intx: intx_map(node, gic_addr_cells),
    })
}

/// The first 32-bit memory window in `ranges` / `dma-ranges`:
/// <pci-addr(3) cpu-addr(2) size(2)>; phys.hi bits 24..25 = space code:
/// 1 = I/O, 2 = 32-bit MMIO, 3 = 64-bit MMIO.
fn pci_window(node: &Node, prop: &str) -> Option<PciWindow> {
    for entry in node.prop(prop)?.as_chunks::<{ 7 * 4 }>().0 {
        let mut e = [0u32; 7];
        for (dst, src) in e.iter_mut().zip(entry.as_chunks::<4>().0) {
            *dst = u32::from_be_bytes(*src);
        }
        if (e[0] >> 24) & 0b11 == 2 {
            return Some(PciWindow {
                pci_addr: (e[1] as u64) << 32 | e[2] as u64,
                cpu_addr: (e[3] as u64) << 32 | e[4] as u64,
                size: (e[5] as u64) << 32 | e[6] as u64,
            });
        }
    }
    None
}

/// Parse `interrupt-map` + `interrupt-map-mask`. Entry layout:
/// child unit address (3 cells), child pin (1), parent phandle (1),
/// parent unit address (`gic_addr_cells`), parent specifier (3: type num flags).
fn intx_map(node: &Node, gic_addr_cells: usize) -> IntxMap {
    let mut map = IntxMap::EMPTY;
    if let Some(mask) = node.cells("interrupt-map-mask") {
        let mut m = [0u32; 4];
        for (d, s) in m.iter_mut().zip(mask) {
            *d = s;
        }
        map.mask_hi = m[0];
        map.mask_pin = m[3] as u8;
    }
    let Some(prop) = node.prop("interrupt-map") else {
        return map;
    };
    let entry_cells = 3 + 1 + 1 + gic_addr_cells + 3;
    for entry in prop.chunks_exact(entry_cells * 4) {
        if map.len == map.routes.len() {
            break;
        }
        let mut cells = entry.as_chunks::<4>().0.iter().map(|c| u32::from_be_bytes(*c));
        let addr_hi = cells.next().unwrap_or(0);
        let mut rest = cells.skip(2); // phys.mid, phys.lo
        let pin = rest.next().unwrap_or(0) as u8;
        let mut parent = rest.skip(1 + gic_addr_cells); // phandle, parent unit address
        let (kind, num) = (parent.next().unwrap_or(0), parent.next().unwrap_or(0));
        map.routes[map.len] = IntxRoute {
            addr_hi: addr_hi & map.mask_hi,
            pin: pin & map.mask_pin,
            intid: gic_intid(kind, num),
        };
        map.len += 1;
    }
    map
}

/// # Safety
/// `addr` must be readable.
unsafe fn has_magic(addr: usize) -> bool {
    // SAFETY: forwarded to the caller's contract.
    u32::from_be(unsafe { core::ptr::read_volatile(addr as *const u32) }) == FDT_MAGIC
}
