//! The BCM2711's PCIe host controller (the CM4's slot; docs/raspberry-pi.md
//! step 5; registers: `crates/bcm2711-pcie`): [`init`] resets it and the
//! card, trains the link and opens the address windows the device tree
//! gives. `crate::pci` then enumerates through [`Cam`].
//!
//! **No card, no access.** While the bridge is held in reset or its SerDes
//! is off, a read of any register but `RESET` hangs the SoC's bus, and the
//! CPU with it. So a controller without a link is put back into reset and
//! its register window given up: nothing can reach it any more.
//!
//! Config space has no flat window: an index register selects the function,
//! one at a time, under a lock. Never used in interrupt context.
//!
//! The controller's MSI receiver is an interrupt controller: `arch::irqchip`
//! (aarch64 `msi`) drives its registers once the link is up.
//!
//! Not used: INTx, link power saving, spread spectrum clocking.

use crate::mmio::Region;
use crate::platform::PciWindow;
use crate::{println, timer};
use ::bcm2711_pcie::{self as chip, Window, reg};
use core::time::Duration;
use virtio_drivers::transport::pci::bus::{ConfigurationAccess, DeviceFunction};

/// PCIe: the link may take this long after PERST# is released, and the
/// card's config space 100 ms.
const LINK_LIMIT: Duration = Duration::from_millis(100);
const CONFIG_DELAY: Duration = Duration::from_millis(100);

/// The running controller, its link up at [`init`].
static CONTROLLER: spin::Mutex<Option<Region>> = spin::Mutex::new(None);

fn busy_wait(d: Duration) {
    let end = timer::uptime() + d;
    while timer::uptime() < end {
        core::hint::spin_loop();
    }
}

fn window(w: &PciWindow) -> Window {
    Window { pci: w.pci_addr, cpu: w.cpu_addr, size: w.size }
}

/// Start the controller at `base`. `out`: the CPU's window on the cards'
/// registers; `dma`: the cards' window on RAM. `false`: no card, or
/// windows it cannot express (said on the console).
pub fn init(base: usize, out: &PciWindow, dma: &PciWindow) -> bool {
    let (out, dma) = (window(out), window(dma));
    let (Ok(outbound), Ok(inbound), Ok(misc), Ok(root)) =
        (chip::outbound(&out), chip::inbound(&dma), chip::misc_ctrl(0, dma.size), chip::root_port(&out))
    else {
        println!("  pcie            : BCM2711: unsupported address windows {out:x?} {dma:x?}, off");
        return false;
    };
    let mut controller = CONTROLLER.lock();
    assert!(controller.is_none(), "bcm2711-pcie: started twice");
    // SAFETY: the controller's register block from the device tree, mapped
    // as device memory by mm::mmu::init; only this driver accesses it, and
    // starts it once (asserted above).
    let mut r = unsafe { Region::new(base, reg::LEN) };

    // The card and the bridge in reset, whatever firmware or an earlier
    // kernel left running.
    r.modify32(reg::RESET, |v| v | chip::RESET_PERST | chip::RESET_BRIDGE);
    busy_wait(Duration::from_micros(200));
    r.modify32(reg::RESET, |v| v & !chip::RESET_BRIDGE);
    busy_wait(Duration::from_micros(200));
    r.modify32(reg::HARD_DEBUG, |v| v & !chip::SERDES_OFF & !chip::CLKREQ_MASK);
    busy_wait(Duration::from_micros(200));
    let revision = r.read32(reg::REVISION) & 0xffff;

    r.write32(reg::MISC_CTRL, misc);
    r.write32(reg::IN2_LO, inbound.0);
    r.write32(reg::IN2_HI, inbound.1);
    r.write32(reg::IN1_LO, 0);
    r.write32(reg::IN3_LO, 0);
    r.write32(reg::MSI_MASK_SET, u32::MAX);
    r.modify32(reg::ID_VAL3, |v| v & !chip::CLASS_MASK | chip::CLASS_BRIDGE);
    r.modify32(reg::LINK_CAP, |v| v & !chip::LINK_CAP_ASPM);

    r.modify32(reg::RESET, |v| v & !chip::RESET_PERST);
    let released = timer::uptime();
    while !chip::link_up(r.read32(reg::STATUS)) {
        if timer::uptime() - released > LINK_LIMIT {
            println!("  pcie            : BCM2711 rev {revision:#x}: no link (no card in the slot), off");
            r.modify32(reg::RESET, |v| v | chip::RESET_PERST);
            r.modify32(reg::HARD_DEBUG, |v| v | chip::SERDES_OFF);
            r.modify32(reg::RESET, |v| v | chip::RESET_BRIDGE);
            return false; // `r` is dropped: no access from now on (module docs)
        }
        busy_wait(Duration::from_micros(100));
    }
    let trained = timer::uptime() - released;

    r.write32(reg::OUT_BUS_LO, outbound.bus_lo);
    r.write32(reg::OUT_BUS_HI, outbound.bus_hi);
    r.write32(reg::OUT_CPU_BASE_LIMIT, outbound.cpu_base_limit);
    r.write32(reg::OUT_CPU_BASE_HI, outbound.cpu_base_hi);
    r.write32(reg::OUT_CPU_LIMIT_HI, outbound.cpu_limit_hi);
    for (offset, value) in root {
        r.write32(reg::ROOT_CONFIG + usize::from(offset), value);
    }
    let (generation, width) = chip::link(r.read32(ROOT_LINK_CONTROL));
    println!(
        "  pcie            : BCM2711 rev {revision:#x}: link up after {} us, gen {generation} x{width}",
        trained.as_micros()
    );
    busy_wait((released + CONFIG_DELAY).saturating_sub(timer::uptime()));
    *controller = Some(r);
    true
}

/// The root port's Link Control / Status (its PCI Express capability is at
/// 0xac).
const ROOT_LINK_CONTROL: usize = 0xac + 0x10;

/// Where `offset` of a function's config space is, with the index set;
/// `None` if it cannot be reached (then reads give ones).
fn select(r: &mut Region, df: DeviceFunction, offset: usize) -> Option<usize> {
    if !chip::reachable(df.bus, df.device, df.function) {
        return None;
    }
    if df.bus == 0 {
        return Some(reg::ROOT_CONFIG + offset);
    }
    // A request without a link is never answered.
    if !chip::link_up(r.read32(reg::STATUS)) {
        return None;
    }
    r.write32(reg::CONFIG_INDEX, chip::config_index(df.bus, df.device, df.function));
    Some(reg::CONFIG_DATA + offset)
}

pub fn read32(df: DeviceFunction, offset: u8) -> u32 {
    let mut c = CONTROLLER.lock();
    let Some(r) = c.as_mut() else { return u32::MAX };
    select(r, df, usize::from(offset & !3)).map_or(u32::MAX, |at| r.read32(at))
}

pub fn write32(df: DeviceFunction, offset: u8, value: u32) {
    let mut c = CONTROLLER.lock();
    let Some(r) = c.as_mut() else { return };
    if let Some(at) = select(r, df, usize::from(offset & !3)) {
        r.write32(at, value);
    }
}

pub fn write8(df: DeviceFunction, offset: u8, value: u8) {
    let mut c = CONTROLLER.lock();
    let Some(r) = c.as_mut() else { return };
    if let Some(at) = select(r, df, usize::from(offset)) {
        r.write8(at, value);
    }
}

/// Config access through the controller [`init`] started.
#[derive(Clone, Copy)]
pub struct Cam;

impl ConfigurationAccess for Cam {
    fn read_word(&self, df: DeviceFunction, offset: u8) -> u32 {
        read32(df, offset)
    }

    fn write_word(&mut self, df: DeviceFunction, offset: u8, data: u32) {
        write32(df, offset, data);
    }

    unsafe fn unsafe_clone(&self) -> Self {
        *self
    }
}
