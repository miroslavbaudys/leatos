//! Hardware watchdog timers: the last line of defence when every core is
//! stuck (the software check in `crate::watchdog` needs one healthy core).
//!
//! - [`i6300esb`](super::i6300esb): QEMU's `-device i6300esb` (PCI, both
//!   arches), so the hardware path is testable in the lab
//! - the apu4's AMD FCH watchdog: `arch::watchdog` (x86_64, port I/O)
//! - the Raspberry Pi's PM block watchdog: `arch::watchdog` (aarch64
//!   without PSCI; the block that also resets and halts it)
//!
//! Once started, a hardware watchdog resets the machine unless it is
//! petted within its timeout.

use crate::pci::Pci;
use alloc::boxed::Box;

pub trait HwWatchdog: Send {
    fn name(&self) -> &'static str;
    /// Arm with `secs` until reset (at most [`max_secs`](Self::max_secs)).
    fn start(&mut self, secs: u32);
    /// The longest timeout it can count (`watchdog_secs` is cut to it).
    fn max_secs(&self) -> u32 {
        u32::MAX
    }
    /// Restart the countdown.
    fn pet(&mut self);
    /// Disarm (before a deliberate reboot, so a slow firmware boot is not
    /// cut short).
    fn stop(&mut self);
    /// The previous reset was this watchdog's doing (as the probe found it;
    /// the probe leaves the hardware's flag, so that a kernel entered from
    /// the store sees it too).
    fn fired_last_boot(&self) -> bool;
    /// Clear that flag in the hardware.
    fn clear_fired(&mut self) {}
}

/// The machine's hardware watchdog, if it has one we drive (with or
/// without PCI: the Pi's is in its SoC).
pub fn probe(pci: Option<&mut Pci>) -> Option<Box<dyn HwWatchdog>> {
    let mut smbus = None;
    if let Some(pci) = pci {
        if let Some(w) = super::i6300esb::probe(pci) {
            return Some(Box::new(w));
        }
        // AMD FCH: identified by its SMBus controller (function 0x14.0).
        smbus = pci
            .devices
            .iter()
            .find(|d| d.info.vendor_id == 0x1022 && d.info.device_id == 0x780b)
            .map(|d| d.info.revision);
    }
    crate::arch::watchdog::probe(smbus)
}
