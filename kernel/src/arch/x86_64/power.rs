//! ACPI S5 (soft off): `SLP_TYP | SLP_EN` into PM1a/PM1b control. In QEMU
//! this exits the emulator.
//!
//! The power button (docs/proxmox.md step 3): the ACPI fixed event, no AML.
//! `PWRBTN_EN` (PM1 enable, bit 8) is set and `PWRBTN_STS` (PM1 status,
//! bit 8, write 1 to clear) polled by the services task; no SCI is routed
//! (the PICs and the IOAPIC entry stay masked). `ACPI_ENABLE` is never
//! written to `SMI_CMD`: the firmware keeps ACPI mode as it left it. QEMU
//! (PIIX4 and ICH9: `acpi_pm1_evt_power_down`) latches the status bit
//! whenever the enable bit is set, so Proxmox's "Shutdown"
//! (`system_powerdown`) reaches it with `SCI_EN` clear.

use super::port::{inb, inw, outb, outw};
use crate::platform::PowerMethod;
use spin::Once;

static METHOD: Once<PowerMethod> = Once::new();

pub fn init(method: PowerMethod, _pm_block: Option<usize>) {
    METHOD.call_once(|| method);
}

/// Reset the machine: the PCI reset control register (0xcf9, chipsets
/// since the PIIX, including the apu4's AMD FCH and QEMU q35), then the
/// keyboard controller's reset line as a fallback.
pub fn reset() -> ! {
    super::cpu::irq_disable();
    outb(0xcf9, 0x02); // reset type: hard, not yet
    outb(0xcf9, 0x06); // + do it
    for _ in 0..1_000_000 {
        core::hint::spin_loop();
    }
    for _ in 0..10_000 {
        if inb(0x64) & 0x02 == 0 {
            break; // input buffer empty
        }
    }
    outb(0x64, 0xfe); // 8042: pulse the reset line
    crate::fatal_println!("reset failed; halting");
    super::cpu::halt()
}

const PWRBTN: u16 = 1 << 8;

/// The PM1 status registers (a, b) of a fixed power button, if there is one.
fn button_ports() -> Option<[u16; 2]> {
    match METHOD.get() {
        Some(&PowerMethod::AcpiS5 {
            pm1a_evt,
            pm1b_evt,
            pm1_evt_len,
            fixed_power_button: true,
            ..
        }) if pm1a_evt != 0 && pm1_evt_len >= 4 => Some([pm1a_evt, pm1b_evt]),
        _ => None,
    }
}

/// Arm the power button: clear a stale press, set its enable bit. `Err`
/// says why there is none (no PM1 event block, or an AML button).
pub fn button_init() -> Result<&'static str, &'static str> {
    let Some(&PowerMethod::AcpiS5 { pm1a_cnt, pm1_evt_len, fixed_power_button, .. }) = METHOD.get()
    else {
        return Err("no ACPI");
    };
    if !fixed_power_button {
        return Err("an AML device (FADT PWR_BUTTON), not handled");
    }
    let ports = button_ports().ok_or("no PM1 event block")?;
    let en_off = u16::from(pm1_evt_len / 2);
    for blk in ports.into_iter().filter(|&b| b != 0) {
        outw(blk, PWRBTN); // write 1 to clear
        outw(blk + en_off, inw(blk + en_off) | PWRBTN);
    }
    // SCI_EN (PM1 control bit 0), for the log only.
    Ok(if pm1a_cnt != 0 && inw(pm1a_cnt) & 1 != 0 {
        "ACPI fixed event, SCI_EN set by firmware"
    } else {
        "ACPI fixed event, SCI_EN clear"
    })
}

/// Was the power button pressed since the last call? Clears the press.
pub fn button_pressed() -> bool {
    let Some(ports) = button_ports() else {
        return false;
    };
    let mut pressed = false;
    for blk in ports.into_iter().filter(|&b| b != 0) {
        if inw(blk) & PWRBTN != 0 {
            outw(blk, PWRBTN);
            pressed = true;
        }
    }
    pressed
}

pub fn off() -> ! {
    const SLP_EN: u16 = 1 << 13;
    if let Some(&PowerMethod::AcpiS5 {
        pm1a_cnt,
        pm1b_cnt,
        slp_typ_a,
        slp_typ_b,
        ..
    }) = METHOD.get()
    {
        super::cpu::irq_disable();
        if pm1a_cnt != 0 {
            outw(pm1a_cnt, slp_typ_a << 10 | SLP_EN);
        }
        if pm1b_cnt != 0 {
            outw(pm1b_cnt, slp_typ_b << 10 | SLP_EN);
        }
    }
    crate::fatal_println!("power off failed (no ACPI S5); halting");
    super::cpu::halt()
}
