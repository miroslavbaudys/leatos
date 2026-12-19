//! The BCM2711's PCIe host controller (Raspberry Pi 4 / CM4;
//! docs/raspberry-pi.md step 5): registers, and the values its address
//! windows and the root port's bridge registers take. Sans-IO: the kernel's
//! `drivers::bcm2711_pcie` does the accesses.
//!
//! Register facts from the ISC-licensed FreeBSD (`bcm2838_pci.c`) and
//! OpenBSD (`bcm2711_pcie.c`) drivers.
//!
//! Three address spaces meet here. The CPU reaches a card's registers
//! through the **outbound** window (CPU 0x6_0000_0000 = bus 0xc000_0000 on
//! the Pi), a card reaches RAM through the **inbound** one (bus
//! 0x4_0000_0000 = RAM 0). Both come from the device tree.
#![no_std]
#![forbid(unsafe_code)]

/// Register offsets from the controller's base.
pub mod reg {
    /// The root port's own config space starts at offset 0.
    pub const ROOT_CONFIG: usize = 0;
    /// Class code the root port reports (bits 23:0).
    pub const ID_VAL3: usize = 0x043c;
    /// Link capabilities it reports; ASPM support in bits 11:10.
    pub const LINK_CAP: usize = 0x04dc;
    pub const MISC_CTRL: usize = 0x4008;
    pub const OUT_BUS_LO: usize = 0x400c;
    pub const OUT_BUS_HI: usize = 0x4010;
    /// Inbound windows 1 to 3 (`RC_BAR1..3_CONFIG`), low and high halves.
    pub const IN1_LO: usize = 0x402c;
    pub const IN2_LO: usize = 0x4034;
    pub const IN2_HI: usize = 0x4038;
    pub const IN3_LO: usize = 0x403c;
    /// Where cards write their MSI messages (bus address; bit 0 of the low
    /// half: on), and which data values count as one.
    pub const MSI_ADDR_LO: usize = 0x4044;
    pub const MSI_ADDR_HI: usize = 0x4048;
    pub const MSI_DATA: usize = 0x404c;
    /// Write 1 when the messages in `MSI_STATUS` were taken.
    pub const MSI_EOI: usize = 0x4060;
    pub const STATUS: usize = 0x4068;
    pub const REVISION: usize = 0x406c;
    pub const OUT_CPU_BASE_LIMIT: usize = 0x4070;
    pub const OUT_CPU_BASE_HI: usize = 0x4080;
    pub const OUT_CPU_LIMIT_HI: usize = 0x4084;
    pub const HARD_DEBUG: usize = 0x4204;
    /// A bit per message: arrived (masked or not), and write-1 registers to
    /// clear it, mask it and unmask it.
    pub const MSI_STATUS: usize = 0x4500;
    pub const MSI_CLEAR: usize = 0x4508;
    pub const MSI_MASK_SET: usize = 0x4510;
    pub const MSI_MASK_CLEAR: usize = 0x4514;
    /// 4 KiB window on the config space [`CONFIG_INDEX`] selects.
    pub const CONFIG_DATA: usize = 0x8000;
    pub const CONFIG_INDEX: usize = 0x9000;
    /// Resets. The only register that answers while the bridge is held in
    /// reset: reading any other one then hangs the SoC's bus (and the CPU).
    pub const RESET: usize = 0x9210;
    /// Length of the register block.
    pub const LEN: usize = 0x9310;
}

/// [`reg::RESET`]: PERST# to the card, and the bridge's own reset.
pub const RESET_PERST: u32 = 1 << 0;
pub const RESET_BRIDGE: u32 = 1 << 1;

/// [`reg::HARD_DEBUG`]: the SerDes powered down.
pub const SERDES_OFF: u32 = 1 << 27;
/// Clock request handling, all of it off: the card's reference clock
/// always runs, no L1 substates.
pub const CLKREQ_MASK: u32 = 1 << 1 | 1 << 16 | 1 << 20 | 1 << 21;

/// [`reg::LINK_CAP`]: ASPM L0s and L1.
pub const LINK_CAP_ASPM: u32 = 0b11 << 10;

/// [`reg::ID_VAL3`]'s class field, and "PCI-to-PCI bridge" for it (after a
/// reset the port calls itself an endpoint).
pub const CLASS_MASK: u32 = 0x00ff_ffff;
pub const CLASS_BRIDGE: u32 = 0x06_04_00;

/// An address range as two sides see it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    pub pci: u64,
    pub cpu: u64,
    pub size: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowError {
    /// Empty, or it wraps around.
    Size,
    /// Not aligned as the register can express.
    Align,
    /// The card's side of the outbound window must lie below 4 GiB (32-bit
    /// BARs, and the bridge's non-prefetchable window).
    Above4G,
}

/// [`reg::MSI_DATA`] for 32 messages: the data's low five bits are the
/// message's number, the rest must be [`msi_data`]'s.
pub const MSI_DATA_32: u32 = 0xffe0_6540;

/// The bus address cards write messages to: as FreeBSD, at the top of the
/// controller's 64 GiB, where no RAM is. `None`: the inbound window `dma`
/// covers it.
pub fn msi_address(dma: &Window) -> Option<u64> {
    const ADDRESS: u64 = 0xf_ffff_fffc;
    (dma.pci.checked_add(dma.size)? <= ADDRESS).then_some(ADDRESS)
}

/// What a card writes there to raise message `n` (0 to 31).
pub fn msi_data(n: u32) -> u32 {
    MSI_DATA_32 & 0xffff | (n & 31)
}

/// The link is trained and its data link layer up.
pub fn link_up(status: u32) -> bool {
    status & 0b11_0000 == 0b11_0000
}

/// Link generation and width from the root port's Link Control / Status
/// dword.
pub fn link(control_status: u32) -> (u8, u8) {
    ((control_status >> 16 & 0xf) as u8, (control_status >> 20 & 0x3f) as u8)
}

/// [`reg::CONFIG_INDEX`] for a function's config space.
pub fn config_index(bus: u8, device: u8, function: u8) -> u32 {
    u32::from(bus) << 20 | u32::from(device & 31) << 15 | u32::from(function & 7) << 12
}

/// May this function's config space be asked for? Bus 0 holds the root
/// port alone (others lock the controller up), and the one lane leads to
/// device 0 on bus 1.
pub fn reachable(bus: u8, device: u8, function: u8) -> bool {
    match bus {
        0 => device == 0 && function == 0,
        1 => device == 0,
        _ => false,
    }
}

/// [`reg::MISC_CTRL`] for an inbound window of `size` bytes: RAM access
/// on, a failed config read answered with ones, read completions split at
/// 64 bytes or the payload size, bursts of 128 bytes.
pub fn misc_ctrl(old: u32, size: u64) -> Result<u32, WindowError> {
    let v = old & !(0b11 << 20) & !(0x1f << 27);
    Ok(v | 1 << 7 | 1 << 10 | 1 << 12 | 1 << 13 | size_code(size)? << 27)
}

/// log2(size) - 15, the size rounded up to a power of two: 64 KiB to 64 GiB.
fn size_code(size: u64) -> Result<u32, WindowError> {
    let log2 = size.checked_next_power_of_two().filter(|_| size > 0).ok_or(WindowError::Size)?.ilog2();
    if (16..=36).contains(&log2) { Ok(log2 - 15) } else { Err(WindowError::Size) }
}

/// Inbound window 2 (low, high): the card reaches RAM address 0 at bus
/// address `w.pci`.
pub fn inbound(w: &Window) -> Result<(u32, u32), WindowError> {
    let code = size_code(w.size)?;
    if w.cpu != 0 || !w.pci.is_multiple_of(w.size.next_power_of_two()) {
        return Err(WindowError::Align);
    }
    Ok((w.pci as u32 | code, (w.pci >> 32) as u32))
}

/// The outbound window's registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outbound {
    pub bus_lo: u32,
    pub bus_hi: u32,
    pub cpu_base_limit: u32,
    pub cpu_base_hi: u32,
    pub cpu_limit_hi: u32,
}

const MIB: u64 = 1 << 20;

fn check_outbound(w: &Window) -> Result<(), WindowError> {
    if w.size == 0 || w.cpu.checked_add(w.size).is_none() {
        return Err(WindowError::Size);
    }
    if [w.pci, w.cpu, w.size].iter().any(|v| !v.is_multiple_of(MIB)) {
        return Err(WindowError::Align);
    }
    if w.pci.checked_add(w.size).is_none_or(|e| e > 1 << 32) {
        return Err(WindowError::Above4G);
    }
    Ok(())
}

pub fn outbound(w: &Window) -> Result<Outbound, WindowError> {
    check_outbound(w)?;
    let last = w.cpu + w.size - 1;
    Ok(Outbound {
        bus_lo: w.pci as u32,
        bus_hi: (w.pci >> 32) as u32,
        cpu_base_limit: (w.cpu >> 16) as u32 & 0xfff0 | last as u32 & 0xfff0_0000,
        cpu_base_hi: (w.cpu >> 32) as u32,
        cpu_limit_hi: (last >> 32) as u32,
    })
}

/// The root port's config dwords: (offset, value).
pub fn root_port(w: &Window) -> Result<[(u8, u32); 4], WindowError> {
    check_outbound(w)?;
    let last = w.pci + w.size - 1;
    Ok([
        // Primary bus 0, secondary and subordinate bus 1.
        (0x18, 0x0001_0100),
        // Memory base and limit: the whole outbound window.
        (0x20, (w.pci >> 16) as u32 & 0xfff0 | last as u32 & 0xfff0_0000),
        // Prefetchable window: none (base above limit).
        (0x24, 0x0000_fff0),
        // Memory decoding and bus mastering (the cards' DMA passes).
        (0x04, 0b110),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The CM4's, from its device tree.
    const OUT: Window = Window { pci: 0xc000_0000, cpu: 0x6_0000_0000, size: 0x4000_0000 };
    const IN: Window = Window { pci: 0x4_0000_0000, cpu: 0, size: 0x8000_0000 };

    #[test]
    fn inbound_window() {
        assert_eq!(inbound(&IN), Ok((16, 4)));
        // 8 GiB board, and a size that is no power of two.
        assert_eq!(inbound(&Window { size: 8 << 30, ..IN }), Ok((18, 4)));
        assert_eq!(inbound(&Window { size: 3 << 30, ..IN }), Ok((17, 4)));
        assert_eq!(inbound(&Window { size: 0, ..IN }), Err(WindowError::Size));
        assert_eq!(inbound(&Window { size: u64::MAX, ..IN }), Err(WindowError::Size));
        assert_eq!(inbound(&Window { pci: 0x4000_0000, ..IN }), Err(WindowError::Align));
        assert_eq!(inbound(&Window { cpu: 0x1000_0000, ..IN }), Err(WindowError::Align));
    }

    #[test]
    fn outbound_window() {
        let o = outbound(&OUT).unwrap();
        assert_eq!((o.bus_lo, o.bus_hi), (0xc000_0000, 0));
        assert_eq!((o.cpu_base_limit, o.cpu_base_hi, o.cpu_limit_hi), (0x3ff0_0000, 6, 6));
        // Across a 4 GiB line of the CPU's side.
        let o = outbound(&Window { cpu: 0x5_f000_0000, ..OUT }).unwrap();
        assert_eq!((o.cpu_base_limit, o.cpu_base_hi, o.cpu_limit_hi), (0x2ff0_f000, 5, 6));
        assert_eq!(outbound(&Window { size: 0, ..OUT }), Err(WindowError::Size));
        assert_eq!(outbound(&Window { pci: 0xc000_1000, ..OUT }), Err(WindowError::Align));
        assert_eq!(outbound(&Window { pci: 0xf000_0000, ..OUT }), Err(WindowError::Above4G));
        assert_eq!(outbound(&Window { cpu: u64::MAX - 0xfffff, ..OUT }), Err(WindowError::Size));
    }

    #[test]
    fn messages() {
        let dma = Window { pci: 0x4_0000_0000, cpu: 0, size: 8 << 30 };
        let at = msi_address(&dma).unwrap();
        assert!(at >= dma.pci + dma.size && at.is_multiple_of(4));
        assert_eq!(msi_address(&Window { size: 64 << 30, ..dma }), None);
        assert_eq!(msi_address(&Window { size: u64::MAX, ..dma }), None);
        for n in 0..32 {
            // The controller compares the bits its mask (high half) names.
            assert_eq!(msi_data(n) & MSI_DATA_32 >> 16, MSI_DATA_32 & 0xffff);
            assert_eq!(msi_data(n) & 31, n);
        }
    }

    #[test]
    fn bridge() {
        let r = root_port(&OUT).unwrap();
        assert_eq!(r[0], (0x18, 0x0001_0100));
        assert_eq!(r[1], (0x20, 0xfff0_c000));
        assert!(root_port(&Window { size: 0, ..OUT }).is_err());
    }

    #[test]
    fn config_space() {
        assert_eq!(config_index(1, 0, 0), 1 << 20);
        assert_eq!(config_index(1, 2, 3), 1 << 20 | 2 << 15 | 3 << 12);
        assert!(reachable(0, 0, 0) && reachable(1, 0, 1));
        assert!(!reachable(0, 1, 0) && !reachable(0, 0, 1) && !reachable(1, 1, 0) && !reachable(2, 0, 0));
    }

    #[test]
    fn control_and_link() {
        // 2 GiB: size code 16 in bits 31:27; the old size and burst go.
        assert_eq!(misc_ctrl(u32::MAX, 2 << 30).unwrap() >> 27, 16);
        assert_eq!(misc_ctrl(u32::MAX, 2 << 30).unwrap() >> 20 & 3, 0);
        assert_eq!(misc_ctrl(0, 2 << 30).unwrap(), 0x8000_3480);
        assert!(link_up(0xb0) && !link_up(0x80) && !link_up(0x90) && !link_up(0xa0));
        assert_eq!(link(0x9012_0000), (2, 1));
    }
}
