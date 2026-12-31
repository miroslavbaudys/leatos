//! Addresses for PCI BARs in the host bridge's 32-bit memory window, in PCI
//! bus addresses (`kernel/src/pci.rs`). Firmware, or the kernel before a
//! kexec, may have placed some BARs already: those keep their addresses, so
//! every one of them must be [`Window::reserve`]d before the first new one
//! is placed.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;

/// BARs are placed on whole pages, as they are mapped by the page.
const PAGE: u64 = 4096;

/// A taken range `start..end`.
#[derive(Clone, Copy, Debug)]
struct Taken {
    start: u64,
    end: u64,
    /// A bridge's window: taken only for the devices on this bus, the
    /// bridge's own. Those behind the bridge belong inside it.
    bus: Option<u8>,
}

#[derive(Debug)]
pub struct Window {
    start: u64,
    end: u64,
    taken: Vec<Taken>,
}

impl Window {
    /// `size` bytes from `start` (cut off at the end of the address space).
    pub fn new(start: u64, size: u64) -> Self {
        Self { start, end: start.saturating_add(size), taken: Vec::new() }
    }

    /// A BAR that keeps its address.
    pub fn reserve(&mut self, start: u64, size: u64) {
        self.taken.push(Taken { start, end: start.saturating_add(size), bus: None });
    }

    /// The window a bridge on `bus` forwards.
    pub fn reserve_bridge(&mut self, start: u64, size: u64, bus: u8) {
        self.taken.push(Taken { start, end: start.saturating_add(size), bus: Some(bus) });
    }

    /// What `start..end` runs into, for a device on `bus`.
    fn hit(&self, start: u64, end: u64, bus: u8) -> Option<Taken> {
        self.taken
            .iter()
            .find(|t| t.bus.is_none_or(|b| b == bus) && start < t.end && t.start < end)
            .copied()
    }

    /// The lowest free place for a BAR of `size` bytes (a power of two) of
    /// a device on `bus`, aligned to its size.
    pub fn alloc(&mut self, size: u64, bus: u8) -> Option<u64> {
        let align = size.max(PAGE);
        let mut at = self.start.checked_next_multiple_of(align)?;
        loop {
            let end = at.checked_add(size).filter(|&e| e <= self.end)?;
            match self.hit(at, end, bus) {
                // Past what is in the way: ends after `at`, so this moves on.
                Some(t) => at = t.end.checked_next_multiple_of(align)?,
                None => {
                    self.reserve(at, size);
                    return Some(at);
                }
            }
        }
    }

    /// As [`Self::alloc`], the highest free place: for BARs firmware placed
    /// where the kernel cannot map them (it fills the window from below).
    pub fn alloc_top(&mut self, size: u64, bus: u8) -> Option<u64> {
        let align = size.max(PAGE);
        let mut top = self.end;
        loop {
            let at = top.checked_sub(size)? / align * align;
            if at < self.start {
                return None;
            }
            match self.hit(at, at + size, bus) {
                // Below what is in the way: starts before `at + size`.
                Some(t) => top = t.start,
                None => {
                    self.reserve(at, size);
                    return Some(at);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x1000_0000;
    const M: u64 = 1 << 20;

    #[test]
    fn fills_an_empty_window_from_below() {
        let mut w = Window::new(BASE, 4 * M);
        assert_eq!(w.alloc(0x4000, 0), Some(BASE));
        assert_eq!(w.alloc(0x100, 0), Some(BASE + 0x4000));
        // A page of its own, and aligned to its size.
        assert_eq!(w.alloc(0x100, 0), Some(BASE + 0x5000));
        assert_eq!(w.alloc(M, 0), Some(BASE + M));
        assert_eq!(w.alloc(4 * M, 0), None);
    }

    #[test]
    fn never_where_a_bar_is_already() {
        // Firmware placed two at the bottom and left a third at 0.
        let mut w = Window::new(BASE, 4 * M);
        w.reserve(BASE, 0x4000);
        w.reserve(BASE + 0x4000, 0x1000);
        assert_eq!(w.alloc(0x4000, 0), Some(BASE + 0x8000));
        // The hole left by the alignment is still used.
        assert_eq!(w.alloc(0x1000, 0), Some(BASE + 0x5000));
        // A small BAR inside a page: nothing else on that page.
        let mut w = Window::new(BASE, 4 * M);
        w.reserve(BASE + 0x100, 0x100);
        assert_eq!(w.alloc(0x1000, 0), Some(BASE + 0x1000));
    }

    #[test]
    fn from_the_top_and_from_below_do_not_meet() {
        let mut w = Window::new(BASE, 0x4000);
        assert_eq!(w.alloc_top(0x2000, 0), Some(BASE + 0x2000));
        assert_eq!(w.alloc(0x2000, 0), Some(BASE));
        assert_eq!(w.alloc(0x1000, 0), None);
        assert_eq!(w.alloc_top(0x1000, 0), None);
        let mut w = Window::new(BASE, 0x4000);
        w.reserve(BASE + 0x3000, 0x1000);
        assert_eq!(w.alloc_top(0x1000, 0), Some(BASE + 0x2000));
    }

    #[test]
    fn a_bridge_window_is_for_the_devices_behind_it() {
        // The CM4: the root port on bus 0 forwards the whole window.
        let mut w = Window::new(BASE, 4 * M);
        w.reserve_bridge(BASE, 2 * M, 0);
        assert_eq!(w.alloc(0x1000, 1), Some(BASE));
        assert_eq!(w.alloc(0x1000, 0), Some(BASE + 2 * M));
        assert_eq!(w.alloc_top(4 * M, 0), None);
    }

    #[test]
    fn odd_windows_end() {
        assert_eq!(Window::new(u64::MAX - 100, u64::MAX).alloc(0x1000, 0), None);
        assert_eq!(Window::new(0, 0).alloc_top(0x1000, 0), None);
        let mut w = Window::new(0, u64::MAX);
        w.reserve(0, u64::MAX);
        assert_eq!(w.alloc(0x1000, 0), None);
        assert_eq!(w.alloc_top(0x1000, 0), None);
    }
}
