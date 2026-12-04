//! Completions (16 bytes, NVMe base spec §4.6), the queues' head / tail /
//! phase bookkeeping, and PRPs (how a buffer is described, §4.3).

use alloc::vec::Vec;
use core::fmt;

/// A completion queue entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Completion {
    /// Command specific (Set Features: the queues granted).
    pub dw0: u32,
    /// How far the controller has consumed the submission queue.
    pub sq_head: u16,
    pub sq_id: u16,
    pub cid: u16,
    pub phase: bool,
    pub status: Status,
}

impl Completion {
    pub fn parse(b: &[u8; 16]) -> Self {
        let d = |i: usize| u32::from_le_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]);
        let (dw2, dw3) = (d(2), d(3));
        Completion {
            dw0: d(0),
            sq_head: dw2 as u16,
            sq_id: (dw2 >> 16) as u16,
            cid: dw3 as u16,
            phase: dw3 & 1 << 16 != 0,
            status: Status::from_bits((dw3 >> 17) as u16),
        }
    }
}

/// The status field: type, code, Do Not Retry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub sct: u8,
    pub sc: u8,
    pub more: bool,
    pub dnr: bool,
}

impl Status {
    /// From completion DW3 bits 31:17.
    pub fn from_bits(s: u16) -> Self {
        Status { sc: s as u8, sct: (s >> 8 & 7) as u8, more: s & 1 << 13 != 0, dnr: s & 1 << 14 != 0 }
    }

    pub fn ok(&self) -> bool {
        self.sct == 0 && self.sc == 0
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let known = match (self.sct, self.sc) {
            (0, 0x00) => Some("success"),
            (0, 0x01) => Some("invalid opcode"),
            (0, 0x02) => Some("invalid field"),
            (0, 0x04) => Some("data transfer error"),
            (0, 0x06) => Some("internal error"),
            (0, 0x07) => Some("aborted by request"),
            (0, 0x0b) => Some("invalid namespace"),
            (0, 0x80) => Some("LBA out of range"),
            (0, 0x81) => Some("capacity exceeded"),
            (0, 0x82) => Some("namespace not ready"),
            (1, 0x01) => Some("invalid queue identifier"),
            (1, 0x02) => Some("invalid queue size"),
            (1, 0x09) => Some("invalid log page"),
            (1, 0x1d) => Some("self-test in progress"),
            (2, 0x80) => Some("write fault"),
            (2, 0x81) => Some("unrecovered read error"),
            (2, 0x86) => Some("access denied"),
            _ => None,
        };
        match known {
            Some(t) => write!(f, "{t}")?,
            None => write!(f, "status type {} code {:#04x}", self.sct, self.sc)?,
        }
        if self.dnr {
            f.write_str(" (do not retry)")?;
        }
        Ok(())
    }
}

/// A submission queue's tail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SqRing {
    pub entries: u16,
    pub tail: u16,
}

impl SqRing {
    pub fn new(entries: u16) -> Self {
        SqRing { entries: entries.max(2), tail: 0 }
    }

    /// The slot for the next command, and the new tail to write to the
    /// doorbell. The caller keeps at most `entries - 1` outstanding.
    pub fn push(&mut self) -> (u16, u16) {
        let slot = self.tail;
        self.tail = (self.tail + 1) % self.entries;
        (slot, self.tail)
    }
}

/// A completion queue's head and expected phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CqRing {
    pub entries: u16,
    pub head: u16,
    pub phase: bool,
}

impl CqRing {
    /// A fresh queue: memory zeroed, so the first round's entries have
    /// phase 1.
    pub fn new(entries: u16) -> Self {
        CqRing { entries: entries.max(2), head: 0, phase: true }
    }

    /// The entry at the head, if it is new (its phase matches): taken,
    /// head advanced (phase flipped on wrap). The caller then writes
    /// [`Self::head`] to the doorbell.
    pub fn take(&mut self, entry: &[u8; 16]) -> Option<Completion> {
        let c = Completion::parse(entry);
        if c.phase != self.phase {
            return None;
        }
        self.head += 1;
        if self.head == self.entries {
            self.head = 0;
            self.phase = !self.phase;
        }
        Some(c)
    }
}

/// How a buffer is given to a command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prp {
    pub prp1: u64,
    pub prp2: Prp2,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Prp2 {
    /// The buffer ends in PRP1's page.
    None,
    /// It ends in the next page: PRP2 is that page.
    Page(u64),
    /// More pages: PRP2 points to a list (one page of entries) holding
    /// them, which the caller writes into memory.
    List(Vec<u64>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrpError {
    /// Empty buffer, a page size that is not a power of two (≥ 4 KiB),
    /// or a buffer not dword aligned.
    Invalid,
    /// More pages than one list page holds.
    TooLong,
}

impl Prp {
    /// PRPs for the physically contiguous buffer at `addr`, `len` bytes,
    /// with memory pages of `page` bytes.
    pub fn for_buffer(addr: u64, len: usize, page: usize) -> Result<Self, PrpError> {
        if len == 0 || !page.is_power_of_two() || page < 4096 || !addr.is_multiple_of(4) {
            return Err(PrpError::Invalid);
        }
        let page = page as u64;
        let end = addr.checked_add(len as u64).ok_or(PrpError::Invalid)?;
        // The last page of the address space has no end below 2^64: the
        // buffer, which fits below it, ends in it.
        let first_end = match (addr - addr % page).checked_add(page) {
            Some(e) if end > e => e,
            _ => return Ok(Prp { prp1: addr, prp2: Prp2::None }),
        };
        let rest: Vec<u64> = (first_end..end).step_by(page as usize).collect();
        let prp2 = match rest.len() {
            1 => Prp2::Page(rest[0]),
            n if n <= page as usize / 8 => Prp2::List(rest),
            _ => return Err(PrpError::TooLong),
        };
        Ok(Prp { prp1: addr, prp2 })
    }
}
