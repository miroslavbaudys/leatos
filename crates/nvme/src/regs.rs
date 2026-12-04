//! Controller registers (NVMe base spec §3.1): offsets, fields, values.

/// Register offsets in BAR0.
pub const CAP: usize = 0x00;
pub const VS: usize = 0x08;
pub const INTMS: usize = 0x0c;
pub const CC: usize = 0x14;
pub const CSTS: usize = 0x1c;
pub const AQA: usize = 0x24;
pub const ASQ: usize = 0x28;
pub const ACQ: usize = 0x30;
/// The first doorbell.
pub const DOORBELLS: usize = 0x1000;

/// Controller Capabilities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cap {
    /// Largest queue, entries (MQES is 0-based: this is MQES + 1).
    pub max_queue_entries: u32,
    /// Queues must be physically contiguous.
    pub contiguous_queues: bool,
    /// Worst case for CSTS.RDY to follow CC.EN, ms (TO × 500).
    pub timeout_ms: u32,
    /// Doorbell stride, bytes (4 << DSTRD).
    pub doorbell_stride: usize,
    /// The NVM command set is supported (CSS bit 0).
    pub nvm_command_set: bool,
    /// Smallest and largest memory page size, bytes (4 KiB << MPSMIN/MAX).
    pub page_min: usize,
    pub page_max: usize,
}

impl Cap {
    pub fn parse(v: u64) -> Self {
        let bits = |lo: u32, n: u32| (v >> lo) & ((1 << n) - 1);
        Cap {
            max_queue_entries: bits(0, 16) as u32 + 1,
            contiguous_queues: bits(16, 1) == 1,
            timeout_ms: bits(24, 8) as u32 * 500,
            doorbell_stride: 4 << bits(32, 4),
            nvm_command_set: bits(37, 8) & 1 == 1,
            page_min: 4096 << bits(48, 4),
            page_max: 4096 << bits(52, 4),
        }
    }

    /// Offset of submission queue `qid`'s tail doorbell.
    pub fn sq_doorbell(&self, qid: u16) -> usize {
        DOORBELLS + 2 * usize::from(qid) * self.doorbell_stride
    }

    /// Offset of completion queue `qid`'s head doorbell.
    pub fn cq_doorbell(&self, qid: u16) -> usize {
        DOORBELLS + (2 * usize::from(qid) + 1) * self.doorbell_stride
    }
}

/// CC for an enabled controller: the NVM command set, `page` bytes per
/// memory page (a power of two, 4 KiB..=128 MiB), round robin, 64-byte
/// submission and 16-byte completion entries. `None` for another page
/// size.
pub fn cc_enable(page: usize) -> Option<u32> {
    if !page.is_power_of_two() || !(4096..=1 << 27).contains(&page) {
        return None;
    }
    let mps = page.trailing_zeros() - 12;
    Some(1 | mps << 7 | 6 << 16 | 4 << 20)
}

/// CC.SHN = normal shutdown, added to an enabled CC.
pub const CC_SHN_NORMAL: u32 = 1 << 14;

/// Controller Status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Csts {
    pub ready: bool,
    /// Controller Fatal Status: only a reset helps.
    pub fatal: bool,
    pub shutdown: Shutdown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shutdown {
    Normal,
    Occurring,
    Complete,
    Reserved,
}

impl Csts {
    pub fn parse(v: u32) -> Self {
        Csts {
            ready: v & 1 != 0,
            fatal: v & 2 != 0,
            shutdown: match (v >> 2) & 3 {
                0 => Shutdown::Normal,
                1 => Shutdown::Occurring,
                2 => Shutdown::Complete,
                _ => Shutdown::Reserved,
            },
        }
    }

    /// All ones: the device is gone (surprise removal, a dead link).
    pub fn absent(v: u32) -> bool {
        v == u32::MAX
    }
}

/// AQA for admin queues of `sq` and `cq` entries (2..=4096 each).
pub fn aqa(sq: u16, cq: u16) -> Option<u32> {
    let ok = |n: u16| (2..=4096).contains(&n);
    (ok(sq) && ok(cq)).then(|| u32::from(sq - 1) | u32::from(cq - 1) << 16)
}

/// The version register as (major, minor, tertiary).
pub fn version(v: u32) -> (u16, u8, u8) {
    ((v >> 16) as u16, (v >> 8) as u8, v as u8)
}
