//! Submission queue entries (64 bytes, NVMe base spec §4.2) for the
//! commands leatos uses: admin (Identify, queues, logs, features,
//! self-test) and NVM (read, write, flush).

/// Admin opcodes.
pub const ADMIN_DELETE_SQ: u8 = 0x00;
pub const ADMIN_CREATE_SQ: u8 = 0x01;
pub const ADMIN_GET_LOG_PAGE: u8 = 0x02;
pub const ADMIN_DELETE_CQ: u8 = 0x04;
pub const ADMIN_CREATE_CQ: u8 = 0x05;
pub const ADMIN_IDENTIFY: u8 = 0x06;
pub const ADMIN_SET_FEATURES: u8 = 0x09;
pub const ADMIN_SELF_TEST: u8 = 0x14;
/// NVM opcodes.
pub const NVM_FLUSH: u8 = 0x00;
pub const NVM_WRITE: u8 = 0x01;
pub const NVM_READ: u8 = 0x02;

/// Identify CNS values.
pub const CNS_NAMESPACE: u8 = 0x00;
pub const CNS_CONTROLLER: u8 = 0x01;
pub const CNS_ACTIVE_NAMESPACES: u8 = 0x02;

/// Log pages.
pub const LOG_ERROR: u8 = 0x01;
pub const LOG_SMART: u8 = 0x02;
pub const LOG_SELF_TEST: u8 = 0x06;

/// Feature: Number of Queues.
pub const FEAT_NUM_QUEUES: u8 = 0x07;

/// Every namespace (the controller's log, a self-test of all).
pub const NSID_ALL: u32 = 0xffff_ffff;

/// One command; [`Command::bytes`] lays it out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Command {
    pub opcode: u8,
    /// Command identifier, echoed in the completion.
    pub cid: u16,
    pub nsid: u32,
    pub prp1: u64,
    pub prp2: u64,
    pub cdw10: u32,
    pub cdw11: u32,
    pub cdw12: u32,
    pub cdw13: u32,
    pub cdw14: u32,
    pub cdw15: u32,
}

impl Command {
    /// The 64-byte entry (PRPs, no fused operation, little endian).
    pub fn bytes(&self) -> [u8; 64] {
        let mut b = [0u8; 64];
        b[0..4].copy_from_slice(&(u32::from(self.opcode) | u32::from(self.cid) << 16).to_le_bytes());
        b[4..8].copy_from_slice(&self.nsid.to_le_bytes());
        b[24..32].copy_from_slice(&self.prp1.to_le_bytes());
        b[32..40].copy_from_slice(&self.prp2.to_le_bytes());
        for (i, d) in [self.cdw10, self.cdw11, self.cdw12, self.cdw13, self.cdw14, self.cdw15].iter().enumerate() {
            b[40 + 4 * i..44 + 4 * i].copy_from_slice(&d.to_le_bytes());
        }
        b
    }

    /// Identify (`cns`) into the 4 KiB page at `prp1`.
    pub fn identify(cns: u8, nsid: u32, prp1: u64) -> Self {
        Command { opcode: ADMIN_IDENTIFY, nsid, prp1, cdw10: u32::from(cns), ..Default::default() }
    }

    /// Create I/O completion queue `qid` of `entries` at `prp1`
    /// (contiguous), without interrupts (the driver polls).
    pub fn create_cq(qid: u16, entries: u16, prp1: u64) -> Self {
        Command {
            opcode: ADMIN_CREATE_CQ,
            prp1,
            cdw10: u32::from(qid) | u32::from(entries.saturating_sub(1)) << 16,
            cdw11: 1, // physically contiguous, IEN clear
            ..Default::default()
        }
    }

    /// Create I/O submission queue `qid` of `entries` at `prp1`
    /// (contiguous), completing on `cqid`.
    pub fn create_sq(qid: u16, entries: u16, cqid: u16, prp1: u64) -> Self {
        Command {
            opcode: ADMIN_CREATE_SQ,
            prp1,
            cdw10: u32::from(qid) | u32::from(entries.saturating_sub(1)) << 16,
            cdw11: 1 | u32::from(cqid) << 16, // contiguous, priority urgent (ignored for RR)
            ..Default::default()
        }
    }

    pub fn delete_sq(qid: u16) -> Self {
        Command { opcode: ADMIN_DELETE_SQ, cdw10: u32::from(qid), ..Default::default() }
    }

    pub fn delete_cq(qid: u16) -> Self {
        Command { opcode: ADMIN_DELETE_CQ, cdw10: u32::from(qid), ..Default::default() }
    }

    /// Get Log Page `lid`, `bytes` long (a multiple of 4, ≥ 4) from
    /// offset 0, into `prp1` / `prp2`.
    pub fn get_log_page(lid: u8, nsid: u32, bytes: u32, prp1: u64, prp2: u64) -> Self {
        let numd = (bytes / 4).max(1) - 1;
        Command {
            opcode: ADMIN_GET_LOG_PAGE,
            nsid,
            prp1,
            prp2,
            cdw10: u32::from(lid) | (numd & 0xffff) << 16,
            cdw11: numd >> 16,
            ..Default::default()
        }
    }

    /// Set Features: Number of Queues, `sq` / `cq` I/O queues asked for.
    pub fn set_num_queues(sq: u16, cq: u16) -> Self {
        Command {
            opcode: ADMIN_SET_FEATURES,
            cdw10: u32::from(FEAT_NUM_QUEUES),
            cdw11: u32::from(sq.saturating_sub(1)) | u32::from(cq.saturating_sub(1)) << 16,
            ..Default::default()
        }
    }

    /// Device Self-test: 1 short, 2 extended, 0xF abort; all namespaces.
    pub fn self_test(code: u8) -> Self {
        Command { opcode: ADMIN_SELF_TEST, nsid: NSID_ALL, cdw10: u32::from(code & 0xf), ..Default::default() }
    }

    /// Read or write `blocks` (1..=65536) logical blocks from `lba`.
    pub fn rw(write: bool, nsid: u32, lba: u64, blocks: u32, prp1: u64, prp2: u64) -> Self {
        Command {
            opcode: if write { NVM_WRITE } else { NVM_READ },
            nsid,
            prp1,
            prp2,
            cdw10: lba as u32,
            cdw11: (lba >> 32) as u32,
            cdw12: blocks.clamp(1, 65_536) - 1,
            ..Default::default()
        }
    }

    pub fn flush(nsid: u32) -> Self {
        Command { opcode: NVM_FLUSH, nsid, ..Default::default() }
    }

    /// The same command with identifier `cid`.
    pub fn with_cid(mut self, cid: u16) -> Self {
        self.cid = cid;
        self
    }
}
