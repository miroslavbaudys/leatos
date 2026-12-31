//! Arch-neutral page-table builder (identity map, 4 KiB granule,
//! 512-entry tables). Table construction is **safe code**: tables live in an
//! owned arena and are found by index, never through raw descriptor
//! pointers. The single `unsafe` is switching the CPU to the finished tree
//! ([`AddressSpace::activate`]). The arch backend supplies the descriptor
//! encoding.
//!
//! Kernel layout applied by [`init`]:
//!
//! | region                 | permissions           |
//! |------------------------|-----------------------|
//! | platform MMIO          | device, RW, XN        |
//! | DTB/firmware (RAM start..kernel)| RO, XN       |
//! | .text                  | **RX**                |
//! | .rodata                | RO, XN                |
//! | .data/.bss/boot tables | RW, XN                |
//! | stack guard pages      | **unmapped**          |
//! | stacks, heap           | RW, XN                |
//! | PCIe ECAM              | device, RW, XN        |
//! | `mm::dma`'s pool       | uncached, RW, XN      |
//!
//! On aarch64 SCTLR_EL1.WXN is also set (writable ⇒ never executable).

use crate::arch::mmu as hw;
use crate::mm::sym;
use crate::platform::BootInfo;
use crate::println;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use spin::Mutex;

/// The active address space, kept so device MMIO found later (PCI BARs that
/// firmware placed anywhere in the PCI hole) can be mapped: [`map_device`].
static LIVE: Mutex<Option<AddressSpace>> = Mutex::new(None);
/// The boot module is mapped read-only (`init`), so `mm::heap::module` may
/// hand it out.
static MODULE_MAPPED: AtomicBool = AtomicBool::new(false);

pub fn module_mapped() -> bool {
    MODULE_MAPPED.load(Ordering::Acquire)
}

pub const PAGE: usize = 4096;
const ENTRIES: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Perm {
    /// Executable code.
    Rx,
    /// Read-only data.
    Ro,
    /// Read-write data, never executable.
    Rw,
    /// Read-write data the caches never hold: descriptor rings shared with
    /// a device whose DMA is not coherent (`mm::dma`). x86_64: as `Rw`.
    Uncached,
    /// MMIO.
    Device,
}

#[repr(C, align(4096))]
pub struct Table([u64; ENTRIES]);

/// Identity-mapped translation table tree under construction.
pub struct AddressSpace {
    /// `tables[0]` is the root. Boxes never move, so their addresses are
    /// stable physical addresses (identity map).
    tables: Vec<Box<Table>>,
}

fn table_addr(t: &Table) -> u64 {
    t as *const Table as u64
}

impl AddressSpace {
    pub fn new() -> Self {
        Self {
            tables: alloc::vec![Box::new(Table([0; ENTRIES]))],
        }
    }

    fn index_of(&self, addr: u64) -> usize {
        self.tables
            .iter()
            .position(|t| table_addr(t) == addr)
            .expect("mmu: table descriptor points outside the arena")
    }

    /// Identity-map `[start, end)` with `perm`, using the largest blocks that
    /// alignment allows. `start` and `end` must be page-aligned.
    pub fn map(&mut self, start: usize, end: usize, perm: Perm) {
        assert!(
            start.is_multiple_of(PAGE) && end.is_multiple_of(PAGE),
            "mmu: unaligned region"
        );
        assert!(
            end as u64 <= 1 << hw::VA_BITS,
            "mmu: region beyond VA space"
        );
        let mut addr = start;
        while addr < end {
            let mut t = 0;
            for level in 0..hw::LEVELS {
                let shift = hw::TOP_LEVEL_SHIFT - 9 * level;
                let size = 1usize << shift;
                let slot = (addr >> shift) & (ENTRIES - 1);
                let entry = self.tables[t].0[slot];
                let last = level == hw::LEVELS - 1;
                let fits = addr.is_multiple_of(size) && end - addr >= size;
                if last || (hw::block_allowed(level) && fits && !hw::is_valid(entry)) {
                    assert!(!hw::is_valid(entry), "mmu: {addr:#x} mapped twice");
                    self.tables[t].0[slot] = hw::leaf_desc(addr as u64, perm, level);
                    addr += size;
                    break;
                }
                t = if hw::is_valid(entry) {
                    assert!(
                        hw::is_table(entry, level),
                        "mmu: {addr:#x} overlaps a block mapping"
                    );
                    self.index_of(hw::desc_addr(entry))
                } else {
                    let new = Box::new(Table([0; ENTRIES]));
                    let desc = hw::table_desc(table_addr(&new));
                    self.tables.push(new);
                    self.tables[t].0[slot] = desc;
                    self.tables.len() - 1
                };
            }
        }
    }

    /// Is the page at `addr` mapped (by a page or a larger block)?
    fn is_mapped(&self, addr: usize) -> bool {
        self.entry_at(addr).0
    }

    /// Whether `addr` is mapped, and where the block, page or hole in the
    /// tables that says so ends.
    fn entry_at(&self, addr: usize) -> (bool, usize) {
        let mut t = 0;
        for level in 0..hw::LEVELS {
            let shift = hw::TOP_LEVEL_SHIFT - 9 * level;
            let entry = self.tables[t].0[(addr >> shift) & (ENTRIES - 1)];
            let end = (addr | ((1usize << shift) - 1)).saturating_add(1);
            if !hw::is_valid(entry) {
                return (false, end);
            }
            if !hw::is_table(entry, level) {
                return (true, end);
            }
            t = self.index_of(hw::desc_addr(entry));
        }
        (true, addr + PAGE)
    }

    /// Map what is not mapped yet of `[start, end)` (page-aligned), in the
    /// largest blocks: whether there was anything. A graphics card's BAR may
    /// have 16 GiB: by the page that took minutes and 32 MiB of tables.
    fn map_missing(&mut self, start: usize, end: usize, perm: Perm) -> bool {
        let mut added = false;
        let mut at = start;
        while at < end {
            // The hole from `at` on, over as many table entries as it has.
            let mut hole = at;
            let mapped_until = loop {
                if hole >= end {
                    break end;
                }
                match self.entry_at(hole) {
                    (true, until) => break until,
                    (false, until) => hole = until.min(end),
                }
            };
            if hole > at {
                self.map(at, hole, perm);
                added = true;
            }
            at = mapped_until.max(hole);
        }
        added
    }

    /// Switch the CPU to this address space and return the table count.
    /// The tables then live in [`LIVE`] for the rest of the kernel's life.
    ///
    /// # Safety
    /// The tree must identity-map everything the kernel touches from now on
    /// (code, stacks, heap, MMIO) with compatible attributes.
    pub unsafe fn activate(self) -> usize {
        let n = self.tables.len();
        let root = table_addr(&self.tables[0]);
        let mut live = LIVE.lock();
        assert!(live.is_none(), "mmu: address space activated twice");
        *live = Some(self); // boxes don't move: the root stays at `root`
        // SAFETY: forwarded from the caller's contract; the tables are kept
        // in LIVE, never freed.
        unsafe { hw::activate(root) };
        n
    }
}

fn align_down(x: usize) -> usize {
    x & !(PAGE - 1)
}
fn align_up(x: usize) -> usize {
    (x + PAGE - 1) & !(PAGE - 1)
}

/// Build the kernel address space and switch to it. Requires the heap.
pub fn init(info: &BootInfo) {
    let mut space = AddressSpace::new();

    let platform = hw::platform_mmio(info);
    let covered = |lo: usize, hi: usize| platform.iter().any(|&(s, e)| s <= lo && hi <= e);
    for &(start, end) in platform {
        space.map(start, end, Perm::Device);
    }
    // Device registers from the firmware tables, where not covered above.
    for &(start, len) in info.mmio.iter().flatten() {
        let (lo, hi) = (align_down(start), align_up(start + len.max(1)));
        if !covered(lo, hi) {
            for page in (lo..hi).step_by(PAGE) {
                if !space.is_mapped(page) {
                    space.map(page, page + PAGE, Perm::Device);
                }
            }
        }
    }
    if let Some((base, size)) = info.pcie.and_then(|p| p.mmio()) {
        let (lo, hi) = (align_down(base), align_up(base + size));
        // QEMU virt with highmem-ecam=off: in the first GiB, mapped above.
        if !covered(lo, hi) {
            space.map(lo, hi, Perm::Device);
        }
    }

    // Kernel image, section by section.
    space.map(sym::text_start(), sym::text_end(), Perm::Rx);
    space.map(sym::rodata_start(), sym::rodata_end(), Perm::Ro);
    space.map(sym::data_start(), sym::data_end(), Perm::Rw);
    // Stacks. The guard pages below each stack are deliberately left unmapped.
    space.map(sym::exc_stack_bottom(), sym::exc_stack_top(), Perm::Rw);
    space.map(sym::stack_bottom(), sym::stack_top(), Perm::Rw);
    crate::mm::stacks::check_layout();
    for s in crate::mm::stacks::all_secondary() {
        space.map(s.exc.0, s.exc.1, Perm::Rw);
        space.map(s.stack.0, s.stack.1, Perm::Rw);
    }
    // Heap and staging: every free gap of the RAM bank, both sides of the
    // kernel (`heap::regions`, whole pages). The rest of the bank stays
    // unmapped, apart from what follows.
    let (gaps, n) = crate::mm::heap::regions(info);
    let (ulo, uhi) = crate::mm::dma::reserve_uncached(info).unwrap_or((0, 0));
    for &(lo, hi) in &gaps[..n] {
        if lo <= ulo && uhi <= hi && ulo < uhi {
            space.map(lo, ulo, Perm::Rw);
            space.map(ulo, uhi, Perm::Uncached);
            space.map(uhi, hi, Perm::Rw);
        } else {
            space.map(lo, hi, Perm::Rw);
        }
    }
    // The boot module and the firmware data kept (`BootInfo::keep`, the
    // aarch64 DTB), read-only (never executable): their pages that are not
    // mapped yet.
    for (m, len) in [info.module, info.keep].into_iter().flatten() {
        for page in (align_down(m)..align_up(m + len)).step_by(PAGE) {
            if !space.is_mapped(page) {
                space.map(page, page + PAGE, Perm::Ro);
            }
        }
    }

    // SAFETY: code, data, stacks, heap, the boot module, the kept firmware
    // data and all MMIO in use are mapped above.
    let tables = unsafe { space.activate() };
    crate::mm::dma::uncached_mapped();
    MODULE_MAPPED.store(info.module.is_some(), Ordering::Release);
    println!("  mmu             : 4 KiB pages, W^X, guard pages ({tables} tables)");
}

/// Map `[start, end)` as device memory in the live address space, skipping
/// what is already mapped (e.g. inside a platform
/// MMIO window). For PCI BARs, which on PCs firmware places anywhere in the
/// PCI hole. Only adds mappings: nothing in use changes.
pub fn map_device(start: usize, end: usize) {
    let (start, end) = (align_down(start), align_up(end));
    let mut live = LIVE.lock();
    let space = live.as_mut().expect("mmu: map_device before mmu::init");
    if space.map_missing(start, end, Perm::Device) {
        hw::sync_tables();
    }
}

/// Map `[start, end)` of RAM read-write (never executable) in the live
/// address space, skipping pages already mapped. For the x86_64 SMP
/// trampoline page below 1 MiB, which the boot core writes and the other
/// cores execute with paging off / on the boot tables.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub fn map_ram_rw(start: usize, end: usize) {
    let (start, end) = (align_down(start), align_up(end));
    let mut live = LIVE.lock();
    let space = live.as_mut().expect("mmu: map_ram_rw before mmu::init");
    if space.map_missing(start, end, Perm::Rw) {
        hw::sync_tables();
    }
}

/// Is `addr` inside one of the unmapped stack guard pages?
pub fn guard_page_name(addr: usize) -> Option<&'static str> {
    let in_page = |base: usize| addr >= base && addr < base + PAGE;
    if in_page(sym::stack_guard()) {
        Some("kernel stack overflow (guard page)")
    } else if in_page(sym::exc_stack_guard()) {
        Some("exception stack overflow (guard page)")
    } else {
        crate::mm::stacks::guard_name(addr)
    }
}

/// Physical address of the live root translation table (for secondary
/// cores, which switch to the same address space).
pub fn root() -> u64 {
    let live = LIVE.lock();
    table_addr(&live.as_ref().expect("mmu: root before mmu::init").tables[0])
}
