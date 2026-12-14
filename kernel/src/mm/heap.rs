//! Kernel heap: the RAM bank that holds the kernel, minus the kernel image,
//! the boot module and the firmware data the kernel keeps
//! (`BootInfo::keep`, the aarch64 DTB): every gap between them, on both
//! sides of the kernel ([`regions`]; a kernel a loader put high in RAM
//! leaves the RAM below it to the heap too). The **staging area** comes off
//! the top of the highest gap above the kernel (where an uploaded kernel
//! waits for the in-RAM upgrade, `crate::upgrade`: the copy into place must
//! never overwrite it, and runs from above the destination). Packet buffers
//! come from `net::packet`'s pool, not ad-hoc allocations.
//!
//! The **persistent log** (`crate::pstore`) has a fixed place
//! ([`pstore_spot`]: 64 MiB above the bank's start, rounded to 2 MiB): every
//! kernel on the machine computes the same place, low in RAM where boot
//! loaders and UEFI firmware, which allocate from the top down, leave it
//! alone; carved out of the gap that holds it ([`pstore_area`]), so it is
//! neither heap nor mapped Normal; the next kernel of a kexec never goes
//! there (`crate::upgrade`).
//!
//! A **boot module** (the install image, docs/install.md §3.2) lies in RAM
//! the loader calls available: it is never part of a gap, and [`module`]
//! hands out its bytes (mapped read-only by `mm::mmu`).
//!
//! The allocator is `talc` (free blocks binned by size, boundary tags:
//! allocation and free cost do not grow with fragmentation). Boot argument
//! `heap=list` selects the first-fit linked list used before 2026-11-22,
//! whose every allocation and free walks the free holes: on the apu4 the
//! conntrack pass slowed from 75 to 1186 µs over a day (`heap_bench=N`
//! measures it). It stays as the benchmark's control and a fallback.
//!
//! Every allocation and free is timed ([`stats`]): the time spent waiting
//! for the one heap lock (other cores) and the time holding it. The
//! counters live under the same lock, so they cost no atomics.

use crate::mm::sym;
use crate::platform::BootInfo;
use crate::println;
use core::sync::atomic::{AtomicBool, Ordering};
use core::alloc::{GlobalAlloc, Layout as AllocLayout};
use core::ptr::{self, NonNull};
use linked_list_allocator::Heap;
use talc::{ErrOnOom, Span, Talc};
use spin::{Mutex, Once};

/// Staging area size, where the arch supports the in-RAM upgrade and RAM allows.
pub const STAGING_SIZE: usize = 32 << 20;
static STAGING: Once<(usize, usize)> = Once::new();
static STAGING_TAKEN: AtomicBool = AtomicBool::new(false);
/// The boot module (start, length), kept out of the heap.
static MODULE: Once<(usize, usize)> = Once::new();

#[global_allocator]
static HEAP: TimedHeap = TimedHeap(Mutex::new(Inner {
    talc: Talc::new(ErrOnOom),
    list: Heap::empty(),
    use_list: false,
    alloc: Op::ZERO,
    free: Op::ZERO,
    wait: Op::ZERO,
    live: 0,
}));

/// Counts and timer ticks of one kind of heap operation.
#[derive(Clone, Copy)]
struct Op {
    n: u64,
    ticks: u64,
    max: u64,
}

impl Op {
    const ZERO: Self = Self { n: 0, ticks: 0, max: 0 };

    fn record(&mut self, dt: u64) {
        self.n += 1;
        self.ticks += dt;
        self.max = self.max.max(dt);
    }
}

struct Inner {
    talc: Talc<ErrOnOom>,
    /// `heap=list`: the one claimed at boot; the other stays empty.
    list: Heap,
    use_list: bool,
    /// Lock held by `allocate_first_fit` / `deallocate`.
    alloc: Op,
    free: Op,
    /// Lock wait, both kinds.
    wait: Op,
    /// Allocations not yet freed (the free list has at most one more hole).
    live: u64,
}

/// `talc` or `linked_list_allocator` under one lock, timed.
struct TimedHeap(Mutex<Inner>);

// SAFETY: allocation and deallocation go straight to the allocator chosen
// at boot (`talc::Talc` or `linked_list_allocator::Heap`) under a lock, as
// their own locked wrappers do; the timing only reads the clock and updates
// counters.
unsafe impl GlobalAlloc for TimedHeap {
    unsafe fn alloc(&self, layout: AllocLayout) -> *mut u8 {
        let t0 = crate::timer::ticks();
        let mut g = self.0.lock();
        let t1 = crate::timer::ticks();
        let p = if g.use_list {
            g.list.allocate_first_fit(layout)
        } else {
            // SAFETY: `GlobalAlloc::alloc`'s contract: `layout` has a
            // non-zero size (talc's only requirement).
            unsafe { g.talc.malloc(layout) }
        };
        let p = p.map_or(ptr::null_mut(), |p| p.as_ptr());
        let t2 = crate::timer::ticks();
        g.wait.record(t1 - t0);
        g.alloc.record(t2 - t1);
        if !p.is_null() {
            g.live += 1;
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: AllocLayout) {
        let Some(p) = NonNull::new(ptr) else { return };
        let t0 = crate::timer::ticks();
        let mut g = self.0.lock();
        let t1 = crate::timer::ticks();
        if g.use_list {
            // SAFETY: the caller's `GlobalAlloc::dealloc` contract: `ptr`
            // came from `alloc` above (this allocator) with this `layout`.
            unsafe { g.list.deallocate(p, layout) };
        } else {
            // SAFETY: as above, for talc.
            unsafe { g.talc.free(p, layout) };
        }
        let t2 = crate::timer::ticks();
        g.wait.record(t1 - t0);
        g.free.record(t2 - t1);
        g.live -= 1;
    }
}

/// One kind of heap operation since boot, in nanoseconds.
#[derive(Clone, Copy, Debug)]
pub struct OpTimes {
    pub count: u64,
    pub total_ns: u64,
    pub max_ns: u64,
}

/// Heap operation costs since boot ([`stats`]).
#[derive(Clone, Copy, Debug)]
pub struct Stats {
    /// `"talc"` or `"list"` (`heap=list`).
    pub allocator: &'static str,
    /// Free holes between allocations (talc only).
    pub fragments: Option<usize>,
    /// Allocations not yet freed.
    pub live: u64,
    /// Time holding the lock to allocate (the list: the first-fit walk).
    pub alloc: OpTimes,
    /// Time holding the lock to free (the list: the walk to the insertion point).
    pub free: OpTimes,
    /// Time waiting for the lock (contention between cores).
    pub wait: OpTimes,
}

/// The heap's operation costs. Call it only after `timer::init`.
pub fn stats() -> Stats {
    let (alloc, free, wait, live, use_list, fragments) = {
        let g = HEAP.0.lock();
        let frags = g.talc.get_counters().fragment_count;
        (g.alloc, g.free, g.wait, g.live, g.use_list, frags)
    };
    let ns = |t: u64| crate::timer::ticks_to_duration(t).as_nanos() as u64;
    let times = |o: Op| OpTimes {
        count: o.n,
        total_ns: ns(o.ticks),
        max_ns: ns(o.max),
    };
    Stats {
        allocator: if use_list { "list" } else { "talc" },
        fragments: (!use_list).then_some(fragments),
        live,
        alloc: times(alloc),
        free: times(free),
        wait: times(wait),
    }
}

/// How the RAM region the kernel runs in is split (bytes), for the
/// management page.
#[derive(Clone, Copy, Debug)]
pub struct Layout {
    pub ram: usize,
    /// Kernel image, stacks and whatever lies below it in the region.
    pub kernel: usize,
    pub staging: usize,
    pub heap: usize,
}

static LAYOUT: Once<Layout> = Once::new();

pub fn layout() -> Option<Layout> {
    LAYOUT.get().copied()
}

fn align_down(x: usize) -> usize {
    x & !0xfff
}
fn align_up(x: usize) -> usize {
    (x + 0xfff) & !0xfff
}

/// Gaps smaller than this are left out (not worth a heap span).
const MIN_GAP: usize = 64 << 10;
/// Gaps the kernel, the module, the kept firmware data and the firmware's
/// reserved RAM can leave, and the persistent log's split of one of them.
pub const MAX_GAPS: usize = 12;

/// Free RAM, whole pages: the kernel's RAM bank and the others
/// (`BootInfo::ram_extra`) minus the kernel image, the boot module (unless
/// `module_carve=0`), `BootInfo::keep`, the firmware's reserved RAM and the
/// persistent log ([`pstore_area`]); the kernel's bank first, each bank
/// ascending, gaps under [`MIN_GAP`] left out. The heap and the staging area live in
/// them; `mm::mmu::init` maps them RW.
pub fn regions(info: &BootInfo) -> ([(usize, usize); MAX_GAPS], usize) {
    let (gaps, n) = gaps(info);
    let Some((at, len)) = pstore_area(info) else {
        return (gaps, n);
    };
    let mut out = [(0, 0); MAX_GAPS];
    let mut m = 0;
    for &(lo, hi) in &gaps[..n] {
        let parts = if lo <= at && at + len <= hi { [(lo, at), (at + len, hi)] } else { [(lo, hi), (0, 0)] };
        for (lo, hi) in parts {
            if hi > lo && hi - lo >= MIN_GAP && m < MAX_GAPS {
                out[m] = (lo, hi);
                m += 1;
            }
        }
    }
    (out, m)
}

/// The persistent log's place (start, length): `pstore::SIZE` bytes at the
/// RAM bank's start rounded up to 2 MiB, plus 64 MiB (above any kernel a
/// loader or kexec puts low: the staging area limits a kernel to 32 MiB).
pub fn pstore_spot(info: &BootInfo) -> (usize, usize) {
    let base = (info.ram.0 + (2 << 20) - 1) & !((2 << 20) - 1);
    (base + (64 << 20), crate::pstore::SIZE)
}

/// Where the persistent log lives: [`pstore_spot`], if it lies whole in a
/// free gap (not in the kernel, a module or firmware data) and leaves room
/// above it for the staging area. `None` with `pstore=0`.
pub fn pstore_area(info: &BootInfo) -> Option<(usize, usize)> {
    if crate::config::pstore_off() {
        return None;
    }
    let (at, len) = pstore_spot(info);
    let (gaps, n) = gaps(info);
    let inside = gaps[..n].iter().any(|&(lo, hi)| lo <= at && at + len <= hi);
    let room = at + len + 4 * STAGING_SIZE <= info.ram.0 + info.ram.1;
    (inside && room).then_some((at, len))
}

/// Every bank's free gaps: the kernel's bank first (in address order), then
/// the others (`BootInfo::ram_extra`), each around the same holes.
fn gaps(info: &BootInfo) -> ([(usize, usize); MAX_GAPS], usize) {
    let mut out = [(0, 0); MAX_GAPS];
    let mut n = 0;
    for bank in core::iter::once(info.ram).chain(info.ram_extra.into_iter().flatten()) {
        n += bank_gaps(info, bank, &mut out[n..]);
    }
    (out, n)
}

fn bank_gaps(info: &BootInfo, bank: (usize, usize), out: &mut [(usize, usize)]) -> usize {
    let (start, end) = (align_up(bank.0), align_down(bank.0 + bank.1));
    // As (start, end): the module and the kept data come as (start, length).
    let span = |r: Option<(usize, usize)>| r.map(|(a, l)| (a, a + l));
    let module = span(info.module.filter(|_| crate::config::module_carve()));
    let kernel = Some((sym::kernel_start(), sym::kernel_end()));
    let [r0, r1, r2, r3] = info.reserved.map(span);
    let mut holes = [kernel, module, span(info.keep), r0, r1, r2, r3]
        .map(|r| r.map(|(lo, hi)| (align_down(lo), align_up(hi))));
    let m = holes.len();
    holes.sort_unstable_by_key(|h| h.map_or(usize::MAX, |(lo, _)| lo));
    let mut n = 0;
    let mut push = |lo: usize, hi: usize| {
        if hi > lo && hi - lo >= MIN_GAP && n < out.len() {
            out[n] = (lo, hi);
            n += 1;
        }
    };
    let mut from = start;
    for (lo, hi) in holes.into_iter().take(m).flatten() {
        let (lo, hi) = (lo.clamp(start, end), hi.clamp(start, end));
        push(from, lo.max(from));
        from = from.max(hi);
    }
    push(from, end);
    n
}

/// [`pstore_spot`] of this boot (whether in use or not), for kexec.
static PSTORE_SPOT: Once<(usize, usize)> = Once::new();

/// The persistent log's place, which the next kernel of a kexec must not
/// overlap (it may use it even if this one does not).
pub fn pstore_reserved() -> Option<(usize, usize)> {
    PSTORE_SPOT.get().copied()
}

pub fn init(info: &BootInfo) {
    PSTORE_SPOT.call_once(|| pstore_spot(info));
    let (mut gaps, n) = regions(info);
    assert!(n > 0, "no RAM left for the heap");
    let gaps = &mut gaps[..n];
    if let Some(m) = info.module {
        MODULE.call_once(|| m);
    }
    // Staging: the top of the kernel's bank's highest gap, if it lies above
    // the kernel (the next kernel is copied downwards from it) and is large
    // enough. Never in another bank: a kexec hands on the kernel's bank.
    let bank_end = info.ram.0 + info.ram.1;
    if let Some(top) = gaps
        .iter_mut()
        .filter(|g| g.1 <= bank_end)
        .last()
        .filter(|g| g.0 >= sym::kernel_end())
        && crate::arch::kexec::SUPPORTED
        && top.1 - top.0 >= 4 * STAGING_SIZE
    {
        let s = (top.1 - STAGING_SIZE) & !0xfff;
        STAGING.call_once(|| (s, top.1 - s));
        top.1 = s;
    }
    let size: usize = gaps.iter().map(|g| g.1 - g.0).sum();
    let staging = STAGING.get().map_or(0, |&(_, l)| l);
    let ram = info.ram.1 + info.ram_extra.iter().flatten().map(|b| b.1).sum::<usize>();
    LAYOUT.call_once(|| Layout {
        ram,
        kernel: ram - size - staging,
        staging,
        heap: size,
    });
    let list = crate::config::heap_list();
    // The linked list takes one region: the largest gap.
    let largest = gaps.iter().copied().max_by_key(|g| g.1 - g.0).unwrap();
    {
        let mut g = HEAP.0.lock();
        g.use_list = list;
        if list {
            // SAFETY: the gap is RAM outside the kernel image, the module,
            // the kept firmware data and the staging area, mapped Normal RW
            // (boot map, later mm::mmu), used by nothing else; called once.
            unsafe { g.list.init(largest.0 as *mut u8, largest.1 - largest.0) };
        } else {
            for &(lo, hi) in gaps.iter() {
                let span = Span::from_base_size(lo as *mut u8, hi - lo);
                // SAFETY: as above, for every gap: talc gets sole use of it.
                let claimed = unsafe { g.talc.claim(span) };
                claimed.expect("heap: talc could not claim a gap");
            }
        }
    }
    let shown = if list { core::slice::from_ref(&largest) } else { &*gaps };
    for (i, &(lo, hi)) in shown.iter().enumerate() {
        println!(
            "  heap            : {lo:#x}..{hi:#x} ({} MiB{}){}",
            (hi - lo) >> 20,
            if i == 0 { if list { ", linked list" } else { ", talc" } } else { "" },
            STAGING
                .get()
                .filter(|&&(s, _)| s == hi)
                .map(|&(s, l)| alloc::format!(", upgrade staging {s:#x}..{:#x}", s + l))
                .unwrap_or_default()
        );
    }
}

/// The boot module's bytes (docs/install.md §3.2): `None` without one, or
/// before `mm::mmu::init` mapped it.
pub fn module() -> Option<&'static [u8]> {
    let &(start, len) = MODULE.get()?;
    if !crate::mm::mmu::module_mapped() {
        return None;
    }
    // SAFETY: [start, start + len) is the loader's module: kept out of the
    // heap and the staging area by `regions` (whole pages), mapped
    // read-only by mm::mmu::init (checked above), never written or freed
    // by the kernel, so shared references to it stay valid for ever.
    Some(unsafe { core::slice::from_raw_parts(start as *const u8, len) })
}

/// The staging area, handed out once at a time (to the boot loader in
/// `crate::upgrade`, then the management server).
pub fn take_staging() -> Option<&'static mut [u8]> {
    let &(start, len) = STAGING.get()?;
    if STAGING_TAKEN.swap(true, Ordering::AcqRel) {
        return None;
    }
    // SAFETY: [start, start + len) is RAM excluded from the heap above,
    // mapped RW by mm::mmu (it maps every gap whole, staging included),
    // and this is the only reference ever created (STAGING_TAKEN).
    Some(unsafe { core::slice::from_raw_parts_mut(start as *mut u8, len) })
}

/// Hand the staging area back (the boot loader in `crate::upgrade` did not
/// use it), so [`take_staging`] can give it out again. Taking the slice by
/// value ends the caller's only reference to it.
pub fn return_staging(staging: &'static mut [u8]) {
    let ours = STAGING
        .get()
        .is_some_and(|&(start, len)| staging.as_ptr() as usize == start && staging.len() == len);
    assert!(ours, "return_staging: not the staging area");
    STAGING_TAKEN.store(false, Ordering::Release);
}

/// (used, free) bytes.
pub fn usage() -> (usize, usize) {
    let g = HEAP.0.lock();
    if g.use_list {
        (g.list.used(), g.list.free())
    } else {
        let c = g.talc.get_counters();
        (c.allocated_bytes, c.available_bytes)
    }
}
