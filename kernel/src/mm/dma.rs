//! DMA support: the `virtio-drivers` `Hal`, and [`DmaRegion`] for drivers
//! that own their descriptor rings (igb).
//!
//! The kernel identity-maps all RAM (VA == PA), and most devices we drive
//! (QEMU's, and PCIe on x86 hardware) are cache-coherent, so sharing a
//! buffer with a device is just handing over its address ([`bus_addr`]).
//!
//! **Non-coherent PCIe** (the CM4's slot, `drivers::bcm2711_pcie`): cards
//! see RAM at an offset ([`set_pci_offset`]) and past the caches. Then
//! [`DmaRegion`]s come from a pool mapped uncached, as several descriptors
//! share a cache line and writing one back could overwrite what the device
//! just put into its neighbour; packet buffers own their lines and get
//! cache maintenance ([`to_device`], [`from_device`]). The virtio `Hal`
//! does neither: such a bus has no virtio devices.

use crate::platform::{BootInfo, PcieAccess};
use crate::{arch, println};
use alloc::alloc::{Layout, alloc_zeroed, dealloc};
use alloc::vec::Vec;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use spin::Mutex;
use virtio_drivers::{BufferDirection, Hal, PAGE_SIZE, PhysAddr};

/// MMIO ranges that BAR addresses may fall into: every memory BAR that
/// `pci` found and mapped as device memory.
static MMIO: Mutex<Vec<(usize, usize)>> = Mutex::new(Vec::new());

/// The uncached pool: rings and tables of a few devices (a NIC's take
/// 9 KiB, NVMe's with its buffer the most).
const POOL: usize = 1 << 20;
/// What is left of it (next free address, end).
static UNCACHED: Mutex<(usize, usize)> = Mutex::new((0, 0));
/// PCI DMA is not coherent: the pool is mapped and in use.
static NONCOHERENT: AtomicBool = AtomicBool::new(false);
/// PCI bus address of RAM address 0.
static PCI_OFFSET: AtomicU64 = AtomicU64::new(0);

/// The address a PCI device uses for `ptr` (identity mapping, no IOMMU).
/// Not for devices on the SoC's own bus: theirs is the CPU's.
pub fn bus_addr(ptr: *const u8) -> u64 {
    ptr as u64 + PCI_OFFSET.load(Ordering::Relaxed)
}

/// PCI devices see RAM address 0 at `offset`. Before any driver starts.
pub fn set_pci_offset(offset: u64) {
    PCI_OFFSET.store(offset, Ordering::Relaxed);
}

/// `mm::mmu::init`, before it builds the page tables: the pool to map
/// uncached, if this machine's PCI needs it (or `dma_uncached=1`). Written
/// back and out of the caches.
pub fn reserve_uncached(info: &BootInfo) -> Option<(usize, usize)> {
    let bcm = info.pcie.is_some_and(|p| matches!(p.access, PcieAccess::Bcm2711 { .. }));
    if !bcm && !crate::config::dma_uncached() {
        return None;
    }
    let layout = Layout::from_size_align(POOL, PAGE_SIZE).expect("dma: bad pool layout");
    // SAFETY: `layout` has non-zero size.
    let ptr = unsafe { alloc_zeroed(layout) };
    assert!(!ptr.is_null(), "dma: no memory for the uncached pool");
    arch::cpu::dma_from_device(ptr, POOL);
    *UNCACHED.lock() = (ptr as usize, ptr as usize + POOL);
    Some((ptr as usize, ptr as usize + POOL))
}

/// The pool is mapped uncached now: use it.
pub fn uncached_mapped() {
    let (start, end) = *UNCACHED.lock();
    if start < end {
        // Clean lines fetched through the old mapping since.
        arch::cpu::dma_from_device(start as *const u8, end - start);
        NONCOHERENT.store(true, Ordering::Release);
        println!("  dma             : not coherent, rings in {} KiB of uncached memory", POOL >> 10);
    }
}

fn alloc_uncached(len: usize, align: usize) -> *mut u8 {
    let mut pool = UNCACHED.lock();
    let at = pool.0.next_multiple_of(align);
    assert!(at + len <= pool.1, "dma: the uncached pool is used up");
    pool.0 = at + len;
    at as *mut u8
}

/// Before a PCI device reads the packet at `ptr`: out of the caches, if
/// its DMA is not coherent.
#[inline]
pub fn to_device(ptr: *const u8, len: usize) {
    if NONCOHERENT.load(Ordering::Relaxed) {
        arch::cpu::dma_to_device(ptr, len);
    }
}

/// Before a PCI device may write to the buffer at `ptr`, and again once it
/// has (`arch::cpu::dma_from_device`), if its DMA is not coherent.
#[inline]
pub fn from_device(ptr: *const u8, len: usize) {
    if NONCOHERENT.load(Ordering::Relaxed) {
        arch::cpu::dma_from_device(ptr, len);
    }
}

/// Memory shared with a device for its whole lifetime: zeroed, aligned,
/// accessed only with volatile 32/64-bit loads and stores at checked
/// offsets (the device may write it at any time). Never freed: a device
/// that was not reset could still write to it, so it is leaked instead.
pub struct DmaRegion {
    ptr: NonNull<u8>,
    len: usize,
}

// SAFETY: the region exclusively owns its allocation (like a `Box`); the
// only other party is the device, which is not a thread.
unsafe impl Send for DmaRegion {}

impl DmaRegion {
    /// `len` bytes aligned to `align` (a power of two). Panics when out of memory.
    pub fn new(len: usize, align: usize) -> Self {
        assert!(len > 0 && len.is_multiple_of(8));
        let layout = Layout::from_size_align(len, align.max(8)).expect("dma: bad region layout");
        let ptr = if NONCOHERENT.load(Ordering::Acquire) {
            alloc_uncached(len, layout.align()) // zeroed, never handed out twice
        } else {
            // SAFETY: `layout` has non-zero size.
            unsafe { alloc_zeroed(layout) }
        };
        Self {
            ptr: NonNull::new(ptr).expect("dma: out of memory"),
            len,
        }
    }

    pub fn bus_addr(&self) -> u64 {
        bus_addr(self.ptr.as_ptr())
    }

    pub fn len(&self) -> usize {
        self.len
    }

    fn at<T>(&self, offset: usize) -> *mut T {
        let size = core::mem::size_of::<T>();
        assert!(
            offset.is_multiple_of(size) && offset.checked_add(size).is_some_and(|end| end <= self.len),
            "dma: offset {offset:#x} out of range"
        );
        self.ptr.as_ptr().wrapping_add(offset).cast()
    }

    pub fn read32(&self, offset: usize) -> u32 {
        // SAFETY: in bounds and aligned (checked by `at`), memory owned by
        // this region for 'static; volatile because the device writes it.
        unsafe { self.at::<u32>(offset).read_volatile() }
    }

    pub fn write32(&mut self, offset: usize, value: u32) {
        // SAFETY: as in `read32`.
        unsafe { self.at::<u32>(offset).write_volatile(value) }
    }

    pub fn write64(&mut self, offset: usize, value: u64) {
        // SAFETY: as in `read32`.
        unsafe { self.at::<u64>(offset).write_volatile(value) }
    }

    /// Copy `src` into the region at `offset` (8-byte aligned, a multiple
    /// of 8 long): sector data the device then reads (AHCI).
    pub fn copy_in(&mut self, offset: usize, src: &[u8]) {
        assert!(offset.is_multiple_of(8) && src.len().is_multiple_of(8));
        for (i, c) in src.as_chunks::<8>().0.iter().enumerate() {
            self.write64(offset + i * 8, u64::from_ne_bytes(*c));
        }
    }

    /// Copy `dst.len()` bytes out of the region at `offset` (both as in
    /// [`Self::copy_in`]): sector data the device wrote.
    pub fn copy_out(&self, offset: usize, dst: &mut [u8]) {
        assert!(offset.is_multiple_of(8) && dst.len().is_multiple_of(8));
        for (i, c) in dst.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            *c = self.read64(offset + i * 8).to_ne_bytes();
        }
    }

    pub fn read64(&self, offset: usize) -> u64 {
        // SAFETY: as in `read32`.
        unsafe { self.at::<u64>(offset).read_volatile() }
    }

    /// Write a buffer's bus address into a descriptor: the DMA hand-off.
    ///
    /// # Safety
    /// Once the device sees the descriptor, it may read or write the buffer
    /// at `addr` (as large as the descriptor says). The caller must keep
    /// that memory allocated and untouched by Rust code until the device
    /// reports the descriptor done.
    pub unsafe fn write_buffer_addr(&mut self, offset: usize, addr: u64) {
        self.write64(offset, addr);
    }
}

pub fn add_mmio_range(start: usize, end: usize) {
    MMIO.lock().push((start, end));
}

fn layout(pages: usize) -> Layout {
    Layout::from_size_align(pages * PAGE_SIZE, PAGE_SIZE).expect("dma: bad layout")
}

pub struct DmaHal;

// SAFETY: `dma_alloc` returns zeroed, page-aligned, exclusively owned heap
// memory; addresses are identity-mapped; MMIO translation is range-checked.
unsafe impl Hal for DmaHal {
    fn dma_alloc(pages: usize, _direction: BufferDirection) -> (PhysAddr, NonNull<u8>) {
        // SAFETY: the layout has non-zero size (pages >= 1 by contract).
        let ptr = unsafe { alloc_zeroed(layout(pages.max(1))) };
        let ptr = NonNull::new(ptr).expect("dma: out of memory");
        (ptr.as_ptr() as PhysAddr, ptr)
    }

    unsafe fn dma_dealloc(_paddr: PhysAddr, vaddr: NonNull<u8>, pages: usize) -> i32 {
        // SAFETY: the caller passes back exactly what dma_alloc returned.
        unsafe { dealloc(vaddr.as_ptr(), layout(pages.max(1))) };
        0
    }

    unsafe fn mmio_phys_to_virt(paddr: PhysAddr, size: usize) -> NonNull<u8> {
        let p = paddr as usize;
        let end = p.checked_add(size).expect("dma: MMIO range overflows");
        assert!(
            MMIO.lock().iter().any(|&(s, e)| p >= s && end <= e),
            "dma: {p:#x}+{size:#x} is not inside a mapped PCI BAR"
        );
        NonNull::new(p as *mut u8).expect("dma: null MMIO address")
    }

    unsafe fn share(buffer: NonNull<[u8]>, _direction: BufferDirection) -> PhysAddr {
        buffer.as_ptr() as *mut u8 as PhysAddr
    }

    unsafe fn unshare(_paddr: PhysAddr, _buffer: NonNull<[u8]>, _direction: BufferDirection) {}
}
