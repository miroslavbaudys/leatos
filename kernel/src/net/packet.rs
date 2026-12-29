//! Packet buffers: a bounded, preallocated pool of fixed-size buffers.
//!
//! - **No allocation in the datapath:** all buffers are allocated at boot,
//!   and alloc/free only pop/push a preallocated free list.
//! - **Bounded memory:** when the pool is empty, allocation fails and the
//!   caller drops the packet. Queues (CAKE) cannot grow without limit;
//!   this is also the backstop for CAKE's memory limit.
//! - **Headroom:** every buffer reserves space in front of the data, so
//!   encapsulation (virtio-net header, VLAN, PPPoE) is a pointer move, not a copy.
//! - **[`PacketMeta`]** travels with every packet (docs/bufferbloat-cake.md §3.3).
//! - **Cache-line aligned:** one 64-byte-aligned slab, so each buffer owns
//!   its cache lines: a device without coherent DMA (the Pi's GENET) can be
//!   lent a buffer around cache maintenance without touching a neighbour's
//!   line. One allocation also leaves no alignment gaps in the heap.
//!
//! Thread context only.

use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use spin::Mutex;

/// Space reserved in front of the payload for headers added on egress.
pub const HEADROOM: usize = 128;
/// Receive area after the headroom: 2 KiB, because NICs size receive
/// buffers in 1 KiB steps (igb `SRRCTL.BSIZEPACKET`) and a full frame with
/// VLAN tag (1522 bytes) needs two of them.
pub const RX_AREA: usize = 2048;
/// Buffer size: headroom + receive area.
pub const BUF_SIZE: usize = HEADROOM + RX_AREA;

/// Alignment of every buffer: at least a cache line of the CPUs leatos
/// runs on (64 bytes: Cortex-A72, x86_64; `arch::cpu::dma_from_device`
/// checks the real one).
pub const BUF_ALIGN: usize = 64;

#[derive(Clone, Copy)]
#[repr(C, align(64))]
struct Aligned([u8; BUF_SIZE]);
const _: () = assert!(
    core::mem::align_of::<Aligned>() == BUF_ALIGN
        && core::mem::size_of::<Aligned>() == BUF_SIZE
        && BUF_SIZE.is_multiple_of(BUF_ALIGN)
        && HEADROOM.is_multiple_of(BUF_ALIGN)
);

/// One buffer of the slab, owned by whoever holds it (the pool or a
/// [`PacketBuf`]).
type Storage = &'static mut Aligned;

static POOL: Mutex<Vec<Storage>> = Mutex::new(Vec::new());
static CAPACITY: AtomicUsize = AtomicUsize::new(0);
static ALLOC_FAILURES: AtomicUsize = AtomicUsize::new(0);

/// Per-packet metadata, filled in once during classification and used by the
/// qdisc (CAKE) on enqueue/dequeue.
#[derive(Clone, Copy, Debug, Default)]
#[allow(dead_code)] // filled by classification (M4) and read by the qdisc (M6)
pub struct PacketMeta {
    /// Timestamp (timer ticks) when the packet entered a queue: CoDel sojourn time.
    pub enqueue_ts: u64,
    /// Hash of the pre-NAT 5-tuple (from conntrack).
    pub flow_hash: u32,
    /// Pre-NAT internal host hashes, for host isolation.
    pub src_host_hash: u16,
    pub dst_host_hash: u16,
    /// DiffServ code point (from the IP header).
    pub dscp: u8,
    /// DiffServ tin, mapped from DSCP by the qdisc.
    pub tin: u8,
    pub ecn_capable: bool,
    /// Bytes the frame takes on the wire beyond its own: the tunnel's
    /// (`net::wg`), which the shapers charge too. The port's constant
    /// `overhead` is the shaper's.
    pub wire_extra: u32,
    /// Pure TCP ACK (for the ACK filter).
    pub is_pure_ack: bool,
    /// Interface the packet arrived on.
    pub ingress_if: u8,
    /// In the WAN ingress stage: the forwarder's egress link and next hop
    /// (an IPv4 or IPv6 address as `u128`: the frame's EtherType tells
    /// which), for the neighbor lookup once the shaper releases it.
    pub egress_if: u8,
    pub next_hop: u128,
    /// For the tunnel: the peer's slot + 1, encrypted when the WAN qdisc
    /// releases it (`net::wg::seal`); 0 = not a tunnel packet.
    pub wg_peer: u8,
    /// The frame has its port's VLAN tag already and goes out as it is
    /// (`net::pppoe`: a session ends on the VLAN it was on).
    pub port_tagged: bool,
}

/// Preallocate `count` buffers. Call once at boot.
pub fn init_pool(count: usize) {
    let mut pool = POOL.lock();
    assert!(pool.is_empty(), "packet pool initialised twice");
    pool.reserve_exact(count); // pushes on free never reallocate
    // One allocation for all of them, never freed: buffers are handed out
    // as `&'static mut`, each exactly once.
    let slab: &'static mut [Aligned] = vec![Aligned([0u8; BUF_SIZE]); count].leak();
    pool.extend(slab.iter_mut());
    CAPACITY.store(count, Ordering::Relaxed);
}

/// (free, capacity, allocation failures)
pub fn pool_stats() -> (usize, usize, usize) {
    (
        POOL.lock().len(),
        CAPACITY.load(Ordering::Relaxed),
        ALLOC_FAILURES.load(Ordering::Relaxed),
    )
}

/// An owned packet buffer. Dropping it returns the storage to the pool.
pub struct PacketBuf {
    storage: Option<Storage>,
    start: usize,
    len: usize,
    #[allow(dead_code)] // see PacketMeta
    pub meta: PacketMeta,
}

impl PacketBuf {
    /// Take a buffer from the pool, empty with [`HEADROOM`] in front.
    pub fn alloc() -> Option<Self> {
        let Some(storage) = POOL.lock().pop() else {
            ALLOC_FAILURES.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        Some(Self {
            storage: Some(storage),
            start: HEADROOM,
            len: 0,
            meta: PacketMeta::default(),
        })
    }

    fn buf(&self) -> &[u8; BUF_SIZE] {
        &self.storage.as_ref().expect("packet: storage taken").0
    }

    fn buf_mut(&mut self) -> &mut [u8; BUF_SIZE] {
        &mut self.storage.as_mut().expect("packet: storage taken").0
    }

    /// The packet bytes.
    pub fn data(&self) -> &[u8] {
        &self.buf()[self.start..self.start + self.len]
    }

    pub fn data_mut(&mut self) -> &mut [u8] {
        let (s, l) = (self.start, self.len);
        &mut self.buf_mut()[s..s + l]
    }

    pub fn len(&self) -> usize {
        self.len
    }

    /// Resize the payload (keeping the start). Panics if it doesn't fit.
    pub fn set_len(&mut self, len: usize) {
        assert!(
            self.start + len <= BUF_SIZE,
            "packet: {len} bytes do not fit"
        );
        self.len = len;
    }

    /// Prepend `n` bytes (from headroom) and return them for writing a header.
    pub fn push_front(&mut self, n: usize) -> &mut [u8] {
        assert!(n <= self.start, "packet: headroom exhausted");
        self.start -= n;
        self.len += n;
        let s = self.start;
        &mut self.buf_mut()[s..s + n]
    }

    /// Strip `n` bytes from the front (header removal on ingress).
    pub fn pull_front(&mut self, n: usize) {
        assert!(n <= self.len, "packet: pull past end");
        self.start += n;
        self.len -= n;
    }

    /// Remove the 802.1Q tag of a tagged frame (checked by
    /// `wire::vlan_rx`): the MAC addresses move 4 bytes, the rest stays.
    pub fn pop_vlan(&mut self) {
        fwd::wire::vlan_remove(self.data_mut());
        self.pull_front(fwd::wire::VLAN_HDR);
    }

    /// Add an 802.1Q tag in front of the EtherType, from the headroom.
    pub fn push_vlan(&mut self, tci: u16) {
        self.push_front(fwd::wire::VLAN_HDR);
        fwd::wire::vlan_insert(self.data_mut(), tci);
    }

    /// The packet plus all tailroom after it (for in-place rewrites that may
    /// grow the packet, e.g. ICMP error generation).
    pub fn data_with_tailroom_mut(&mut self) -> &mut [u8] {
        let s = self.start;
        &mut self.buf_mut()[s..]
    }

    /// Receive area for DMA: the storage after [`HEADROOM`], so received
    /// packets keep headroom for re-encapsulation when forwarded. After the
    /// device fills it, call [`Self::set_rx_range`].
    pub fn rx_area_mut(&mut self) -> &mut [u8] {
        &mut self.buf_mut()[HEADROOM..]
    }

    /// Declare which bytes of the receive area hold the packet.
    pub fn set_rx_range(&mut self, offset: usize, len: usize) {
        assert!(
            HEADROOM + offset + len <= BUF_SIZE,
            "packet: rx range out of bounds"
        );
        self.start = HEADROOM + offset;
        self.len = len;
    }
}

impl Drop for PacketBuf {
    fn drop(&mut self) {
        if let Some(s) = self.storage.take() {
            POOL.lock().push(s);
        }
    }
}

/// Where the frame's IP packet starts: behind one VLAN tag, if it has one.
fn l3_at(f: &[u8]) -> usize {
    use fwd::wire;
    if wire::ethertype(f) == Some(wire::ETHERTYPE_VLAN) { wire::ETH_HDR + wire::VLAN_HDR } else { wire::ETH_HDR }
}

impl qdisc::Packet for PacketBuf {
    fn len_bytes(&self) -> usize {
        self.len + self.meta.wire_extra as usize
    }

    /// ECN: turn ECT(0)/ECT(1) into CE in an IPv4 frame (incremental header
    /// checksum update). Non-IPv4 and Not-ECT packets are left alone (the AQM
    /// drops them instead).
    /// Keyed hash of the pre-NAT 5-tuple (conntrack); 0 for router-local
    /// frames, which then share one (sparse) flow queue.
    fn flow_hash(&self) -> u32 {
        self.meta.flow_hash
    }

    /// Keyed hashes of the internal (pre-NAT) source and destination hosts.
    fn host_hashes(&self) -> (u32, u32) {
        (
            self.meta.src_host_hash as u32,
            self.meta.dst_host_hash as u32,
        )
    }

    /// The IPv4 packet of a pure TCP ACK (`PacketMeta::is_pure_ack`, set
    /// by the forwarder), for CAKE's ACK filter. Queued frames are plain
    /// Ethernet (the WAN's VLAN tag and PPPoE header are added after the
    /// qdisc); a LAN network's tag is skipped.
    fn pure_ack(&self) -> Option<&[u8]> {
        use fwd::wire;
        if !self.meta.is_pure_ack {
            return None;
        }
        let f = self.data();
        if f.len() < wire::ETH_HDR + 40 {
            return None; // shorter than Ethernet + IPv4 + TCP headers
        }
        let l3 = l3_at(f);
        (f.len() >= l3 + 40 && wire::get16(f, l3 - 2) == wire::ETHERTYPE_IPV4).then(|| &f[l3..])
    }

    fn mark_ce(&mut self) -> bool {
        use fwd::wire;
        let f = self.data_mut();
        // Behind a LAN network's tag, as in `pure_ack`.
        let ip = l3_at(f);
        let ethertype = f.get(ip - 2..ip).map(|b| wire::get16(b, 0));
        // IPv6: the traffic class's ECN bits (the low two of TC = bits 4-5
        // of the second byte); no header checksum.
        if ethertype == Some(wire::ETHERTYPE_IPV6) {
            if f.len() < ip + 40 || f[ip] >> 4 != 6 || (f[ip + 1] >> 4) & 0b11 == 0 {
                return false; // Not-ECT
            }
            f[ip + 1] |= 0b11 << 4;
            return true;
        }
        if ethertype != Some(wire::ETHERTYPE_IPV4)
            || wire::Ipv4View::parse(f, ip).is_none()
        {
            return false;
        }
        let old = wire::get16(f, ip);
        if f[ip + 1] & 0b11 == 0 {
            return false; // Not-ECT
        }
        f[ip + 1] |= 0b11; // CE
        let new = wire::get16(f, ip);
        let c = wire::csum_update16(wire::get16(f, ip + 10), old, new);
        wire::put16(f, ip + 10, c);
        true
    }
}
