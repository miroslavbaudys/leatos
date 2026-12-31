//! Boot-time self-tests. They always run (they are cheap); with the
//! `smoke-test` feature the machine powers off afterwards so
//! `scripts/smoke-test.sh` can check the console output.
//!
//! The `fault-wx` / `fault-stack` features deliberately crash the kernel to
//! prove that W^X and the stack guard page work (see smoke-test.sh).

use crate::executor::{self, Priority};
use crate::{irq, net, println, timer};
use alloc::{boxed::Box, string::String, vec::Vec};
use core::fmt::Write as _;
use core::future::{Future, poll_fn};
use core::pin::pin;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use core::task::Poll;
use core::time::Duration;

static A_TICKS: AtomicU32 = AtomicU32::new(0);
static B_TICKS: AtomicU32 = AtomicU32::new(0);
/// Which class was polled first: 1 = datapath, 2 = service.
static FIRST: AtomicU32 = AtomicU32::new(0);
/// SMP self-test: when core 0 signalled, when the task on core 1 ran, and
/// how late a 10 ms sleep on core 1 ended (ticks / µs).
static SMP_SIGNALLED: AtomicU64 = AtomicU64::new(0);
static SMP_WOKEN: AtomicU64 = AtomicU64::new(0);
static SMP_SLEEP_OVER_US: AtomicU64 = AtomicU64::new(u64::MAX);

fn heap_self_test() {
    let v: Vec<u64> = (0..1024).collect();
    assert_eq!(v.iter().sum::<u64>(), 1023 * 1024 / 2);
    let b = Box::new([0xa5u8; 4096]);
    assert!(b.iter().all(|&x| x == 0xa5));
    let mut s = String::new();
    let n = 42;
    let _ = write!(s, "heap-{n}");
    assert_eq!(s, "heap-42");
    println!("  heap self-test  : ok");
}

/// With a virtio entropy device: the pool keeps getting its fills at use
/// time, and a use never waits for the host. 40 uses 5 ms apart ask for
/// more than Proxmox's default limit gives (1 KiB/s, 32 bytes per use), so
/// under that limit some uses find no fill ready, and none of them waits;
/// the boot may have used up the second's allowance already, so uses go on
/// (every 50 ms, up to 1.5 s: past the limit's 1 s period) until a fill
/// arrives.
async fn entropy_self_test() {
    let Some(before) = crate::entropy::virtio_bytes() else {
        return;
    };
    let mut worst = Duration::ZERO;
    for _ in 0..40 {
        let t0 = timer::Instant::now();
        let _ = crate::entropy::u64();
        worst = worst.max(t0.elapsed());
        timer::sleep(Duration::from_millis(5)).await;
    }
    let mut uses = 40;
    let mut after = crate::entropy::virtio_bytes().unwrap_or(before);
    while after == before && uses < 70 {
        timer::sleep(Duration::from_millis(50)).await;
        let t0 = timer::Instant::now();
        let _ = crate::entropy::u64();
        worst = worst.max(t0.elapsed());
        uses += 1;
        after = crate::entropy::virtio_bytes().unwrap_or(before);
    }
    // A use that waited for the host would take up to the limit's period
    // (1 s); 10 ms leaves room for TCG's slow SHA-256 and interrupts.
    let ok = after > before && worst < Duration::from_millis(10);
    let line = alloc::format!(
        "virtio-rng {before} -> {after} bytes in {uses} uses, slowest use {} us",
        worst.as_micros()
    );
    if ok {
        println!("  entropy self-test: ok ({line})");
    } else {
        #[cfg(feature = "smoke-test")]
        panic!("entropy: {line}; {}", crate::entropy::status());
        #[cfg(not(feature = "smoke-test"))]
        println!("  entropy self-test: WARN {line}");
    }
}

/// The temperature registers' decoding (the sensor itself exists only on
/// AMD hardware, so this is what QEMU can check).
fn cputemp_self_test() {
    use crate::drivers::cputemp::{decode_htc, decode_temp, fmt_mc};
    // CurTmp 433 × 0.125 °C = 54.125 °C.
    assert_eq!(decode_temp(433 << 21), 54_125);
    // Range select (bit 19) or CurTmpTjSel = 11b: 49 °C lower.
    assert_eq!(decode_temp(433 << 21 | 1 << 19), 5_125);
    assert_eq!(decode_temp(433 << 21 | 3 << 16), 5_125);
    assert_eq!(decode_temp(433 << 21 | 1 << 16), 54_125);
    // HtcTmpLmt 76: 52 + 38 = 90 °C; HtcEn clear = no limit.
    assert_eq!(decode_htc(76 << 16 | 1), Some(90_000));
    assert_eq!(decode_htc(76 << 16), None);
    assert_eq!(fmt_mc(54_125), "54.1 °C");
    assert_eq!(fmt_mc(-1_500), "-1.5 °C");
    println!("  temp self-test  : ok");
}

/// The clock's arithmetic (virtual machines have no counter to read).
fn cpuclock_self_test() {
    use crate::cpuclock::mhz;
    // 1 ms awake at a 54 MHz timer.
    assert_eq!(mhz(600_000, 54_000, 54_000_000), Some(600));
    // Ten hours at 1 GHz by a 998 MHz TSC: no overflow.
    assert_eq!(mhz(36_000_000_000_000, 35_928_000_000_000, 998_000_000), Some(1000));
    // Less than 20 µs awake, or none: not known.
    assert_eq!(mhz(11_000, 1_000, 54_000_000), None);
    assert_eq!(mhz(5, 0, 1), None);
}

/// The RAM banks a kernel started by another keeps (QEMU's Pi has one
/// bank, so this is what it can check): the CM4's second GiB.
fn free_banks_self_test() {
    use crate::platform::free_banks;
    let (low, high) = ((0, 0x3b40_0000, 1), (0x4000_0000, 0x4000_0000, 1));
    let banks = [Some((0x4000_0000, 0x4000_0000)), None, None];
    assert_eq!(free_banks(banks, &[low, high]), banks);
    // Not in the map, only partly free, or the firmware's: left out.
    assert_eq!(free_banks(banks, &[low]), [None; 3]);
    assert_eq!(free_banks(banks, &[low, (0x4000_0000, 0x3000_0000, 1)]), [None; 3]);
    assert_eq!(free_banks(banks, &[low, (0x4000_0000, 0x4000_0000, 2)]), [None; 3]);
}

/// Where the cores have cycle counters: every core's clock shows up.
#[cfg(feature = "smoke-test")]
async fn cpuclock_live() {
    if !crate::cpuclock::counting() {
        return;
    }
    let cores = crate::smp::online();
    for _ in 0..50 {
        if (0..cores).all(|c| crate::cpuclock::read(c).is_some()) {
            break;
        }
        timer::sleep(Duration::from_millis(200)).await;
    }
    let all: alloc::vec::Vec<u32> = (0..cores).map(|c| crate::cpuclock::read(c).unwrap_or(0)).collect();
    println!("  clock self-test : {all:?} MHz");
}

/// ECN marking on a real packet buffer: ECT(0) → CE with a valid header
/// checksum; Not-ECT is refused (the AQM drops those instead).
fn ecn_self_test() {
    use fwd::wire;
    use qdisc::Packet as _;
    let frame = |tos: u8| {
        let mut p = crate::net::packet::PacketBuf::alloc().expect("pool");
        p.set_len(wire::ETH_HDR + 20);
        let f = p.data_mut();
        f.fill(0);
        wire::put16(f, 12, wire::ETHERTYPE_IPV4);
        let ip = &mut f[wire::ETH_HDR..];
        ip[0] = 0x45;
        ip[1] = tos;
        wire::put16(ip, 2, 20);
        ip[8] = 64;
        ip[9] = wire::PROTO_UDP;
        let c = wire::checksum(&ip[..20]);
        wire::put16(ip, 10, c);
        p
    };
    let mut ect = frame(0xb8 | 0b10); // DSCP EF + ECT(0)
    assert!(ect.mark_ce(), "ECT packet must be markable");
    let f = ect.data();
    assert_eq!(f[wire::ETH_HDR + 1], 0xb8 | 0b11, "CE set, DSCP preserved");
    assert!(
        wire::Ipv4View::parse(f, wire::ETH_HDR).is_some(),
        "header checksum still valid"
    );
    let mut not_ect = frame(0xb8);
    assert!(!not_ect.mark_ce(), "Not-ECT must not be marked");
    // IPv6: the traffic class spans the first two bytes (version 6, TC,
    // flow label); no checksum.
    let frame6 = |tc: u8| {
        let mut p = crate::net::packet::PacketBuf::alloc().expect("pool");
        p.set_len(wire::ETH_HDR + 40);
        let f = p.data_mut();
        f.fill(0);
        wire::put16(f, 12, wire::ETHERTYPE_IPV6);
        let ip = &mut f[wire::ETH_HDR..];
        ip[0] = 0x60 | tc >> 4;
        ip[1] = (tc << 4) | 0x0a; // flow label bits must survive
        ip[6] = wire::PROTO_UDP;
        ip[7] = 64;
        p
    };
    let mut ect6 = frame6(0xb8 | 0b01); // DSCP EF + ECT(1)
    assert!(ect6.mark_ce(), "ECT IPv6 packet must be markable");
    let v = wire::Ipv6View::parse(ect6.data(), wire::ETH_HDR).expect("still IPv6");
    assert_eq!(v.traffic_class(ect6.data()), 0xb8 | 0b11, "CE set, DSCP preserved");
    assert_eq!(ect6.data()[wire::ETH_HDR + 1] & 0x0f, 0x0a, "flow label untouched");
    assert!(!frame6(0xb8).mark_ce(), "Not-ECT IPv6 must not be marked");
    // The same behind a network's VLAN tag, which a frame has in the queue.
    for (mut p, ect) in [(frame(0b10), true), (frame6(0b01), true), (frame(0), false), (frame6(0), false)] {
        p.push_vlan(20);
        assert_eq!(p.mark_ce(), ect, "tagged: marked if ECN-capable");
        p.pop_vlan();
        let f = p.data();
        let tos = wire::Ipv4View::parse(f, wire::ETH_HDR)
            .map(|v| v.tos(f))
            .or_else(|| wire::Ipv6View::parse(f, wire::ETH_HDR).map(|v| v.traffic_class(f)));
        assert_eq!(tos, Some(if ect { 0b11 } else { 0 }), "tagged: CE, the header still valid");
    }
    println!("  ecn self-test   : ok (IPv4 ECT(0) and IPv6 ECT(1) -> CE, tagged too, checksum and flow label kept; Not-ECT refused)");
}

/// A constant holding a pointer: in a position-independent kernel it lives
/// in `.data.rel.ro` (patched by boot.S's relocation pass), in a static one
/// in `.rodata`. Either way it must end up read-only (docs/uefi-and-pie.md).
static RELRO_PROBE: &u32 = &RELRO_TARGET;
static RELRO_TARGET: u32 = 0x5eed;

/// Patched constants lie in the read-only range and hold the right
/// pointer (the relocation pass ran with the right offset).
fn relro_self_test() {
    let at = &raw const RELRO_PROBE as usize;
    let ro = crate::mm::sym::rodata_start()..crate::mm::sym::rodata_end();
    assert!(ro.contains(&at), "relro probe {at:#x} outside the read-only range {ro:x?}");
    let p = core::hint::black_box(RELRO_PROBE);
    assert_eq!(p as *const u32, &raw const RELRO_TARGET, "relocated pointer wrong");
    assert_eq!(*p, 0x5eed);
    println!("  relro self-test : ok (patched constants read-only at {at:#x}, pointers right)");
}

/// Deliberate faults, compiled in only with the matching feature.
pub fn fault_tests() {
    heap_self_test();
    ecn_self_test();
    cputemp_self_test();
    cpuclock_self_test();
    free_banks_self_test();
    relro_self_test();
    assert!(crate::config::fatal_test().is_none(), "fatal_test: deliberate panic during the boot");

    #[cfg(feature = "fault-wx")]
    {
        // `fault_wx=relro`: the patched constants instead of .text.
        let (what, p) = if crate::config::arg_of("fault_wx") == Some("relro") {
            ("the patched constants", &raw const RELRO_PROBE as *mut u64)
        } else {
            (".text", crate::mm::sym::text_start() as *mut u64)
        };
        println!("fault-test: writing to {what} (must be a permission fault)");
        // SAFETY: deliberately invalid; this must fault.
        unsafe { core::ptr::write_volatile(p, 0) };
        println!("fault-test: FAILED, {what} writable");
    }

    #[cfg(feature = "fault-stack")]
    {
        println!("fault-test: unbounded recursion (must hit the guard page)");
        #[inline(never)]
        #[allow(unconditional_recursion)] // the point of the test
        fn recurse(n: u64) -> u64 {
            let buf = core::hint::black_box([n; 64]);
            recurse(buf[0] + 1) + buf[63]
        }
        let r = recurse(0);
        println!("fault-test: FAILED, recursion returned {r}");
    }
}

/// After the boot report: a fault the machine must recover from by
/// rebooting (scripts/smoke-test.sh counts the boots).
#[cfg(any(feature = "fault-hang", feature = "fault-panic"))]
async fn late_fault() {
    // Let the watchdog settle (and pet the hardware timer once).
    timer::sleep(Duration::from_secs(2)).await;
    #[cfg(feature = "fault-panic")]
    panic!("fault-test: deliberate panic (must reboot)");
    #[cfg(feature = "fault-hang")]
    {
        // On the last core: the others' checkers must notice. With one
        // core nothing can, and only the hardware timer resets.
        let core = crate::smp::online() - 1;
        println!("fault-test: hanging a task on core {core} (must reboot)");
        executor::spawn_on(core, Priority::Service, "hang", async {
            loop {
                core::hint::spin_loop();
            }
        });
        loop {
            timer::sleep(Duration::from_secs(3600)).await;
        }
    }
}

/// `auth_bench=1` (M9, docs/security-audit.md §5 item 6): one PBKDF2 check
/// of a stored password hash at `auth::ITERATIONS`, what a login with a
/// new or wrong password costs the services core. Five runs, ms each;
/// nothing is asserted beyond the hash verifying.
pub fn auth_bench() {
    let mut pool = auth::Pool::new(b"auth-bench");
    let hash = auth::hash_password("bench-password", &mut pool, auth::ITERATIONS);
    let mut us = [0u64; 5];
    for t in us.iter_mut() {
        let t0 = timer::Instant::now();
        assert!(auth::verify("bench-password", &hash));
        *t = t0.elapsed().as_micros() as u64;
    }
    us.sort_unstable();
    println!(
        "  auth-bench      : core {} pbkdf2-sha256 {} iterations: min {} us, median {} us, max {} us",
        crate::smp::current(),
        auth::ITERATIONS,
        us[0],
        us[2],
        us[4]
    );
}

/// `ct_bench=1` (M9): conntrack costs on this CPU with one shard holding
/// the whole table (the worst case for the once-a-second pass: a torrent
/// client's forward puts every connection in one shard). Prints µs per
/// operation; nothing is asserted.
pub fn conntrack_bench() {
    use fwd::conntrack::{Budget, Conntrack, Dir, Tuple};
    use fwd::wire::{PROTO_TCP, PROTO_UDP, TCP_ACK, TCP_SYN};
    use net::datapath::{EXPIRE_PER_PASS, EXPIRE_PER_SHARD, MAX_CONNS};
    use core::net::Ipv4Addr;
    let wan = Ipv4Addr::new(203, 0, 113, 10);
    let us = |t0: timer::Instant| t0.elapsed().as_micros() as u64;
    let tuple = |i: usize, proto: u8| Tuple {
        proto,
        // 128 hosts × 8 source ports (1024 NAT mappings, within one of 16
        // shards' ports) × 16 destinations.
        src: Ipv4Addr::new(192, 168, 1, (i % 128) as u8 + 1),
        sport: 40_000 + (i / 2048 % 8) as u16,
        dst: Ipv4Addr::new(198, 51, 100 + (i / 16_384) as u8, (i / 128 % 16) as u8 + 1),
        dport: 443,
    };
    let fill = |assured: bool| {
        let mut ct = Conntrack::new_shard(MAX_CONNS, 0x5eed, 16, 0);
        ct.set_budget(Budget::with_host_limit(MAX_CONNS, MAX_CONNS, 0x5eed));
        let t0 = timer::Instant::now();
        for i in 0..MAX_CONNS {
            let id = ct.create(0, tuple(i, PROTO_TCP), Some(wan), TCP_SYN).expect("bench: room");
            if assured {
                ct.update(0, id, Dir::Reply, TCP_SYN | TCP_ACK, 60);
                ct.update(0, id, Dir::Original, TCP_ACK, 60);
            }
        }
        (ct, us(t0))
    };
    let (mut ct, fill_us) = fill(true);
    assert_eq!(ct.len(), MAX_CONNS);
    let t0 = timer::Instant::now();
    let n = ct.expire(1000);
    let scan_us = us(t0);
    assert_eq!(n, 0);
    // Full of assured connections: every new one samples and is refused.
    const TRIES: usize = 1000;
    let t0 = timer::Instant::now();
    for i in 0..TRIES {
        assert!(ct.create(0, tuple(MAX_CONNS + i, PROTO_UDP), Some(wan), 0).is_none());
    }
    let refuse_ns = us(t0) * 1000 / TRIES as u64;
    // One shard's share of a pass (its lock is held this long), then a
    // whole pass's worth in one shard (the limit before EXPIRE_PER_SHARD).
    // One removal first, untimed: under TCG the first run of the removal
    // code also translates it.
    assert_eq!(ct.expire_some(u64::MAX, 1), 1);
    let t0 = timer::Instant::now();
    let n = ct.expire_some(u64::MAX, EXPIRE_PER_SHARD);
    let expire_shard_us = us(t0);
    assert_eq!(n, EXPIRE_PER_SHARD);
    let t0 = timer::Instant::now();
    let n = ct.expire_some(u64::MAX, EXPIRE_PER_PASS);
    let expire_pass_us = us(t0);
    assert_eq!(n, EXPIRE_PER_PASS);
    let t0 = timer::Instant::now();
    let n = ct.expire(u64::MAX);
    let expire_all_us = us(t0);
    assert_eq!(n, MAX_CONNS - 1 - EXPIRE_PER_SHARD - EXPIRE_PER_PASS);
    // Full of unanswered connections: every new one early-drops one.
    let (mut ct, _) = fill(false);
    let t0 = timer::Instant::now();
    for i in 0..TRIES {
        assert!(ct.create(0, tuple(MAX_CONNS + i, PROTO_UDP), Some(wan), 0).is_some());
    }
    let evict_ns = us(t0) * 1000 / TRIES as u64;
    println!(
        "  ct bench        : {MAX_CONNS} conns in one shard: fill {} ns/conn, pass {scan_us} us (none expired), \
         expire {EXPIRE_PER_SHARD} (a shard's share) {expire_shard_us} us, {EXPIRE_PER_PASS} (a pass) {expire_pass_us} us, the other {} {expire_all_us} us; when full: refuse {refuse_ns} ns, early drop {evict_ns} ns",
        fill_us * 1000 / MAX_CONNS as u64,
        MAX_CONNS - 1 - EXPIRE_PER_SHARD - EXPIRE_PER_PASS
    );
}

/// `heap_bench=N` (M9): what heap fragmentation costs. On the apu4 the
/// conntrack pass (`conntrack_pass_us`) slowed from 75 to 1186 µs over a
/// day with a flat connection count; the heap is a first-fit linked list
/// (`mm::heap`), whose allocations and frees walk the free holes. Times
/// alloc/free pairs and a conntrack fill + expiry pass on the heap as it
/// is, then with `holes` 64-byte holes in front of the free space, then
/// frees them. Prints the numbers; nothing is asserted.
pub fn heap_bench(holes: usize) {
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use core::hint::black_box;
    use core::net::Ipv4Addr;
    use fwd::conntrack::{Budget, Conntrack, Tuple};
    use fwd::wire::PROTO_UDP;
    use net::datapath::{EXPIRE_PER_PASS, MAX_CONNS};
    const PAIRS: usize = 10_000;
    const CONNS: usize = 4096;
    let wan = Ipv4Addr::new(203, 0, 113, 10);
    let run = || {
        let t0 = timer::Instant::now();
        for i in 0..PAIRS {
            black_box(Vec::<u8>::with_capacity(256 + i % 512));
        }
        let pair_ns = t0.elapsed().as_nanos() as u64 / PAIRS as u64;
        let mut ct = Conntrack::new_shard(MAX_CONNS, 0x5eed, 16, 0);
        ct.set_budget(Budget::with_host_limit(MAX_CONNS, MAX_CONNS, 0x5eed));
        let t0 = timer::Instant::now();
        for i in 0..CONNS {
            let t = Tuple {
                proto: PROTO_UDP,
                src: Ipv4Addr::new(192, 168, 1, (i % 128) as u8 + 1),
                sport: 40_000 + (i / 128 % 8) as u16,
                dst: Ipv4Addr::new(198, 51, 100, (i / 1024) as u8 + 1),
                dport: 443,
            };
            ct.create(0, t, Some(wan), 0).expect("heap bench: room");
        }
        let fill_ns = t0.elapsed().as_nanos() as u64 / CONNS as u64;
        let t0 = timer::Instant::now();
        let n = ct.expire_some(u64::MAX, EXPIRE_PER_PASS);
        let pass_us = t0.elapsed().as_micros() as u64;
        assert_eq!(n, EXPIRE_PER_PASS);
        drop(ct);
        (pair_ns, fill_ns, pass_us)
    };
    let before = crate::mm::heap::stats();
    let (p0, f0, e0) = run();
    // Holes: every other one of 2 × `holes` small blocks, so they cannot
    // merge; anything larger than 64 B walks past all of them.
    let mut blocks: Vec<Option<Box<[u8; 64]>>> = Vec::with_capacity(2 * holes);
    for _ in 0..2 * holes {
        blocks.push(Some(Box::new([0; 64])));
    }
    for b in blocks.iter_mut().step_by(2) {
        *b = None;
    }
    let frags = crate::mm::heap::stats().fragments;
    let (p1, f1, e1) = run();
    drop(blocks);
    let after = crate::mm::heap::stats();
    println!(
        "  heap bench      : fresh: alloc+free {p0} ns, conn create {f0} ns, expire {EXPIRE_PER_PASS} {e0} us; \
         {holes} holes ({}): alloc+free {p1} ns, conn create {f1} ns, expire {EXPIRE_PER_PASS} {e1} us; \
         live allocations {}, longest alloc {} ns, free {} ns, lock wait {} ns",
        frags.map_or("list".into(), |n| alloc::format!("talc counts {n} fragments")),
        before.live,
        after.alloc.max_ns,
        after.free.max_ns,
        after.wait.max_ns
    );
}

/// A dropped sleep leaves the comparator at its deadline (`timer::Sleep`'s
/// `Drop`): a later sleep already waiting must still end, and on time, and
/// one started afterwards must not end early. A host that stops the machine
/// for longer than a sleep between two steps leaves nothing to test: again,
/// a few times.
async fn dropped_sleep_self_test() {
    let ms = Duration::from_millis;
    let mut late = [Duration::ZERO; 2];
    let mut tries = 0;
    for (already_waiting, late) in [true, false].into_iter().zip(&mut late) {
        let got = loop {
            let t0 = timer::Instant::now();
            let mut long = pin!(timer::sleep(ms(20)));
            let mut short = Some(Box::pin(timer::sleep(ms(5))));
            let set_up = poll_fn(|cx| {
                let Some(mut s) = short.take() else { return long.as_mut().poll(cx).map(|()| true) };
                if !already_waiting {
                    if s.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(false);
                    }
                    drop(s);
                    return long.as_mut().poll(cx).map(|()| true);
                }
                // Not polled again after the drop: that would set the comparator.
                // The dropped sleep's interrupt has to.
                if long.as_mut().poll(cx).is_ready() || s.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(false);
                }
                Poll::Pending
            })
            .await;
            if set_up {
                break t0.elapsed();
            }
            assert!(t0.elapsed() >= ms(5), "a sleep of 5 ms was over after {:?}", t0.elapsed());
            tries += 1;
            if tries == 10 {
                if cfg!(feature = "smoke-test") {
                    panic!("dropped sleeps: 10 attempts lost to a slow machine");
                }
                println!("  dropped sleeps  : not tested, the machine is too slow");
                return;
            }
        };
        assert!(got >= ms(20), "a dropped sleep ended another early: {got:?}");
        *late = got - ms(20);
        // Only a test build panics: a busy host may just have been slow.
        assert!(!cfg!(feature = "smoke-test") || *late < ms(50), "a dropped sleep held another up: {got:?}");
    }
    println!("  dropped sleeps  : ok, the others +{} / +{} us", late[0].as_micros(), late[1].as_micros());
}

/// A network slot moved from one port and VLAN to another and back on core 1
/// while core 0 asks where its frames go: always one of the two places,
/// never the port of one with the VLAN of the other (another network's).
#[cfg(feature = "smoke-test")]
async fn link_place_self_test() {
    use core::sync::atomic::AtomicBool;
    static DONE: AtomicBool = AtomicBool::new(false);
    const MOVES: usize = 300_000;
    if crate::smp::online() < 2 {
        return;
    }
    let link: &'static net::shared::LinkShared = Box::leak(Box::new(net::shared::LinkShared::new(1, true)));
    let places = [(1, 20), (2, 30)].map(|(port, vid)| (port, Some(fwd::wire::vlan_tci_of(vid, 0))));
    link.set(true, 1, 20);
    executor::spawn_on(1, Priority::Service, "selftest-link", async move {
        for i in 0..MOVES {
            let (port, vid) = if i % 2 == 0 { (2, 30) } else { (1, 20) };
            link.set(true, port, vid);
        }
        DONE.store(true, Ordering::Release);
    });
    let (mut seen, mut mixed) = ([0usize; 2], 0usize);
    let deadline = timer::Instant::now().checked_add(Duration::from_secs(2)).unwrap();
    while !DONE.load(Ordering::Acquire) && timer::Instant::now() < deadline {
        for _ in 0..256 {
            let p = link.place();
            match places.iter().position(|&x| Some(x) == p) {
                Some(i) => seen[i] += 1,
                None => mixed += 1,
            }
        }
        timer::sleep(Duration::from_micros(10)).await;
    }
    // Both places seen, or the two cores never ran at the same time.
    let verdict = if mixed > 0 {
        "FAILED"
    } else if seen.contains(&0) {
        "INVALID"
    } else {
        "ok"
    };
    println!("  link self-test  : {verdict} (read {} and {} times at its two places, {mixed} times at neither)", seen[0], seen[1]);
}

/// `memcpy` / `memmove` (aarch64: `arch/aarch64/mem.S`) against a copy byte
/// by byte: every length up to 300 (each size class and the block loops) at
/// changing alignments, apart and overlapping both ways, and nothing written
/// next to the destination.
/// Keep this task's core busy until `until`, `step` per poll, ready again
/// at once.
#[cfg(feature = "smoke-test")]
async fn hog(until: timer::Instant, step: Duration) {
    while timer::Instant::now() < until {
        let t0 = timer::ticks();
        while timer::ticks_to_duration(timer::ticks() - t0) < step {
            core::hint::spin_loop();
        }
        executor::yield_now().await;
    }
}

#[cfg(feature = "smoke-test")]
fn after(d: Duration) -> timer::Instant {
    timer::Instant::now().checked_add(d).unwrap()
}

/// Datapath tasks that never wait (more packets than the core can
/// forward) leave services a share, and services that never wait take no
/// more than that (`executor::run`).
#[cfg(feature = "smoke-test")]
async fn service_share_self_test() {
    static POLLS: AtomicU64 = AtomicU64::new(0);
    static END: AtomicU64 = AtomicU64::new(0);
    // Short service polls (a DNS answer), then long ones.
    for (us, least) in [(100, 5), (5000, 2)] {
        const RUN: Duration = Duration::from_millis(400);
        POLLS.store(0, Ordering::Release);
        END.store(0, Ordering::Release);
        let before = executor::cpu_ticks(0);
        let until = after(RUN);
        for _ in 0..2 {
            executor::spawn(Priority::Datapath, "selftest-hog", hog(until, Duration::from_micros(50)));
        }
        executor::spawn(Priority::Service, "selftest-share", async move {
            while timer::Instant::now() < until {
                POLLS.fetch_add(1, Ordering::AcqRel);
                hog(after(Duration::from_micros(us)), Duration::from_micros(us)).await;
            }
            END.store(1, Ordering::Release);
        });
        while END.load(Ordering::Acquire) == 0 {
            timer::sleep(Duration::from_millis(1)).await;
        }
        let now = executor::cpu_ticks(0);
        let share = (now.service - before.service) * 1000 / (now.at - before.at).max(1);
        let polls = POLLS.load(Ordering::Acquire);
        let verdict = if polls >= least && share <= 200 { "ok" } else { "FAILED" };
        println!(
            "  service share   : {verdict} ({polls} polls of {us} us in {} ms next to a busy datapath, {share} permille of the core)",
            RUN.as_millis()
        );
    }
}

/// Core 0 busy with packets right when another core waits for its counter
/// check: that core's tasks must not wait along.
#[cfg(feature = "smoke-test")]
async fn recheck_self_test() {
    executor::spawn(Priority::Datapath, "selftest-hog", hog(after(Duration::from_millis(1)), Duration::from_millis(200)));
    let b = crate::smp::recheck_counters().await;
    let mut held = 0;
    executor::task_ticks(|name, core, _, longest| {
        if name == "counter-check" && core != 0 {
            held = held.max(longest);
        }
    });
    let held = timer::ticks_to_duration(held).as_millis();
    let answered = b.iter().take(crate::smp::online()).skip(1).all(Option::is_some);
    let verdict = if held < 100 && answered { "ok" } else { "FAILED" };
    println!("  counter recheck : {verdict} (core 0 busy for 200 ms held another core for {held} ms, all answered: {answered})");
}

/// A busy services core is not taken for a busy forwarding one.
#[cfg(feature = "smoke-test")]
async fn forwarding_busy_self_test(ports: usize) {
    let svc = net::stack::layout(ports, crate::smp::online()).svc;
    executor::spawn_on(svc, Priority::Service, "selftest-hog", hog(after(Duration::from_millis(2500)), Duration::from_micros(200)));
    timer::sleep(Duration::from_millis(2300)).await;
    let (tick, mut busy) = (crate::cpuload::tick(), 0);
    crate::cpuload::history(svc, tick - 1, tick, |s| busy = s.busy);
    let cpu = net::connection_quality::forwarding_busy(ports);
    let verdict = if busy < 900 { "INVALID" } else if cpu < 900 { "ok" } else { "FAILED" };
    println!("  forwarding load : {verdict} (services core {svc} busy {busy} permille, the forwarding ones {cpu})");
}

fn copy_self_test() {
    const LEN: usize = 1024;
    let init: Vec<u8> = (0..LEN).map(|i| (i * 167 + i / 256 * 13) as u8).collect();
    let mut buf = init.clone();
    let mut want = init.clone();
    let mut cases = 0;
    for n in 0..=300usize {
        for (src, dst) in [
            (n % 16, 512 + n / 16 % 16),
            (512 + n % 7, n % 13),
            (300, 301 + n % 40),
            (300, 299 - n % 40),
        ] {
            buf.copy_from_slice(&init);
            want.copy_from_slice(&init);
            for i in 0..n {
                want[dst + i] = core::hint::black_box(init[src + i]);
            }
            buf.copy_within(core::hint::black_box(src..src + n), dst);
            let same = buf.iter().zip(&want).all(|(a, b)| core::hint::black_box(a) == b);
            assert!(same, "memmove of {n} bytes from {src} to {dst} is wrong");
            cases += 1;
        }
    }
    println!("  copy self-test  : ok ({cases} copies)");
}

/// `fwd_bench=N` (build-flag, offload and queue A/B tests,
/// docs/boot-arguments.md): the CPU cost per forwarded packet on this
/// machine, without NICs. 256 NATed TCP flows, full-size frames,
/// alternately LAN → WAN and the replies WAN → LAN, in batches of 32 as the
/// datapath receives them. Printed per item: best / median ns per packet
/// over `rounds`, with a yield between rounds:
/// - `clock`: one `timer::uptime()` (ticks → ns, a u128 division) and one
///   raw `timer::ticks()`, per call;
/// - `move`: a by-value round trip of 64 / 80 bytes (ps; a `PacketBuf` is
///   80, which LLVM copies with `rep movsq` without SSE);
/// - `copy 1514 B`: `memcpy` of a full frame, source and destination 64-byte
///   aligned, or the source 2 bytes off (an Ethernet header's);
/// - `fwd`: a pool buffer, the 54-byte header written into it (the NIC's
///   DMA; the payload is never read), `Forwarder::process` with the time
///   read once per batch, the buffer freed at once (always the same, hot);
/// - `fwd32`: the same, the batch's 32 buffers held until its end;
/// - `meta`: + the qdisc metadata, its timestamp (a clock read per
///   packet, as `Datapath::enqueue`) and the egress VLAN tag;
/// - per queue kind (`codel`, `fq_codel`, `cake-flows` = CAKE without host
///   isolation, `cake` = Triple), unshaped `PortQdisc`, the batch
///   enqueued then dequeued: `sparse` (consecutive packets of different
///   flows: each one activates and retires a flow) and `bulk` (16 in a row
///   per flow and direction: a flow keeps its queue);
/// - `alone <queue>`: the same queues without the forwarder (32 prebuilt
///   packets with the forwarder's classification, cycled): if it matches
///   the in-context difference, there is no cache interaction;
/// - `vlan push+pop`: what a hardware VLAN tag could save.
///
/// Not included: NIC rings, interrupts, neighbor lookup, locks. apu4
/// results: docs/bufferbloat-cake.md §7 "Per-packet CPU cost".
pub async fn forward_bench(rounds: usize) {
    use core::net::Ipv4Addr;
    use fwd::forwarder::{Forwarder, Interface, Role, Verdict};
    use fwd::wire::{self, ETH_HDR, ETHERTYPE_IPV4, PROTO_TCP, TCP_ACK, TCP_SYN};
    use net::device::{Aqm, PortQdisc};
    use net::packet::{PacketBuf, PacketMeta};
    use qdisc::{Dequeue, Qdisc as _};

    const FLOWS: usize = 256;
    const PKTS: usize = 32_768;
    const BATCH: usize = 32;
    const HDR: usize = ETH_HDR + 40;
    const FRAME: usize = 1514;
    let macs = [[2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]];
    let host_mac = [2, 0xaa, 0, 0, 0, 9];
    let wan_ip = Ipv4Addr::new(203, 0, 113, 10);
    let mut fw = Forwarder::new(4096, 0x5eed);
    fw.add_interface(Interface { mac: macs[0], addr: Some((wan_ip, 24)), role: Role::Wan, zone: 0 });
    fw.add_interface(Interface {
        mac: macs[1],
        addr: Some((Ipv4Addr::new(192, 168, 1, 1), 24)),
        role: Role::Lan,
        zone: 1,
    });
    fw.set_default_route(Some((0, Ipv4Addr::new(203, 0, 113, 1))));
    // A TCP frame's first HDR bytes (IP header checksum valid; the TCP
    // checksum is only ever updated incrementally, never verified).
    let header = |to_mac: [u8; 6], src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16, flags: u8| {
        let mut h = [0u8; HDR];
        h[..6].copy_from_slice(&to_mac);
        h[6..12].copy_from_slice(&host_mac);
        wire::put16(&mut h, 12, ETHERTYPE_IPV4);
        let ip = &mut h[ETH_HDR..];
        ip[0] = 0x45;
        wire::put16(ip, 2, (FRAME - ETH_HDR) as u16);
        ip[8] = 64;
        ip[9] = PROTO_TCP;
        ip[12..16].copy_from_slice(&src.octets());
        ip[16..20].copy_from_slice(&dst.octets());
        let c = wire::checksum(&ip[..20]);
        wire::put16(ip, 10, c);
        let tcp = &mut ip[20..];
        wire::put16(tcp, 0, sport);
        wire::put16(tcp, 2, dport);
        tcp[12] = 5 << 4;
        tcp[13] = flags;
        wire::put16(tcp, 14, 65535);
        h
    };
    let now_ms = || timer::uptime().as_millis() as u64;
    // Run one frame through the forwarder; its verdict.
    let process = |fw: &mut Forwarder, now: u64, ifx: u8, h: &[u8; HDR], buf: &mut PacketBuf| {
        buf.set_len(FRAME);
        buf.data_mut()[..HDR].copy_from_slice(h);
        let len = buf.len();
        fw.process(now, ifx, buf.data_with_tailroom_mut(), len)
    };
    // Set up the flows (SYN out, SYN-ACK back, ACK out) and learn each
    // one's NAT port for the reply templates.
    let mut out = Vec::with_capacity(FLOWS);
    let mut back = Vec::with_capacity(FLOWS);
    let mut buf = PacketBuf::alloc().expect("fwd bench: pool");
    for i in 0..FLOWS {
        let host = Ipv4Addr::new(192, 168, 1, 10 + (i % 64) as u8);
        let remote = Ipv4Addr::new(198, 51, 100, 1 + (i / 64) as u8);
        let sport = 40_000 + i as u16;
        let syn = header(macs[1], host, sport, remote, 443, TCP_SYN);
        let Verdict::Forward { .. } = process(&mut fw, now_ms(), 1, &syn, &mut buf) else {
            println!("  fwd bench       : FAILED (SYN of flow {i} not forwarded)");
            return;
        };
        let nat_port = u16::from_be_bytes([buf.data()[ETH_HDR + 20], buf.data()[ETH_HDR + 21]]);
        let syn_ack = header(macs[0], remote, 443, wan_ip, nat_port, TCP_SYN | TCP_ACK);
        let ack = header(macs[1], host, sport, remote, 443, TCP_ACK);
        let rep = header(macs[0], remote, 443, wan_ip, nat_port, TCP_ACK);
        for (ifx, h) in [(0, &syn_ack), (1, &ack)] {
            if !matches!(process(&mut fw, now_ms(), ifx, h, &mut buf), Verdict::Forward { .. }) {
                println!("  fwd bench       : FAILED (handshake of flow {i} not forwarded)");
                return;
            }
        }
        out.push(ack);
        back.push(rep);
    }
    drop(buf);
    let qos = crate::config::qos();
    let queue = |aqm: crate::config::AqmKind, isolation: qdisc::cake::Isolation| {
        let qs = crate::config::Qos { aqm, isolation, ..qos };
        PortQdisc::new(Aqm::new(&qs, false, false, qs.queue_pkts, qs.queue_pkts * FRAME, 0x5eed), None)
    };
    // Packet n: its direction and header; `run` consecutive packets per
    // flow and direction.
    let frame = |n: usize, run: usize| {
        let (f, dir) = (n / run / 2 % FLOWS, n / run % 2);
        if dir == 0 { (1u8, &out[f]) } else { (0u8, &back[f]) }
    };
    #[derive(Clone, Copy, PartialEq)]
    enum Stage {
        Fwd,
        Fwd32,
        Meta,
        Queue,
    }
    let mut fails = 0usize;
    let mut stage = |s: Stage, run: usize, q: &mut PortQdisc| {
        let t0 = timer::Instant::now();
        let mut held: Vec<PacketBuf> = Vec::with_capacity(BATCH);
        let mut now = now_ms();
        for n in 0..PKTS {
            if n % BATCH == 0 {
                now = now_ms();
            }
            let (ifx, h) = frame(n, run);
            let mut b = PacketBuf::alloc().expect("fwd bench: pool");
            match process(&mut fw, now, ifx, h, &mut b) {
                Verdict::Forward { len, class, .. } => {
                    if s != Stage::Fwd {
                        if s != Stage::Fwd32 {
                            b.set_len(len);
                            b.meta = PacketMeta {
                                enqueue_ts: timer::uptime().as_nanos() as u64,
                                flow_hash: class.flow_hash,
                                src_host_hash: class.src_host_hash,
                                dst_host_hash: class.dst_host_hash,
                                dscp: class.dscp,
                                ecn_capable: class.ecn_capable,
                                is_pure_ack: class.is_pure_ack,
                                ingress_if: ifx,
                                ..Default::default()
                            };
                            b.push_vlan(10);
                        }
                        held.push(b);
                    }
                }
                _ => fails += 1,
            }
            if n % BATCH == BATCH - 1 || n == PKTS - 1 {
                if s == Stage::Queue {
                    let t = timer::uptime().as_nanos() as u64;
                    for b in held.drain(..) {
                        if q.enqueue(b, t).is_err() {
                            fails += 1;
                        }
                    }
                    while let Dequeue::Packet(b) = q.dequeue(t) {
                        drop(b);
                    }
                } else {
                    held.clear();
                }
            }
        }
        t0.elapsed().as_nanos() as u64 / PKTS as u64
    };
    let stat = |mut v: Vec<u64>| {
        v.sort_unstable();
        alloc::format!("{} / {}", v[0], v[v.len() / 2])
    };
    let mut report = String::new();
    // The clock, per call.
    let mut r = (Vec::new(), Vec::new());
    for _ in 0..rounds {
        let t0 = timer::Instant::now();
        let mut acc = 0u64;
        for _ in 0..PKTS {
            acc = acc.wrapping_add(timer::uptime().as_nanos() as u64);
        }
        r.0.push(t0.elapsed().as_nanos() as u64 / PKTS as u64);
        let t0 = timer::Instant::now();
        for _ in 0..PKTS {
            acc = acc.wrapping_add(timer::ticks());
        }
        r.1.push(t0.elapsed().as_nanos() as u64 / PKTS as u64);
        core::hint::black_box(acc);
        timer::sleep(Duration::from_millis(10)).await;
    }
    let _ = write!(report, "clock uptime {}, ticks {}", stat(r.0), stat(r.1));
    // A by-value move of 64 / 80 bytes (a `PacketBuf` is 80): without SSE
    // LLVM copies the larger with `rep movsq`, the smaller with `mov`s.
    #[derive(Clone, Copy)]
    struct B64([u64; 8]);
    #[derive(Clone, Copy)]
    struct B80([u64; 10]);
    let mut r = (Vec::new(), Vec::new());
    for _ in 0..rounds {
        let mut a = B64([1; 8]);
        let t0 = timer::Instant::now();
        for _ in 0..PKTS {
            a = core::hint::black_box(a);
        }
        r.0.push(t0.elapsed().as_nanos() as u64 * 1000 / PKTS as u64);
        let mut b = B80([1; 10]);
        let t0 = timer::Instant::now();
        for _ in 0..PKTS {
            b = core::hint::black_box(b);
        }
        r.1.push(t0.elapsed().as_nanos() as u64 * 1000 / PKTS as u64);
        core::hint::black_box((a.0[0], b.0[0]));
        timer::sleep(Duration::from_millis(10)).await;
    }
    let _ = write!(report, "; move (ps) 64 B {}, 80 B {}", stat(r.0), stat(r.1));
    // `memcpy` of a full frame.
    let from = PacketBuf::alloc().map(|mut b| (b.set_len(FRAME + 2), b).1).expect("fwd bench: pool");
    let mut to = PacketBuf::alloc().map(|mut b| (b.set_len(FRAME), b).1).expect("fwd bench: pool");
    for (name, off) in [("aligned", 0), ("misaligned", 2)] {
        let mut r = Vec::new();
        for _ in 0..rounds {
            let t0 = timer::Instant::now();
            for _ in 0..PKTS {
                let src = core::hint::black_box(&from.data()[off..off + FRAME]);
                core::hint::black_box(&mut to).data_mut().copy_from_slice(src);
            }
            r.push(t0.elapsed().as_nanos() as u64 / PKTS as u64);
            timer::sleep(Duration::from_millis(10)).await;
        }
        let _ = write!(report, "; copy {FRAME} B {name} {}", stat(r));
    }
    drop((from, to));
    use crate::config::AqmKind;
    use qdisc::cake::Isolation;
    let variants = [
        ("codel", AqmKind::Codel, Isolation::Flows),
        ("fq_codel", AqmKind::FqCodel, Isolation::Flows),
        ("cake-flows", AqmKind::Cake, Isolation::Flows),
        ("cake", AqmKind::Cake, Isolation::Triple),
    ];
    let mut q = queue(qos.aqm, qos.isolation);
    for (name, s, run) in [("fwd", Stage::Fwd, 1), ("fwd32", Stage::Fwd32, 1), ("meta", Stage::Meta, 1)] {
        let mut r = Vec::new();
        for _ in 0..rounds {
            r.push(stage(s, run, &mut q));
            timer::sleep(Duration::from_millis(10)).await;
        }
        let _ = write!(report, "; {name} {}", stat(r));
    }
    // In context: the whole path through each queue, sparse and bulk.
    for (name, aqm, iso) in variants {
        let mut q = queue(aqm, iso);
        for (pattern, run) in [("sparse", 1), ("bulk", 16)] {
            let mut r = Vec::new();
            for _ in 0..rounds {
                r.push(stage(Stage::Queue, run, &mut q));
                timer::sleep(Duration::from_millis(10)).await;
            }
            let _ = write!(report, "; {name} {pattern} {}", stat(r));
        }
    }
    // Alone: the queue without the forwarder, 32 prebuilt packets (metadata
    // as the forwarder classified them) enqueued and dequeued in turn.
    let mut metas = [Vec::new(), Vec::new()];
    let mut b = PacketBuf::alloc().expect("fwd bench: pool");
    for f in 0..FLOWS {
        for (dir, ifx, h) in [(0, 1u8, &out[f]), (1, 0u8, &back[f])] {
            if let Verdict::Forward { class, .. } = process(&mut fw, now_ms(), ifx, h, &mut b) {
                metas[dir].push(PacketMeta {
                    flow_hash: class.flow_hash,
                    src_host_hash: class.src_host_hash,
                    dst_host_hash: class.dst_host_hash,
                    dscp: class.dscp,
                    ecn_capable: class.ecn_capable,
                    is_pure_ack: class.is_pure_ack,
                    ingress_if: ifx,
                    ..Default::default()
                });
            }
        }
    }
    drop(b);
    if metas[0].len() == FLOWS && metas[1].len() == FLOWS {
        let mut stash: Vec<PacketBuf> =
            (0..BATCH).map(|_| PacketBuf::alloc().expect("fwd bench: pool")).collect();
        for p in &mut stash {
            p.set_len(FRAME);
        }
        for (name, aqm, iso) in variants {
            let mut q = queue(aqm, iso);
            for (pattern, run) in [("sparse", 1), ("bulk", 16)] {
                let mut r = Vec::new();
                for _ in 0..rounds {
                    let t0 = timer::Instant::now();
                    let mut n = 0;
                    while n < PKTS {
                        let t = timer::uptime().as_nanos() as u64;
                        for mut p in stash.drain(..) {
                            let (f, dir) = (n / run / 2 % FLOWS, n / run % 2);
                            p.meta = metas[dir][f];
                            p.meta.enqueue_ts = t;
                            n += 1;
                            if let Err(p) = q.enqueue(p, t) {
                                fails += 1;
                                drop(p);
                            }
                        }
                        while let Dequeue::Packet(p) = q.dequeue(t) {
                            stash.push(p);
                        }
                        while stash.len() < BATCH {
                            let mut p = PacketBuf::alloc().expect("fwd bench: pool");
                            p.set_len(FRAME);
                            stash.push(p);
                        }
                    }
                    r.push(t0.elapsed().as_nanos() as u64 / PKTS as u64);
                    timer::sleep(Duration::from_millis(10)).await;
                }
                let _ = write!(report, "; alone {name} {pattern} {}", stat(r));
            }
        }
    } else {
        let _ = write!(report, "; alone: FAILED (classification)");
    }
    // What a hardware VLAN tag would save: a tag pushed and popped in
    // software (the TX and the RX side), per pair.
    let mut b = PacketBuf::alloc().expect("fwd bench: pool");
    b.set_len(FRAME);
    let mut r = Vec::new();
    for _ in 0..rounds {
        let t0 = timer::Instant::now();
        for _ in 0..PKTS {
            b.push_vlan(10);
            b.pop_vlan();
        }
        r.push(t0.elapsed().as_nanos() as u64 / PKTS as u64);
        core::hint::black_box(b.data());
        timer::sleep(Duration::from_millis(10)).await;
    }
    let _ = write!(report, "; vlan push+pop {}", stat(r));
    println!(
        "  fwd bench       : {FLOWS} NATed TCP flows, {PKTS} pkts x {rounds} rounds on core {}, ns per packet \
         (best / median): {report}; {fails} not forwarded",
        crate::smp::current()
    );
}

/// `wg_bench=N` (docs/wireguard.md §8, the go/no-go step of M12): what
/// WireGuard costs on this CPU, without NICs, on the last core. Best /
/// median over `rounds`, a sleep between rounds:
/// - `seal` / `open` of 1420 B (a full tunnel MTU) and 64 B packets, in
///   batches of 64 sealed into buffers then opened in order (the transport
///   path: padding, ChaCha20-Poly1305, header, replay window), ns per
///   packet, and Mbit/s of plaintext for 1420 B;
/// - the handshake, µs: `initiate` (an initiation: 2 X25519 incl. the
///   ephemeral key), `respond` (mac1 check, both decryptions and the
///   response: 4 X25519), `complete` (the initiator consumes the response:
///   2 X25519).
///
/// Not included: the outer IP / UDP header, the endpoint and routing
/// lookups, queueing.
pub async fn wg_bench(rounds: usize) {
    use proto_wg::cookie::Checker;
    use proto_wg::session::{self, Keyring};
    use proto_wg::wire::{INITIATION_LEN, RESPONSE_LEN};
    use proto_wg::{Identity, Peer, Tai64n, noise};

    const MTU: usize = 1420;
    const BATCH: usize = 64;
    const BATCHES: usize = 32;
    const HANDSHAKES: usize = 16;
    const SEC: u64 = 1_000_000_000;
    let mut x = 0x2545_f491_4f6c_dd1d_u64;
    let mut rng = move |out: &mut [u8]| {
        for b in out {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = (x >> 32) as u8;
        }
    };
    let (ka, kb) = ([0x11u8; 32], [0x22u8; 32]);
    let (a, b) = (Identity::new(ka), Identity::new(kb));
    let checker_b = Checker::new(&b);
    let mut peer_ab = Peer::new(&a, noise::public_key(&kb), None, 0, 1);
    let mut peer_ba = Peer::new(&b, noise::public_key(&ka), None, 0, 2);
    let stat = |mut v: Vec<u64>| {
        v.sort_unstable();
        (v[0], v[v.len() / 2])
    };
    // Simulated time for the protocol (initiation rate and timestamps);
    // the measurement uses the real clock.
    let mut sim = 0u64;
    let mut index = 0u32;
    let mut ring_a = Keyring::default();
    let mut ring_b = Keyring::default();
    let (mut ti, mut tr, mut tc) = (Vec::new(), Vec::new(), Vec::new());
    let mut fails = 0usize;
    for _ in 0..rounds {
        let (mut si, mut sr, mut sc) = (0u64, 0u64, 0u64);
        for _ in 0..HANDSHAKES {
            sim += SEC;
            index += 2;
            let ts = Tai64n::from_unix(1_800_000_000 + sim / SEC, 0);
            let mut init = [0u8; INITIATION_LEN];
            let t0 = timer::Instant::now();
            let r = peer_ab.initiate(&a, index, &ts, true, sim, &mut rng, &mut init);
            si += t0.elapsed().as_nanos() as u64;
            let mut resp = [0u8; RESPONSE_LEN];
            let t0 = timer::Instant::now();
            let kb_pair = r.ok().and_then(|_| checker_b.check(&init, &[0; 6], sim, false).ok()).and_then(|_| {
                let s = noise::open_initiation(&b, &init).ok()?;
                peer_ba.respond(s, index + 1, sim, &mut rng, &mut resp).ok()
            });
            sr += t0.elapsed().as_nanos() as u64;
            let t0 = timer::Instant::now();
            let ka_pair = kb_pair.as_ref().and_then(|_| peer_ab.consume_response(&a, &resp, sim).ok());
            sc += t0.elapsed().as_nanos() as u64;
            match (ka_pair, kb_pair) {
                (Some(x), Some((y, _))) => {
                    ring_a.install(x);
                    ring_b.install(y);
                }
                _ => fails += 1,
            }
        }
        ti.push(si / HANDSHAKES as u64);
        tr.push(sr / HANDSHAKES as u64);
        tc.push(sc / HANDSHAKES as u64);
        timer::sleep(Duration::from_millis(10)).await;
    }
    if ring_a.current().is_none() {
        println!("  wg bench        : FAILED (no handshake completed)");
        return;
    }
    // Confirm B's session (its first packet from A), so both can send.
    let mut ka = alloc::vec![0u8; session::sealed_len(0, MTU)];
    let sealed = ring_a.seal(&mut ka, 0, MTU, sim).map(|s| s.len);
    if sealed.is_err() || ring_b.open(&mut ka, sim).is_err() {
        println!("  wg bench        : FAILED (keepalive)");
        return;
    }
    let mut report = String::new();
    for len in [MTU, 64] {
        let cap = session::sealed_len(len, MTU);
        let mut bufs: Vec<Vec<u8>> = (0..BATCH).map(|_| alloc::vec![0u8; cap]).collect();
        let (mut ts, mut to) = (Vec::new(), Vec::new());
        for _ in 0..rounds {
            let (mut s, mut o) = (0u64, 0u64);
            for _ in 0..BATCHES {
                for (i, b) in bufs.iter_mut().enumerate() {
                    b[16..16 + len].fill(i as u8);
                }
                let t0 = timer::Instant::now();
                for b in bufs.iter_mut() {
                    if ring_a.seal(b, len, MTU, sim).is_err() {
                        fails += 1;
                    }
                }
                s += t0.elapsed().as_nanos() as u64;
                let t0 = timer::Instant::now();
                for b in bufs.iter_mut() {
                    if ring_b.open(b, sim).is_err() {
                        fails += 1;
                    }
                }
                o += t0.elapsed().as_nanos() as u64;
            }
            let n = (BATCH * BATCHES) as u64;
            ts.push(s / n);
            to.push(o / n);
            timer::sleep(Duration::from_millis(10)).await;
        }
        let ((sb, sm), (ob, om)) = (stat(ts), stat(to));
        let mbit = |ns: u64| (len as u64 * 8 * 1000).checked_div(ns).unwrap_or(0);
        let _ = write!(
            report,
            "seal {len} B {sb} / {sm} ns ({} Mbit/s), open {ob} / {om} ns ({} Mbit/s); ",
            mbit(sb),
            mbit(ob)
        );
    }
    let us = |(b, m): (u64, u64)| alloc::format!("{} / {} us", b / 1000, m / 1000);
    println!(
        "  wg bench        : {rounds} rounds on core {}, best / median: {report}handshake initiate {}, respond {}, \
         complete {}; {fails} failed",
        crate::smp::current(),
        us(stat(ti)),
        us(stat(tr)),
        us(stat(tc))
    );
}

/// The core for a benchmark, which holds its core for its whole run: one
/// no network task is pinned to, else the last (`svc`'s with 3 cores).
fn bench_core(ports: usize) -> usize {
    let cores = crate::smp::online();
    crate::net::stack::layout(ports, cores).spare(cores).unwrap_or(cores - 1)
}

/// `ports`: the NICs the network tasks run (0 without).
pub fn spawn(has_net: bool, ports: usize) {
    if let Some(rounds) = crate::config::fwd_bench() {
        let core = bench_core(ports);
        executor::spawn_on(core, Priority::Service, "fwd-bench", forward_bench(rounds));
    }
    if let Some(rounds) = crate::config::wg_bench() {
        let core = bench_core(ports);
        executor::spawn_on(core, Priority::Service, "wg-bench", wg_bench(rounds));
    }
    if crate::config::ct_bench() {
        let core = bench_core(ports);
        executor::spawn_on(core, Priority::Service, "ct-bench", async { conntrack_bench() });
    }
    if crate::config::auth_bench() {
        let core = bench_core(ports);
        executor::spawn_on(core, Priority::Service, "auth-bench", async { auth_bench() });
    }
    if let Some(holes) = crate::config::heap_bench() {
        executor::spawn(Priority::Service, "heap-bench", async move { heap_bench(holes) });
    }
    // Spawned in "wrong" order on purpose: the datapath task must still run first.
    executor::spawn(Priority::Service, "selftest-a", async {
        let _ = FIRST.compare_exchange(0, 2, Ordering::AcqRel, Ordering::Acquire);
        for _ in 0..5 {
            timer::sleep(Duration::from_millis(20)).await;
            A_TICKS.fetch_add(1, Ordering::Relaxed);
        }
    });
    executor::spawn(Priority::Datapath, "selftest-b", async {
        let _ = FIRST.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire);
        for _ in 0..2 {
            timer::sleep(Duration::from_millis(50)).await;
            B_TICKS.fetch_add(1, Ordering::Relaxed);
        }
    });

    // SMP: a task pinned to core 1 waits for an event that core 0 signals
    // (cross-core wake + IPI), then sleeps on core 1 (its own timer queue
    // and comparator).
    let smp_event = (crate::smp::online() > 1).then(|| {
        let ev = irq::new_event();
        executor::spawn_on(1, Priority::Service, "selftest-smp", async move {
            ev.wait().await;
            SMP_WOKEN.store(timer::ticks(), Ordering::Release);
            let want = Duration::from_millis(10);
            let t0 = timer::Instant::now();
            timer::sleep(want).await;
            let over = t0.elapsed().saturating_sub(want).as_micros() as u64;
            SMP_SLEEP_OVER_US.store(over, Ordering::Release);
        });
        ev
    });

    executor::spawn(Priority::Service, "selftest", async move {
        // Sleep accuracy: tickless timers should land close to the deadline.
        // The overshoot is dominated by how fast the host wakes the vCPU.
        let mut report = String::new();
        let mut worst = Duration::ZERO;
        for us in [100u64, 1_000, 10_000, 100_000] {
            let want = Duration::from_micros(us);
            let t0 = timer::Instant::now();
            timer::sleep(want).await;
            let got = t0.elapsed();
            assert!(got >= want, "sleep returned early: {got:?} < {want:?}");
            let over = got - want;
            worst = worst.max(over);
            let _ = write!(report, " {}us:+{}", us, over.as_micros());
        }
        println!("  sleep overshoot :{report} (us)");
        dropped_sleep_self_test().await;
        copy_self_test();
        entropy_self_test().await;

        // Wait (bounded) for the concurrent sleepers, then check them.
        let deadline = timer::Instant::now()
            .checked_add(Duration::from_secs(2))
            .unwrap();
        while (
            A_TICKS.load(Ordering::Relaxed),
            B_TICKS.load(Ordering::Relaxed),
        ) != (5, 2)
        {
            assert!(
                timer::Instant::now() < deadline,
                "concurrent sleepers did not finish"
            );
            timer::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            FIRST.load(Ordering::Relaxed),
            1,
            "datapath task did not run first"
        );
        if has_net {
            // WAN should get a DHCP lease and the gateway should answer a ping.
            // Fatal only in smoke tests (QEMU's slirp always answers); on real
            // networks the gateway may ignore pings or DHCP may be slow.
            let deadline = timer::Instant::now()
                .checked_add(Duration::from_secs(10))
                .unwrap();
            let ok = loop {
                let (dhcp, ping) = (
                    net::svc::DHCP_OK.load(Ordering::Acquire),
                    net::svc::PING_OK.load(Ordering::Acquire),
                );
                if dhcp && ping {
                    break true;
                }
                if timer::Instant::now() >= deadline {
                    #[cfg(feature = "smoke-test")]
                    panic!("net: no DHCP lease / ping reply (dhcp={dhcp}, ping={ping})");
                    #[cfg(not(feature = "smoke-test"))]
                    {
                        println!(
                            "  net self-test   : WARN dhcp={dhcp} gateway-ping={ping} (continuing)"
                        );
                        break false;
                    }
                }
                timer::sleep(Duration::from_millis(10)).await;
            };
            let (free, cap, fails) = net::packet::pool_stats();
            if ok {
                println!(
                    "  net self-test   : ok (dhcp + ping; pool {free}/{cap} free, {fails} alloc failures, {} tx drops)",
                    net::device::tx_drops()
                );
            }
        }

        if let Some(ev) = smp_event {
            SMP_SIGNALLED.store(timer::ticks(), Ordering::Release);
            ev.signal();
            let deadline = timer::Instant::now()
                .checked_add(Duration::from_secs(2))
                .unwrap();
            while SMP_SLEEP_OVER_US.load(Ordering::Acquire) == u64::MAX {
                assert!(
                    timer::Instant::now() < deadline,
                    "smp self-test: task on core 1 did not run (woken: {})",
                    SMP_WOKEN.load(Ordering::Acquire) != 0
                );
                timer::sleep(Duration::from_millis(1)).await;
            }
            let wake = SMP_WOKEN
                .load(Ordering::Acquire)
                .saturating_sub(SMP_SIGNALLED.load(Ordering::Acquire));
            println!(
                "  smp self-test   : ok ({} cores; core 1 woken in {} us, 10 ms sleep on core 1 +{} us)",
                crate::smp::online(),
                timer::ticks_to_duration(wake).as_micros(),
                SMP_SLEEP_OVER_US.load(Ordering::Acquire)
            );
            // The run-time recheck from a task (docs/smp.md): the smoke
            // boot case needs "counter sync    : recheck: all cores agree".
            let b = crate::smp::recheck_counters().await;
            crate::smp::log_recheck(&b, "recheck: ", true);
            #[cfg(feature = "smoke-test")]
            {
                link_place_self_test().await;
                recheck_self_test().await;
                if has_net {
                    forwarding_busy_self_test(ports).await;
                }
            }
        }
        #[cfg(feature = "smoke-test")]
        service_share_self_test().await;

        // Finished tasks' slots are reused (`executor::spawn_on`): three
        // short tasks of one name, one after the other, take one slot.
        // Control `task_reuse=0`: three.
        {
            static RUNS: AtomicU64 = AtomicU64::new(0);
            let before = executor::task_slots();
            for n in 1..=3 {
                executor::spawn(Priority::Service, "selftest-reuse", async {
                    RUNS.fetch_add(1, Ordering::AcqRel);
                });
                let deadline = timer::Instant::now().checked_add(Duration::from_secs(1)).unwrap();
                while RUNS.load(Ordering::Acquire) < n && timer::Instant::now() < deadline {
                    timer::sleep(Duration::from_millis(1)).await;
                }
            }
            let grown = executor::task_slots() - before;
            let ran = RUNS.load(Ordering::Acquire);
            let verdict = if ran == 3 && grown <= 1 { "ok" } else { "FAILED" };
            println!("  task slots      : {verdict} (3 short tasks ran {ran}x, the list grew by {grown})");
        }

        let st = executor::stats();
        println!(
            "  executor        : ok (priorities, {} timer irqs, {} irqs, {} spurious, {} polls)",
            timer::irq_count(),
            irq::count(),
            irq::spurious(),
            st.polls
        );
        let up = timer::uptime();
        println!(
            "  idle            : {} wfi, {} spins ({} ms spinning = {:.1}% of uptime)",
            st.idle_waits,
            st.idle_spins,
            st.spin_time.as_millis(),
            st.spin_time.as_secs_f64() * 100.0 / up.as_secs_f64().max(1e-9)
        );
        let (used, free) = crate::mm::heap::usage();
        println!(
            "  heap            : {} KiB used, {} MiB free",
            used >> 10,
            free >> 20
        );
        println!("  uptime          : {} us", timer::uptime().as_micros());
        #[cfg(feature = "smoke-test")]
        cpuclock_live().await;
        println!("leatos: boot ok");

        #[cfg(any(feature = "fault-hang", feature = "fault-panic"))]
        late_fault().await;

        #[cfg(feature = "smoke-test")]
        {
            crate::fan::first_event().await;
            crate::arch::power::off();
        }

        #[cfg(not(feature = "smoke-test"))]
        {
            if crate::config::virtual_machine() {
                println!("running (under QEMU, Ctrl-A X quits)");
            } else {
                println!("running");
            }
            loop {
                timer::sleep(Duration::from_secs(60)).await;
                println!("uptime {} s", timer::uptime().as_secs());
            }
        }
    });
}
