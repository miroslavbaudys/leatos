//! The SNTP client (`crates/proto-sntp`): replies from the WAN. Valid
//! replies to the client's own last request (any stratum, leap and times),
//! damaged ones, replies from other servers, raw bytes. Checks: requests
//! go to configured servers only; the disciplined clock never runs
//! backwards. And LAN clients' datagrams to the server: an answer is
//! never larger than the request.
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use proto_sntp::{Client, packet, server};
use leatos_fuzz::damage;

thread_local!(static SEED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) });

fn rand() -> u64 {
    SEED.set(SEED.get().wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1));
    SEED.get()
}

#[derive(Arbitrary, Debug)]
enum Op {
    Reply { from: u8, stratum: u8, leap: u8, rx_ns: i64, held_us: i16, kiss: u8, delay_ms: u16, noise: Option<Vec<u8>> },
    Raw { from: u8, data: Vec<u8> },
    Tick(u32),
    Restart,
    Servers(u8),
    /// A LAN client's datagram to the router's NTP server.
    Request(Vec<u8>),
}

fuzz_target!(|input: (u64, Vec<Op>)| {
    let (seed, ops) = input;
    SEED.set(seed);
    let mut c: Client<u8> = Client::new(rand);
    c.set_servers(&[0, 1, 2]);
    let mut servers = 3u8;
    let mut now = 0u64;
    let mut last: Option<(u8, [u8; packet::LEN])> = None;
    for op in ops.into_iter().take(200) {
        while let Some(req) = c.poll(now) {
            assert!(req.server < servers, "request to server {} of {servers}", req.server);
            last = Some((req.server, req.data));
        }
        match op {
            Op::Reply { from, stratum, leap, rx_ns, held_us, kiss, delay_ms, noise } => {
                let Some((server, req)) = last else { continue };
                now += u64::from(delay_ms) * 1_000_000;
                let mut b = packet::reply(&req, stratum, rx_ns, rx_ns.saturating_add(i64::from(held_us) * 1000));
                if stratum == 0 {
                    b[12..16].copy_from_slice(&[packet::RATE, packet::DENY, packet::RSTR, [0; 4]][usize::from(kiss % 4)]);
                }
                b[0] = (b[0] & 0x3f) | (leap << 6);
                if let Some(n) = &noise {
                    damage(&mut b, n);
                }
                let from = if from % 4 == 0 { from } else { server };
                c.handle(from, &b, now);
            }
            Op::Raw { from, data } => c.handle(from, &data, now),
            Op::Tick(ms) => now += u64::from(ms) * 1_000_000,
            Op::Restart => c.restart(now),
            Op::Request(data) => {
                let st = c.status();
                if let (Some(s), Some(k)) = (st.synced, c.clock()) {
                    let src = server::Source::new(&s, &k, server::ref_id(core::net::Ipv4Addr::new(192, 0, 2, 1).into()), now);
                    let rx = k.unix_at(now);
                    if let Some(r) = server::answer(&data, &src, rx, rx) {
                        // Never larger than the request; our client could parse it.
                        assert!(r.len() <= data.len());
                        assert_eq!(r[0] & 7, 4);
                    }
                }
            }
            Op::Servers(n) => {
                servers = n % 4;
                let list: Vec<u8> = (0..servers).collect();
                c.set_servers(&list);
            }
        }
        let _ = c.take_update();
        // The disciplined clock never runs backwards.
        if let Some(k) = c.clock() {
            assert!(k.unix_at(now) <= k.unix_at(now + 1_000_000_000), "{k:?} at {now}");
            assert!(k.unix_at(k.slew_until) <= k.unix_at(k.slew_until + 1), "{k:?}");
        }
        let _ = (c.next_deadline(), c.status());
        let _ = packet::parse_reply(&[], 0);
    }
});
