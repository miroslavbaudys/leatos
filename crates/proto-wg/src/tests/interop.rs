//! Against boringtun (Cloudflare's userspace WireGuard): handshakes in
//! both directions, with and without a pre-shared key, transport of every
//! size up to the MTU both ways, keepalives, and cookies when either side
//! is under load.

extern crate std;

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr};

use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519;

use super::{MTU, Node, Out, key};
use crate::noise;
use crate::wire::{self, Kind};

const OUR_SRC: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

/// Unix time now, for our timestamps (boringtun checks them against its
/// own clock's initiations only, but they must grow).
fn wall_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn boringtun(our_public: [u8; 32], private: [u8; 32], psk: Option<[u8; 32]>, limiter: Option<u64>) -> Tunn {
    let secret = x25519::StaticSecret::from(private);
    let public = x25519::PublicKey::from(&secret);
    let rl = limiter.map(|l| Arc::new(RateLimiter::new(&public, l)));
    Tunn::new(secret, x25519::PublicKey::from(our_public), psk, None, 7, rl)
}

/// An IPv4 packet of `len` bytes (boringtun checks the header's length).
fn ipv4(len: usize, seed: u8) -> Vec<u8> {
    let mut p: Vec<u8> = (0..len).map(|i| (i as u8) ^ seed).collect();
    p[0] = 0x45;
    p[1] = 0;
    p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&[10, 99, 0, 2]);
    p[16..20].copy_from_slice(&[10, 99, 0, 1]);
    p
}

fn to_net(r: TunnResult<'_>) -> Vec<u8> {
    match r {
        TunnResult::WriteToNetwork(b) => b.to_vec(),
        TunnResult::Err(e) => panic!("boringtun: {e:?}"),
        _ => panic!("boringtun sent nothing"),
    }
}

fn ours(psk: Option<[u8; 32]>) -> (Node, Tunn) {
    let (k_ours, k_bt) = (key(1), key(2));
    let mut n = Node::new(k_ours, noise::public_key(&k_bt), psk, 42);
    n.clock = wall_secs();
    let t = boringtun(noise::public_key(&k_ours), k_bt, psk, None);
    (n, t)
}

fn exchange_data(n: &mut Node, t: &mut Tunn, now: u64) {
    let mut buf = vec![0u8; 2048];
    for len in [20, 21, 63, 64, 100, 576, 1280, 1419, MTU] {
        // Ours → boringtun.
        let p = ipv4(len, len as u8);
        let m = n.seal(&p, now).unwrap();
        match t.decapsulate(Some(OUR_SRC), &m, &mut buf) {
            TunnResult::WriteToTunnelV4(got, src) => {
                assert_eq!(got, &p[..], "len {len}");
                assert_eq!(src, Ipv4Addr::new(10, 99, 0, 2));
            }
            r => panic!("len {len}: {:?}", matches!(r, TunnResult::Err(_))),
        }
        // boringtun → ours.
        let p = ipv4(len, !(len as u8));
        let mut out = vec![0u8; 2048];
        let m = to_net(t.encapsulate(&p, &mut out));
        assert_eq!(wire::classify(&m), Some(Kind::Transport));
        let Out::Data(got) = n.receive(&m, &[], now).unwrap() else { panic!("no data") };
        assert_eq!(&got[..len], &p[..], "len {len}");
    }
}

#[test]
fn we_initiate() {
    for psk in [None, Some(key(5))] {
        let (mut n, mut t) = ours(psk);
        let init = n.initiate(0, false).unwrap();
        let mut buf = vec![0u8; 2048];
        let resp = to_net(t.decapsulate(Some(OUR_SRC), &init, &mut buf));
        assert_eq!(wire::classify(&resp), Some(Kind::Response));
        // Our keepalive confirms the session for boringtun.
        let Out::Send(ka) = n.receive(&resp, &[], 0).unwrap() else { panic!() };
        assert!(matches!(t.decapsulate(Some(OUR_SRC), &ka, &mut buf), TunnResult::Done));
        exchange_data(&mut n, &mut t, 0);
    }
}

#[test]
fn boringtun_initiates() {
    for psk in [None, Some(key(6))] {
        let (mut n, mut t) = ours(psk);
        let mut buf = vec![0u8; 2048];
        let init = to_net(t.format_handshake_initiation(&mut buf, false));
        let Out::Send(resp) = n.receive(&init, &[], 0).unwrap() else { panic!() };
        // boringtun answers the response with a keepalive: our next key
        // becomes current.
        let ka = to_net(t.decapsulate(Some(OUR_SRC), &resp, &mut buf));
        assert!(n.ring.has_next());
        assert_eq!(n.receive(&ka, &[], 0).unwrap(), Out::Nothing);
        assert!(!n.ring.has_next());
        exchange_data(&mut n, &mut t, 0);
    }
}

#[test]
fn boringtun_rejects_wrong_static() {
    // boringtun expects another public key from us: no response.
    let (k_ours, k_bt) = (key(1), key(2));
    let mut n = Node::new(k_ours, noise::public_key(&k_bt), None, 42);
    n.clock = wall_secs();
    let mut t = boringtun(noise::public_key(&key(3)), k_bt, None, None);
    let init = n.initiate(0, false).unwrap();
    let mut buf = vec![0u8; 2048];
    assert!(matches!(t.decapsulate(Some(OUR_SRC), &init, &mut buf), TunnResult::Err(_)));
}

#[test]
fn cookie_from_boringtun_under_load() {
    let (k_ours, k_bt) = (key(1), key(2));
    let mut n = Node::new(k_ours, noise::public_key(&k_bt), None, 42);
    n.clock = wall_secs();
    // Limit 0: boringtun is always under load and wants mac2.
    let mut t = boringtun(noise::public_key(&k_ours), k_bt, None, Some(0));
    let mut buf = vec![0u8; 2048];
    let init = n.initiate(0, false).unwrap();
    let reply = to_net(t.decapsulate(Some(OUR_SRC), &init, &mut buf));
    assert_eq!(wire::classify(&reply), Some(Kind::CookieReply));
    assert_eq!(n.receive(&reply, &[], 0).unwrap(), Out::Nothing);
    // The retry has mac2: boringtun answers.
    let init = n.initiate(5_000_000_000, true).unwrap();
    let resp = to_net(t.decapsulate(Some(OUR_SRC), &init, &mut buf));
    assert_eq!(wire::classify(&resp), Some(Kind::Response));
}

#[test]
fn cookie_to_boringtun_when_we_are_under_load() {
    let (mut n, mut t) = ours(None);
    n.under_load = true;
    let src = [10, 0, 0, 9, 0x12, 0x34];
    let mut buf = vec![0u8; 2048];
    let init = to_net(t.format_handshake_initiation(&mut buf, false));
    let Out::Send(reply) = n.receive(&init, &src, 0).unwrap() else { panic!() };
    assert_eq!(wire::classify(&reply), Some(Kind::CookieReply));
    assert!(matches!(t.decapsulate(Some(OUR_SRC), &reply, &mut buf), TunnResult::Done));
    // boringtun's next initiation carries mac2.
    let init = to_net(t.format_handshake_initiation(&mut buf, true));
    let Out::Send(resp) = n.receive(&init, &src, 0).unwrap() else { panic!() };
    assert_eq!(wire::classify(&resp), Some(Kind::Response));
}
