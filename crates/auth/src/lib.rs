//! Management authentication (docs/config-and-storage.md "Secrets"):
//!
//! - [`hash_password`] / [`verify`]: PBKDF2-HMAC-SHA256 hashes as one
//!   string, `pbkdf2-sha256$<iterations>$<salt hex>$<hash hex>`, what
//!   `[mgmt] password_hash` holds. The cost is in the string, so it can
//!   be raised later without breaking stored hashes.
//! - [`Pool`]: an entropy pool (SHA-256 over everything mixed in) for
//!   salts and session tokens. The kernel mixes in what it has: boot
//!   time, MAC addresses, the arrival times of requests and packets in
//!   nanoseconds, and every hardware source it found (the apu4's CCP TRNG,
//!   virtio-rng, RDSEED / RDRAND), each health-checked and never the only
//!   input. Without any of them this is best effort (timing jitter).
//! - [`Sessions`]: login tokens with an idle timeout, so the web page
//!   sends a token instead of the password, and PBKDF2 runs once per
//!   login instead of once per request.
//! - [`Cache`]: remembers the last password that verified (as an HMAC
//!   under a random key), so HTTP Basic clients (scripts) pay PBKDF2 only
//!   once.
//! - [`Throttle`]: wrong passwords back off their source only (an IPv4
//!   address or an IPv6 /64, [`source_key`]), so one client guessing
//!   cannot lock the owner out, and a global budget caps the PBKDF2 checks
//!   many sources can cause (docs/security-audit.md §5 item 6).
//!
//! `#![no_std]` + `alloc`, sans-IO (the caller passes `now` and the
//! entropy), no unsafe.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod crypt;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

/// PBKDF2 iterations for new hashes: about 0.1 s on the apu4 (1 GHz
/// Jaguar), once per login.
pub const ITERATIONS: u32 = 20_000;
/// The most a stored hash may ask for (docs/security-audit.md §5 item 11):
/// verification runs in the router's services task, so a hash with
/// millions of iterations would stall it for seconds per login check,
/// past the 5 s cross-core watchdog; this is about 0.5 s on the apu4.
pub const MAX_ITERATIONS: u32 = 5 * ITERATIONS;
const SALT: usize = 16;
const HASH: usize = 32;
const PREFIX: &str = "pbkdf2-sha256";

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Equal without an early exit (no timing hint about where they differ).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn derive(password: &str, salt: &[u8], iterations: u32) -> [u8; HASH] {
    let mut out = [0u8; HASH];
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, iterations, &mut out);
    out
}

/// The key by which access points tell each other that a client of a Wi-Fi
/// network moved: the same on all of them. As slow to make as WPA2's own key,
/// so whoever sees what it encrypts guesses the password no faster than from
/// a client that joins.
pub fn roaming_key(ssid: &str, password: &str) -> [u8; 16] {
    let salt = [b"leatos roaming\0", ssid.as_bytes()].concat();
    slow(password, &salt)
}

fn slow<const N: usize>(secret: &str, salt: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    pbkdf2::pbkdf2_hmac::<Sha256>(secret.as_bytes(), salt, 4096, &mut out);
    out
}

/// The key access points of one router talk to each other with, and two bytes
/// to choose their multicast group by, from what all of them know. As slow as
/// [`roaming_key`], for the same reason.
pub fn group_key(secret: &str) -> ([u8; 16], [u8; 2]) {
    let k: [u8; 18] = slow(secret, b"leatos access points");
    (core::array::from_fn(|i| k[i]), [k[16], k[17]])
}

/// A stored hash of `password` with a fresh salt from `pool`.
pub fn hash_password(password: &str, pool: &mut Pool, iterations: u32) -> String {
    let mut salt = [0u8; SALT];
    pool.fill(&mut salt);
    encode(password, &salt, iterations)
}

fn encode(password: &str, salt: &[u8], iterations: u32) -> String {
    format!(
        "{PREFIX}${iterations}${}${}",
        hex(salt),
        hex(&derive(password, salt, iterations))
    )
}

/// The parts of a stored hash, if it is well formed.
fn decode(encoded: &str) -> Option<(u32, Vec<u8>, Vec<u8>)> {
    let mut it = encoded.split('$');
    if it.next()? != PREFIX {
        return None;
    }
    let iterations: u32 = it.next()?.parse().ok()?;
    let salt = unhex(it.next()?)?;
    let hash = unhex(it.next()?)?;
    if it.next().is_some() || !(1..=MAX_ITERATIONS).contains(&iterations) || salt.is_empty() || hash.len() != HASH {
        return None;
    }
    Some((iterations, salt, hash))
}

/// A stored hash is well formed (config validation).
pub fn is_hash(encoded: &str) -> bool {
    decode(encoded).is_some()
}

/// Does `password` match the stored hash? (`false` for a malformed one.)
pub fn verify(password: &str, encoded: &str) -> bool {
    match decode(encoded) {
        Some((iterations, salt, hash)) => ct_eq(&derive(password, &salt, iterations), &hash),
        None => false,
    }
}

/// An entropy pool: everything mixed in goes through SHA-256 into the
/// state; output is SHA-256 of the state and a counter, and the state
/// moves on after each use (backtracking resistance).
pub struct Pool {
    state: [u8; 32],
    counter: u64,
}

impl Pool {
    pub fn new(seed: &[u8]) -> Self {
        let mut p = Pool {
            state: [0; 32],
            counter: 0,
        };
        p.mix(seed);
        p
    }

    /// Add entropy (or anything: it never hurts).
    pub fn mix(&mut self, data: &[u8]) {
        let mut h = Sha256::new();
        h.update(self.state);
        h.update(data);
        self.state = h.finalize().into();
    }

    pub fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(32) {
            self.counter += 1;
            let mut h = Sha256::new();
            h.update(self.state);
            h.update(self.counter.to_le_bytes());
            h.update(b"out");
            let block: [u8; 32] = h.finalize().into();
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        let mut h = Sha256::new();
        h.update(self.state);
        h.update(self.counter.to_le_bytes());
        h.update(b"next");
        self.state = h.finalize().into();
    }
}

/// Login sessions: random tokens, valid while used at least every
/// `idle_ms`, at most `max` at once (the oldest goes).
pub struct Sessions {
    tokens: Vec<([u8; 16], u64)>,
    max: usize,
    idle_ms: u64,
}

impl Sessions {
    pub fn new(max: usize, idle_ms: u64) -> Self {
        Sessions {
            tokens: Vec::new(),
            max: max.max(1),
            idle_ms,
        }
    }

    /// A new session: its token (32 hex digits).
    pub fn create(&mut self, pool: &mut Pool, now_ms: u64) -> String {
        self.expire(now_ms);
        let mut t = [0u8; 16];
        pool.fill(&mut t);
        if self.tokens.len() >= self.max {
            // The least recently used goes.
            if let Some(i) = (0..self.tokens.len()).min_by_key(|&i| self.tokens[i].1) {
                self.tokens.remove(i);
            }
        }
        self.tokens.push((t, now_ms));
        hex(&t)
    }

    /// A valid token: refreshes it.
    pub fn check(&mut self, token: &str, now_ms: u64) -> bool {
        self.expire(now_ms);
        let Some(t) = unhex(token).filter(|t| t.len() == 16) else {
            return false;
        };
        // Compare against every token without an early exit.
        let mut hit = None;
        for (i, (k, _)) in self.tokens.iter().enumerate() {
            if ct_eq(k, &t) {
                hit = Some(i);
            }
        }
        match hit {
            Some(i) => {
                self.tokens[i].1 = now_ms;
                true
            }
            None => false,
        }
    }

    /// Log out.
    pub fn remove(&mut self, token: &str) {
        if let Some(t) = unhex(token) {
            self.tokens.retain(|(k, _)| !ct_eq(k, &t));
        }
    }

    /// All sessions end (the password changed).
    pub fn clear(&mut self) {
        self.tokens.clear();
    }

    pub fn len(&self) -> usize {
        self.tokens.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    fn expire(&mut self, now_ms: u64) {
        let idle = self.idle_ms;
        self.tokens.retain(|(_, used)| now_ms.saturating_sub(*used) <= idle);
    }
}

/// What a [`Throttle`] counts failures by: an IPv4 address (as its
/// IPv4-mapped IPv6 address); an IPv6 address on the link itself
/// (`on_link`), where all devices share one /64; of any other IPv6 address
/// its /64 (one host may hold any number of addresses in its /64).
pub fn source_key(ip: core::net::IpAddr, on_link: bool) -> u128 {
    match ip {
        core::net::IpAddr::V4(a) => u128::from(a.to_ipv6_mapped()),
        core::net::IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => u128::from(v4.to_ipv6_mapped()),
            None if on_link => u128::from(a),
            None => u128::from(a) & !((1u128 << 64) - 1),
        },
    }
}

/// Login throttling. Per source: after `n` wrong passwords in a row the
/// source must wait `2^(n-1)` s (at most [`Self::MAX_BLOCK_MS`]) before the
/// next password check; a success or [`Self::FORGET_MS`] without failure
/// clears it. Other sources are not affected. At most `max_sources` are
/// tracked: one that need not wait any more goes first.
///
/// Globally, a budget of `checks_per_sec` checks per second (burst as many),
/// each counted by its cost ([`check_cost`]), so many sources together can
/// neither guess fast nor keep the CPU busy. The last [`Self::RESERVE`] of it
/// is for sources that are known: they gave the right password before, or
/// the caller vouches for them.
pub struct Throttle {
    sources: Vec<Source>,
    max_sources: usize,
    checks_per_sec: u32,
    /// Below 0 after a check that cost more than there was.
    budget_milli: i64,
    refilled_ms: u64,
    /// Sources that gave the right password, the last one at the end.
    good: Vec<u128>,
}

#[derive(Clone, Copy)]
struct Source {
    key: u128,
    fails: u32,
    until_ms: u64,
    last_ms: u64,
}

/// What checking a password against `encoded` takes from the budget, in
/// thousandths of a check with [`ITERATIONS`] (at least one whole check).
pub fn check_cost(encoded: &str) -> u32 {
    let n = decode(encoded).map_or(0, |(n, ..)| u64::from(n));
    (n * 1000).div_ceil(u64::from(ITERATIONS)).max(1000) as u32
}

impl Throttle {
    pub const MAX_BLOCK_MS: u64 = 30_000;
    pub const FORGET_MS: u64 = 10 * 60_000;
    /// The part of the budget only known sources may use, in thousandths.
    pub const RESERVE: i64 = 1000;
    const MAX_GOOD: usize = 16;

    /// `checks_per_sec`: at least 2 (one is [`Self::RESERVE`]).
    pub fn new(max_sources: usize, checks_per_sec: u32) -> Self {
        let checks_per_sec = checks_per_sec.max(2);
        Throttle {
            sources: Vec::new(),
            max_sources: max_sources.max(1),
            checks_per_sec,
            budget_milli: i64::from(checks_per_sec) * 1000,
            refilled_ms: 0,
            good: Vec::new(),
        }
    }

    /// `Err(ms)`: `key` must wait that long before its next try.
    pub fn check(&mut self, key: u128, now_ms: u64) -> Result<(), u64> {
        self.sources.retain(|s| now_ms.saturating_sub(s.last_ms) < Self::FORGET_MS);
        match self.sources.iter().find(|s| s.key == key) {
            Some(s) if s.until_ms > now_ms => Err(s.until_ms - now_ms),
            _ => Ok(()),
        }
    }

    /// A wrong password from `key`.
    pub fn failed(&mut self, key: u128, now_ms: u64) {
        let i = match self.sources.iter().position(|s| s.key == key) {
            Some(i) => i,
            None => {
                if self.sources.len() >= self.max_sources
                    // Who waits no more, the longest quiet first; else whose wait ends first.
                    && let Some(old) = (0..self.sources.len()).min_by_key(|&i| {
                        let s = &self.sources[i];
                        if s.until_ms <= now_ms { (false, s.last_ms) } else { (true, s.until_ms) }
                    })
                {
                    self.sources.swap_remove(old);
                }
                self.sources.push(Source { key, fails: 0, until_ms: 0, last_ms: now_ms });
                self.sources.len() - 1
            }
        };
        let s = &mut self.sources[i];
        s.fails = s.fails.saturating_add(1);
        let block = 1000u64.saturating_mul(1 << (s.fails - 1).min(15)).min(Self::MAX_BLOCK_MS);
        s.until_ms = now_ms.saturating_add(block);
        s.last_ms = now_ms;
    }

    /// The right password from `key`: its count starts over, and it is a
    /// known source from now on (the last [`Self::MAX_GOOD`] are).
    pub fn succeeded(&mut self, key: u128) {
        self.sources.retain(|s| s.key != key);
        self.good.retain(|&k| k != key);
        if self.good.len() >= Self::MAX_GOOD {
            self.good.remove(0);
        }
        self.good.push(key);
    }

    /// `key` gave the right password before.
    pub fn is_good(&self, key: u128) -> bool {
        self.good.contains(&key)
    }

    /// Take a check costing `cost` ([`check_cost`]) from the global budget;
    /// `known`: the reserve may be used. False: none left now (answer
    /// "busy", do not count it as a failure).
    pub fn take_check(&mut self, known: bool, cost: u32, now_ms: u64) -> bool {
        let cap = i64::from(self.checks_per_sec) * 1000;
        let elapsed = i64::try_from(now_ms.saturating_sub(self.refilled_ms)).unwrap_or(i64::MAX);
        self.budget_milli = self.budget_milli.saturating_add(elapsed.saturating_mul(i64::from(self.checks_per_sec))).min(cap);
        self.refilled_ms = self.refilled_ms.max(now_ms);
        // One that costs more than the whole budget waits for a full one and
        // leaves a debt; a known source still goes first.
        let need = i64::from(cost).min(cap - Self::RESERVE) + if known { 0 } else { Self::RESERVE };
        let ok = self.budget_milli >= need;
        if ok {
            self.budget_milli -= i64::from(cost);
        }
        ok
    }

    /// Sources currently tracked (status page).
    pub fn tracked(&self) -> usize {
        self.sources.len()
    }
}

/// The last password that verified against a stored hash, as
/// HMAC-SHA256(random key, password): a repeat costs one HMAC, not PBKDF2.
pub struct Cache {
    key: [u8; 32],
    last: Option<([u8; 32], String)>,
}

impl Cache {
    pub fn new(pool: &mut Pool) -> Self {
        let mut key = [0u8; 32];
        pool.fill(&mut key);
        Cache { key, last: None }
    }

    fn tag(&self, password: &str) -> [u8; 32] {
        let mut m = Hmac::<Sha256>::new_from_slice(&self.key).expect("any key length");
        m.update(password.as_bytes());
        m.finalize().into_bytes().into()
    }

    /// `password` is the one that last verified against `encoded`: checking
    /// it costs one HMAC, no PBKDF2.
    pub fn known(&self, password: &str, encoded: &str) -> bool {
        let tag = self.tag(password);
        self.last.as_ref().is_some_and(|(t, e)| e == encoded && ct_eq(t, &tag))
    }

    /// [`verify`], remembering a success for `encoded`.
    pub fn verify(&mut self, password: &str, encoded: &str) -> bool {
        let tag = self.tag(password);
        if let Some((t, e)) = &self.last
            && e == encoded
            && ct_eq(t, &tag)
        {
            return true;
        }
        let ok = verify(password, encoded);
        if ok {
            self.last = Some((tag, encoded.into()));
        }
        ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Checked with Python's hashlib.
    #[test]
    fn roaming_keys() {
        let hex = |k: [u8; 16]| k.iter().map(|b| alloc::format!("{b:02x}")).collect::<String>();
        assert_eq!(hex(roaming_key("Home", "correct horse")), "62c393f61f38048fae4dfe6a7a16d43f");
        let (key, group) = group_key("Home\0correct horse\0");
        assert_eq!((hex(key).as_str(), group), ("97d1d72a874e28fd17651acbff0d713a", [211, 138]));
        assert_ne!(roaming_key("Home2", "correct horse"), roaming_key("Home", "correct horse"));
        assert_ne!(roaming_key("Home", "correct horsf"), roaming_key("Home", "correct horse"));
    }

    #[test]
    fn pbkdf2_matches_rfc7914() {
        // RFC 7914 §11: PBKDF2-HMAC-SHA256, P="passwd", S="salt", c=1.
        let h = derive("passwd", b"salt", 1);
        assert_eq!(hex(&h), "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc");
    }

    #[test]
    fn hashes_verify_and_differ_by_salt() {
        let mut pool = Pool::new(b"test");
        let a = hash_password("s3cret", &mut pool, 1000);
        let b = hash_password("s3cret", &mut pool, 1000);
        assert_ne!(a, b, "fresh salt");
        assert!(a.starts_with("pbkdf2-sha256$1000$"));
        assert!(is_hash(&a));
        assert!(verify("s3cret", &a) && verify("s3cret", &b));
        assert!(!verify("s3cret ", &a) && !verify("", &a));
        for bad in ["", "pbkdf2-sha256$1000$zz$00", "md5$1$00$00", &a[..a.len() - 2], &alloc::format!("{a}$x")] {
            assert!(!is_hash(bad) && !verify("s3cret", bad), "{bad}");
        }
    }

    #[test]
    fn iterations_above_the_cap_are_not_a_hash() {
        // docs/security-audit.md §5 item 11: a stored hash's iterations are
        // spent in the services task on every uncached login check.
        let with = |n: u32| alloc::format!("pbkdf2-sha256${n}${}${}", "ab".repeat(16), "cd".repeat(32));
        assert!(is_hash(&with(1)) && is_hash(&with(ITERATIONS)) && is_hash(&with(MAX_ITERATIONS)));
        for n in [MAX_ITERATIONS + 1, 10_000_000, u32::MAX] {
            assert!(!is_hash(&with(n)), "{n}");
            assert!(!verify("pw", &with(n)), "{n}: refused before any PBKDF2");
        }
        assert!(!is_hash(&with(0)));
    }

    #[test]
    fn pool_output_depends_on_everything_mixed_in() {
        let (mut a, mut b) = (Pool::new(b"x"), Pool::new(b"x"));
        let (mut x, mut y) = ([0u8; 40], [0u8; 40]);
        a.fill(&mut x);
        b.fill(&mut y);
        assert_eq!(x, y, "deterministic");
        a.fill(&mut x);
        assert_ne!(x, y, "moves on");
        b.mix(b"jitter");
        b.fill(&mut y);
        assert_ne!(x, y);
    }

    #[test]
    fn sessions_expire_cap_and_log_out() {
        let mut pool = Pool::new(b"s");
        let mut s = Sessions::new(2, 1000);
        let t1 = s.create(&mut pool, 0);
        assert_eq!(t1.len(), 32);
        assert!(s.check(&t1, 900));
        assert!(s.check(&t1, 1800), "sliding: used at 900");
        assert!(!s.check(&t1, 3000), "idle too long");
        let t2 = s.create(&mut pool, 3000);
        let t3 = s.create(&mut pool, 3001);
        assert!(s.check(&t2, 3002));
        let t4 = s.create(&mut pool, 3003);
        assert!(!s.check(&t3, 3004), "least recently used dropped");
        assert!(s.check(&t2, 3004) && s.check(&t4, 3004));
        s.remove(&t2);
        assert!(!s.check(&t2, 3005));
        assert!(!s.check("not hex", 3005) && !s.check(&"0".repeat(32), 3005));
        s.clear();
        assert!(s.is_empty());
    }

    #[test]
    fn cache_skips_pbkdf2_for_a_known_password_only() {
        let mut pool = Pool::new(b"c");
        let h = hash_password("pw", &mut pool, 500);
        let mut c = Cache::new(&mut pool);
        assert!(!c.verify("nope", &h));
        assert!(c.verify("pw", &h));
        assert!(c.verify("pw", &h));
        assert!(!c.verify("pw2", &h));
        let other = hash_password("other", &mut pool, 500);
        assert!(!c.verify("pw", &other), "cached for another hash only");
        assert!(c.known("pw", &h) && !c.known("nope", &h) && !c.known("pw", &other));
    }

    #[test]
    fn source_keys_group_a_v6_host_by_its_64() {
        use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        let v6 = |s: &str| source_key(IpAddr::V6(s.parse::<Ipv6Addr>().unwrap()), false);
        assert_eq!(v6("2001:db8:1:2::1"), v6("2001:db8:1:2:abcd::9"));
        assert_ne!(v6("2001:db8:1:2::1"), v6("2001:db8:1:3::1"));
        let a = source_key(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)), true);
        assert_ne!(a, source_key(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 101)), true));
        assert_eq!(a, v6("::ffff:192.168.1.100"), "a mapped address is its IPv4 address");
        // On the link every device shares the /64: one is not the other.
        let near = |s: &str| source_key(IpAddr::V6(s.parse::<Ipv6Addr>().unwrap()), true);
        assert_ne!(near("fe80::1"), near("fe80::2"));
        assert_ne!(near("fd00:1:2:3::a"), near("fd00:1:2:3::b"));
        assert_eq!(near("::ffff:192.168.1.100"), a);
    }

    #[test]
    fn a_guessing_source_does_not_block_another() {
        let (bad, owner) = (1u128, 2u128);
        let mut t = Throttle::new(64, 4);
        t.failed(bad, 0);
        assert_eq!(t.check(bad, 500), Err(500));
        assert_eq!(t.check(owner, 500), Ok(()), "the owner is not blocked");
        assert_eq!(t.check(bad, 1000), Ok(()));
        // Backoff doubles per failure in a row, up to MAX_BLOCK_MS.
        t.failed(bad, 1000);
        assert_eq!(t.check(bad, 1000), Err(2000));
        t.failed(bad, 3000);
        assert_eq!(t.check(bad, 3000), Err(4000));
        for i in 0..20 {
            t.failed(bad, 10_000 + i);
        }
        assert_eq!(t.check(bad, 10_019), Err(Throttle::MAX_BLOCK_MS));
        // A success starts over; so does a long quiet time.
        t.succeeded(bad);
        assert_eq!(t.check(bad, 10_020), Ok(()));
        t.failed(owner, 20_000);
        t.failed(owner, 22_000);
        assert_eq!(t.check(owner, 22_000 + Throttle::FORGET_MS), Ok(()));
        t.failed(owner, 30_000 + Throttle::FORGET_MS);
        assert_eq!(t.check(owner, 30_000 + Throttle::FORGET_MS), Err(1000), "forgotten: first failure again");
    }

    #[test]
    fn the_source_table_is_bounded() {
        let mut t = Throttle::new(4, 4);
        for k in 0..100u128 {
            t.failed(k, k as u64);
        }
        assert_eq!(t.tracked(), 4);
        assert!(t.check(99, 100).is_err(), "the most recent stay");
    }

    #[test]
    fn a_full_table_forgets_no_source_that_still_waits() {
        let mut t = Throttle::new(4, 4);
        for _ in 0..5 {
            t.failed(1, 0); // waits 16 s
        }
        for k in 2..5 {
            t.failed(k, 1000 + k as u64); // 1 s each
        }
        t.failed(5, 3000);
        assert_eq!(t.check(1, 3000), Err(13_000), "the longest quiet, but it waits");
        assert!(!t.sources.iter().any(|s| s.key == 2), "who waits no more goes, the oldest first");
        // All of them wait: the one whose wait ends first goes.
        let mut t = Throttle::new(2, 4);
        t.failed(1, 0);
        t.failed(1, 0);
        t.failed(2, 10);
        t.failed(3, 20);
        assert_eq!((t.check(1, 20), t.check(2, 20)), (Err(1980), Ok(())));
    }

    #[test]
    fn the_global_budget_refills_at_its_rate() {
        let mut t = Throttle::new(4, 4);
        let burst = |t: &mut Throttle, known, now| (0..10).filter(|_| t.take_check(known, 1000, now)).count();
        assert_eq!(burst(&mut t, true, 0), 4, "burst of 4");
        assert!(!t.take_check(true, 1000, 100));
        assert!(t.take_check(true, 1000, 250), "one per 250 ms");
        assert!(!t.take_check(true, 1000, 260));
        assert_eq!(burst(&mut t, true, 60_000), 4, "capped at the burst");
        assert_eq!((burst(&mut t, false, 120_000), burst(&mut t, true, 120_000)), (3, 1), "the last one is for known sources");
    }

    #[test]
    fn a_flood_from_many_addresses_leaves_a_check_for_a_known_source() {
        let mut t = Throttle::new(64, 4);
        t.succeeded(7);
        assert!(t.is_good(7) && !t.is_good(8));
        let mut flood = 0;
        for ms in 0..60_000u64 {
            flood += usize::from(t.take_check(false, 1000, ms));
            if ms % 5000 == 4999 {
                assert!(t.take_check(t.is_good(7), 1000, ms), "at {ms} ms");
            }
        }
        assert!((200..=4 * 60 + 4).contains(&flood), "the flood gets the rest: {flood}");
        for k in 100..100 + Throttle::MAX_GOOD as u128 {
            t.succeeded(k);
        }
        assert!(!t.is_good(7) && t.good.len() == Throttle::MAX_GOOD, "bounded");
    }

    #[test]
    fn a_check_costs_what_its_iterations_do() {
        let with = |n: u32| check_cost(&alloc::format!("pbkdf2-sha256${n}${}${}", "ab".repeat(16), "cd".repeat(32)));
        assert_eq!((with(1), with(ITERATIONS), with(ITERATIONS + 1), with(MAX_ITERATIONS)), (1000, 1000, 1001, 5000));
        assert_eq!(check_cost("not a hash"), 1000);
        // The dearest hash: no more iterations a second than the usual one.
        let mut t = Throttle::new(4, 4);
        let done = (0..100_000u64).filter(|&ms| t.take_check(false, 5000, ms)).count();
        assert!((75..=81).contains(&done), "{done} checks of 5 in 100 s");
        // And a known source gets in before the flood does again.
        let mut t = Throttle::new(4, 4);
        assert!(t.take_check(false, 5000, 0));
        assert!((0..1500).any(|ms| !t.take_check(false, 5000, ms) && t.take_check(true, 5000, ms)));
    }
}
