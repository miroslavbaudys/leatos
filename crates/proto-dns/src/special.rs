//! Special-use names (RFC 6761 and later): names a resolver answers itself
//! and never forwards upstream, so they neither leak to the ISP (or the DoT
//! provider) nor get answers the global DNS cannot give.
//!
//! [`lookup`] runs after the local zone (a local domain or a `[[dns.host]]`
//! override wins) and before the cache:
//!
//! - `localhost` and names under it (RFC 6761 §6.3): A 127.0.0.1, AAAA ::1,
//!   no data for other types. Forwarded, the upstream's 127.0.0.1 would be
//!   refused by rebind protection.
//! - `onion` (RFC 7686, a MUST), `invalid` (RFC 6761 §6.4), `test` (§6.2),
//!   `local` (RFC 6762 §22.1), `home.arpa` when it is not a local domain
//!   (RFC 8375), and everything under them: NXDOMAIN (but `home.arpa` DS is
//!   forwarded, as are the private reverse zones': [`ds_from_parent`]). `example` (§6.5) is
//!   forwarded: it needs nothing from a resolver.
//! - `resolver.arpa` (RFC 9462): never forwarded, so clients do not get the
//!   upstream's designation (which their verification rejects anyway).
//!   `resolver.arpa` and `_dns.resolver.arpa` exist without data, the rest
//!   is NXDOMAIN.
//! - `use-application-dns.net`: NXDOMAIN, Firefox's canary for turning off
//!   its automatic DNS over HTTPS, so it keeps using the router (local
//!   names, views, rebind protection).
//! - A and AAAA for single-label names (`wpad`, `printer`): NXDOMAIN, as
//!   dnsmasq's `domain-needed`. Other types are forwarded (a validating
//!   client asks for `com` DS, the root's DNSKEY).
//! - Reverse names in private and special ranges (RFC 6303, RFC 7793):
//!   10/8, 172.16/12, 192.168/16, 100.64/10, 0/8, 127/8, 169.254/16, the
//!   documentation /24s, 255.255.255.255, `::`, `::1`, fc00::/7, fe80::/10,
//!   2001:db8::/32. A whole address does not exist (1.0.0.127 and ::1 are
//!   `localhost`); a shorter name (a zone apex, an empty non-terminal)
//!   exists without data; a name below an address (DNS-SD's
//!   `b._dns-sd._udp.0.1.168.192.in-addr.arpa`) does not exist. Names
//!   that cover more than a private range (`172.in-addr.arpa`) are
//!   forwarded. Reverse names that touch one of the `forwarded` subnets
//!   (the WAN's own subnet, behind another router) are forwarded too: the
//!   router upstream knows those names.

use crate::wire::{TYPE_A, TYPE_AAAA, TYPE_PTR};
use crate::zone::Lookup;
use alloc::string::String;
use alloc::vec;
use core::net::{Ipv4Addr, Ipv6Addr};

/// The answer to `name` (lowercase, no trailing dot) of type `qtype`, or
/// [`Lookup::NotLocal`] to forward it. Reverse names that touch a subnet
/// in `forwarded` are forwarded.
pub fn lookup(name: &str, qtype: u16, forwarded: &[(Ipv4Addr, u8)]) -> Lookup {
    if let Some(rest) = strip_zone(name, "in-addr.arpa") {
        return reverse4(rest, qtype, forwarded);
    }
    if let Some(rest) = strip_zone(name, "ip6.arpa") {
        return reverse6(rest, qtype);
    }
    if under(name, "localhost") {
        return match qtype {
            TYPE_A => Lookup::A(vec![Ipv4Addr::LOCALHOST]),
            TYPE_AAAA => Lookup::Aaaa(vec![Ipv6Addr::LOCALHOST]),
            _ => Lookup::NoData,
        };
    }
    if ["onion", "invalid", "test", "local", "home.arpa"]
        .iter()
        .any(|d| under(name, d))
    {
        return Lookup::NxDomain;
    }
    if under(name, "resolver.arpa") {
        return if name == "resolver.arpa" || name == "_dns.resolver.arpa" {
            Lookup::NoData
        } else {
            Lookup::NxDomain
        };
    }
    if name == "use-application-dns.net" {
        return Lookup::NxDomain;
    }
    if !name.is_empty() && !name.contains('.') && matches!(qtype, TYPE_A | TYPE_AAAA) {
        return Lookup::NxDomain;
    }
    Lookup::NotLocal
}

/// Whether the DS record of the local zone `name` is asked for upstream: it
/// belongs to the parent zone (RFC 4035 §3.1.4.1), whose signed "there is
/// none" lets a validating client take our unsigned answers. True for the
/// zones delegated without DNSSEC for this use (`home.arpa`, RFC 8375 §7;
/// the private reverse zones, RFC 6303 §3) and ordinary names; the other
/// special-use names are never sent upstream.
pub fn ds_from_parent(name: &str) -> bool {
    match apex(name) {
        None | Some("") => true,
        Some(a) => a == name && (a == "home.arpa" || a.ends_with(".in-addr.arpa") || a.ends_with(".ip6.arpa")),
    }
}

/// The zone a negative answer of [`lookup`] for `name` comes from, the
/// owner of its SOA (RFC 2308): the special-use name it lies under, the
/// root for a single label, or the private reverse zone it is in (the
/// shortest, as RFC 6303 names them: `168.192.in-addr.arpa`,
/// `16.172.in-addr.arpa`, `d.f.ip6.arpa`). `None` for other names.
pub fn apex(name: &str) -> Option<&str> {
    if let Some(rest) = strip_zone(name, "in-addr.arpa") {
        let mut net = 0u32;
        for (k, label) in rest.rsplit('.').take(4).enumerate() {
            let o = label.parse::<u8>().ok().filter(|_| label.bytes().all(|b| b.is_ascii_digit()))?;
            net |= u32::from(o) << (24 - 8 * k as u32);
            let block = Block { net: u128::from(net), len: 8 * (k as u8 + 1) };
            if PRIVATE4.iter().any(|&(n, l)| block.within(Block { net: u128::from(n), len: l }, 32)) {
                return Some(last_labels(name, k + 3));
            }
        }
        return None;
    }
    if let Some(rest) = strip_zone(name, "ip6.arpa") {
        let mut net = 0u128;
        for (k, label) in rest.rsplit('.').take(32).enumerate() {
            let v = match label.as_bytes() {
                [c] => (*c as char).to_digit(16)?,
                _ => return None,
            };
            net |= u128::from(v) << (124 - 4 * k as u32);
            let block = Block { net, len: 4 * (k as u8 + 1) };
            if PRIVATE6.iter().any(|&(n, l)| block.within(Block { net: n, len: l }, 128)) {
                return Some(last_labels(name, k + 3));
            }
        }
        return None;
    }
    let special = [
        "localhost",
        "onion",
        "invalid",
        "test",
        "local",
        "home.arpa",
        "resolver.arpa",
        "use-application-dns.net",
    ];
    if let Some(d) = special.iter().find(|d| under(name, d)) {
        return Some(last_labels(name, d.split('.').count()));
    }
    (!name.is_empty() && !name.contains('.')).then_some("")
}

/// The last `n` labels of `name`.
fn last_labels(name: &str, n: usize) -> &str {
    match name.rmatch_indices('.').nth(n.wrapping_sub(1)) {
        Some((i, _)) if n > 0 => &name[i + 1..],
        _ if n == 0 => "",
        _ => name,
    }
}

/// `name` is `domain` or ends in `.domain`.
fn under(name: &str, domain: &str) -> bool {
    name.strip_suffix(domain)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

/// The labels in front of `.zone` (`Some("")` for nothing but `zone`, which
/// [`reverse4`] / [`reverse6`] forward).
fn strip_zone<'a>(name: &'a str, zone: &str) -> Option<&'a str> {
    if name == zone {
        return Some("");
    }
    name.strip_suffix(zone)?.strip_suffix('.')
}

/// A block of addresses (the high `len` bits of `net`), IPv4 in the low 32
/// bits.
#[derive(Clone, Copy)]
struct Block {
    net: u128,
    len: u8,
}

impl Block {
    fn mask(len: u8, bits: u8) -> u128 {
        let all = if bits == 128 { u128::MAX } else { (1u128 << bits) - 1 };
        if len == 0 { 0 } else { all & (all << (bits - len)) }
    }

    /// `self` lies within `outer` (both `bits` wide).
    fn within(self, outer: Block, bits: u8) -> bool {
        self.len >= outer.len && self.net & Self::mask(outer.len, bits) == outer.net & Self::mask(outer.len, bits)
    }

    /// `self` and `other` share an address.
    fn overlaps(self, other: Block, bits: u8) -> bool {
        self.within(other, bits) || other.within(self, bits)
    }
}

const PRIVATE4: &[(u32, u8)] = &[
    (0x0000_0000, 8),  // 0/8, "this network"
    (0x0a00_0000, 8),  // 10/8
    (0x6440_0000, 10), // 100.64/10, shared address space (RFC 7793)
    (0x7f00_0000, 8),  // 127/8
    (0xa9fe_0000, 16), // 169.254/16
    (0xac10_0000, 12), // 172.16/12
    (0xc000_0200, 24), // 192.0.2/24, documentation
    (0xc0a8_0000, 16), // 192.168/16
    (0xc633_6400, 24), // 198.51.100/24, documentation
    (0xcb00_7100, 24), // 203.0.113/24, documentation
    (0xffff_ffff, 32), // 255.255.255.255
];

const PRIVATE6: &[(u128, u8)] = &[
    (0, 128),                // ::
    (1, 128),                // ::1
    (0xfc00 << 112, 7),      // fc00::/7, unique local
    (0xfe80 << 112, 10),     // fe80::/10, link-local
    (0x2001_0db8 << 96, 32), // 2001:db8::/32, documentation
];

/// The answer for a reverse name in a private range: `full` = it names a
/// whole address, `extra` = it has labels below its address part,
/// `localhost` = the address is the loopback one.
fn reverse_answer(full: bool, extra: bool, localhost: bool, qtype: u16) -> Lookup {
    match (full, extra) {
        (_, true) => Lookup::NxDomain,
        (true, false) if localhost && qtype == TYPE_PTR => Lookup::Ptr(vec![String::from("localhost")]),
        (true, false) if localhost => Lookup::NoData,
        (true, false) => Lookup::NxDomain,
        (false, false) => Lookup::NoData,
    }
}

/// `rest` = the labels in front of `in-addr.arpa`.
fn reverse4(rest: &str, qtype: u16, forwarded: &[(Ipv4Addr, u8)]) -> Lookup {
    let mut net = 0u32;
    let mut k = 0u8;
    let mut extra = false;
    for label in rest.rsplit('.').filter(|l| !l.is_empty()) {
        match label.parse::<u8>() {
            Ok(o) if k < 4 && label.bytes().all(|b| b.is_ascii_digit()) => {
                net |= u32::from(o) << (24 - 8 * u32::from(k));
                k += 1;
            }
            _ => {
                extra = true;
                break;
            }
        }
    }
    if k == 0 {
        return Lookup::NotLocal;
    }
    let block = Block { net: u128::from(net), len: 8 * k };
    let private = PRIVATE4
        .iter()
        .any(|&(n, l)| block.within(Block { net: u128::from(n), len: l }, 32));
    let touches_forwarded = forwarded
        .iter()
        .any(|&(n, l)| block.overlaps(Block { net: u128::from(u32::from(n)), len: l.min(32) }, 32));
    if !private || touches_forwarded {
        return Lookup::NotLocal;
    }
    reverse_answer(k == 4, extra, net == 0x7f00_0001, qtype)
}

/// `rest` = the labels in front of `ip6.arpa`.
fn reverse6(rest: &str, qtype: u16) -> Lookup {
    let mut net = 0u128;
    let mut k = 0u8;
    let mut extra = false;
    for label in rest.rsplit('.').filter(|l| !l.is_empty()) {
        let nibble = match label.as_bytes() {
            [c] => (*c as char).to_digit(16),
            _ => None,
        };
        match nibble {
            Some(v) if k < 32 => {
                net |= u128::from(v) << (124 - 4 * u32::from(k));
                k += 1;
            }
            _ => {
                extra = true;
                break;
            }
        }
    }
    if k == 0 {
        return Lookup::NotLocal;
    }
    let block = Block { net, len: 4 * k };
    if !PRIVATE6.iter().any(|&(n, l)| block.within(Block { net: n, len: l }, 128)) {
        return Lookup::NotLocal;
    }
    reverse_answer(k == 32, extra, net == 1, qtype)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::TYPE_SOA;
    use alloc::format;

    const NONE: &[(Ipv4Addr, u8)] = &[];
    const TYPE_TXT: u16 = 16;
    const TYPE_DS: u16 = 43;

    fn l(name: &str, qtype: u16) -> Lookup {
        lookup(name, qtype, NONE)
    }

    fn nx(name: &str) -> bool {
        matches!(l(name, TYPE_A), Lookup::NxDomain)
    }

    fn fwd(name: &str, qtype: u16) -> bool {
        matches!(l(name, qtype), Lookup::NotLocal)
    }

    fn rev6(ip: &str) -> String {
        let v = u128::from(ip.parse::<Ipv6Addr>().unwrap());
        let mut s = String::new();
        for i in 0..32 {
            s += &format!("{:x}.", (v >> (4 * i)) & 0xf);
        }
        s + "ip6.arpa"
    }

    #[test]
    fn apexes_of_negative_answers() {
        for (name, want) in [
            ("x.onion", Some("onion")),
            ("a.b.localhost", Some("localhost")),
            ("nas.home.arpa", Some("home.arpa")),
            ("_dns.resolver.arpa", Some("resolver.arpa")),
            ("use-application-dns.net", Some("use-application-dns.net")),
            ("wpad", Some("")),
            ("1.0.0.10.in-addr.arpa", Some("10.in-addr.arpa")),
            ("5.250.31.172.in-addr.arpa", Some("31.172.in-addr.arpa")),
            ("9.1.168.192.in-addr.arpa", Some("168.192.in-addr.arpa")),
            ("b._dns-sd._udp.0.1.168.192.in-addr.arpa", Some("168.192.in-addr.arpa")),
            ("1.0.64.100.in-addr.arpa", Some("64.100.in-addr.arpa")),
            ("1.0.0.127.in-addr.arpa", Some("127.in-addr.arpa")),
            ("8.8.8.8.in-addr.arpa", None),
            ("example.com", None),
            ("", None),
        ] {
            assert_eq!(apex(name), want, "{name}");
        }
        assert_eq!(apex(&rev6("fd12::1")), Some("d.f.ip6.arpa"));
        assert_eq!(apex(&rev6("fe80::1")), Some("8.e.f.ip6.arpa"));
        assert_eq!(apex(&rev6("2001:db8::1")), Some("8.b.d.0.1.0.0.2.ip6.arpa"));
        assert_eq!(apex(&rev6("::1")), Some(&rev6("::1")[..]));
        assert_eq!(apex(&rev6("2a00::1")), None);
    }

    #[test]
    fn localhost_is_loopback() {
        assert!(matches!(l("localhost", TYPE_A), Lookup::A(v) if v == [Ipv4Addr::LOCALHOST]));
        assert!(matches!(l("app.localhost", TYPE_AAAA), Lookup::Aaaa(v) if v == [Ipv6Addr::LOCALHOST]));
        assert!(matches!(l("localhost", TYPE_TXT), Lookup::NoData));
        assert!(fwd("notlocalhost.com", TYPE_A) && fwd("localhost.example.com", TYPE_A));
    }

    #[test]
    fn special_domains_do_not_exist() {
        for n in [
            "onion",
            "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion",
            "x.invalid",
            "invalid",
            "a.test",
            "printer.local",
            "local",
            "nas.home.arpa",
            "home.arpa",
            "use-application-dns.net",
            "x.resolver.arpa",
        ] {
            assert!(nx(n), "{n}");
        }
        // The TLD itself for any type, a validator's DS too.
        assert!(matches!(l("onion", TYPE_DS), Lookup::NxDomain));
        for n in ["www.example", "isp.example", "onion.com", "testing.com", "a.use-application-dns.net"] {
            assert!(fwd(n, TYPE_A), "{n}");
        }
        assert!(matches!(l("resolver.arpa", TYPE_SOA), Lookup::NoData));
        assert!(matches!(l("_dns.resolver.arpa", 64), Lookup::NoData));
        assert!(fwd("ipv4only.arpa", TYPE_A));
    }

    #[test]
    fn single_labels_only_for_addresses() {
        assert!(nx("wpad") && nx("printer") && matches!(l("router", TYPE_AAAA), Lookup::NxDomain));
        assert!(fwd("com", TYPE_DS) && fwd("com", TYPE_SOA) && fwd("", 48) && fwd("", TYPE_A));
        assert!(fwd("example.com", TYPE_A));
    }

    #[test]
    fn private_ipv4_reverse_names() {
        for n in [
            "1.0.0.10.in-addr.arpa",
            "5.250.31.172.in-addr.arpa",
            "9.1.168.192.in-addr.arpa",
            "1.0.64.100.in-addr.arpa",
            "1.1.254.169.in-addr.arpa",
            "7.113.0.203.in-addr.arpa",
            "255.255.255.255.in-addr.arpa",
            "2.0.0.127.in-addr.arpa",
            "b._dns-sd._udp.0.1.168.192.in-addr.arpa",
            "x.10.in-addr.arpa",
            "256.1.168.192.in-addr.arpa",
        ] {
            assert!(matches!(l(n, TYPE_PTR), Lookup::NxDomain), "{n}");
        }
        assert!(matches!(l("1.0.0.127.in-addr.arpa", TYPE_PTR), Lookup::Ptr(v) if v == ["localhost"]));
        assert!(matches!(l("1.0.0.127.in-addr.arpa", TYPE_A), Lookup::NoData));
        // Apexes and empty non-terminals.
        for n in ["10.in-addr.arpa", "168.192.in-addr.arpa", "16.172.in-addr.arpa", "64.100.in-addr.arpa", "0.in-addr.arpa"] {
            assert!(matches!(l(n, TYPE_SOA), Lookup::NoData), "{n}");
        }
        // Public, or wider than a private range.
        for n in [
            "8.8.8.8.in-addr.arpa",
            "1.0.32.172.in-addr.arpa",
            "1.0.128.100.in-addr.arpa",
            "172.in-addr.arpa",
            "100.in-addr.arpa",
            "192.in-addr.arpa",
            "in-addr.arpa",
            "foo.in-addr.arpa",
        ] {
            assert!(fwd(n, TYPE_PTR), "{n}");
        }
    }

    #[test]
    fn the_wan_subnet_is_forwarded() {
        let wan = [(Ipv4Addr::new(192, 168, 1, 156), 24)];
        let f = |n| matches!(lookup(n, TYPE_PTR, &wan), Lookup::NotLocal);
        assert!(f("1.1.168.192.in-addr.arpa") && f("1.168.192.in-addr.arpa") && f("168.192.in-addr.arpa"));
        assert!(!f("1.2.168.192.in-addr.arpa") && !f("1.0.0.10.in-addr.arpa"));
        // A prefix length past 32 is a /32 (no overflow).
        let host = [(Ipv4Addr::new(10, 0, 0, 1), 99)];
        assert!(matches!(lookup("1.0.0.10.in-addr.arpa", TYPE_PTR, &host), Lookup::NotLocal));
        assert!(matches!(lookup("2.0.0.10.in-addr.arpa", TYPE_PTR, &host), Lookup::NxDomain));
    }

    #[test]
    fn private_ipv6_reverse_names() {
        for ip in ["fd12:3456::1", "fc00::1", "fe80::1", "febf::1", "2001:db8::53", "::"] {
            assert!(matches!(l(&rev6(ip), TYPE_PTR), Lookup::NxDomain), "{ip}");
        }
        assert!(matches!(l(&rev6("::1"), TYPE_PTR), Lookup::Ptr(v) if v == ["localhost"]));
        for n in ["d.f.ip6.arpa", "c.f.ip6.arpa", "8.e.f.ip6.arpa", "8.b.d.0.1.0.0.2.ip6.arpa"] {
            assert!(matches!(l(n, TYPE_SOA), Lookup::NoData), "{n}");
        }
        assert!(matches!(l(&format!("_x.{}", rev6("fd00::1")), TYPE_PTR), Lookup::NxDomain));
        for n in [rev6("2a00:1450::1"), rev6("fec0::1"), String::from("f.ip6.arpa"), String::from("e.f.ip6.arpa"),
            String::from("ip6.arpa"), String::from("0.ip6.arpa"), String::from("xx.ip6.arpa")]
        {
            assert!(fwd(&n, TYPE_PTR), "{n}");
        }
    }
}
