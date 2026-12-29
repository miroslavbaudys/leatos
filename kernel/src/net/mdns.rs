//! mDNS across networks (docs/mdns.md): glue between the router's own UDP
//! (`net::local`) and `proto_mdns::Reflector`.
//!
//! On each network a `[[mdns.reflect]]` entry involves, the router joins
//! 224.0.0.251 on that link (`net::groups` sends the IGMP / MLD reports,
//! docs/local-stack.md step 4) and listens on UDP 5353. A join waits until
//! the datapath has put the network's link into effect (active, with the
//! network's VLAN ID): after
//! a live change the services task runs ahead of the datapath, and a
//! report queued earlier would carry the link's old tag (none, for a
//! network just added) and never reach the network. A network whose VLAN
//! changed leaves (on the old tag) and joins again (on the new one). Each
//! datagram goes to the reflector with the
//! network's index (`config::networks` order); its copies are sent to
//! `224.0.0.251:5353` on their networks, from the router's address there,
//! with TTL 255 (RFC 6762 §11). With IPv6 on, the same over ff02::fb
//! (docs/ipv6.md step 5b): joined beside 224.0.0.251 (`net::groups` sends
//! the MLD report), each copy sent in the family its message came in on, from
//! the router's link-local address. Everything happens in the services
//! task; the datapath only passes 5353 up when the zone allows `mdns`.
//!
//! The discovery proxy (`[[mdns.proxy]]`, docs/mdns.md §9) listens the
//! same way on its source networks: what it hears fills its cache, its
//! questions go out like the reflector's copies (IPv4, from the router's
//! address there), and the services task hands it DNS queries
//! ([`Mdns::dns_query`]) before the resolver, with what the resolver's
//! zone knows: a DHCP client's or a reserved name is never the proxy's.

use crate::config;
use crate::net::svc::HostIf;
use crate::{println, timer};
use alloc::string::String;
use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};
use proto_mdns::{GROUP_V4, GROUP_V6, Known, PORT, Proxy, ProxyAction, ProxyStats, Reflector, Stats};
use crate::net::local::{self, Ends};
use crate::net::shared::Shared;

/// RFC 6762 §11: TTL / hop limit 255.
const HOP_LIMIT: u8 = 255;
/// Datagrams taken from one network's port per step: under a flood the
/// services task still gets to everything else.
const MAX_PER_STEP: usize = 64;

/// A network's port 5353: on which link (`net::local`, bounded queue: a
/// storm is dropped and counted in `local.udp_dropped`), and the router's
/// IPv4 address there (the source of its copies).
#[derive(Clone, Copy)]
struct Sock {
    host: usize,
    v4: core::net::Ipv4Addr,
}

/// A group membership on a host interface, for a network with this VID.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Member {
    host: usize,
    vid: u16,
    /// ff02::fb too (IPv6 on, the network has its /64).
    v6: bool,
}

/// A DNS answer for a client, who asked `from` as `view`.
pub struct DnsReply {
    pub to: SocketAddr,
    pub data: Vec<u8>,
    pub tcp: bool,
    pub from: Option<IpAddr>,
    pub view: u32,
}

pub struct Mdns {
    refl: Reflector,
    /// The discovery proxy (`[[mdns.proxy]]`).
    proxy: Proxy,
    /// Joined on these interfaces.
    joined: Vec<Member>,
    /// To join once the datapath shows the link with this VID.
    pending: Vec<Member>,
    /// A join happened in the last step.
    just_joined: bool,
    /// The last step left datagrams waiting ([`MAX_PER_STEP`]).
    more: bool,
    /// Bumped when `joined` changes (`net::groups` follows).
    generation: u64,
    /// Per network (`config::networks` index): its socket, while it takes
    /// part.
    socks: Vec<Option<Sock>>,
    /// Network names the counters belong to (index = `NetId`).
    names: Vec<String>,
}

fn now_ms() -> u64 {
    timer::uptime().as_millis() as u64
}

/// The reflector's networks: IPv4 subnet, and with IPv6 the router's
/// link-local (from the link's MAC), unique local and global addresses.
fn reflector_config(nets: &[config::Lan], hosts: &[HostIf], links: &[usize]) -> proto_mdns::Config {
    proto_mdns::Config {
        nets: nets
            .iter()
            .enumerate()
            .map(|(k, n)| {
                let mut net = proto_mdns::Net::v4(n.addr, n.prefix);
                if config::ipv6() && n.ula.is_some() {
                    let ll = links.get(k).and_then(|&l| hosts.get(l)).map(|h| fwd::wire::link_local(h.mac));
                    net.addrs6 = [ll, n.ula, n.gua];
                }
                Some(net)
            })
            .collect(),
        rules: config::mdns_rules(),
    }
}

/// The proxy's networks (as the reflector's), rules and browse names.
fn proxy_config(refl: &proto_mdns::Config) -> proto_mdns::ProxyConfig {
    proto_mdns::ProxyConfig {
        nets: refl.nets.clone(),
        rules: config::mdns_proxy_rules(),
        browse: config::mdns_browse_parents(),
    }
}

impl Mdns {
    /// Network `k` of `config::networks` is on `hosts[links[k]]`.
    pub fn new(hosts: &mut [HostIf], links: &[usize]) -> Self {
        let mut m = Self {
            refl: Reflector::new(proto_mdns::Config::default()),
            proxy: Proxy::new(proto_mdns::ProxyConfig::default()),
            joined: Vec::new(),
            pending: Vec::new(),
            just_joined: false,
            more: false,
            generation: 0,
            socks: Vec::new(),
            names: Vec::new(),
        };
        m.reconfigure(hosts, links);
        m
    }

    /// Apply the current config: sockets and group memberships follow the
    /// rules. Counters stay while the network names stay the same, and so
    /// does what was heard, as far as the rules and subnets still allow it.
    pub fn reconfigure(&mut self, hosts: &mut [HostIf], links: &[usize]) {
        let nets = config::networks();
        let names: Vec<String> = nets.iter().map(|n| n.name.clone()).collect();
        let rc = reflector_config(&nets, hosts, links);
        let pc = proxy_config(&rc);
        if names == self.names {
            self.refl.reconfigure(rc);
            self.proxy.reconfigure(pc);
        } else {
            self.refl = Reflector::new(rc);
            self.proxy = Proxy::new(pc);
        }
        // Memberships: keep those unchanged, leave the others now (sent on
        // the tag still in effect), join new or retagged ones later
        // ([`Self::step`]).
        let want: Vec<Member> = links
            .iter()
            .enumerate()
            .take(nets.len())
            .filter(|&(k, &link)| (self.refl.takes_part(k) || self.proxy.takes_part(k)) && link < hosts.len())
            .map(|(k, &link)| Member { host: link, vid: nets[k].vid, v6: config::ipv6() && nets[k].ula.is_some() })
            .collect();
        for m in core::mem::take(&mut self.joined) {
            if want.contains(&m) {
                self.joined.push(m);
            } else {
                self.generation += 1; // left: `net::groups` sends the leave
            }
        }
        self.pending = want.iter().copied().filter(|m| !self.joined.contains(m)).collect();
        // Ports: free everything, then bind what the rules need (a change
        // drops at most the datagrams queued at that moment).
        for s in self.socks.drain(..).flatten() {
            local::unbind(s.host as fwd::IfIndex, PORT);
        }
        for (k, &link) in links.iter().enumerate().take(nets.len()) {
            if !want.iter().any(|m| m.host == link) {
                self.socks.push(None);
                continue;
            }
            local::bind(link as fwd::IfIndex, PORT);
            self.socks.push(Some(Sock { host: link, v4: nets[k].addr }));
        }
        self.names = names;
        let on: Vec<&str> = (0..self.socks.len())
            .filter(|&k| self.socks[k].is_some())
            .map(|k| self.names[k].as_str())
            .collect();
        if !on.is_empty() {
            println!("  mdns            : listening on {}", on.join(", "));
        }
    }

    /// Join where the datapath has caught up, then reflect what arrived
    /// since the last call and feed it to the proxy. Returns the proxy's
    /// DNS answers that are due (the caller sends them). `known`: the names
    /// the resolver's zone has.
    pub fn step(&mut self, sh: &Shared, known: Known) -> Vec<DnsReply> {
        let links = &sh.links;
        self.just_joined = false;
        let mut i = 0;
        while i < self.pending.len() {
            let m = self.pending[i];
            let ready = links.get(m.host).is_some_and(|l| l.is_active() && l.vid() == m.vid);
            if !ready {
                i += 1;
                continue;
            }
            self.pending.swap_remove(i);
            self.joined.push(m);
            self.just_joined = true;
            self.generation += 1;
        }
        self.more = false;
        for k in 0..self.socks.len() {
            let Some(s) = self.socks[k] else { continue };
            for n in 0.. {
                if n == MAX_PER_STEP {
                    self.more = true;
                    break;
                }
                let Some(d) = local::recv(s.host as fwd::IfIndex, PORT) else { break };
                let src = match d.ends {
                    Ends::V4(e) => SocketAddr::new(IpAddr::V4(e.src), e.sport),
                    Ends::V6(e) => SocketAddr::new(IpAddr::V6(e.src), e.sport),
                };
                let now = now_ms();
                self.proxy.observe(now, k, src, &d.payload);
                for out in self.refl.handle(now, k, src, &d.payload) {
                    self.send(sh, out.net, out.v6, &out.msg);
                }
            }
        }
        let actions = self.proxy.poll_with(now_ms(), known);
        self.run(sh, actions)
    }

    /// Send `msg` to the mDNS group on network `net`, from the router's
    /// address there (IPv6: link-local, the source for a link-scoped
    /// group). No buffer drops it (bounded, like any other router-local
    /// UDP).
    fn send(&self, sh: &Shared, net: usize, v6: bool, msg: &[u8]) {
        let Some(Some(t)) = self.socks.get(net).copied() else {
            return;
        };
        let link = t.host as fwd::IfIndex;
        let e = if v6 {
            let Some(IpAddr::V6(src)) = local::source(link, IpAddr::V6(GROUP_V6)) else { return };
            Ends::V6(fwd::udp::Ends6 { src, dst: GROUP_V6, sport: PORT, dport: PORT })
        } else {
            Ends::V4(fwd::udp::Ends { src: t.v4, dst: GROUP_V4, sport: PORT, dport: PORT })
        };
        local::send(sh, link, &e, HOP_LIMIT, msg);
    }

    /// The proxy's questions go out; its answers come back to the caller.
    fn run(&self, sh: &Shared, actions: Vec<ProxyAction>) -> Vec<DnsReply> {
        let mut replies = Vec::new();
        for a in actions {
            match a {
                ProxyAction::Query { net, msg } => self.send(sh, net, false, &msg),
                ProxyAction::Reply { to, tcp, data, from, view } => replies.push(DnsReply { to, data, tcp, from, view }),
            }
        }
        replies
    }

    /// A DNS query from `client` to `asked` as `view` (a `proto_dns` view
    /// bit): `None` if it is not the proxy's (the resolver answers it),
    /// else the answers to send now (none while it waits for mDNS).
    /// `known` as in [`Self::step`].
    #[allow(clippy::too_many_arguments)]
    pub fn dns_query(&mut self, sh: &Shared, client: SocketAddr, tcp: bool, asked: Option<IpAddr>, view: u32, known: Known, query: &[u8]) -> Option<Vec<DnsReply>> {
        let actions = self.proxy.dns_query_asked(now_ms(), client, tcp, asked, view, known, query)?;
        Some(self.run(sh, actions))
    }

    /// When the proxy must be polled ([`Self::step`]), in uptime ms.
    pub fn next_deadline_ms(&self) -> Option<u64> {
        self.proxy.next_deadline()
    }

    /// The proxy's counters, if any `[[mdns.proxy]]` entry is on.
    pub fn proxy_status(&self) -> Option<ProxyStats> {
        (0..self.socks.len()).any(|k| self.proxy.takes_part(k)).then(|| self.proxy.stats())
    }

    /// The services task should run again soon: a join waits for the
    /// datapath (which does not wake it), a report waits for the poll, or
    /// datagrams wait.
    pub fn wants_soon(&self) -> bool {
        !self.pending.is_empty() || self.just_joined || self.more
    }

    /// Bumped whenever [`Self::members`] changes.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The memberships in effect: (link, IPv6 too).
    pub fn members(&self) -> Vec<(usize, bool)> {
        self.joined.iter().map(|m| (m.host, m.v6)).collect()
    }

    /// Counters of the networks taking part (status page, CLI).
    pub fn status(&self) -> Vec<(&str, Stats)> {
        (0..self.socks.len())
            .filter(|&k| self.socks[k].is_some())
            .map(|k| (self.names[k].as_str(), self.refl.stats(k)))
            .collect()
    }
}
