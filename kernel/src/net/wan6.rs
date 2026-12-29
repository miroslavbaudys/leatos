//! The WAN's IPv6 (docs/ipv6.md step 3), in the services task: the
//! default router from the ISP's Router Advertisements, the networks'
//! prefix by DHCPv6 prefix delegation (`proto_dhcp::v6::pd`).
//!
//! - RAs: `net::device` collects those the WAN received
//!   (`RxTap::take_ras`); `v6::router::Discovery` names the default route
//!   (a router's link-local address, while its lifetime lasts), the link's
//!   MTU, and when to send a Router Solicitation: until a router answers,
//!   ever more rarely, and again when the cable was unplugged.
//! - DHCPv6: a UDP socket on the WAN's :546, messages to ff02::1:2:547
//!   from the WAN's link-local address (`net::local::source` picks it for
//!   the link-scope destination).
//! - The result is [`State`], read by `config::wan6` and
//!   `config::gua_router` (the datapath's default route, the networks'
//!   global /64s, the RAs' router lifetime, status). [`Wan6::step`] says
//!   when it changed; the services task then applies the networks again.
//!
//! On PPPoE (step 4) it runs while IPv6CP is up ([`set_ppp_link`], from
//! `net::pppoe`): from IPv6CP's link-local address, solicitations without
//! a link-layer option; frames go through the session like IPv4. A prefix
//! outlives the session: the next one confirms it ([`Wan6::session`]), so
//! a short drop costs the hosts neither addresses nor connections. Not with
//! the development boot arguments `wan6_*` / `lan6_prefix` (they win), not
//! with `ipv6.dhcpv6_pd = false`.

use crate::net::shared::Shared;
use crate::net::svc::HostIf;
use crate::println;
use alloc::vec::Vec;
use core::net::Ipv6Addr;
use proto_dhcp::v6::pd::{self, Client, Event, PdConfig};
use proto_dhcp::v6::router::Discovery;

/// What the WAN has learned (none: not running).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// The ISP router (link-local) while its RA's lifetime lasts.
    pub gateway: Option<Ipv6Addr>,
    /// The link's IPv6 MTU, if its RA names one.
    pub mtu: Option<u16>,
    /// The delegated prefix.
    pub prefix: Option<(Ipv6Addr, u8)>,
    pub preferred_secs: u32,
    pub valid_secs: u32,
    /// The same as times (ms, `now_ms`), for the networks' RAs.
    pub preferred_until: u64,
    pub valid_until: u64,
    /// The ISP's DNS servers from the delegation's reply.
    pub dns: Vec<Ipv6Addr>,
    /// The default router came from an RA (else, on PPPoE, the IPv6CP
    /// peer).
    pub from_ra: bool,
    /// The DHCPv6 client's state (status).
    pub pd_state: &'static str,
}

static STATE: spin::Mutex<Option<State>> = spin::Mutex::new(None);

/// The last delegated prefix (this boot, or from the store's lease
/// record): asked for again, kept across restarts.
static LAST: spin::Mutex<Option<(Ipv6Addr, u8)>> = spin::Mutex::new(None);

/// The prefix the networks had before this boot, until the first delegation
/// ([`take_before_boot`]).
static BEFORE_BOOT: spin::Mutex<Option<(Ipv6Addr, u8)>> = spin::Mutex::new(None);

/// The prefix from the store at boot (`svc::LeaseStore`).
pub fn set_last(p: Option<(Ipv6Addr, u8)>) {
    *LAST.lock() = p;
    *BEFORE_BOOT.lock() = p;
}

/// Once, when this boot's first prefix is there: the one from before it, if
/// it is another (hosts that saw no restart still use it).
pub fn take_before_boot(now: (Ipv6Addr, u8)) -> Option<(Ipv6Addr, u8)> {
    BEFORE_BOOT.lock().take().filter(|&old| old != now)
}

/// The delegated prefix and until when it is preferred and valid (ms).
pub fn lifetimes() -> Option<((Ipv6Addr, u8), u64, u64)> {
    let s = STATE.lock();
    let s = s.as_ref()?;
    Some((s.prefix?, s.preferred_until, s.valid_until))
}

/// The last delegated prefix, for the store.
pub fn last() -> Option<(Ipv6Addr, u8)> {
    *LAST.lock()
}

/// PPPoE: IPv6CP's link-local addresses (ours, the peer's) while IPv6 is
/// up on the session.
static PPP_LINK: spin::Mutex<Option<(Ipv6Addr, Option<Ipv6Addr>)>> = spin::Mutex::new(None);

/// IPv6CP up (`Some`) or down, from `net::pppoe`.
pub fn set_ppp_link(l: Option<(Ipv6Addr, Option<Ipv6Addr>)>) {
    *PPP_LINK.lock() = l;
}

/// IPv6 on the PPPoE session: (our link-local address, the peer's).
pub fn ppp_link() -> Option<(Ipv6Addr, Option<Ipv6Addr>)> {
    *PPP_LINK.lock()
}

/// The WAN's link-local address: IPv6CP's on PPPoE, else the MAC's.
pub fn wan_link_local(sh: &Shared) -> Option<Ipv6Addr> {
    if sh.ports[0].is_pppoe() { ppp_link().map(|l| l.0) } else { Some(fwd::wire::link_local(sh.ports[0].mac)) }
}

/// The ISP's IPv6 DNS servers (none while prefix delegation is not bound).
pub fn dns() -> Vec<Ipv6Addr> {
    state().map(|s| s.dns).unwrap_or_default()
}

/// The WAN's learned IPv6, if prefix delegation runs.
pub fn state() -> Option<State> {
    STATE.lock().clone()
}

pub struct Wan6 {
    /// On UDP :546 of the WAN (`net::local`).
    pd: Client,
    routers: Discovery,
    mac: [u8; 6],
    /// Our link-local address (the RS source); none while the PPPoE
    /// session is down.
    ll: Option<Ipv6Addr>,
    /// Ethernet: solicitations carry the source link-layer option.
    lla: bool,
    /// The port's link when last seen (NICs that report it).
    cable: Option<bool>,
    /// An answer from a port that is not a DHCPv6 server's was logged.
    told_port: bool,
    shown: State,
}

impl Wan6 {
    /// Prefix delegation on the WAN, if it should run (IPv6 on, PD on, no
    /// development override; on PPPoE once IPv6CP is up).
    pub fn new(sh: &Shared, wan: &mut HostIf, now: u64) -> Option<Self> {
        // An RA from before: maybe another network's, and its age is unknown.
        wan.tap.take_ras();
        let ll = wan_link_local(sh);
        let Some(ll) = ll.filter(|_| crate::config::pd_wanted()) else {
            *STATE.lock() = None;
            return None;
        };
        let lla = !sh.ports[0].is_pppoe();
        let mac = sh.ports[0].mac;
        crate::net::local::bind(crate::net::datapath::WAN, pd::CLIENT_PORT);
        crate::net::shared::CLIENT_PORTS.take_dhcp6_other();
        let hint = crate::config::get_ipv6().prefix_hint;
        let pd = Client::new(PdConfig { mac, iaid: 1, hint_len: hint, last: last().filter(|_| crate::config::pd_keep()) }, now, crate::timer::ticks());
        println!("  wan6            : DHCPv6 prefix delegation (asking for {}), router solicitations", asked(&pd));
        let shown = State { pd_state: pd.state().name(), ..State::default() };
        *STATE.lock() = Some(shown.clone());
        let routers = Discovery::new(now, crate::timer::ticks());
        Some(Wan6 { pd, routers, mac, ll: Some(ll), lla, cable: cable(sh), told_port: false, shown })
    }

    /// Stop (the WAN changes mode): its port goes, nothing is learned.
    pub fn stop(self) {
        crate::net::local::unbind(crate::net::datapath::WAN, pd::CLIENT_PORT);
        *STATE.lock() = None;
    }

    /// PPPoE: IPv6CP came or went ([`ppp_link`]). The prefix stays while
    /// the session is down; on the new one the ISP must confirm it.
    pub fn session(&mut self, wan: &mut HostIf, now: u64) {
        wan.tap.take_ras();
        self.ll = ppp_link().map(|l| l.0);
        self.routers = Discovery::new(now, crate::timer::ticks());
        self.told_port = false;
        let held = self.pd.delegation().map(|d| (d.prefix, d.len));
        if self.ll.is_none() {
            self.pd.link_down();
            if let Some((p, l)) = held {
                println!("  wan6            : session down, {p}/{l} kept");
            }
            return;
        }
        self.pd.link_up(now, true);
        match held {
            Some((p, l)) => println!("  wan6            : session up, asking whether {p}/{l} is still ours"),
            None => println!("  wan6            : session up, asking for {}", asked(&self.pd)),
        }
    }

    /// `ipv6.prefix_hint` changed: the prefix goes back, another one of
    /// that length is asked for.
    pub fn set_hint(&mut self, now: u64) {
        *LAST.lock() = None;
        self.pd.set_hint_len(crate::config::get_ipv6().prefix_hint, now);
        println!("  wan6            : asking for {}", asked(&self.pd));
    }

    /// RAs, solicitations, DHCPv6. True when [`state`] changed in a way
    /// the networks must follow (router or prefix).
    pub fn step(&mut self, wan: &mut HostIf, sh: &Shared, now: u64) -> bool {
        // The cable is back (Ethernet; a PPPoE session notices itself).
        let link = cable(sh);
        if self.lla && link == Some(true) && self.cable == Some(false) {
            println!("  wan6            : link back, asking the ISP again");
            self.pd.link_up(now, false);
            self.routers.link_up(now);
        }
        self.cable = link.or(self.cable);
        // The ISP's RAs.
        for r in wan.tap.take_ras() {
            self.routers.heard(now, &r);
        }
        if self.routers.poll(now)
            && let Some(ll) = self.ll
        {
            let mut rs = [0u8; fwd::wire::RS_LEN];
            let n = fwd::wire::build_rs(&mut rs, self.mac, ll, self.lla);
            crate::net::services::send_frame(sh, 0, &rs[..n]);
        }
        // DHCPv6, from the link-local address to All_DHCP_Relay_Agents_and_Servers.
        use crate::net::local;
        while let Some(d) = local::recv(crate::net::datapath::WAN, pd::CLIENT_PORT) {
            if !matches!(d.ends, local::Ends::V6(_)) {
                continue;
            }
            if d.ends.sport() == pd::SERVER_PORT {
                self.pd.handle(now, &d.payload);
            } else {
                self.other_port(d.ends.sport());
            }
        }
        if let Some(p) = crate::net::shared::CLIENT_PORTS.take_dhcp6_other() {
            self.other_port(p);
        }
        while let Some(m) = self.pd.poll(now) {
            let Some(ll) = self.ll else { break };
            let e = local::Ends::V6(fwd::udp::Ends6 { src: ll, dst: pd::SERVERS, sport: pd::CLIENT_PORT, dport: pd::SERVER_PORT });
            local::send(sh, crate::net::datapath::WAN, &e, fwd::udp::TTL, &m);
        }
        while let Some(e) = self.pd.poll_event() {
            match e {
                // Renewals of the same prefix are quiet.
                Event::Bound(d) if self.shown.prefix == Some((d.prefix, d.len)) => {}
                Event::Bound(d) => println!(
                    "  wan6            : delegated {}/{} (preferred {} s, valid {} s){}",
                    d.prefix,
                    d.len,
                    d.preferred_secs,
                    d.valid_secs,
                    if d.dns.is_empty() { alloc::string::String::new() } else { alloc::format!(", dns {:?}", d.dns) }
                ),
                Event::Lost => println!("  wan6            : prefix lost"),
            }
        }
        let d = self.pd.delegation();
        if let Some(d) = d {
            *LAST.lock() = Some((d.prefix, d.len));
        }
        let (preferred_until, valid_until) = self.pd.lifetimes().unwrap_or_default();
        let now_state = State {
            // PPPoE: the RA's router, else the IPv6CP peer (point to point:
            // the session is the route).
            gateway: self.routers.router().or_else(|| if self.lla { None } else { ppp_gateway() }),
            mtu: self.routers.mtu(),
            prefix: d.map(|d| (d.prefix, d.len)),
            preferred_secs: d.map_or(0, |d| d.preferred_secs),
            valid_secs: d.map_or(0, |d| d.valid_secs),
            preferred_until,
            valid_until,
            dns: d.map(|d| d.dns.clone()).unwrap_or_default(),
            from_ra: self.routers.router().is_some(),
            pd_state: self.pd.state().name(),
        };
        let route = (now_state.gateway, now_state.mtu) != (self.shown.gateway, self.shown.mtu);
        let changed = route || now_state.prefix != self.shown.prefix || now_state.dns != self.shown.dns;
        if route {
            match now_state.gateway {
                Some(g) if let Some(m) = now_state.mtu => println!("  wan6            : default router {g}, mtu {m}"),
                Some(g) => println!("  wan6            : default router {g}"),
                None => println!("  wan6            : no default router"),
            }
        }
        if now_state != self.shown {
            self.shown = now_state.clone();
            *STATE.lock() = Some(now_state);
        }
        changed
    }

    /// When [`Self::step`] must run again (ms).
    pub fn next_deadline(&self) -> u64 {
        let ra = if self.ll.is_some() { self.routers.next_deadline() } else { u64::MAX };
        self.pd.next_deadline().min(ra)
    }

    /// A DHCPv6 answer the client may not hear (the firewall takes only
    /// port 547's): said once, or nothing would tell why no prefix comes.
    fn other_port(&mut self, sport: u16) {
        if self.pd.delegation().is_none() && !core::mem::replace(&mut self.told_port, true) {
            println!("  wan6            : an answer to our DHCPv6 port came from port {sport}, not {}: ignored", pd::SERVER_PORT);
        }
    }
}

/// What the client asks for, for the log.
fn asked(pd: &Client) -> alloc::string::String {
    match pd.asks_for() {
        (p, l) if p.is_unspecified() => alloc::format!("a /{l}"),
        (p, l) => alloc::format!("{p}/{l} again"),
    }
}

/// The WAN port's link, if its NIC reports it.
fn cable(sh: &Shared) -> Option<bool> {
    sh.ports[0].snap.lock().link.map(|l| l.0)
}

/// PPPoE: the default router while IPv6CP is up when no RA names one:
/// the peer's link-local address (`fe80::1` if it sent no identifier; the
/// datapath sends to the access concentrator either way).
pub fn ppp_gateway() -> Option<Ipv6Addr> {
    ppp_link().map(|(_, peer)| peer.unwrap_or(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)))
}

/// The `/api/status` `wan_ipv6` object for prefix delegation.
pub fn status_json() -> Option<Vec<u8>> {
    let s = state()?;
    let q = |v: Option<alloc::string::String>| v.map_or_else(|| alloc::string::String::from("null"), |s| alloc::format!("\"{s}\""));
    Some(
        alloc::format!(
            "{{\"source\":\"dhcpv6-pd\",\"state\":\"{}\",\"gateway\":{},\"router_from\":{},\"prefix\":{},\"preferred\":{},\"valid\":{},\"addr\":{},\"dns\":[{}]}}",
            s.pd_state,
            q(s.gateway.map(|g| alloc::format!("{g}"))),
            match (s.gateway, s.from_ra) {
                (None, _) => "null",
                (Some(_), true) => "\"ra\"",
                (Some(_), false) => "\"ipv6cp\"",
            },
            q(s.prefix.map(|(p, l)| alloc::format!("{p}/{l}"))),
            s.preferred_secs,
            s.valid_secs,
            q(s.prefix.and_then(|(p, l)| crate::config::wan_address6(p, l)).map(|a| alloc::format!("{a}"))),
            s.dns.iter().map(|d| alloc::format!("\"{d}\"")).collect::<Vec<_>>().join(",")
        )
        .into_bytes(),
    )
}
