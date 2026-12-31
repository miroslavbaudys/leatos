//! Local DNS names per network (docs/dns-views.md): which networks resolve
//! the names of which addresses ([`NameVisibility`]), and `[[dns.host]]`
//! resolved into a local domain + label or an override of a public name
//! ([`LocalHost`]).
//!
//! Network masks: bit `k` = `networks[k]` (config order; at most
//! [`crate::MAX_NETWORKS`]), and bit [`WG_VIEW`] = the WireGuard tunnel
//! (its peers ask and are named like a network in `wireguard.zone`,
//! owning `wireguard.address`'s subnet). Peers in another zone
//! (`[[wireguard.peer]] zone`) get a bit per zone after it
//! ([`Config::wg_views`]), owning their `allowed_ips`.

use crate::{Cidr, Config, DnsViews, Net, Rule, ZONE_WAN};
use alloc::string::String;
use alloc::vec::Vec;
use core::net::Ipv4Addr;

/// The tunnel's bit in network masks (after the networks').
pub const WG_VIEW: usize = crate::MAX_NETWORKS;
/// Its name in `[[dns.host]] networks` (a network of that name wins):
/// every tunnel bit.
pub const WG_VIEW_NAME: &str = "wireguard";
/// Further tunnel bits, one per zone peers are in besides
/// `wireguard.zone`: `WG_VIEW + 1 ..= 30` (bit 31 is the router's own
/// lookups, `proto_dns::zone::View::ROUTER`).
pub const WG_EXTRA_VIEWS: usize = 30 - WG_VIEW;
/// Viewer bits in all: the networks', then the tunnel's.
const VIEWERS: usize = WG_VIEW + 1 + WG_EXTRA_VIEWS;

/// Who resolves the names of an address: built by
/// [`Config::name_visibility`], asked per address
/// ([`NameVisibility::seen_by`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameVisibility {
    /// `dns.views = "firewall"`; else everyone sees everything.
    firewall: bool,
    /// Every network.
    all: u32,
    /// The networks' subnets (owner = config index), then the subnets
    /// routed through a router on a network (owner = that network),
    /// longest first: the first match owns an address.
    subnets: Vec<(Cidr, usize)>,
    /// Per owner (network index, or [`WG_VIEW`]): the networks that see
    /// its names through the zones (same zone, or `forward_to` its zone).
    by_zone: Vec<u32>,
    /// Accept rules: (networks they are from, networks they go to, `dst`).
    rules: Vec<(u32, u32, Option<Net>)>,
}

impl NameVisibility {
    /// Every network.
    pub fn all_networks(&self) -> u32 {
        self.all
    }

    /// The networks that resolve a name of `ip` (docs/dns-views.md §4):
    /// with `views = "firewall"`, those whose zone is the zone of `ip`'s
    /// network or may forward to it, or that an accept rule lets reach
    /// `ip`. An address outside every network is nobody's to hide: all.
    pub fn seen_by(&self, ip: Ipv4Addr) -> u32 {
        if !self.firewall {
            return self.all;
        }
        let Some(&(_, owner)) = self.subnets.iter().find(|(s, _)| s.contains(ip)) else {
            return self.all;
        };
        let bit = 1u32 << owner;
        self.rules
            .iter()
            .filter(|(_, to, dst)| to & bit != 0 && dst.is_none_or(|d| d.contains(ip)))
            .fold(self.by_zone[owner], |m, (from, _, _)| m | from)
    }
}

/// Where a `[[dns.host]]` name lives.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum HostName {
    /// `label` in the local domain `domain` (lowercase).
    Local { domain: String, label: String },
    /// An exact name outside the local domains (lowercase): an override
    /// of a public name.
    Override(String),
}

/// A `[[dns.host]]` entry, resolved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalHost {
    pub name: HostName,
    pub ip: Ipv4Addr,
    /// The networks listed (mask); `None` = as [`NameVisibility`] decides.
    pub networks: Option<u32>,
}

/// `name` relative to `dns.domain` without a dot; with one, in the longest
/// local domain it ends in, else an override. A name that is a local
/// domain itself gets an empty label.
pub(crate) fn split_name(name: &str, default: &str, domains: &[String]) -> HostName {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    if !name.contains('.') {
        return HostName::Local {
            domain: default.into(),
            label: name,
        };
    }
    let under = |d: &&String| name == **d || name.strip_suffix(d.as_str()).is_some_and(|r| r.ends_with('.'));
    match domains.iter().filter(under).max_by_key(|d| d.len()) {
        Some(d) => HostName::Local {
            domain: d.clone(),
            label: name[..name.len() - d.len()].trim_end_matches('.').into(),
        },
        None => HostName::Override(name),
    }
}

impl Config {
    /// The local domains: `dns.domain` first, then the networks' own
    /// (lowercase, each once).
    pub fn local_domains(&self) -> Vec<String> {
        let mut v: Vec<String> = Vec::new();
        let all = core::iter::once(self.dns.domain.as_str()).chain(self.networks.iter().map(|n| n.domain(&self.dns)));
        for d in all {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            if !v.contains(&d) {
                v.push(d);
            }
        }
        v
    }

    /// The networks named in `names` as a mask (unknown names: no bit);
    /// [`WG_VIEW_NAME`] is the tunnel (all its bits).
    pub(crate) fn network_mask(&self, names: &[String]) -> u32 {
        names.iter().filter_map(|n| self.view_mask(n)).fold(0, |m, k| m | k)
    }

    /// A name in `[[dns.host]] networks`: its bit ([`WG_VIEW`] for the
    /// tunnel; [`Config::view_mask`] has all of the tunnel's).
    pub fn view_index(&self, name: &str) -> Option<usize> {
        self.networks
            .iter()
            .position(|m| m.name == name)
            .or_else(|| (name == WG_VIEW_NAME && self.wireguard.is_some()).then_some(WG_VIEW))
    }

    /// A name in `[[dns.host]] networks` or `[[mdns.proxy]] to` as a mask:
    /// a network's bit, or every tunnel bit for [`WG_VIEW_NAME`].
    pub fn view_mask(&self, name: &str) -> Option<u32> {
        match self.view_index(name)? {
            WG_VIEW => Some(self.wg_view_mask()),
            k => Some(1 << k),
        }
    }

    /// The tunnel's views: (bit, zone), [`WG_VIEW`] for `wireguard.zone`,
    /// then one per further zone peers are in (first use first, at most
    /// [`WG_EXTRA_VIEWS`]). Empty without `[wireguard]`.
    pub fn wg_views(&self) -> Vec<(usize, &str)> {
        let Some(w) = &self.wireguard else { return Vec::new() };
        let mut v = alloc::vec![(WG_VIEW, w.zone.as_str())];
        for p in &w.peers {
            let z = p.zone_in(w);
            if !v.iter().any(|&(_, y)| y == z) && v.len() <= WG_EXTRA_VIEWS {
                v.push((WG_VIEW + v.len(), z));
            }
        }
        v
    }

    /// Some peer's zone reaches the web interface (also one past
    /// [`WG_EXTRA_VIEWS`]): it must listen on the tunnel.
    pub fn wg_reaches_mgmt(&self) -> bool {
        self.wireguard.as_ref().is_some_and(|w| {
            let zones = core::iter::once(w.zone.as_str()).chain(w.peers.iter().map(|p| p.zone_in(w)));
            zones.into_iter().any(|z| self.zone(z).is_some_and(|z| z.reaches_mgmt()))
        })
    }

    /// Every tunnel bit.
    pub fn wg_view_mask(&self) -> u32 {
        self.wg_views().iter().fold(0, |m, &(k, _)| m | 1 << k)
    }

    /// The view bit of a peer of `[wireguard]` (its zone's).
    pub fn wg_peer_view(&self, peer: &crate::WgPeer) -> usize {
        let Some(w) = &self.wireguard else { return WG_VIEW };
        let z = peer.zone_in(w);
        self.wg_views().iter().find(|&&(_, y)| y == z).map_or(WG_VIEW, |&(k, _)| k)
    }

    /// Who asks and owns names: (bit, zone) per network, then the
    /// tunnel's views.
    fn viewers(&self) -> Vec<(usize, &str)> {
        let mut v: Vec<(usize, &str)> = self.networks.iter().enumerate().map(|(k, n)| (k, n.zone.as_str())).collect();
        v.extend(self.wg_views());
        v
    }

    /// The subnets the viewers own: the peers' IPv4 `allowed_ips` (first:
    /// they lie inside the tunnel subnet or, a site's, apart from everything
    /// else), then each network's and the tunnel's.
    fn viewer_subnets(&self) -> Vec<(Cidr, usize)> {
        let mut v = Vec::new();
        if let Some(w) = &self.wireguard {
            for p in &w.peers {
                let k = self.wg_peer_view(p);
                v.extend(p.allowed_ips.iter().filter_map(|n| n.v4()).map(|n| (n.0, k)));
            }
            v.sort_by_key(|(c, _)| core::cmp::Reverse(c.prefix));
        }
        v.extend(self.networks.iter().enumerate().map(|(k, n)| (n.ipv4, k)));
        if let Some(w) = &self.wireguard {
            v.push((w.address, WG_VIEW));
        }
        v
    }

    /// The networks (and the tunnel's views) in zone `zone`, or all for
    /// `any`.
    fn zone_mask(&self, zone: &str) -> u32 {
        self.viewers()
            .iter()
            .filter(|(_, z)| zone == "any" || *z == zone)
            .fold(0, |m, (k, _)| m | 1 << k)
    }

    /// Who resolves which names (docs/dns-views.md §4).
    pub fn name_visibility(&self) -> NameVisibility {
        let all = self.zone_mask("any");
        let zone_sees = |viewer: &str, owner: &str| {
            viewer == owner || self.zone(viewer).is_some_and(|z| z.forward_to.iter().any(|t| t == owner))
        };
        let viewers = self.viewers();
        let mut by_zone = alloc::vec![0u32; VIEWERS];
        for &(o, owner_zone) in &viewers {
            by_zone[o] = viewers
                .iter()
                .filter(|(_, z)| zone_sees(z, owner_zone))
                .fold(0, |m, (k, _)| m | 1 << k);
        }
        let accepts = |r: &&Rule| r.enabled && r.action == crate::Action::Accept && r.to != "router" && r.from != ZONE_WAN;
        let rules = self
            .firewall
            .rules
            .iter()
            .filter(accepts)
            // IPv6-only rules open no path to IPv4 addresses.
            .filter(|r| r.dst_iid.is_none() && !r.src.is_some_and(|n| n.v6().is_some()) && !r.dst.is_some_and(|n| n.v6().is_some()))
            .map(|r| (self.zone_mask(&r.from), self.zone_mask(&r.to), r.dst.and_then(|n| n.v4())))
            .filter(|(from, to, _)| *from != 0 && *to != 0)
            .collect();
        let mut subnets = self.viewer_subnets();
        let mut routed: Vec<(Cidr, usize)> = self
            .routes
            .iter()
            .filter(|r| r.enabled)
            .filter_map(|r| match self.route_via(r) {
                crate::RouteVia::Network(n) => Some((r.v4()?.0, self.networks.iter().position(|m| m.name == n.name)?)),
                crate::RouteVia::Wan => None,
            })
            .collect();
        routed.sort_by_key(|(c, _)| core::cmp::Reverse(c.prefix));
        subnets.extend(routed);
        NameVisibility {
            firewall: self.dns.views == DnsViews::Firewall,
            all,
            subnets,
            by_zone,
            rules,
        }
    }

    /// `[[dns.host]]`, resolved (in order).
    /// `[[dns.blocklist]]`: (URL, network bits; `None` = every network and
    /// the WireGuard peers).
    pub fn blocklists(&self) -> Vec<(String, Option<u32>)> {
        self.dns
            .blocklists
            .iter()
            .map(|l| (l.url.clone(), (!l.networks.is_empty()).then(|| self.network_mask(&l.networks))))
            .collect()
    }

    pub fn local_hosts(&self) -> Vec<LocalHost> {
        let domains = self.local_domains();
        self.dns
            .hosts
            .iter()
            .map(|h| LocalHost {
                name: split_name(&h.name, &domains[0], &domains),
                ip: h.ip,
                networks: (!h.networks.is_empty()).then(|| self.network_mask(&h.networks)),
            })
            .collect()
    }
}
