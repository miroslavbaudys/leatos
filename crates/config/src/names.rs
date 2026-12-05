//! Local DNS names per network (docs/dns-views.md): which networks resolve
//! the names of which addresses ([`NameVisibility`]), and `[[dns.host]]`
//! resolved into a local domain + label or an override of a public name
//! ([`LocalHost`]).
//!
//! Network masks: bit `k` = `networks[k]` (config order; at most
//! [`crate::MAX_NETWORKS`]), and bit [`WG_VIEW`] = the WireGuard tunnel
//! (its peers ask and are named like a network in `wireguard.zone`,
//! owning `wireguard.address`'s subnet).

use crate::{Cidr, Config, DnsViews, Net, Rule, ZONE_WAN};
use alloc::string::String;
use alloc::vec::Vec;
use core::net::Ipv4Addr;

/// The tunnel's bit in network masks (after the networks').
pub const WG_VIEW: usize = crate::MAX_NETWORKS;
/// Its name in `[[dns.host]] networks` (a network of that name wins).
pub const WG_VIEW_NAME: &str = "wireguard";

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
    /// [`WG_VIEW_NAME`] is the tunnel.
    pub(crate) fn network_mask(&self, names: &[String]) -> u32 {
        names
            .iter()
            .filter_map(|n| self.view_index(n))
            .fold(0, |m, k| m | 1 << k)
    }

    /// A name in `[[dns.host]] networks`: its bit.
    pub fn view_index(&self, name: &str) -> Option<usize> {
        self.networks
            .iter()
            .position(|m| m.name == name)
            .or_else(|| (name == WG_VIEW_NAME && self.wireguard.is_some()).then_some(WG_VIEW))
    }

    /// Who asks and owns names: (bit, zone, subnet) per network, then the
    /// tunnel.
    fn viewers(&self) -> Vec<(usize, &str, Cidr)> {
        let mut v: Vec<(usize, &str, Cidr)> =
            self.networks.iter().enumerate().map(|(k, n)| (k, n.zone.as_str(), n.ipv4)).collect();
        if let Some(w) = &self.wireguard {
            v.push((WG_VIEW, w.zone.as_str(), w.address));
        }
        v
    }

    /// The networks (and the tunnel) in zone `zone`, or all for `any`.
    fn zone_mask(&self, zone: &str) -> u32 {
        self.viewers()
            .iter()
            .filter(|(_, z, _)| zone == "any" || *z == zone)
            .fold(0, |m, (k, _, _)| m | 1 << k)
    }

    /// Who resolves which names (docs/dns-views.md §4).
    pub fn name_visibility(&self) -> NameVisibility {
        let all = self.zone_mask("any");
        let zone_sees = |viewer: &str, owner: &str| {
            viewer == owner || self.zone(viewer).is_some_and(|z| z.forward_to.iter().any(|t| t == owner))
        };
        let viewers = self.viewers();
        let mut by_zone = alloc::vec![0u32; WG_VIEW + 1];
        for &(o, owner_zone, _) in &viewers {
            by_zone[o] = viewers
                .iter()
                .filter(|(_, z, _)| zone_sees(z, owner_zone))
                .fold(0, |m, (k, _, _)| m | 1 << k);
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
        let mut subnets: Vec<(Cidr, usize)> = viewers.iter().map(|&(k, _, c)| (c, k)).collect();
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
