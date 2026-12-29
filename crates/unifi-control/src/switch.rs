//! A switch's configuration from its ports' VLANs.
//!
//! One for all switches: ports and PoE come from the switch's own report. A
//! device replaces everything with what it is sent, so a model that was not
//! tried ([`Support`]) starts with the defaults.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use unifi_proto::report::Host;
use unifi_proto::{Mac, Report};
use unifi_proto::cfg::{Cfg, MAX_CFG};

/// The untagged network, also the switch's own without a management VLAN.
pub const DEFAULT_VLAN: u16 = 1;
/// Most VLANs.
pub const MAX_VLANS: usize = 64;

/// The fixed part, the same for all switches ([`Support`]).
const BASE: &str = include_str!("../profiles/switch.cfg");

/// Switches tried with what is made here: model, and how the firmware's
/// version starts.
const TESTED: &[(&str, &str)] = &[("USC8", "7.6.11."), ("USL8LPB", "7.6.11."), ("USF5P", "7.6.11.")];

/// Same family by name, but not switches of this kind: the Flex Mini has
/// a firmware of its own, the others are power units.
const OTHERS: &[&str] = &["USMINI", "USPRPS", "USPPDU"];

/// Switches without a spanning tree: they are sent nothing about it. By
/// model, not by what a report leaves out (`stp_priority`): that could change
/// from one report to the next, and each change would be sent.
const NO_STP: &[&str] = &["USF5P"];

/// Its spanning tree (RSTP): of cables that form a loop it leaves one unused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stp {
    pub on: bool,
    /// The switch with the lowest is the root, the one all ways lead to; a
    /// multiple of [`Stp::STEP`]. Of equal ones the lower MAC address wins.
    pub priority: u16,
}

impl Stp {
    pub const STEP: u16 = 4096;
}

impl Default for Stp {
    fn default() -> Stp {
        Stp { on: true, priority: 32768 }
    }
}

/// How well a model is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Support {
    Tested,
    /// Takes the same configuration as far as is known. Only when the user
    /// says so, and its first one is the defaults ([`crate::Control::first`]).
    Untested,
}

/// `None`: no switch, or one that is only watched. By its model code
/// (`US...`), so also for one that only announces itself.
pub fn support(model: &str, version: &str) -> Option<Support> {
    if TESTED.iter().any(|(m, v)| *m == model && version.starts_with(v)) {
        return Some(Support::Tested);
    }
    let family = model.starts_with("US") && !OTHERS.iter().any(|o| model.starts_with(o));
    (family && version.starts_with("7.")).then_some(Support::Untested)
}

/// A switch that can be configured: its ports as it reports them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Switch {
    pub support: Support,
    /// It has a spanning tree ([`NO_STP`]).
    stp: Option<Stp>,
    /// Number, and whether it can feed a device; sorted.
    ports: Vec<(u8, bool)>,
}

/// It has a spanning tree.
pub fn has_stp(model: &str) -> bool {
    !NO_STP.contains(&model)
}

/// `None`: watch it, never configure it.
pub fn switch(r: &Report) -> Option<Switch> {
    let support = support(&r.model, &r.version)?;
    let mut ports: Vec<_> = r.ports.iter().map(|p| (p.idx, p.poe)).collect();
    ports.sort_unstable();
    let twice = ports.windows(2).any(|w| w[0].0 == w[1].0);
    (ports.first().is_some_and(|p| p.0 != 0) && !twice).then_some(Switch { support, stp: has_stp(&r.model).then(Stp::default), ports })
}

/// Which tagged VLANs a port carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tagged {
    /// All but its untagged one.
    All,
    These(BTreeSet<u16>),
}

/// A port that is not left as it comes ([`DEFAULT_VLAN`] untagged, the
/// others tagged).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Port {
    /// From 1.
    pub idx: u8,
    /// Empty: `Port N`.
    pub name: String,
    /// Off: no link.
    pub enabled: bool,
    pub untagged: u16,
    pub tagged: Tagged,
    /// Feeds a device that asks for power, if the port can.
    pub poe: bool,
}

/// The device's SSH login. The factory's (`ubnt` / `ubnt`) is not kept.
/// Never without one: a USC-8 sent no users and `sshd.status=disabled`
/// confirms the configuration and applies nothing of it.
#[derive(Clone, Copy)]
pub struct Login<'a> {
    pub name: &'a str,
    /// As in `/etc/shadow`: `$6$...` (`openssl passwd -6`).
    pub password_hash: &'a str,
}

impl Login<'_> {
    pub(crate) fn ok(&self) -> bool {
        let name_ok = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
        (1..=32).contains(&self.name.len())
            && self.name.bytes().all(name_ok)
            && self.password_hash.starts_with("$6$")
            && !self.password_hash.chars().any(char::is_control)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwitchError {
    /// The name is not 1-32 small letters and digits, or the password is
    /// not a SHA-512 hash.
    Login,
    /// Not on this switch, or given twice.
    Port(u8),
    /// Outside 2-4094, given twice, too many, or not in the list.
    Vlan(u16),
    /// The port the switch reaches the router through must stay as it is.
    Uplink(u8),
    /// A name with a control character.
    Name(u8),
    /// No PoE to switch off there.
    Poe(u8),
    /// Its priority is no multiple of 4096.
    Stp,
    /// Longer than a device is sent ([`MAX_CFG`]).
    Size,
}

impl Switch {
    /// Number, and whether it can feed a device; sorted.
    pub fn ports(&self) -> &[(u8, bool)] {
        &self.ports
    }

    /// With this spanning tree, if it has one.
    pub fn with_stp(mut self, stp: Stp) -> Switch {
        self.stp = self.stp.map(|_| stp);
        self
    }

    /// The whole configuration. `vlans`: all but [`DEFAULT_VLAN`].
    /// `uplinks`: the ports towards the router ([`uplinks`]). `management`:
    /// the VLAN of the switch's own address.
    pub fn config(
        &self,
        login: Login<'_>,
        vlans: &[u16],
        ports: &[Port],
        uplinks: &[u8],
        management: u16,
    ) -> Result<Cfg, SwitchError> {
        if !login.ok() {
            return Err(SwitchError::Login);
        }
        if self.stp.is_some_and(|s| s.priority % Stp::STEP != 0) {
            return Err(SwitchError::Stp);
        }
        let mut all = Vec::with_capacity(vlans.len() + 1);
        all.push(DEFAULT_VLAN);
        for &v in vlans {
            if !(2..=4094).contains(&v) || all.contains(&v) || all.len() >= MAX_VLANS {
                return Err(SwitchError::Vlan(v));
            }
            all.push(v);
        }
        if !all.contains(&management) {
            return Err(SwitchError::Vlan(management));
        }
        for (i, p) in ports.iter().enumerate() {
            let own = self.ports.iter().find(|q| q.0 == p.idx);
            let Some(own) = own.filter(|_| ports[..i].iter().all(|q| q.idx != p.idx)) else {
                return Err(SwitchError::Port(p.idx));
            };
            // A line of its own in the text below.
            if p.name.chars().any(char::is_control) {
                return Err(SwitchError::Name(p.idx));
            }
            if !p.poe && !own.1 {
                return Err(SwitchError::Poe(p.idx));
            }
            if uplinks.contains(&p.idx) && (!p.enabled || !p.poe || p.untagged != DEFAULT_VLAN || p.tagged != Tagged::All) {
                return Err(SwitchError::Uplink(p.idx));
            }
            let tagged = match &p.tagged {
                Tagged::All => None,
                Tagged::These(t) => t.iter().find(|v| !all.contains(v) || **v == p.untagged),
            };
            if let Some(&v) = tagged.or(Some(&p.untagged).filter(|v| !all.contains(v))) {
                return Err(SwitchError::Vlan(v));
            }
        }

        // As text, read once at the end: looking up each of some thousand
        // lines would take long.
        let mut text = String::from(BASE);
        let mut set = |k: &str, v: &str| text.extend([k, "=", v, "\n"]);
        set("users.status", "enabled");
        set("users.1.status", "enabled");
        set("users.1.name", login.name);
        set("users.1.password", login.password_hash);
        set("switch.managementvlan", &management.to_string());
        if let Some(stp) = self.stp {
            set("switch.stp.version", "rstp");
            set("switch.stp.priority", &stp.priority.to_string());
            set("switch.stp.status", if stp.on { "enabled" } else { "disabled" });
        }
        for (n, v) in (1..).zip(&all) {
            set(&format!("switch.vlan.{n}.id"), &v.to_string());
            // For every port without a line of its own.
            let mode = if *v == DEFAULT_VLAN { "untagged" } else { "tagged" };
            set(&format!("switch.vlan.{n}.mode"), mode);
            set(&format!("switch.vlan.{n}.status"), "enabled");
        }
        for &(idx, poe) in &self.ports {
            let port = ports.iter().find(|p| p.idx == idx);
            let name = match port {
                Some(p) if !p.name.is_empty() => p.name.clone(),
                _ => format!("Port {idx}"),
            };
            set(&format!("switch.port.{idx}.name"), &name);
            set(&format!("switch.port.{idx}.opmode"), "switch");
            // Always said: left out, it is up to the firmware. `shutdown` is off.
            if poe {
                let on = port.is_none_or(|p| p.poe);
                set(&format!("switch.port.{idx}.poe"), if on { "auto" } else { "shutdown" });
            }
            let Some(p) = port else { continue };
            if !p.enabled {
                set(&format!("switch.port.{idx}.status"), "disabled");
            }
            set(&format!("switch.port.{idx}.pvid"), &p.untagged.to_string());
            for (n, v) in (1..).zip(&all) {
                let mode = match &p.tagged {
                    _ if *v == p.untagged => "untagged",
                    Tagged::All => "tagged",
                    Tagged::These(t) if t.contains(v) => "tagged",
                    Tagged::These(_) => "exclude",
                };
                set(&format!("switch.vlan.{n}.port.{idx}.mode"), mode);
            }
        }
        if text.len() > MAX_CFG {
            return Err(SwitchError::Size);
        }
        Cfg::parse(&text).map_err(|_| SwitchError::Size)
    }
}

/// A host heard at most this long ago is there.
const HEARD_SECS: u32 = 60;

/// `router` (its MAC address) was just heard on this port, in this VLAN if
/// one is given.
fn hears(p: &unifi_proto::report::Port, router: Mac, vlan: Option<u16>) -> bool {
    p.hosts.iter().any(|h| h.mac == router && h.age_secs < HEARD_SECS && vlan.is_none_or(|v| h.vlan == v))
}

/// One not heard for this long is not there any more: an idle access point
/// can be silent for two minutes.
const GONE_SECS: u32 = 300;
/// Most devices named at one port.
const MAX_CONNECTED: usize = 8;

/// The devices at a port with a link: what says so itself (LLDP), else, on
/// one that is not in `uplinks`, those of `known` (UniFi devices) heard
/// there; they may also be behind another one of them.
pub fn connected(r: &Report, p: &unifi_proto::report::Port, uplinks: &[u8], known: &BTreeSet<Mac>) -> Vec<Mac> {
    let named = |m: &Mac| *m != [0; 6] && *m != r.mac;
    let mut at: BTreeSet<Mac> = r.neighbors.iter().filter(|n| n.port == p.idx).map(|n| n.mac).filter(named).collect();
    if at.is_empty() && !uplinks.contains(&p.idx) {
        at = p.hosts.iter().filter(|h| h.age_secs < GONE_SECS && known.contains(&h.mac)).map(|h| h.mac).filter(named).collect();
    }
    // The last of a port that lost its link may still be listed.
    if p.up { at.into_iter().take(MAX_CONNECTED).collect() } else { Vec::new() }
}

/// The ports a switch reaches the router through: by its own report, which
/// means its way to the internet, and where it hears `router`.
pub fn uplinks(r: &Report, router: Mac) -> Vec<u8> {
    r.ports.iter().filter(|p| p.uplink || hears(p, router, None)).map(|p| p.idx).collect()
}

/// A switch, and its ports that lead to the router ([`uplinks`]).
#[derive(Clone, Debug)]
pub struct Place<'a> {
    pub report: &'a Report,
    pub uplinks: Vec<u8>,
}

/// Reports of two switches are this far apart, and more.
const APART_SECS: u32 = 60;

/// The clients at the ports of `of`, one entry each per port, but not:
/// - on the way to the router, where all the others are; so none while a
///   switch does not know that way;
/// - what another one of `all` hears on a port of its own, if it is itself
///   behind this port: the nearest switch has it;
/// - what `hide` says: UniFi devices, clients of the Wi-Fi.
pub fn clients<'a>(of: &Place<'a>, all: &[Place<'_>], hide: impl Fn(&Host) -> bool) -> Vec<(u8, &'a Host)> {
    let ports = |p: &Place<'a>| {
        let (r, up) = (p.report, p.uplinks.clone());
        r.ports.iter().filter(move |p| p.up && !up.is_empty() && !up.contains(&p.idx))
    };
    let mut list = Vec::new();
    for p in ports(of) {
        // Heard further on, which decides, however long ago: switches do not
        // note a quiet one at the same time (131 s apart on real ones).
        let mut nearer: BTreeSet<Mac> = BTreeSet::new();
        for s in all.iter().filter(|s| s.report.mac != of.report.mac && !s.uplinks.is_empty()) {
            let here = p.hosts.iter().any(|h| h.mac == s.report.mac) || of.report.neighbors.iter().any(|n| n.port == p.idx && n.mac == s.report.mac);
            let on = s.report.ports.iter().filter(|q| here && q.up && !s.uplinks.contains(&q.idx));
            nearer.extend(on.flat_map(|q| &q.hosts).filter(|h| h.age_secs < GONE_SECS).map(|h| h.mac));
        }
        let mut at: BTreeMap<Mac, &Host> = BTreeMap::new();
        for h in p.hosts.iter().filter(|h| h.age_secs < GONE_SECS && h.mac != [0; 6] && h.mac != of.report.mac && !nearer.contains(&h.mac) && !hide(h)) {
            // In several VLANs: where it was heard last.
            at.entry(h.mac).and_modify(|x| if h.age_secs < x.age_secs { *x = h }).or_insert(h);
        }
        list.extend(at.into_values().map(|h| (p.idx, h)));
    }
    list
}

/// `h` is the UniFi device `mac`: it has the addresses after its own, too (a
/// USC-8 talks from the next one).
pub fn same_device(h: &Host, mac: Mac) -> bool {
    let n = |m: Mac| m.iter().fold(0u64, |n, &b| n << 8 | u64::from(b));
    (n(mac)..n(mac) + 8).contains(&n(h.mac)) && h.mac[..3] == mac[..3]
}

/// What was heard of `h` came through the Wi-Fi: it was last there
/// `wifi_secs` ago, and not heard since.
pub fn by_wifi(h: &Host, wifi_secs: u32) -> bool {
    wifi_secs <= h.age_secs.saturating_add(APART_SECS)
}

/// A network of the router that can reach the switch: those on the same
/// port of the router.
#[derive(Clone, Copy, Debug)]
pub struct Net<'a> {
    pub name: &'a str,
    /// 0: untagged.
    pub vlan: u16,
}

/// Where a switch is.
#[derive(Clone, Copy, Debug)]
pub struct Site<'a> {
    /// The network it reports from.
    pub here: &'a str,
    /// Those on the same port of the router, `here` too.
    pub nets: &'a [Net<'a>],
    /// The router's MAC address on that port.
    pub router: Mac,
    /// [`crate::Device::tagged`].
    pub tagged: bool,
    /// [`crate::Device::foreign`].
    pub foreign: bool,
    /// It counts as reached in the network it shall move to: whether that is
    /// what it was sent already ([`crate::Control::moving`]).
    pub reached: bool,
}

impl<'a> Site<'a> {
    /// The switch's untagged network (its VLAN 1): the one it reports from,
    /// unless its own address is in a tagged one.
    pub fn base(&self, r: &Report) -> Option<&'a str> {
        let vlan = self.nets.iter().find(|n| n.name == self.here).map_or(0, |n| n.vlan);
        // It hears the router tagged there: only untagged frames of its
        // untagged network would reach it, as VLAN 1.
        if self.tagged || vlan > DEFAULT_VLAN && self.heard(r, vlan) {
            return self.nets.iter().find(|n| n.vlan == 0).map(|n| n.name);
        }
        Some(self.here)
    }

    fn heard(&self, r: &Report, vlan: u16) -> bool {
        r.ports.iter().any(|p| hears(p, self.router, Some(vlan)))
    }

    /// It is known which VLAN the switch's own address is in. No version of
    /// ours says so for one taken over, so it must hear the router: a wrong
    /// guess would cut it off.
    pub(crate) fn clear(&self, r: &Report) -> bool {
        let vlan = self.nets.iter().find(|n| n.name == self.here).map_or(0, |n| n.vlan);
        !self.foreign || self.heard(r, DEFAULT_VLAN) || vlan > DEFAULT_VLAN && self.heard(r, vlan)
    }
}

/// What a port shall be, in the router's networks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wish {
    pub idx: u8,
    pub name: String,
    pub enabled: bool,
    /// Untagged; `None`: the switch's own network.
    pub network: Option<String>,
    /// `None`: all the others.
    pub tagged: Option<Vec<String>>,
    /// `false`: feeds nothing.
    pub poe: bool,
}

/// Why a switch gets no configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlanError {
    /// Not a [`switch`] that is known.
    Unknown,
    /// It reports no port towards the router, so none could be protected.
    NoUplink,
    /// Taken over, and not known yet which VLAN its own address is in.
    Unclear,
    /// This network does not reach it.
    NotHere(String),
    /// The switch's untagged network must be the router's untagged one to
    /// put its own address into this one: it could not be told later.
    TaggedBase(String),
    Switch(SwitchError),
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown => f.write_str("this model or firmware cannot be configured from here"),
            Self::NoUplink => f.write_str("the switch does not say which port leads to this router"),
            Self::Unclear => f.write_str("the switch does not hear this router in its own VLAN, so that is not known"),
            Self::NotHere(n) => write!(f, "network {n} is not on the router port this switch is connected to"),
            Self::TaggedBase(n) => {
                write!(f, "the switch can only move to {n} from the untagged network of the router's port")
            }
            Self::Switch(SwitchError::Uplink(p)) => {
                write!(f, "port {p} leads to this router: it cannot be changed or switched off")
            }
            Self::Switch(SwitchError::Port(p)) => write!(f, "there is no port {p}, or it is listed twice"),
            Self::Switch(SwitchError::Vlan(1)) => f.write_str("VLAN 1 is the switch's untagged network"),
            Self::Switch(SwitchError::Vlan(v)) => write!(f, "VLAN {v} cannot be used here (twice, or too many)"),
            Self::Switch(SwitchError::Name(p)) => write!(f, "port {p}: the name cannot be used"),
            Self::Switch(SwitchError::Poe(p)) => write!(f, "port {p} supplies no PoE"),
            Self::Switch(SwitchError::Stp) => f.write_str("the priority of its spanning tree is no multiple of 4096"),
            Self::Switch(SwitchError::Size) => f.write_str("too many ports and VLANs for one configuration"),
            Self::Switch(SwitchError::Login) => f.write_str("the SSH password's hash cannot be used"),
        }
    }
}

/// A switch's configuration, and where it is with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub cfg: Cfg,
    /// The network of its own address.
    pub network: String,
    /// It shall move to this network (and VLAN) but does not hear the router
    /// there, so it would be cut off: it stays until it does.
    pub waits_for: Option<(String, u16)>,
}

/// The configuration of a switch from its last report. Its untagged network
/// ([`Site::base`]) is its VLAN 1, whatever it is at the router. All of the
/// networks are carried, so that a port with all of them has all of them.
/// `management`: the network for its own address; `None`: the untagged one.
pub fn plan(
    r: &Report,
    site: Site<'_>,
    stp: Stp,
    management: Option<&str>,
    wishes: &[Wish],
    login: Login<'_>,
) -> Result<Plan, PlanError> {
    let switch = switch(r).ok_or(PlanError::Unknown)?.with_stp(stp);
    let uplinks = uplinks(r, site.router);
    if uplinks.is_empty() {
        return Err(PlanError::NoUplink);
    }
    if !site.clear(r) {
        return Err(PlanError::Unclear);
    }
    let nets = site.nets;
    let Some(base) = site.base(r) else { return Err(PlanError::TaggedBase(site.here.into())) };
    let vlan = |name: &str| {
        if name == base {
            return Ok(DEFAULT_VLAN);
        }
        // Untagged at the router, but not the switch's: it cannot get here.
        let n = nets.iter().find(|n| n.name == name && n.vlan != 0);
        n.map(|n| n.vlan).ok_or_else(|| PlanError::NotHere(name.into()))
    };
    let target = management.unwrap_or(base);
    if target != base && !nets.iter().any(|n| n.name == base && n.vlan == 0) {
        return Err(PlanError::TaggedBase(target.into()));
    }
    let to = vlan(target)?;
    let ready = target == site.here || site.reached || r.ports.iter().any(|p| hears(p, site.router, Some(to)));
    let own = if ready { target } else { site.here };

    let vlans: Vec<u16> = nets.iter().filter(|n| n.name != base && n.vlan != 0).map(|n| n.vlan).collect();
    let mut ports = Vec::with_capacity(wishes.len());
    for w in wishes {
        let tagged = match &w.tagged {
            None => Tagged::All,
            Some(t) => Tagged::These(t.iter().map(|n| vlan(n)).collect::<Result<_, _>>()?),
        };
        let untagged = w.network.as_deref().map_or(Ok(DEFAULT_VLAN), vlan)?;
        ports.push(Port { idx: w.idx, name: w.name.clone(), enabled: w.enabled, untagged, tagged, poe: w.poe });
    }
    let cfg = switch.config(login, &vlans, &ports, &uplinks, vlan(own)?).map_err(PlanError::Switch)?;
    Ok(Plan { cfg, network: own.into(), waits_for: (!ready).then(|| (target.into(), to)) })
}
