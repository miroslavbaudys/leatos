//! A switch's configuration from its ports' VLANs.
//!
//! Only for models whose own configuration was seen ([`profile`]): a device
//! replaces everything with what it is sent, so a guess could cut it off.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use unifi_proto::{Mac, Report};
use unifi_proto::cfg::Cfg;

/// The untagged network, also the switch's own without a management VLAN.
pub const DEFAULT_VLAN: u16 = 1;
/// Most VLANs.
pub const MAX_VLANS: usize = 64;

/// What is known of a model.
#[derive(Debug)]
pub struct Profile {
    pub model: &'static str,
    pub ports: u8,
    /// Firmware its configuration was tried with (`7.6.11.17272` starts so).
    firmware: &'static str,
    base: &'static str,
}

static PROFILES: &[Profile] =
    &[Profile { model: "USC8", ports: 8, firmware: "7.6.11.", base: include_str!("../profiles/USC8.cfg") }];

/// The profile for a device; `None`: watch it, never configure it.
pub fn profile(r: &Report) -> Option<&'static Profile> {
    PROFILES.iter().find(|p| p.model == r.model && r.version.starts_with(p.firmware))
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
}

impl Profile {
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
        let name_ok = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
        if !(1..=32).contains(&login.name.len())
            || !login.name.bytes().all(name_ok)
            || !login.password_hash.starts_with("$6$")
            || login.password_hash.chars().any(char::is_control)
        {
            return Err(SwitchError::Login);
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
            if p.idx == 0 || p.idx > self.ports || ports[..i].iter().any(|q| q.idx == p.idx) {
                return Err(SwitchError::Port(p.idx));
            }
            if uplinks.contains(&p.idx) && (!p.enabled || p.untagged != DEFAULT_VLAN || p.tagged != Tagged::All) {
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

        let mut c = Cfg::parse(self.base).unwrap_or_default();
        c.remove("switch.vlan");
        c.remove("switch.port");
        c.remove("users");
        let mut set = |k: &str, v: &str, port| c.set(k, v).map_err(|_| SwitchError::Name(port));
        set("users.status", "enabled", 0)?;
        set("users.1.status", "enabled", 0)?;
        set("users.1.name", login.name, 0)?;
        set("users.1.password", login.password_hash, 0)?;
        set("switch.managementvlan", &management.to_string(), 0)?;
        set("switch.stp.version", "rstp", 0)?;
        set("switch.stp.priority", "32768", 0)?;
        set("switch.stp.status", "enabled", 0)?;
        for (n, v) in (1..).zip(&all) {
            set(&format!("switch.vlan.{n}.id"), &v.to_string(), 0)?;
            // For every port without a line of its own.
            let mode = if *v == DEFAULT_VLAN { "untagged" } else { "tagged" };
            set(&format!("switch.vlan.{n}.mode"), mode, 0)?;
            set(&format!("switch.vlan.{n}.status"), "enabled", 0)?;
        }
        for idx in 1..=self.ports {
            let port = ports.iter().find(|p| p.idx == idx);
            let name = match port {
                Some(p) if !p.name.is_empty() => p.name.clone(),
                _ => format!("Port {idx}"),
            };
            set(&format!("switch.port.{idx}.name"), &name, idx)?;
            set(&format!("switch.port.{idx}.opmode"), "switch", idx)?;
            let Some(p) = port else { continue };
            if !p.enabled {
                set(&format!("switch.port.{idx}.status"), "disabled", idx)?;
            }
            set(&format!("switch.port.{idx}.pvid"), &p.untagged.to_string(), idx)?;
            for (n, v) in (1..).zip(&all) {
                let mode = match &p.tagged {
                    _ if *v == p.untagged => "untagged",
                    Tagged::All => "tagged",
                    Tagged::These(t) if t.contains(v) => "tagged",
                    Tagged::These(_) => "exclude",
                };
                set(&format!("switch.vlan.{n}.port.{idx}.mode"), mode, idx)?;
            }
        }
        Ok(c)
    }
}

/// A host heard at most this long ago is there.
const HEARD_SECS: u32 = 60;

/// `router` (its MAC address) was just heard on this port, in this VLAN if
/// one is given.
fn hears(p: &unifi_proto::report::Port, router: Mac, vlan: Option<u16>) -> bool {
    p.hosts.iter().any(|h| h.mac == router && h.age_secs < HEARD_SECS && vlan.is_none_or(|v| h.vlan == v))
}

/// The ports a switch reaches the router through: by its own report, which
/// means its way to the internet, and where it hears `router`.
pub fn uplinks(r: &Report, router: Mac) -> Vec<u8> {
    r.ports.iter().filter(|p| p.uplink || hears(p, router, None)).map(|p| p.idx).collect()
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
}

impl<'a> Site<'a> {
    /// The switch's untagged network (its VLAN 1): the one it reports from,
    /// unless its own address is in a tagged one.
    pub fn base(&self, r: &Report) -> Option<&'a str> {
        let vlan = self.nets.iter().find(|n| n.name == self.here).map_or(0, |n| n.vlan);
        // It hears the router tagged there: only untagged frames of its
        // untagged network would reach it, as VLAN 1.
        if self.tagged || vlan > DEFAULT_VLAN && r.ports.iter().any(|p| hears(p, self.router, Some(vlan))) {
            return self.nets.iter().find(|n| n.vlan == 0).map(|n| n.name);
        }
        Some(self.here)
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
}

/// Why a switch gets no configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlanError {
    /// No [`profile`].
    Unknown,
    /// It reports no port towards the router, so none could be protected.
    NoUplink,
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
            Self::Unknown => f.write_str("this model or firmware is not known well enough to configure it"),
            Self::NoUplink => f.write_str("the switch does not say which port leads to this router"),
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
    management: Option<&str>,
    wishes: &[Wish],
    login: Login<'_>,
) -> Result<Plan, PlanError> {
    let profile = profile(r).ok_or(PlanError::Unknown)?;
    let uplinks = uplinks(r, site.router);
    if uplinks.is_empty() {
        return Err(PlanError::NoUplink);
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
    let ready = target == site.here || r.ports.iter().any(|p| hears(p, site.router, Some(to)));
    let own = if ready { target } else { site.here };

    let vlans: Vec<u16> = nets.iter().filter(|n| n.name != base && n.vlan != 0).map(|n| n.vlan).collect();
    let mut ports = Vec::with_capacity(wishes.len());
    for w in wishes {
        let tagged = match &w.tagged {
            None => Tagged::All,
            Some(t) => Tagged::These(t.iter().map(|n| vlan(n)).collect::<Result<_, _>>()?),
        };
        let untagged = w.network.as_deref().map_or(Ok(DEFAULT_VLAN), vlan)?;
        ports.push(Port { idx: w.idx, name: w.name.clone(), enabled: w.enabled, untagged, tagged });
    }
    let cfg = profile.config(login, &vlans, &ports, &uplinks, vlan(own)?).map_err(PlanError::Switch)?;
    Ok(Plan { cfg, network: own.into(), waits_for: (!ready).then(|| (target.into(), to)) })
}
