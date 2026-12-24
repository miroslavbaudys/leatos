//! A switch's configuration from its ports' VLANs.
//!
//! Only for models whose own configuration was seen ([`profile`]): a device
//! replaces everything with what it is sent, so a guess could cut it off.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use unifi_proto::Report;
use unifi_proto::cfg::Cfg;

/// The untagged network, also the switch's own.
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
    pub untagged: u16,
    pub tagged: Tagged,
}

/// The device's SSH login. The factory's (`ubnt` / `ubnt`) is not kept.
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
    /// `uplinks`: the ports towards the router ([`uplinks`]).
    pub fn config(
        &self,
        login: Login<'_>,
        vlans: &[u16],
        ports: &[Port],
        uplinks: &[u8],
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
        for (i, p) in ports.iter().enumerate() {
            if p.idx == 0 || p.idx > self.ports || ports[..i].iter().any(|q| q.idx == p.idx) {
                return Err(SwitchError::Port(p.idx));
            }
            if uplinks.contains(&p.idx) && (p.untagged != DEFAULT_VLAN || p.tagged != Tagged::All) {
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
        set("switch.managementvlan", &DEFAULT_VLAN.to_string(), 0)?;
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

/// The ports a switch reaches the router through, by its own report.
pub fn uplinks(r: &Report) -> Vec<u8> {
    r.ports.iter().filter(|p| p.uplink).map(|p| p.idx).collect()
}
