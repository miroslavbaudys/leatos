//! A switch's settings from the configuration another controller gave it
//! (`/tmp/system.cfg` on it; its reports do not hold them), as the wishes
//! [`crate::switch::plan`] takes: the way back of what that writes.
//!
//! Nothing is opened by it: a port whose settings cannot be said here comes
//! out switched off, with a note. Only `switch.` lines are read, so whoever
//! pastes the whole file gives away nothing by it.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use unifi_proto::Report;
use unifi_proto::cfg::Cfg;

use crate::switch::{DEFAULT_VLAN, MAX_VLANS, Site, Stp, Wish, has_stp, switch, uplinks};

/// Most notes; how many more there are is the last one.
pub(crate) const MAX_NOTES: usize = 40;

pub(crate) fn cut_notes(notes: &mut Vec<String>, most: usize) {
    if notes.len() > most {
        let more = notes.len() - most;
        notes.truncate(most);
        notes.push(format!("and {more} more"));
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Imported {
    /// The network of its own address; `None`: the untagged one.
    pub management: Option<String>,
    /// The default for one that has none.
    pub stp: Stp,
    /// Every port but those towards the router.
    pub ports: Vec<Wish>,
    /// What is not carried over.
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportError {
    /// Not a device that can be configured, or it is not known yet where it
    /// is ([`Site::base`]).
    Unknown,
    /// No VLANs in the text.
    Empty,
    /// No Wi-Fi networks in it ([`crate::import_ap`]).
    NoWifi,
    /// Not such lines, or longer than a configuration can be.
    Text,
    /// A VLAN that is not understood: the ports cannot be either.
    Vlan(String),
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown => f.write_str("this router does not know enough about the device yet: wait for its next report"),
            Self::Empty => f.write_str("there are no VLAN settings in this text (lines that start with switch.vlan.)"),
            Self::NoWifi => f.write_str("there are no Wi-Fi networks in this text (lines that start with aaa.)"),
            Self::Text => f.write_str("this text is not a device's configuration, or too long"),
            Self::Vlan(n) => write!(f, "switch.vlan.{n} is not understood: set the ports by hand"),
        }
    }
}

/// Settings of a port that mean nothing special; others are named in a note.
const PORT_PLAIN: &[(&str, &str)] = &[
    ("eee", "disabled"),
    ("keepalive", "disabled"),
    ("lldpmed.opmode", "enabled"),
    ("lldpmed.topology_notify", "disabled"),
    ("port-security", "disabled"),
    ("stp.bpdu_guard", "disabled"),
    ("stp.edge", "auto"),
    ("stp.port_mode", "enabled"),
];
/// Read here.
const PORT_READ: &[&str] = &["name", "opmode", "poe", "pvid", "status"];

/// The same for the whole switch. `*`: any value.
const PLAIN: &[(&str, &str)] = &[
    ("dhcp_snoop.status", "disabled"),
    ("dot1x.status", "disabled"),
    ("jumboframes", "disabled"),
    ("managementvlan", "*"),
    ("mtu", "*"),
    ("poe.delay.msec", "*"),
    ("power_source.status", "disabled"),
    ("routing_enabled", "false"),
    ("status", "enabled"),
    ("stp.priority", "*"),
    ("stp.status", "*"),
    ("stp.version", "rstp"),
    ("trusted_port.status", "disabled"),
];

struct Vlan<'a> {
    n: &'a str,
    id: u16,
    mode: &'a str,
}

/// `text`: the file, or any part of it with the `switch.` lines.
pub fn import(text: &str, r: &Report, site: Site<'_>) -> Result<Imported, ImportError> {
    let sw = switch(r).ok_or(ImportError::Unknown)?;
    let base = site.base(r).filter(|_| site.clear(r)).ok_or(ImportError::Unknown)?;
    let mut lines = String::new();
    for l in text.lines().map(str::trim).filter(|l| l.starts_with("switch.") && l.contains('=')) {
        lines.extend([l, "\n"]);
    }
    let cfg = Cfg::parse(&lines).map_err(|_| ImportError::Text)?;
    let map: BTreeMap<&str, &str> = cfg.iter().collect();

    let mut vlans: Vec<Vlan<'_>> = Vec::new();
    for (k, v) in &map {
        let Some(n) = k.strip_prefix("switch.vlan.").and_then(|k| k.strip_suffix(".id")) else { continue };
        let get = |what: &str| map.get(format!("switch.vlan.{n}.{what}").as_str()).copied();
        if get("status") == Some("disabled") {
            continue;
        }
        let bad = || ImportError::Vlan(n.into());
        let id = v.parse().ok().filter(|id| (1..=4094).contains(id) && vlans.iter().all(|o| o.id != *id)).ok_or_else(bad)?;
        let mode = get("mode").filter(|m| ["untagged", "tagged", "exclude"].contains(m)).ok_or_else(bad)?;
        if vlans.len() >= MAX_VLANS {
            return Err(bad());
        }
        vlans.push(Vlan { n, id, mode });
    }
    if vlans.is_empty() {
        return Err(ImportError::Empty);
    }

    let name_of = |id: u16| match id {
        DEFAULT_VLAN => Some(base),
        _ => site.nets.iter().find(|n| n.vlan == id && n.name != base).map(|n| n.name),
    };
    let mut notes = Vec::new();
    let management = map.get("switch.managementvlan").copied().unwrap_or("1");
    let own = management.parse().ok().and_then(name_of);
    if own.is_none() {
        notes.push(format!("the switch's own address is in VLAN {management}, which no network on this router port has"));
    }

    let towards = uplinks(r, site.router);
    let mut ports = Vec::new();
    for &(idx, poe) in sw.ports() {
        let get = |k: &str| map.get(format!("switch.port.{idx}.{k}").as_str()).copied();
        let mut w = Wish {
            idx,
            name: get("name").filter(|n| *n != format!("Port {idx}")).unwrap_or("").into(),
            enabled: true,
            network: None,
            tagged: None,
            poe: true,
        };
        if towards.contains(&idx) {
            // Stays as it is made: all networks.
            if !w.name.is_empty() {
                ports.push(w);
            }
            continue;
        }
        let (mut untagged, mut tagged) = (Vec::new(), Vec::new());
        // Why it cannot be said here.
        let mut why = get("opmode").filter(|m| *m != "switch").map(|m| format!("it is no plain port (opmode={m})"));
        for v in &vlans {
            match map.get(format!("switch.vlan.{}.port.{idx}.mode", v.n).as_str()).copied().unwrap_or(v.mode) {
                "untagged" => untagged.push(v.id),
                "tagged" => tagged.push(v.id),
                "exclude" => {}
                m => why = Some(format!("VLAN {} is {m} on it", v.id)),
            }
        }
        match untagged[..] {
            [id] if get("pvid").is_some_and(|p| p.parse() != Ok(id)) => {
                why = Some(format!("its untagged VLAN is {id}, but pvid is another"));
            }
            [id] => match name_of(id) {
                Some(n) => w.network = (n != base).then(|| n.into()),
                None => why = Some(format!("its untagged VLAN {id} is no network on this router port")),
            },
            [] => why = Some("it has no untagged network".into()),
            _ => why = Some("it has more than one untagged VLAN".into()),
        }
        let mut list = Vec::new();
        for id in tagged {
            match name_of(id) {
                Some(n) => list.push(String::from(n)),
                None => notes.push(format!("port {idx}: VLAN {id} is no network on this router port, left out")),
            }
        }
        // All that it could have.
        let mine = w.network.as_deref().unwrap_or(base);
        let mut others = site.nets.iter().filter(|n| (n.vlan != 0 || n.name == base) && n.name != mine);
        let all = !list.is_empty() && others.all(|n| list.iter().any(|l| l == n.name));
        w.tagged = (!all).then_some(list);
        w.enabled = get("status") != Some("disabled");
        if let Some(why) = why {
            notes.push(format!("port {idx}: switched off here, as {why}: choose its networks"));
            (w.enabled, w.network, w.tagged) = (false, None, Some(Vec::new()));
        }
        if poe {
            w.poe = get("poe").is_none_or(|p| p == "auto");
            if let Some(p) = get("poe").filter(|p| *p != "auto" && *p != "shutdown") {
                notes.push(format!("port {idx}: PoE switched off here, poe={p} cannot be set"));
            }
        }
        ports.push(w);
    }

    for (k, v) in &map {
        let Some(k) = k.strip_prefix("switch.") else { continue };
        if let Some((idx, what)) = k.strip_prefix("port.").and_then(|k| k.split_once('.')) {
            if !sw.ports().iter().any(|p| idx.parse() == Ok(p.0)) {
                if what == "opmode" {
                    notes.push(format!("port {idx}: the switch does not report it"));
                }
            } else if !PORT_READ.contains(&what) && !PORT_PLAIN.contains(&(what, v)) {
                notes.push(format!("port {idx}: {what} is not carried over"));
            }
        } else if !k.starts_with("vlan.")
            && !k.starts_with("wevent.")
            && !PLAIN.iter().any(|(p, value)| *p == k && (value == v || *value == "*"))
        {
            // Its name only: the value could be a secret.
            notes.push(format!("{k} is not carried over"));
        }
    }
    let mut stp = Stp::default();
    if has_stp(&r.model) {
        stp.on = map.get("switch.stp.status").is_none_or(|v| *v != "disabled");
        if let Some(v) = map.get("switch.stp.priority") {
            match v.parse().ok().filter(|p| p % Stp::STEP == 0) {
                Some(p) => stp.priority = p,
                None => notes.push("the priority of its spanning tree is not understood".into()),
            }
        }
    }
    cut_notes(&mut notes, MAX_NOTES);
    Ok(Imported { management: own.filter(|n| *n != base).map(Into::into), stp, ports, notes })
}
