//! An access point's Wi-Fi from the configuration another controller gave it
//! (`/tmp/system.cfg` on it), as the wishes [`crate::ap::plan`] takes: the
//! way back of what that writes.
//!
//! Nothing gets weaker by it: a network that cannot be said here (another
//! encryption, a guest network, an unknown VLAN) is left out, with a note.
//! What else differs is found by making our configuration of what was read
//! and comparing the two.
//!
//! The text holds the Wi-Fi passwords, and so does what comes out.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use unifi_proto::Report;
use unifi_proto::cfg::Cfg;

use crate::ap::{self, Band, Mesh, Power, Radio, Site, Wifi, Wishes};
use crate::import::{ImportError, MAX_NOTES, cut_notes};
use crate::switch::Login;

/// Lines that are read; others are dropped unseen.
const READ: [&str; 5] = ["aaa.", "bridge.", "mesh.", "radio.", "wireless."];
/// Most networks on all radios read.
const MAX_IFACES: usize = 32;
/// Settings named in one note.
const MAX_NAMES: usize = 8;

/// A Wi-Fi network, as [`Wifi`].
#[derive(Clone, PartialEq, Eq)]
pub struct Network {
    pub ssid: String,
    pub password: String,
    pub network: Option<String>,
    pub ghz2: bool,
    pub ghz5: bool,
    pub hidden: bool,
    pub isolated: bool,
    pub iot: bool,
}

impl Network {
    fn wish(&self) -> Wifi<'_> {
        Wifi {
            ssid: &self.ssid,
            password: Some(&self.password),
            network: self.network.as_deref(),
            ghz2: self.ghz2,
            ghz5: self.ghz5,
            hidden: self.hidden,
            isolated: self.isolated,
            iot: self.iot,
            // Ours is another one, and not compared.
            roaming_key: [0; 16],
            here: true,
        }
    }
}

#[derive(Clone)]
pub struct Imported {
    /// ISO 3166 number.
    pub country: Option<u16>,
    pub wifis: Vec<Network>,
    /// Only those that are not automatic.
    pub radios: Vec<Radio>,
    /// Name and password.
    pub mesh: Option<(String, String)>,
    /// It joins that of another access point.
    pub connect: bool,
    /// What is not carried over.
    pub notes: Vec<String>,
}

type Lines<'a> = BTreeMap<&'a str, &'a str>;

fn band_name(b: Band) -> &'static str {
    if b == Band::Ghz2 { "2.4 GHz" } else { "5 GHz" }
}

/// The VLAN of a bridge, by the tagged part of the cable in it; 0: untagged.
fn vlan(map: &Lines<'_>, bridge: &str) -> Option<u16> {
    let n = map.iter().find_map(|(k, v)| k.strip_prefix("bridge.")?.strip_suffix(".devname").filter(|n| *v == bridge && !n.contains('.')))?;
    let port = format!("bridge.{n}.port.");
    map.iter().filter(|(k, _)| k.starts_with(&port)).find_map(|(_, dev)| match dev.strip_prefix("eth0")? {
        "" => Some(0),
        v => v.strip_prefix('.')?.parse().ok(),
    })
}

/// Settings below `a` and `b` that differ, but those named in `skip` and what
/// is below them.
fn differ(theirs: &Lines<'_>, a: &str, ours: &Lines<'_>, b: &str, skip: &[&str], names: &mut BTreeSet<String>) {
    let below = |m: &Lines<'_>, p: &str| -> BTreeMap<String, String> {
        let skipped = |k: &str| skip.iter().any(|s| k.strip_prefix(s).is_some_and(|r| r.is_empty() || r.starts_with('.')));
        m.iter().filter_map(|(k, v)| Some((k.strip_prefix(p)?, *v))).filter(|(k, _)| !skipped(k)).map(|(k, v)| (k.into(), v.into())).collect()
    };
    let (x, y) = (below(theirs, a), below(ours, b));
    // The name only: the value could be a secret.
    names.extend(x.keys().chain(y.keys()).filter(|k| x.get(*k) != y.get(*k)).map(|k| k.chars().take(40).collect()));
}

fn named(names: &BTreeSet<String>) -> String {
    let list: Vec<&str> = names.iter().take(MAX_NAMES).map(String::as_str).collect();
    let more = names.len() - list.len();
    format!("{}{} not carried over", list.join(", "), if more > 0 { format!(" and {more} more") } else { String::new() })
}

/// `text`: the file, or its lines that start with one of [`READ`].
pub fn import(text: &str, r: &Report, site: Site<'_>) -> Result<Imported, ImportError> {
    let bands = ap::radios(r).ok_or(ImportError::Unknown)?;
    let mut lines = String::new();
    // A space at the end belongs to the value, and is refused with it.
    for l in text.lines().map(str::trim_start).filter(|l| READ.iter().any(|p| l.starts_with(p)) && l.contains('=')) {
        lines.extend([l, "\n"]);
    }
    let cfg = Cfg::parse(&lines).map_err(|_| ImportError::Text)?;
    let map: Lines<'_> = cfg.iter().collect();
    let get = |k: String| map.get(k.as_str()).copied();
    let base = (site.here, 0);

    let mut notes = Vec::new();
    let mut wifis: Vec<Network> = Vec::new();
    let mut mesh = None;
    let mut connect = false;
    // Number there, number in `wifis`, band.
    let mut taken: Vec<(&str, usize, Band)> = Vec::new();
    // In the order of their numbers.
    let mut numbers: Vec<(u16, &str)> = map.keys().filter_map(|k| k.strip_prefix("aaa.")?.strip_suffix(".ssid")).filter_map(|n| Some((n.parse().ok()?, n))).collect();
    numbers.sort_unstable();
    if numbers.is_empty() {
        return Err(ImportError::NoWifi);
    }
    if numbers.len() > MAX_IFACES {
        return Err(ImportError::Text);
    }
    for (_, n) in numbers {
        let aaa = |k: &str| get(format!("aaa.{n}.{k}")).unwrap_or("");
        let wl = |k: &str| get(format!("wireless.{n}.{k}")).unwrap_or("");
        let (ssid, password) = (aaa("ssid"), aaa("wpa.psk"));
        // Any text, so cut to the longest name there can be.
        let shown: String = ssid.chars().take(32).collect();
        // Without a cable; its `aaa` part is off.
        if wl("usage") == "uplink" && wl("mode") == "managed" {
            connect |= wl("status") != "disabled";
            continue;
        }
        if aaa("status") == "disabled" || wl("status") == "disabled" {
            continue;
        }
        if wl("usage") == "downlink" {
            match ap::text_ok(ssid, 1..=32) && ap::text_ok(password, 8..=63) {
                true => mesh = Some((ssid.into(), password.into())),
                false => notes.push("the mesh link is left out: its name or password cannot be used here".into()),
            }
            continue;
        }
        let Some(&(band, _)) = bands.iter().find(|b| b.1.name == wl("parent")) else {
            notes.push(format!("Wi-Fi {shown} is left out: it is on a radio this router does not know"));
            continue;
        };
        // As it is said here, or why not.
        let read = || {
            if !ap::text_ok(ssid, 1..=32) {
                return Err("its name cannot be used here");
            }
            // Never one that would be open, or less protected than it was.
            if (aaa("wpa"), aaa("wpa.key.1.mgmt"), aaa("wpa.1.pairwise")) != ("2", "WPA-PSK", "CCMP") || get(format!("aaa.{n}.wpa.key.2.mgmt")).is_some() {
                return Err("it does not use plain WPA2 with a password, the only encryption that can be set here");
            }
            if !ap::text_ok(password, 8..=63) {
                return Err("its password cannot be used here");
            }
            if aaa("is_guest") == "true" || wl("is_guest") == "true" {
                return Err("it is a guest network, which cannot be set here");
            }
            let id = vlan(&map, aaa("br.devname")).ok_or("its VLAN is not understood")?;
            let network = match id {
                0 => None,
                _ => Some(site.nets.iter().find(|x| x.vlan == id && (x.name, 0) != base).ok_or("its VLAN is no network on this router port")?.name.into()),
            };
            Ok(Network {
                ssid: ssid.into(),
                password: password.into(),
                network,
                ghz2: band == Band::Ghz2,
                ghz5: band == Band::Ghz5,
                hidden: aaa("hide_ssid") == "true",
                isolated: wl("l2_isolation") == "enabled",
                iot: wl("iot") == "enabled",
            })
        };
        match read() {
            Err(why) => notes.push(format!("Wi-Fi {shown} on {} is left out: {why}", band_name(band))),
            Ok(w) => match wifis.iter().position(|o| o.ssid == w.ssid) {
                None => {
                    taken.push((n, wifis.len(), band));
                    wifis.push(w);
                }
                Some(i) => {
                    let both = Network { ghz2: wifis[i].ghz2 || w.ghz2, ghz5: wifis[i].ghz5 || w.ghz5, ..wifis[i].clone() };
                    let again = wifis[i].ghz2 && w.ghz2 || wifis[i].ghz5 && w.ghz5;
                    if again || both != (Network { ghz2: both.ghz2, ghz5: both.ghz5, ..w }) {
                        notes.push(format!("Wi-Fi {shown} on {} is left out: it is set differently there than before", band_name(band)));
                    } else {
                        wifis[i] = both;
                        taken.push((n, i, band));
                    }
                }
            },
        }
    }

    let mut radios = Vec::new();
    for (i, &(band, _)) in bands.iter().enumerate() {
        let radio = |k: &str| get(format!("radio.{}.{k}", i + 1));
        if !taken.iter().any(|t| t.2 == band) && !(band == Band::Ghz5 && mesh.is_some()) {
            continue;
        }
        let mode = radio("ieee_mode").unwrap_or("");
        let digits = mode.len() - mode.trim_end_matches(|c: char| c.is_ascii_digit()).len();
        let usual = ap::usual_width(band);
        let width = mode[mode.len() - digits..].parse::<u8>().ok().filter(|w| ap::channel_ok(band, if band == Band::Ghz2 { 1 } else { 36 }, *w));
        if width.is_none() {
            notes.push(format!("{}: its channel width cannot be set here, {usual} MHz instead", band_name(band)));
        }
        let width = width.unwrap_or(usual);
        let channel = match radio("channel").unwrap_or("auto") {
            "auto" => None,
            c => {
                let c = c.parse().ok().filter(|c| ap::channel_ok(band, *c, width));
                if c.is_none() {
                    notes.push(format!("{}: its channel cannot be set here, automatic instead", band_name(band)));
                }
                c
            }
        };
        let power = match radio("txpower_mode").unwrap_or("auto") {
            "auto" => Power::Auto,
            "low" => Power::Low,
            "medium" => Power::Medium,
            "high" => Power::High,
            _ => {
                notes.push(format!("{}: its power cannot be set here, automatic instead", band_name(band)));
                Power::Auto
            }
        };
        if channel.is_some() || power != Power::Auto || width != usual {
            radios.push(Radio { band, channel, width: (width != usual).then_some(width), power });
        }
    }
    let country = get("radio.countrycode".into()).and_then(|c| c.parse().ok());

    // What else is different.
    let wishes: Vec<Wifi<'_>> = wifis.iter().map(Network::wish).collect();
    let link = mesh.as_ref().map(|(ssid, password): &(String, String)| Mesh { ssid, password: Some(password), connect });
    let wishes = Wishes { country: country.unwrap_or(0), wifis: &wishes, radios: &radios, mesh: link, group: ap::Group::default(), refuse: &[] };
    match ap::plan(r, site, &wishes, Login { name: "x", password_hash: "$6$" }) {
        Err(e) => notes.push(format!("this cannot be sent as it is: {e}")),
        Ok(ours) => {
            let ours: Lines<'_> = ours.cfg.iter().collect();
            let number = |i: usize, band: Band| {
                let parent = bands.iter().find(|b| b.0 == band)?.1.name.as_str();
                (1..=MAX_IFACES).find(|m| {
                    ours.get(format!("aaa.{m}.ssid").as_str()) == Some(&wifis[i].ssid.as_str())
                        && ours.get(format!("wireless.{m}.parent").as_str()) == Some(&parent)
                })
            };
            for &(n, i, band) in &taken {
                let Some(m) = number(i, band) else { continue };
                let mut names = BTreeSet::new();
                differ(&map, &format!("aaa.{n}."), &ours, &format!("aaa.{m}."), &["br", "devname", "iapp_key", "id"], &mut names);
                differ(&map, &format!("wireless.{n}."), &ours, &format!("wireless.{m}."), &["devname", "id"], &mut names);
                if !names.is_empty() {
                    notes.push(format!("Wi-Fi {} on {}: {}", wifis[i].ssid, band_name(band), named(&names)));
                }
            }
            for (i, &(band, _)) in bands.iter().enumerate() {
                let p = format!("radio.{}.", i + 1);
                if ours.get(format!("{p}status").as_str()) != Some(&"enabled") {
                    continue;
                }
                let mut names = BTreeSet::new();
                // The number of the power says nothing beside its mode.
                differ(&map, &p, &ours, &p, &["countrycode", "devname", "phyname", "txpower", "virtual"], &mut names);
                if !names.is_empty() {
                    notes.push(format!("{}: {}", band_name(band), named(&names)));
                }
            }
        }
    }
    cut_notes(&mut notes, MAX_NOTES);
    Ok(Imported { country, wifis, radios, connect: connect && mesh.is_some(), mesh, notes })
}
