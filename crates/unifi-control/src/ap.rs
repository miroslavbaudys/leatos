//! An access point's configuration from the Wi-Fi networks it shall have
//! (docs/unifi-devices.md §14).
//!
//! The lines are those a UniFi controller gave a U6 Pro. Per network and
//! radio one interface (`wifi0ap0`, ...), numbered over all radios; one
//! bridge per VLAN (`br0` untagged, `br0.V`) with the interfaces of its
//! networks and `eth0.V`. A mesh link is one more hidden network on 5 GHz
//! (`vwireapN`) that carries every VLAN; one without a cable joins it with
//! one more interface (`vwirestaN`, as on a UK Ultra).

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use unifi_proto::Report;
use unifi_proto::cfg::{Cfg, MAX_CFG};

use crate::switch::{Login, Net, Plan, Support};

/// Most networks on a radio, without the mesh link.
pub const MAX_PER_RADIO: usize = 4;

const BASE: &str = include_str!("../profiles/ap.cfg");
const RADIO: &str = include_str!("../profiles/ap-radio.cfg");
const WIFI: &str = include_str!("../profiles/ap-wifi.cfg");

/// Access points whose own settings were read, which is what this is made
/// from.
const KNOWN: &[Known] = &[
    Known { model: "UAP6MP", version: "8.8.", support: Support::Tested, antenna: "-1", auto_power: None },
    // A UK Ultra has several antennas to choose from; 4 is the built-in one,
    // whose gain the report names.
    Known { model: "U7UKU", version: "6.8.", support: Support::Tested, antenna: "4", auto_power: Some("auto") },
];

struct Known {
    model: &'static str,
    /// How the firmware's version starts.
    version: &'static str,
    /// Tested: a real one runs what is made here.
    support: Support,
    /// Its number in the settings.
    antenna: &'static str,
    /// `txpower` when that is automatic; `None`: the lowest number.
    auto_power: Option<&'static str>,
}

/// `None`: only watched.
pub fn support(model: &str, version: &str) -> Option<Support> {
    known(model, version).map(|k| k.support)
}

fn known(model: &str, version: &str) -> Option<&'static Known> {
    KNOWN.iter().find(|k| k.model == model && version.starts_with(k.version))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Band {
    Ghz2,
    Ghz5,
}

impl Band {
    /// As reports name it.
    fn code(self) -> &'static str {
        match self {
            Band::Ghz2 => "ng",
            Band::Ghz5 => "na",
        }
    }
}

/// A Wi-Fi network.
#[derive(Clone, Copy, Debug)]
pub struct Wifi<'a> {
    pub ssid: &'a str,
    /// `None`: not known, and never sent as an open network.
    pub password: Option<&'a str>,
    /// `None`: the access point's own, untagged.
    pub network: Option<&'a str>,
    pub ghz2: bool,
    pub ghz5: bool,
    /// Its name is not announced.
    pub hidden: bool,
    /// Its clients do not reach each other on this access point.
    pub isolated: bool,
    /// For simple devices: without hints to change the band or the access
    /// point, which some of them do not take well.
    pub iot: bool,
    /// By which access points tell each other that a client moved
    /// (`iapp_key`): without the same one on both, the one it left keeps it
    /// in its list for minutes.
    pub roaming_key: [u8; 16],
    /// On this access point; others only pass through a mesh link.
    pub here: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Power {
    #[default]
    Auto,
    Low,
    Medium,
    High,
}

/// How a radio is set; one without is automatic.
#[derive(Clone, Copy, Debug)]
pub struct Radio {
    pub band: Band,
    /// `None`: the access point chooses.
    pub channel: Option<u8>,
    /// MHz; `None`: 20 on 2.4 GHz, 40 on 5 GHz.
    pub width: Option<u8>,
    pub power: Power,
}

/// The hidden network by which access points without a cable reach others:
/// the same on all. An access point with it lets others in.
#[derive(Clone, Copy, Debug)]
pub struct Mesh<'a> {
    pub ssid: &'a str,
    pub password: Option<&'a str>,
    /// It also joins that of another one, as it has no cable.
    pub connect: bool,
}

/// How the access points of this router talk to each other: the same on all.
/// Without it their `wevent` ends as soon as it starts, 90 times a minute.
#[derive(Clone, Copy, Debug, Default)]
pub struct Group {
    pub key: [u8; 16],
    /// Any two bytes: their multicast group is made from them.
    pub address: [u8; 2],
}

/// What an access point shall do.
#[derive(Clone, Copy, Debug)]
pub struct Wishes<'a> {
    /// ISO 3166 number: which channels and power are allowed.
    pub country: u16,
    pub wifis: &'a [Wifi<'a>],
    pub radios: &'a [Radio],
    pub mesh: Option<Mesh<'a>>,
    pub group: Group,
    /// Clients it does not take.
    pub refuse: &'a [unifi_proto::Mac],
}

/// Where it is.
#[derive(Clone, Copy, Debug)]
pub struct Site<'a> {
    /// The network it reports from.
    pub here: &'a str,
    /// Those on the same port of the router, `here` too.
    pub nets: &'a [Net<'a>],
    /// [`crate::Device::foreign`].
    pub foreign: bool,
    /// [`crate::Device::tagged`].
    pub tagged: bool,
    /// The network for its own address; `None`: the untagged one.
    pub management: Option<&'a str>,
    /// It answered from an address in that one: it can be moved there.
    pub reached: bool,
}

/// The bridge of a VLAN (0: untagged), with its own address in `own`.
///
/// That one is always `br0`: what reports to the router waits for an address
/// on it and on no other. The untagged one is `br1` then.
fn bridge_of(vlan: u16, own: u16) -> String {
    match vlan {
        v if v == own => "br0".into(),
        0 => "br1".into(),
        v => format!("br0.{v}"),
    }
}

/// This configuration has the device's own address in a tagged VLAN.
pub(crate) fn in_tagged(system: &Cfg) -> bool {
    let bridges = system.iter().filter(|(k, v)| *v == "br0" && k.starts_with("bridge."));
    let mut ports = bridges.filter_map(|(k, _)| k.strip_suffix(".devname")).map(|b| format!("{b}.port."));
    ports.any(|p| system.iter().any(|(k, v)| k.starts_with(&p) && v.starts_with("eth0.")))
}

/// Why an access point gets no configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApError {
    /// Not one that is known, or without the two radios it has.
    Unknown,
    /// It does not say how it reaches the router.
    Uplink,
    /// It reaches the router by radio, and is not to.
    Wireless,
    /// One that connects by radio has its own address in the untagged
    /// network: with a VLAN this was never seen.
    MeshAddress,
    /// Others hang on it by radio, and there is no mesh link for them.
    Mesh,
    /// Taken over in a tagged network: not known if its own address is
    /// tagged.
    Unclear,
    /// Its own address cannot be moved to this network, or from it: its
    /// untagged network is no untagged one at the router.
    TaggedBase(String),
    /// This network does not reach it.
    NotHere(String),
    /// Of this Wi-Fi network (empty: the mesh link).
    Password(String),
    /// A name that cannot be sent.
    Name(String),
    TooMany(Band),
    Channel(Band),
    Login,
    Size,
}

impl fmt::Display for ApError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let band = |b: &Band| if *b == Band::Ghz2 { "2.4 GHz" } else { "5 GHz" };
        match self {
            Self::Unknown => f.write_str("this model or firmware cannot be configured from here"),
            Self::Uplink => f.write_str("it does not say how it is connected: a mistake would cut it off"),
            Self::Wireless => f.write_str("it is connected by radio: turn on Mesh Connect, or it is cut off"),
            Self::MeshAddress => f.write_str("with Mesh Connect its own address has to be in the untagged network: move it there first"),
            Self::Mesh => f.write_str("another access point hangs on this one by radio: turn on Mesh Parent, or it is cut off"),
            Self::Unclear => f.write_str("it was taken over in a network with a VLAN: whether its own address is tagged is not known"),
            Self::TaggedBase(n) => write!(f, "its own address cannot be moved to {n}: the untagged network it is in has a VLAN at the router"),
            Self::NotHere(n) => write!(f, "network {n} is not on the router port this access point is connected to"),
            Self::Password(s) if s.is_empty() => f.write_str("the mesh link has no password (8 to 63 characters)"),
            Self::Password(s) => write!(f, "Wi-Fi {s} has no password (8 to 63 characters)"),
            Self::Name(s) => write!(f, "the name {s} cannot be used"),
            Self::TooMany(b) => write!(f, "more than {MAX_PER_RADIO} Wi-Fi networks on {}", band(b)),
            Self::Channel(b) => write!(f, "{}: this channel cannot be used, or not with this width", band(b)),
            Self::Login => f.write_str("the SSH password's hash cannot be used"),
            Self::Size => f.write_str("too much for one configuration"),
        }
    }
}

/// The channels of a band that may be set, in Europe (`config` allows only
/// countries with these rules), for a width in MHz.
pub fn channel_ok(band: Band, channel: u8, width: u8) -> bool {
    // 5 GHz: whole blocks within 36-64 and 100-140.
    let fits = |last: u8| channel.is_multiple_of(4) && ((36..=64).contains(&channel) || (100..=last).contains(&channel));
    match (band, width) {
        (Band::Ghz2, 20 | 40) => (1..=13).contains(&channel),
        (Band::Ghz5, 20) => fits(140),
        (Band::Ghz5, 40) => fits(136),
        (Band::Ghz5, 80) => fits(128),
        _ => false,
    }
}

pub(crate) fn text_ok(s: &str, len: core::ops::RangeInclusive<usize>) -> bool {
    len.contains(&s.len()) && s.bytes().all(|c| (b' '..=b'~').contains(&c)) && s.trim() == s
}

fn password<'a>(p: Option<&'a str>, of: &str) -> Result<&'a str, ApError> {
    p.filter(|p| text_ok(p, 8..=63)).ok_or_else(|| ApError::Password(of.into()))
}

/// Lines of a template for number `n`, in place of `what`.
fn fill(text: &mut String, template: &str, what: &str, n: usize) {
    let n = n.to_string();
    for l in template.lines().filter(|l| !l.starts_with('#')) {
        text.push_str(&l.replacen(what, &format!(".{n}."), 1));
        text.push('\n');
    }
}

/// An interface for clients or for a mesh link.
struct Iface<'a> {
    dev: String,
    /// Index into the radios.
    radio: usize,
    ssid: &'a str,
    password: &'a str,
    /// 0: untagged.
    vlan: u16,
    /// `None`: the mesh link. Its number from 1.
    wifi: Option<(usize, &'a Wifi<'a>)>,
    /// Joins the mesh link of another one.
    joins: bool,
}

/// Of the Wi-Fi template, what an interface that joins has otherwise or not
/// at all: its password is that of `mesh`.
const NOT_JOINING: [&str; 7] =
    ["aaa.N.status=", "aaa.N.wpa", "aaa.N.eapol_version=", "aaa.N.pmf.cipher=", "wireless.N.mode=", "wireless.N.vport=", "wireless.N.advertise_ap_name="];

/// The radios of one that can be configured, as they are numbered: `radio.1`
/// is wifi0.
pub(crate) fn radios(r: &Report) -> Option<[(Band, &unifi_proto::report::Radio); 2]> {
    support(&r.model, &r.version)?;
    let radio = |band: Band, name: &str| r.radios.iter().find(|x| x.band == band.code() && x.name == name).map(|x| (band, x));
    (r.radios.len() == 2).then_some([radio(Band::Ghz2, "wifi0")?, radio(Band::Ghz5, "wifi1")?])
}

/// MHz, unless another is set.
pub(crate) fn usual_width(band: Band) -> u8 {
    if band == Band::Ghz2 { 20 } else { 40 }
}

/// The configuration of an access point from its last report.
///
/// Its reports do not say which networks reach it, as a switch's do. So before
/// its own address moves it gets a second one in the new network, beside the
/// old one and without a route: once the router gets an answer from there
/// ([`Site::reached`]) it is moved.
pub fn plan(r: &Report, site: Site<'_>, w: &Wishes<'_>, login: Login<'_>) -> Result<Plan, ApError> {
    let bands = radios(r).ok_or(ApError::Unknown)?;
    // With its address in a VLAN it may name that part of the cable.
    let known = known(&r.model, &r.version).ok_or(ApError::Unknown)?;
    let connect = w.mesh.is_some_and(|m| m.connect);
    match r.uplink.split('.').next() {
        Some("eth0") => {}
        Some(u) if u.starts_with("vwiresta") => {
            if !connect {
                return Err(ApError::Wireless);
            }
        }
        _ => return Err(ApError::Uplink),
    }
    if w.mesh.is_none() && r.wifis.iter().any(|v| v.usage == "downlink" && !v.clients.is_empty()) {
        return Err(ApError::Mesh);
    }
    let own_vlan = site.nets.iter().find(|n| n.name == site.here).map_or(0, |n| n.vlan);
    if site.foreign && own_vlan != 0 {
        return Err(ApError::Unclear);
    }
    if !login.ok() {
        return Err(ApError::Login);
    }
    // Its untagged network: the one it reports from, unless its own address
    // is in a tagged one.
    let untagged = site.nets.iter().find(|n| n.vlan == 0).map(|n| n.name);
    let base = if site.tagged { untagged.ok_or_else(|| ApError::TaggedBase(site.here.into()))? } else { site.here };
    let vlan = |name: Option<&str>| match name {
        None => Ok(0),
        Some(n) if n == base => Ok(0),
        Some(n) => site.nets.iter().find(|x| x.name == n && x.vlan != 0).map(|x| x.vlan).ok_or_else(|| ApError::NotHere(n.into())),
    };

    let target = site.management.unwrap_or(base);
    if target != base && untagged != Some(base) {
        return Err(ApError::TaggedBase(target.into()));
    }
    let to = vlan(Some(target))?;
    let ready = target == site.here || site.reached;
    let own = if ready { target } else { site.here };
    let at = vlan(Some(own))?;
    if connect && (at, to) != (0, 0) {
        return Err(ApError::MeshAddress);
    }

    // Named in the place of a network it does not know yet.
    let placeholder = r.mac.iter().fold(String::from("vport-"), |s, b| s + &format!("{b:02X}"));
    let mut ifaces: Vec<Iface<'_>> = Vec::new();
    for (i, (band, info)) in bands.iter().enumerate() {
        let on = |x: &Wifi<'_>| x.here && if *band == Band::Ghz2 { x.ghz2 } else { x.ghz5 };
        for (id, wifi) in (1..).zip(w.wifis).filter(|(_, x)| on(x)) {
            if !text_ok(wifi.ssid, 1..=32) {
                return Err(ApError::Name(wifi.ssid.into()));
            }
            let password = password(wifi.password, wifi.ssid)?;
            let dev = format!("{}ap{}", info.name, ifaces.len());
            ifaces.push(Iface { dev, radio: i, ssid: wifi.ssid, password, vlan: vlan(wifi.network)?, wifi: Some((id, wifi)), joins: false });
        }
        if ifaces.iter().filter(|x| x.radio == i).count() > MAX_PER_RADIO {
            return Err(ApError::TooMany(*band));
        }
    }
    let mut vlans: BTreeSet<u16> = ifaces.iter().map(|i| i.vlan).filter(|v| *v != 0).collect();
    vlans.extend([at, to].into_iter().filter(|v| *v != 0));
    if let Some(m) = w.mesh {
        if !text_ok(m.ssid, 1..=32) {
            return Err(ApError::Name(m.ssid.into()));
        }
        let link = password(m.password, "")?;
        ifaces.push(Iface { dev: format!("vwireap{}", ifaces.len()), radio: 1, ssid: m.ssid, password: link, vlan: 0, wifi: None, joins: false });
        if m.connect {
            ifaces.push(Iface { dev: format!("vwiresta{}", ifaces.len()), radio: 1, ssid: &placeholder, password: link, vlan: 0, wifi: None, joins: true });
        }
        // Those behind it may have networks this one has not.
        vlans.extend(w.wifis.iter().filter_map(|x| vlan(x.network).ok()).filter(|v| *v != 0));
    }

    let mut out = Out { text: BASE.into(), own: at, netconf: 0, rules: 0, vlans: 0 };
    out.set("users.status", "enabled");
    out.set("users.1.status", "enabled");
    out.set("users.1.name", login.name);
    out.set("users.1.password", login.password_hash);
    out.set("unifi.key", &hex(w.group.key));
    // Of those for use inside a site.
    let [a, b] = w.group.address.map(|b| 1 + b % 254);
    out.set("unifi.mcip", &format!("239.254.{a}.{b}"));

    let country = w.country.to_string();
    out.set("radio.status", "enabled");
    out.set("radio.countrycode", &country);
    for (i, (band, info)) in bands.iter().enumerate() {
        let n = i + 1;
        let own: Vec<_> = ifaces.iter().filter(|x| x.radio == i).collect();
        let set = w.radios.iter().find(|x| x.band == *band);
        let width = set.and_then(|s| s.width).unwrap_or(usual_width(*band));
        // One that joins follows the channel of the other.
        let channel = set.and_then(|s| s.channel).filter(|_| !(connect && *band == Band::Ghz5));
        let any = if *band == Band::Ghz2 { 1 } else { 36 };
        if !channel_ok(*band, channel.unwrap_or(any), width) {
            return Err(ApError::Channel(*band));
        }
        let key = |k: &str| format!("radio.{n}.{k}");
        out.set(&key("phyname"), &info.name);
        out.set(&key("countrycode"), &country);
        let Some((first, more)) = own.split_first() else {
            out.set(&key("status"), "disabled");
            continue;
        };
        fill(&mut out.text, RADIO, ".R.", n);
        out.set(&key("devname"), &first.dev);
        for (k, x) in (1..).zip(more) {
            out.set(&key(&format!("virtual.{k}.devname")), &x.dev);
            out.set(&key(&format!("virtual.{k}.status")), "enabled");
            out.set(&key(&format!("virtual.{k}.mode")), if x.joins { "managed" } else { "master" });
        }
        out.set(&key("channel"), &channel.map_or("auto".into(), |c| c.to_string()));
        let mode = match (band, width) {
            (Band::Ghz2, w) => format!("11nght{w}"),
            (Band::Ghz5, 80) => "11acvht80".into(),
            (Band::Ghz5, w) => format!("11naht{w}"),
        };
        out.set(&key("ieee_mode"), &mode);
        if *band == Band::Ghz2 {
            if channel.is_none() {
                // Automatic: 1, 6 or 11.
                out.set(&key("blklst"), "12,2,13,3,14,4,5,7,8,9,10");
            }
        } else {
            out.set(&key("acsdfs"), "disabled");
        }
        out.set(&key("antenna"), known.antenna);
        out.set(&key("antenna.gain"), &info.gain.to_string());
        let (low, high) = (info.min_power, info.max_power.max(info.min_power));
        let (mode, power) = match set.map_or(Power::Auto, |s| s.power) {
            // The number says nothing then; a UniFi controller sends the lowest.
            Power::Auto => ("auto", low),
            Power::Low => ("low", low),
            Power::Medium => ("medium", low.midpoint(high)),
            Power::High => ("high", high),
        };
        out.set(&key("txpower_mode"), mode);
        let auto = known.auto_power.filter(|_| mode == "auto");
        out.set(&key("txpower"), &auto.map_or_else(|| power.to_string(), Into::into));
    }

    out.set("aaa.status", "enabled");
    out.set("wireless.status", "enabled");
    for (n, x) in (1..).zip(&ifaces) {
        if x.joins {
            let lines: String = WIFI.lines().filter(|l| !NOT_JOINING.iter().any(|k| l.starts_with(k))).flat_map(|l| [l, "\n"]).collect();
            fill(&mut out.text, &lines, ".N.", n);
        } else {
            fill(&mut out.text, WIFI, ".N.", n);
        }
        out.iface(n, x, bands[x.radio].1.name.as_str(), bands[x.radio].0);
        // Not on the mesh link.
        for (k, m) in (1..).zip(w.refuse).take_while(|_| x.wifi.is_some()) {
            let [a, b, c, d, e, f] = m;
            out.set(&format!("wireless.{n}.mac_acl.{k}.mac"), &format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}"));
        }
    }
    out.set("mesh.status", if w.mesh.is_some() { "enabled" } else { "disabled" });
    if let Some(x) = ifaces.iter().find(|x| x.wifi.is_none() && !x.joins) {
        out.set("mesh.version", "3");
        out.set("mesh.essid", x.ssid);
        out.set("mesh.psk", x.password);
    }
    out.set("connectivity.status", if w.mesh.is_some() { "enabled" } else { "disabled" });
    out.set("connectivity.uplink_eth", "eth0");
    out.set("connectivity.uplink_bridge", "br0");
    if let Some(x) = ifaces.iter().find(|x| x.joins) {
        out.set("connectivity.uplink_wds", &x.dev);
    }
    if at != 0 {
        // Off; it differs with each move, and any change to its SSH server
        // makes a U6 Pro set up everything anew. Its quick way deletes the
        // bridge the VLAN was in with the VLAN's part of the cable, so `br0`
        // would be left without one.
        out.set("sshd.2.status", "disabled");
        out.set("sshd.2.port", &at.to_string());
    }
    if !ready {
        out.set("dhcpc.2.status", "enabled");
        out.set("dhcpc.2.devname", &bridge_of(to, at));
        // No route and no name server. Without an answer none: what it takes
        // otherwise, 192.168.1.20, may be in a network that is in use.
        out.set("dhcpc.2.ip_only", "enabled");
        out.set("dhcpc.2.fallback", "0.0.0.0");
        out.set("dhcpc.2.fallback_netmask", "0.0.0.0");
    }
    out.network(&ifaces, &vlans);

    if out.text.len() > MAX_CFG {
        return Err(ApError::Size);
    }
    let cfg = Cfg::parse(&out.text).map_err(|_| ApError::Size)?;
    Ok(Plan { cfg, network: own.into(), waits_for: (!ready).then(|| (target.into(), to)) })
}

fn hex(key: [u8; 16]) -> String {
    format!("{:032x}", u128::from_be_bytes(key))
}

/// The text so far, and the numbers used in its lists.
struct Out {
    text: String,
    /// The VLAN of its own address.
    own: u16,
    netconf: usize,
    rules: usize,
    vlans: usize,
}

impl Out {
    fn set(&mut self, k: &str, v: &str) {
        self.text.extend([k, "=", v, "\n"]);
    }

    /// What differs from one Wi-Fi interface to the next.
    fn iface(&mut self, n: usize, x: &Iface<'_>, parent: &str, band: Band) {
        let on = |b: bool| if b { "enabled" } else { "disabled" };
        let yes = |b: bool| if b { "true" } else { "false" };
        let mesh = x.wifi.is_none();
        let wifi = x.wifi.map(|w| w.1);
        let iot = wifi.is_some_and(|w| w.iot);
        let hidden = yes(wifi.is_none_or(|w| w.hidden));
        let bridge = bridge_of(x.vlan, self.own);
        for (k, v) in [
            ("br.devname", bridge.as_str()),
            ("devname", &x.dev),
            ("ssid", x.ssid),
            ("hide_ssid", hidden),
            ("bss_transition", on(!iot)),
        ] {
            self.set(&format!("aaa.{n}.{k}"), v);
        }
        if x.joins {
            self.set(&format!("aaa.{n}.status"), "disabled");
            self.set(&format!("wireless.{n}.mode"), "managed");
            self.set(&format!("wireless.{n}.vport"), "enabled");
        } else {
            self.set(&format!("aaa.{n}.wpa.psk"), x.password);
        }
        let ghz2 = band == Band::Ghz2;
        let mut lines = Vec::from([
            ("devname", x.dev.as_str()),
            ("ssid", x.ssid),
            ("parent", parent),
            ("hide_ssid", hidden),
            ("l2_isolation", on(wifi.is_some_and(|w| w.isolated))),
            ("no2ghz_oui", on(ghz2 && !iot && !mesh)),
            ("pureg", if ghz2 { "0" } else { "1" }),
            ("usage", if x.joins { "uplink" } else if mesh { "downlink" } else { "user" }),
            ("wds", on(mesh)),
            ("vwire", on(mesh && !x.joins)),
            ("multicast.inspect", yes(!mesh)),
            ("bga_filter", on(!mesh)),
        ]);
        if iot {
            lines.extend([("iot", "enabled"), ("qbssload", "disabled")]);
        }
        if ghz2 {
            lines.extend([
                ("dtim_period", "1"),
                ("minrate_data", "1000"),
                ("beacon_rate", "1000"),
                ("mgmt_rate", "1000"),
                ("minrate_cck_rates.status", "true"),
            ]);
        } else if !mesh {
            lines.extend([("dtim_period", "3"), ("btm_disassoc.status", "disabled")]);
        }
        for (k, v) in lines {
            self.set(&format!("wireless.{n}.{k}"), v);
        }
        if let Some((id, w)) = x.wifi {
            // The same on both radios.
            self.set(&format!("aaa.{n}.id"), &id.to_string());
            self.set(&format!("wireless.{n}.id"), &id.to_string());
            self.set(&format!("aaa.{n}.iapp_key"), &hex(w.roaming_key));
        }
    }

    /// An interface that gets no address of its own here.
    fn net(&mut self, dev: &str, promisc: bool, up: bool) {
        self.netconf += 1;
        let n = self.netconf;
        self.set(&format!("netconf.{n}.status"), "enabled");
        self.set(&format!("netconf.{n}.devname"), dev);
        self.set(&format!("netconf.{n}.ip"), "0.0.0.0");
        self.set(&format!("netconf.{n}.autoip.status"), "disabled");
        if promisc {
            self.set(&format!("netconf.{n}.promisc"), "enabled");
        }
        self.set(&format!("netconf.{n}.up"), if up { "enabled" } else { "disabled" });
    }

    fn bridge(&mut self, n: usize, name: &str, ports: &[String]) {
        self.set(&format!("bridge.{n}.devname"), name);
        self.set(&format!("bridge.{n}.fd"), "1");
        self.set(&format!("bridge.{n}.stp.status"), "disabled");
        for (k, p) in (1..).zip(ports) {
            self.set(&format!("bridge.{n}.port.{k}.devname"), p);
        }
    }

    fn vlan(&mut self, dev: &str, vlan: u16) {
        self.vlans += 1;
        let n = self.vlans;
        self.set(&format!("vlan.{n}.devname"), dev);
        self.set(&format!("vlan.{n}.id"), &vlan.to_string());
    }

    fn rule(&mut self, what: &str) {
        self.rules += 1;
        let n = self.rules;
        self.set(&format!("ebtables.{n}.cmd"), &format!("-t broute -A BROUTING {what} -p 802_1Q -j DROP"));
    }

    /// Bridges and VLANs: who is connected with whom.
    fn network(&mut self, ifaces: &[Iface<'_>], vlans: &BTreeSet<u16>) {
        let mesh: Vec<&str> = ifaces.iter().filter(|x| x.wifi.is_none()).map(|x| x.dev.as_str()).collect();
        let devs = |vlan: u16| ifaces.iter().filter(move |x| x.vlan == vlan).map(|x| x.dev.clone());
        let mut ports = Vec::from(["eth0".to_string()]);
        ports.extend(devs(0));
        let name = bridge_of(0, self.own);
        self.bridge(1, &name, &ports);
        self.net(&name, false, true);
        self.net("eth0", true, true);
        for x in ifaces {
            // Up once its radio is.
            self.net(&x.dev, true, false);
        }
        self.set("vlan.status", if vlans.is_empty() { "disabled" } else { "enabled" });
        for (n, &v) in (2..).zip(vlans) {
            let mut ports: Vec<String> = devs(v).collect();
            for dev in ["eth0"].into_iter().chain(mesh.iter().copied()) {
                self.vlan(dev, v);
                let tagged = format!("{dev}.{v}");
                self.net(&tagged, false, true);
                ports.push(tagged);
            }
            let name = bridge_of(v, self.own);
            self.bridge(n, &name, &ports);
            self.net(&name, false, true);
        }
        // A client of a tagged network cannot send tagged frames, and tagged
        // frames of these VLANs do not pass the untagged bridge.
        for x in ifaces.iter().filter(|x| x.vlan != 0) {
            self.rule(&format!("-i {}", x.dev));
        }
        for v in vlans {
            self.rule(&format!("--vlan-id {v}"));
        }
    }
}
