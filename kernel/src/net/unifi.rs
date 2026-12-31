//! UniFi devices (docs/unifi-devices.md): the router's side of finding
//! them. With `[unifi] enabled`, on each network whose zone lets them
//! ([`config::Lan::unifi`]):
//!
//! - TCP 8080: devices POST their reports to `/inform`;
//!   `unifi_control::Control` says what to answer (404 to a device that is
//!   not ours: it keeps trying).
//! - UDP 10001: announcements of devices in factory state (broadcast; they
//!   also go to a multicast group, which the router does not join).
//! - `unifi` in the network's DNS is the router (`net::services`): where a
//!   factory device reports by itself.
//!
//! Bounded, as anyone on the network can connect: [`CONNS`] connections per
//! network, one always listening (`proto_dns::tcp::evict`), each at most
//! [`HARD_MS`], a body of at most `MAX_PACKET`; reports of unknown devices
//! are opened at a bounded rate (`unifi_control::OTHERS_PER_SEC`).
//!
//! The devices' keys are in the store's area `unifi` ([`load_keys`],
//! [`store_keys`]; format in `unifi_control::saved`), made with the first
//! adoption: `net::svc` writes a new key before the device can get it
//! ([`Unifi::plan`], [`Unifi::commit`]). Without a store nothing is adopted.
//!
//! A device of another controller is taken over with the key it has from
//! there (`UnifiAct::Take`, docs/unifi-devices.md §11).
//!
//! `[[unifi.device]]`: a switch's configuration is made from its last report
//! and the networks on its port of the router ([`Unifi::configure`]), after
//! each report and each save. One whose own address shall move to a tagged
//! network is moved only once it hears the router there: broadcasts after
//! each of its reports ([`Unifi::probe`]) makes sure that there is something
//! to hear. An access point's is made from `[[unifi.wifi]]` ([`ap::plan`]).

#[path = "unifi_history.rs"]
pub mod history;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr};

use proto_dns::tcp::Slot;
use proto_http::api::UnifiAct;
use proto_http::{Method, Parser, json_str, query_param};
use proto_tcp::{Handle, Socket, State, Tcp};
use ::config::ChooseChannels;
use unifi_control::air::Band;
use unifi_control::channel::{self, Look, Why};
use unifi_control::flow::Flows;
use unifi_control::history::{DAY_MS, History, ON_MS, Stay};
use unifi_control::roam::{self, Outcome, Roam};
use unifi_control::speed::{Rate, Speeds};
use unifi_control::warn::{self, Problem, Watch, What};
use unifi_control::{ap, import, import_ap};
use unifi_control::switch::{self, Login, Support};
use unifi_control::{Check, Control, ControlError, Delivery, Now, Place, Saved, away, saved};
use unifi_proto::report::{Host, Wifi};
use unifi_proto::packet::MAX_PACKET;
use unifi_proto::{CONTENT_TYPE, firmware, INFORM_PATH, INFORM_PORT, Key, Mac, Packet, discovery};

use crate::net::local::{self, Ends};
use crate::net::shared::Shared;
use crate::net::svc::HostIf;
use crate::net::unifi_firmware::Firmware;
use crate::store::Store;
use crate::{config, println, timer};

/// Connections per network. A device opens one for each report.
const CONNS: usize = 4;
/// The SSH login of configured devices.
const USER: &str = "leatos";
/// Of the pings to access points ([`Unifi::ping`]).
const PING_IDENT: u16 = 0x22f;
/// How long an answer to one counts: some of its reports.
const REACHED_MS: u64 = 60_000;
/// A device on a switch port counts as being in its VLAN this long after it
/// was last heard there.
const FRESH_SECS: u32 = 30;
/// A switch that names no uplink port for this long is refused a
/// configuration. A USC-8 names none for a minute after its first one, and
/// lists no ports just after its adoption.
const UPLINK_MS: u64 = 120_000;
const RX_BUF: usize = 8 * 1024;
const TX_BUF: usize = 8 * 1024;
const MAX_HEAD: usize = 2 * 1024;
/// A connection ends after this long, finished or not.
const HARD_MS: u64 = 15_000;

/// How often the devices are looked at for problems.
const WARN_MS: u64 = 5000;
/// Between two times a refused client is disconnected, and how often at most.
const AWAY_MS: u64 = 60_000;
const AWAY_TIMES: u8 = 3;
/// Until those that are missing are really missing.
/// How often [`Unifi::choose`] looks.
const CHOOSE_MS: u64 = 60_000;
/// A change of the keys that can wait (a device used its new one, or is
/// gone) is tried again after this when the store fails.
const ROAM_MS: u64 = 10_000;
const SAVE_AGAIN_MS: u64 = 60_000;

/// The devices stored; none without the area.
pub async fn load_keys(st: &mut Store) -> Result<Vec<Saved>, String> {
    if !st.has_area(saved::AREA) {
        return Ok(Vec::new());
    }
    // Any version: one that is not ours must be noticed, not written over.
    match st.read_current(saved::AREA, u32::MAX).await {
        Err(e) => Err(format!("{e}")),
        // Their keys may be there: not to be written over.
        Ok((None, s)) if s.unreadable() => Err(String::from("the disk does not read them")),
        Ok((None, _)) => Ok(Vec::new()),
        Ok((Some(r), _)) => saved::decode(r.header.version, &r.payload)
            .ok_or_else(|| format!("a record of version {} this kernel cannot read", r.header.version)),
    }
}

pub async fn store_keys(st: &mut Store, devices: &[Saved]) -> Result<(), String> {
    let e = |e: crate::store::Error| format!("{e}");
    st.add_area(saved::AREA, saved::SLOT_SECTORS).await.map_err(e)?;
    st.write_record(saved::AREA, saved::FORMAT, saved::FORMAT, &saved::encode(devices), 0).await.map_err(e)?;
    Ok(())
}

/// The clients kept away before the restart ([`Control::blocked`]).
pub async fn load_blocked(st: &mut Store) -> Vec<(Mac, Mac)> {
    if !st.has_area(away::AREA) {
        return Vec::new();
    }
    match st.read_current(away::AREA, away::FORMAT).await {
        Ok((Some(r), _)) => away::decode(r.header.version, &r.payload).unwrap_or_default(),
        _ => Vec::new(),
    }
}

pub async fn store_blocked(st: &mut Store, list: &[(Mac, Mac)]) -> Result<(), String> {
    let e = |e: crate::store::Error| format!("{e}");
    st.add_area(away::AREA, away::SLOT_SECTORS).await.map_err(e)?;
    st.write_record(away::AREA, away::FORMAT, away::FORMAT, &away::encode(list), 0).await.map_err(e)?;
    Ok(())
}

fn mac_text(m: Mac) -> String {
    format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", m[0], m[1], m[2], m[3], m[4], m[5])
}

fn support_json(s: Option<Support>) -> &'static str {
    match s {
        Some(Support::Tested) => "\"tested\"",
        Some(Support::Untested) => "\"untested\"",
        None => "null",
    }
}

/// A speed as `[down, up]` in bit/s: down is away from the router. `null`: not known.
fn bps_json(r: Option<Rate>, uplink: bool) -> String {
    r.map_or("null".into(), |r| if uplink { format!("[{},{}]", r.rx, r.tx) } else { format!("[{},{}]", r.tx, r.rx) })
}

/// A Wi-Fi network of an access point, as it is now.
fn wifi_json(w: &Wifi, speeds: &Speeds, now_ms: u64) -> String {
    let clients: Vec<String> = w
        .clients
        .iter()
        .filter(|c| c.mac != [0; 6])
        .map(|c| {
            format!(
                "{{\"mac\":\"{}\",\"hostname\":{},\"ip\":{},\"signal\":{},\"rate\":{},\"idle_s\":{},\"bps\":{}}}",
                mac_text(c.mac),
                json_str(&c.hostname),
                json_str(&c.ip),
                c.signal,
                c.tx_rate,
                c.idle_secs,
                bps_json(speeds.client(w, c, now_ms), false)
            )
        })
        .collect();
    format!(
        "{{\"ssid\":{},\"band\":{},\"up\":{},\"channel\":{},\"width\":{},\"power\":{},\"mesh\":{},\"bssid\":\"{}\",\"bps\":{},\"clients\":[{}]}}",
        json_str(&w.ssid),
        json_str(&w.band),
        w.up,
        w.channel,
        w.width,
        w.power,
        w.usage == "downlink",
        mac_text(w.bssid),
        bps_json(speeds.wifi(w, now_ms), false),
        clients.join(",")
    )
}

fn random() -> [u8; 16] {
    let mut b = [0; 16];
    b[..8].copy_from_slice(&crate::entropy::u64().to_le_bytes());
    b[8..].copy_from_slice(&crate::entropy::u64().to_le_bytes());
    b
}

fn now_ms() -> u64 {
    timer::uptime().as_millis() as u64
}

struct Conn {
    sock: Handle,
    /// Not listening since then.
    taken: Option<u64>,
    source: Option<IpAddr>,
    parser: Parser,
    /// Status to answer instead of reading the body as a report.
    refused: Option<u16>,
    body: Vec<u8>,
    /// The answer, and how much of it is sent.
    out: Option<(Vec<u8>, usize)>,
}

fn socket() -> Socket {
    let mut s = Socket::new(RX_BUF, TX_BUF);
    s.set_timeout(Some(10_000)); // unacknowledged data, ms
    s.listen(INFORM_PORT).expect("unifi: listen :8080/tcp");
    s
}

impl Conn {
    fn new(sock: Handle) -> Conn {
        Conn {
            sock,
            taken: None,
            source: None,
            parser: Parser::new(MAX_HEAD, MAX_PACKET),
            refused: None,
            body: Vec::new(),
            out: None,
        }
    }

    fn answer(&mut self, status: u16, body: &[u8]) {
        self.out = Some((proto_http::response(status, CONTENT_TYPE, &[], body), 0));
        self.body = Vec::new();
    }

    /// Reads what arrived; the whole report once it is complete.
    fn read(&mut self, s: &mut Socket) -> Option<Vec<u8>> {
        let mut buf = [0u8; 1024];
        while self.out.is_none() && s.can_recv() {
            let n = s.recv_slice(&mut buf).ok().filter(|&n| n > 0)?;
            let step = match self.parser.push(&buf[..n]) {
                Ok(step) => step,
                Err(e) => {
                    self.answer(e.status(), b"");
                    return None;
                }
            };
            if let Some(head) = &step.head {
                self.refused = match (head.path == INFORM_PATH, head.method == Method::Post) {
                    (true, true) => None,
                    (true, false) => Some(405),
                    (false, _) => Some(404),
                };
                // Waits for this before it sends the body.
                if self.refused.is_none() && head.header("expect").is_some() {
                    let _ = s.send_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
                }
            }
            if self.refused.is_none() {
                self.body.extend_from_slice(step.body);
            }
            if let Some(status) = self.refused {
                self.answer(status, b"");
            } else if step.done {
                return Some(core::mem::take(&mut self.body));
            }
        }
        None
    }

    fn flush(&mut self, s: &mut Socket) {
        let Some((out, sent)) = &mut self.out else { return };
        if *sent < out.len()
            && let Ok(n) = s.send_slice(&out[*sent..])
        {
            *sent += n;
            if *sent == out.len() {
                s.close();
            }
        }
    }
}

/// One network's ports.
struct Net {
    name: String,
    /// The router's address there.
    router: IpAddr,
    /// Its MAC address there.
    mac: Mac,
    /// Its link: the index in `HostIf`s.
    host: usize,
    conns: Vec<Conn>,
}

impl Net {
    fn open(name: &str, router: IpAddr, host: usize, h: &mut HostIf) -> Net {
        let (mac, sockets) = (h.mac, &mut h.tcp);
        local::bind(host as fwd::IfIndex, discovery::PORT);
        println!("  unifi           : {name}: devices on tcp {INFORM_PORT}, udp {}", discovery::PORT);
        let conns = (0..CONNS).map(|_| Conn::new(sockets.add(socket()))).collect();
        Net { name: name.into(), router, mac, host, conns }
    }

    fn close(self, sockets: &mut Tcp) {
        local::unbind(self.host as fwd::IfIndex, discovery::PORT);
        for c in self.conns {
            sockets.remove(c.sock);
        }
    }

    /// Every connection taken: the one `evict` picks goes.
    fn keep_one_listening(&mut self, sockets: &mut Tcp) {
        let mut slots = [Slot { free: true, source: None, busy: false, last_ms: 0 }; CONNS];
        for (slot, c) in slots.iter_mut().zip(&self.conns) {
            *slot = Slot {
                free: sockets.get(c.sock).state() == State::Listen,
                source: c.source.map(|ip| auth::source_key(ip, false)),
                busy: c.out.is_some(),
                last_ms: c.taken.unwrap_or(0),
            };
        }
        if let Some(i) = proto_dns::tcp::evict(&slots) {
            let c = &mut self.conns[i];
            let s = sockets.get_mut(c.sock);
            s.abort();
            let _ = s.listen(INFORM_PORT);
            *c = Conn::new(c.sock);
        }
    }
}

pub struct Unifi {
    control: Control,
    /// Why no key can be stored.
    no_keys: Option<String>,
    /// The keys changed: store them then ([`Self::unsaved`]).
    save_at: Option<u64>,
    nets: Vec<Net>,
    /// Why a device in the config gets no configuration.
    problems: BTreeMap<Mac, String>,
    /// Devices to be moved to another network: which, and its VLAN if it
    /// does not reach them yet.
    moves: BTreeMap<Mac, (String, Option<u16>)>,
    /// The second address an access point was pinged at, to move it there
    /// ([`ap::Site::reached`]): the network, the address, when it answered.
    second: BTreeMap<Mac, (String, IpAddr, Option<u64>)>,
    /// Devices whose first configuration is not known to be good yet
    /// ([`Control::first`]).
    firsts: BTreeMap<Mac, Check>,
    /// Since when a device names no uplink port, or (taken over) does not
    /// hear the router.
    no_uplink: BTreeMap<Mac, u64>,
    ap_keys: ApKeys,
    /// Where Wi-Fi clients were.
    pub seen: history::Seen,
    /// What went through the devices.
    pub flows: history::FlowLog,
    /// How busy their channels were.
    pub air: history::AirLog,
    /// Those disconnected because another access point heard them better.
    roam: Roam,
    roam_ms: u64,
    /// Refused clients that were still there: when they were last
    /// disconnected, and how often.
    sent_away: BTreeMap<(Mac, Mac), (u64, u8)>,
    /// [`Control::blocked`] as stored, and when a store that failed is
    /// tried again.
    blocked: (Vec<(Mac, Mac)>, u64),
    /// When [`Self::choose`] looks again.
    choose_ms: u64,
    /// What is wrong with the devices.
    warn: Watch,
    warn_ms: u64,
    /// Since when devices can report here.
    on_ms: Option<u64>,
    reports: u64,
    announcements: u64,
    /// Whether there is newer firmware for them.
    pub firmware: Firmware,
}

/// The networks on this port of the router.
/// How well a device is known that can be configured.
fn support(r: &unifi_proto::Report) -> Option<Support> {
    switch::switch(r).map(|s| s.support).or_else(|| ap::support(&r.model, &r.version))
}

/// [`auth::roaming_key`] by name and password of a Wi-Fi network: slow to make.
type RoamingKeys = BTreeMap<(String, String), [u8; 16]>;

/// What access points of this router talk to each other with, and what it was
/// made from.
#[derive(Default)]
struct ApKeys {
    roaming: RoamingKeys,
    group: Option<(String, ap::Group)>,
}

impl ApKeys {
    /// From all Wi-Fi networks and the mesh link, also those that are off: one
    /// key for all access points. Without any there is nobody to talk to, so
    /// from `own`, the device's key.
    fn group(&mut self, u: &::config::Unifi, own: &[u8]) -> ap::Group {
        let wifis = u.wifis.iter().map(|w| (&w.ssid, &w.password));
        let mut secret = String::new();
        for (ssid, password) in wifis.chain(u.mesh.iter().map(|m| (&m.ssid, &m.password))) {
            if let Some(p) = password {
                secret.extend([ssid.as_str(), "\0", p, "\0"]);
            }
        }
        if secret.is_empty() {
            secret = own.iter().map(|b| format!("{b:02x}")).collect();
        }
        match &self.group {
            Some((from, g)) if *from == secret => *g,
            _ => {
                let (key, address) = auth::group_key(&secret);
                let g = ap::Group { key, address };
                self.group = Some((secret, g));
                g
            }
        }
    }
}

/// The access points' radios, for the choice of a channel.
fn looks<'a>(control: &'a Control, u: &::config::Unifi) -> Vec<Look<'a>> {
    let mut out = Vec::new();
    let fresh = |d: &unifi_control::Device| d.wifi_ms.is_some_and(|t| now_ms().saturating_sub(t) < ON_MS.cast_unsigned());
    for d in control.devices() {
        let (Some(r), Some(dev)) = (&d.report, u.devices.iter().find(|c| c.mac.0 == d.mac())) else { continue };
        for radio in &r.radios {
            let Some(band) = Band::ALL.into_iter().find(|b| b.name() == radio.band) else { continue };
            let mine = || r.wifis.iter().filter(|w| w.band == radio.band);
            let Some(w) = mine().find(|w| w.up && w.channel > 0) else { continue };
            let Ok(channel) = u8::try_from(w.channel) else { continue };
            let set = dev.radios.iter().find(|c| (c.band == ::config::WifiBand::Ghz2) == (band == Band::G2)).and_then(|c| c.channel);
            out.push(Look {
                ap: d.mac(),
                band,
                radio,
                channel,
                width: u8::try_from(w.width).unwrap_or(u8::MAX),
                bssids: mine().map(|w| w.bssid).filter(|b| *b != [0; 6]).collect(),
                set,
                set_too: u.choose_channels == Some(ChooseChannels::All),
                mesh: band == Band::G5 && (dev.mesh_parent || dev.mesh_connect),
                settled: fresh(d) && matches!(d.delivery(), Some(Delivery::Applied)),
            });
        }
    }
    out
}

/// It is night where the access points are; `unifi_night=3-5` are the hours.
fn night(u: &::config::Unifi, unix: i64) -> bool {
    let (from, to) = config::arg_of("unifi_night").and_then(|v| v.split_once('-')).and_then(|(a, b)| Some((a.parse().ok()?, b.parse().ok()?))).unwrap_or((3, 5));
    let there = unix + ::config::utc_offset(u.country.as_deref().unwrap_or(""), unix);
    (from..to).contains(&(there.rem_euclid(86_400) / 3600))
}

/// The clients this access point is not to take.
fn refused(ap: Mac) -> Vec<Mac> {
    config::get().unifi.devices.iter().filter(|d| d.mac.0 == ap).flat_map(|d| &d.refuse).map(|m| m.0).collect()
}

/// Another channel for a band than the one the config says, if any.
type Chosen<'a> = &'a dyn Fn(Band, Option<u8>) -> Option<u8>;

/// An access point's configuration from the config.
fn ap_plan(
    u: &::config::Unifi,
    dev: &::config::UnifiDevice,
    report: &unifi_proto::Report,
    site: ap::Site<'_>,
    login: Login<'_>,
    only_defaults: bool,
    (keys, group, chosen): (&mut RoamingKeys, ap::Group, Chosen<'_>),
) -> Result<switch::Plan, String> {
    use ::config::{WifiBand, WifiPower};
    let country = u.country.as_deref().and_then(::config::country_number).ok_or("the country is not set (Wi-Fi)")?;
    keys.retain(|(ssid, password), _| u.wifis.iter().any(|w| w.ssid == *ssid && w.password.as_ref() == Some(password)));
    let on = |w: &::config::UnifiWifi, b| w.bands.as_ref().is_none_or(|l| l.contains(&b));
    let wifis: Vec<ap::Wifi<'_>> = u
        .wifis
        .iter()
        .filter(|w| w.enabled && !only_defaults)
        .map(|w| ap::Wifi {
            ssid: &w.ssid,
            password: w.password.as_deref(),
            network: w.network.as_deref(),
            ghz2: on(w, WifiBand::Ghz2),
            ghz5: on(w, WifiBand::Ghz5),
            hidden: w.hidden,
            isolated: w.isolated,
            iot: w.iot,
            roaming_key: w.password.as_ref().map_or([0; 16], |p| *keys.entry((w.ssid.clone(), p.clone())).or_insert_with(|| auth::roaming_key(&w.ssid, p))),
            here: w.devices.as_ref().is_none_or(|l| l.contains(&dev.mac)),
        })
        .collect();
    let mut radios: Vec<ap::Radio> = dev
        .radios
        .iter()
        .map(|r| ap::Radio {
            band: if r.band == WifiBand::Ghz2 { ap::Band::Ghz2 } else { ap::Band::Ghz5 },
            channel: r.channel,
            width: r.width,
            power: match r.power {
                None => ap::Power::Auto,
                Some(WifiPower::Low) => ap::Power::Low,
                Some(WifiPower::Medium) => ap::Power::Medium,
                Some(WifiPower::High) => ap::Power::High,
            },
        })
        .collect();
    // Another channel than the config's (§28).
    for (band, code) in [(ap::Band::Ghz2, Band::G2), (ap::Band::Ghz5, Band::G5)] {
        let at = radios.iter().position(|r| r.band == band);
        let (set, width) = at.map_or((None, None), |i| (radios[i].channel, radios[i].width));
        if let Some(c) = chosen(code, set).filter(|c| channel::ok(code, *c, width)) {
            match at {
                Some(i) => radios[i].channel = Some(c),
                None => radios.push(ap::Radio { band, channel: Some(c), width: None, power: ap::Power::Auto }),
            }
        }
    }
    // Saved with one ([`::config::Config::generate_mesh`]); without: refused for its password.
    let link = u.mesh.as_ref().map_or(("vwire", None), |m| (m.ssid.as_str(), m.password.as_deref()));
    let mesh = (dev.mesh_parent || dev.mesh_connect).then_some(ap::Mesh { ssid: link.0, password: link.1, connect: dev.mesh_connect });
    let refuse: Vec<Mac> = dev.refuse.iter().map(|m| m.0).collect();
    ap::plan(report, site, &ap::Wishes { country, wifis: &wifis, radios: &radios, mesh, group, refuse: &refuse }, login).map_err(|e| format!("{e}"))
}

/// The router's address in this network.
fn router_in(lans: &[config::Lan], network: &str) -> IpAddr {
    IpAddr::V4(lans.iter().find(|n| n.name == network).map_or(Ipv4Addr::UNSPECIFIED, |n| n.addr))
}

fn on_port(lans: &[config::Lan], port: usize) -> Vec<switch::Net<'_>> {
    lans.iter().filter(|n| n.port == port).map(|n| switch::Net { name: &n.name, vlan: n.vid }).collect()
}

impl Unifi {
    pub fn new(hosts: &mut [HostIf], links: &[usize]) -> Unifi {
        let mut me = Unifi { control: Control::new(Vec::new()), no_keys: Some("no store".into()), save_at: None, nets: Vec::new(), problems: BTreeMap::new(), moves: BTreeMap::new(), second: BTreeMap::new(), firsts: BTreeMap::new(), no_uplink: BTreeMap::new(), ap_keys: ApKeys::default(), seen: history::Seen::default(), flows: history::FlowLog::default(), roam: Roam::default(), roam_ms: 0, sent_away: BTreeMap::new(), blocked: (Vec::new(), 0), choose_ms: CHOOSE_MS, air: history::AirLog::default(), warn: Watch::default(), warn_ms: 0, on_ms: None, reports: 0, announcements: 0, firmware: Firmware::new() };
        local::ping_bind(PING_IDENT);
        me.reconfigure(hosts, links);
        me
    }

    /// The devices from before the restart, before the first [`Self::step`].
    pub fn restore(&mut self, keys: Result<Vec<Saved>, String>) {
        match keys {
            Ok(d) => {
                if !d.is_empty() {
                    println!("  unifi           : {} devices adopted", d.len());
                }
                (self.control, self.no_keys) = (Control::new(d), None);
            }
            Err(e) => {
                println!("  unifi           : the devices' keys are not readable ({e}): nothing is adopted or changed");
                self.no_keys = Some(e);
            }
        }
    }

    /// Those kept away before the restart: let in with the next reports.
    /// After [`Self::restore`].
    pub fn restore_blocked(&mut self, list: Vec<(Mac, Mac)>) {
        for (ap, client) in &list {
            self.control.let_in(*ap, *client, now());
        }
        self.blocked = (list, 0);
    }

    /// To be stored now, before an access point hears of it; answer with
    /// [`Self::blocked_stored`].
    pub fn unsaved_blocked(&self) -> Option<Vec<(Mac, Mac)>> {
        let list = self.control.blocked();
        (self.no_keys.is_none() && list != self.blocked.0 && now_ms() >= self.blocked.1).then_some(list)
    }

    /// [`Self::unsaved`] or [`Self::unsaved_blocked`] has something.
    pub fn to_store(&self) -> bool {
        self.save_at.is_some_and(|t| now_ms() >= t) || self.unsaved_blocked().is_some()
    }

    pub fn blocked_stored(&mut self, list: Vec<(Mac, Mac)>, r: Result<(), String>) {
        match r {
            Ok(()) => self.blocked = (list, 0),
            Err(e) => {
                println!("  unifi           : storing the clients kept away: {e}");
                self.blocked.1 = now_ms() + SAVE_AGAIN_MS;
            }
        }
    }

    pub fn saved(&self) -> Vec<Saved> {
        self.control.saved().cloned().collect()
    }

    /// What `act` on a device makes of the devices: store its keys, then
    /// [`Self::commit`] it. Nothing changes here, so a key that could not be
    /// stored is never sent.
    pub fn plan(&self, act: UnifiAct, mac: Mac, key: Option<Key>) -> Result<Control, String> {
        if let Some(why) = &self.no_keys {
            return Err(format!("the devices' keys cannot be stored: {why}"));
        }
        let mut c = self.control.clone();
        let r = match act {
            UnifiAct::Adopt if self.nets.is_empty() => return Err("UniFi devices are off".into()),
            UnifiAct::Adopt => c.adopt(mac, random(), now()),
            // Without a key: refused before.
            UnifiAct::Take => key.map_or(Err(ControlError::FactoryKey), |k| c.take(mac, k, now())),
            // Answered without a change (`Self::settings_json`).
            UnifiAct::Settings => Ok(()),
            UnifiAct::Forget => c.leave(mac),
            UnifiAct::Drop if c.forget(mac) => Ok(()),
            UnifiAct::Drop => Err(ControlError::Unknown),
            UnifiAct::Retry => c.retry(mac),
            // No key changes, so nothing is stored for it.
            UnifiAct::Kick(client) => c.kick(mac, client),
            UnifiAct::Away(client) => c.keep_away(mac, client, now()),
            UnifiAct::Restart => c.restart(mac, now()),
            UnifiAct::Locate(on) => c.locate(mac, on, now()),
            UnifiAct::Power(port) => {
                let up = c.device(mac).map(|d| self.uplinks(d)).unwrap_or_default();
                c.power_cycle(mac, port, &up, now())
            }
        };
        r.map(|()| c).map_err(|e| match e {
            ControlError::Full => format!("at most {} devices", unifi_control::MAX_DEVICES),
            ControlError::Unknown => format!("{}: not one of this router's devices", mac_text(mac)),
            ControlError::NotForeign => {
                format!("{}: no device of another controller that reported here in the last 2 minutes", mac_text(mac))
            }
            ControlError::NoClient => "that client is not connected to this access point any more".into(),
            ControlError::Away => "it does not report to this router now: try again once it does".into(),
            ControlError::Updating => "it is being changed right now: try again once that is done".into(),
            ControlError::NoPower => "that port supplies no power now, or leads to this router".into(),
            ControlError::Busy => "too many clients at once: try again in a minute".into(),
            ControlError::FactoryKey => "that is the key of every device in factory state".into(),
            ControlError::NotWaiting => {
                format!("{}: not seen in factory state in the last 2 minutes", mac_text(mac))
            }
        })
    }

    /// A switch's ports towards this router.
    fn uplinks(&self, d: &unifi_control::Device) -> Vec<u8> {
        let router = d.place.as_ref().and_then(|p| self.nets.iter().find(|n| n.name == p.network)).map_or([0; 6], |n| n.mac);
        d.report.as_ref().map(|r| switch::uplinks(r, router)).unwrap_or_default()
    }

    /// With a backup's devices ([`Control::merge`]).
    pub fn plan_restore(&self, devices: &[Saved]) -> Result<Control, String> {
        if let Some(why) = &self.no_keys {
            return Err(format!("the UniFi devices' keys cannot be stored: {why}"));
        }
        let mut c = self.control.clone();
        c.merge(devices).map_err(|_| format!("more than {} UniFi devices", unifi_control::MAX_DEVICES))?;
        Ok(c)
    }

    pub fn commit(&mut self, c: Control) {
        if c.devices().any(unifi_control::Device::restarting) {
            self.warn.expect(now_ms());
        }
        self.control = c;
    }

    /// Keys to store now; answer with [`Self::stored`].
    pub fn unsaved(&self) -> Option<Vec<Saved>> {
        self.save_at.filter(|&t| now_ms() >= t).map(|_| self.saved())
    }

    pub fn stored(&mut self, r: Result<(), String>) {
        self.save_at = r.err().map(|e| {
            println!("  unifi           : storing the devices' keys: {e}");
            now_ms() + SAVE_AGAIN_MS
        });
    }

    /// Follows the config; network `k` of `config::networks` is on
    /// `hosts[links[k]]`.
    pub fn reconfigure(&mut self, hosts: &mut [HostIf], links: &[usize]) {
        let want: Vec<(String, IpAddr, usize)> = config::networks()
            .into_iter()
            .zip(links)
            .filter(|(n, _)| n.unifi)
            .map(|(n, &l)| (n.name, IpAddr::V4(n.addr), l))
            .collect();
        // Closed first: a link may change its network.
        for net in core::mem::take(&mut self.nets) {
            if want.iter().any(|(n, r, l)| *n == net.name && *r == net.router && *l == net.host) {
                self.nets.push(net);
            } else {
                println!("  unifi           : {}: off", net.name);
                let sockets = &mut hosts[net.host].tcp;
                net.close(sockets);
            }
        }
        for (name, router, link) in &want {
            if !self.nets.iter().any(|n| n.host == *link) {
                self.nets.push(Net::open(name, *router, *link, &mut hosts[*link]));
            }
        }
        self.firmware.reconfigure(config::get().unifi.firmware_check(), &mut hosts[0]);
        let macs: Vec<Mac> = self.control.devices().map(|d| d.mac()).collect();
        for mac in macs {
            self.configure(mac);
        }
    }

    /// What the config says for this device, for its next report.
    fn configure(&mut self, mac: Mac) {
        self.problems.remove(&mac);
        self.moves.remove(&mac);
        self.firsts.remove(&mac);
        let c = config::get();
        let Some(dev) = c.unifi.devices.iter().find(|d| d.mac.0 == mac) else {
            return self.control.unconfigure(mac);
        };
        self.control.leds(mac, dev.leds);
        let report = self.control.device(mac).and_then(|d| d.report.as_ref());
        let is_ap = report.is_some_and(|r| ap::support(&r.model, &r.version).is_some());
        let untested = report.and_then(support).is_some_and(|s| s == Support::Untested);
        if untested && !dev.untested {
            self.control.unconfigure(mac);
            self.problems.insert(mac, "LeatOS was never tried with this model".into());
            return;
        }
        let check = self.control.first(mac, untested, now());
        let only_defaults = check.as_ref().is_some_and(|c| c.defaults_only);
        if let Some(check) = check {
            self.firsts.insert(mac, check);
        }
        let Some(d) = self.control.device(mac) else { return };
        let (Some(report), Some(place), tagged) = (&d.report, &d.place, d.tagged()) else { return };
        let lans = config::networks();
        let Some(here) = lans.iter().find(|n| n.name == place.network) else { return };
        let nets = on_port(&lans, here.port);
        if is_ap {
            let hash = c.unifi.ssh_password_hash.as_deref().filter(|h| !h.is_empty());
            let management = dev.management.as_deref().filter(|_| !only_defaults);
            // Asked again after each report, so it is not old.
            let target = management.or_else(|| nets.iter().find(|n| n.vlan == 0).map(|n| n.name));
            let reached = self.second.get(&mac).is_some_and(|(net, _, at)| Some(net.as_str()) == target && at.is_some_and(|t| now_ms().saturating_sub(t) < REACHED_MS));
            let site = ap::Site { here: &here.name, nets: &nets, foreign: d.foreign(), tagged, management, reached };
            let Some(key) = self.control.saved().find(|s| s.mac == mac).map(|s| s.key) else { return };
            let locked = auth::crypt::locked(key.bytes());
            let login = Login { name: USER, password_hash: hash.unwrap_or(&locked) };
            let group = self.ap_keys.group(&c.unifi, key.bytes());
            let chosen = |band, set: Option<u8>| {
                let may = match c.unifi.choose_channels {
                    None => false,
                    Some(ChooseChannels::Automatic) => set.is_none(),
                    Some(ChooseChannels::All) => true,
                };
                self.air.choices.chosen(mac, band, set).filter(|_| may && !(band == Band::G5 && (dev.mesh_parent || dev.mesh_connect)))
            };
            let sent = matches!(d.delivery(), Some(Delivery::Sent(_) | Delivery::Failed));
            let mut plan = |site| ap_plan(&c.unifi, dev, report, site, login, only_defaults, (&mut self.ap_keys.roaming, group, &chosen));
            // Nobody asks it at its second address while it moves.
            let there = if sent && !reached { plan(ap::Site { reached: true, ..site }).ok().filter(|p| self.control.moving(mac, &p.cfg, router_in(&lans, &p.network))) } else { None };
            match there.map_or_else(|| plan(site), Ok) {
                Ok(plan) => self.send(mac, plan, &here.name, &lans),
                Err(why) => {
                    self.control.unconfigure(mac);
                    self.problems.insert(mac, why);
                }
            }
            return;
        }
        let wishes: Vec<switch::Wish> = dev
            .ports
            .iter()
            .filter(|_| !only_defaults)
            .map(|p| switch::Wish {
                idx: p.port,
                name: p.name.clone(),
                enabled: p.enabled,
                network: p.network.clone(),
                tagged: p.tagged.clone(),
                poe: p.poe,
            })
            .collect();
        let mut stp = switch::Stp::default();
        if !only_defaults {
            stp = switch::Stp { on: dev.spanning_tree, priority: dev.spanning_tree_priority.unwrap_or(stp.priority) };
        }
        let hash = c.unifi.ssh_password_hash.as_deref().filter(|h| !h.is_empty());
        // Without a password: a login nobody can use ([`Login`]).
        let Some(key) = self.control.saved().find(|s| s.mac == mac).map(|s| s.key) else { return };
        let locked = auth::crypt::locked(key.bytes());
        let login = Login { name: USER, password_hash: hash.unwrap_or(&locked) };
        let Some(router) = self.nets.iter().find(|n| n.name == here.name).map(|n| n.mac) else { return };
        let site = switch::Site { here: &here.name, nets: &nets, router, tagged, foreign: d.foreign(), reached: false };
        let plan = |site| switch::plan(report, site, stp, dev.management.as_deref().filter(|_| !only_defaults), &wishes, login);
        // It hears the router there only while that is asked for.
        let sent = matches!(d.delivery(), Some(Delivery::Sent(_) | Delivery::Failed));
        let there = if sent { plan(switch::Site { reached: true, ..site }).ok().filter(|p| self.control.moving(mac, &p.cfg, router_in(&lans, &p.network))) } else { None };
        let plan = there.map_or_else(|| plan(site), Ok);
        if matches!(plan, Err(switch::PlanError::NoUplink | switch::PlanError::Unclear)) {
            let since = *self.no_uplink.entry(mac).or_insert_with(now_ms);
            if now_ms().saturating_sub(since) < UPLINK_MS {
                return; // what it was given before stays
            }
        } else {
            self.no_uplink.remove(&mac);
        }
        match plan {
            Ok(plan) => self.send(mac, plan, &here.name, &lans),
            Err(e) => {
                self.control.unconfigure(mac);
                self.problems.insert(mac, format!("{e}"));
            }
        }
    }

    /// A plan for a device that reports from `here`, for its next report.
    fn send(&mut self, mac: Mac, plan: switch::Plan, here: &str, lans: &[config::Lan]) {
        // Where it shall report: only if it can.
        let Some(to) = lans.iter().find(|n| n.name == plan.network && n.unifi) else {
            self.control.unconfigure(mac);
            self.problems.insert(mac, format!("the zone of {} does not allow \"unifi\"", plan.network));
            return;
        };
        if let Some((name, vlan)) = plan.waits_for {
            self.moves.insert(mac, (name, Some(vlan)));
        } else if plan.network != here {
            self.moves.insert(mac, (plan.network, None));
        }
        // Known: it is in `devices`.
        let _ = self.control.configure(mac, plan.cfg, IpAddr::V4(to.addr));
    }

    /// Asks an access point at its second address in `network`, once it has
    /// one ([`ap::plan`]).
    fn ping(&mut self, sh: &Shared, mac: Mac, network: &str, address: Option<Ipv4Addr>) {
        let net = self.nets.iter().find(|n| n.name == network);
        let (Some(n), Some(a)) = (net, address.map(IpAddr::V4)) else {
            self.second.remove(&mac);
            return;
        };
        let e = self.second.entry(mac).or_insert_with(|| (network.into(), a, None));
        if (e.0.as_str(), e.1) != (network, a) {
            *e = (network.into(), a, None);
        }
        local::send_echo(sh, n.host as fwd::IfIndex, n.router, a, PING_IDENT, 0, b"leatos unifi");
    }

    /// Broadcasts on a network: a switch there hears the router's address. An
    /// ARP request too: a USW Lite 8 PoE learns from the other one as well, but
    /// its reports go on saying that it heard the router long ago.
    fn probe(&self, sh: &Shared, network: &str) {
        let Some(n) = self.nets.iter().find(|n| n.name == network) else { return };
        let IpAddr::V4(src) = n.router else { return };
        let e = Ends::V4(fwd::udp::Ends { src, dst: Ipv4Addr::BROADCAST, sport: discovery::PORT, dport: discovery::PORT });
        // The question for UniFi devices, which they answer with an announcement.
        local::send(sh, n.host as fwd::IfIndex, &e, fwd::udp::TTL, &[1, 0, 0, 0]);
        local::announce(sh, n.host as fwd::IfIndex);
    }

    /// `lease`: the address a device has by DHCP in a network.
    pub fn step(&mut self, hosts: &mut [HostIf], sh: &Shared, lease: &dyn Fn(Mac, &str) -> Option<Ipv4Addr>) {
        self.control.expire(now());
        while let Some(p) = local::ping_recv(PING_IDENT) {
            for s in self.second.values_mut().filter(|s| s.1 == p.from) {
                s.2 = Some(now_ms());
            }
        }
        let mut reported = Vec::new();
        for net in &mut self.nets {
            net.mac = hosts[net.host].mac;
            while let Some(d) = local::recv(net.host as fwd::IfIndex, discovery::PORT) {
                let ip = match d.ends {
                    Ends::V4(e) => IpAddr::V4(e.src),
                    Ends::V6(e) => IpAddr::V6(e.src),
                };
                if let Some(a) = discovery::parse(&d.payload) {
                    self.announcements += 1;
                    let place = Place { ip, network: net.name.clone(), router: net.router };
                    self.control.announced(a, place, now());
                }
            }
            let sockets = &mut hosts[net.host].tcp;
            for c in &mut net.conns {
                let s = sockets.get_mut(c.sock);
                if !s.is_open() {
                    let _ = s.listen(INFORM_PORT);
                    *c = Conn::new(c.sock);
                    continue;
                }
                if s.state() == State::Listen {
                    continue;
                }
                let since = *c.taken.get_or_insert_with(now_ms);
                if now_ms().saturating_sub(since) >= HARD_MS {
                    s.abort();
                    continue;
                }
                c.source = s.remote_endpoint().map(|r| r.ip());
                if let (Some(report), Some(ip)) = (c.read(s), c.source) {
                    self.reports += 1;
                    let place = Place { ip, network: net.name.clone(), router: net.router };
                    let now = now();
                    let a = self.control.inform(&report, place, random(), now);
                    // What changes here is safe to lose: the device's next
                    // report after a restart says it again.
                    if a.save && self.no_keys.is_none() {
                        self.save_at = Some(0);
                    }
                    // Not one that only names the device: nothing new is known then.
                    if let Ok(mac) = Packet::parse(&report).map(|p| p.mac())
                        && self.control.device(mac).is_some_and(|d| d.seen_ms == Some(now.mono_ms))
                        && !reported.contains(&mac)
                    {
                        reported.push(mac);
                    }
                    match a.body {
                        Some(b) => c.answer(200, &b),
                        None => c.answer(404, b""),
                    }
                }
                // The client is gone or done without a whole request.
                if c.out.is_none() && !s.may_recv() && !s.can_recv() && s.state() == State::CloseWait {
                    s.abort();
                }
                c.flush(s);
            }
            net.keep_one_listening(sockets);
        }
        if !reported.is_empty() {
            self.firmware.models(self.control.devices().filter_map(|d| Some(d.report.as_ref()?.model.as_str())).collect());
        }
        for mac in reported {
            if self.control.device(mac).is_some() {
                self.configure(mac);
            }
            if let Some(d) = self.control.device(mac)
                && let (Some(r), Some(t)) = (&d.report, d.seen_ms)
            {
                self.flows.note(mac, r, &d.speeds, t);
            }
            if let Some(d) = self.control.device(mac)
                && let (Some(r), Some(t)) = (&d.report, d.wifi_ms)
                && d.seen_ms == Some(t)
            {
                self.seen.note(mac, &r.wifis, t);
                self.air.note(mac, r, t);
            }
            let is_ap = |r: &unifi_proto::Report| ap::support(&r.model, &r.version).is_some();
            match self.moves.get(&mac).cloned() {
                Some((name, Some(_))) if self.control.device(mac).and_then(|d| d.report.as_ref()).is_some_and(is_ap) => {
                    self.ping(sh, mac, &name, lease(mac, &name));
                }
                Some((name, Some(_))) => self.probe(sh, &name),
                _ => {}
            }
        }
        self.roam();
        self.choose();
        self.watch();
    }

    /// An access point refuses a client only when it connects: one that is
    /// still there is disconnected. A few times at most, should it be let in
    /// all the same.
    fn send_away(&mut self, now: u64) {
        self.sent_away.retain(|(ap, client), _| refused(*ap).contains(client));
        let mut there = Vec::new();
        for d in self.control.devices().filter(|d| d.delivery() == Some(Delivery::Applied) && d.wifi_ms.is_some_and(|t| now.saturating_sub(t) < ROAM_MS * 2)) {
            let list = refused(d.mac());
            let on = d.report.iter().flat_map(|r| &r.wifis).filter(|w| w.usage == "user").flat_map(|w| &w.clients);
            there.extend(on.filter(|c| list.contains(&c.mac)).map(|c| (d.mac(), c.mac)));
        }
        for (ap, client) in there {
            let (last, times) = self.sent_away.get(&(ap, client)).copied().unwrap_or((0, 0));
            if times < AWAY_TIMES && (times == 0 || now.saturating_sub(last) >= AWAY_MS) && self.control.kick(ap, client).is_ok() {
                self.sent_away.insert((ap, client), (now, times + 1));
                println!("  unifi           : {} disconnected from {}, which it is not to use", mac_text(client), self.name(ap));
            }
        }
    }

    /// Its name in the config, else its own.
    fn name(&self, mac: Mac) -> String {
        let named = config::get().unifi.devices.iter().find(|c| c.mac.0 == mac).map(|c| c.name.clone());
        let own = || self.control.device(mac).and_then(|d| d.report.as_ref()).map(|r| r.hostname.clone());
        named.filter(|n| !n.is_empty()).or_else(own).filter(|n| !n.is_empty()).unwrap_or_else(|| mac_text(mac))
    }

    /// Looks for problems of the devices; the log says what began and ended.
    fn watch(&mut self) {
        let now = now_ms();
        if self.nets.is_empty() {
            (self.on_ms, self.warn_ms) = (None, 0);
            self.warn.step(&[], now);
            return;
        }
        let on = *self.on_ms.get_or_insert(now);
        if now < self.warn_ms {
            return;
        }
        self.warn_ms = now + WARN_MS;
        let ours: Vec<_> = self.control.devices().filter(|d| d.adopted() && !d.leaving() && !d.reset).map(|d| (d, self.uplinks(d))).collect();
        let macs: Vec<Mac> = self.control.devices().map(|d| d.mac()).collect();
        let links: Vec<Vec<u8>> = ours
            .iter()
            .map(|(d, up)| {
                let known = macs.iter().copied().collect();
                let Some(r) = &d.report else { return Vec::new() };
                r.ports.iter().filter(|p| up.contains(&p.idx) || switch::connected(r, p, up, &known).iter().any(|m| macs.contains(m))).map(|p| p.idx).collect()
            })
            .collect();
        let looks: Vec<warn::Look> = ours
            .iter()
            .zip(&links)
            .map(|((d, _), links)| {
                warn::Look {
                    mac: d.mac(),
                    seen_ms: Some(d.seen_ms.unwrap_or(0).max(on)),
                    report: d.report.as_ref(),
                    links,
                    config_bad: matches!(self.config_state(d).0, "refused" | "failed" | "lost"),
                    cable: config::get().unifi.devices.iter().any(|c| c.mac.0 == d.mac() && !c.mesh_connect),
                }
            })
            .collect();
        for p in self.warn.step(&looks, now) {
            let port = if p.port > 0 { format!(", port {}", p.port) } else { String::new() };
            let what = match p.what {
                What::Offline => "does not report".into(),
                What::Restarted => format!("restarted by itself, up {} s before", p.a),
                What::Hot => "too hot".into(),
                What::Config => "its configuration is not in place".into(),
                What::ByRadio => "its cable does not work, it uses the mesh".into(),
                What::Errors => format!("{} damaged packets in an hour", p.a),
                What::Drops => format!("link lost {} times in an hour", p.a),
                What::Blocked => "blocked by the spanning tree: there is another way (a loop)".into(),
                What::Slow => format!("link at {} Mbit/s, {} before", p.a, p.b),
            };
            let over = if p.until_ms.is_some() && p.what != What::Restarted { " (over)" } else { "" };
            println!("  unifi           : {}{port}: {what}{over}", self.name(p.device));
        }
    }

    /// `/api/status` `unifi.problems`: those now, then the last ones.
    fn problems_json(&self) -> String {
        let now = now_ms();
        let ago = |t: u64| now.saturating_sub(t) / 1000;
        let of = |p: &Problem| {
            format!(
                "{{\"what\":\"{}\",\"device\":\"{}\",\"port\":{},\"from_s\":{},\"to_s\":{},\"a\":{},\"b\":{}}}",
                p.what.name(),
                mac_text(p.device),
                p.port,
                ago(p.since_ms),
                p.until_ms.map_or("null".into(), |t| format!("{}", ago(t))),
                p.a,
                p.b
            )
        };
        self.warn.current().chain(self.warn.past()).map(of).collect::<Vec<_>>().join(",")
    }

    /// `/api/unifi/traffic`: what is known of a device, and one of it (`of`,
    /// by default all together). Each step: seconds ago it began, how many
    /// of it were measured, then bit/s down and up: average, highest.
    pub fn traffic_json(&self, mac: Mac, query: &str) -> String {
        let now = now_ms().cast_signed();
        let of = query_param(query, "of").unwrap_or_else(|| "all".into());
        let fine = query_param(query, "range").as_deref() == Some("day");
        // Asked to be deleted: gone at once.
        let none = Flows::default();
        let flows = if self.flows.clearing() { &none } else { &self.flows.history };
        let known: Vec<String> = flows.of(mac).map(|o| json_str(&o.id())).collect();
        let steps: Vec<String> = flows
            .steps(mac, &of, fine)
            .iter()
            .map(|s| {
                let ((down, up), (high_down, high_up)) = (s.bps(), s.peak());
                format!("[{},{},{down},{up},{high_down},{high_up}]", (now - s.at_ms).max(0) / 1000, s.ms / 1000)
            })
            .collect();
        format!("{{\"saved\":{},\"of\":[{}],\"steps\":[{}]}}", self.flows.saved(), known.join(","), steps.join(","))
    }

    /// `/api/unifi/hosts`: the clients at the ports of the switches, by
    /// cable only: switch, port, VLAN (1: the switch's untagged one), seconds ago.
    pub fn hosts_json(&self) -> String {
        let now = now();
        let switches: Vec<switch::Place<'_>> = self
            .control
            .devices()
            .filter_map(|d| d.report.as_ref().filter(|r| switch::switch(r).is_some()).map(|report| switch::Place { report, uplinks: self.uplinks(d) }))
            .collect();
        let unifi: Vec<Mac> = self.control.devices().map(|d| d.mac()).chain(self.control.others(now).map(|o| o.mac)).collect();
        let not: BTreeSet<Mac> = self.nets.iter().map(|n| n.mac).collect();
        // Clients of the Wi-Fi: when they were last there.
        let wifi: BTreeMap<Mac, u32> = self
            .seen
            .history
            .clients()
            .filter_map(|(m, stays)| stays.iter().map(|s| s.to_ms).max().map(|t| (m, now.mono_ms.cast_signed().saturating_sub(t).max(0) / 1000)))
            .map(|(m, ago)| (m, u32::try_from(ago).unwrap_or(u32::MAX)))
            .collect();
        let hide = |h: &Host| not.contains(&h.mac) || unifi.iter().any(|&m| switch::same_device(h, m)) || wifi.get(&h.mac).is_some_and(|&ago| switch::by_wifi(h, ago));
        let list: Vec<String> = switches
            .iter()
            .flat_map(|s| {
                let at = mac_text(s.report.mac);
                // Heard by its last report, so long ago.
                let since = self.control.device(s.report.mac).and_then(|d| d.seen_ms).map_or(0, |t| now.mono_ms.saturating_sub(t) / 1000);
                let of = move |(port, h): (u8, &Host)| {
                    let age = u64::from(h.age_secs) + since;
                    format!("{{\"at\":\"{at}\",\"port\":{port},\"mac\":\"{}\",\"ip\":{},\"vlan\":{},\"age_s\":{age}}}", mac_text(h.mac), json_str(&h.ip), h.vlan)
                };
                switch::clients(s, &switches, hide).into_iter().map(of)
            })
            .collect();
        format!("{{\"hosts\":[{}]}}", list.join(","))
    }

    /// `/api/unifi/air`: how busy the channels were. Each entry: seconds
    /// ago, channel, its width, in use, by others (percent).
    pub fn air_json(&self) -> String {
        let now = now_ms().cast_signed();
        let radios: Vec<String> = self
            .air
            .air
            .radios()
            .map(|(ap, band, hours)| {
                let hours: Vec<String> = hours
                    .iter()
                    .map(|h| format!("[{},{},{},{},{}]", (now - h.at_ms) / 1000, h.channel, h.width, h.busy(), h.others()))
                    .collect();
                format!("{{\"mac\":\"{}\",\"band\":\"{}\",\"hours\":[{}]}}", mac_text(ap), band.name(), hours.join(","))
            })
            .collect();
        // What is thought of each, while the router may choose.
        let c = config::get();
        let mut why = Vec::new();
        let mut unix = None;
        if c.unifi.choose_channels.is_some() {
            unix = crate::wallclock::now().map(|t| t.0 / 1_000_000_000);
            let looks = looks(&self.control, &c.unifi);
            for l in &looks {
                let (code, more) = match self.air.choices.why(l, &looks, &self.air.air, now_ms(), unix.unwrap_or(0)) {
                    Why::Mesh => ("mesh", String::new()),
                    Why::Set => ("set", String::new()),
                    Why::Trying => ("trying", String::new()),
                    Why::Few(h) => ("few", format!(",\"hours\":{h}")),
                    Why::Fine => ("fine", String::new()),
                    Why::Shares(o) => ("shares", format!(",\"with\":\"{}\"", mac_text(o))),
                    Why::NoFree => ("none", String::new()),
                    Why::Next(to) => ("next", format!(",\"to\":{to}")),
                };
                why.push(format!("{{\"mac\":\"{}\",\"band\":\"{}\",\"why\":\"{code}\"{more}}}", mac_text(l.ap), l.band.name()));
            }
        }
        let num = |v: Option<u8>| v.map_or("null".into(), |v| format!("{v}"));
        let changes: Vec<String> = self
            .air
            .choices
            .changes()
            .iter()
            .filter_map(|s| {
                let ago = (unix? - s.at).max(0);
                let outcome = match s.outcome {
                    channel::Outcome::Open => "open",
                    channel::Outcome::Better => "better",
                    channel::Outcome::Undone => "undone",
                    channel::Outcome::Dropped => "dropped",
                };
                Some(format!(
                    "{{\"mac\":\"{}\",\"band\":\"{}\",\"ago_s\":{ago},\"from\":{},\"to\":{},\"before\":{},\"after\":{},\"outcome\":\"{outcome}\"}}",
                    mac_text(s.ap),
                    s.band.name(),
                    s.from,
                    s.to,
                    s.before,
                    num(s.after)
                ))
            })
            .collect();
        format!("{{\"saved\":{},\"radios\":[{}],\"choose\":[{}],\"changes\":[{}]}}", self.air.saved(), radios.join(","), why.join(","), changes.join(","))
    }

    /// `/api/unifi/channels`: what each radio of the access points hears.
    pub fn channels_json(&self) -> String {
        let mut list = Vec::new();
        for (d, r) in self.control.devices().filter_map(|d| Some((d, d.report.as_ref()?))) {
            for radio in &r.radios {
                let heard: Vec<String> = radio
                    .heard
                    .iter()
                    .filter(|h| h.channel > 0)
                    .map(|h| {
                        format!(
                            "{{\"ssid\":{},\"bssid\":\"{}\",\"channel\":{},\"width\":{},\"signal\":{},\"age_s\":{}}}",
                            json_str(&h.ssid),
                            mac_text(h.bssid),
                            h.channel,
                            h.width,
                            h.signal,
                            h.age_secs
                        )
                    })
                    .collect();
                let measured: Vec<String> = radio.measured.iter().filter(|m| m.channel > 0).map(|m| format!("[{},{},{}]", m.channel, m.width, m.busy)).collect();
                list.push(format!(
                    "{{\"mac\":\"{}\",\"band\":{},\"heard\":[{}],\"measured\":[{}],\"measured_s\":{}}}",
                    mac_text(d.mac()),
                    json_str(&radio.band),
                    heard.join(","),
                    measured.join(","),
                    radio.measured_secs
                ));
            }
        }
        format!("{{\"radios\":[{}]}}", list.join(","))
    }

    /// Another channel for a radio that others leave little room
    /// (`unifi.choose_channels`), at night.
    fn choose(&mut self) {
        let now = now_ms();
        if now < self.choose_ms {
            return;
        }
        self.choose_ms = now + CHOOSE_MS;
        let c = config::get();
        if c.unifi.choose_channels.is_none() {
            // What was chosen before goes: the config's own channels again.
            if self.air.choices.clear() {
                self.air.soon();
            }
            return;
        }
        let Some(unix) = crate::wallclock::now().map(|t| t.0 / 1_000_000_000) else { return };
        // Without a disk a restart would forget what it is to be compared with.
        if !self.air.saved() || !self.air.loaded() || !night(&c.unifi, unix) {
            return;
        }
        let looks = looks(&self.control, &c.unifi);
        let said = self.air.choices.step(&looks, &self.air.air, now, unix);
        for s in &said {
            let band = if s.band == Band::G2 { "2.4" } else { "5" };
            let after = s.after.map_or("never seen there".into(), |a| format!("others used it {a} % of the time"));
            println!(
                "  unifi           : {}, {band} GHz: {}",
                self.name(s.ap),
                match s.outcome {
                    channel::Outcome::Better => format!("channel {} is better than {}: {after}, {} % before", s.to, s.from, s.before),
                    channel::Outcome::Undone => format!("back from channel {} to {}: {after}, {} % before", s.to, s.from, s.before),
                    _ => format!("channel {} instead of {}, which others used {} % of the time", s.to, s.from, s.before),
                }
            );
        }
        if !said.is_empty() {
            self.air.soon();
        }
    }

    /// Clients that are weak where they are and were not elsewhere
    /// (`unifi.reconnect_below`), one at a time.
    fn roam(&mut self) {
        let now = now_ms();
        if now < self.roam_ms {
            return;
        }
        self.roam_ms = now + ROAM_MS;
        let name = |c: &Control, mac: Mac| c.device(mac).and_then(|d| d.report.as_ref()).map(|r| r.hostname.clone()).filter(|n| !n.is_empty()).unwrap_or_else(|| mac_text(mac));
        for (client, t) in self.roam.judge(&self.seen.history, now) {
            let end = match t.outcome {
                Outcome::Better(ap, v) => format!("now at {} with {v} dBm", name(&self.control, ap)),
                Outcome::NotBetter(ap, v) => format!("now at {} with {v} dBm, no better", name(&self.control, ap)),
                Outcome::Same => "at the same access point again".into(),
                Outcome::Gone | Outcome::Open => "not seen again".into(),
            };
            println!("  unifi           : {} after its reconnect: {end}", mac_text(client));
        }
        self.send_away(now);
        let Some(limit) = config::get().unifi.reconnect_below else { return };
        // Those that report, and are not taking a configuration.
        let fresh = |d: &&unifi_control::Device| d.wifi_ms.is_some_and(|t| now.saturating_sub(t) < ON_MS.cast_unsigned()) && !matches!(d.delivery(), Some(Delivery::Sent(_) | Delivery::Waiting));
        let mut aps = Vec::new();
        for d in self.control.devices().filter(fresh) {
            if let Some(r) = &d.report {
                aps.push(roam::Ap { mac: d.mac(), wifis: &r.wifis, up_secs: r.uptime_secs.try_into().unwrap_or(u32::MAX), refuses: refused(d.mac()) });
            }
        }
        let Some((client, t)) = self.roam.pick(&self.seen.history, &aps, limit, now) else { return };
        let asked = if t.away { self.control.keep_away(t.from, client, Now { mono_ms: now, ..self::now() }) } else { self.control.kick(t.from, client) };
        if asked.is_ok() {
            println!(
                "  unifi           : {} {}: {} dBm at {}, {}",
                mac_text(client),
                if t.away { "is kept away for 3 minutes" } else { "reconnects" },
                t.signal,
                name(&self.control, t.from),
                t.hope.map_or("never seen at another one".into(), |h| format!("{} dBm at {} before", t.hoped, name(&self.control, h)))
            );
            self.roam.asked(client, t);
        }
    }

    /// (state, why) of a device's configuration.
    fn config_state(&self, d: &unifi_control::Device) -> (&'static str, Option<String>) {
        if let Some(why) = self.problems.get(&d.mac()) {
            return ("refused", Some(why.clone()));
        }
        let state = match d.delivery() {
            // In the config, but not reported enough yet.
            None if config::get().unifi.devices.iter().any(|c| c.mac.0 == d.mac()) => "waiting",
            None => "none",
            Some(Delivery::Waiting) => "waiting",
            Some(Delivery::Sent(_)) => "sent",
            Some(Delivery::Applied) => "applied",
            Some(Delivery::Failed) => "failed",
        };
        if let (Some(Delivery::Applied), Some(c)) = (d.delivery(), self.firsts.get(&d.mac()))
            && (c.defaults_only || !c.lost.is_empty())
        {
            let list = c.lost.iter().map(|p| format!("{p}")).collect::<Vec<_>>().join(", ");
            return (if c.defaults_only { "first" } else { "lost" }, (!c.lost.is_empty()).then(|| format!("not back since the first configuration (link or power): port {list}")));
        }
        match (d.delivery(), self.moves.get(&d.mac())) {
            // It has all but the move.
            (Some(Delivery::Applied), Some((name, Some(vlan)))) => (
                "checking",
                Some(format!("{name} (VLAN {vlan}) does not reach this device yet: every port on the way must carry it")),
            ),
            (Some(Delivery::Sent(_)), Some((name, None))) => (state, Some(format!("it is moving to {name}"))),
            (Some(Delivery::Failed), Some((name, None))) => (state, Some(format!("it did not report from {name} within 3 minutes"))),
            _ => (state, None),
        }
    }

    /// The untagged network of a switch, which it may not report from.
    fn base(&self, d: &unifi_control::Device) -> Option<String> {
        let (report, place) = d.report.as_ref().zip(d.place.as_ref())?;
        let lans = config::networks();
        let here = lans.iter().find(|n| n.name == place.network)?;
        let nets = on_port(&lans, here.port);
        let router = self.nets.iter().find(|n| n.name == here.name)?.mac;
        let site = switch::Site { here: &here.name, nets: &nets, router, tagged: d.tagged(), foreign: d.foreign(), reached: false };
        site.base(report).map(Into::into)
    }

    /// The same of an access point, as `[unifi]` has them. With the passwords:
    /// whoever asks has just sent them.
    fn wifi_settings_json(&self, mac: Mac, text: &[u8]) -> String {
        let read = || {
            let unknown = import::ImportError::Unknown;
            let d = self.control.device(mac).ok_or(unknown.clone())?;
            let (report, place) = d.report.as_ref().zip(d.place.as_ref()).ok_or(unknown.clone())?;
            let lans = config::networks();
            let here = lans.iter().find(|n| n.name == place.network).ok_or(unknown)?;
            let nets = on_port(&lans, here.port);
            let site = ap::Site { here: &here.name, nets: &nets, foreign: d.foreign(), tagged: d.tagged(), management: None, reached: false };
            import_ap::import(core::str::from_utf8(text).map_err(|_| import::ImportError::Text)?, report, site)
        };
        let i = match read() {
            Ok(i) => i,
            Err(e) => return format!("{{\"ok\":false,\"error\":{}}}", json_str(&format!("{e}"))),
        };
        let wifis: Vec<String> = i
            .wifis
            .iter()
            .map(|w| {
                format!(
                    "{{\"ssid\":{},\"password\":{},\"network\":{},\"bands\":[{}],\"hidden\":{},\"isolated\":{},\"iot\":{}}}",
                    json_str(&w.ssid),
                    json_str(&w.password),
                    json_str(w.network.as_deref().unwrap_or("")),
                    [(w.ghz2, "\"2.4\""), (w.ghz5, "\"5\"")].iter().filter(|b| b.0).map(|b| b.1).collect::<Vec<_>>().join(","),
                    w.hidden,
                    w.isolated,
                    w.iot
                )
            })
            .collect();
        let number = |n: Option<u8>| n.map_or("null".into(), |n| format!("{n}"));
        let radios: Vec<String> = i
            .radios
            .iter()
            .map(|r| {
                format!(
                    "{{\"band\":\"{}\",\"channel\":{},\"width\":{},\"power\":{}}}",
                    if r.band == ap::Band::Ghz2 { "2.4" } else { "5" },
                    number(r.channel),
                    number(r.width),
                    match r.power {
                        ap::Power::Auto => "null",
                        ap::Power::Low => "\"low\"",
                        ap::Power::Medium => "\"medium\"",
                        ap::Power::High => "\"high\"",
                    }
                )
            })
            .collect();
        format!(
            "{{\"ok\":true,\"country\":{},\"wifis\":[{}],\"radios\":[{}],\"mesh\":{},\"connect\":{},\"notes\":[{}]}}",
            i.country.and_then(::config::country_code).map_or("null".into(), json_str),
            wifis.join(","),
            radios.join(","),
            i.mesh.map_or("null".into(), |(s, p)| format!("{{\"ssid\":{},\"password\":{}}}", json_str(&s), json_str(&p))),
            i.connect,
            i.notes.iter().map(|n| json_str(n)).collect::<Vec<_>>().join(",")
        )
    }

    /// The settings another controller gave a switch of ours, from its
    /// configuration file, as `[[unifi.device]]` has them.
    pub fn settings_json(&self, mac: Mac, text: &[u8]) -> String {
        let is_ap = |r: &unifi_proto::Report| ap::support(&r.model, &r.version).is_some();
        if self.control.device(mac).and_then(|d| d.report.as_ref()).is_some_and(is_ap) {
            return self.wifi_settings_json(mac, text);
        }
        let read = || {
            let unknown = import::ImportError::Unknown;
            let d = self.control.device(mac).ok_or(unknown.clone())?;
            let (report, place) = d.report.as_ref().zip(d.place.as_ref()).ok_or(unknown.clone())?;
            let lans = config::networks();
            let here = lans.iter().find(|n| n.name == place.network).ok_or(unknown.clone())?;
            let nets = on_port(&lans, here.port);
            let router = self.nets.iter().find(|n| n.name == here.name).ok_or(unknown)?.mac;
            let site = switch::Site { here: &here.name, nets: &nets, router, tagged: d.tagged(), foreign: d.foreign(), reached: false };
            import::import(core::str::from_utf8(text).map_err(|_| import::ImportError::Text)?, report, site)
        };
        let i = match read() {
            Ok(i) => i,
            Err(e) => return format!("{{\"ok\":false,\"error\":{}}}", json_str(&format!("{e}"))),
        };
        let list = |l: &[String]| l.iter().map(|s| json_str(s)).collect::<Vec<_>>().join(",");
        let ports: Vec<String> = i
            .ports
            .iter()
            .map(|p| {
                format!(
                    "{{\"port\":{},\"name\":{},\"enabled\":{},\"poe\":{},\"network\":{},\"tagged\":{}}}",
                    p.idx,
                    json_str(&p.name),
                    p.enabled,
                    p.poe,
                    json_str(p.network.as_deref().unwrap_or("")),
                    p.tagged.as_ref().map_or("null".into(), |t| format!("[{}]", list(t)))
                )
            })
            .collect();
        format!(
            "{{\"ok\":true,\"management\":{},\"spanning_tree\":{},\"spanning_tree_priority\":{},\"ports\":[{}],\"notes\":[{}]}}",
            json_str(i.management.as_deref().unwrap_or("")),
            i.stp.on,
            i.stp.priority,
            ports.join(","),
            list(&i.notes)
        )
    }

    /// The newest firmware for a device and what leatos could do with it
    /// then; `null`: not known.
    fn release_json(&self, r: &unifi_proto::Report) -> String {
        let Some(n) = self.firmware.release(&r.model) else { return "null".into() };
        let Some(order) = firmware::compare(&r.version, &n.version) else { return "null".into() };
        format!(
            "{{\"version\":{},\"date\":{},\"newer\":{},\"support\":{}}}",
            json_str(&n.version),
            json_str(&n.date),
            order.is_lt(),
            support_json(support_of(&r.model, &n.version))
        )
    }

    /// When [`Self::step`] must run without traffic (ms since boot).
    pub fn next_deadline_ms(&self) -> Option<u64> {
        self.nets.iter().flat_map(|n| &n.conns).filter_map(|c| c.taken).min().map(|t| t + HARD_MS)
    }

    /// `/api/unifi/clients`: each client's last stay; of one (`mac`): all.
    pub fn clients_json(&self, mac: Option<Mac>) -> String {
        let tries = |mac| {
            let of = |t: &roam::Try| {
                let (outcome, ap, signal) = match t.outcome {
                    Outcome::Open => ("open", None, 0),
                    Outcome::Better(ap, v) => ("better", Some(ap), v),
                    Outcome::NotBetter(ap, v) => ("no better", Some(ap), v),
                    Outcome::Same => ("same", None, 0),
                    Outcome::Gone => ("gone", None, 0),
                };
                format!(
                    "{{\"ago_s\":{},\"from\":\"{}\",\"signal\":{},\"hope\":{},\"hoped\":{},\"away\":{},\"outcome\":\"{outcome}\",\"to\":{},\"to_signal\":{signal}}}",
                    now_ms().cast_signed().saturating_sub(t.at_ms).max(0) / 1000,
                    mac_text(t.from),
                    t.signal,
                    t.hope.map_or("null".into(), |h| json_str(&mac_text(h))),
                    t.hoped,
                    t.away,
                    ap.map_or("null".into(), |a| json_str(&mac_text(a)))
                )
            };
            self.roam.tries(mac).iter().map(of).collect::<Vec<_>>().join(",")
        };
        let now = now_ms();
        let ago = |t: i64| now.cast_signed().saturating_sub(t).max(0) / 1000;
        // `last`: it can still be there.
        let stay = |s: &Stay, last: bool| {
            format!(
                "\"ap\":\"{}\",\"ssid\":{},\"band\":{},\"from_s\":{},\"to_s\":{},\"on\":{},\"again\":{},\"signal\":{},\"worst\":{}",
                mac_text(s.ap),
                json_str(&s.ssid),
                json_str(&s.band),
                ago(s.from_ms),
                ago(s.to_ms),
                last && now.cast_signed() - s.to_ms < ON_MS,
                s.again,
                s.signal().map_or("null".into(), |v| format!("{v}")),
                s.worst
            )
        };
        // Asked to be deleted: gone at once.
        let none = History::default();
        let history = if self.seen.clearing() { &none } else { &self.seen.history };
        let list: Vec<String> = if let Some(mac) = mac {
            let stays = history.client(mac).unwrap_or_default();
            let of = |(i, s): (usize, &Stay)| {
                let signals: Vec<String> = s.signals().map(|(t, v)| format!("[{},{v}]", ago(t))).collect();
                format!("{{{},\"signals\":[{}]}}", stay(s, i + 1 == stays.len()), signals.join(","))
            };
            stays.iter().enumerate().map(of).collect()
        } else {
            let of = |(mac, stays): (Mac, &[Stay])| {
                let moves = stays.windows(2).filter(|w| w[0].ap != w[1].ap && now.cast_signed() - w[1].from_ms < DAY_MS).count();
                stays.last().map(|s| format!("{{\"mac\":\"{}\",\"moves\":{moves},{}}}", mac_text(mac), stay(s, true)))
            };
            history.clients().filter_map(of).collect()
        };
        format!("{{\"saved\":{},\"tries\":[{}],\"{}\":[{}]}}", self.seen.saved(), mac.filter(|_| !self.seen.clearing()).map(tries).unwrap_or_default(), if mac.is_some() { "stays" } else { "clients" }, list.join(","))
    }

    /// `/api/status` `unifi`; `null` while it is off.
    pub fn status_json(&self) -> String {
        if self.nets.is_empty() {
            return "null".into();
        }
        let now = now();
        let nets: Vec<String> = self.nets.iter().map(|n| json_str(&n.name)).collect();
        let waiting: Vec<String> = self
            .control
            .others(now)
            .map(|o| {
                format!(
                    "{{\"mac\":\"{}\",\"model\":{},\"version\":{},\"hostname\":{},\"ip\":\"{}\",\"network\":{},\"factory\":{},\"reports\":{},\"seen_s\":{},\"key\":{},\"support\":{}}}",
                    mac_text(o.mac),
                    json_str(&o.model),
                    json_str(&o.version),
                    json_str(&o.hostname),
                    o.place.ip,
                    json_str(&o.place.network),
                    o.factory,
                    o.informs,
                    now.mono_ms.saturating_sub(o.seen_ms) / 1000,
                    // One given to take it over with.
                    match o.key {
                        None => "null",
                        Some((_, false)) => "\"checking\"",
                        Some((_, true)) => "\"wrong\"",
                    },
                    support_json(support_of(&o.model, &o.version))
                )
            })
            .collect();
        let known: BTreeSet<Mac> = self.control.devices().map(|d| d.mac()).chain(self.control.others(now).map(|o| o.mac)).collect();
        let devices: Vec<String> = self
            .control
            .devices()
            .map(|d| {
                let r = d.report.as_ref();
                let text = |f: fn(&unifi_proto::Report) -> &str| json_str(r.map_or("", f));
                let state = match (d.leaving(), d.reset, d.adopted()) {
                    (true, ..) => "leaving",
                    (_, true, _) => "reset",
                    (.., true) => "adopted",
                    _ => "adopting",
                };
                let kind = r.and_then(switch::switch);
                // Its untagged network.
                let base = self.base(d);
                let uplinks = self.uplinks(d);
                // Only what can be set, so of a switch.
                let ports: Vec<String> = r
                    .filter(|_| kind.is_some())
                    .map_or(&[][..], |r| &r.ports)
                    .iter()
                    .map(|p| {
                        // Where its devices are now: what the switch really does.
                        let mut vlans: Vec<u16> = p.hosts.iter().filter(|h| h.age_secs < FRESH_SECS).map(|h| h.vlan).collect();
                        vlans.sort_unstable();
                        vlans.dedup();
                        let at = r.map(|r| switch::connected(r, p, &uplinks, &known)).unwrap_or_default();
                        let at: Vec<String> = at.into_iter().map(|m| format!("\"{}\"", mac_text(m))).collect();
                        format!(
                            "{{\"port\":{},\"up\":{},\"speed\":{},\"uplink\":{},\"hosts\":{},\"vlans\":{vlans:?},\"connected\":[{}],\"blocked\":{},\"bps\":{},\"poe\":{}}}",
                            p.idx,
                            p.up,
                            p.speed,
                            uplinks.contains(&p.idx),
                            p.hosts.len(),
                            at.join(","),
                            p.blocked(),
                            bps_json(d.speeds.port(p.idx, now.mono_ms), uplinks.contains(&p.idx)),
                            // Milliwatts it feeds a device; null: it cannot.
                            if p.poe { format!("{}", p.poe_mw) } else { "null".into() }
                        )
                    })
                    .collect();
                let radios: Vec<String> =
                    r.map_or(&[][..], |r| &r.radios).iter().map(|r| format!("{{\"band\":{},\"busy\":{},\"others\":{}}}", json_str(&r.band), r.air.busy, r.air.others)).collect();
                let wifis: Vec<String> = r.map_or(&[][..], |r| &r.wifis).iter().filter(|w| w.usage != "uplink").map(|w| wifi_json(w, &d.speeds, now.mono_ms)).collect();
                // The parent's end of the mesh link it hangs on.
                let joined = r.and_then(|r| r.wifis.iter().find(|w| w.usage == "uplink" && w.up && w.bssid != [0; 6]));
                let percent = |p: Option<u8>| p.map_or("null".into(), |p| format!("{p}"));
                let (config, problem) = self.config_state(d);
                // What it says of its spanning tree; null: a switch without one, or no switch.
                let stp = r.filter(|r| switch::switch(r).is_some() && switch::has_stp(&r.model)).map_or("null".into(), |r| {
                    let root = r.stp_root.map_or("null".into(), |m| format!("\"{}\"", mac_text(m)));
                    format!("{{\"priority\":{},\"root\":{root}}}", r.stp_priority.map_or("null".into(), |p| format!("{p}")))
                });
                format!(
                    "{{\"mac\":\"{}\",\"support\":{},\"config\":\"{config}\",\"problem\":{},\"base\":{},\"stp\":{stp},\"locating\":{},\"cycling\":{},\"by_radio\":{},\"joined\":{},\"ports\":[{}],\"radios\":[{}],\"wifis\":[{}],\"state\":\"{state}\",\"foreign\":{},\"model\":{},\"version\":{},\"hostname\":{},\"ip\":{},\"network\":{},\"cpu\":{},\"memory\":{},\"memory_mib\":{},\"uptime_s\":{},\"seen_s\":{},\"release\":{}}}",
                    mac_text(d.mac()),
                    support_json(r.and_then(support)),
                    problem.map_or("null".into(), |p| json_str(&p)),
                    base.map_or("null".into(), |b| json_str(&b)),
                    d.locating(),
                    d.power_cycling().map_or("null".into(), |p| format!("{p}")),
                    r.is_some_and(|r| r.uplink.starts_with("vwiresta")),
                    joined.map_or("null".into(), |w| format!("\"{}\"", mac_text(w.bssid))),
                    ports.join(","),
                    radios.join(","),
                    wifis.join(","),
                    d.foreign(),
                    text(|r| &r.model),
                    text(|r| &r.version),
                    text(|r| &r.hostname),
                    d.place.as_ref().map_or("null".into(), |p| format!("\"{}\"", p.ip)),
                    json_str(d.place.as_ref().map_or("", |p| &p.network)),
                    percent(r.and_then(|r| r.load?.cpu)),
                    percent(r.and_then(|r| r.load?.memory)),
                    r.map_or(0, |r| r.memory >> 20),
                    r.map_or(0, |r| r.uptime_secs),
                    d.seen_ms.map_or("null".into(), |t| format!("{}", now.mono_ms.saturating_sub(t) / 1000)),
                    r.map_or("null".into(), |r| self.release_json(r))
                )
            })
            .collect();
        format!(
            "{{\"networks\":[{}],\"can_adopt\":{},\"ssh\":{},\"devices\":[{}],\"problems\":[{}],\"reports\":{},\"announcements\":{},\"waiting\":[{}],\"firmware\":{}}}",
            nets.join(","),
            self.no_keys.is_none(),
            config::get().unifi.ssh_password_hash.is_some(),
            devices.join(","),
            self.problems_json(),
            self.reports,
            self.announcements,
            waiting.join(","),
            self.firmware.json()
        )
    }
}

/// A device's model is known with this firmware, as a switch or an access point.
fn support_of(model: &str, version: &str) -> Option<Support> {
    switch::support(model, version).or_else(|| ap::support(model, version))
}

fn now() -> Now {
    let unix_ms = crate::wallclock::now().map_or(0, |t| (t.0 / 1_000_000).try_into().unwrap_or(0));
    Now { mono_ms: now_ms(), unix_ms }
}
