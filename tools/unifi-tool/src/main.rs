//! `unifi-tool`: tries UniFi devices from a computer, with the crates the
//! router will use (docs/unifi-devices.md, step 3).
//!
//! ```text
//! unifi-tool discover [--secs N]          devices announcing themselves on UDP 10001
//! unifi-tool run --ip A --state DIR [options]
//!                                         the controller on A:8080, until --secs (default 60)
//!   --adopt MAC                           adopt it when it reports with the factory key
//!   --device MAC                          what the options below are for (default: --adopt's)
//!   --vlan V                              a VLAN (repeat)
//!   --port N:U[:T,T..|:all]               port N: VLAN U untagged, T tagged (default: none)
//!   --set KEY=VALUE                       one more line in that configuration, unchecked (repeat)
//!   --management V                        its own address in VLAN V (default: untagged); needs --router
//!   --router A                            it shall report to http://A:8080 from now on (with a
//!                                         configuration): handing it to a router with its key
//!   --raw FILE                            this system.cfg instead, unchecked
//!   --action locate|unlocate|reboot|reset once, with the next report
//!   --until adopted|applied|failed|reset  exit 0 as soon as it is so, 1 if it never was
//! unifi-tool fake --to A:8080 [--mac MAC] [--key HEX (another controller's)] [--refuse] [--sees FILE] [--secs N]
//!                 [--model M] [--ports N] [--poe N] [--down FILE]
//!                                         a device for tests: takes a key and configurations;
//!                                         --sees: lines of MAC VLAN, heard on port 1;
//!                                         --poe: the first N ports can, 2 feeds a device;
//!                                         --down: numbers of ports without a link;
//!                                         a model UAP...: an access point, every second report
//!                                         about an event, without its Wi-Fi
//! ```
//!
//! DIR (mode 700) holds `devices` (the keys: without them a device must be
//! reset by hand) and `ssh-password` (the login given to configured
//! devices, user `leatos`; needs an `openssl` with `passwd -6`).

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use unifi_control::switch::{self, Login, Port, Tagged};
use unifi_control::{Control, Delivery, Now, Place, Saved};
use unifi_proto::cfg::Cfg;
use unifi_proto::packet::{MAX_PACKET, seal_report, seal_report_snappy};
use unifi_proto::{CONTENT_TYPE, INFORM_PATH, INFORM_PORT, Key, Mac, Packet, Reply, Report, discovery, parse_mac};

type Res<T> = Result<T, String>;

const USER: &str = "leatos";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let r = match args.next().as_deref() {
        Some("discover") => discover(args),
        Some("run") => run(args),
        Some("fake") => fake(args),
        _ => Err("usage: unifi-tool discover | run | fake (see the top of its main.rs)".into()),
    };
    match r {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("unifi-tool: {e}");
            ExitCode::from(2)
        }
    }
}

fn mac_text(m: Mac) -> String {
    m.map(|b| format!("{b:02x}")).join(":")
}

fn mac_arg(s: &str) -> Res<Mac> {
    parse_mac(s).ok_or(format!("{s}: not a MAC address"))
}

fn random<const N: usize>() -> Res<[u8; N]> {
    let mut b = [0; N];
    fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).map_err(|e| format!("/dev/urandom: {e}"))?;
    Ok(b)
}

fn value(args: &mut impl Iterator<Item = String>, name: &str) -> Res<String> {
    args.next().ok_or(format!("{name}: value missing"))
}

fn num<T: std::str::FromStr>(s: &str) -> Res<T> {
    s.parse().map_err(|_| format!("{s}: not a valid number"))
}

fn discover(mut args: impl Iterator<Item = String>) -> Res<bool> {
    let mut secs = 25;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--secs" => secs = num(&value(&mut args, &a)?)?,
            _ => return Err(format!("{a}: unknown option")),
        }
    }
    let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, discovery::PORT)).map_err(|e| e.to_string())?;
    // Without the group, broadcasts still arrive.
    let _ = s.join_multicast_v4(&discovery::GROUP, &Ipv4Addr::UNSPECIFIED);
    let end = Instant::now() + Duration::from_secs(secs);
    let mut seen = Vec::new();
    let mut b = [0; 2048];
    while let Some(left) = end.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) {
        s.set_read_timeout(Some(left)).map_err(|e| e.to_string())?;
        let Ok((n, from)) = s.recv_from(&mut b) else { continue };
        let Some(a) = discovery::parse(&b[..n]) else { continue };
        if !seen.contains(&a.mac) {
            seen.push(a.mac);
            println!("{} {} {} {} {:?} factory={}", mac_text(a.mac), from.ip(), a.model, a.version, a.hostname, a.factory);
        }
    }
    Ok(!seen.is_empty())
}

/// The directory with the secrets.
struct State(PathBuf);

impl State {
    fn open(dir: &Path) -> Res<State> {
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        Ok(State(dir.into()))
    }

    /// Complete or not at all: written beside it, then renamed.
    fn write(&self, name: &str, text: &str) -> Res<()> {
        let (to, tmp) = (self.0.join(name), self.0.join(format!("{name}.new")));
        let write = || {
            let mut f = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
            fs::rename(&tmp, &to)
        };
        write().map_err(|e| format!("{}: {e}", to.display()))
    }

    fn read(&self, name: &str) -> Res<Option<String>> {
        match fs::read_to_string(self.0.join(name)) {
            Ok(s) => Ok(Some(s)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{name}: {e}")),
        }
    }

    /// Lines of `MAC key confirmed old-key`, `-` for none.
    fn devices(&self) -> Res<Vec<Saved>> {
        let text = self.read("devices")?.unwrap_or_default();
        let line = |l: &str| {
            let [mac, key, confirmed, old] = l.split(' ').collect::<Vec<_>>().try_into().ok()?;
            Some(Saved {
                mac: parse_mac(mac)?,
                key: Key::from_hex(key)?,
                confirmed: confirmed.parse().ok()?,
                old_key: if old == "-" { None } else { Some(Key::from_hex(old)?) },
                // This tool takes none over.
                foreign: false,
            })
        };
        // Never started without the keys it had.
        text.lines().map(|l| line(l).ok_or("devices: a damaged line".into())).collect()
    }

    fn save(&self, c: &Control) -> Res<()> {
        let line = |s: &Saved| {
            let old = s.old_key.map_or("-".into(), |k| k.to_hex());
            format!("{} {} {} {old}\n", mac_text(s.mac), s.key.to_hex(), s.confirmed)
        };
        self.write("devices", &c.saved().map(line).collect::<String>())
    }

    /// The hash of the devices' SSH password, both made on first use.
    fn login(&self) -> Res<String> {
        if let Some(h) = self.read("ssh-password.hash")? {
            return Ok(h.trim().into());
        }
        let password = Key::new(random()?).to_hex();
        let e = |e: std::io::Error| format!("openssl: {e}");
        let mut p = Command::new("openssl")
            .args(["passwd", "-6", "-stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(e)?;
        p.stdin.take().ok_or("openssl: no input")?.write_all(format!("{password}\n").as_bytes()).map_err(e)?;
        let hash = String::from_utf8_lossy(&p.wait_with_output().map_err(e)?.stdout).trim().to_string();
        if !hash.starts_with("$6$") {
            return Err("this openssl has no passwd -6".into());
        }
        self.write("ssh-password", &format!("{password}\n"))?;
        self.write("ssh-password.hash", &format!("{hash}\n"))?;
        Ok(hash)
    }
}

fn port_arg(s: &str) -> Res<Port> {
    let mut parts = s.split(':');
    let mut next = || parts.next().ok_or(format!("{s}: not N:U[:T,..]"));
    let (idx, untagged) = (num(next()?)?, num(next()?)?);
    let tagged = match next() {
        Err(_) => Tagged::These([].into()),
        Ok("all") => Tagged::All,
        Ok(t) => Tagged::These(t.split(',').map(num).collect::<Res<_>>()?),
    };
    Ok(Port { idx, name: String::new(), enabled: true, untagged, tagged, poe: true })
}

#[derive(Default)]
struct Options {
    adopt: Option<Mac>,
    device: Option<Mac>,
    vlans: Vec<u16>,
    ports: Vec<Port>,
    set: Vec<(String, String)>,
    router: Option<IpAddr>,
    management: Option<u16>,
    raw: Option<Cfg>,
    action: Option<Reply>,
    until: Option<String>,
}

fn run(mut args: impl Iterator<Item = String>) -> Res<bool> {
    let (mut ip, mut dir, mut secs, mut o) = (None, None, 60, Options::default());
    while let Some(a) = args.next() {
        let v = value(&mut args, &a)?;
        match a.as_str() {
            "--ip" => ip = Some(v.parse::<IpAddr>().map_err(|e| format!("{v}: {e}"))?),
            "--state" => dir = Some(PathBuf::from(v)),
            "--secs" => secs = num(&v)?,
            "--adopt" => o.adopt = Some(mac_arg(&v)?),
            "--device" => o.device = Some(mac_arg(&v)?),
            "--vlan" => o.vlans.push(num(&v)?),
            "--port" => o.ports.push(port_arg(&v)?),
            "--management" => o.management = Some(num(&v)?),
            "--router" => o.router = Some(v.parse().map_err(|e| format!("{v}: {e}"))?),
            "--set" => {
                let (k, v) = v.split_once('=').ok_or(format!("{v}: not KEY=VALUE"))?;
                o.set.push((k.into(), v.into()));
            }
            "--raw" => {
                let text = fs::read_to_string(&v).map_err(|e| format!("{v}: {e}"))?;
                o.raw = Some(Cfg::parse(&text).map_err(|e| format!("{v}: {e:?}"))?);
            }
            "--action" => {
                o.action = Some(match v.as_str() {
                    "locate" => Reply::Locate(true),
                    "unlocate" => Reply::Locate(false),
                    "reboot" => Reply::Reboot,
                    "reset" => Reply::FactoryReset,
                    _ => return Err(format!("{v}: unknown action")),
                });
            }
            "--until" if ["adopted", "applied", "failed", "reset"].contains(&v.as_str()) => o.until = Some(v),
            _ => return Err(format!("{a} {v}: unknown option")),
        }
    }
    o.device = o.device.or(o.adopt);
    let (ip, state) = (ip.ok_or("--ip missing")?, State::open(&dir.ok_or("--state missing")?)?);
    let addr = SocketAddr::new(ip, INFORM_PORT);
    let mut control = Control::new(state.devices()?);
    let listener = TcpListener::bind(addr).map_err(|e| format!("{addr}: {e}"))?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let start = Instant::now();
    println!("listening on {addr}");
    let mut last = String::new();
    while start.elapsed() < Duration::from_secs(secs) {
        let Ok((mut s, from)) = listener.accept() else {
            std::thread::sleep(Duration::from_millis(20));
            continue;
        };
        let line = match serve(&mut s, from.ip(), &mut control, &state, &mut o, start) {
            Ok(l) => l,
            Err(e) => format!("error: {e}"),
        };
        let line = format!("{} {line}", from.ip());
        if line != last {
            println!("{:4} s  {line}", start.elapsed().as_secs());
            last = line;
        }
        let d = o.device.and_then(|m| control.device(m));
        let done = |d: &unifi_control::Device| match o.until.as_deref() {
            Some("adopted") => d.adopted(),
            Some("applied") => d.delivery() == Some(Delivery::Applied),
            Some("failed") => d.delivery() == Some(Delivery::Failed),
            Some("reset") => d.reset,
            _ => false,
        };
        if d.is_some_and(done) {
            println!("{:4} s  {}", start.elapsed().as_secs(), o.until.unwrap_or_default());
            if let Some(r) = d.and_then(|d| d.report.as_ref()) {
                show(r);
            }
            return Ok(true);
        }
    }
    Ok(o.until.is_none())
}

/// The device's last report.
fn show(r: &Report) {
    println!("up {} s, address {}, factory={}, reports to {}", r.uptime_secs, r.ip, r.factory, r.inform_url);
    for p in r.ports.iter().filter(|p| p.up) {
        let vlans: BTreeSet<u16> = p.hosts.iter().map(|h| h.vlan).collect();
        println!(
            "port {} {:?}: {} Mbit/s, {}{}, {} hosts in VLANs {vlans:?}",
            p.idx,
            p.name,
            p.speed,
            p.stp_state,
            if p.uplink { ", uplink" } else { "" },
            p.hosts.len()
        );
    }
}

/// One POST; returns what happened.
fn serve(s: &mut TcpStream, ip: IpAddr, c: &mut Control, state: &State, o: &mut Options, start: Instant) -> Res<String> {
    s.set_nonblocking(false).map_err(|e| e.to_string())?;
    let (first, body) = read_http(s)?;
    if first.split(' ').nth(1) != Some(INFORM_PATH) {
        respond(s, None)?;
        return Ok(format!("404 for {first:?}"));
    }
    let now = Now {
        mono_ms: start.elapsed().as_millis() as u64,
        unix_ms: SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64),
    };
    let Ok(p) = Packet::parse(&body) else {
        respond(s, None)?;
        return Ok("404, not an inform packet".into());
    };
    let mac = p.mac();
    let was = c.device(mac).map(|d| (d.adopted(), d.delivery()));
    let router = o.router.map_or_else(|| s.local_addr().map(|a| a.ip()), Ok).map_err(|e| e.to_string())?;
    let a = c.inform(&body, Place { ip, network: String::new(), router }, random()?, now);
    // Before the answer leaves.
    if a.save {
        state.save(c)?;
    }
    respond(s, a.body.as_deref())?;

    // What was asked for, for its next report.
    if o.adopt == Some(mac) && c.device(mac).is_none_or(|d| d.reset) {
        match c.adopt(mac, random()?, now) {
            Ok(()) => state.save(c)?,
            Err(e) => println!("cannot adopt {}: {e:?}", mac_text(mac)),
        }
        o.adopt = None;
    }
    if o.device == Some(mac)
        && let Some(r) = c.device(mac).and_then(|d| d.report.clone())
    {
        if let Some(raw) = o.raw.take() {
            c.configure(mac, raw, router).map_err(|e| format!("{e:?}"))?;
        } else if !o.vlans.is_empty() || !o.ports.is_empty() {
            let switch = switch::switch(&r).ok_or(format!("cannot configure {} {}", r.model, r.version))?;
            let hash = state.login()?;
            let login = Login { name: USER, password_hash: &hash };
            let mut cfg = switch
                .config(login, &o.vlans, &o.ports, &switch::uplinks(&r, [0; 6]), o.management.unwrap_or(switch::DEFAULT_VLAN))
                .map_err(|e| format!("configuration: {e:?}"))?;
            for (k, v) in o.set.drain(..) {
                cfg.set(&k, &v).map_err(|e| format!("--set {k}: {e:?}"))?;
            }
            c.configure(mac, cfg, router).map_err(|e| format!("{e:?}"))?;
            (o.vlans, o.ports) = (Vec::new(), Vec::new());
        }
        if let Some(action) = o.action.take() {
            c.act(mac, action).map_err(|e| format!("{e:?}"))?;
        }
    }

    let cipher = if p.is_gcm() { "GCM" } else { "CBC" };
    Ok(match c.device(mac) {
        Some(d) => {
            let r = d.report.as_ref();
            format!(
                "{} {cipher} {} {} cfgversion={} adopted={} reset={} {:?} (was {was:?})",
                mac_text(mac),
                r.map_or("", |r| &r.model),
                r.map_or("", |r| &r.version),
                r.map_or("", |r| &r.cfgversion),
                d.adopted(),
                d.reset,
                d.delivery(),
            )
        }
        None => {
            let known = c.others(now).find(|o| o.mac == mac);
            format!("{} {cipher} not ours, factory={}", mac_text(mac), known.is_some_and(|o| o.factory))
        }
    })
}

/// The first line of a request or answer, and its body.
fn read_http(s: &mut TcpStream) -> Res<(String, Vec<u8>)> {
    let e = |e: std::io::Error| format!("reading: {e}");
    s.set_read_timeout(Some(Duration::from_secs(5))).map_err(e)?;
    let (mut b, mut chunk) = (Vec::new(), [0; 4096]);
    let head = loop {
        if let Some(i) = b.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        let n = s.read(&mut chunk).map_err(e)?;
        if n == 0 || b.len() > 16 * 1024 {
            return Err("no HTTP head".into());
        }
        b.extend_from_slice(&chunk[..n]);
    };
    let text = String::from_utf8_lossy(&b[..head]).into_owned();
    let header = |name: &str| {
        text.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case(name))).map(|(_, v)| v.trim())
    };
    let len: usize = header("content-length").map_or(Ok(0), num)?;
    if len > MAX_PACKET {
        return Err(format!("a body of {len} bytes"));
    }
    if header("expect").is_some() {
        s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").map_err(e)?;
    }
    let mut body = b.split_off(head + 4);
    while body.len() < len {
        let n = s.read(&mut chunk).map_err(e)?;
        if n == 0 {
            return Err("cut off".into());
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(len);
    Ok((text.lines().next().unwrap_or("").into(), body))
}

fn respond(s: &mut TcpStream, body: Option<&[u8]>) -> Res<()> {
    let status = if body.is_some() { "200 OK" } else { "404 Not Found" };
    let body = body.unwrap_or_default();
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {CONTENT_TYPE}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(&[head.as_bytes(), body].concat()).map_err(|e| format!("answering: {e}"))
}

/// What an access point says of its Wi-Fi before it is sent any: two networks
/// and a mesh link with another access point on it.
const FAKE_WIFI: &str = r#"
{"essid":"Home","radio":"na","up":true,"channel":48,"bw":40,"tx_power":17,"usage":"user","sta_table":[{"mac":"02:00:00:00:01:01","hostname":"phone","ip":"192.168.1.50","signal":-56,"tx_rate":455800,"idletime":8}]},
{"essid":"Things","radio":"ng","up":true,"channel":11,"bw":20,"tx_power":6,"usage":"user","sta_table":[]},
{"essid":"vwire-1","radio":"na","up":true,"channel":48,"bw":40,"tx_power":17,"usage":"downlink","bssid":"02:00:00:00:02:01","sta_table":[{"mac":"02:00:00:00:01:02","signal":-61}]}"#;

/// Then: the networks of its configuration, as far as an interface is on a
/// radio and in a bridge; the other access point stays with its link, the
/// client with `Home` at 5 GHz.
fn fake_wifi(system: &Cfg) -> String {
    if system.get("wireless.status").is_none() {
        return FAKE_WIFI.into();
    }
    let has = |v: &str, what: &str| system.iter().any(|(k, x)| x == v && k.starts_with(what) && k.ends_with(".devname"));
    let on = (1..).map_while(|n| {
        let get = |k: &str| system.get(&format!("{k}.devname"));
        let dev = get(&format!("wireless.{n}"))?;
        let set = |k: &str| system.get(&format!("wireless.{n}.{k}")).unwrap_or("");
        // The one that joins a parent has no password of its own.
        let own = get(&format!("aaa.{n}")) == Some(dev) && system.get(&format!("aaa.{n}.wpa.psk")).is_some();
        let up = (own || set("usage") == "uplink") && has(dev, "radio.") && has(dev, "bridge.");
        let (band, channel) = if set("parent") == "wifi0" { ("ng", 11) } else { ("na", 48) };
        let there = if set("ssid") == "Home" && band == "na" && up {
            r#"{"mac":"02:00:00:00:01:01","hostname":"phone","ip":"192.168.1.50","signal":-56,"tx_rate":455800,"idletime":8}"#
        } else if set("ssid") == "vwire-1" { r#"{"mac":"02:00:00:00:01:02","signal":-61}"# } else { "" };
        Some(format!(r#"{{"essid":"{}","radio":"{band}","up":{up},"channel":{channel},"usage":"{}","bssid":"02:00:00:00:02:0{}","sta_table":[{there}]}}"#, set("ssid"), set("usage"), if set("usage") == "uplink" { 9 } else { 1 }))
    });
    on.collect::<Vec<_>>().join(",")
}

/// Which part of its cable is in `br0`, where an access point's address must
/// be: a real one (U6 Pro, 8.8.16) reports nothing until it has one there.
fn fake_uplink(system: &Cfg) -> Option<&str> {
    if system.get("dhcpc.1.status").is_none() {
        return Some("eth0");
    }
    let value = |k: String| system.get(&k);
    let client = (1..9).any(|n| value(format!("dhcpc.{n}.devname")) == Some("br0") && value(format!("dhcpc.{n}.status")) == Some("enabled"));
    let bridge = (1..99).find(|n| value(format!("bridge.{n}.devname")) == Some("br0"))?;
    let port = (1..99).filter_map(|k| value(format!("bridge.{bridge}.port.{k}.devname"))).find(|d| d.starts_with("eth0"));
    port.filter(|_| client)
}

/// The same of one without a cable: with its settings from here by the
/// interface that joins the mesh link, if that is whole; as seen on a UK Ultra.
fn fake_by_radio(system: &Cfg) -> Option<&str> {
    if system.get("dhcpc.1.status").is_none() {
        return Some("vwiresta3");
    }
    let dev = system.get("connectivity.uplink_wds")?;
    let is = |k: String, v: &str| system.get(&k) == Some(v);
    let n = (1..99).find(|n| is(format!("wireless.{n}.devname"), dev))?;
    let joins = is(format!("wireless.{n}.mode"), "managed") && is(format!("wireless.{n}.usage"), "uplink") && is(format!("wireless.{n}.wds"), "enabled");
    let radio = (1..9).any(|k| is(format!("radio.2.virtual.{k}.devname"), dev) && is(format!("radio.2.virtual.{k}.mode"), "managed")) && is("radio.2.channel".into(), "auto");
    let bridge = (1..99).find(|n| is(format!("bridge.{n}.devname"), "br0"))?;
    let bridged = (1..99).any(|k| is(format!("bridge.{bridge}.port.{k}.devname"), dev));
    let link = is("mesh.status".into(), "enabled") && is("mesh.essid".into(), "vwire-1") && is("mesh.psk".into(), "mesh secret");
    (joins && radio && bridged && link).then_some(dev)
}

/// It would cut itself off: without a change to its SSH server a real one takes
/// its quick way, where a bridge that goes takes its parts of the cable along,
/// also those another bridge is to get.
fn fake_cut_off(old: &Cfg, new: &Cfg) -> bool {
    let ssh = |c: &Cfg| c.iter().filter(|(k, _)| k.starts_with("sshd.")).map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>();
    let ports = |c: &Cfg| -> Vec<(String, String)> {
        let port = |(k, v): (&str, &str)| Some((c.get(&format!("{}.devname", k.split_once(".port.")?.0))?.to_string(), v.to_string()));
        c.iter().filter(|(k, v)| k.starts_with("bridge.") && v.starts_with("eth0.")).filter_map(port).collect()
    };
    let (was, is) = (ports(old), ports(new));
    ssh(old) == ssh(new) && was.iter().any(|(b, d)| !is.iter().any(|(x, _)| x == b) && is.iter().any(|(_, x)| x == d))
}

/// Its client as FILE says: dBm and since when (Unix time); empty: not there.
/// The access point has been up for long.
fn with_phone(wifi: &str, file: &str) -> String {
    let said = fs::read_to_string(file).unwrap_or_default();
    let Some(a) = wifi.find(r#"{"mac":"02:00:00:00:01:01""#) else { return wifi.into() };
    let Some(b) = wifi[a..].find('}').map(|n| a + n + 1) else { return wifi.into() };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let there = said.split_once(' ').and_then(|(dbm, since)| {
        let up = now.saturating_sub(since.trim().parse().ok()?);
        Some(format!(r#"{{"mac":"02:00:00:00:01:01","hostname":"phone","signal":{dbm},"uptime":{up},"idletime":1}}"#))
    });
    format!(r#","uptime":90000{}{}{}"#, &wifi[..a], there.unwrap_or_default(), &wifi[b..])
}

fn fake(mut args: impl Iterator<Item = String>) -> Res<bool> {
    let (mut to, mut mac, mut key, mut refuse, mut sees, mut secs) = (None, [2, 0, 0, 0, 0, 8], Key::FACTORY, false, None, 60);
    let (mut model, mut count, mut poe, mut down) = (String::from("USC8"), 8u8, 0u8, None);
    let (mut phone, mut blocked): (Option<String>, Option<String>) = (None, None);
    let mut port1: Option<String> = None;
    let (mut system, mut by_radio, mut stays) = (Cfg::new(), false, false);
    // The first address it was told to report to.
    let mut home: Option<String> = None;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--to" => to = Some(value(&mut args, &a)?),
            "--mac" => mac = mac_arg(&value(&mut args, &a)?)?,
            "--key" => key = Key::from_hex(&value(&mut args, &a)?).ok_or("--key: 32 hex digits")?,
            "--refuse" => refuse = true,
            "--by-radio" => by_radio = true,
            "--stays" => stays = true,
            "--sees" => sees = Some(value(&mut args, &a)?),
            "--model" => model = value(&mut args, &a)?,
            "--ports" => count = num(&value(&mut args, &a)?)?,
            "--poe" => poe = num(&value(&mut args, &a)?)?,
            "--down" => down = Some(value(&mut args, &a)?),
            "--secs" => secs = num(&value(&mut args, &a)?)?,
            "--port1" => port1 = Some(value(&mut args, &a)?),
            "--blocked" => blocked = Some(value(&mut args, &a)?),
            "--phone" => phone = Some(value(&mut args, &a)?),
            _ => return Err(format!("{a}: unknown option")),
        }
    }
    let to = to.ok_or("--to missing")?;
    // With a key: another controller's device, with a version of that one.
    let had = if key.is_factory() { "?" } else { "f123456789abcdef" };
    // As a USC-8: after a key or a configuration it names no uplink for a while.
    let (mut busy, mut event, mut cut_off, mut locating) = (0, true, false, false);
    let (start, mut version) = (Instant::now(), String::from(had));
    while start.elapsed() < Duration::from_secs(secs) {
        std::thread::sleep(Duration::from_millis(500));
        // Read each time: a test changes it.
        let hosts = sees.as_ref().and_then(|f| fs::read_to_string(f).ok()).unwrap_or_default();
        let host = |l: &str| l.split_once(' ').map(|(m, v)| format!(r#"{{"mac":"{m}","vlan":{v},"age":1}}"#));
        let hosts = hosts.lines().filter_map(host).collect::<Vec<_>>().join(",");
        let off = down.as_ref().and_then(|f| fs::read_to_string(f).ok()).unwrap_or_default();
        let off: Vec<u8> = off.split_whitespace().filter_map(|p| p.parse().ok()).collect();
        let said = |n: u8, k: &str, v: &str| system.get(&format!("switch.port.{n}.{k}")) == Some(v);
        let ports = (2..=count).map(|n| {
            let up = n == 2 && poe > 0 && !off.contains(&n) && !said(n, "status", "disabled");
            let fed = up && !said(n, "poe", "shutdown");
            let watts = if fed { "4.20" } else { "0.00" };
            // At port 2 a computer, and one that is long gone.
            let at = if n == 2 { r#""mac_table":[{"mac":"02:00:00:00:02:01","vlan":1,"ip":"192.0.2.9","age":3},{"mac":"02:00:00:00:02:02","vlan":1,"age":900}],"# } else { "" };
            format!(r#"{{"port_idx":{n},{at}"enable":true,"up":{up},"port_poe":{},"poe_good":{fed},"poe_power":"{watts}"}}"#, n <= poe)
        });
        let ports = ports.collect::<Vec<_>>().join(",");
        event = !event;
        let ap = model.starts_with("UAP") || model == "U7UKU";
        let uplink = if cut_off { None } else if by_radio { fake_by_radio(&system) } else if ap { fake_uplink(&system) } else { Some("eth0") };
        let Some(uplink) = uplink else {
            println!("fake: Waiting for IP on br0");
            continue;
        };
        let mut json = format!(
            r#"{{"mac":"{}","model":"{model}","version":"7.6.11.17272","hostname":"fake","cfgversion":"{version}","default":{},"locating":{locating},"port_table":[{{"port_idx":1,"up":true,"enable":true,"speed":1000,"is_uplink":{},"port_poe":{},"mac_table":[{hosts}]}},{ports}],"lldp_table":[{{"chassis_id":"02:00:00:00:00:98","local_port_idx":1}}],"system-stats":{{"cpu":"15.5","mem":"24.0"}},"sys_stats":{{"mem_total":939495424}}}}"#,
            mac_text(mac),
            key.is_factory(),
            busy == 0,
            poe > 0
        );
        // Its spanning tree, as sent to it; the ports in this file are part of a loop.
        if !ap && model != "USF5P" {
            let priority = system.get("switch.stp.priority").unwrap_or("32768");
            json = json.replacen('{', &format!(r#"{{"stp_priority":"{priority}","root_switch":"{}","#, mac_text(mac)), 1);
        }
        for p in blocked.as_ref().and_then(|f| fs::read_to_string(f).ok()).unwrap_or_default().split_whitespace() {
            json = json.replacen(&format!("\"port_idx\":{p},"), &format!(r#""port_idx":{p},"stp_state":"discarding","#), 1);
        }
        // What port 1 counts, and its uptime: "ERRORS LINK_DOWNS UPTIME".
        let counts = port1.as_ref().and_then(|f| fs::read_to_string(f).ok()).unwrap_or_default();
        if let [errors, downs, up] = counts.split_whitespace().collect::<Vec<_>>()[..] {
            json = json.replacen("\"port_idx\":1,", &format!(r#""port_idx":1,"rx_errors":{errors},"tx_errors":0,"link_down_count":{downs},"#), 1);
            json = json.replacen('{', &format!(r#"{{"uptime":{up},"#), 1);
        }
        if ap {
            let own = json.find(r#","port_table""#).unwrap_or(json.len());
            json.truncate(own);
            json = json.replace("7.6.11.17272", if model == "U7UKU" { "6.8.2.15592" } else { "8.8.16.20189" });
            let radio = |n: u8, band: &str, busy: u8| format!(r#"{{"name":"wifi{n}","radio":"{band}","builtin_ant_gain":4,"min_txpower":6,"max_txpower":22,"athstats":{{"cu_total":{busy},"cu_interf":{n}}},"scan_table":[{{"essid":"Next \"door\"","bssid":"02:00:00:00:09:0{n}","channel":{},"bw":20,"signal":-71,"age":36}}],"spectrum_table":[{{"channel":{},"width":20,"utilization":37}}],"spectrum_table_time":64648}}"#, 6 + n * 30, 1 + n * 35);
            let wifi = format!(r#","system-stats":{{"cpu":"15.5","mem":"24.0"}},"sys_stats":{{"mem_total":939495424}},"uplink":"{uplink}","radio_table":[{},{}],"vap_table":[{}]}}"#, radio(0, "ng", 41), radio(1, "na", 2), fake_wifi(&system));
            let wifi = wifi.replace("\"idletime\"", &format!("\"uptime\":{},\"idletime\"", start.elapsed().as_secs()));
            let wifi = phone.as_ref().map_or(wifi.clone(), |f| with_phone(&wifi, f));
            json.push_str(if event { r#","inform_as_notif":true}"# } else { &wifi });
        }
        // 8 Mbit/s come in at port 1, and go to the clients of the Wi-Fi; 1 Mbit/s the other way.
        let ms = start.elapsed().as_millis();
        json = json.replacen("\"port_idx\":1,", &format!(r#""port_idx":1,"rx_bytes":{},"tx_bytes":{},"#, ms * 1000, ms * 125), 1);
        for has in ["\"usage\"", "\"signal\":-5"] {
            json = json.replace(has, &format!(r#""rx_bytes":{},"tx_bytes":{},{has}"#, ms * 125, ms * 1000));
        }
        busy = u32::saturating_sub(busy, 1);
        // As the real ones do.
        let seal = if model == "USF5P" { seal_report_snappy } else { seal_report };
        let body = seal(mac, &key, !key.is_factory(), random()?, json.as_bytes());
        let Ok(mut s) = TcpStream::connect(&to) else { continue };
        let head = format!("POST {INFORM_PATH} HTTP/1.1\r\nHost: {to}\r\nContent-Length: {}\r\n\r\n", body.len());
        if s.write_all(&[head.as_bytes(), &body].concat()).is_err() {
            continue;
        }
        let asked = Instant::now();
        let (status, body) = match read_http(&mut s) {
            Ok(r) => r,
            Err(e) => {
                println!("fake: no answer after {} ms: {e}", asked.elapsed().as_millis());
                continue;
            }
        };
        if !status.contains(" 200 ") {
            continue;
        }
        let json = Packet::parse(&body).and_then(|p| p.open(&key)).map_err(|e| format!("answer: {e:?}"))?;
        let json: serde_json::Value = serde_json::from_slice(&json).map_err(|e| e.to_string())?;
        match json["_type"].as_str() {
            Some("noop") => {}
            Some("reboot") => println!("fake: restart"),
            Some("setdefault") => {
                println!("fake: reset");
                (key, version, system) = (Key::FACTORY, "?".into(), Cfg::new());
            }
            Some("setparam") => {
                busy = 6;
                let mgmt = Cfg::parse(json["mgmt_cfg"].as_str().unwrap_or("")).map_err(|e| format!("{e:?}"))?;
                if let Some(k) = mgmt.get("authkey") {
                    key = Key::from_hex(k).ok_or("a bad key")?;
                }
                let sent = json["system_cfg"].as_str();
                let there = mgmt.get("inform_url").unwrap_or("?");
                if stays && home.get_or_insert_with(|| there.into()) != there {
                    println!("fake: a move, not taken");
                    continue;
                }
                println!("fake: {}", if sent.is_some() { "a configuration" } else { "a key" });
                if let Some(s) = sent {
                    let new = Cfg::parse(s).map_err(|e| format!("{e:?}"))?;
                    cut_off = !by_radio && ap && fake_cut_off(&system, &new);
                    system = new;
                    print!("{s}");
                    println!("fake: lights {}", mgmt.get("led_enabled").unwrap_or("?"));
                    println!("fake: reports to {}", mgmt.get("inform_url").unwrap_or("?"));
                }
                if sent.is_none() || !refuse {
                    version = mgmt.get("cfgversion").unwrap_or("?").into();
                }
            }
            Some("cmd") => {
                let cmd = json["cmd"].as_str().unwrap_or("?");
                locating = (locating || cmd == "set-locate") && cmd != "unset-locate";
                println!("fake: {cmd} {}", json["mac"].as_str().unwrap_or(""));
            }
            t => println!("fake: {t:?}"),
        }
    }
    Ok(true)
}
