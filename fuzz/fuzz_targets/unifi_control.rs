//! Adopting and configuring UniFi devices (`crates/unifi-control`): any
//! order of reports, clicks and restarts.
//! Checks: only a device's own key opens a configuration; the factory key
//! gets a key only between a click and the device's use of it; an answer
//! never carries a key that is not saved; the real device is never locked
//! out; lists stay within their bounds. A configuration made here is
//! imported as what made it; an access point's has every network in its own
//! bridge with its password; any other text gives settings that can be sent.
#![no_main]

use libfuzzer_sys::fuzz_target;
use unifi_control::air::{self, Air, Band};
use unifi_control::flow::{self, Flows};
use unifi_control::channel::{self, APART_SECS, Choices, MAX_CHANGES};
use unifi_control::{ap, import_ap};
use unifi_control::history::{History, DAY_MS, MAX_STAYS, ON_MS};
use unifi_control::roam::{self, Outcome, Roam};
use unifi_control::speed::{MAX_MS, Speeds};
use unifi_control::warn::{Look, MAX_PAST, Watch, What};
use unifi_control::import::import;
use unifi_control::switch::{self, Login, Net, Site, Stp, Wish};
use unifi_control::{Control, Delivery, MAX_DEVICES, MAX_OTHERS, Now, Place, Saved, away, saved};
use unifi_proto::cfg::Cfg;
use unifi_proto::packet::seal_report;
use unifi_proto::report::{Client, Host, Port, Radio, Wifi};
use unifi_proto::{Key, Mac, Packet, Reply, Report};

/// The clients at the ports of two switches: none on the way to the router,
/// each once per port, and only what the report has.
fn clients(data: &[u8]) {
    let mut b = data.iter().copied();
    let mut next = || b.next().unwrap_or(0);
    let mut report = |n: u8| {
        let mut ports: Vec<Port> = (1..=4).map(|idx| Port { idx, up: true, ..Port::default() }).collect();
        for _ in 0..next() % 16 {
            let (at, mac, age) = (next(), next() % 8, next());
            let host = Host { mac: [2, 0, 0, 0, 0, mac], vlan: u16::from(at >> 4), age_secs: u32::from(age) * 2, ..Host::default() };
            ports[usize::from(at % 4)].hosts.push(host);
        }
        (Report { mac: [2, 0, 0, 0, 0, n], ports, ..Report::default() }, (1..=4).filter(|_| next() % 4 == 0).collect::<Vec<u8>>())
    };
    let both = [report(1), report(2)];
    let places: Vec<switch::Place<'_>> = both.iter().map(|(report, uplinks)| switch::Place { report, uplinks: uplinks.clone() }).collect();
    for p in &places {
        let list = switch::clients(p, &places, |h| h.mac[5] == 7);
        assert!(!p.uplinks.is_empty() || list.is_empty());
        let mut seen: Vec<(u8, Mac)> = list.iter().map(|(n, h)| (*n, h.mac)).collect();
        for (n, h) in &list {
            assert!(!p.uplinks.contains(n) && h.mac != p.report.mac && h.mac[5] != 7 && h.age_secs < 300);
            assert!(p.report.ports[usize::from(*n) - 1].hosts.contains(h));
        }
        seen.dedup();
        assert_eq!(seen.len(), list.len());
    }
}

/// A switch's configuration from any wishes: refused, or its uplink as it
/// comes, with a login.
fn plan(data: &[u8]) {
    let mut b = data.iter().copied();
    let mut next = || b.next().unwrap_or(0);
    let uplink = next() % 10;
    const ROUTER: Mac = [2, 0, 0, 0, 1, 1];
    let heard = (next() % 10, next(), next());
    let host = Host { mac: ROUTER, vlan: u16::from(heard.1) * 20, age_secs: u32::from(heard.2), ..Host::default() };
    let ports: Vec<Port> = (1..=8)
        .map(|idx| Port { idx, uplink: idx == uplink, poe: idx <= heard.2 % 9, hosts: (idx == heard.0).then(|| host.clone()).into_iter().collect(), ..Port::default() })
        .collect();
    let cfgversion = format!("{:x}000000000000000", next() % 16);
    let r = Report { cfgversion, model: "USL8LPB".into(), version: "7.6.11.1".into(), ports, ..Report::default() };
    const NAMES: [&str; 4] = ["a", "b", "c", "gone"];
    let nets: Vec<Net<'_>> = NAMES[..3].iter().map(|name| Net { name, vlan: u16::from(next()) * 20 }).collect();
    let wishes: Vec<Wish> = (0..next() % 10)
        .map(|_| {
            let (idx, net, tagged) = (next() % 10, next(), next());
            let poe = tagged & 64 == 0;
            Wish {
                idx,
                poe,
                name: String::from_utf8_lossy(&[next(), next()]).into_owned(),
                enabled: net & 128 == 0,
                network: NAMES.get(usize::from(net % 5)).map(|n| n.to_string()),
                tagged: (tagged & 128 != 0)
                    .then(|| (0..4).filter(|i| tagged >> i & 1 != 0).map(|i| NAMES[i].to_string()).collect()),
            }
        })
        .collect();
    let (here, management) = (NAMES[usize::from(next() % 4)], NAMES.get(usize::from(next() % 5)).copied());
    let login = Login { name: "leatos", password_hash: "$6$a$b" };
    let stp = Stp { on: next() % 2 == 0, priority: u16::from(next() % 16) * 4096 };
    let site = Site { here, nets: &nets, router: ROUTER, tagged: next() % 2 == 1, foreign: next() % 2 == 1, reached: next() % 2 == 1 };
    let Ok(p) = switch::plan(&r, site, stp, management, &wishes, login) else { return };
    let c = p.cfg;
    // One taken over: only when its own VLAN is known.
    let own = nets.iter().find(|n| n.name == here).map_or(0, |n| n.vlan);
    assert!(!site.foreign || heard.2 < 60 && (1..=8).contains(&heard.0) && (host.vlan == 1 || own > 1 && host.vlan == own));
    // Never to a network where the router was not just heard, unless it was sent there already.
    if p.network != here && !site.reached {
        let to = nets.iter().find(|n| n.name == p.network).unwrap().vlan;
        let to = if site.base(&r) == Some(p.network.as_str()) { 1 } else { to };
        assert!(host.vlan == to && heard.2 < 60 && (1..=8).contains(&heard.0));
    }
    let vlan = c.get("switch.managementvlan").unwrap();
    assert!((1..=4).any(|n| c.get(&format!("switch.vlan.{n}.id")) == Some(vlan)));
    let uplink = if (1..=8).contains(&uplink) { uplink } else { heard.0 };
    assert!((1..=8).contains(&uplink));
    assert_eq!((c.get("users.1.password"), c.get("sshd.status")), (Some("$6$a$b"), Some("enabled")));
    assert_eq!(c.get(&format!("switch.port.{uplink}.status")), None);
    // Said for every port that can, never off towards the router.
    for p in &r.ports {
        let poe = c.get(&format!("switch.port.{}.poe", p.idx));
        assert!(poe.is_some() == p.poe && (p.idx != uplink || poe != Some("shutdown")));
    }
    for n in 1..=4 {
        let mode = c.get(&format!("switch.vlan.{n}.port.{uplink}.mode"));
        assert!(mode.is_none_or(|m| m == if n == 1 { "untagged" } else { "tagged" }));
    }
    // The way back: the same ports, and nothing left out.
    let own = |w: &Wish| Wish { name: w.name.clone(), ..w.clone() };
    // From where it runs it: its own VLAN is known then.
    let at = Site { here: &p.network, tagged: vlan != "1", foreign: false, ..site };
    if at.base(&r) == site.base(&r) {
        let i = import(&c.to_text(), &r, at).expect("our own configuration");
        // Spaces at the end of a name go, as of any pasted line.
        let clean = wishes.iter().all(|w| w.name.trim_end() == w.name && w.name != format!("Port {}", w.idx));
        assert!(i.notes.is_empty(), "{:?}", i.notes);
        let again = switch::plan(&r, at, i.stp, i.management.as_deref(), &i.ports.iter().map(own).collect::<Vec<_>>(), login).expect("it was sent before");
        let twice = import(&again.cfg.to_text(), &r, at).unwrap();
        assert!(twice == i && again.cfg.get("switch.managementvlan") == Some(vlan));
        for w in wishes.iter().filter(|w| clean && w.idx != uplink) {
            let j = i.ports.iter().find(|j| j.idx == w.idx).expect("every port");
            assert!((j.enabled, &j.name) == (w.enabled, &w.name) && (j.poe == w.poe || !r.ports.iter().any(|p| p.idx == w.idx && p.poe)));
        }
    }
    // What is sent is what was made: no line of a name's own.
    assert_eq!(Cfg::parse(&c.to_text()).unwrap(), c);
}

/// An access point's from any wishes: refused, or every network with its
/// password and in one bridge, with the wired port and a login.
fn wifi(data: &[u8]) {
    use unifi_proto::report::{Client, Radio, Wifi};
    let mut b = data.iter().copied();
    let mut next = || b.next().unwrap_or(0);
    let radio = |name: &str, band: &str| Radio { name: name.into(), band: band.into(), min_power: 6, max_power: 22, ..Radio::default() };
    let behind = next() % 4 == 0;
    let link = Wifi { usage: "downlink".into(), clients: behind.then(Client::default).into_iter().collect(), ..Wifi::default() };
    let r = Report { model: "UAP6MP".into(), version: "8.8.1".into(), uplink: "eth0".into(), radios: vec![radio("wifi0", "ng"), radio("wifi1", "na")], wifis: vec![link], ..Report::default() };
    let nets = [Net { name: "a", vlan: 0 }, Net { name: "b", vlan: 1 + u16::from(next()) }, Net { name: "c", vlan: 300 }];
    let texts: Vec<[String; 2]> = (0..next() % 12)
        .map(|i| {
            let odd = next();
            let mut ssid = format!("n{i}");
            if odd > 200 {
                ssid.push(char::from(next()));
            }
            [ssid, if odd & 7 == 7 { String::from_utf8_lossy(&[odd, next(), next()]).into_owned() } else { format!("password{i}") }]
        })
        .collect();
    let wifis: Vec<ap::Wifi<'_>> = texts
        .iter()
        .map(|[ssid, password]| {
            let f = next();
            let network = [None, Some("a"), Some("b"), Some("c"), Some("gone"), None, None, Some("b")][usize::from(next() % 8)];
            ap::Wifi { ssid, password: (f != 0).then_some(password), network, ghz2: f & 1 != 0, ghz5: f & 2 != 0, hidden: f & 4 != 0, isolated: f & 8 != 0, iot: f & 16 != 0, roaming_key: [f; 16], here: f & 96 != 0 }
        })
        .collect();
    let band = if next() % 2 == 0 { ap::Band::Ghz2 } else { ap::Band::Ghz5 };
    let radios = [ap::Radio { band, channel: Some(next()).filter(|c| *c != 0), width: [None, Some(20), Some(40), Some(80), Some(next())][usize::from(next() % 5)], power: ap::Power::High }];
    let mesh = (next() % 2 == 0).then_some(ap::Mesh { ssid: "link", password: Some("mesh password"), connect: next() % 2 == 0 });
    let joins = mesh.is_some_and(|m| m.connect);
    let wishes = ap::Wishes { country: 203, wifis: &wifis, radios: &radios, mesh, group: ap::Group { key: [7; 16], address: [next(), next()] }, refuse: &[] };
    let login = Login { name: "leatos", password_hash: "$6$a$b" };
    let (f, tagged) = (next(), next() % 4 == 0);
    let here = if tagged { "b" } else { "a" };
    let site = ap::Site { here, nets: &nets, foreign: f & 1 != 0, tagged, management: [None, Some("a"), Some("b"), Some("c")][usize::from(f >> 1 & 3)], reached: f & 8 != 0 };
    let Ok(p) = ap::plan(&r, site, &wishes, login) else { return };
    // One address where it says, a second one only while it waits; both on
    // bridges it has.
    let c = p.cfg;
    let has = |d: &str| (1..).map_while(|n| c.get(&format!("bridge.{n}.devname"))).any(|b| b == d);
    assert!(has(c.get("dhcpc.1.devname").unwrap()) && c.get("dhcpc.1.devname") == Some("br0") && c.get("dhcpc.2.devname").is_none_or(has));
    assert_eq!(c.get("dhcpc.2.devname").is_some(), p.waits_for.is_some());
    assert_eq!(p.network == here, p.waits_for.is_some() || site.management.unwrap_or("a") == here);
    let own = nets.iter().find(|x| x.name == p.network && p.network != "a").map_or(0, |x| x.vlan);
    assert_eq!(c.get("sshd.2.port"), Some(own.to_string()).filter(|_| own != 0).as_deref());
    assert!(!behind || mesh.is_some());
    assert_eq!(Cfg::parse(&c.to_text()).unwrap(), c);
    assert_eq!((c.get("users.1.password"), c.get("sshd.status"), c.get("bridge.1.port.1.devname")), (Some("$6$a$b"), Some("enabled"), Some("eth0")));
    let want: usize = wifis.iter().filter(|w| w.here).map(|w| usize::from(w.ghz2) + usize::from(w.ghz5)).sum();
    let mut n = 0;
    while let Some(ssid) = c.get(&format!("aaa.{}.ssid", n + 1)) {
        n += 1;
        if joins && c.get(&format!("wireless.{n}.mode")) == Some("managed") {
            assert!(ssid.starts_with("vport-") && c.get(&format!("aaa.{n}.wpa.psk")).is_none() && c.get("connectivity.uplink_wds").is_some());
            continue;
        }
        let get = |k: &str| c.get(&format!("aaa.{n}.{k}")).unwrap();
        assert!((8..=63).contains(&get("wpa.psk").len()) && get("wpa") == "2" && get("wpa.key.1.mgmt") == "WPA-PSK");
        // In its own bridge and no other.
        let dev = get("devname");
        let into: Vec<_> = c.iter().filter(|(k, v)| k.starts_with("bridge.") && k.contains(".port.") && *v == dev).collect();
        let bridge = into[0].0.split(".port.").next().unwrap();
        assert!(into.len() == 1 && c.get(&format!("{bridge}.devname")) == Some(get("br.devname")));
        let w = wifis.iter().find(|w| w.ssid == ssid);
        let vlan = w.and_then(|w| w.network).filter(|n| *n != "a").map(|n| nets.iter().find(|x| x.name == n).unwrap().vlan);
        let own = nets.iter().find(|x| x.name == p.network).map_or(0, |x| x.vlan);
        let own = if p.network == "a" { 0 } else { own };
        assert_eq!(get("br.devname"), match vlan.unwrap_or(0) { v if v == own => "br0".into(), 0 => "br1".into(), v => format!("br0.{v}") });
    }
    assert_eq!(n, want + usize::from(mesh.is_some()) + usize::from(joins));
    // The way back: the same networks, and nothing left out.
    let i = match import_ap::import(&c.to_text(), &r, ap::Site { here: "a", nets: &nets, foreign: false, tagged: false, management: None, reached: false }) {
        Ok(i) => i,
        Err(e) => return assert!(n == 0, "{e}"),
    };
    // Two networks of one name are the config's to refuse.
    let mut names: Vec<_> = wifis.iter().map(|w| w.ssid).collect();
    names.sort_unstable();
    if names.windows(2).all(|w| w[0] != w[1]) && nets[1].vlan != nets[2].vlan {
        assert!(i.notes.is_empty(), "{:?}", i.notes);
        assert_eq!(i.wifis.len(), wifis.iter().filter(|w| w.here && (w.ghz2 || w.ghz5)).count());
        for w in &i.wifis {
            let o = wifis.iter().find(|o| o.ssid == w.ssid).unwrap();
            assert!(Some(w.password.as_str()) == o.password && (w.ghz2, w.ghz5, w.hidden, w.isolated, w.iot) == (o.ghz2, o.ghz5, o.hidden, o.isolated, o.iot));
            assert_eq!(w.network.as_deref(), o.network.filter(|n| *n != "a"));
        }
        assert_eq!((i.mesh.is_some(), i.connect), (mesh.is_some(), joins));
    }
}

/// Any text as an access point's settings: refused, or networks that are
/// encrypted as they were.
fn wifi_text(data: &[u8]) {
    use unifi_proto::report::Radio;
    let radio = |name: &str, band: &str| Radio { name: name.into(), band: band.into(), ..Radio::default() };
    let r = Report { model: "UAP6MP".into(), version: "8.8.1".into(), uplink: "eth0".into(), radios: vec![radio("wifi0", "ng"), radio("wifi1", "na")], ..Report::default() };
    let nets = [Net { name: "a", vlan: 0 }, Net { name: "b", vlan: 2 }];
    const PARTS: [&str; 28] = ["aaa.", "wireless.", "radio.", "bridge.", "1", "2", "3", ".ssid=", "x", "y\n", ".wpa.psk=password", "\n", ".wpa=2\n", ".wpa.key.1.mgmt=WPA-PSK\n",
        ".wpa.1.pairwise=CCMP\n", ".parent=wifi0\n", ".parent=wifi1\n", ".br.devname=br0", ".2", ".devname=br0", ".port.", ".devname=eth0", ".usage=downlink\n", ".channel=", ".ieee_mode=11nght", "0", ".txpower_mode=low\n", ".status=disabled\n"];
    let made: String = data.iter().map(|b| PARTS[usize::from(b % 28)]).collect();
    // A network to change.
    let whole = "aaa.1.ssid=x\naaa.1.wpa=2\naaa.1.wpa.key.1.mgmt=WPA-PSK\naaa.1.wpa.1.pairwise=CCMP\naaa.1.wpa.psk=password\naaa.1.br.devname=br0\nwireless.1.parent=wifi0\nbridge.1.devname=br0\nbridge.1.port.1.devname=eth0\n";
    for t in [made.as_str(), &format!("{whole}{made}"), &String::from_utf8_lossy(data)] {
        let Ok(i) = import_ap::import(t, &r, ap::Site { here: "a", nets: &nets, foreign: false, tagged: false, management: None, reached: false }) else { continue };
        assert!(i.notes.len() <= 41 && i.notes.iter().all(|n| n.len() < 600));
        for w in &i.wifis {
            assert!((8..=63).contains(&w.password.len()) && t.contains(&w.password) && (w.ghz2 || w.ghz5));
        }
    }
}

/// Any text as another controller's settings: refused, or such as can be
/// sent, and none opens a port it does not say anything of.
fn text(data: &[u8]) {
    let ports: Vec<Port> = (1..=8).map(|idx| Port { idx, uplink: idx == 8, poe: idx <= 4, ..Port::default() }).collect();
    let r = Report { model: "USL8LPB".into(), version: "7.6.11.1".into(), ports, ..Report::default() };
    let nets = [Net { name: "a", vlan: 0 }, Net { name: "b", vlan: 2 }, Net { name: "c", vlan: 3 }];
    let site = Site { here: "a", nets: &nets, router: [2; 6], tagged: false, foreign: false, reached: false };
    // Bytes as pieces of such lines, or the text itself.
    const PARTS: [&str; 24] = ["switch.", "vlan.", "port.", "1", "2", "3", "4", ".id=", ".mode=", ".port.", "untagged\n", "tagged\n", "exclude\n",
        ".pvid=", "\n", ".poe=", "auto", "shutdown\n", ".status=disabled\n", ".opmode=", "switch\n", "managementvlan=", ".name=", "x"];
    let made: String = data.iter().map(|b| PARTS[usize::from(b % 24)]).collect();
    for t in [made.as_str(), &String::from_utf8_lossy(data)] {
        let Ok(i) = import(t, &r, site) else { continue };
        assert!(i.notes.len() <= 41 && i.ports.iter().all(|p| p.idx != 8 || p.network.is_none() && p.enabled));
        let login = Login { name: "leatos", password_hash: "$6$a$b" };
        switch::plan(&r, site, i.stp, None, &i.ports, login).expect("can be sent");
    }
}

/// A device's new key.
fn random(n: u8) -> [u8; 16] {
    let mut k = [n; 16];
    k[15] = !n;
    k
}

fn mac(n: u8) -> Mac {
    [2, 0, 0, 0, 0, n % 3]
}

/// A switch that does what it is told, but not always hears it, whose port 2
/// is switched off and on: whatever happens, the port has its power back in
/// the end, and port 1, towards the router, always has it.
fn power(data: &[u8]) {
    const M: Mac = [2, 0, 0, 0, 0, 7];
    let router: core::net::IpAddr = [192, 0, 2, 1].into();
    let place = || Place { ip: [192, 0, 2, 9].into(), network: String::new(), router };
    let wanted = |name: u8| Cfg::parse(&format!("switch.port.1.poe=auto\nswitch.port.2.poe=auto\nswitch.port.2.name={name}\n")).unwrap();
    let key = Key::new([9; 16]);
    let new = || Control::new(vec![Saved { mac: M, key, confirmed: true, old_key: None, foreign: false }]);
    let (mut c, mut name, mut now) = (new(), 0, Now { mono_ms: 0, unix_ms: 0 });
    let (mut version, mut system) = (String::from("?"), Cfg::new());
    // One report; whether the answer is heard and taken.
    let mut report = |c: &mut Control, now: Now, heard: bool| {
        let fed = system.get("switch.port.2.poe") != Some("shutdown");
        let json = format!(r#"{{"mac":"02:00:00:00:00:07","cfgversion":"{version}","port_table":[{{"port_idx":1,"port_poe":true,"poe_good":true}},{{"port_idx":2,"port_poe":true,"poe_good":{fed}}}]}}"#);
        let a = c.inform(&seal_report(M, &key, true, [1; 16], json.as_bytes()), place(), [2; 16], now);
        let json = Packet::parse(&a.body.expect("always answered")).unwrap().open(&key).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&json).unwrap();
        if let Some(s) = v["system_cfg"].as_str().filter(|_| heard) {
            system = Cfg::parse(s).unwrap();
            assert_eq!(system.get("switch.port.1.poe"), Some("auto"), "cut off from the router");
            version = Cfg::parse(v["mgmt_cfg"].as_str().unwrap()).unwrap().get("cfgversion").unwrap().into();
        }
        system.clone()
    };
    c.configure(M, wanted(name), router).unwrap();
    for op in data.iter().take(200) {
        now.mono_ms += u64::from(op >> 4) * 1000;
        match op % 16 {
            0..=8 => drop(report(&mut c, now, true)),
            9 | 10 => drop(report(&mut c, now, false)),
            11 | 12 => {
                let _ = c.power_cycle(M, op >> 7 | 2, &[1], now);
                assert!(c.power_cycle(M, 1, &[1], now).is_err());
            }
            13 => {
                (c, now.mono_ms) = (new(), 0);
                c.configure(M, wanted(name), router).unwrap();
            }
            14 => {
                name = op >> 6;
                c.configure(M, wanted(name), router).unwrap();
            }
            _ => now.mono_ms += 600_000,
        }
    }
    let mut last = Cfg::new();
    for _ in 0..30 {
        now.mono_ms += 10_000;
        let _ = c.retry(M);
        last = report(&mut c, now, true);
    }
    assert!(last == wanted(name) && c.device(M).unwrap().power_cycling().is_none(), "{last:?}");
}

/// Two devices reporting anything at any time: each problem begins once, then
/// ends once, and nothing grows.
fn problems(data: &[u8]) {
    let mut w = Watch::default();
    let mut open: Vec<(Mac, What, u8)> = Vec::new();
    let (mut now, mut seen, mut reports) = (0u64, [None; 2], [Report::default(), Report::default()]);
    for d in data.as_chunks::<5>().0.iter().take(500) {
        let [step, who, port, count, how] = *d;
        now += u64::from(step) * if step & 128 != 0 { 20_000 } else { 100 };
        let i = usize::from(who & 1);
        if who & 2 == 0 {
            let p = Port { idx: port % 4, up: how & 1 == 0, speed: [0, 10, 100, 1000][usize::from(port >> 6)], stp_state: if how & 64 != 0 { "discarding" } else { "" }.into(), errors: u64::from(count) << (how & 63), link_downs: u32::from(count) << (how & 31), ..Port::default() };
            let uptime = if how & 2 == 0 { now / 1000 } else { u64::MAX >> (count & 63) };
            reports[i] = Report { uptime_secs: uptime, overheating: how & 4 != 0, uplink: if how & 8 == 0 { "eth0" } else { "vwiresta1" }.into(), ports: vec![p; 2], ..Report::default() };
            seen[i] = Some(now);
        }
        let looks: Vec<Look> = (0..2u8)
            .filter(|n| how != 200 + n)
            .map(|n| Look { mac: [2, 0, 0, 0, 0, n], seen_ms: seen[usize::from(n)], report: seen[usize::from(n)].map(|_| &reports[usize::from(n)]), links: &[1, 2], config_bad: how & 16 != 0, cable: how & 32 != 0 })
            .collect();
        if who & 252 == 252 {
            w.expect(now);
        }
        for p in w.step(&looks, now) {
            let key = (p.device, p.what, p.port);
            assert!(p.since_ms <= now && p.until_ms.is_none_or(|t| t == now));
            match (open.iter().position(|k| *k == key), p.until_ms) {
                (None, None) => open.push(key),
                (Some(n), Some(_)) => drop(open.swap_remove(n)),
                (None, Some(_)) if p.what == What::Restarted => {}
                other => panic!("{p:?}: {other:?}"),
            }
        }
        // Let go: nobody is told.
        open.retain(|k| looks.iter().any(|l| l.mac == k.0));
        assert_eq!(w.current().count(), open.len());
        assert!(w.past().count() <= MAX_PAST);
    }
}

/// Clients seen by three access points at any time: bounded, and nobody at
/// two places at once.
fn history(data: &[u8]) {
    // What the disk may hold: any bytes. What reads can be used and saved.
    let boot = 1_700_000_000_000i64;
    if let Some((up, bytes)) = data.split_at_checked(3) {
        let mut h = History::default();
        h.keep(30, 0);
        let up = u64::from(u32::from_le_bytes([up[0], up[1], up[2], 0])) * 1000;
        if h.load(bytes, boot, up).is_some_and(|n| n > 0) {
            check(&h, up, 30);
            if let Some(s) = h.save(boot) {
                assert!(History::default().load(&s, boot, up).is_some(), "what was saved does not read");
            }
        }
    }
    let days = 1 + i64::from(data.first().is_some_and(|b| b & 1 != 0)) * 29;
    let (mut h, mut now, mut boot) = (History::default(), 0u64, boot);
    let (mut r, mut speeds) = (Roam::default(), Speeds::default());
    h.keep(days as u32, 0);
    for d in data.as_chunks::<4>().0.iter().take(400) {
        let [who, up, idle, step] = *d;
        now += u64::from(step) * if step & 128 != 0 { 400_000 } else { 1000 };
        let uptime = [None, Some(u32::from(up)), Some(u32::from(up) * 1000), Some(u32::MAX - u32::from(up))][usize::from(who >> 6)];
        let c = Client { mac: [2, 0, 0, 0, 1, who % 4], signal: i32::from(idle).wrapping_mul(-1), uptime_secs: uptime, idle_secs: idle.into(), rx_bytes: u64::from(up) << (idle % 57), tx_bytes: now, ..Client::default() };
        let w = Wifi { band: (if up & 1 == 0 { "na" } else { "ng" }).into(), usage: "user".into(), clients: vec![c], ..Wifi::default() };
        // A speed only of what is there, and only of now.
        let report = Report { wifis: vec![w], ..Report::default() };
        speeds.heard(&report, now);
        let w = &report.wifis[0];
        assert!(speeds.client(w, &w.clients[0], now).is_none_or(|r| r.tx <= 8000));
        assert_eq!(speeds.client(w, &w.clients[0], now + MAX_MS + 5000), None);
        h.note([2, 0, 0, 0, 0, who >> 2 & 3], &report.wifis, now);
        check(&h, now, days);
        // Whom to disconnect: only who is there and was well heard at the other.
        let there = [Wifi { ssid: String::new(), usage: "user".into(), up: true, ..Wifi::default() }];
        let aps: Vec<roam::Ap> = (0..3).map(|n| roam::Ap { mac: [2, 0, 0, 0, 0, n], wifis: &there, up_secs: 400, refuses: Vec::new() }).collect();
        for (m, t) in r.judge(&h, now) {
            assert!(t.outcome != Outcome::Open && r.tries(m).last() == Some(&t));
        }
        if let Some((m, t)) = r.pick(&h, &aps, -75, now) {
            let last = h.client(m).unwrap().last().unwrap();
            assert!(t.from == last.ap && now.cast_signed() - last.to_ms < ON_MS && t.hope != Some(t.from) && t.hope.is_none_or(|h| h[5] < 3));
            assert!(t.signal < -75 && (t.hope.is_none() || t.hoped >= t.signal + 10));
            // At once only from a disconnect that did not help to a block.
            let next = |b: &roam::Try| b.outcome == Outcome::Same && !b.away && t.away;
            assert!(r.tries(m).last().is_none_or(|b| next(b) || t.at_ms - b.at_ms >= roam::WAIT_MS), "too often");
            r.asked(m, t);
            assert!(r.tries(m).len() <= roam::MAX_TRIES);
        }
        // The router restarts; some of its saved history is read late, or
        // the clock was wrong.
        if step == 77 {
            let (saved, late) = (h.save(boot), up & 2 != 0);
            boot += now.cast_signed() + if up & 4 != 0 { -5_000_000 } else { 20_000 };
            (h, now, r, speeds) = (History::default(), 30_000, Roam::default(), Speeds::default());
            h.keep(days as u32, 0);
            if late {
                let c = Client { mac: [2, 0, 0, 0, 1, who % 4], signal: -50, uptime_secs: uptime, ..Client::default() };
                h.note([2, 0, 0, 0, 0, idle & 3], &[Wifi { band: "na".into(), usage: "user".into(), clients: vec![c], ..Wifi::default() }], now);
                now += 10_000;
            }
            if let Some(s) = saved {
                assert!(h.load(&s, boot, now).is_some(), "what was saved does not read");
            }
            check(&h, now, days);
        }
    }
}

fn check(h: &History, now: u64, days: i64) {
    for (_, stays) in h.clients() {
        assert!(!stays.is_empty() && stays.len() <= MAX_STAYS);
        for s in stays {
            assert!(s.from_ms <= s.to_ms && s.to_ms <= now.cast_signed() && now.cast_signed() - s.to_ms <= days * DAY_MS);
            assert!(s.signals().count() <= 290 + 24 * 31 && s.signals().all(|p| (-120..0).contains(&p.1)));
        }
        assert!(stays.windows(2).all(|w| w[0].to_ms <= w[1].from_ms), "at two places");
    }
}

/// How busy the channels were: any reports, clocks and saved bytes.
fn air(data: &[u8]) {
    let check = |a: &Air, now: u64| {
        assert!(a.radios().count() <= air::MAX_RADIOS);
        for (_, _, h) in a.radios() {
            assert!(!h.is_empty() && h.len() <= air::MAX_HOURS && h.is_sorted_by_key(|h| h.at_ms));
            assert!(h.iter().all(|h| h.at_ms <= now.cast_signed() && h.busy() <= 100 && h.others() <= 100 && h.channel > 0));
        }
    };
    let (mut a, mut now, mut boot) = (Air::default(), 30_000u64, 1_700_000_000_000i64);
    if a.load(data, boot, now).is_some() {
        check(&a, now);
    }
    for d in data.as_chunks::<4>().0.iter().take(600) {
        let [who, channel, busy, step] = *d;
        now += u64::from(step) * if step & 128 != 0 { 100_000 } else { 1000 };
        let band = ["ng", "na", "6e", "?"][usize::from(who & 3)];
        let mut r = Radio { band: band.into(), ..Radio::default() };
        (r.air.busy, r.air.others) = (busy, busy / 2);
        let w = Wifi { band: band.into(), up: true, channel: (channel % 8).into(), ..Wifi::default() };
        a.note([2, 0, 0, 0, 0, who >> 2], &[r], &[w], now);
        check(&a, now);
        if step == 77 {
            let saved = a.save(boot);
            boot += now.cast_signed() + if busy & 1 != 0 { -5_000_000 } else { 20_000 };
            now = 30_000;
            a = Air::default();
            if busy & 2 == 0 {
                // Seen before the saved ones were read.
                let r = Radio { band: "ng".into(), ..Radio::default() };
                a.note([2, 0, 0, 0, 0, who >> 2], &[r], &[Wifi { band: "ng".into(), up: true, channel: 1, ..Wifi::default() }], now);
                now += 10_000;
            }
            if let Some(s) = saved {
                assert!(s.len() <= air::MAX_BYTES && a.load(&s, boot, now).is_some(), "what was saved does not read");
            }
            check(&a, now);
        }
    }
}

/// What went through a device: any counters, clocks and saved bytes.
fn flows(data: &[u8]) {
    let check = |f: &Flows, now: u64| {
        assert!(f.series().count() <= flow::MAX_SERIES);
        for (of, fine, hours) in f.series() {
            assert!(!hours.is_empty() && hours.len() <= flow::MAX_HOURS && fine.len() <= flow::MAX_FINE, "{of:?}");
            for (steps, len) in [(fine, flow::FINE_MS), (hours, flow::HOUR_MS)] {
                assert!(steps.is_sorted_by_key(|s| s.at_ms) && steps.iter().all(|s| s.at_ms <= now.cast_signed() && s.ms > 0));
                let _ = steps.iter().map(|s| (s.bps(), s.peak(), len)).count();
            }
        }
    };
    let (mut f, mut now, mut boot) = (Flows::default(), 60_000u64, 1_700_000_000_000i64);
    if f.load(data, boot, now).is_some() {
        check(&f, now);
        let saved = f.save(boot);
        assert!(saved.is_none_or(|s| s.len() <= flow::MAX_BYTES && Flows::default().load(&s, boot, now).is_some()));
    }
    let (mut speeds, mut bytes) = (Speeds::default(), 0u64);
    for d in data.as_chunks::<4>().0.iter().take(400) {
        let [who, count, more, step] = *d;
        now += u64::from(step) * if step & 128 != 0 { 100_000 } else { 200 };
        bytes = bytes.wrapping_add(u64::from(count) << (more & 63));
        let port = |idx: u8| Port { idx, up: who & 4 == 0 || idx > 1, uplink: idx == who & 1, rx_bytes: bytes, tx_bytes: bytes / 2, ..Port::default() };
        let mut r = Report { ports: (0..3).map(port).collect(), ..Report::default() };
        if who & 8 != 0 {
            let usage = ["user", "downlink", "uplink", ""][usize::from(who >> 4 & 3)];
            r.wifis = vec![Wifi { band: ["ng", "na", "6e", "?"][usize::from(who >> 6)].into(), usage: usage.into(), up: true, ssid: String::from_utf8_lossy(data).into_owned(), tx_bytes: bytes, ..Wifi::default() }];
        }
        speeds.heard(&r, now);
        let dev = [2, 0, 0, 0, 0, who & 1];
        let some = f.note(dev, &r, &speeds, now);
        assert!(!some || f.of(dev).all(|of| !f.steps(dev, &of.id(), false).is_empty()));
        if more == 9 {
            f.keep(u32::from(count), now);
        }
        check(&f, now);
        if step == 77 {
            let saved = f.save(boot);
            boot += now.cast_signed() + if count & 1 != 0 { -5_000_000 } else { 20_000 };
            now = 60_000;
            (f, speeds) = (Flows::default(), Speeds::default());
            if let Some(s) = saved {
                assert!(s.len() <= flow::MAX_BYTES && f.load(&s, boot, now).is_some(), "what was saved does not read");
            }
            check(&f, now);
        }
    }
}

/// Channels chosen from any record, at any time: allowed ones only, never one
/// of ours nearby, and one change a day.
fn channels(data: &[u8]) {
    if let Some(c) = Choices::load(data) {
        assert_eq!(Choices::load(&c.save()), Some(c));
    }
    let (mut a, mut c, mut now, mut last) = (Air::default(), Choices::default(), 0u64, i64::MIN / 2);
    for d in data.as_chunks::<4>().0.iter().take(300) {
        let [who, on, others, step] = *d;
        let band = if who & 1 == 0 { Band::G2 } else { Band::G5 };
        let mut r = Radio { band: band.name().into(), ..Radio::default() };
        (r.air.busy, r.air.others) = (others, others);
        let aps: Vec<channel::Look> = (0..3u8)
            .map(|n| {
                let set = (on >> 6 == n).then_some(if band == Band::G2 { 6 } else { 36 });
                let auto = if band == Band::G2 { [1, 6, 11, 13][usize::from(on >> (2 * n) & 3)] } else { [36, 44, 100, 48][usize::from(on >> (2 * n) & 3)] };
                let channel = c.chosen([n; 6], band, set).or(set).unwrap_or(auto);
                channel::Look { ap: [n; 6], band, radio: &r, channel, width: [20, 40, 80, 0][usize::from(who >> 1 & 3)], bssids: Vec::new(), set, set_too: who & 8 != 0, mesh: who & 16 != 0, settled: who & 32 == 0 }
            })
            .collect();
        // A day at once.
        for h in 0..u64::from(step % 26) {
            for l in &aps {
                a.note(l.ap, core::slice::from_ref(&r), &[Wifi { band: r.band.clone(), up: true, channel: l.channel.into(), ..Wifi::default() }], now + h * 3_600_000);
            }
        }
        now += u64::from(step % 26) * 3_600_000 + 1000;
        let unix = 1_700_000_000 + (now / 1000).cast_signed() - if step > 250 { 90_000 } else { 0 };
        for s in c.step(&aps, &a, now, unix) {
            let l = aps.iter().find(|l| l.ap == s.ap).unwrap();
            assert!(l.settled && !l.mesh);
            if s.outcome == channel::Outcome::Open {
                assert!(s.from == l.channel && s.to != s.from && s.before >= channel::BUSY && (l.set.is_none() || l.set_too));
                assert!(channel::ok(band, s.to, Some(l.width.max(20))) && aps.iter().all(|o| o.ap == s.ap || o.channel != s.to), "{s:?}");
            }
            if s.outcome != channel::Outcome::Better {
                assert!(!(0..APART_SECS).contains(&(unix - last)), "two in a day");
                last = unix;
            }
        }
        assert!(c.changes().len() <= MAX_CHANGES && Choices::load(&c.save()).as_ref() == Some(&c));
    }
}

fuzz_target!(|data: &[u8]| {
    air(data);
    flows(data);
    channels(data);
    power(data);
    history(data);
    problems(data);
    // The store's record: any bytes.
    if let Some(d) = saved::decode(saved::FORMAT, data) {
        assert_eq!(saved::encode(&d).len(), data.len());
        let _ = Control::new(d);
    }
    if let Some(l) = away::decode(away::FORMAT, data) {
        assert_eq!(away::encode(&l), data);
    }
    clients(data);
    plan(data);
    text(data);
    wifi(data);
    wifi_text(data);
    let mut c = Control::new(Vec::new());
    // What each real device has, and what was last written to the store.
    let mut keys = [Key::FACTORY; 3];
    let mut store: Vec<Saved> = Vec::new();
    // When each was last heard with a key of its own (or the start).
    let mut heard = [0u64; 3];
    // It has a key that is not ours: dropped here while it kept it.
    let mut theirs = [false; 3];
    let mut now = Now { mono_ms: 0, unix_ms: 0 };
    let mut n = 0u8;
    for op in data.as_chunks::<2>().0.iter().take(300) {
        let [op, arg] = *op;
        let m = mac(arg);
        let i = usize::from(arg % 3);
        now.mono_ms += u64::from(arg) * 500;
        n = n.wrapping_add(1);
        match op % 8 {
            // The real device (0-2), or someone with the factory key (3) or
            // any key (4). `arg` >= 128: the answer is lost.
            who @ 0..=4 => {
                let real = who <= 2;
                let key = match who {
                    0..=2 => keys[i],
                    3 => Key::FACTORY,
                    // Not one that was given out ([`random`]): nobody guesses those.
                    _ => Key::new([arg; 16]),
                };
                let json = format!(r#"{{"mac":"02:00:00:00:00:0{i}","cfgversion":"{}","vap_table":[{{"usage":"user","sta_table":[{{"mac":"02:00:00:00:01:01"}},{{"mac":"02:00:00:00:01:02"}}]}}]}}"#, op / 8);
                let body = seal_report(m, &key, arg & 64 != 0, [n; 16], json.as_bytes());
                let a = c.inform(&body, Place { ip: [192, 0, 2, 9].into(), network: String::new(), router: [192, 0, 2, 1].into() }, [n; 16], now);
                // Let go: only one that was silent. It may have been off with
                // its key: its reset button, as for one removed.
                if a.save && a.body.is_none() {
                    assert!(now.mono_ms - heard[i] >= 60_000, "dropped while it reports");
                    (keys[i], theirs[i]) = (Key::FACTORY, false);
                }
                if real && !key.is_factory() && a.body.is_some() {
                    heard[i] = now.mono_ms;
                }
                if a.save {
                    store = c.saved().cloned().collect();
                }
                let managed = store.iter().find(|s| s.mac == m);
                let Some(b) = a.body else {
                    // A device of ours with a key of its own is always heard.
                    assert!(!real || key.is_factory() || managed.is_none() || theirs[i], "locked out");
                    continue;
                };
                let text = Packet::parse(&b).unwrap().open(&key).expect("sealed with the sender's key");
                let text = String::from_utf8(text).unwrap();
                if key.is_factory() {
                    assert!(!text.contains("system_cfg") && !text.contains("secret"));
                    let s = managed.expect("a key for a device of ours, saved");
                    assert!(!s.confirmed && text.contains(&format!("authkey={}", s.key.to_hex())));
                    if real && arg < 128 {
                        keys[i] = s.key;
                    }
                } else {
                    theirs[i] = false;
                    assert!(!text.contains("authkey"));
                    assert!(real, "a guessed key");
                    if real && arg < 128 && text.contains("setdefault") {
                        keys[i] = Key::FACTORY;
                    }
                }
            }
            // Taken over with the key it has, or a wrong one.
            5 if op & 8 != 0 => {
                let right = arg < 128;
                let key = if right { keys[i] } else { Key::new(random(n)) };
                let known = c.device(m).is_some();
                let r = c.take(m, key, now);
                assert!(r.is_err() || !known && !key.is_factory());
                assert!(c.device(m).is_some() == known, "ours before it reported with the key");
            }
            5 => {
                let has_key = c.device(m).is_some_and(|d| d.adopted());
                if c.adopt(m, random(n), now).is_ok() {
                    assert!(!has_key || now.mono_ms - heard[i] >= 60_000, "adopted again while it reports");
                    store = c.saved().cloned().collect();
                }
            }
            6 => {
                let cfg = Cfg::parse(&format!("secret={arg}")).unwrap();
                let _ = c.configure(m, cfg, [192, 0, 2, 1 + (arg >> 7)].into());
                match op >> 6 {
                    1 => drop(c.leave(m)),
                    // Only when it is gone: its key goes too.
                    2 if c.forget(m) => {
                        if op & 8 != 0 {
                            theirs[i] = !keys[i].is_factory();
                        } else {
                            (keys[i], theirs[i]) = (Key::FACTORY, false);
                        }
                        store = c.saved().cloned().collect();
                    }
                    3 if op & 8 != 0 => drop(c.retry(m)),
                    3 => c.unconfigure(m),
                    0 => drop(c.first(m, op & 8 != 0, now)),
                    _ => c.expire(now),
                }
                if op & 32 != 0 {
                    let _ = c.act(m, Reply::FactoryReset);
                }
                let _ = c.restart(m, now);
                let _ = c.locate(m, op & 16 != 0, now);
                let _ = c.power_cycle(m, 2, &[1], now);
                let _ = c.kick(m, [2, 0, 0, 0, 1, op % 4]);
                let _ = c.keep_away(m, [2, 0, 0, 0, 1, op % 4], now);
                c.let_in(m, [2, 0, 0, 0, 1, op % 8], now);
            }
            _ => {
                let blocked = c.blocked();
                assert!(away::decode(away::FORMAT, &away::encode(&blocked)).as_ref() == Some(&blocked));
                c = Control::new(store.clone());
                (now.mono_ms, heard) = (0, [0; 3]);
                for (ap, client) in &blocked {
                    c.let_in(*ap, *client, now);
                }
                assert!(blocked.iter().all(|b| c.device(b.0).is_none() || c.blocked().contains(b)), "one never let in");
            }
        }
        assert!(c.devices().filter(|d| matches!(d.delivery(), Some(Delivery::Sent(_)))).count() <= 1);
        assert!(c.saved().count() <= MAX_DEVICES && c.others(now).count() <= MAX_OTHERS);
    }
});
