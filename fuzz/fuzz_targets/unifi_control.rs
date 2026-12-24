//! Adopting and configuring UniFi devices (`crates/unifi-control`): any
//! order of reports, clicks and restarts.
//! Checks: only a device's own key opens a configuration; the factory key
//! gets a key only between a click and the device's use of it; an answer
//! never carries a key that is not saved; the real device is never locked
//! out; lists stay within their bounds.
#![no_main]

use libfuzzer_sys::fuzz_target;
use unifi_control::switch::{self, Login, Net, Site, Wish};
use unifi_control::{Control, Delivery, MAX_DEVICES, MAX_OTHERS, Now, Place, Saved, saved};
use unifi_proto::cfg::Cfg;
use unifi_proto::packet::seal_report;
use unifi_proto::report::{Host, Port};
use unifi_proto::{Key, Mac, Packet, Reply, Report};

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
    let site = Site { here, nets: &nets, router: ROUTER, tagged: next() % 2 == 1, foreign: next() % 2 == 1 };
    let Ok(p) = switch::plan(&r, site, management, &wishes, login) else { return };
    let c = p.cfg;
    // One taken over: only when its own VLAN is known.
    let own = nets.iter().find(|n| n.name == here).map_or(0, |n| n.vlan);
    assert!(!site.foreign || heard.2 < 60 && (1..=8).contains(&heard.0) && (host.vlan == 1 || own > 1 && host.vlan == own));
    // Never to a network where the router was not just heard.
    if p.network != here {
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
    // What is sent is what was made: no line of a name's own.
    assert_eq!(Cfg::parse(&c.to_text()).unwrap(), c);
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

fuzz_target!(|data: &[u8]| {
    // The store's record: any bytes.
    if let Some(d) = saved::decode(saved::FORMAT, data) {
        assert_eq!(saved::encode(&d).len(), data.len());
        let _ = Control::new(d);
    }
    plan(data);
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
                let json = format!(r#"{{"mac":"02:00:00:00:00:0{i}","cfgversion":"{}"}}"#, op / 8);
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
                if c.adopt(m, random(n), now).is_ok() {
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
            }
            _ => {
                c = Control::new(store.clone());
                (now.mono_ms, heard) = (0, [0; 3]);
            }
        }
        assert!(c.devices().filter(|d| matches!(d.delivery(), Some(Delivery::Sent(_)))).count() <= 1);
        assert!(c.saved().count() <= MAX_DEVICES && c.others(now).count() <= MAX_OTHERS);
    }
});
