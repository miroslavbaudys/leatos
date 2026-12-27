//! UniFi devices (`crates/unifi-proto`): everything the LAN can send.
//! Checks: no panic; reports and texts within their bounds; a sealed packet
//! opens to the same bytes, and with GCM not after a changed byte;
//! configuration text reads back the same and a value never adds a line.
#![no_main]

use core::cmp::Ordering;
use libfuzzer_sys::fuzz_target;
use unifi_proto::cfg::Cfg;
use unifi_proto::packet::{MAX_JSON, seal, seal_report, seal_report_snappy};
use unifi_proto::report::{MAX_CLIENTS, MAX_HOSTS, MAX_NEIGHBORS, MAX_PORTS, MAX_RADIOS, MAX_WIFIS};
use unifi_proto::snappy;
use unifi_proto::{Key, Mac, MgmtCfg, Packet, Reply, Report, discovery, firmware};

const MAC: Mac = [2, 0, 0, 0, 0, 8];
const TEXT: usize = 128;

fn check(json: &[u8], mac: Mac) {
    let Ok(r) = Report::parse(json, mac) else { return };
    assert_eq!(r.mac, mac);
    assert!(r.ports.len() <= MAX_PORTS && r.neighbors.len() <= MAX_NEIGHBORS);
    for s in [&r.model, &r.model_display, &r.version, &r.hostname, &r.ip, &r.cfgversion, &r.inform_url] {
        assert!(s.len() <= TEXT && !s.chars().any(char::is_control));
    }
    for p in &r.ports {
        assert!(p.hosts.len() <= MAX_HOSTS && p.name.len() <= TEXT);
    }
    assert!(r.radios.len() <= MAX_RADIOS && r.wifis.len() <= MAX_WIFIS);
    assert!(r.radios.iter().all(|r| r.air.busy <= 100));
    for w in &r.wifis {
        assert!(w.clients.len() <= MAX_CLIENTS && w.ssid.len() <= TEXT);
        assert!(w.clients.iter().all(|c| c.hostname.len() <= TEXT && c.ip.len() <= TEXT));
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else { return };
    match mode % 6 {
        // Raw bytes to port 8080.
        0 => {
            if let Ok(p) = Packet::parse(rest)
                && let Ok(json) = p.open(&Key::FACTORY)
            {
                assert!(json.len() <= MAX_JSON);
                check(&json, p.mac());
            }
        }
        // Any JSON, as a report from MAC.
        1 => {
            check(rest, MAC);
            // Any bytes as compressed ones.
            if let Ok(d) = snappy::decompress(rest, 5000) {
                assert!(d.len() <= 5000);
            }
            let mut json = br#"{"mac":"02:00:00:00:00:08","#.to_vec();
            json.extend_from_slice(rest);
            check(&json, MAC);
        }
        // A valid packet around any bytes, then one with a changed byte.
        2 => {
            let Some((&[at1, at2, flip], text)) = rest.split_first_chunk::<3>() else { return };
            let (key, iv) = (Key::new([flip; 16]), [at1; 16]);
            for gcm in [false, true] {
                for mut b in [seal(MAC, &key, gcm, iv, text), seal_report(MAC, &key, gcm, iv, text), seal_report_snappy(MAC, &key, gcm, iv, text)] {
                    assert_eq!(Packet::parse(&b).unwrap().open(&key).unwrap(), text);
                    let at = usize::from(u16::from_be_bytes([at1, at2])) % b.len();
                    if flip == 0 {
                        continue;
                    }
                    b[at] ^= flip;
                    let opened = Packet::parse(&b).and_then(|p| p.open(&key));
                    // The packet version (4..8) is not looked at, but authenticated.
                    // The flags (14..16) say whether it is GCM: without that one it is
                    // read as CBC, which has no seal, so it may open as noise.
                    let noise = (14..16).contains(&at) && opened.as_ref().is_ok_and(|t| t != text);
                    assert!(!gcm || opened.is_err() || noise, "changed byte {at} not noticed");
                }
            }
        }
        3 => {
            if let Some(a) = discovery::parse(rest) {
                assert!(a.mac[0] & 1 == 0);
                for s in [&a.model, &a.version, &a.hostname] {
                    assert!(s.len() <= TEXT && !s.chars().any(char::is_control));
                }
            }
        }
        // Ubiquiti's list of firmware, and versions as devices say them.
        4 => {
            if let Ok(Some(r)) = firmware::newest(rest, "USC8") {
                assert!(r.version.len() <= 43 && r.version.bytes().all(|b| b == b'.' || b.is_ascii_digit()));
                assert!(r.date.is_empty() || r.date.len() == 10);
                assert_eq!(firmware::compare(&r.version, &r.version), Some(Ordering::Equal));
            }
            let text = String::from_utf8_lossy(rest);
            if let Some(o) = firmware::compare(&text, "7.6.11.17272") {
                assert_eq!(firmware::compare("7.6.11.17272", &text), Some(o.reverse()));
            }
            if let Some(u) = firmware::url("", &text) {
                assert!(u.len() < 120 && !u.contains(['\r', '\n', ' ']));
            }
        }
        _ => {
            let text = String::from_utf8_lossy(rest);
            if let Ok(c) = Cfg::parse(&text) {
                let again = Cfg::parse(&c.to_text()).expect("own text reads back");
                assert_eq!(again, c);
                for (k, v) in c.iter() {
                    assert_eq!(c.get(k), Some(v), "a key is there once");
                }
            }
            let m = MgmtCfg { cfgversion: "0".into(), key: None, inform_url: text.into_owned(), fast_apply: mode & 128 != 0, leds: mode & 64 != 0 };
            if let Ok(t) = m.to_text() {
                assert_eq!(t.lines().count(), 7, "a value added a line");
            }
            let _ = Reply::Manage(m).to_json(0);
        }
    }
});
