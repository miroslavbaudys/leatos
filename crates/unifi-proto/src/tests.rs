use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use serde_json::{Value, json};

use crate::cfg::{Cfg, CfgError, MAX_CFG};
use crate::packet::{HEADER, MAX_JSON, MAX_PACKET, seal, seal_report, seal_report_snappy};
use crate::report::{MAX_HOSTS, MAX_PORTS};
use crate::*;

const MAC: Mac = [2, 0, 0, 0, 0, 8];
const IV: [u8; 16] = *b"0123456789abcdef";
/// Captured from a real access point (testdata/README.md).
const CAPTURE: &[u8] = include_bytes!("../testdata/gcm_zlib.dat");

fn hex(s: &str) -> Vec<u8> {
    s.as_bytes().chunks(2).map(|c| u8::from_str_radix(core::str::from_utf8(c).unwrap(), 16).unwrap()).collect()
}

fn key() -> Key {
    Key::new(*b"a device's own k")
}

#[test]
fn a_real_devices_packet_opens() {
    let key = Key::from_hex("05223125e6b44aca0a0599551168d766").unwrap();
    let p = Packet::parse(CAPTURE).unwrap();
    assert!(p.is_gcm());
    assert_eq!(p.mac(), [0xfc, 0xec, 0xda, 0xfc, 0xc5, 0x35]);
    let r = Report::parse(&p.open(&key).unwrap(), p.mac()).unwrap();
    assert_eq!((r.model.as_str(), r.version.as_str()), ("U7PG2", "4.0.66.10832"));
    assert_eq!(r.cfgversion, "4bd42ec8af031f27");
    assert_eq!(p.open(&Key::FACTORY), Err(Error::Key));
}

/// Made with Python's zlib and `openssl enc -aes-128-cbc`.
#[test]
fn a_factory_packet_made_elsewhere_opens() {
    let b = hex(concat!(
        "544e4255000000000200000000080003000102030405060708090a0b0c0d0e0f0000000100000040",
        "e3eec26a7572477f001a0a21098a9d47a2d42addeb4040364918219785f2f49344bec5f1a89891ab",
        "82037af27d7319a7e5f3f81ade3243d9d53e9920b24e6402"
    ));
    let p = Packet::parse(&b).unwrap();
    assert!(!p.is_gcm());
    let r = Report::parse(&p.open(&Key::FACTORY).unwrap(), MAC).unwrap();
    assert_eq!(r.model, "USC8");
    assert!(r.factory);
    assert_eq!(p.open(&key()), Err(Error::Key));
}

#[test]
fn packets_round_trip() {
    for gcm in [false, true] {
        for len in [0, 1, 15, 16, 17, 5000] {
            let text = vec![b'x'; len];
            for b in [seal(MAC, &key(), gcm, IV, &text), seal_report(MAC, &key(), gcm, IV, &text)] {
                let p = Packet::parse(&b).unwrap();
                assert_eq!((p.mac(), p.is_gcm()), (MAC, gcm));
                assert_eq!(p.open(&key()).unwrap(), text);
                let a = p.answer(&key(), *b"another 16 bytes", b"{}");
                let a = Packet::parse(&a).unwrap();
                assert_eq!((a.mac(), a.is_gcm()), (MAC, gcm));
                assert_eq!(a.open(&key()).unwrap(), b"{}");
            }
        }
    }
}

#[test]
fn a_changed_gcm_packet_does_not_open() {
    let good = seal_report(MAC, &key(), true, IV, b"{\"mac\":\"02:00:00:00:00:08\"}");
    // Every byte after the magic: MAC, flags, IV, lengths, payload, tag.
    for i in 4..good.len() {
        let mut b = good.clone();
        b[i] ^= 1;
        assert!(Packet::parse(&b).and_then(|p| p.open(&key())).is_err(), "byte {i}");
    }
}

#[test]
fn what_is_no_packet_is_refused() {
    let good = seal(MAC, &key(), true, IV, b"{}");
    let err = |b: &[u8]| Packet::parse(b).map(|_| ()).unwrap_err();
    assert_eq!(err(&[]), Error::Malformed);
    assert_eq!(err(&good[..HEADER - 1]), Error::Malformed);
    assert_eq!(err(&good[..good.len() - 1]), Error::Malformed);
    assert_eq!(err(&vec![0; MAX_PACKET + 1]), Error::TooLarge);
    let flags = |f: u8| {
        let mut b = good.clone();
        b[15] = f;
        Packet::parse(&b).unwrap().open(&key())
    };
    assert_eq!(flags(0), Err(Error::Plaintext));
    assert_eq!(flags(8), Err(Error::Plaintext));
    assert_eq!(flags(5), Err(Error::Key), "CBC with Snappy: the wrong cipher");
    assert_eq!(flags(13), Err(Error::Key), "the flags are authenticated");
    // A CBC payload that is empty or no whole number of blocks.
    let mut b = seal(MAC, &key(), false, IV, b"{}");
    b.truncate(HEADER);
    b[39] = 0;
    assert_eq!(Packet::parse(&b).unwrap().open(&key()), Err(Error::Key));
}

#[test]
fn a_small_packet_cannot_become_a_huge_report() {
    let fits = seal_report(MAC, &key(), true, IV, &vec![b' '; MAX_JSON]);
    assert_eq!(Packet::parse(&fits).unwrap().open(&key()).unwrap().len(), MAX_JSON);
    let bomb = seal_report(MAC, &key(), true, IV, &vec![b' '; 40 * MAX_JSON]);
    assert!(bomb.len() < MAX_PACKET);
    assert_eq!(Packet::parse(&bomb).unwrap().open(&key()), Err(Error::TooLarge));
    let fits = seal_report_snappy(MAC, &key(), true, IV, &vec![b' '; MAX_JSON]);
    assert_eq!(Packet::parse(&fits).unwrap().open(&key()).unwrap().len(), MAX_JSON);
    let bomb = seal_report_snappy(MAC, &key(), true, IV, &vec![b' '; MAX_JSON + 1]);
    assert_eq!(Packet::parse(&bomb).unwrap().open(&key()), Err(Error::TooLarge));
}

/// By the format's description, not by our own `compress`.
#[test]
fn snappy() {
    let d = |b: &[u8]| crate::snappy::decompress(b, 100);
    assert_eq!(d(b"\0").unwrap(), b"");
    assert_eq!(d(b"\x03\x08abc").unwrap(), b"abc");
    // Literals with a length of one and of two bytes.
    assert_eq!(d(b"\x03\xf0\x02abc").unwrap(), b"abc");
    assert_eq!(d(b"\x03\xf4\x02\0abc").unwrap(), b"abc");
    // Copies with an offset of 1, 2 and 4 bytes; they may overlap.
    assert_eq!(d(b"\x09\x08abc\x09\x03").unwrap(), b"abcabcabc");
    assert_eq!(d(b"\x09\x08abc\x16\x03\0").unwrap(), b"abcabcabc");
    assert_eq!(d(b"\x09\x08abc\x17\x03\0\0\0").unwrap(), b"abcabcabc");
    assert_eq!(d(b"\x41\0a\xfe\x01\0").unwrap(), vec![b'a'; 65]);
    for bad in [
        &b""[..], b"\x03", b"\x03\x08ab", b"\x04\x08abc", b"\x02\x08abc", b"\x80", b"\x80\x80\x80\x80\x80\x01",
        b"\x09\x08abc\x09\x04", b"\x09\x08abc\x09\0", b"\x08\x08abc\x09\x03", b"\x09\x08abc\x16\x03", b"\x03\xf0", b"\x40\0",
    ] {
        assert_eq!(d(bad), Err(Error::Malformed), "{bad:?}");
    }
    assert_eq!(d(b"\x65\0"), Err(Error::TooLarge));
    assert_eq!(d(b"\xff\xff\xff\xff\x0f"), Err(Error::TooLarge));
}

/// A USW Flex's report, before and after adoption.
#[test]
fn a_report_with_snappy() {
    let json = format!(r#"{{"port_table":[{}]}}"#, r#"{"port_idx":1,"mac_table":[]},"#.repeat(300));
    for gcm in [false, true] {
        let b = seal_report_snappy(MAC, &key(), gcm, IV, json.as_bytes());
        assert!(b.len() < json.len() / 5);
        let p = Packet::parse(&b).unwrap();
        assert_eq!(p.open(&key()).unwrap(), json.as_bytes());
        assert_eq!(p.open(&Key::FACTORY), Err(Error::Key));
    }
}

#[test]
fn keys() {
    let k = Key::from_hex("ba86f2bbe107c7c57eb5f2690775c712").unwrap();
    assert!(k.is_factory());
    assert_eq!(k.to_hex(), "ba86f2bbe107c7c57eb5f2690775c712");
    assert_eq!(Key::from_hex(&key().to_hex()), Some(key()));
    for bad in ["", "ba86", "xa86f2bbe107c7c57eb5f2690775c712", "+a86f2bbe107c7c57eb5f2690775c712"] {
        assert_eq!(Key::from_hex(bad), None, "{bad}");
    }
    assert_eq!(format!("{:?}", key()), "Key(..)");
}

fn report(v: &Value) -> Result<Report, Error> {
    Report::parse(v.to_string().as_bytes(), MAC)
}

#[test]
fn a_switchs_report() {
    let r = report(&json!({
        "mac": "02:00:00:00:00:08", "model": "USC8", "model_display": "USC-8",
        "version": "7.6.11.17272", "hostname": "USC-8", "ip": "192.0.2.61",
        "cfgversion": "?", "default": true, "uptime": 240, "inform_url": "http://unifi:8080/inform",
        "sys_stats": {"loadavg_1": "0.5", "deep": [[{}]]}, "stp_priority": "4096", "root_switch": "02:00:00:00:00:0C",
        "port_table": [
            {"port_idx": 1, "name": "Port 1", "up": true, "enable": true, "is_uplink": true,
             "speed": 1000, "full_duplex": true, "rx_bytes": 5_000_000_000u64, "tx_bytes": 7,
             "stp_state": "forwarding", "port_poe": false,
             "mac_table": [{"mac": "02:00:00:00:00:01", "vlan": 1, "ip": "192.0.2.1", "age": 2, "static": false}]},
            {"port_idx": 8, "port_poe": true, "poe_mode": "off", "mac_table": []},
        ],
        "lldp_table": [
            {"chassis_id": "02:00:00:00:00:0C", "is_wired": true, "local_port_idx": 8, "local_port_name": "Port 8",
             "mgmt_ips": ["192.0.2.62"], "port_descr": "eth0", "port_id": "02:00:00:00:00:0C"},
            {"chassis_id": "a host", "local_port_idx": 1}],
    }))
    .unwrap();
    assert!(r.factory);
    assert_eq!((r.uptime_secs, r.ports.len()), (240, 2));
    assert_eq!((r.stp_priority, r.stp_root), (Some(4096), Some([2, 0, 0, 0, 0, 12])));
    let p = &r.ports[0];
    assert_eq!(p.stp_state, "forwarding");
    assert!(p.up && p.enabled && p.uplink && p.full_duplex && !p.poe);
    assert_eq!((p.idx, p.speed, p.rx_bytes), (1, 1000, 5_000_000_000));
    assert_eq!(p.hosts, [Host { mac: [2, 0, 0, 0, 0, 1], vlan: 1, ip: "192.0.2.1".into(), age_secs: 2 }]);
    assert!(r.ports[1].poe && !r.ports[1].up);
    assert_eq!(r.neighbors, [Neighbor { port: 8, mac: [2, 0, 0, 0, 0, 12] }, Neighbor { port: 1, mac: [0; 6] }]);
    assert_eq!(r.ports[1].poe_mode, "off");
}

#[test]
fn an_access_points_report() {
    let client = json!({"mac": "02:00:00:00:00:01", "hostname": "phone", "ip": "192.0.2.9", "signal": -56, "tx_rate": 455_800, "idletime": 8, "uptime": 300, "vlan_id": 1, "rx_bytes": 5_000_000_000u64, "tx_bytes": "7"});
    let r = report(&json!({
        "mac": "02:00:00:00:00:08", "model": "UAP6MP", "version": "8.8.16.20189",
        "radio_table": [{"name": "wifi0", "radio": "ng", "athstats": {"cu_total": 41, "cu_self_tx": 1}, "scan_table": [{}]},
                        {"radio": "na", "athstats": 5}, {"radio": "6e", "athstats": {"cu_total": 200}}],
        "vap_table": [{"essid": "Home", "radio": "na", "up": true, "channel": 48, "bw": 40, "tx_power": 17, "usage": "user", "rx_bytes": 8, "tx_bytes": 9, "sta_table": [client]},
                      {"essid": "vwire-1", "usage": "downlink", "tx_power": -1, "sta_table": null, "bssid": "02:00:00:00:02:01"}, {"usage": "uplink", "bssid": ""}],
    }))
    .unwrap();
    assert_eq!(r.radios.iter().map(|r| (r.band.as_str(), r.air.busy)).collect::<Vec<_>>(), [("ng", 41), ("na", 0), ("6e", 100)]);
    let w = &r.wifis[0];
    assert_eq!((w.ssid.as_str(), w.band.as_str(), w.up, w.channel, w.width, w.power), ("Home", "na", true, 48, 40, 17));
    let phone = Client { mac: [2, 0, 0, 0, 0, 1], hostname: "phone".into(), ip: "192.0.2.9".into(), signal: -56, tx_rate: 455_800, idle_secs: 8, uptime_secs: Some(300), rx_bytes: 5_000_000_000, tx_bytes: 7 };
    assert_eq!(w.clients, [phone]);
    assert_eq!((w.rx_bytes, w.tx_bytes, r.wifis[1].rx_bytes), (8, 9, 0));
    assert_eq!((r.wifis[1].usage.as_str(), r.wifis[1].power, r.wifis[1].clients.len()), ("downlink", -1, 0));
    assert_eq!((r.wifis[1].bssid, r.wifis[2].bssid), ([2, 0, 0, 0, 2, 1], [0; 6]));
    // Bounded.
    let many = json!({"sta_table": vec![client; MAX_CLIENTS + 9]});
    let r = report(&json!({"mac": "02:00:00:00:00:08", "radio_table": vec![json!({}); 99], "vap_table": vec![many; MAX_WIFIS + 9]})).unwrap();
    assert_eq!((r.radios.len(), r.wifis.len(), r.wifis[0].clients.len()), (MAX_RADIOS, MAX_WIFIS, MAX_CLIENTS));
}

#[test]
fn what_a_radio_hears_and_what_ports_count() {
    let heard = json!({"essid": "Next door", "bssid": "02:00:00:00:09:01", "channel": 6, "bw": 20, "signal": -71, "age": 1836});
    let r = report(&json!({
        "mac": "02:00:00:00:00:08", "overheating": true,
        "system-stats": {"cpu": "15.5", "mem": "24.0", "uptime": "985569"}, "sys_stats": {"loadavg_1": "2.16", "mem_total": 939_495_424, "mem_used": 1},
        "port_table": [{"port_idx": 1, "rx_errors": 3, "tx_errors": 4, "rx_dropped": 9, "link_down_count": 27}, {"port_idx": 2, "rx_errors": -1}],
        "radio_table": [{"radio": "ng", "athstats": {"cu_total": 38, "cu_interf": 25}, "scan_table": [heard, 5], "spectrum_table_time": 64648,
                         "spectrum_table": [{"channel": 36, "width": 40, "utilization": 42, "interference": -96}, {"utilization": 120}]},
                        {"scan_table": vec![json!({}); MAX_HEARD + 9], "spectrum_table": vec![json!({}); MAX_CHANNELS + 9]}],
    }))
    .unwrap();
    assert!(r.overheating);
    assert_eq!((r.load, r.memory), (Some(Load { cpu: Some(16), memory: Some(24) }), 939_495_424));
    assert_eq!(r.ports.iter().map(|p| (p.errors, p.link_downs)).collect::<Vec<_>>(), [(7, 27), (0, 0)]);
    let (a, b) = (&r.radios[0], &r.radios[1]);
    assert_eq!((a.air.busy, a.air.others, a.measured_secs), (38, 25, 64648));
    assert_eq!(a.heard, [Heard { ssid: "Next door".into(), bssid: [2, 0, 0, 0, 9, 1], channel: 6, width: 20, signal: -71, age_secs: 1836 }]);
    assert_eq!(a.measured, [Measured { channel: 36, width: 40, busy: 42 }, Measured { channel: 0, width: 0, busy: 100 }]);
    assert_eq!((b.heard.len(), b.measured.len()), (MAX_HEARD, MAX_CHANNELS));
}

use crate::report::{Client, Heard, Host, Load, MAX_CHANNELS, MAX_CLIENTS, MAX_HEARD, MAX_NEIGHBORS, Measured, MAX_RADIOS, MAX_WIFIS, Neighbor};

#[test]
fn odd_types_count_as_missing() {
    let r = report(&json!({
        "mac": "02:00:00:00:00:08", "model": ["USC8"], "version": 7, "default": "true",
        "uptime": "240", "ip": null, "hostname": {"a": [1, 2]}, "cfgversion": 1.5,
        "port_table": [1, "x", null, [[]], {"port_idx": 300, "speed": -1, "up": 1, "mac_table": {"a": 1}},
                       {"port_idx": 2.0, "mac_table": 3, "rx_bytes": u64::MAX}],
    }))
    .unwrap();
    assert_eq!((r.model.as_str(), r.version.as_str(), r.ip.as_str(), r.hostname.as_str()), ("", "7", "", ""));
    assert_eq!((r.factory, r.uptime_secs), (true, 240));
    assert_eq!(r.ports.len(), 2);
    assert_eq!((r.ports[0].idx, r.ports[0].speed, r.ports[0].up), (0, 0, true));
    assert_eq!((r.ports[1].idx, r.ports[1].rx_bytes), (2, 0));
    assert_eq!(report(&json!({"mac": "02:00:00:00:00:08", "port_table": 5})).unwrap().ports, []);
}

#[test]
fn a_report_is_bounded() {
    let host = json!({"mac": "02:00:00:00:00:01"});
    let r = report(&json!({
        "mac": "02:00:00:00:00:08", "hostname": "é\n".repeat(500),
        "port_table": vec![json!({"mac_table": vec![host; MAX_HOSTS + 9]}); MAX_PORTS + 9],
        "lldp_table": vec![json!({}); MAX_NEIGHBORS + 9],
    }))
    .unwrap();
    assert_eq!((r.ports.len(), r.ports[0].hosts.len(), r.neighbors.len()), (MAX_PORTS, MAX_HOSTS, MAX_NEIGHBORS));
    assert_eq!(r.hostname, "é".repeat(64));
}

#[test]
fn a_report_that_is_not_the_senders_is_refused() {
    assert_eq!(report(&json!({"mac": "02:00:00:00:00:09"})), Err(Error::Malformed));
    assert_eq!(report(&json!({"model": "USC8"})), Err(Error::Malformed));
    assert_eq!(report(&json!([])), Err(Error::Malformed));
    assert_eq!(Report::parse(b"{\"mac\":\"02:00:00:00:00:08\"", MAC), Err(Error::Malformed));
    // Nested deeper than the JSON reader goes: refused, no stack overflow.
    let deep = format!("{{\"mac\":\"02:00:00:00:00:08\",\"hostname\":{}", "[".repeat(100_000));
    assert_eq!(Report::parse(deep.as_bytes(), MAC), Err(Error::Malformed));
}

#[test]
fn macs() {
    assert_eq!(parse_mac("02:00:00:00:00:08"), Some(MAC));
    assert_eq!(parse_mac("FF:aB:00:00:00:08"), Some([0xff, 0xab, 0, 0, 0, 8]));
    for bad in ["", "02:00:00:00:00", "02:00:00:00:00:08:09", "2:0:0:0:0:8", "+2:00:00:00:00:08", "02-00-00-00-00-08"] {
        assert_eq!(parse_mac(bad), None, "{bad}");
    }
}

fn mgmt(key: Option<Key>) -> MgmtCfg {
    MgmtCfg {
        cfgversion: reply::cfgversion([0, 1, 2, 3, 4, 5, 6, 7]),
        key,
        inform_url: "http://192.0.2.1:8080/inform".into(),
        fast_apply: false,
        leds: true,
    }
}

fn answer(r: &Reply) -> Value {
    serde_json::from_slice(&r.to_json(1_700_000_000_123).unwrap()).unwrap()
}

#[test]
fn replies() {
    let time = "1700000000123";
    assert_eq!(answer(&Reply::Noop { interval_secs: 10 }), json!({"_type": "noop", "interval": 10, "server_time_in_utc": time}));
    assert_eq!(answer(&Reply::Reboot), json!({"_type": "reboot", "reboot_type": "soft", "server_time_in_utc": time}));
    assert_eq!(answer(&Reply::FactoryReset), json!({"_type": "setdefault", "server_time_in_utc": time}));
    assert_eq!(answer(&Reply::Locate(true))["cmd"], "set-locate");
    let kick = json!({"_type": "cmd", "cmd": "kick-sta", "mac": "02:00:00:00:01:0a", "server_time_in_utc": time});
    assert_eq!(answer(&Reply::Kick([2, 0, 0, 0, 1, 10])), kick);
    let block = answer(&Reply::Block([2, 0, 0, 0, 1, 10]));
    assert_eq!((&block["cmd"], &block["mac"], &answer(&Reply::Unblock([2; 6]))["cmd"]), (&json!("block-sta"), &kick["mac"], &json!("unblock-sta")));

    let v = answer(&Reply::Manage(mgmt(Some(key()))));
    assert_eq!((&v["_type"], v.get("system_cfg")), (&json!("setparam"), None));
    let text = v["mgmt_cfg"].as_str().unwrap();
    assert!(text.contains(&format!("\nauthkey={}\n", key().to_hex())), "{text}");
    assert!(text.contains("\ncfgversion=0001020304050607\n") && text.contains("\nuse_aes_gcm=true\n"));

    let mut system = Cfg::new();
    system.set("switch.managementvlan", "1").unwrap();
    let v = answer(&Reply::Configure { mgmt: mgmt(None), system });
    assert_eq!((&v["cfgversion"], &v["system_cfg"]), (&json!("0001020304050607"), &json!("switch.managementvlan=1\n")));
    assert!(!v["mgmt_cfg"].as_str().unwrap().contains("authkey"));
}

#[test]
fn a_value_cannot_add_a_line() {
    let mut m = mgmt(None);
    m.inform_url = "http://192.0.2.1/\nauthkey=0".into();
    assert_eq!(Reply::Manage(m).to_json(0), Err(CfgError::Value));
    let mut c = Cfg::new();
    assert_eq!(c.set("a", "b\nc=d"), Err(CfgError::Value));
    assert_eq!(c.set("a\nb", "c"), Err(CfgError::Value));
    assert_eq!(c.set("a=b", "c"), Err(CfgError::Value));
    assert_eq!(c, Cfg::new());
}

#[test]
fn configuration_text() {
    let mut c = Cfg::parse("# users\nusers.status=enabled\n\nswitch.vlan.1.id=1\nx.key=a=b\nswitch.vlanx=1\nx.key=c=d\n").unwrap();
    assert_eq!((c.get("x.key"), c.get("x")), (Some("c=d"), None));
    c.set("users.status", "disabled").unwrap();
    c.set("new", "").unwrap();
    c.remove("switch.vlan");
    let text = "users.status=disabled\nswitch.vlanx=1\nx.key=c=d\nnew=\n";
    assert_eq!(c.to_text(), text);
    assert_eq!(Cfg::parse(text).unwrap(), c);
    assert_eq!(c.iter().count(), 4);
    assert_eq!(Cfg::parse("a=1\nb\n"), Err(CfgError::Line(2)));
    assert_eq!(Cfg::parse(&"\n".repeat(MAX_CFG + 1)), Err(CfgError::TooLarge));
}

fn tlv(fields: &[(u8, &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    for (t, v) in fields {
        body.push(*t);
        body.extend((v.len() as u16).to_be_bytes());
        body.extend(*v);
    }
    let mut b = vec![2, 6];
    b.extend((body.len() as u16).to_be_bytes());
    b.extend(body);
    b
}

#[test]
fn announcements() {
    // The fields, in the order a USC-8 (7.6.11) sends them; addresses changed.
    let b = tlv(&[
        (0x35, &[0xff, 0, 0, 0]),
        (0x02, &[2, 0, 0, 0, 0, 8, 192, 0, 2, 61]),
        (0x35, &[0xff, 0xff, 0xff, 0]),
        (0x01, &MAC),
        (0x0a, &[0, 0, 0, 0x8e]),
        (0x0b, b"USC-8"),
        (0x0c, b"USC8"),
        (0x03, b"US.mscc7514_7.6.11+17272.261026.1409"),
        (0x16, b"7.6.11.17272"),
        (0x15, b"USC8"),
        (0x17, &[1]),
        (0x18, &[0]),
        (0x13, &MAC),
        (0x12, &[0, 0, 0, 1]),
    ]);
    let a = discovery::parse(&b).unwrap();
    assert_eq!((a.mac, a.ip), (MAC, Some([192, 0, 2, 61].into())));
    assert_eq!((a.model.as_str(), a.version.as_str(), a.hostname.as_str()), ("USC8", "7.6.11.17272", "USC-8"));
    assert_eq!((a.uptime_secs, a.factory), (142, true));

    // Cut anywhere: refused.
    for n in 0..b.len() {
        assert_eq!(discovery::parse(&b[..n]), None, "{n}");
    }
    // A scan, another version, a field longer than the packet, no MAC or a group's.
    assert_eq!(discovery::parse(&[1, 0, 0, 0]), None);
    assert_eq!(discovery::parse(&[2, 6, 0, 3, 1, 0, 6]), None);
    assert_eq!(discovery::parse(&tlv(&[(0x15, b"USC8")])), None);
    assert_eq!(discovery::parse(&tlv(&[(0x01, &[0xff; 6])])), None);
    assert!(!discovery::parse(&tlv(&[(0x01, &MAC)])).unwrap().factory);
    let name: String = discovery::parse(&tlv(&[(0x01, &MAC), (0x0b, b"a\n<b>\xff")])).unwrap().hostname;
    assert_eq!(name, "a<b>\u{fffd}".to_string());
}
