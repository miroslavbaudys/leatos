//! Adopting and configuring UniFi devices (`crates/unifi-control`): any
//! order of reports, clicks and restarts.
//! Checks: only a device's own key opens a configuration; the factory key
//! gets a key only between a click and the device's use of it; an answer
//! never carries a key that is not saved; the real device is never locked
//! out; lists stay within their bounds.
#![no_main]

use libfuzzer_sys::fuzz_target;
use unifi_control::{Control, MAX_DEVICES, MAX_OTHERS, Now, Place, Saved, saved};
use unifi_proto::cfg::Cfg;
use unifi_proto::packet::seal_report;
use unifi_proto::{Key, Mac, Packet, Reply};

fn mac(n: u8) -> Mac {
    [2, 0, 0, 0, 0, n % 3]
}

fuzz_target!(|data: &[u8]| {
    // The store's record: any bytes.
    if let Some(d) = saved::decode(saved::FORMAT, data) {
        assert_eq!(saved::encode(&d).len(), data.len());
        let _ = Control::new(d);
    }
    let mut c = Control::new(Vec::new());
    // What each real device has, and what was last written to the store.
    let mut keys = [Key::FACTORY; 3];
    let mut store: Vec<Saved> = Vec::new();
    // When each was last heard with a key of its own (or the start).
    let mut heard = [0u64; 3];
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
                    _ => Key::new([arg; 16]),
                };
                let json = format!(r#"{{"mac":"02:00:00:00:00:0{i}","cfgversion":"{}"}}"#, op / 8);
                let body = seal_report(m, &key, arg & 64 != 0, [n; 16], json.as_bytes());
                let a = c.inform(&body, Place { ip: [192, 0, 2, 9].into(), network: String::new(), router: [192, 0, 2, 1].into() }, [n; 16], now);
                // Let go: only one that was silent. It may have been off with
                // its key: its reset button, as for one removed.
                if a.save && a.body.is_none() {
                    assert!(now.mono_ms - heard[i] >= 60_000, "dropped while it reports");
                    keys[i] = Key::FACTORY;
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
                    assert!(!real || key.is_factory() || managed.is_none(), "locked out");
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
                    assert!(!text.contains("authkey"));
                    assert!(real || keys[i] == key || managed.is_some_and(|s| s.key == key));
                    if real && arg < 128 && text.contains("setdefault") {
                        keys[i] = Key::FACTORY;
                    }
                }
            }
            5 => {
                if c.adopt(m, [n; 16], now).is_ok() {
                    store = c.saved().cloned().collect();
                }
            }
            6 => {
                let cfg = Cfg::parse(&format!("secret={arg}")).unwrap();
                let _ = c.configure(m, cfg);
                match op >> 6 {
                    1 => drop(c.leave(m)),
                    // Only when it is gone: its key goes too.
                    2 if c.forget(m) => {
                        keys[i] = Key::FACTORY;
                        store = c.saved().cloned().collect();
                    }
                    _ => {}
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
        assert!(c.saved().count() <= MAX_DEVICES && c.others(now).count() <= MAX_OTHERS);
    }
});
