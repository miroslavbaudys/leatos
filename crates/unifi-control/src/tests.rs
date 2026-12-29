use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use unifi_proto::cfg::Cfg;
use unifi_proto::packet::seal_report;
use unifi_proto::{Key, Mac, Packet, Reply, Report, discovery};

use crate::{ap, import_ap};
use crate::switch::{self, Login, Port, SwitchError, Tagged};
use crate::*;

const MAC: Mac = [2, 0, 0, 0, 0, 8];
const LOGIN: Login<'_> = Login { name: "admin", password_hash: "$6$salt$hash" };
const URL: &str = "http://192.0.2.1:8080/inform";

fn place() -> Place {
    Place { ip: [192, 0, 2, 61].into(), network: "lan".into(), router: [192, 0, 2, 1].into() }
}

fn at(secs: u64) -> Now {
    Now { mono_ms: secs * 1000, unix_ms: 1_700_000_000_000 + secs * 1000 }
}

/// A device as the firmware behaves: applies what opens with its key.
struct Dev {
    /// `led_enabled` it was last sent.
    led: String,
    mac: Mac,
    key: Key,
    version: String,
    system: Option<String>,
    /// Refuses configurations, as for a missing line.
    refuses: bool,
    /// More of its report, and the clients it was told to disconnect.
    wifi: &'static str,
    kicked: Vec<String>,
}

impl Dev {
    fn new() -> Dev {
        Dev { led: String::new(), mac: MAC, key: Key::FACTORY, version: "?".into(), system: None, refuses: false, wifi: "", kicked: Vec::new() }
    }

    fn report(&self) -> Vec<u8> {
        let m = self.mac;
        let json = format!(
            r#"{{"mac":"{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}","model":"USC8","version":"7.6.11.1","cfgversion":"{}"{}}}"#,
            m[0], m[1], m[2], m[3], m[4], m[5], self.version, self.wifi
        );
        seal_report(self.mac, &self.key, !self.key.is_factory(), [1; 16], json.as_bytes())
    }

    /// The type of the answer it got, or 404.
    fn take(&mut self, a: &Answer) -> &'static str {
        let Some(b) = &a.body else { return "404" };
        let json = Packet::parse(b).unwrap().open(&self.key).expect("an answer with the device's key");
        let json = String::from_utf8(json).unwrap();
        // Good enough for our own JSON: \n stays escaped.
        let field = |name: &str| {
            let (_, rest) = json.split_once(&format!("\"{name}\":\""))?;
            Some(rest.split_once('"')?.0.replace("\\n", "\n"))
        };
        match field("_type").unwrap().as_str() {
            "noop" => "noop",
            "reboot" => "reboot",
            "cmd" => {
                match field("cmd").unwrap().as_str() {
                    "set-locate" => return "blink",
                    "unset-locate" => return "still",
                    "block-sta" => return "block",
                    "unblock-sta" => return "let in",
                    cmd => assert_eq!(cmd, "kick-sta"),
                }
                self.kicked.push(field("mac").unwrap());
                "kick"
            }
            "setdefault" => {
                *self = Dev { mac: self.mac, ..Dev::new() };
                "reset"
            }
            "setparam" => {
                let mgmt = Cfg::parse(&field("mgmt_cfg").unwrap()).unwrap();
                let here = mgmt.get("inform_url") == Some(URL);
                assert!(here || mgmt.get("inform_url") == Some("http://192.0.3.1:8080/inform"));
                self.led = mgmt.get("led_enabled").unwrap().into();
                if let Some(k) = mgmt.get("authkey") {
                    self.key = Key::from_hex(k).unwrap();
                }
                match field("system_cfg") {
                    None => {
                        self.version = mgmt.get("cfgversion").unwrap().to_string();
                        "manage"
                    }
                    Some(s) => {
                        if !self.refuses {
                            (self.system, self.version) = (Some(s), mgmt.get("cfgversion").unwrap().to_string());
                        }
                        if here { "configure" } else { "configure_there" }
                    }
                }
            }
            t => panic!("{t}"),
        }
    }

    fn inform(&mut self, c: &mut Control, secs: u64) -> &'static str {
        let a = c.inform(&self.report(), place(), [secs as u8; 16], at(secs));
        self.take(&a)
    }
}

fn control() -> Control {
    Control::new(vec![])
}

fn restart(c: &Control) -> Control {
    Control::new(c.saved().cloned().collect())
}

fn cfg(line: &str) -> Cfg {
    Cfg::parse(line).unwrap()
}

/// Adopted at second 2.
fn adopted() -> (Control, Dev) {
    let (mut c, mut d) = (control(), Dev::new());
    assert_eq!(d.inform(&mut c, 0), "404");
    c.adopt(MAC, [7; 16], at(1)).unwrap();
    assert_eq!(d.inform(&mut c, 1), "manage");
    assert!(!c.device(MAC).unwrap().adopted());
    assert_eq!(d.inform(&mut c, 2), "noop");
    assert!(c.device(MAC).unwrap().adopted());
    (c, d)
}

#[test]
fn nothing_is_adopted_by_itself() {
    let (mut c, mut d) = (control(), Dev::new());
    for s in 0..5 {
        assert_eq!(d.inform(&mut c, s), "404");
    }
    assert_eq!(c.saved().count(), 0);
    let o: Vec<_> = c.others(at(5)).collect();
    assert_eq!((o.len(), o[0].mac, o[0].model.as_str(), o[0].factory), (1, MAC, "USC8", true));
    assert_eq!(c.others(at(4 + 120)).count(), 0);
    assert_eq!(c.adopt(MAC, [7; 16], at(4 + 120)), Err(ControlError::NotWaiting));
    assert_eq!(c.adopt([2, 0, 0, 0, 0, 9], [7; 16], at(5)), Err(ControlError::NotWaiting));
}

#[test]
fn adopted_configured_confirmed() {
    let (mut c, mut d) = adopted();
    c.configure(MAC, cfg("a=1\n"), place().router).unwrap();
    assert_eq!(c.device(MAC).unwrap().delivery(), Some(Delivery::Waiting));
    assert_eq!(d.inform(&mut c, 10), "configure");
    assert_eq!(c.device(MAC).unwrap().delivery(), Some(Delivery::Sent(1)));
    assert_eq!(d.inform(&mut c, 20), "noop");
    assert_eq!(c.device(MAC).unwrap().delivery(), Some(Delivery::Applied));
    assert_eq!(d.system.as_deref(), Some("a=1\n"));
    // The router restarts: nothing is sent again.
    c = restart(&c);
    c.configure(MAC, cfg("a=1\n"), place().router).unwrap();
    assert_eq!(d.inform(&mut c, 25), "noop");
    assert_eq!(c.device(MAC).unwrap().delivery(), Some(Delivery::Applied));
    // Changed behind our back (a factory reset has its own path): set again.
    d.version = "other".into();
    assert_eq!(d.inform(&mut c, 30), "configure");
}

#[test]
fn lights_off_and_on() {
    let (mut c, mut d) = adopted();
    let mut want = |c: &mut Control, on, t| {
        c.leds(MAC, on);
        c.configure(MAC, cfg("a=1\n"), place().router).unwrap();
        (d.inform(c, t), d.led.clone())
    };
    assert_eq!(want(&mut c, true, 10), ("configure", "true".into()));
    assert_eq!(want(&mut c, true, 20).0, "noop");
    assert_eq!(want(&mut c, false, 30), ("configure", "false".into()));
    assert_eq!(want(&mut c, false, 40).0, "noop");
    assert_eq!(c.device(MAC).unwrap().delivery(), Some(Delivery::Applied));
    // Not sent again after the router restarted.
    c = restart(&c);
    assert_eq!(want(&mut c, false, 50).0, "noop");
    assert_eq!(want(&mut c, true, 60), ("configure", "true".into()));
}

#[test]
fn an_answer_that_is_lost_is_repeated() {
    let (mut c, mut d) = (control(), Dev::new());
    d.inform(&mut c, 0);
    c.adopt(MAC, [7; 16], at(1)).unwrap();
    // The key does not arrive, then the router restarts, twice.
    assert!(c.inform(&d.report(), place(), [0; 16], at(2)).body.is_some());
    c = restart(&c);
    assert_eq!(d.inform(&mut c, 3), "manage");
    c = restart(&c);
    let a = c.inform(&d.report(), place(), [0; 16], at(4));
    assert!(a.save && a.body.is_some());
    assert!(c.device(MAC).unwrap().adopted());
    assert!(restart(&c).device(MAC).unwrap().adopted());
}

#[test]
fn a_refused_configuration_is_not_sent_for_ever() {
    let (mut c, mut d) = adopted();
    d.refuses = true;
    c.configure(MAC, cfg("a=1\n"), place().router).unwrap();
    let sent = (10..600).step_by(10).filter(|&s| d.inform(&mut c, s) == "configure").count();
    assert_eq!(sent, usize::from(MAX_SENDS));
    assert_eq!(c.device(MAC).unwrap().delivery(), Some(Delivery::Failed));
    // A new one gets its own chance.
    d.refuses = false;
    c.configure(MAC, cfg("a=2\n"), place().router).unwrap();
    assert_eq!((d.inform(&mut c, 600), d.inform(&mut c, 610)), ("configure", "noop"));
    assert_eq!(c.device(MAC).unwrap().delivery(), Some(Delivery::Applied));
}

#[test]
fn the_factory_key_never_gets_a_configuration() {
    let (mut c, mut d) = adopted();
    c.configure(MAC, cfg("secret=1\n"), place().router).unwrap();
    // Someone with the device's address and the public key.
    let mut thief = Dev::new();
    for s in 10..70 {
        assert_eq!(thief.inform(&mut c, s), "404");
    }
    assert!(c.device(MAC).unwrap().reset, "the device was silent for a minute");
    // The device itself goes on, and the mark goes away.
    assert_eq!(d.inform(&mut c, 70), "configure");
    assert!(!c.device(MAC).unwrap().reset);
    assert_eq!(c.adopt(MAC, [8; 16], at(71)), Err(ControlError::NotWaiting));
}

#[test]
fn a_device_that_was_reset_is_adopted_again() {
    let (mut c, mut d) = adopted();
    c.configure(MAC, cfg("a=1\n"), place().router).unwrap();
    d.inform(&mut c, 10);
    d.inform(&mut c, 20);
    d = Dev::new();
    assert_eq!(d.inform(&mut c, 30), "404");
    assert_eq!(c.adopt(MAC, [8; 16], at(31)), Err(ControlError::NotWaiting), "too soon to be sure");
    assert_eq!(d.inform(&mut c, 80), "404");
    c.adopt(MAC, [8; 16], at(81)).unwrap();
    // What it reported before the reset is no guide to where it is now.
    let dev = c.device(MAC).unwrap();
    assert!(dev.report.is_none() && dev.place.is_none() && dev.delivery().is_none());
    c.configure(MAC, cfg("a=1\n"), place().router).unwrap();
    let steps: Vec<_> = [82, 83, 93].map(|s| d.inform(&mut c, s)).into();
    assert_eq!(steps, ["manage", "configure", "noop"]);
    assert!(d.key == Key::new([8; 16]) && d.system.is_some());
}

#[test]
fn adopting_an_impostor_does_not_lose_the_device() {
    let (mut c, mut d) = adopted();
    let mut thief = Dev::new();
    thief.inform(&mut c, 70); // the real one is off
    c.adopt(MAC, [8; 16], at(71)).unwrap();
    c = restart(&c);
    // The real one, still with its own key, is recognised.
    let a = c.inform(&d.report(), place(), [0; 16], at(12));
    assert!(a.save);
    assert_eq!(d.take(&a), "noop");
    assert_eq!(c.saved().next().unwrap().key, Key::new([7; 16]));
    assert_eq!(thief.inform(&mut c, 13), "404");
}

#[test]
fn another_controllers_device_is_listed_but_not_adopted() {
    let (mut c, mut d) = (control(), Dev::new());
    d.key = Key::new([9; 16]);
    assert_eq!(d.inform(&mut c, 0), "404");
    assert!(c.others(at(1)).all(|o| !o.factory && o.mac == MAC));
    assert_eq!(c.adopt(MAC, [7; 16], at(1)), Err(ControlError::NotWaiting));
}

#[test]
fn actions_happen_once() {
    let (mut c, mut d) = adopted();
    c.act(MAC, Reply::FactoryReset).unwrap();
    assert_eq!(d.inform(&mut c, 10), "reset");
    assert_eq!(d.inform(&mut c, 70), "404");
    assert!(c.device(MAC).unwrap().reset);
    assert!(c.forget(MAC) && !c.forget(MAC));
    assert_eq!(c.act(MAC, Reply::Reboot), Err(ControlError::Unknown));
    assert_eq!(c.configure(MAC, Cfg::new(), place().router), Err(ControlError::Unknown));
}

#[test]
fn a_client_is_kicked_once_and_never_another_access_point() {
    let (mut c, mut d) = adopted();
    let [phone, lamp, ap] = [1, 2, 3].map(|n| [2, 0, 0, 0, 1, n]);
    assert_eq!(c.kick(MAC, phone), Err(ControlError::NoClient));
    d.wifi = r#","vap_table":[{"usage":"user","sta_table":[{"mac":"02:00:00:00:01:01"},{"mac":"02:00:00:00:01:02"},{"mac":"?"}]},
        {"usage":"downlink","sta_table":[{"mac":"02:00:00:00:01:03"}]}]"#;
    d.inform(&mut c, 10);
    for no in [ap, [2, 0, 0, 0, 1, 9], [0; 6]] {
        assert_eq!(c.kick(MAC, no), Err(ControlError::NoClient));
    }
    // Two at once: both, one after the other; asked twice: once.
    for m in [phone, lamp, phone] {
        c.kick(MAC, m).unwrap();
    }
    assert_eq!([20, 30, 40].map(|t| d.inform(&mut c, t)), ["kick", "kick", "noop"]);
    assert_eq!(d.kicked, ["02:00:00:00:01:01", "02:00:00:00:01:02"]);
    assert_eq!(c.kick([9; 6], phone), Err(ControlError::Unknown));
}

#[test]
fn a_client_is_kept_away_for_minutes_and_always_let_in_again() {
    let (mut c, mut d) = adopted();
    let phone = [2, 0, 0, 0, 1, 1];
    assert_eq!(c.keep_away(MAC, phone, at(5)), Err(ControlError::NoClient));
    d.wifi = r#","vap_table":[{"usage":"user","sta_table":[{"mac":"02:00:00:00:01:01"}]}]"#;
    d.inform(&mut c, 10);
    c.keep_away(MAC, phone, at(10)).unwrap();
    assert_eq!([20, 30, 40, 189].map(|t| d.inform(&mut c, t)), ["block", "kick", "noop", "noop"]);
    // Twice, should one be lost.
    assert_eq!([190, 200, 210].map(|t| d.inform(&mut c, t)), ["let in", "let in", "noop"]);
    // The access point is silent at the end: as soon as it reports.
    c.keep_away(MAC, phone, at(210)).unwrap();
    assert_eq!([220, 9000, 9010, 9020].map(|t| d.inform(&mut c, t)), ["block", "let in", "let in", "noop"]);
    // One from before this router restarted.
    c.let_in(MAC, [2, 0, 0, 0, 1, 9], at(9020));
    c.let_in(MAC, [2, 0, 0, 0, 1, 9], at(9020));
    assert_eq!([9030, 9040, 9050].map(|t| d.inform(&mut c, t)), ["let in", "let in", "noop"]);
}

#[test]
fn a_restart_once_and_only_for_a_device_that_reports_and_is_settled() {
    let (mut c, mut d) = adopted();
    d.inform(&mut c, 100);
    c.restart(MAC, at(105)).unwrap();
    assert_eq!([110, 120].map(|t| d.inform(&mut c, t)), ["reboot", "noop"]);
    // Silent: refused; silent right after it was asked: not restarted hours later.
    assert_eq!(c.restart(MAC, at(181)), Err(ControlError::Away));
    c.restart(MAC, at(125)).unwrap();
    assert_eq!(d.inform(&mut c, 9000), "noop");
    // Not while it takes settings.
    c.configure(MAC, cfg("a.b=1\n"), place().router).unwrap();
    assert_eq!(c.restart(MAC, at(9001)), Err(ControlError::Updating));
    assert_eq!(d.inform(&mut c, 9010), "configure");
    assert_eq!(c.restart(MAC, at(9011)), Err(ControlError::Updating));
    d.inform(&mut c, 9020);
    c.restart(MAC, at(9021)).unwrap();
    c.leave(MAC).unwrap();
    assert_eq!(c.restart(MAC, at(9022)), Err(ControlError::Updating));
    assert_eq!(c.restart([9; 6], at(9022)), Err(ControlError::Unknown));
}

#[test]
fn blinking_starts_once_and_ends_by_itself() {
    let (mut c, mut d) = adopted();
    let blinks = |c: &Control| c.device(MAC).unwrap().locating();
    c.locate(MAC, true, at(3)).unwrap();
    assert!(blinks(&c));
    assert_eq!(d.inform(&mut c, 10), "blink");
    d.wifi = r#","locating":true"#;
    assert_eq!([20, 30, 302].map(|t| d.inform(&mut c, t)), ["noop"; 3]);
    // After five minutes. Told again until it says so, not for ever.
    assert_eq!([310, 320, 330, 340, 350].map(|t| d.inform(&mut c, t)), ["still", "still", "still", "noop", "noop"]);
    assert!(blinks(&c), "it says it still does");
    c.locate(MAC, false, at(351)).unwrap();
    assert!(!blinks(&c));
    assert_eq!(d.inform(&mut c, 360), "still");
    d.wifi = r#","locating":false"#;
    assert_eq!([d.inform(&mut c, 370), d.inform(&mut c, 380)], ["noop"; 2]);
    // One that never says whether it does.
    d.wifi = "";
    c.locate(MAC, true, at(381)).unwrap();
    assert_eq!([390, 400, 410, 420].map(|t| d.inform(&mut c, t)), ["blink", "blink", "blink", "noop"]);
    assert_eq!(d.inform(&mut c, 700), "still");
    // Silent from right after the click: neither told later, nor told to stop.
    let (mut c, mut d) = adopted();
    c.locate(MAC, true, at(3)).unwrap();
    assert_eq!(c.locate(MAC, true, at(63)), Err(ControlError::Away));
    assert_eq!(d.inform(&mut c, 9000), "noop");
    assert!(!blinks(&c));
}

const FED: &str = r#","port_table":[{"port_idx":1,"port_poe":true,"poe_good":true},{"port_idx":2,"port_poe":true,"poe_good":true},{"port_idx":3,"port_poe":true,"poe_good":false},{"port_idx":4,"port_poe":true,"poe_good":true}]"#;
const UNFED: &str = r#","port_table":[{"port_idx":1,"port_poe":true,"poe_good":true},{"port_idx":2,"port_poe":true,"poe_good":false}]"#;
const POE: &str = "switch.port.1.poe=auto\nswitch.port.2.poe=auto\nswitch.port.3.poe=auto\nswitch.port.4.poe=shutdown\n";

/// Runs [`POE`] since second 20, port 1 leads to the router.
fn feeding() -> (Control, Dev) {
    let (mut c, mut d) = adopted();
    d.wifi = FED;
    c.configure(MAC, cfg(POE), place().router).unwrap();
    assert_eq!([d.inform(&mut c, 10), d.inform(&mut c, 20)], ["configure", "noop"]);
    (c, d)
}

#[test]
fn a_ports_power_goes_off_and_comes_back() {
    let (mut c, mut d) = feeding();
    let off = POE.replace("2.poe=auto", "2.poe=shutdown");
    for (port, up) in [(1, &[1][..]), (2, &[]), (3, &[1]), (4, &[1]), (9, &[1])] {
        assert_eq!(c.power_cycle(MAC, port, up, at(21)), Err(ControlError::NoPower), "{port}");
    }
    c.power_cycle(MAC, 2, &[1], at(21)).unwrap();
    assert_eq!(c.device(MAC).unwrap().power_cycling(), Some(2));
    for r in [c.power_cycle(MAC, 2, &[1], at(22)), c.restart(MAC, at(22))] {
        assert_eq!(r, Err(ControlError::Updating));
    }
    assert_eq!(d.inform(&mut c, 30), "configure");
    assert_eq!(d.system.as_deref(), Some(off.as_str()), "only that port");
    // The kernel says after each report what it shall have: changes nothing.
    c.configure(MAC, cfg(POE), place().router).unwrap();
    // It has it, but the port still feeds; then not long enough; then back.
    assert_eq!(d.inform(&mut c, 32), "noop");
    d.wifi = UNFED;
    assert_eq!(d.inform(&mut c, 34), "noop");
    assert_eq!(c.device(MAC).unwrap().delivery(), Some(Delivery::Applied));
    assert_eq!(d.inform(&mut c, 40), "configure");
    assert_eq!(d.system.as_deref(), Some(POE));
    d.wifi = FED;
    assert_eq!([d.inform(&mut c, 50), d.inform(&mut c, 60)], ["noop"; 2]);
    assert_eq!((c.device(MAC).unwrap().power_cycling(), c.device(MAC).unwrap().delivery()), (None, Some(Delivery::Applied)));
}

#[test]
fn a_ports_power_never_stays_off() {
    let off = || {
        let (mut c, mut d) = feeding();
        c.power_cycle(MAC, 2, &[1], at(21)).unwrap();
        assert_eq!(d.inform(&mut c, 30), "configure");
        (c, d)
    };
    let on = |d: &Dev| assert_eq!(d.system.as_deref(), Some(POE));
    // The router restarts meanwhile.
    let (c, mut d) = off();
    let mut c = restart(&c);
    c.configure(MAC, cfg(POE), place().router).unwrap();
    assert_eq!(d.inform(&mut c, 1), "configure");
    on(&d);
    // Its settings are taken away meanwhile: it still gets the port back.
    let (mut c, mut d) = off();
    c.unconfigure(MAC);
    d.wifi = UNFED;
    assert_eq!([d.inform(&mut c, 40), d.inform(&mut c, 50), d.inform(&mut c, 60)], ["noop", "configure", "noop"]);
    on(&d);
    // Changed meanwhile: back first, then the change.
    let (mut c, mut d) = off();
    let new = POE.replace("3.poe=auto", "3.poe=shutdown");
    c.configure(MAC, cfg(&new), place().router).unwrap();
    d.wifi = UNFED;
    assert_eq!([40, 50, 60, 70].map(|t| d.inform(&mut c, t)), ["noop", "configure", "configure", "noop"]);
    assert_eq!(d.system.as_deref(), Some(new.as_str()));
    // The port says it still feeds: back after a minute, whatever it says.
    let (mut c, mut d) = off();
    assert_eq!([40, 80, 91].map(|t| d.inform(&mut c, t)), ["noop", "noop", "configure"]);
    on(&d);
    // Silent for an hour meanwhile.
    let (mut c, mut d) = off();
    assert_eq!(d.inform(&mut c, 3700), "configure");
    on(&d);
    // The answer that switches it on is lost: again.
    let (mut c, mut d) = off();
    d.wifi = UNFED;
    d.inform(&mut c, 40);
    assert!(c.inform(&d.report(), place(), [0; 16], at(50)).body.is_some());
    assert_eq!([d.inform(&mut c, 60), d.inform(&mut c, 111)], ["noop", "configure"]);
    on(&d);
    // Lost for an hour: never given up.
    let (mut c, mut d) = off();
    d.wifi = UNFED;
    d.inform(&mut c, 40);
    for t in (50..3650).step_by(10) {
        c.inform(&d.report(), place(), [0; 16], at(t));
    }
    assert!((3650..3720).step_by(10).any(|t| d.inform(&mut c, t) == "configure"));
    on(&d);
    // It takes neither: it runs what it ran, and nothing more is sent.
    let (mut c, mut d) = feeding();
    d.refuses = true;
    c.power_cycle(MAC, 2, &[1], at(21)).unwrap();
    assert_eq!([30, 40, 91, 100, 110].map(|t| d.inform(&mut c, t)), ["configure", "noop", "configure", "noop", "noop"]);
    assert_eq!(c.device(MAC).unwrap().power_cycling(), None);
    // Silent right after the click: not switched off later.
    let (mut c, mut d) = feeding();
    c.power_cycle(MAC, 2, &[1], at(21)).unwrap();
    assert_eq!(d.inform(&mut c, 9000), "noop");
    assert_eq!(c.power_cycle(MAC, 2, &[1], at(9100)), Err(ControlError::Away));
}

#[test]
fn the_list_of_others_is_bounded() {
    let mut c = control();
    for n in 0..=255u8 {
        let mut d = Dev::new();
        d.mac[5] = n;
        d.inform(&mut c, u64::from(n) / 10);
    }
    assert!(c.others(at(26)).all(|o| o.place == place()));
    let macs: Vec<_> = c.others(at(26)).map(|o| o.mac[5]).collect();
    assert_eq!((macs.len(), macs.contains(&255), macs.contains(&0)), (MAX_OTHERS, true, false));
    // No device: a group address, no MAC, no packet.
    for mac in [[0xff; 6], [0; 6]] {
        let b = seal_report(mac, &Key::FACTORY, false, [0; 16], b"{}");
        assert_eq!(c.inform(&b, place(), [0; 16], at(26)), NOT_FOUND);
        assert!(c.others(at(26)).all(|o| o.mac != mac));
    }
    assert_eq!(c.inform(b"x", place(), [0; 16], at(26)), NOT_FOUND);
}

/// A flood of strangers costs no more than OTHERS_PER_SEC, and nothing to
/// our own devices.
#[test]
fn strangers_reports_are_opened_at_a_bounded_rate() {
    let (mut c, mut d) = adopted();
    let send = |c: &mut Control, n: u8, secs| {
        let mut s = Dev::new();
        s.mac[5] = n;
        s.inform(c, secs);
    };
    for n in 100..200 {
        send(&mut c, n, 10);
    }
    assert_eq!(c.others(at(10)).count(), OTHERS_PER_SEC as usize);
    assert_eq!(d.inform(&mut c, 10), "noop");
    send(&mut c, 200, 11);
    assert!(c.others(at(11)).any(|o| o.mac[5] == 200));
}

#[test]
fn announced_devices_are_listed() {
    let mut c = control();
    let a = discovery::parse(&[2, 6, 0, 13, 1, 0, 6, 2, 0, 0, 0, 0, 8, 0x17, 0, 1, 1]).unwrap();
    c.announced(a.clone(), place(), at(0));
    assert!(c.others(at(1)).all(|o| o.factory && !o.informs));
    Dev::new().inform(&mut c, 2);
    c.announced(a.clone(), place(), at(3));
    let o = c.others(at(4)).next().unwrap();
    assert!(o.informs && o.model == "USC8");
    c.adopt(MAC, [7; 16], at(4)).unwrap();
    c.announced(a, place(), at(5));
    assert_eq!(c.others(at(5)).count(), 0);
}

fn usc8() -> switch::Switch {
    switch::switch(&switch_report(None)).unwrap()
}

fn port(idx: u8, untagged: u16, tagged: Tagged) -> Port {
    Port { idx, name: String::new(), enabled: true, untagged, tagged, poe: true }
}

fn these(v: &[u16]) -> Tagged {
    Tagged::These(v.iter().copied().collect::<BTreeSet<_>>())
}

#[test]
fn support_by_model_and_firmware() {
    use switch::Support::*;
    for (model, version, want) in [
        ("USC8", "7.6.11.17272", Some(Tested)),
        ("USC8", "7.6.1.1", Some(Untested)),
        ("USL8LPB", "7.6.11.17272", Some(Tested)),
        ("USL8LPB", "7.1.26.15869", Some(Untested)),
        ("USF5P", "7.6.11.17272", Some(Tested)),
        ("USL16LPB", "7.6.11.1", Some(Untested)),
        ("US48", "7.1.26.15869", Some(Untested)),
        ("USC8", "8.0.0.1", None),
        ("USC8", "70.1", None),
        ("USMINI", "7.0.0", None),
        ("USPRPS", "7.0.0", None),
        ("U7PG2", "7.0.0", None),
        ("UDM", "7.0.0", None),
        ("", "", None),
    ] {
        assert_eq!(switch::support(model, version), want, "{model} {version}");
    }
    // Ports that make no sense: never configured.
    for idx in [&[][..], &[0, 1, 2], &[1, 2, 2]] {
        let mut r = switch_report(None);
        r.ports = idx.iter().map(|&idx| unifi_proto::report::Port { idx, ..Default::default() }).collect();
        assert_eq!(switch::switch(&r), None, "{idx:?}");
    }
}

/// A switch of any size; the first `poe` ports feed devices.
fn other_switch(ports: u8, poe: u8) -> Report {
    let port = |idx| unifi_proto::report::Port { idx, uplink: idx == ports, up: idx <= 2, poe: idx <= poe, poe_good: idx == 2, ..Default::default() };
    Report { model: "USL16LPB".into(), version: "7.6.11.1".into(), ports: (1..=ports).map(port).collect(), ..Report::default() }
}

#[test]
fn ports_and_poe_come_from_the_report() {
    for (n, poe) in [(8, 4), (16, 8), (24, 16), (52, 48)] {
        let r = other_switch(n, poe);
        let off = switch::Wish { poe: false, ..wish(2, Some("iot"), None) };
        let c = splan(&r, "lan", None, core::slice::from_ref(&off)).unwrap().cfg;
        let get = |p: u8, k: &str| c.get(&format!("switch.port.{p}.{k}")).unwrap_or("-").to_string();
        assert_eq!([get(1, "poe"), get(2, "poe"), get(poe, "poe"), get(poe + 1, "poe")], ["auto", "shutdown", "auto", "-"]);
        assert_eq!([get(n, "opmode"), get(n + 1, "opmode"), get(2, "pvid")], ["switch", "-", "20"]);
        let e = |w: switch::Wish| splan(&r, "lan", None, &[w]).unwrap_err();
        assert_eq!(e(wish(n + 1, None, None)), switch::PlanError::Switch(SwitchError::Port(n + 1)));
        assert_eq!(e(switch::Wish { idx: poe + 1, ..off.clone() }), switch::PlanError::Switch(SwitchError::Poe(poe + 1)));
    }
    // Power off towards the router could switch the router off.
    let mut r = other_switch(8, 4);
    r.ports[0].uplink = true;
    let off = switch::Wish { poe: false, ..wish(1, None, None) };
    assert_eq!(splan(&r, "lan", None, &[off]).unwrap_err(), switch::PlanError::Switch(SwitchError::Uplink(1)));
    // Every port with a setting and as many VLANs as there can be.
    let sw = switch::switch(&other_switch(52, 48)).unwrap();
    let vlans: Vec<u16> = (2..=64).collect();
    let ports: Vec<Port> = (1..=51).map(|i| port(i, 2, these(&[]))).collect();
    assert_eq!(sw.config(LOGIN, &vlans, &ports, &[52], 1), Err(SwitchError::Size));
    assert!(sw.config(LOGIN, &vlans[..15], &ports, &[52], 1).unwrap().to_text().len() < 64 * 1024);
}

/// The defaults first, and nothing else until every port is back.
#[test]
fn a_model_never_tried_starts_with_the_defaults() {
    let only = |lost: &[u8]| Check { defaults_only: true, lost: lost.to_vec() };
    let full = other_switch(8, 4);
    let (mut c, mut d) = adopted();
    let set = |c: &mut Control, f: &dyn Fn(&mut Report)| {
        let r = c.devices.get_mut(&MAC).unwrap().report.as_mut().unwrap();
        r.ports = full.ports.clone();
        f(r);
    };
    set(&mut c, &|_| ());
    assert_eq!(c.first(MAC, true, at(3)), Some(only(&[])));
    c.configure(MAC, cfg("a=1\n"), place().router).unwrap();
    assert_eq!(d.inform(&mut c, 10), "configure");
    // Confirmed, but port 2 lost its link, then only its power.
    assert_eq!(d.inform(&mut c, 20), "noop");
    set(&mut c, &|r| (r.ports[1].up, r.ports[1].poe_good) = (false, false));
    assert_eq!(c.first(MAC, true, at(20)), Some(only(&[2])));
    set(&mut c, &|r| r.ports[1].poe_good = false);
    assert_eq!(c.first(MAC, true, at(100)), Some(only(&[2])));
    let mut other = c.clone();
    // Back, for long enough.
    set(&mut c, &|_| ());
    assert_eq!((c.first(MAC, true, at(110)), c.first(MAC, true, at(139)), c.first(MAC, true, at(140))), (Some(only(&[])), Some(only(&[])), None));
    assert_eq!(c.first(MAC, true, at(141)), None);
    // Or the user says to go on.
    other.retry(MAC).unwrap();
    assert_eq!(other.first(MAC, true, at(110)), None);
    // One that has a configuration, after a restart: not again.
    let mut c = restart(&c);
    d.inform(&mut c, 1);
    assert_eq!(c.first(MAC, true, at(1)), None);
}

/// Without the capability a change stops a switch's ports for 40 s.
#[test]
fn switches_are_asked_to_change_only_what_differs() {
    let mgmt = |ports: &str, key: &Key| {
        let mut c = control();
        let json = format!(r#"{{"mac":"02:00:00:00:00:08","port_table":[{ports}]}}"#);
        c.inform(&seal_report(MAC, &Key::FACTORY, true, [1; 16], json.as_bytes()), place(), [2; 16], at(0));
        c.adopt(MAC, [7; 16], at(1)).unwrap();
        c.configure(MAC, cfg("a=1\n"), place().router).unwrap();
        let give = c.inform(&seal_report(MAC, &Key::FACTORY, true, [1; 16], json.as_bytes()), place(), [2; 16], at(2));
        let own = c.inform(&seal_report(MAC, &Key::new([7; 16]), true, [1; 16], json.as_bytes()), place(), [3; 16], at(3));
        let b = if key.is_factory() { give } else { own }.body.unwrap();
        String::from_utf8(Packet::parse(&b).unwrap().open(key).unwrap()).unwrap()
    };
    for key in [Key::FACTORY, Key::new([7; 16])] {
        assert!(mgmt("{},{},{},{},{}", &key).contains("capability=notif,fastapply-bg,"));
        assert!(mgmt("{},{}", &key).contains("capability=notif,notif-assoc-stat"));
    }
}

/// The lines tried by hand on the switch (docs/unifi-devices.md §5).
#[test]
fn the_configuration_tried_by_hand() {
    let c = usc8().config(LOGIN, &[2], &[port(3, 2, these(&[]))], &[1], 1).unwrap();
    for (k, v) in [
        ("switch.managementvlan", "1"),
        ("switch.vlan.1.id", "1"),
        ("switch.vlan.1.mode", "untagged"),
        ("switch.vlan.2.id", "2"),
        ("switch.vlan.2.mode", "tagged"),
        ("switch.vlan.2.status", "enabled"),
        ("switch.port.8.name", "Port 8"),
        ("switch.port.3.pvid", "2"),
        ("switch.vlan.1.port.3.mode", "exclude"),
        ("switch.vlan.2.port.3.mode", "untagged"),
        // The firmware refuses a configuration without these three.
        ("users.1.status", "enabled"),
        ("netconf.1.status", "enabled"),
        ("sshd.status", "enabled"),
    ] {
        assert_eq!(c.get(k), Some(v), "{k}");
    }
    assert_eq!(c.get("switch.port.1.pvid"), None);
    assert_eq!(c.get("mgmt.is_default"), None);
    // Ours is the only login.
    assert_eq!(c.get("users.1.password"), Some("$6$salt$hash"));
    assert_eq!(c.iter().filter(|(k, _)| k.starts_with("users.") && k.ends_with(".name")).count(), 1);
    for (name, password_hash) in [("", "$6$x"), ("a b", "$6$x"), ("admin", "plain"), ("admin", "$6$\n")] {
        let login = Login { name, password_hash };
        assert_eq!(usc8().config(login, &[], &[], &[], 1), Err(SwitchError::Login));
    }
}

#[test]
fn port_vlans() {
    let mut p = port(4, 1, these(&[20]));
    p.name = "AP office".into();
    let c = usc8().config(LOGIN, &[10, 20], &[p, port(5, 20, Tagged::All)], &[1], 1).unwrap();
    let mode = |n: u8, port: u8| c.get(&format!("switch.vlan.{n}.port.{port}.mode")).unwrap_or("-").to_string();
    assert_eq!([mode(1, 4), mode(2, 4), mode(3, 4)], ["untagged", "exclude", "tagged"]);
    assert_eq!([mode(1, 5), mode(2, 5), mode(3, 5)], ["tagged", "tagged", "untagged"]);
    assert_eq!(c.get("switch.port.4.name"), Some("AP office"));
}

#[test]
fn what_would_cut_off_the_switch_is_refused() {
    let err = |vlans: &[u16], ports: &[Port]| usc8().config(LOGIN, vlans, ports, &[1], 1).unwrap_err();
    assert_eq!(err(&[2], &[port(1, 2, Tagged::All)]), SwitchError::Uplink(1));
    assert_eq!(err(&[2], &[port(1, 1, these(&[]))]), SwitchError::Uplink(1));
    assert!(usc8().config(LOGIN, &[2], &[port(1, 1, Tagged::All)], &[1], 1).is_ok());
    assert_eq!(err(&[2], &[port(9, 1, Tagged::All)]), SwitchError::Port(9));
    assert_eq!(err(&[2], &[port(0, 1, Tagged::All)]), SwitchError::Port(0));
    assert_eq!(err(&[2], &[port(3, 1, Tagged::All), port(3, 2, Tagged::All)]), SwitchError::Port(3));
    for v in [0, 1, 4095] {
        assert_eq!(err(&[v], &[]), SwitchError::Vlan(v));
    }
    assert_eq!(err(&[2, 2], &[]), SwitchError::Vlan(2));
    assert_eq!(err(&[2], &[port(3, 5, Tagged::All)]), SwitchError::Vlan(5));
    assert_eq!(err(&[2], &[port(3, 1, these(&[5]))]), SwitchError::Vlan(5));
    assert_eq!(err(&[2], &[port(3, 2, these(&[2]))]), SwitchError::Vlan(2));
    let mut p = port(3, 1, Tagged::All);
    p.name = "a\nb".into();
    assert_eq!(err(&[2], &[p]), SwitchError::Name(3));
}

/// Told at every report until it is seen in factory state; its key stays.
#[test]
fn a_device_let_go_keeps_its_key_until_it_is_reset() {
    let (mut c, mut d) = adopted();
    c.leave(MAC).unwrap();
    // Somebody with the public key cannot make us drop it.
    assert_eq!(Dev::new().inform(&mut c, 5), "404");
    assert!(c.device(MAC).is_some());
    // The first answer is lost.
    let a = c.inform(&d.report(), place(), [3; 16], at(12));
    assert!(a.body.is_some() && !a.save);
    assert_eq!(d.inform(&mut c, 22), "reset");
    assert_eq!(d.inform(&mut c, 50), "404");
    assert!(c.device(MAC).unwrap().leaving(), "it could be somebody else: too soon");
    let a = c.inform(&d.report(), place(), [4; 16], at(100));
    assert_eq!(a, Answer { body: None, save: true });
    assert!(c.device(MAC).is_none() && c.saved().next().is_none());
    assert!(c.others(at(100)).any(|o| o.mac == MAC && o.factory));
    assert_eq!(c.leave(MAC), Err(ControlError::Unknown));
}

#[test]
fn let_go_while_it_takes_its_key() {
    let (mut c, mut d) = (control(), Dev::new());
    d.inform(&mut c, 0);
    c.adopt(MAC, [7; 16], at(1)).unwrap();
    let mut late = Dev { mac: MAC, key: Key::FACTORY, ..Dev::new() };
    assert_eq!(late.inform(&mut c, 1), "manage"); // has the key, uses it later
    c.leave(MAC).unwrap();
    assert_eq!(d.inform(&mut c, 60), "404");
    assert!(c.device(MAC).is_some(), "it may still use the key");
    assert_eq!(late.inform(&mut c, 80), "reset");
    // Never given one: gone with its next report.
    let (mut c, mut d) = (control(), Dev::new());
    d.inform(&mut c, 0);
    c.adopt(MAC, [7; 16], at(1)).unwrap();
    c.leave(MAC).unwrap();
    d.inform(&mut c, 70);
    assert!(c.device(MAC).is_none());
}

#[test]
fn one_reset_by_hand_can_be_let_go_or_adopted() {
    let (mut c, _) = adopted();
    let mut d = Dev::new();
    c.leave(MAC).unwrap();
    d.inform(&mut c, 20);
    assert!(c.device(MAC).is_some(), "the real one reported seconds ago");
    // Adopted again, then let go before it got the new key.
    let (mut c, _) = adopted();
    d.inform(&mut c, 62);
    assert!(c.device(MAC).unwrap().reset);
    c.leave(MAC).unwrap();
    c.adopt(MAC, [8; 16], at(63)).unwrap();
    assert!(!c.device(MAC).unwrap().leaving());
    c.leave(MAC).unwrap();
    c.adopt(MAC, [9; 16], at(64)).unwrap_err();
    d.inform(&mut c, 65);
    assert!(c.device(MAC).is_none(), "never got the new key");
    // After a restart nobody has reported yet.
    let (c, _) = adopted();
    let mut c = restart(&c);
    c.leave(MAC).unwrap();
    d.inform(&mut c, 5);
    assert!(c.device(MAC).is_some());
}

#[test]
fn the_inform_address_is_the_one_of_the_devices_network() {
    let (mut c, mut d) = (control(), Dev::new());
    let there = Place { ip: [198, 51, 100, 9].into(), network: "iot".into(), router: [198, 51, 100, 1].into() };
    c.inform(&d.report(), there.clone(), [1; 16], at(0));
    c.adopt(MAC, [7; 16], at(1)).unwrap();
    let a = c.inform(&d.report(), there, [2; 16], at(1)).body.unwrap();
    let json = String::from_utf8(Packet::parse(&a).unwrap().open(&Key::FACTORY).unwrap()).unwrap();
    assert!(json.contains("http://198.51.100.1:8080/inform"), "{json}");
    // Moved to another network with a configuration: sent again, for there, with
    // the report after the one that says so.
    let (mut c2, d2) = adopted();
    d = d2;
    c2.configure(MAC, cfg("a=b"), place().router).unwrap();
    assert_eq!(d.inform(&mut c2, 10), "configure");
    assert_eq!(d.inform(&mut c2, 20), "noop");
    let there = Place { ip: [198, 51, 100, 9].into(), network: "iot".into(), router: [198, 51, 100, 1].into() };
    c2.inform(&d.report(), there.clone(), [2; 16], at(30));
    assert_eq!(c2.device(MAC).unwrap().delivery(), Some(Delivery::Waiting));
    c2.inform(&d.report(), there, [3; 16], at(40));
    assert_eq!(c2.device(MAC).unwrap().delivery(), Some(Delivery::Sent(1)));
}

#[test]
fn saved_record() {
    let s = |n, old: Option<u8>| Saved {
        mac: [2, 0, 0, 0, 0, n],
        key: Key::new([n; 16]),
        confirmed: old.is_none(),
        old_key: old.map(|k| Key::new([k; 16])),
        foreign: n == 3,
    };
    let all = vec![s(1, None), s(2, Some(9)), s(3, None)];
    let data = saved::encode(&all);
    assert_eq!(saved::decode(saved::FORMAT, &data), Some(all.clone()));
    assert_eq!(saved::decode(saved::FORMAT, &saved::encode([])), Some(vec![]));
    assert_eq!(saved::decode(saved::FORMAT + 1, &data), None);
    for n in 0..data.len() {
        assert_eq!(saved::decode(saved::FORMAT, &data[..n]), None, "{n}");
    }
    let bad = |s: Saved| assert_eq!(saved::decode(saved::FORMAT, &saved::encode(&[all[0].clone(), s])), None);
    bad(all[0].clone());
    bad(Saved { key: Key::FACTORY, ..s(4, None) });
    bad(Saved { mac: [0xff; 6], ..s(4, None) });
    let most: Vec<Saved> = (0..MAX_DEVICES as u8).map(|n| s(n, Some(1))).collect();
    let data = saved::encode(&most);
    assert!(data.len() <= (saved::SLOT_SECTORS as usize - 1) * 512);
    assert_eq!(saved::decode(saved::FORMAT, &data).unwrap().len(), MAX_DEVICES);
}

#[test]
fn a_backups_devices_are_added_and_replace_none() {
    let (mut c, _) = adopted();
    let own: Vec<Saved> = c.saved().cloned().collect();
    let other = Saved { mac: [2, 0, 0, 0, 0, 9], key: Key::new([5; 16]), confirmed: true, old_key: None, foreign: false };
    let stale = Saved { key: Key::new([6; 16]), ..own[0].clone() };
    c.merge(&[stale, other.clone()]).unwrap();
    assert_eq!(c.saved().cloned().collect::<Vec<_>>(), [own[0].clone(), other]);
    let many: Vec<Saved> =
        (0..MAX_DEVICES as u8).map(|n| Saved { mac: [2, 0, 0, 0, 1, n], ..own[0].clone() }).collect();
    assert_eq!(c.merge(&many), Err(ControlError::Full));
    assert_eq!(c.saved().count(), 2);
}

fn switch_report(uplink: Option<u8>) -> Report {
    let port = |idx| unifi_proto::report::Port { idx, uplink: Some(idx) == uplink, ..Default::default() };
    Report { model: "USC8".into(), version: "7.6.11.17272".into(), ports: (1..=8).map(port).collect(), ..Report::default() }
}

const NETS: &[switch::Net<'_>] = &[
    switch::Net { name: "lan", vlan: 0 },
    switch::Net { name: "iot", vlan: 20 },
    switch::Net { name: "guest", vlan: 30 },
];

const ROUTER: Mac = [2, 0, 0, 0, 1, 1];

fn splan(r: &Report, here: &str, management: Option<&str>, w: &[switch::Wish]) -> Result<switch::Plan, switch::PlanError> {
    switch::plan(r, switch::Site { here, nets: NETS, router: ROUTER, tagged: tagged_management(r), foreign: false, reached: false }, switch::Stp::default(), management, w, LOGIN)
}

fn wish(idx: u8, network: Option<&str>, tagged: Option<&[&str]>) -> switch::Wish {
    switch::Wish {
        idx,
        name: String::new(),
        enabled: true,
        network: network.map(String::from),
        tagged: tagged.map(|t| t.iter().map(|n| n.to_string()).collect()),
        poe: true,
    }
}

/// A USC-8's first report after its inform address changed.
#[test]
fn a_report_without_ports_keeps_the_last_ones() {
    let (mut c, d) = adopted();
    let mut send = |ports: &str, secs| {
        let json = format!(r#"{{"mac":"02:00:00:00:00:08","model":"USC8","port_table":[{ports}]}}"#);
        c.inform(&seal_report(d.mac, &d.key, true, [0; 16], json.as_bytes()), place(), [0; 16], at(secs));
        c.device(d.mac).unwrap().report.as_ref().unwrap().ports.len()
    };
    let (two, one) = (r#"{"port_idx":1},{"port_idx":2}"#, r#"{"port_idx":1}"#);
    assert_eq!([send(two, 10), send("", 20), send(one, 30)], [2, 2, 1]);
}

#[test]
fn ports_in_the_routers_networks() {
    let r = switch_report(Some(1));
    let wishes = [wish(3, Some("iot"), Some(&[])), wish(4, None, Some(&["guest"])), wish(5, Some("guest"), None)];
    let c = splan(&r, "lan", None, &wishes).unwrap().cfg;
    let mode = |vlan: &str, port: u8| {
        let n = (1..=3).find(|n| c.get(&format!("switch.vlan.{n}.id")) == Some(vlan)).unwrap();
        let own = c.get(&format!("switch.vlan.{n}.port.{port}.mode"));
        own.or(c.get(&format!("switch.vlan.{n}.mode"))).unwrap().to_string()
    };
    let modes = |port| [mode("1", port), mode("20", port), mode("30", port)];
    assert_eq!(modes(1), ["untagged", "tagged", "tagged"], "the uplink carries all");
    assert_eq!(modes(3), ["exclude", "untagged", "exclude"]);
    assert_eq!(modes(4), ["untagged", "exclude", "tagged"]);
    assert_eq!(modes(5), ["tagged", "tagged", "untagged"]);
    assert_eq!(c.get("switch.port.3.pvid"), Some("20"));
    // Never without a login (switch::Login).
    assert_eq!((c.get("sshd.status"), c.get("users.1.name")), (Some("enabled"), Some("admin")));
}

/// Another switch untags `iot` towards this one: that is its VLAN 1.
#[test]
fn a_switch_that_lives_in_a_tagged_network() {
    let r = switch_report(Some(1));
    let c = splan(&r, "iot", None, &[wish(3, Some("guest"), Some(&["iot"]))]).unwrap().cfg;
    assert_eq!(c.get("switch.vlan.1.port.3.mode"), Some("tagged"));
    assert_eq!((c.get("switch.vlan.2.id"), c.get("switch.vlan.3.id")), (Some("30"), None));
    let e = splan(&r, "iot", None, &[wish(3, Some("lan"), None)]);
    assert_eq!(e, Err(switch::PlanError::NotHere("lan".into())));
}

#[test]
fn no_configuration_where_it_could_cut_the_switch_off() {
    use switch::PlanError::*;
    let plan = |r: &Report, w: &[switch::Wish]| splan(r, "lan", None, w).unwrap_err();
    assert_eq!(plan(&switch_report(None), &[]), NoUplink);
    let r = switch_report(Some(1));
    assert_eq!(plan(&r, &[wish(1, Some("iot"), None)]), Switch(SwitchError::Uplink(1)));
    assert_eq!(plan(&r, &[wish(1, None, Some(&[]))]), Switch(SwitchError::Uplink(1)));
    let off = |idx| switch::Wish { enabled: false, ..wish(idx, None, None) };
    assert_eq!(plan(&r, &[off(1)]), Switch(SwitchError::Uplink(1)));
    let c = splan(&r, "lan", None, &[off(2)]).unwrap().cfg;
    assert_eq!((c.get("switch.port.2.status"), c.get("switch.port.1.status")), (Some("disabled"), None));
    assert_eq!(plan(&r, &[wish(2, Some("nope"), None)]), NotHere("nope".into()));
    assert_eq!(plan(&r, &[wish(9, None, None)]), Switch(SwitchError::Port(9)));
    assert_eq!(plan(&Report { model: "USMINI".into(), ..r.clone() }, &[]), Unknown);
    let clash = [switch::Net { name: "lan", vlan: 0 }, switch::Net { name: "x", vlan: 1 }];
    assert_eq!(switch::plan(&r, switch::Site { here: "lan", nets: &clash, router: ROUTER, tagged: false, foreign: false, reached: false }, switch::Stp::default(), None, &[], LOGIN), Err(Switch(SwitchError::Vlan(1))));
}

/// Two devices of ours, adopted.
fn two() -> (Control, Dev, Dev) {
    let (mut c, a) = adopted();
    let mut b = Dev::new();
    b.mac[5] = 9;
    b.inform(&mut c, 3);
    c.adopt(b.mac, [8; 16], at(3)).unwrap();
    b.inform(&mut c, 4);
    b.inform(&mut c, 5);
    assert!(c.device(b.mac).unwrap().adopted());
    (c, a, b)
}

#[test]
fn one_device_at_a_time_is_configured() {
    let (mut c, mut a, mut b) = two();
    c.configure(a.mac, cfg("x=1"), place().router).unwrap();
    c.configure(b.mac, cfg("x=1"), place().router).unwrap();
    assert_eq!(a.inform(&mut c, 10), "configure");
    assert_eq!(b.inform(&mut c, 10), "noop", "the first has not confirmed");
    assert_eq!(c.device(b.mac).unwrap().delivery(), Some(Delivery::Waiting));
    assert_eq!(a.inform(&mut c, 20), "noop");
    assert_eq!(b.inform(&mut c, 20), "configure");
}

#[test]
fn one_cut_off_by_its_configuration_fails_and_lets_the_next_go() {
    let (mut c, mut a, mut b) = two();
    c.configure(a.mac, cfg("x=1"), place().router).unwrap();
    c.configure(b.mac, cfg("x=1"), place().router).unwrap();
    a.refuses = true;
    assert_eq!(a.inform(&mut c, 10), "configure");
    assert_eq!(b.inform(&mut c, 189), "noop");
    assert_eq!(b.inform(&mut c, 190), "configure");
    assert_eq!(c.device(a.mac).unwrap().delivery(), Some(Delivery::Failed));
    // Back again: nothing is sent by itself, nor for the same setting.
    assert_eq!(a.inform(&mut c, 300), "noop");
    c.configure(a.mac, cfg("x=1"), place().router).unwrap();
    assert_eq!(a.inform(&mut c, 310), "noop");
    b.inform(&mut c, 310);
    c.retry(a.mac).unwrap();
    assert_eq!(a.inform(&mut c, 320), "configure");
    c.unconfigure(a.mac);
    assert_eq!((a.inform(&mut c, 400), c.device(a.mac).unwrap().delivery()), ("noop", None));
}

/// The report of one that hears the router on this port in these VLANs.
fn hears(port: usize, vlans: &[u16], age_secs: u32) -> Report {
    let mut r = switch_report(Some(1));
    let host = |&vlan: &u16| unifi_proto::report::Host { mac: ROUTER, vlan, age_secs, ..Default::default() };
    r.ports[port - 1].hosts = vlans.iter().map(host).collect();
    r
}

#[test]
fn a_switch_moves_only_to_a_network_that_reaches_it() {
    let go = |r: &Report| {
        let p = splan(r, "lan", Some("iot"), &[]).unwrap();
        (p.cfg.get("switch.managementvlan").unwrap().to_string(), p.network, p.waits_for)
    };
    let stays = ("1".to_string(), "lan".to_string(), Some(("iot".to_string(), 20)));
    assert_eq!(go(&hears(1, &[1], 0)), stays);
    assert_eq!(go(&hears(1, &[1, 30], 0)), stays, "another VLAN");
    assert_eq!(go(&hears(1, &[1, 20], 60)), stays, "too long ago");
    assert_eq!(go(&hears(1, &[1, 20], 5)), ("20".into(), "iot".into(), None));
    // What it carries does not depend on it: moving changes one line.
    let (a, b) = (splan(&hears(1, &[1], 0), "lan", Some("iot"), &[]), splan(&hears(1, &[20], 0), "lan", Some("iot"), &[]));
    let (a, b) = (a.unwrap().cfg.to_text(), b.unwrap().cfg.to_text());
    assert_eq!(a.lines().filter(|l| !b.contains(*l)).collect::<Vec<_>>(), ["switch.managementvlan=1"]);
}

/// In `iot` with its own address, as its version says.
#[test]
fn a_moved_switch_keeps_its_untagged_network() {
    let mut r = hears(1, &[1, 20], 5);
    r.cfgversion = "8000000000000001".into();
    let p = splan(&r, "iot", Some("iot"), &[wish(3, Some("iot"), Some(&["lan"]))]).unwrap();
    assert_eq!((p.network.as_str(), p.cfg.get("switch.managementvlan")), ("iot", Some("20")));
    assert_eq!((p.cfg.get("switch.vlan.1.port.3.mode"), p.cfg.get("switch.vlan.2.id")), (Some("tagged"), Some("20")));
    // Stays where it is without hearing the next one, also on the way back.
    let p = splan(&r, "iot", Some("guest"), &[]).unwrap();
    assert_eq!((p.network.as_str(), p.waits_for), ("iot", Some(("guest".into(), 30))));
    assert_eq!(splan(&r, "iot", None, &[]).unwrap().network, "lan");
    r.ports[0].hosts.clear();
    assert_eq!(splan(&r, "iot", None, &[]).unwrap().network, "iot");
    // One whose untagged network is `iot` has no such version.
    r.cfgversion = "7fffffffffffffff".into();
    let e = splan(&r, "iot", Some("guest"), &[]);
    assert_eq!(e, Err(switch::PlanError::TaggedBase("guest".into())));
    assert_eq!(splan(&r, "lan", Some("nope"), &[]), Err(switch::PlanError::NotHere("nope".into())));
}

/// The way to the internet is not always the way to this router.
#[test]
fn the_port_the_router_is_heard_on_is_an_uplink() {
    assert_eq!(switch::uplinks(&hears(2, &[1], 0), ROUTER), [1, 2]);
    let e = splan(&hears(2, &[1], 0), "lan", None, &[wish(2, Some("iot"), None)]);
    assert_eq!(e, Err(switch::PlanError::Switch(SwitchError::Uplink(2))));
}

#[test]
fn a_move_counts_once_the_device_reports_from_there() {
    let (mut c, mut d) = adopted();
    let there = Place { network: "iot".into(), router: [192, 0, 3, 1].into(), ..place() };
    c.configure(MAC, cfg("switch.managementvlan=20\n"), there.router).unwrap();
    let a = c.inform(&d.report(), place(), [1; 16], at(10));
    let json = Packet::parse(a.body.as_ref().unwrap()).unwrap().open(&d.key).unwrap();
    let json = String::from_utf8(json).unwrap();
    assert!(json.contains("inform_url=http://192.0.3.1:8080/inform"), "{json}");
    // It confirms from where it was: a USC-8 confirms anything.
    d.version = json.split_once("cfgversion=").unwrap().1[..16].into();
    let tagged = |v: &str| tagged_management(&Report { cfgversion: v.into(), ..Report::default() });
    assert!(tagged(&d.version) && !tagged("0000000000000000") && !tagged("?") && !tagged("f"));
    c.inform(&d.report(), place(), [1; 16], at(20));
    assert_eq!(c.device(MAC).unwrap().delivery(), Some(Delivery::Sent(1)));
    c.inform(&d.report(), there.clone(), [1; 16], at(30));
    assert_eq!(c.device(MAC).unwrap().delivery(), Some(Delivery::Applied));
    // Lost on the way: failed, and nothing more is sent to it.
    let (mut c, d) = adopted();
    c.configure(MAC, cfg("switch.managementvlan=20\n"), there.router).unwrap();
    c.inform(&d.report(), place(), [1; 16], at(10));
    c.expire(at(190));
    assert_eq!(c.device(MAC).unwrap().delivery(), Some(Delivery::Failed));
    // Reset by its button and adopted again: not sent there at once.
    let mut f = Dev::new();
    assert_eq!(f.inform(&mut c, 300), "404");
    c.adopt(MAC, [9; 16], at(301)).unwrap();
    assert_eq!((f.inform(&mut c, 310), f.inform(&mut c, 320)), ("manage", "noop"));
}

/// Its first report from the new network can still name the version before
/// (a USC-8 does): that network is not its untagged one.
#[test]
fn a_switch_that_just_moved_is_not_taken_for_untagged_there() {
    let there = Place { network: "iot".into(), router: [192, 0, 3, 1].into(), ..place() };
    let (mut c, d) = adopted();
    c.configure(MAC, cfg("switch.managementvlan=20\n"), there.router).unwrap();
    c.inform(&d.report(), place(), [1; 16], at(10));
    assert!(!c.device(MAC).unwrap().tagged());
    c.inform(&d.report(), there.clone(), [1; 16], at(20));
    assert!(c.device(MAC).unwrap().tagged());
    // After a restart of the router nothing was sent, but it hears it there.
    let mut c = restart(&c);
    c.inform(&d.report(), there, [1; 16], at(1));
    assert!(!c.device(MAC).unwrap().tagged());
    let base = |r: &Report| switch::Site { here: "iot", nets: NETS, router: ROUTER, tagged: false, foreign: false, reached: false }.base(r).map(String::from);
    assert_eq!(base(&hears(1, &[1, 20], 5)).as_deref(), Some("lan"));
    assert_eq!(base(&hears(1, &[1], 5)).as_deref(), Some("iot"), "adopted there, untagged");
}

/// A tested switch gets exactly what it was tested with.
#[test]
fn the_usc8_configuration_is_the_tested_one() {
    let mut tv = port(4, 1, these(&[20]));
    (tv.name, tv.enabled) = ("AP office".into(), false);
    let ports = [tv, port(5, 20, Tagged::All)];
    let c = usc8().config(LOGIN, &[10, 20], &ports, &[1], 20).unwrap();
    assert_eq!((c.to_text().len(), version("", &c, false).as_str()), (1868, "b1297527d9463287"));
}

/// Another controller's device: listed, then ours with its key, its settings
/// untouched until it is configured, and then told apart from the controller's.
#[test]
fn a_device_is_taken_over_with_its_key() {
    let theirs = Key::new([9; 16]);
    // A version that would mean "tagged management" if it were ours.
    let mut d = Dev { key: theirs, version: "f123456789abcdef".into(), ..Dev::new() };
    let mut c = control();
    assert_eq!(c.take(MAC, theirs, at(0)), Err(ControlError::NotForeign), "not seen yet");
    assert_eq!(d.inform(&mut c, 1), "404");
    assert_eq!(c.take(MAC, Key::FACTORY, at(1)), Err(ControlError::FactoryKey));
    assert_eq!(c.adopt(MAC, [7; 16], at(1)), Err(ControlError::NotWaiting));
    // A wrong key: said so, and nothing taken.
    c.take(MAC, Key::new([8; 16]), at(1)).unwrap();
    assert_eq!((d.inform(&mut c, 2), c.saved().count()), ("404", 0));
    assert_eq!(c.others(at(2)).next().unwrap().key, Some((Key::new([8; 16]), true)));
    c.take(MAC, theirs, at(3)).unwrap();
    let a = c.inform(&d.report(), place(), [4; 16], at(4));
    assert!(a.save);
    assert_eq!((d.take(&a), d.system.clone(), d.key), ("noop", None, theirs));
    let own = Saved { mac: MAC, key: theirs, confirmed: true, old_key: None, foreign: true };
    assert_eq!((c.saved().cloned().collect::<Vec<_>>(), c.others(at(4)).count()), (vec![own.clone()], 0));
    let dev = c.device(MAC).unwrap();
    assert!(dev.adopted() && dev.foreign() && !dev.tagged());
    // Still so after a restart.
    let mut c = restart(&c);
    assert_eq!(d.inform(&mut c, 1), "noop");
    assert!(!c.device(MAC).unwrap().tagged());
    assert_eq!(c.first(MAC, true, at(1)), None, "never the defaults first");
    // Its ports are watched over its first configuration.
    c.configure(MAC, cfg("a=1\n"), place().router).unwrap();
    let json = |ver: &str, up: bool| {
        let j = format!(r#"{{"mac":"02:00:00:00:00:08","model":"USL8LPB","version":"7.6.11.1","cfgversion":"{ver}","port_table":[{{"port_idx":1,"up":true}},{{"port_idx":2,"up":{up}}},{{"port_idx":3}}]}}"#);
        seal_report(MAC, &theirs, true, [1; 16], j.as_bytes())
    };
    let a = c.inform(&json(&d.version, true), place(), [2; 16], at(10));
    assert_eq!(d.take(&a), "configure");
    assert!(c.device(MAC).unwrap().foreign(), "until it has it");
    let a = c.inform(&json(&d.version, false), place(), [3; 16], at(20));
    assert!(a.save && !c.device(MAC).unwrap().foreign());
    let check = |lost: &[u8]| Some(Check { defaults_only: false, lost: lost.to_vec() });
    assert_eq!(c.first(MAC, true, at(20)), check(&[2]));
    c.inform(&json(&d.version, true), place(), [4; 16], at(30));
    assert_eq!((c.first(MAC, false, at(30)), c.first(MAC, false, at(60))), (check(&[]), None));
    // Later ones are not watched.
    c.configure(MAC, cfg("a=2\n"), place().router).unwrap();
    assert_eq!(d.take(&c.inform(&json(&d.version, true), place(), [5; 16], at(70))), "configure");
    assert_eq!(c.first(MAC, true, at(70)), None);
}

/// An access point's report about an event names no Wi-Fi: what it said before stays.
#[test]
fn an_event_keeps_the_wifi() {
    let (mut c, mut d) = adopted();
    let said = |c: &Control| c.device(MAC).unwrap().report.as_ref().map(|r| (r.radios.len(), r.wifis.len(), r.uplink.clone()));
    let mut send = |c: &mut Control, more: &str, n: u8| {
        let j = format!(r#"{{"mac":"02:00:00:00:00:08","model":"UAP6MP","cfgversion":"{}"{more}}}"#, d.version);
        let a = c.inform(&seal_report(MAC, &d.key, true, [n; 16], j.as_bytes()), place(), [n; 16], at(n.into()));
        d.take(&a);
    };
    send(&mut c, r#","uplink":"eth0","radio_table":[{"radio":"ng"}],"vap_table":[{"essid":"a"},{"essid":"b"}]"#, 1);
    assert_eq!(said(&c), Some((1, 2, "eth0".into())));
    send(&mut c, r#","inform_as_notif":true"#, 2);
    assert_eq!(said(&c), Some((1, 2, "eth0".into())));
    // The last network was turned off: that is no event.
    send(&mut c, r#","radio_table":[{"radio":"ng"}],"vap_table":[]"#, 3);
    assert_eq!(said(&c), Some((1, 0, "".into())));
}

/// Reset before its key was used: the factory key takes nothing over.
#[test]
fn a_device_reset_before_it_is_taken_over() {
    let mut d = Dev { key: Key::new([9; 16]), ..Dev::new() };
    let mut c = control();
    d.inform(&mut c, 0);
    c.take(MAC, d.key, at(1)).unwrap();
    let old = d.key;
    d = Dev::new();
    assert_eq!((d.inform(&mut c, 2), c.saved().count()), ("404", 0));
    assert_eq!(c.others(at(2)).next().map(|o| (o.factory, o.key)), Some((true, None)));
    assert_eq!(c.take(MAC, old, at(3)), Err(ControlError::NotForeign));
    c.adopt(MAC, [7; 16], at(3)).unwrap();
    assert!(!c.device(MAC).unwrap().foreign());
}

/// Nothing but where it hears the router says which VLAN is its own.
#[test]
fn one_taken_over_must_hear_the_router() {
    let plan = |r: &Report, here| {
        let site = switch::Site { here, nets: NETS, router: ROUTER, tagged: false, foreign: true, reached: false };
        switch::plan(r, site, switch::Stp::default(), None, &[], LOGIN).map(|p| p.network)
    };
    let unclear = Err(switch::PlanError::Unclear);
    assert_eq!(plan(&switch_report(Some(1)), "lan"), unclear);
    assert_eq!(plan(&hears(1, &[20], 1), "lan"), unclear, "tagged, and reporting from the untagged one");
    assert_eq!(plan(&hears(1, &[1], 90), "lan"), unclear, "too long ago");
    assert_eq!(plan(&hears(1, &[1], 1), "lan"), Ok("lan".into()));
    // Another switch untags iot towards it, or its own address is in iot.
    assert_eq!(plan(&hears(1, &[1], 1), "iot"), Ok("iot".into()));
    assert_eq!(plan(&hears(1, &[1, 20], 1), "iot"), Ok("lan".into()));
}

/// One that was away (another controller had it, or a reset network) comes
/// back somewhere else: what was made for where it was is not sent there.
#[test]
fn one_that_comes_back_is_not_sent_what_was_made_before() {
    let (mut c, mut d) = adopted();
    let there = Place { network: "iot".into(), router: [192, 0, 3, 1].into(), ..place() };
    let went = |c: &mut Control, d: &Dev, p: &Place, secs| c.inform(&d.report(), p.clone(), [secs as u8; 16], at(secs));
    // It lives in `iot`, by our configuration.
    c.configure(MAC, cfg("in=iot\n"), there.router).unwrap();
    assert_eq!(d.inform(&mut c, 10), "configure_there");
    went(&mut c, &d, &there, 20);
    assert_eq!(c.device(MAC).unwrap().delivery(), Some(Delivery::Applied));
    // Back in `lan` with another configuration.
    d.version = "0123456789abcdef".into();
    assert_eq!(d.inform(&mut c, 500), "noop", "first a new plan, from this report");
    assert_eq!(c.device(MAC).unwrap().delivery(), Some(Delivery::Waiting));
    c.configure(MAC, cfg("in=lan\n"), place().router).unwrap();
    // Somewhere else again before that was sent.
    let a = went(&mut c, &d, &there, 510);
    assert_eq!(d.take(&a), "noop");
    // Where it was planned for: sent.
    d.inform(&mut c, 520);
    assert_eq!(d.inform(&mut c, 530), "configure");
}

/// As a UniFi controller writes it (a USW Lite 8 PoE, 7.6.11), with one port of each kind.
const THEIRS: &str = "\
USW# grep '^switch' /tmp/system.cfg\r
switch.managementvlan=1\r
switch.stp.priority=4096
switch.stp.status=enabled
switch.stp.version=rstp
switch.jumboframes=enabled
switch.wevent.key=0123456789abcdef
switch.port.1.name=Port 1
switch.port.1.opmode=switch
switch.port.1.poe=auto
switch.port.1.eee=disabled
switch.port.2.name=TV
switch.port.2.poe=shutdown
switch.port.2.pvid=20
switch.port.3.poe=passive24v
switch.port.3.port-security=enabled
switch.port.4.opmode=mirror
switch.port.5.status=disabled
switch.port.12.opmode=switch
switch.vlan.1.id=1
switch.vlan.1.mode=untagged
switch.vlan.1.port.2.mode=exclude
switch.vlan.1.port.7.mode=exclude
switch.vlan.1.port.6.mode=exclude
switch.vlan.1.status=enabled
switch.vlan.2.id=20
switch.vlan.2.mode=tagged
switch.vlan.2.port.2.mode=untagged
switch.vlan.2.port.3.mode=exclude
switch.vlan.2.status=enabled
switch.vlan.3.id=30
switch.vlan.3.mode=tagged
switch.vlan.3.port.2.mode=exclude
switch.vlan.3.port.3.mode=exclude
switch.vlan.4.id=7
switch.vlan.4.mode=exclude
switch.vlan.4.port.1.mode=tagged
switch.vlan.4.port.7.mode=untagged
switch.vlan.5.id=99
switch.vlan.5.mode=tagged
switch.vlan.5.status=disabled
users.1.password=$6$secret
";

fn site(r: &Report) -> switch::Site<'static> {
    switch::Site { here: "lan", nets: NETS, router: ROUTER, tagged: tagged_management(r), foreign: false, reached: false }
}

#[test]
fn another_controllers_settings_are_read() {
    let r = other_switch(8, 4);
    let i = import::import(THEIRS, &r, site(&r)).unwrap();
    assert_eq!((i.management, i.stp), (None, switch::Stp { on: true, priority: 4096 }));
    let stp = |t: &str, r: &Report| import::import(t, r, site(r)).map(|i| (i.stp.on, i.stp.priority, i.notes.len())).unwrap();
    assert_eq!(stp(&THEIRS.replace("stp.status=enabled", "stp.status=disabled"), &r), (false, 4096, 8));
    assert_eq!(stp(&THEIRS.replace("=4096", "=4097"), &r), (true, 32768, 9));
    let flex = Report { model: "USF5P".into(), ..r.clone() };
    assert_eq!(import::import(THEIRS, &flex, site(&flex)).unwrap().stp, switch::Stp::default(), "has none");
    let off = |idx| switch::Wish { enabled: false, ..wish(idx, None, Some(&[])) };
    assert_eq!(i.ports, [
        wish(1, None, None),
        switch::Wish { name: "TV".into(), poe: false, ..wish(2, Some("iot"), Some(&[])) },
        switch::Wish { poe: false, ..wish(3, None, Some(&[])) },
        off(4),
        switch::Wish { enabled: false, ..wish(5, None, None) },
        off(6),
        off(7),
    ], "8 leads to the router");
    let notes = i.notes.join("\n");
    for n in ["port 1: VLAN 7 is no network", "port 3: PoE switched off", "port 3: port-security", "port 4: switched off here, as it is no plain port",
        "port 6: switched off here, as it has no untagged", "port 7: switched off here, as its untagged VLAN 7", "port 12:", "jumboframes is not"] {
        assert!(notes.contains(n), "{n}: {notes}");
    }
    assert_eq!(i.notes.len(), 8, "{notes}");
    assert!(!notes.contains("0123456789abcdef") && !notes.contains("secret"));
    // What it says can be sent.
    splan(&r, "lan", None, &i.ports).unwrap();
}

#[test]
fn what_is_no_configuration_is_not_imported() {
    use import::ImportError::*;
    let r = other_switch(8, 4);
    let e = |t: &str| import::import(t, &r, site(&r)).unwrap_err();
    assert_eq!((e(""), e("hello\nswitch.port.1.name=a")), (Empty, Empty));
    assert_eq!(e("switch.vlan.1.id=1"), Vlan("1".into()), "no mode");
    assert_eq!(e("switch.vlan.1.id=0\nswitch.vlan.1.mode=tagged"), Vlan("1".into()));
    assert_eq!(e("switch.vlan.1.id=5\nswitch.vlan.1.mode=tagged\nswitch.vlan.2.id=5\nswitch.vlan.2.mode=tagged"), Vlan("2".into()));
    assert_eq!(e(&"switch.port.1.name=a\n".repeat(4000)), Text);
    // Its own VLAN is not known: VLAN 1 could be any network.
    let foreign = switch::Site { foreign: true, ..site(&r) };
    assert_eq!(import::import(THEIRS, &r, foreign), Err(Unknown));
}

/// What leatos writes comes back as the same configuration.
#[test]
fn an_import_is_the_way_back() {
    let r = Report { ports: hears(1, &[1, 20], 1).ports, ..other_switch(8, 0) };
    let off = |w| switch::Wish { enabled: false, name: "a = b".into(), ..w };
    let wishes = [wish(2, Some("iot"), None), wish(3, None, Some(&[])), wish(4, Some("guest"), Some(&["lan"])), off(wish(5, None, None)), wish(6, None, Some(&["iot"]))];
    for management in [None, Some("iot")] {
        let there = splan(&r, "lan", management, &wishes).unwrap().cfg;
        let i = import::import(&there.to_text(), &r, site(&r)).unwrap();
        assert_eq!((i.management.as_deref(), &i.notes[..]), (management, &[][..]));
        // Every port says its networks now: the same for the switch.
        let again = splan(&r, "lan", i.management.as_deref(), &i.ports).unwrap().cfg;
        assert_eq!(import::import(&again.to_text(), &r, site(&r)).unwrap(), i);
        for p in &wishes {
            assert!(i.ports.contains(p), "{p:?}");
        }
    }
}

/// One that returns to `lan` though it shall live in `iot`: whatever its
/// timing, it is configured at most twice (for `lan`, then to move), and
/// stays. As the router does it: a plan after each report.
#[test]
fn one_that_returns_moves_once() {
    let mut most = 0;
    // Seconds until a configuration works; reports before that; how long the
    // router is heard in `iot` after a broadcast; the first report names the
    // version before.
    for (delay, before, heard, stale) in
        (1..=9).flat_map(|d| (0..3).flat_map(move |b| [15, 45, 200].into_iter().flat_map(move |h| [false, true].map(|s| (d * 10, b, h, s)))))
    {
        let (mut c, _) = adopted();
        let key = c.saved().next().unwrap().key;
        let there = Place { network: "iot".into(), router: [192, 0, 3, 1].into(), ..place() };
        let shown = |version: &str, iot: bool, hears: bool| {
            let vlan = if iot || hears { r#"{"mac":"02:00:00:00:01:01","vlan":20,"age":1},"# } else { "" };
            let ports: Vec<String> = (2..=8).map(|n| format!(r#"{{"port_idx":{n}}}"#)).collect();
            format!(r#"{{"mac":"02:00:00:00:00:08","model":"USC8","version":"7.6.11.1","cfgversion":"{version}","port_table":[{{"port_idx":1,"is_uplink":true,"mac_table":[{vlan}{{"mac":"02:00:00:00:01:01","vlan":1,"age":1}}]}},{}]}}"#, ports.join(","))
        };
        let plan = |c: &mut Control| {
            let d = c.device(MAC).unwrap();
            let (r, at) = (d.report.clone().unwrap(), d.place.clone().unwrap());
            let site = switch::Site { here: &at.network, nets: NETS, router: ROUTER, tagged: d.tagged(), foreign: d.foreign(), reached: false };
            let p = switch::plan(&r, site, switch::Stp::default(), Some("iot"), &[], LOGIN).unwrap();
            let to = if p.network == "iot" { there.router } else { place().router };
            c.configure(MAC, p.cfg, to).unwrap();
            p.waits_for.is_some()
        };
        // It ran there before it went away.
        let mut t = 10;
        let send = |c: &mut Control, version: &str, iot: bool, hears: bool, t: u64| {
            let at = if iot { there.clone() } else { place() };
            let a = c.inform(&seal_report(MAC, &key, true, [1; 16], shown(version, iot, hears).as_bytes()), at, [t as u8; 16], super::tests::at(t));
            let json = String::from_utf8(Packet::parse(&a.body.unwrap()).unwrap().open(&key).unwrap()).unwrap();
            json.contains("system_cfg").then(|| {
                let (_, v) = json.split_once("cfgversion=").unwrap();
                (v[..16].to_string(), !json.contains("switch.managementvlan=1\\n"))
            })
        };
        send(&mut c, "8000000000000001", true, true, t);
        plan(&mut c);
        let (v, iot) = send(&mut c, "8000000000000001", true, true, t + 10).unwrap();
        assert!(iot);
        send(&mut c, &v, true, true, t + 20);
        assert_eq!(c.device(MAC).unwrap().delivery(), Some(Delivery::Applied));
        // Back with another router's configuration, in `lan`.
        let (mut version, mut iot, mut hears_until, mut sent) = (String::from("0000000000000009"), false, 0, 0);
        t = 1000;
        for _ in 0..60 {
            let got = send(&mut c, &version, iot, t < hears_until, t);
            if plan(&mut c) {
                hears_until = t + heard;
            }
            t += 10;
            let Some((v, to)) = got else { continue };
            sent += 1;
            for _ in 0..before {
                assert_eq!(send(&mut c, &version, iot, t < hears_until, t), None, "one at a time");
                plan(&mut c);
                t += 10;
            }
            t += delay;
            if stale && to != iot {
                // Its first report from there.
                if let Some((v, to)) = send(&mut c, &version, to, t < hears_until, t) {
                    sent += 1;
                    (version, iot) = (v, to);
                    plan(&mut c);
                    continue;
                }
                plan(&mut c);
                t += 10;
            }
            (version, iot) = (v, to);
        }
        let state = (iot, c.device(MAC).unwrap().delivery());
        most = most.max(sent);
        assert!(state == (true, Some(Delivery::Applied)) && sent <= 2, "delay {delay}, {before} before, heard {heard}, stale {stale}: {state:?} after {sent}");
    }
    assert_eq!(most, 2);
}

/// A USW Flex has no spanning tree: the same configuration without it.
#[test]
fn no_spanning_tree_for_a_switch_without_one() {
    let text = |model: &str| {
        let r = Report { model: model.into(), ..switch_report(Some(1)) };
        switch::switch(&r).unwrap().config(LOGIN, &[20], &[], &[1], 1).unwrap().to_text()
    };
    let (flex, other) = (text("USF5P"), text("USC8"));
    let stp = |t: &str| t.lines().filter(|l| l.contains("stp")).count();
    assert_eq!((stp(&flex), stp(&other), stp(&text("USL8LPB"))), (0, 3, 3));
    let with = |model: &str, stp| {
        let r = Report { model: model.into(), ..switch_report(Some(1)) };
        switch::plan(&r, site(&r), stp, None, &[], LOGIN).map(|p| p.cfg.to_text())
    };
    let root = switch::Stp { on: true, priority: 4096 };
    let lines = |t: String| t.lines().filter(|l| l.contains("stp")).map(String::from).collect::<Vec<_>>();
    assert_eq!(lines(with("USC8", root).unwrap()), ["switch.stp.version=rstp", "switch.stp.priority=4096", "switch.stp.status=enabled"]);
    assert_eq!(lines(with("USC8", switch::Stp { on: false, ..root }).unwrap())[2], "switch.stp.status=disabled");
    assert_eq!(with("USF5P", root), with("USF5P", switch::Stp::default()), "nothing to change there");
    assert_eq!(with("USC8", switch::Stp { on: true, priority: 100 }), Err(switch::PlanError::Switch(SwitchError::Stp)));
    let rest: Vec<_> = other.lines().filter(|l| !l.contains("stp")).collect();
    assert_eq!(flex.lines().collect::<Vec<_>>(), rest);
}

// ---- Access points

const SECRET: &str = "correct horse";

fn ap_report() -> Report {
    use unifi_proto::report::Radio;
    let radio = |name: &str, band: &str, gain, max_power| Radio { name: name.into(), band: band.into(), gain, min_power: 6, max_power, ..Default::default() };
    let radios = vec![radio("wifi0", "ng", 4, 22), radio("wifi1", "na", 6, 26)];
    Report { model: "UAP6MP".into(), version: "8.8.16.1".into(), uplink: "eth0".into(), radios, ..Report::default() }
}

fn wifi<'a>(ssid: &'a str, network: Option<&'a str>, ghz2: bool, ghz5: bool) -> ap::Wifi<'a> {
    ap::Wifi { ssid, password: Some(SECRET), network, ghz2, ghz5, hidden: false, isolated: false, iot: false, roaming_key: [7; 16], here: true }
}

const AP_NETS: [switch::Net<'_>; 4] =
    [switch::Net { name: "lan", vlan: 0 }, switch::Net { name: "iot", vlan: 20 }, switch::Net { name: "guest", vlan: 30 }, switch::Net { name: "other", vlan: 0 }];
const GROUP: ap::Group = ap::Group { key: [0x0b; 16], address: [0, 255] };
const AP_SITE: ap::Site<'_> = ap::Site { here: "lan", nets: &AP_NETS, foreign: false, tagged: false, management: None, reached: false };

fn ap_cfg(r: &Report, site: ap::Site<'_>, w: &ap::Wishes<'_>, login: Login<'_>) -> Result<Cfg, ap::ApError> {
    ap::plan(r, site, w, login).map(|p| p.cfg)
}

/// What is bridged with what: `br0: eth0 wifi0ap0 ...`.
fn bridges(c: &Cfg) -> Vec<String> {
    let mut out = Vec::new();
    for n in (1..).take_while(|n| c.get(&format!("bridge.{n}.devname")).is_some()) {
        let ports: Vec<_> = (1..).map_while(|k| c.get(&format!("bridge.{n}.port.{k}.devname"))).collect();
        out.push(format!("{}: {}", c.get(&format!("bridge.{n}.devname")).unwrap(), ports.join(" ")));
    }
    out
}

#[test]
fn an_access_points_wifi() {
    let wifis = [wifi("Home", None, true, true), ap::Wifi { iot: true, isolated: true, ..wifi("Things", Some("iot"), true, false) }, ap::Wifi { hidden: true, ..wifi("Guests", Some("guest"), false, true) }];
    let radios = [ap::Radio { band: ap::Band::Ghz5, channel: Some(100), width: Some(80), power: ap::Power::High }];
    let w = ap::Wishes { country: 203, wifis: &wifis, radios: &radios, mesh: None, group: GROUP, refuse: &[] };
    let c = ap_cfg(&ap_report(), AP_SITE, &w, LOGIN).unwrap();
    assert_eq!(bridges(&c), ["br0: eth0 wifi0ap0 wifi1ap2", "br0.20: wifi0ap1 eth0.20", "br0.30: wifi1ap3 eth0.30"]);
    let has = |lines: &[&str]| {
        for l in lines {
            let (k, v) = l.split_once('=').unwrap();
            assert_eq!(c.get(k), Some(v), "{k}");
        }
    };
    // Every template's first lines arrived under their own names.
    has(&["dhcpc.1.devname=br0", "sshd.status=enabled", "users.1.name=admin", "users.1.password=$6$salt$hash", "netconf.status=enabled"]);
    has(&["radio.countrycode=203", "radio.1.devname=wifi0ap0", "radio.1.virtual.1.devname=wifi0ap1", "radio.1.channel=auto", "radio.1.ieee_mode=11nght20", "radio.1.txpower_mode=auto", "radio.1.antenna.gain=4", "radio.1.antenna=-1", "radio.1.txpower=6", "radio.1.blklst=12,2,13,3,14,4,5,7,8,9,10"]);
    has(&["radio.2.devname=wifi1ap2", "radio.2.virtual.1.devname=wifi1ap3", "radio.2.channel=100", "radio.2.ieee_mode=11acvht80", "radio.2.txpower_mode=high", "radio.2.txpower=26"]);
    has(&["aaa.1.ssid=Home", "aaa.1.wpa.psk=correct horse", "aaa.1.wpa=2", "aaa.1.wpa.key.1.mgmt=WPA-PSK", "aaa.1.br.devname=br0", "wireless.1.parent=wifi0", "wireless.3.parent=wifi1"]);
    // The same network on both radios.
    has(&["aaa.1.id=1", "aaa.2.id=2", "aaa.3.id=1", "aaa.4.id=3"]);
    has(&["aaa.2.br.devname=br0.20", "aaa.2.bss_transition=disabled", "wireless.2.iot=enabled", "wireless.2.l2_isolation=enabled", "wireless.1.l2_isolation=disabled", "aaa.1.bss_transition=enabled"]);
    has(&["aaa.4.hide_ssid=true", "wireless.4.hide_ssid=true", "wireless.1.hide_ssid=false", "mesh.status=disabled", "connectivity.status=disabled"]);
    // Clients send no tagged frames past their network.
    let rules: Vec<_> = (1..).map_while(|n| c.get(&format!("ebtables.{n}.cmd"))).map(|r| r.trim_start_matches("-t broute -A BROUTING ").trim_end_matches(" -p 802_1Q -j DROP")).collect();
    assert_eq!(rules, ["-i wifi0ap1", "-i wifi1ap3", "--vlan-id 20", "--vlan-id 30"]);
    // No number of a template is left, and each number is used once.
    assert!(c.iter().all(|(k, _)| !k.contains(".N.") && !k.contains(".R.") && !k.starts_with('.')));
    let devs: Vec<_> = (1..).map_while(|n| c.get(&format!("netconf.{n}.devname"))).collect();
    assert_eq!(devs, ["br0", "eth0", "wifi0ap0", "wifi0ap1", "wifi1ap2", "wifi1ap3", "eth0.20", "br0.20", "eth0.30", "br0.30"]);
}

/// Without networks (the first one sent): both radios off, still reachable.
#[test]
fn an_access_point_without_wifi() {
    let c = ap_cfg(&ap_report(), AP_SITE, &ap::Wishes { country: 203, wifis: &[], radios: &[], mesh: None, group: GROUP, refuse: &[] }, LOGIN).unwrap();
    assert_eq!((c.get("radio.1.status"), c.get("radio.2.status"), c.get("aaa.1.ssid")), (Some("disabled"), Some("disabled"), None));
    assert_eq!(bridges(&c), ["br0: eth0"]);
}

/// The link for access points behind this one carries every VLAN, also those
/// of networks only they have.
#[test]
fn a_mesh_link() {
    use unifi_proto::report::{Client, Wifi};
    let mut r = ap_report();
    r.wifis = vec![Wifi { usage: "downlink".into(), clients: vec![Client::default()], ..Default::default() }];
    let wifis = [wifi("Home", None, true, true), ap::Wifi { here: false, ..wifi("Things", Some("iot"), true, false) }];
    let mut w = ap::Wishes { country: 203, wifis: &wifis, radios: &[], mesh: None, group: GROUP, refuse: &[] };
    assert_eq!(ap_cfg(&r, AP_SITE, &w, LOGIN), Err(ap::ApError::Mesh));
    w.mesh = Some(ap::Mesh { ssid: "link", password: None, connect: false });
    assert_eq!(ap_cfg(&r, AP_SITE, &w, LOGIN), Err(ap::ApError::Password("".into())));
    w.mesh = Some(ap::Mesh { ssid: "link", password: Some("battery staple"), connect: false });
    let c = ap_cfg(&r, AP_SITE, &w, LOGIN).unwrap();
    assert_eq!(bridges(&c), ["br0: eth0 wifi0ap0 wifi1ap1 vwireap2", "br0.20: eth0.20 vwireap2.20"]);
    for (k, v) in [("mesh.status", "enabled"), ("mesh.essid", "link"), ("mesh.psk", "battery staple"), ("aaa.3.wpa.psk", "battery staple"), ("aaa.3.hide_ssid", "true"),
        ("wireless.3.usage", "downlink"), ("wireless.3.vwire", "enabled"), ("wireless.3.wds", "enabled"), ("wireless.1.vwire", "disabled"), ("connectivity.status", "enabled"),
        ("radio.2.virtual.1.devname", "vwireap2")] {
        assert_eq!(c.get(k), Some(v), "{k}");
    }
}

#[test]
fn an_access_point_is_not_sent_what_cuts_it_off() {
    use ap::ApError::*;
    let r = ap_report();
    let home = [wifi("Home", None, true, true)];
    let ok = ap::Wishes { country: 203, wifis: &home, radios: &[], mesh: None, group: GROUP, refuse: &[] };
    let with = |w: &[ap::Wifi<'_>]| ap_cfg(&r, AP_SITE, &ap::Wishes { wifis: w, ..ok }, LOGIN).map(|_| ());
    assert_eq!(with(&home), Ok(()));
    // Never as an open network.
    for p in [None, Some(""), Some("short"), Some("a line\nmore")] {
        assert_eq!(with(&[ap::Wifi { password: p, ..home[0] }]), Err(Password("Home".into())));
    }
    assert_eq!(with(&[wifi("a\nb=c", None, true, true)]), Err(Name("a\nb=c".into())));
    // Not on its port of the router, or untagged on it but another one.
    for n in ["nope", "other"] {
        assert_eq!(with(&[wifi("x", Some(n), true, true)]), Err(NotHere(n.into())));
    }
    assert_eq!(with(&[wifi("x", Some("lan"), true, true)]), Ok(()), "its own by name");
    let many: Vec<_> = ["a", "b", "c", "d", "e"].iter().map(|s| wifi(s, None, false, true)).collect();
    assert_eq!((with(&many[1..]), with(&many)), (Ok(()), Err(TooMany(ap::Band::Ghz5))));
    let radio = [ap::Radio { band: ap::Band::Ghz5, channel: Some(149), width: None, power: ap::Power::Auto }];
    assert_eq!(ap_cfg(&r, AP_SITE, &ap::Wishes { radios: &radio, ..ok }, LOGIN), Err(Channel(ap::Band::Ghz5)));
    // By radio, or it does not say; other radios; another model.
    let but = |f: fn(&mut Report)| {
        let mut r = r.clone();
        f(&mut r);
        ap_cfg(&r, AP_SITE, &ok, LOGIN).map(|_| ())
    };
    assert_eq!((but(|r| r.uplink = "vwiresta1".into()), but(|r| r.uplink.clear())), (Err(Wireless), Err(Uplink)));
    assert_eq!((but(|r| drop(r.radios.pop())), but(|r| r.radios.swap(0, 1))), (Err(Unknown), Ok(())));
    assert_eq!((but(|r| r.model = "U7PG2".into()), but(|r| r.version = "6.0.1".into())), (Err(Unknown), Err(Unknown)));
    // Taken over in a tagged network: on an access port, or tagged itself?
    let site = |foreign| ap::Site { here: "iot", foreign, ..AP_SITE };
    assert_eq!(ap_cfg(&r, site(true), &ok, LOGIN), Err(Unclear));
    assert!(ap_cfg(&r, site(false), &ok, LOGIN).is_ok());
}

/// What we write comes back the same, with nothing to note.
#[test]
fn an_access_points_settings_come_back() {
    let mut r = ap_report();
    r.wifis = Vec::new();
    let wifis = [wifi("Home", None, true, true), ap::Wifi { iot: true, isolated: true, ..wifi("Things", Some("iot"), true, false) }, ap::Wifi { hidden: true, ..wifi("Guests", Some("guest"), false, true) }];
    let radios = [ap::Radio { band: ap::Band::Ghz5, channel: Some(100), width: Some(80), power: ap::Power::High }];
    let mesh = Some(ap::Mesh { ssid: "link", password: Some("battery staple"), connect: false });
    let c = ap_cfg(&r, AP_SITE, &ap::Wishes { country: 203, wifis: &wifis, radios: &radios, mesh, group: GROUP, refuse: &[] }, LOGIN).unwrap();
    let i = import_ap::import(&c.to_text(), &r, AP_SITE).unwrap();
    assert_eq!(i.notes, [""; 0]);
    assert_eq!((i.country, i.mesh), (Some(203), Some(("link".into(), "battery staple".into()))));
    let got: Vec<_> = i.wifis.iter().map(|w| (w.ssid.as_str(), w.password.as_str(), w.network.as_deref(), w.ghz2, w.ghz5, (w.hidden, w.isolated, w.iot))).collect();
    let want: Vec<_> = wifis.iter().map(|w| (w.ssid, SECRET, w.network, w.ghz2, w.ghz5, (w.hidden, w.isolated, w.iot))).collect();
    assert_eq!(got, want);
    assert_eq!(i.radios.iter().map(|r| (r.band, r.channel, r.width, r.power)).collect::<Vec<_>>(), [(ap::Band::Ghz5, Some(100), Some(80), ap::Power::High)]);
    // Automatic radios are left out.
    let c = ap_cfg(&r, AP_SITE, &ap::Wishes { country: 203, wifis: &wifis, radios: &[], mesh: None, group: GROUP, refuse: &[] }, LOGIN).unwrap();
    let i = import_ap::import(&c.to_text(), &r, AP_SITE).unwrap();
    assert!(i.radios.is_empty() && i.mesh.is_none() && i.notes.is_empty());
}

/// Whatever cannot be said here is left out or named, never made weaker.
#[test]
fn an_access_points_settings_that_cannot_be_taken_over() {
    let r = ap_report();
    let wifis = [wifi("Home", None, true, true), wifi("Things", Some("iot"), true, false)];
    let ours = ap_cfg(&r, AP_SITE, &ap::Wishes { country: 203, wifis: &wifis, radios: &[], mesh: None, group: GROUP, refuse: &[] }, LOGIN).unwrap();
    // Home is 1 and 3, Things 2.
    let with = |lines: &[(&str, &str)]| {
        let mut c = ours.clone();
        for (k, v) in lines {
            c.set(k, v).unwrap();
        }
        let i = import_ap::import(&c.to_text(), &r, AP_SITE).unwrap();
        (i.wifis.iter().map(|w| format!("{}{}{}", w.ssid, if w.ghz2 { " 2" } else { "" }, if w.ghz5 { " 5" } else { "" })).collect::<Vec<_>>().join(", "), i.notes.join("; "))
    };
    for (line, left, note) in [
        (("aaa.2.wpa.key.1.mgmt", "SAE"), "Home 2 5", "Things on 2.4 GHz is left out: it does not use plain WPA2"),
        (("aaa.2.wpa.key.2.mgmt", "SAE"), "Home 2 5", "plain WPA2"),
        (("aaa.2.wpa", "0"), "Home 2 5", "plain WPA2"),
        (("aaa.2.wpa.psk", "short"), "Home 2 5", "its password"),
        (("aaa.2.is_guest", "true"), "Home 2 5", "guest network"),
        (("bridge.2.port.2.devname", "eth0.7"), "Home 2 5", "no network on this router port"),
        (("aaa.2.br.devname", "br9"), "Home 2 5", "its VLAN is not understood"),
        (("wireless.2.parent", "wifi2"), "Home 2 5", "on a radio this router does not know"),
        (("aaa.3.wpa.psk", "another password"), "Home 2, Things 2", "Home on 5 GHz is left out: it is set differently"),
        (("wireless.2.status", "disabled"), "Home 2 5", ""),
        (("wireless.2.minrate_data", "6000"), "Home 2 5, Things 2", "Things on 2.4 GHz: minrate_data not carried over"),
        (("wireless.2.mac_acl.1.mac", "02:00:00:00:00:01"), "Home 2 5, Things 2", "mac_acl.1.mac not carried over"),
        (("radio.1.txpower_mode", "custom"), "Home 2 5, Things 2", "2.4 GHz: its power cannot be set here"),
        (("radio.2.ieee_mode", "11acvht160"), "Home 2 5, Things 2", "5 GHz: its channel width"),
        (("radio.2.channel", "149"), "Home 2 5, Things 2", "5 GHz: its channel cannot"),
        (("radio.2.bgscan.status", "enabled"), "Home 2 5, Things 2", "5 GHz: bgscan.status not carried over"),
    ] {
        let (wifis, notes) = with(&[line]);
        assert_eq!(wifis, left, "{line:?}");
        assert!(notes.contains(note) && notes.is_empty() == note.is_empty(), "{line:?}: {notes}");
        assert!(!notes.contains(SECRET) && !notes.contains("another password"));
    }
    use import::ImportError::*;
    let e = |t: &str, r: &Report| import_ap::import(t, r, AP_SITE).err();
    assert_eq!((e("hello", &r), e("aaa.1.ssid", &r), e("switch.vlan.1.id=1", &r)), (Some(NoWifi), Some(NoWifi), Some(NoWifi)));
    assert_eq!((e(&ours.to_text(), &Report::default()), e("aaa.1.a b=c", &r)), (Some(Unknown), Some(Text)));
}

/// Both bands of a network, not the mesh link: as a UniFi controller does.
#[test]
fn access_points_tell_each_other_who_moved() {
    let wifis = [wifi("Home", None, true, true), ap::Wifi { roaming_key: [0x0a; 16], ..wifi("Things", Some("iot"), true, false) }];
    let mesh = Some(ap::Mesh { ssid: "link", password: Some("battery staple"), connect: false });
    let c = ap_cfg(&ap_report(), AP_SITE, &ap::Wishes { country: 203, wifis: &wifis, radios: &[], mesh, group: GROUP, refuse: &[] }, LOGIN).unwrap();
    let keys: Vec<_> = (1..5).map(|n| (c.get(&format!("aaa.{n}.ssid")).unwrap(), c.get(&format!("aaa.{n}.iapp_key")))).collect();
    assert_eq!((c.get("unifi.key"), c.get("unifi.mcip")), (Some("0b".repeat(16).as_str()), Some("239.254.1.2")));
    let (home, things) = ("07".repeat(16), "0a".repeat(16));
    assert_eq!(keys, [("Home", Some(home.as_str())), ("Things", Some(things.as_str())), ("Home", Some(home.as_str())), ("link", None)]);
}

/// To a tagged network and back: first a second address there, then the move.
#[test]
fn an_access_point_refuses_clients() {
    let wifis = [wifi("Home", None, true, true), wifi("Things", None, true, true)];
    let mesh = Some(ap::Mesh { ssid: "link", password: Some("battery staple"), connect: false });
    let of = |refuse: &[Mac]| ap_cfg(&ap_report(), AP_SITE, &ap::Wishes { country: 203, wifis: &wifis, radios: &[], mesh, group: GROUP, refuse }, LOGIN).unwrap();
    let list = |c: &Cfg| c.iter().filter(|(k, _)| k.contains(".mac_acl.") && k.ends_with(".mac")).map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>();
    assert_eq!(list(&of(&[])), [""; 0]);
    let c = of(&[[2, 0, 0, 0, 1, 0xab], [2, 0, 0, 0, 1, 2]]);
    // In each network of each radio, not in the mesh link.
    let user = c.iter().filter(|(k, v)| k.ends_with(".usage") && *v == "user").count();
    assert!(list(&c).len() == 8 && (user == 4 || user == 0), "{user}: {:?}", list(&c));
    assert!(list(&c).contains(&"wireless.1.mac_acl.1.mac=02:00:00:00:01:ab".into()) && list(&c).contains(&"wireless.4.mac_acl.2.mac=02:00:00:00:01:02".into()));
    assert_eq!((c.get("wireless.5.ssid"), c.get("wireless.1.mac_acl.policy")), (Some("link"), Some("deny")));
}

#[test]
fn an_access_points_own_address_moves() {
    let r = ap_report();
    let wifis = [wifi("Home", None, true, true), wifi("Things", Some("iot"), true, false)];
    let w = ap::Wishes { country: 203, wifis: &wifis, radios: &[], mesh: Some(ap::Mesh { ssid: "link", password: Some("battery staple"), connect: false }), group: GROUP, refuse: &[] };
    let guest = AP_NETS.iter().find(|n| n.name == "guest").unwrap().vlan;
    let there = format!("br0.{guest}");
    let own = |p: &switch::Plan| {
        let get = |k: &str| p.cfg.get(k).unwrap_or("-").to_string();
        // Its address is on br0 wherever it is: it reports from no other.
        assert_eq!([get("dhcpc.1.devname"), get("sshd.1.ifname"), get("connectivity.uplink_bridge")], ["br0", "br0", "br0"]);
        // A move changes something at its SSH server, and nothing else does.
        let cable = p.cfg.get("sshd.2.port").map_or("eth0".into(), |v| format!("eth0.{v}"));
        assert!(bridges(&p.cfg).iter().any(|b| b.starts_with("br0: ") && b.split(' ').any(|d| d == cable)));
        assert_ne!(p.cfg.get("sshd.2.status"), Some("enabled"));
        // Its Wi-Fi networks stay where they are.
        let b = bridges(&p.cfg);
        for (n, cable) in [(1, "eth0"), (2, "eth0.20"), (3, "eth0")] {
            let (br, dev) = (get(&format!("aaa.{n}.br.devname")), get(&format!("aaa.{n}.devname")));
            let ports = b.iter().find_map(|x| x.strip_prefix(&format!("{br}: "))).unwrap();
            assert!([dev.as_str(), cable].iter().all(|d| ports.split(' ').any(|p| p == *d)), "{n}: {b:?}");
        }
        let br0 = b.iter().find_map(|x| x.strip_prefix("br0: ")).unwrap().split(' ').find(|d| d.starts_with("eth0")).unwrap().to_string();
        (br0, get("dhcpc.2.devname"), p.network.clone(), p.waits_for.clone())
    };
    let plan = |site: ap::Site<'_>| ap::plan(&r, site, &w, LOGIN).unwrap();
    let to = ap::Site { management: Some("guest"), ..AP_SITE };
    let p = plan(to);
    assert_eq!(own(&p), ("eth0".into(), there.clone(), "lan".into(), Some(("guest".into(), guest))));
    assert_eq!((p.cfg.get("dhcpc.2.ip_only"), p.cfg.get("dhcpc.2.fallback")), (Some("enabled"), Some("0.0.0.0")));
    // By cable, and through the mesh link for the next one.
    assert!(bridges(&p.cfg).contains(&format!("{there}: eth0.{guest} vwireap3.{guest}")), "{:?}", bridges(&p.cfg));
    assert!(!in_tagged(&p.cfg));
    let p = plan(ap::Site { reached: true, ..to });
    assert_eq!(own(&p), (format!("eth0.{guest}"), "-".into(), "guest".into(), None));
    assert!(in_tagged(&p.cfg));
    assert!(bridges(&p.cfg).contains(&"br1: eth0 wifi0ap0 wifi1ap2 vwireap3".to_string()), "{:?}", bridges(&p.cfg));
    // One of its Wi-Fi networks there: in the same bridge.
    let same = plan(ap::Site { management: Some("iot"), reached: true, ..AP_SITE });
    assert!(own(&same).0 == "eth0.20" && same.cfg.get("aaa.2.br.devname") == Some("br0"));
    // It may name the VLAN's part of its cable from there.
    let named = Report { uplink: format!("eth0.{guest}"), ..r.clone() };
    assert_eq!(ap::plan(&named, ap::Site { here: "guest", tagged: true, ..to }, &w, LOGIN).as_ref(), Ok(&p));
    // There: it stays.
    let here = ap::Site { here: "guest", tagged: true, ..to };
    assert_eq!(plan(here), p);
    // Back the same way.
    let back = ap::Site { management: None, ..here };
    assert_eq!(own(&plan(back)), (format!("eth0.{guest}"), "br1".into(), "guest".into(), Some(("lan".into(), 0))));
    assert_eq!(plan(ap::Site { reached: true, ..back }).cfg, ap_cfg(&r, AP_SITE, &w, LOGIN).unwrap());
    // Its untagged network has a VLAN at the router: not known what tagged is there.
    let e = ap::plan(&r, ap::Site { here: "iot", ..to }, &w, LOGIN);
    assert_eq!(e, Err(ap::ApError::TaggedBase("guest".into())));
    assert_eq!(ap::plan(&r, ap::Site { management: Some("other"), ..AP_SITE }, &w, LOGIN), Err(ap::ApError::NotHere("other".into())));
}

#[test]
fn what_is_connected_to_a_port() {
    use unifi_proto::report::{Host, Neighbor};
    let (ap, other, pc): (Mac, Mac, Mac) = ([2, 0, 0, 0, 0, 0xa], [2, 0, 0, 0, 0, 0xb], [2, 0, 0, 0, 0, 0xc]);
    let known = BTreeSet::from([ap, other]);
    let mut r = switch_report(Some(1));
    let host = |mac, age_secs| Host { mac, age_secs, ..Default::default() };
    for p in &mut r.ports {
        p.up = true;
        p.hosts = vec![host(ap, 100), host(other, 0), host(pc, 0), host(r.mac, 0)];
    }
    let at = |r: &Report, n: usize| switch::connected(r, &r.ports[n - 1], &[1], &known);
    // Heard there: not the computer, and nothing on the way to the router,
    // where all the others are.
    assert_eq!((at(&r, 3), at(&r, 1)), (vec![ap, other], vec![]));
    // It says so itself: only that one, whoever it is.
    r.neighbors = [(3, other), (3, other), (3, [0; 6]), (3, r.mac), (1, pc)].map(|(port, mac)| Neighbor { port, mac }).into();
    assert_eq!((at(&r, 3), at(&r, 1), at(&r, 4)), (vec![other], vec![pc], vec![ap, other]));
    r.ports[2].up = false;
    assert!(at(&r, 3).is_empty());
    r.ports[3].hosts = vec![host(ap, 300)];
    assert!(at(&r, 4).is_empty(), "gone");
}

#[test]
fn the_clients_at_a_switchs_ports() {
    use unifi_proto::report::Host;
    let m = |n: u8| -> Mac { [2, 0, 0, 0, 0, n] };
    let host = |n, age_secs| Host { mac: m(n), age_secs, ..Default::default() };
    let switch = |n, ports: [Vec<Host>; 3]| {
        let mut r = Report { mac: m(n), ..switch_report(Some(1)) };
        for (p, hosts) in r.ports.iter_mut().zip(ports) {
            (p.up, p.hosts) = (true, hosts);
        }
        r
    };
    // 0xb is behind port 3 of 0xa. 0x20: at 0xa; 0x30: at 0xb; 0x40: a phone.
    let mut a = switch(0xa, [vec![host(0x99, 0)], vec![host(0x20, 5), host(0x21, 300), host(0xa, 0)], vec![host(0xb, 0), host(0x30, 9), host(0x40, 0), host(0x50, 2), host(0x51, 2)]]);
    let b = switch(0xb, [vec![host(0x99, 0), host(0x20, 5)], vec![host(0x30, 12)], vec![host(0x50, 290), host(0x51, 300)]]);
    let names = |of: &Report, all: &[&Report], up: &[u8]| {
        let place = |r| switch::Place { report: r, uplinks: up.to_vec() };
        let all: Vec<_> = all.iter().map(|r| switch::Place { report: r, uplinks: vec![1] }).collect();
        switch::clients(&place(of), &all, |h| [m(0xb), m(0x40)].contains(&h.mac)).into_iter().map(|(p, h)| (p, h.mac[5])).collect::<Vec<_>>()
    };
    // Not the way to the router, itself, or one long gone; 0x30 is at the
    // nearer switch, and so is 0x50, quiet for long; that one forgot 0x51.
    assert_eq!(names(&a, &[&a, &b], &[1]), [(2, 0x20), (3, 0x51)]);
    assert_eq!(names(&b, &[&a, &b], &[1]), [(2, 0x30), (3, 0x50)]);
    // Without the other's report (control).
    assert_eq!(names(&a, &[&a], &[1]), [(2, 0x20), (3, 0x30), (3, 0x50), (3, 0x51)]);
    assert!(names(&a, &[&a, &b], &[]).is_empty(), "which way the router is, it does not know");
    // Two VLANs: once, as heard last.
    a.ports[1].hosts = vec![Host { vlan: 20, ..host(0x20, 50) }, Host { vlan: 30, ..host(0x20, 4) }];
    let place = switch::Place { report: &a, uplinks: vec![1] };
    let at = switch::clients(&place, &[], |_| false);
    assert_eq!(at.iter().filter(|(p, _)| *p == 2).map(|(_, h)| h.vlan).collect::<Vec<_>>(), [30]);
    a.ports[1].up = false;
    assert!(names(&a, &[], &[1]).iter().all(|(p, _)| *p != 2), "its link is gone");
    // A device's own second address, not the one before it or of another maker.
    let same = |n: u8, of: u8| switch::same_device(&host(n, 0), m(of));
    assert!(same(0x20, 0x20) && same(0x21, 0x20) && !same(0x1f, 0x20) && !same(0x28, 0x20));
    assert!(!switch::same_device(&Host { mac: [2, 0, 1, 0, 0, 0], ..host(0, 0) }, [2, 0, 0, 0xff, 0xff, 0xff]));
    // By cable since a while, on the Wi-Fi before.
    assert!(switch::by_wifi(&host(1, 0), 5) && switch::by_wifi(&host(1, 200), 250) && !switch::by_wifi(&host(1, 0), 120));
}

/// Line by line as a UniFi controller had it on a UK Ultra without a cable.
#[test]
fn an_access_point_without_a_cable() {
    let mut r = Report { mac: [2, 0, 0, 0, 0, 0xab], model: "U7UKU".into(), version: "6.8.2.15592".into(), uplink: "vwiresta3".into(), ..ap_report() };
    let wifis = [wifi("Things", Some("iot"), true, false)];
    let radios = [ap::Radio { band: ap::Band::Ghz5, channel: Some(100), width: None, power: ap::Power::Auto }];
    let mesh = |connect| Some(ap::Mesh { ssid: "link", password: Some("battery staple"), connect });
    let mut w = ap::Wishes { country: 203, wifis: &wifis, radios: &radios, mesh: mesh(true), group: GROUP, refuse: &[] };
    let c = ap_cfg(&r, AP_SITE, &w, LOGIN).unwrap();
    assert_eq!(bridges(&c), ["br0: eth0 vwireap1 vwiresta2", "br0.20: wifi0ap0 eth0.20 vwireap1.20 vwiresta2.20"]);
    for l in ["wireless.3.devname=vwiresta2", "wireless.3.mode=managed", "wireless.3.usage=uplink", "wireless.3.wds=enabled", "wireless.3.vport=enabled", "wireless.3.vwire=disabled",
        "wireless.3.status=enabled", "wireless.3.parent=wifi1", "wireless.3.ssid=vport-0200000000AB", "aaa.3.ssid=vport-0200000000AB", "aaa.3.status=disabled", "aaa.3.br.devname=br0",
        "wireless.2.devname=vwireap1", "wireless.2.usage=downlink", "wireless.2.vport=disabled", "aaa.2.wpa.psk=battery staple", "mesh.essid=link", "mesh.psk=battery staple",
        "connectivity.status=enabled", "connectivity.uplink_wds=vwiresta2", "radio.2.devname=vwireap1", "radio.2.virtual.1.devname=vwiresta2", "radio.2.virtual.1.mode=managed",
        // It follows the other one.
        "radio.2.channel=auto", "radio.1.antenna=4", "radio.2.txpower=auto"] {
        let (k, v) = l.split_once('=').unwrap();
        assert_eq!(c.get(k), Some(v), "{k}");
    }
    assert!(!c.iter().any(|(k, _)| k.starts_with("aaa.3.wpa") || k == "aaa.3.eapol_version" || k == "aaa.3.pmf.cipher"));
    // Read back from it.
    let i = import_ap::import(&c.to_text(), &r, AP_SITE).unwrap();
    assert!(i.connect && i.mesh.is_some() && i.wifis.len() == 1 && i.notes.is_empty(), "{:?}", i.notes);
    // Its own address stays untagged.
    let moved = ap::Site { management: Some("iot"), ..AP_SITE };
    assert_eq!(ap_cfg(&r, moved, &w, LOGIN), Err(ap::ApError::MeshAddress));
    // Never cut off, and nothing for one that does not say what it hangs on.
    for m in [mesh(false), None] {
        w.mesh = m;
        assert_eq!(ap_cfg(&r, AP_SITE, &w, LOGIN), Err(ap::ApError::Wireless));
    }
    w.mesh = mesh(true);
    r.uplink = "eth0".into();
    assert!(ap_cfg(&r, AP_SITE, &w, LOGIN).is_ok(), "prepared while it has a cable");
    r.uplink.clear();
    assert_eq!(ap_cfg(&r, AP_SITE, &w, LOGIN), Err(ap::ApError::Uplink));
}

#[test]
fn which_access_points_are_known() {
    use switch::Support::Tested;
    for (model, version, want) in [("UAP6MP", "8.8.16.20189", Some(Tested)), ("UAP6MP", "6.7.1", None), ("U7UKU", "6.8.2.15592", Some(Tested)), ("U7UKU", "8.8.16", None), ("U7PG2", "8.8.16", None)] {
        assert_eq!(ap::support(model, version), want, "{model} {version}");
    }
}

#[test]
fn how_busy_it_is_stays_known() {
    let (mut c, mut dev) = adopted();
    let load = |c: &Control| c.devices().next().and_then(|d| d.report.as_ref()).map(|r| (r.load, r.memory));
    dev.wifi = r#","system-stats":{"cpu":"15.5","mem":"24.0"},"sys_stats":{"mem_total":1000}"#;
    dev.inform(&mut c, 1000);
    let was = load(&c);
    assert_eq!(was, Some((Some(unifi_proto::report::Load { cpu: Some(16), memory: Some(24) }), 1000)));
    // About an event: it does not name it.
    dev.wifi = "";
    dev.inform(&mut c, 1010);
    assert_eq!(load(&c), was);
}

/// Its key is public, so anyone can send reports with the address of a device
/// of ours: opened at a bounded rate like those of strangers.
#[test]
fn factory_reports_of_our_own_devices_are_opened_at_a_bounded_rate() {
    let (mut c, mut d) = (control(), Dev::new());
    d.inform(&mut c, 0);
    c.adopt(MAC, [7; 16], at(1)).unwrap();
    let opened = |c: &mut Control, secs| (0..100).filter(|_| c.inform(&Dev::new().report(), place(), [1; 16], at(secs)).body.is_some()).count();
    assert_eq!(opened(&mut c, 2), OTHERS_PER_SEC as usize);
    // Strangers have their own share, and so has the next second.
    let mut other = Dev::new();
    other.mac[5] = 99;
    other.inform(&mut c, 2);
    assert!(c.others(at(2)).any(|o| o.mac[5] == 99));
    assert_eq!(d.inform(&mut c, 3), "manage");
    // One that has its key is always heard.
    opened(&mut c, 4);
    assert_eq!(d.inform(&mut c, 4), "noop");
}

/// The factory key says "reset" only once the device itself is silent, so an
/// impostor cannot be adopted in the place of one that is there.
#[test]
fn one_that_reports_was_not_reset() {
    let (mut c, mut d) = adopted();
    let mut thief = Dev::new();
    for s in 1..30 {
        assert_eq!(d.inform(&mut c, s * 10), "noop");
        assert_eq!(thief.inform(&mut c, s * 10 + 9), "404");
        assert!(!c.device(MAC).unwrap().reset);
        assert_eq!(c.adopt(MAC, [8; 16], at(s * 10 + 9)), Err(ControlError::NotWaiting));
    }
    // Nor just after a restart of the router.
    let mut c = restart(&c);
    thief.inform(&mut c, 5);
    assert_eq!(c.adopt(MAC, [8; 16], at(5)), Err(ControlError::NotWaiting));
    assert_eq!(d.inform(&mut c, 6), "noop");
}

/// Adopted in its place meanwhile, but never reset: with its old key it is
/// still one that runs another controller's configuration.
#[test]
fn one_taken_over_stays_foreign_until_it_was_reset() {
    let theirs = Key::new([9; 16]);
    let real = || Dev { key: theirs, version: "f123456789abcdef".into(), ..Dev::new() };
    let taken = || {
        let mut c = control();
        real().inform(&mut c, 1);
        c.take(MAC, theirs, at(2)).unwrap();
        assert_eq!(real().inform(&mut c, 3), "noop");
        // Silent, and somebody with the public key.
        Dev::new().inform(&mut c, 90);
        c.adopt(MAC, [7; 16], at(91)).unwrap();
        c
    };
    let mut c = restart(&taken());
    assert_eq!(real().inform(&mut c, 95), "noop");
    let dev = c.device(MAC).unwrap();
    assert!(dev.foreign() && !dev.tagged());
    // It was reset: ours from the start.
    let (mut c, mut d) = (taken(), Dev::new());
    assert_eq!([95, 96].map(|s| d.inform(&mut c, s)), ["manage", "noop"]);
    assert!(!c.device(MAC).unwrap().foreign());
}

/// Announcements are free: they push out neither a device that reports here
/// nor a key that was entered.
#[test]
fn announcements_push_out_no_device_that_reports() {
    let mut c = control();
    let mut d = Dev { key: Key::new([9; 16]), ..Dev::new() };
    d.inform(&mut c, 0);
    c.take(MAC, d.key, at(1)).unwrap();
    let a = discovery::parse(&[2, 6, 0, 13, 1, 0, 6, 2, 0, 0, 0, 0, 8, 0x17, 0, 1, 1]).unwrap();
    for n in 0..100 {
        c.announced(discovery::Announcement { mac: [2, 0, 0, 0, 1, n], ..a.clone() }, place(), at(2));
    }
    assert_eq!(c.others(at(2)).count(), MAX_OTHERS);
    assert_eq!(d.inform(&mut c, 3), "noop");
    assert!(c.device(MAC).is_some_and(|d| d.adopted()));
}

/// A name or password that ends in a space cannot be used here: said, not cut.
#[test]
fn a_space_at_the_end_of_a_password_is_no_accident() {
    let r = ap_report();
    let wifis = [wifi("Home", None, true, false)];
    let c = ap_cfg(&r, AP_SITE, &ap::Wishes { country: 203, wifis: &wifis, radios: &[], mesh: None, group: GROUP, refuse: &[] }, LOGIN).unwrap();
    let psk = format!("wpa.psk={SECRET}");
    assert!(c.to_text().contains(&psk));
    for (text, notes) in [(c.to_text().replace(&psk, &format!("{psk} ")), 1), (c.to_text().replace("ssid=Home", "ssid=Home "), 1), (c.to_text().replace('\n', "\r\n"), 0)] {
        let i = import_ap::import(&text, &r, AP_SITE).unwrap();
        assert_eq!((i.wifis.len(), i.notes.len()), (1 - notes, notes), "{:?}", i.notes);
    }
}

/// Who was kept away when the router restarted is let in again: the first
/// time each access point reports, however many there are.
#[test]
fn a_restart_lets_in_whoever_was_kept_away() {
    let (mut c, mut d) = adopted();
    let phone = |n| [2, 0, 0, 0, 1, n];
    d.wifi = r#","vap_table":[{"usage":"user","sta_table":[{"mac":"02:00:00:00:01:01"}]}]"#;
    d.inform(&mut c, 10);
    c.keep_away(MAC, phone(1), at(10)).unwrap();
    // Known, to be saved, before the access point hears of it.
    assert_eq!(c.blocked(), [(MAC, phone(1))]);
    assert_eq!(d.inform(&mut c, 20), "block");
    let mut list = c.blocked();
    list.extend((2..=16).map(|n| (MAC, phone(n))));
    let list = away::decode(away::FORMAT, &away::encode(&list)).unwrap();
    let mut c = restart(&c);
    for (ap, client) in &list {
        c.let_in(*ap, *client, at(0));
    }
    // Still connected or not: each twice. Known until then, for another restart.
    for n in 0..32 {
        assert!(!c.blocked().is_empty());
        assert_eq!(d.inform(&mut c, 1 + n), "let in", "{n}");
    }
    assert!(c.blocked().is_empty());
    assert_eq!(d.inform(&mut c, 40), "noop");
}

#[test]
fn the_record_of_those_kept_away() {
    let list: Vec<(Mac, Mac)> = (0..away::MAX as u16).map(|n| ([2, 0, 0, 0, 0, n as u8], [2, 0, 0, 1, (n >> 8) as u8, n as u8])).collect();
    let data = away::encode(&list);
    assert!(data.len() <= (away::SLOT_SECTORS as usize - 1) * 512);
    assert_eq!(away::decode(away::FORMAT, &data), Some(list));
    assert_eq!(away::decode(away::FORMAT, &away::encode(&[])), Some(vec![]));
    assert_eq!(away::decode(away::FORMAT + 1, &data), None);
    for bad in [&data[..data.len() - 1], &data[..14], &data[..1], &[]] {
        assert_eq!(away::decode(away::FORMAT, bad), None);
    }
}

/// A switch that was sent its move and stays: sent it three times, then it
/// failed, though nothing says any more that the router is heard there.
#[test]
fn a_move_that_is_not_taken_fails() {
    let there: core::net::IpAddr = [192, 0, 3, 1].into();
    let plan = |r: &Report, reached| switch::plan(r, switch::Site { reached, ..site(r) }, switch::Stp::default(), Some("iot"), &[], LOGIN).unwrap();
    let (hears, deaf) = (hears(1, &[1, 20], 1), switch_report(Some(1)));
    // Nothing was sent yet: only where it hears the router.
    assert_eq!((plan(&hears, false).network, plan(&deaf, false).network), ("iot".into(), "lan".into()));
    let (mut c, mut d) = adopted();
    (d.refuses, d.version) = (true, "?".into());
    let to = plan(&deaf, true);
    assert_eq!(to, plan(&hears, false));
    d.inform(&mut c, 5);
    assert!(!c.moving(MAC, &to.cfg, there));
    c.configure(MAC, to.cfg.clone(), there).unwrap();
    assert!(!c.moving(MAC, &to.cfg, there), "not sent yet");
    let mut sent = 0;
    for t in 1..=30 {
        sent += usize::from(d.inform(&mut c, t * 10) == "configure_there");
        assert!(c.moving(MAC, &to.cfg, there) && !c.moving(MAC, &cfg("a=1\n"), there));
        // As the router does with each report.
        c.configure(MAC, to.cfg.clone(), there).unwrap();
    }
    assert_eq!((sent, c.device(MAC).unwrap().delivery()), (3, Some(Delivery::Failed)));
    // Tried again on request: only once it is reached again.
    c.retry(MAC).unwrap();
    assert!(!c.moving(MAC, &to.cfg, there));
}
