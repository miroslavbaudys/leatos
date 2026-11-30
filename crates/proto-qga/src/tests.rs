use super::*;
use alloc::vec;

struct Fake;

impl Guest for Fake {
    fn host_name(&self) -> String {
        "router".into()
    }
    fn version(&self) -> (String, String) {
        ("0.1.0".into(), "abc1234".into())
    }
    fn machine(&self) -> &'static str {
        "x86_64"
    }
    fn time_ns(&self) -> Option<i64> {
        Some(1_764_500_000_000_000_000)
    }
    fn interfaces(&self) -> Vec<Interface> {
        vec![Interface {
            name: "wan0".into(),
            mac: [0x52, 0x54, 0, 0, 0, 1],
            addrs: vec![
                IpAddr { v6: false, addr: "10.0.2.15".into(), prefix: 24 },
                IpAddr { v6: true, addr: "fe80::5054:ff:fe00:1".into(), prefix: 64 },
            ],
            stats: Some((100, 2, 200, 3)),
        }]
    }
}

/// Feed `input`; the responses as JSON values (0xFF bytes dropped), and
/// whether a 0xFF was seen.
fn run(a: &mut Agent, input: &[u8]) -> (Vec<Value>, Option<Event>, bool) {
    let mut out = Vec::new();
    let ev = a.feed(input, &Fake, &mut out);
    let delimited = out.contains(&0xff);
    let text: Vec<u8> = out.into_iter().filter(|&b| b != 0xff).collect();
    let vals = text
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_slice(l).expect("each response line is JSON"))
        .collect();
    (vals, ev, delimited)
}

fn one(input: &str) -> Value {
    let (v, ev, _) = run(&mut Agent::new(), input.as_bytes());
    assert_eq!(ev, None);
    assert_eq!(v.len(), 1, "{v:?}");
    v.into_iter().next().unwrap()
}

#[test]
fn ping_and_id() {
    assert_eq!(one(r#"{"execute":"guest-ping"}"#), json!({"return": {}}));
    assert_eq!(one(r#"{"execute":"guest-ping","id":"x1"}"#), json!({"return": {}, "id": "x1"}));
}

#[test]
fn sync_delimited_starts_with_ff() {
    let mut a = Agent::new();
    let (v, _, delim) = run(&mut a, b"\xff{\"execute\":\"guest-sync-delimited\",\"arguments\":{\"id\":12345}}");
    assert!(delim);
    assert_eq!(v, vec![json!({"return": 12345})]);
    let (v, _, delim) = run(&mut a, br#"{"execute":"guest-sync","arguments":{"id":7}}"#);
    assert!(!delim);
    assert_eq!(v, vec![json!({"return": 7})]);
    // No id: an error, not a guess.
    assert!(one(r#"{"execute":"guest-sync"}"#)["error"].is_object());
}

#[test]
fn ff_drops_a_partial_request() {
    let mut a = Agent::new();
    let (v, _, _) = run(&mut a, br#"{"execute":"guest-shut"#);
    assert!(v.is_empty());
    let (v, ev, _) = run(&mut a, b"\xff{\"execute\":\"guest-ping\"}");
    assert_eq!(ev, None);
    assert_eq!(v, vec![json!({"return": {}})]);
}

#[test]
fn split_and_back_to_back() {
    let mut a = Agent::new();
    let req = br#" {"execute":"guest-ping"}
{"execute":"guest-get-host-name"}{"execute":"guest-get-timezone"}"#;
    let mut all = Vec::new();
    for b in req {
        all.extend(run(&mut a, &[*b]).0);
    }
    assert_eq!(
        all,
        vec![
            json!({"return": {}}),
            json!({"return": {"host-name": "router"}}),
            json!({"return": {"zone": "UTC", "offset": 0}}),
        ]
    );
    assert_eq!(a.requests(), 3);
}

#[test]
fn braces_inside_strings() {
    let v = one(r#"{"execute":"guest-ping","id":"a}{\"]["}"#);
    assert_eq!(v, json!({"return": {}, "id": "a}{\"]["}));
}

#[test]
fn interfaces() {
    let v = one(r#"{"execute":"guest-network-get-interfaces"}"#);
    let i = &v["return"][0];
    assert_eq!(i["name"], "wan0");
    assert_eq!(i["hardware-address"], "52:54:00:00:00:01");
    assert_eq!(i["ip-addresses"][0], json!({"ip-address-type": "ipv4", "ip-address": "10.0.2.15", "prefix": 24}));
    assert_eq!(i["ip-addresses"][1]["ip-address-type"], "ipv6");
    assert_eq!(i["statistics"]["tx-packets"], 3);
}

#[test]
fn info_osinfo_time() {
    let v = one(r#"{"execute":"guest-info"}"#);
    assert_eq!(v["return"]["version"], "0.1.0");
    let names: Vec<&str> =
        v["return"]["supported_commands"].as_array().unwrap().iter().map(|c| c["name"].as_str().unwrap()).collect();
    assert_eq!(names, SUPPORTED);
    let v = one(r#"{"execute":"guest-get-osinfo"}"#);
    assert_eq!(v["return"]["id"], "leatos");
    assert_eq!(v["return"]["machine"], "x86_64");
    assert_eq!(one(r#"{"execute":"guest-get-time"}"#), json!({"return": 1_764_500_000_000_000_000i64}));
}

#[test]
fn fsfreeze() {
    assert_eq!(one(r#"{"execute":"guest-fsfreeze-status"}"#), json!({"return": "thawed"}));
    assert_eq!(one(r#"{"execute":"guest-fsfreeze-freeze"}"#), json!({"return": 0}));
    assert_eq!(one(r#"{"execute":"guest-fsfreeze-thaw"}"#), json!({"return": 0}));
}

#[test]
fn shutdown_has_no_answer() {
    for (req, ev) in [
        (r#"{"execute":"guest-shutdown"}"#, Event::PowerOff),
        (r#"{"execute":"guest-shutdown","arguments":{"mode":"halt"}}"#, Event::PowerOff),
        (r#"{"execute":"guest-shutdown","arguments":{"mode":"reboot"}}"#, Event::Reboot),
    ] {
        let (v, e, _) = run(&mut Agent::new(), req.as_bytes());
        assert!(v.is_empty(), "{v:?}");
        assert_eq!(e, Some(ev));
    }
    let (v, e, _) = run(&mut Agent::new(), br#"{"execute":"guest-shutdown","arguments":{"mode":"bogus"}}"#);
    assert_eq!(e, None);
    assert!(v[0]["error"].is_object());
}

#[test]
fn refused() {
    for c in ["guest-exec", "guest-exec-status", "guest-file-open", "guest-set-user-password", "guest-ssh-add-authorized-keys", "guest-set-time"] {
        let v = one(&format!(r#"{{"execute":"{c}","arguments":{{"path":"/bin/sh"}}}}"#));
        assert_eq!(v["error"]["class"], "GenericError", "{c}");
        assert!(v["error"]["desc"].as_str().unwrap().contains("disabled"), "{c}");
    }
    assert_eq!(one(r#"{"execute":"guest-get-users"}"#)["error"]["class"], "CommandNotFound");
}

#[test]
fn malformed() {
    assert_eq!(one(r#"{"execute":}"#)["error"]["desc"], "JSON parse error");
    assert!(one(r#"{"exec":"guest-ping"}"#)["error"].is_object());
    // Junk between requests is ignored.
    let (v, _, _) = run(&mut Agent::new(), b"garbage\r\n{\"execute\":\"guest-ping\"}");
    assert_eq!(v, vec![json!({"return": {}})]);
}

#[test]
fn overlong_request_is_skipped() {
    let mut a = Agent::new();
    let mut req = Vec::from(&br#"{"execute":"guest-ping","pad":""#[..]);
    req.extend(core::iter::repeat_n(b'x', MAX_REQUEST * 2));
    req.extend(br#""}{"execute":"guest-ping"}"#);
    let (v, _, _) = run(&mut a, &req);
    assert_eq!(v, vec![json!({"error": {"class": "GenericError", "desc": "request too long"}}), json!({"return": {}})]);
}
