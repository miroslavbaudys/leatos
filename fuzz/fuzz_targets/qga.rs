//! The guest agent (`crates/proto-qga`): any bytes from the host, split
//! into reads at fuzzer-chosen points. Checks: every response line (0xFF
//! delimiters dropped) is a JSON object with `return` or `error`; output
//! stays bounded per request; a shutdown event only from input naming
//! `guest-shutdown`; a disabled command (`guest-exec`, `guest-file-*`, ...)
//! never gets a `return`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use proto_qga::{Agent, Guest, Interface, IpAddr};

struct G;

impl Guest for G {
    fn host_name(&self) -> String {
        "router".into()
    }
    fn version(&self) -> (String, String) {
        ("0.1.0".into(), "fuzz".into())
    }
    fn machine(&self) -> &'static str {
        "x86_64"
    }
    fn time_ns(&self) -> Option<i64> {
        None
    }
    fn interfaces(&self) -> Vec<Interface> {
        vec![Interface {
            name: "wan0".into(),
            mac: [2, 0, 0, 0, 0, 1],
            addrs: vec![IpAddr { v6: false, addr: "192.0.2.1".into(), prefix: 24 }],
            stats: None,
        }]
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&split, data)) = data.split_first() else { return };
    let mut a = Agent::new();
    let mut out = Vec::new();
    let mut event = None;
    let step = usize::from(split).max(1);
    for chunk in data.chunks(step) {
        let before = a.requests();
        let n = out.len();
        if let Some(e) = a.feed(chunk, &G, &mut out) {
            event.get_or_insert(e);
        }
        // Each request answers with at most one line: the fixed part plus
        // what it echoes (its `id`, a bad mode), which fits in the request.
        let reqs = (a.requests() - before) as usize;
        let bound = reqs * (proto_qga::MAX_REQUEST + 2048);
        assert!(out.len() - n <= bound, "{} bytes for {reqs} requests", out.len() - n);
    }
    if event.is_some() {
        assert!(data.windows(14).any(|w| w == b"guest-shutdown"), "shutdown without asking");
    }
    let text: Vec<u8> = out.into_iter().filter(|&b| b != 0xff).collect();
    for line in text.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        let v: serde_json::Value = serde_json::from_slice(line).expect("a response line is JSON");
        let o = v.as_object().expect("a response is an object");
        assert!(o.contains_key("return") ^ o.contains_key("error"), "{v}");
    }
    // A disabled command alone never succeeds.
    for c in ["guest-exec", "guest-file-open", "guest-set-user-password"] {
        let mut a = Agent::new();
        let mut out = Vec::new();
        let req = format!(r#"{{"execute":"{c}","arguments":{}}}"#, String::from_utf8_lossy(&data[..data.len().min(64)]).replace('"', ""));
        a.feed(req.as_bytes(), &G, &mut out);
        assert!(!out.windows(8).any(|w| w == b"\"return\""), "{c} answered");
    }
});
