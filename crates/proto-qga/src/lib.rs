//! The QEMU guest agent protocol (qemu-ga), the subset Proxmox VE uses
//! (docs/proxmox.md step 4): the host writes JSON requests
//! (`{"execute": "guest-ping", "arguments": {..}, "id": ..}`) to a serial
//! channel and reads one JSON response per line (`{"return": ..}` or
//! `{"error": {"class": .., "desc": ..}}`).
//!
//! Framing as qemu-ga: requests are JSON objects back to back (whitespace
//! between them ignored); a 0xFF byte from the host drops a partial
//! request (the host sends one before `guest-sync-delimited`, whose answer
//! then starts with 0xFF so the host can find it in a stream with stale
//! output). An object longer than [`MAX_REQUEST`] bytes is answered with a
//! parse error and skipped.
//!
//! Commands: `guest-sync-delimited`, `guest-sync`, `guest-ping`,
//! `guest-info`, `guest-get-osinfo`, `guest-get-host-name`,
//! `guest-get-time`, `guest-get-timezone`, `guest-network-get-interfaces`
//! (the IP addresses in Proxmox's summary), `guest-shutdown` ([`Event`]; no
//! answer, as qemu-ga), and `guest-fsfreeze-status` / `-freeze` / `-thaw`
//! (Proxmox calls them around every backup: "thawed", 0 filesystems
//! frozen; the router has no filesystem, its store is power-cut safe).
//! Always refused ("disabled"): `guest-exec*`, `guest-file-*`,
//! `guest-set-user-password`, `guest-ssh-*`. `guest-set-time` is refused
//! too (the clock comes from SNTP). Anything else: `CommandNotFound`.
//!
//! Sans-IO: [`Agent::feed`] takes the received bytes and the router's
//! state ([`Guest`]), appends the responses to an output buffer and
//! returns an [`Event`] for a shutdown request.
//!
//! `#![no_std]` + `alloc`, no unsafe.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(test)]
mod tests;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use alloc::{format, vec};
use serde_json::{Map, Value, json};

/// Longest request kept (qemu-ga's own limit is larger, but nothing the
/// host sends Proxmox's way comes near this).
pub const MAX_REQUEST: usize = 4096;

/// Commands answered, for `guest-info`.
pub const SUPPORTED: &[&str] = &[
    "guest-sync-delimited",
    "guest-sync",
    "guest-ping",
    "guest-info",
    "guest-get-osinfo",
    "guest-get-host-name",
    "guest-get-time",
    "guest-get-timezone",
    "guest-network-get-interfaces",
    "guest-shutdown",
    "guest-fsfreeze-status",
    "guest-fsfreeze-freeze",
    "guest-fsfreeze-thaw",
];

/// Refused even if asked nicely: they would run code, read or write files
/// or change credentials on the router.
const DISABLED_PREFIXES: &[&str] = &["guest-exec", "guest-file-", "guest-ssh-"];
const DISABLED: &[&str] = &["guest-set-user-password", "guest-set-time"];

/// What the host asked for that the router itself must do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// `guest-shutdown` mode `powerdown` (the default) or `halt`.
    PowerOff,
    /// `guest-shutdown` mode `reboot`.
    Reboot,
}

/// An IP address of an interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpAddr {
    /// `ipv4` or `ipv6`.
    pub v6: bool,
    /// Text form, e.g. `192.168.1.1`, `fd00::1`.
    pub addr: String,
    pub prefix: u8,
}

/// One interface for `guest-network-get-interfaces`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    pub mac: [u8; 6],
    pub addrs: Vec<IpAddr>,
    /// (rx bytes, rx packets, tx bytes, tx packets).
    pub stats: Option<(u64, u64, u64, u64)>,
}

/// The router's side, asked while a request is answered.
pub trait Guest {
    fn host_name(&self) -> String;
    /// The OS version (e.g. `0.1.0`) and build (git hash / date).
    fn version(&self) -> (String, String);
    /// `x86_64` / `aarch64`.
    fn machine(&self) -> &'static str;
    /// Unix time in ns, if the clock is set.
    fn time_ns(&self) -> Option<i64>;
    fn interfaces(&self) -> Vec<Interface>;
}

/// Parser state between [`Agent::feed`] calls.
#[derive(Default)]
pub struct Agent {
    buf: Vec<u8>,
    depth: u32,
    in_string: bool,
    escaped: bool,
    /// Skipping the rest of an overlong object.
    skipping: bool,
    requests: u64,
}

impl Agent {
    pub fn new() -> Self {
        Self::default()
    }

    /// Requests answered (or refused) so far.
    pub fn requests(&self) -> u64 {
        self.requests
    }

    fn reset(&mut self) {
        self.buf.clear();
        self.depth = 0;
        self.in_string = false;
        self.escaped = false;
        self.skipping = false;
    }

    /// Take received bytes; responses are appended to `out`. The first
    /// shutdown request seen is returned (its answer is no answer).
    pub fn feed(&mut self, data: &[u8], guest: &dyn Guest, out: &mut Vec<u8>) -> Option<Event> {
        let mut event = None;
        for &b in data {
            if b == 0xff {
                self.reset();
                continue;
            }
            if self.depth == 0 {
                if b == b'{' {
                    self.depth = 1;
                    self.buf.push(b);
                } else if !b.is_ascii_whitespace() {
                    // Stray bytes between requests: qemu-ga answers a lexer
                    // error once the junk ends; ignoring them is enough.
                }
                continue;
            }
            if !self.skipping {
                if self.buf.len() >= MAX_REQUEST {
                    self.skipping = true;
                    self.buf.clear();
                } else {
                    self.buf.push(b);
                }
            }
            if self.in_string {
                if self.escaped {
                    self.escaped = false;
                } else if b == b'\\' {
                    self.escaped = true;
                } else if b == b'"' {
                    self.in_string = false;
                }
                continue;
            }
            match b {
                b'"' => self.in_string = true,
                b'{' | b'[' => self.depth = self.depth.saturating_add(1),
                b'}' | b']' => {
                    self.depth -= 1;
                    if self.depth == 0 {
                        let skipped = self.skipping;
                        let req = core::mem::take(&mut self.buf);
                        self.reset();
                        self.requests += 1;
                        if skipped {
                            push_error(out, None, "GenericError", "request too long");
                        } else if let Some(e) = self.handle(&req, guest, out) {
                            event.get_or_insert(e);
                        }
                    }
                }
                _ => {}
            }
        }
        event
    }

    fn handle(&mut self, req: &[u8], guest: &dyn Guest, out: &mut Vec<u8>) -> Option<Event> {
        let Ok(Value::Object(req)) = serde_json::from_slice::<Value>(req) else {
            push_error(out, None, "GenericError", "JSON parse error");
            return None;
        };
        let id = req.get("id").cloned();
        let Some(cmd) = req.get("execute").and_then(Value::as_str) else {
            push_error(out, id, "GenericError", "Expected 'execute' in a request");
            return None;
        };
        let args = req.get("arguments").and_then(Value::as_object);
        let arg_int = |k: &str| args.and_then(|a| a.get(k)).and_then(Value::as_i64);
        let ret = match cmd {
            "guest-sync-delimited" | "guest-sync" => {
                let Some(n) = arg_int("id") else {
                    push_error(out, id, "GenericError", "Parameter 'id' is missing");
                    return None;
                };
                if cmd == "guest-sync-delimited" {
                    out.push(0xff);
                }
                json!(n)
            }
            "guest-ping" => json!({}),
            "guest-info" => {
                let list: Vec<Value> = SUPPORTED
                    .iter()
                    .map(|c| json!({"name": c, "enabled": true, "success-response": *c != "guest-shutdown"}))
                    .collect();
                json!({"version": guest.version().0, "supported_commands": list})
            }
            "guest-get-osinfo" => {
                let (version, build) = guest.version();
                json!({
                    "id": "leatos",
                    "name": "leatos",
                    "pretty-name": format!("leatos {version}"),
                    "version": version,
                    "version-id": version,
                    "kernel-release": version,
                    "kernel-version": build,
                    "machine": guest.machine(),
                })
            }
            "guest-get-host-name" => json!({"host-name": guest.host_name()}),
            "guest-get-time" => match guest.time_ns() {
                Some(t) => json!(t),
                None => {
                    push_error(out, id, "GenericError", "the clock is not set yet (SNTP)");
                    return None;
                }
            },
            "guest-get-timezone" => json!({"zone": "UTC", "offset": 0}),
            "guest-network-get-interfaces" => {
                Value::Array(guest.interfaces().iter().map(interface_json).collect())
            }
            "guest-shutdown" => {
                let mode = args.and_then(|a| a.get("mode")).and_then(Value::as_str);
                return match mode.unwrap_or("powerdown") {
                    "powerdown" | "halt" => Some(Event::PowerOff),
                    "reboot" => Some(Event::Reboot),
                    other => {
                        push_error(out, id, "GenericError", &format!("invalid mode '{other}'"));
                        None
                    }
                };
            }
            "guest-fsfreeze-status" => json!("thawed"),
            "guest-fsfreeze-freeze" | "guest-fsfreeze-thaw" => json!(0),
            c if DISABLED.contains(&c) || DISABLED_PREFIXES.iter().any(|p| c.starts_with(p)) => {
                push_error(
                    out,
                    id,
                    "GenericError",
                    &format!("The command {c} has been disabled for this instance"),
                );
                return None;
            }
            c => {
                push_error(out, id, "CommandNotFound", &format!("The command {c} has not been found"));
                return None;
            }
        };
        push(out, id, "return", ret);
        None
    }
}

fn interface_json(i: &Interface) -> Value {
    let mac = i.mac.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":");
    let addrs: Vec<Value> = i
        .addrs
        .iter()
        .map(|a| {
            json!({
                "ip-address-type": if a.v6 { "ipv6" } else { "ipv4" },
                "ip-address": a.addr,
                "prefix": a.prefix,
            })
        })
        .collect();
    let mut o = Map::new();
    o.insert("name".to_string(), json!(i.name));
    o.insert("hardware-address".to_string(), json!(mac));
    o.insert("ip-addresses".to_string(), Value::Array(addrs));
    if let Some((rb, rp, tb, tp)) = i.stats {
        o.insert(
            "statistics".to_string(),
            json!({
                "rx-bytes": rb, "rx-packets": rp, "rx-errs": 0, "rx-dropped": 0,
                "tx-bytes": tb, "tx-packets": tp, "tx-errs": 0, "tx-dropped": 0,
            }),
        );
    }
    Value::Object(o)
}

fn push(out: &mut Vec<u8>, id: Option<Value>, key: &str, v: Value) {
    let mut o = Map::new();
    o.insert(key.to_string(), v);
    if let Some(id) = id {
        o.insert("id".to_string(), id);
    }
    // `to_vec` of a `Value` cannot fail.
    out.extend(serde_json::to_vec(&Value::Object(o)).unwrap_or_else(|_| vec![b'{', b'}']));
    out.push(b'\n');
}

fn push_error(out: &mut Vec<u8>, id: Option<Value>, class: &str, desc: &str) {
    push(out, id, "error", json!({"class": class, "desc": desc}));
}
