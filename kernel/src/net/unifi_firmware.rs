//! Is there newer firmware for the UniFi devices (docs/unifi-devices.md
//! §34)? Once a day per model, from Ubiquiti's public list
//! (`unifi_proto::firmware`), by `https.rs`. Only a notice: nothing is
//! downloaded or installed. Ubiquiti learns the router's address and the
//! model codes; `unifi.firmware_check = false` turns it off.

use crate::net::https::{End, Get, Https, Tls, jitter, later};
use crate::net::svc::HostIf;
use crate::{config, println, timer};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use core::time::Duration;
use proto_http::client::Event;
use proto_http::json_str;
use unifi_proto::firmware::{self, Release};

/// The "client" its name lookups come from (`wg::SELF_CLIENT` is :3).
pub const SELF_CLIENT: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4);

const EVERY: Duration = Duration::from_secs(24 * 3600);
/// After a failure; then [`EVERY`].
const RETRIES: [Duration; 3] = [Duration::from_secs(15 * 60), Duration::from_secs(3600), Duration::from_secs(4 * 3600)];
const STEP_BUDGET: Duration = Duration::from_micros(500);
const MAX_MODELS: usize = 32;

struct Model {
    /// The newest release; `None`: not known, or the list has none.
    release: Option<Release>,
    next_at: timer::Instant,
    checked: Option<timer::Instant>,
    failures: usize,
    error: Option<String>,
}

pub struct Firmware {
    on: bool,
    /// Made with the first check, and again after a change of the config.
    tls: Option<Tls>,
    https: Https,
    models: BTreeMap<String, Model>,
    /// The model asked about, and the answer so far.
    fetch: Option<(String, Vec<u8>)>,
}

/// Where the list is; `unifi_firmware=` is the lab's.
fn server() -> &'static str {
    config::arg_of("unifi_firmware").unwrap_or(firmware::SERVER)
}

impl Firmware {
    pub fn new() -> Firmware {
        Firmware { on: false, tls: None, https: Https::new(), models: BTreeMap::new(), fetch: None }
    }

    /// The config changed (`on`: check): the trusted certificates may be others.
    pub fn reconfigure(&mut self, on: bool, wan: &mut HostIf) {
        self.stop(wan);
        (self.on, self.tls) = (on, None);
        if !on {
            self.models.clear();
        }
    }

    /// Give up a running check; it starts again.
    fn stop(&mut self, wan: &mut HostIf) {
        self.https.cancel(wan);
        self.fetch = None;
    }

    /// The models of the devices now.
    pub fn models(&mut self, now: BTreeSet<&str>) {
        if !self.on {
            return;
        }
        self.models.retain(|m, _| now.contains(m.as_str()));
        for m in now {
            if self.models.len() < MAX_MODELS && !self.models.contains_key(m) && firmware::url("", m).is_some() {
                self.models.insert(m.into(), Model { release: None, next_at: timer::Instant::now(), checked: None, failures: 0, error: None });
            }
        }
    }

    /// `may_start`: the WAN is up and no other download runs.
    pub fn step(&mut self, wan: &mut HostIf, may_start: bool) {
        let now = timer::Instant::now();
        if may_start && self.fetch.is_none() && let Some((m, _)) = self.models.iter().filter(|(_, m)| m.next_at <= now).min_by_key(|(_, m)| m.next_at) {
            let get = Get { url: firmware::url(server(), m).unwrap_or_default(), etag: None, last_modified: None, have_copy: false, max_body: firmware::MAX_LIST };
            self.fetch = Some((m.clone(), Vec::new()));
            let tls = self.tls.get_or_insert_with(|| crate::net::dot::tls_config(config::dns().tls_ca.as_deref()));
            self.https.get(get, tls, wan);
        }
        // Also without a fetch: closed connections are cleared away there.
        let mut body = self.fetch.as_mut().map(|f| &mut f.1);
        let none = Err(String::new());
        let end = self.https.step(self.tls.as_ref().unwrap_or(&none), wan, later(now, STEP_BUDGET), |e| {
            match (e, body.as_mut()) {
                // A redirect before it may have had a body too.
                (Event::Head(_), Some(body)) => body.clear(),
                (Event::Body(b), Some(body)) => body.extend_from_slice(b),
                _ => {}
            }
            Ok(())
        });
        if let Some(end) = end {
            self.end(end);
        }
    }

    fn end(&mut self, end: End) {
        let Some((model, body)) = self.fetch.take() else { return };
        let Some(m) = self.models.get_mut(&model) else { return };
        let r = match end {
            End::Content { .. } => firmware::newest(&body, &model).map_err(|e| format!("the answer is of no use: {e}")),
            End::NotModified => Err("not modified".into()),
            End::Failed(why) => Err(why),
        };
        let now = timer::Instant::now();
        match r {
            Ok(release) => {
                if release != m.release && let Some(r) = &release {
                    println!("  unifi firmware  : {model}: the newest release is {}", r.version);
                }
                *m = Model { release, next_at: later(now, jitter(EVERY)), checked: Some(now), failures: 0, error: None };
            }
            Err(why) => {
                let wait = RETRIES.get(m.failures).copied().unwrap_or(EVERY);
                println!("  unifi firmware  : {model}: {why}; next try in {} min", wait.as_secs() / 60);
                m.failures += 1;
                m.error = Some(why);
                m.next_at = later(now, jitter(wait));
            }
        }
    }

    /// The WAN's address is gone, and the connection with it.
    pub fn wan_changed(&mut self, wan: &mut HostIf) {
        self.stop(wan);
    }

    pub fn lookups(&mut self) -> Vec<Vec<u8>> {
        self.https.lookups()
    }

    pub fn dns_answer(&mut self, data: &[u8], wan: &mut HostIf) {
        if let Some(tls) = &self.tls {
            self.https.dns_answer(data, tls, wan);
        }
    }

    pub fn busy(&self) -> bool {
        self.https.busy()
    }

    /// `may_start` as in [`Self::step`].
    pub fn next_deadline(&self, may_start: bool) -> Option<timer::Instant> {
        let due = if may_start && self.fetch.is_none() { self.models.values().map(|m| m.next_at).min() } else { None };
        due.into_iter().chain(self.https.next_deadline()).min()
    }

    /// The newest release of a model.
    pub fn release(&self, model: &str) -> Option<&Release> {
        self.models.get(model)?.release.as_ref()
    }

    /// `null`: off. `checked_s`: since the oldest answer of a model; `null`:
    /// one was never answered.
    pub fn json(&self) -> String {
        if !self.on {
            return "null".into();
        }
        let now = timer::Instant::now();
        let all: Option<Vec<timer::Instant>> = self.models.values().map(|m| m.checked).collect();
        let checked = all.and_then(|a| a.into_iter().min()).map(|t| now.saturating_duration_since(t).as_secs());
        let error = self.models.values().find_map(|m| m.error.as_deref());
        format!("{{\"checked_s\":{},\"error\":{}}}", checked.map_or("null".into(), |s| format!("{s}")), error.map_or("null".into(), json_str))
    }
}
