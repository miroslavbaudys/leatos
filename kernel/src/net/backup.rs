//! The full backup (docs/backup.md): what `GET /api/backup` sends and what
//! `POST /api/restore` would do. The file's format is `crates/backup`; the
//! store writes are in `net::svc` ([`super::mgmt::StoreOp::Restore`]).

use crate::config::{self, schema};
use crate::net::mgmt::issues_json;
use crate::net::services::LanServices;
use crate::net::stack;
use crate::wallclock;
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use backup::Backup;
use proto_http::json_str;

const ARCH: &str = if cfg!(target_arch = "x86_64") { "x86_64" } else { "aarch64" };

/// This router's backup: the stored config (boot arguments belong to the
/// machine, not to it), the bound leases and the last IPv6 prefix.
pub fn export(services: &LanServices) -> String {
    let mut config = (*config::base()).clone();
    // Derived from the WAN's MAC otherwise: the clients' unique local
    // addresses (and whatever names them) would change on another board.
    if config.ipv6.enabled && config.ipv6.ula_prefix.is_none() {
        config.ipv6.ula_prefix = Some(schema::Cidr6::new(config::ula_prefix(), 48));
    }
    Backup {
        build: String::from(env!("LEATOS_BUILD")),
        arch: String::from(ARCH),
        created: wallclock::now().map(|t| format!("{t}")),
        wan_prefix: crate::net::wan6::last(),
        leases: services.lease_snapshot(),
        unifi: services.unifi_saved(),
        config,
    }
    .to_toml()
}

/// A checked backup and what restoring it here means.
pub struct Plan {
    pub backup: Box<Backup>,
    /// It changes how this router is reached: a reboot into it is a trial.
    pub trial: bool,
    notes: Vec<String>,
}

/// Check an uploaded backup. `Err`: the message and the config's issues
/// (JSON objects).
pub fn plan(body: &[u8]) -> Result<Plan, (String, String)> {
    let text = core::str::from_utf8(body).map_err(|_| (String::from("not UTF-8"), String::new()))?;
    let config_error = |e: &schema::Error| (format!("{e}"), issues_json(e));
    let mut b = Backup::parse(text).map_err(|e| match &e {
        backup::Error::Config(c) => config_error(c),
        _ => (format!("{e}"), String::new()),
    })?;
    config::supported(&b.config).map_err(|e| config_error(&e))?;
    b.config.to_stored().map_err(|e| config_error(&e))?;
    let base = config::base();
    let mut notes = Vec::new();

    let fits = b.fitting();
    if fits < b.lease_count() {
        notes.push(format!(
            "{} of the {} leases do not fit the backup's networks and reservations: left out at the next boot",
            b.lease_count() - fits,
            b.lease_count()
        ));
    }
    // This machine's hardware against the config's.
    let present = config::ports_present();
    for n in &b.config.networks {
        if let Some(p) = n.ports.iter().find(|p| config::port_index(p).is_none_or(|i| i >= present)) {
            notes.push(format!("network {}: this machine has no port {p}, the network will be off", n.name));
        }
    }
    let macs = stack::datapath().map(|d| stack::port_macs(&d.shared().ports)).unwrap_or_default();
    for (port, mac) in b.config.port_pins() {
        if !macs.contains(&mac.0) {
            notes.push(format!(
                "port {} is pinned to the MAC {mac}, which no network card here has: it goes to the next card in order",
                config::PORT_NAMES[port]
            ));
        }
    }
    if let Some(w) = &b.config.wireguard {
        // Never a fresh key here: every peer would silently stop working.
        if w.private_key.as_deref().unwrap_or("").is_empty() {
            return Err((
                String::from("the backup's [config.wireguard] has no private_key: not a full backup, or it was edited"),
                String::new(),
            ));
        }
    }
    // Secrets come from the backup alone, but a router nobody can log in to
    // is no use: without a password of its own it keeps this one's.
    if b.config.mgmt.password_hash.is_none() && b.config.mgmt.password.is_none() {
        b.config.mgmt.password_hash = base.mgmt.password_hash.clone();
        notes.push(String::from("the backup has no web password: this router's stays"));
    } else {
        crate::entropy::with(|p| b.config.hash_new_password(&schema::Config::default(), p));
        notes.push(String::from("the web password becomes the backup's"));
    }
    if config::arg_of("mgmt_pass").is_some() {
        notes.push(String::from("the web password here comes from the boot argument mgmt_pass=, which wins"));
    }
    let mut over: Vec<&str> = config::overrides().into_iter().map(|(_, a)| a).collect();
    over.dedup(); // one argument may set several fields
    if !over.is_empty() {
        notes.push(format!("boot arguments here still override the config: {}", config::Redacted(&over.join(" "))));
    }
    if !b.unifi.is_empty() {
        notes.push(format!("{} adopted UniFi devices come with it", b.unifi.len()));
    }
    let trial = b.config.needs_trial(&base);
    Ok(Plan { backup: Box::new(b), trial, notes })
}

impl Plan {
    /// `POST /api/restore/check`.
    pub fn json(&self) -> String {
        let b = &self.backup;
        let text = |s: &str| json_str(s);
        let nets: Vec<String> = b
            .config
            .networks
            .iter()
            .map(|n| format!("{{\"name\":{},\"ipv4\":{}}}", text(&n.name), text(&format!("{}", n.ipv4))))
            .collect();
        let notes: Vec<String> = self.notes.iter().map(|n| text(n)).collect();
        format!(
            "{{\"ok\":true,\"unifi\":{},\"build\":{},\"arch\":{},\"created\":{},\"networks\":[{}],\"leases\":{},\"leases_fit\":{},\
             \"wireguard_key\":{},\"lan\":{},\"trial\":{},\"confirm_within_s\":{},\"notes\":[{}]}}",
            b.unifi.len(),
            text(&b.build),
            text(&b.arch),
            b.created.as_deref().map_or(String::from("null"), text),
            nets.join(","),
            b.lease_count(),
            b.fitting(),
            b.config.wireguard_public_key().map_or(String::from("null"), |k| text(&format!("{k}"))),
            b.config.lan().map_or(String::from("null"), |n| text(&format!("{}", n.ipv4.addr))),
            self.trial,
            config::trial_secs(),
            notes.join(",")
        )
    }
}
