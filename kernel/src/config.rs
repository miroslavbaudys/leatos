//! Router configuration (docs/config-and-storage.md §5): one
//! [`schema::Config`] built at boot, read by every service.
//!
//! ```text
//! compiled-in defaults ← stored config.toml (`crate::store`) ← boot arguments
//! ```
//!
//! [`init`] keeps the command line (before the heap exists); [`load`]
//! builds the config once the store is found (after PCI). [`networks`],
//! [`dns`], [`qos`], [`mgmt`], [`wan_link`] and [`wireguard`] are views of it
//! in the types the services use.
//! [`base`] is the config without boot arguments: what `GET /api/config`
//! shows and a save starts from. Boot argument `config=defaults` ignores
//! the store (recovery).

use crate::println;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::net::{Ipv4Addr, Ipv6Addr};
use proto_dhcp::v4::server::StaticLease;

/// The `config` crate (`crates/config`): schema, defaults, validation.
pub use ::config as schema;

/// The kernel command line, stored once at boot ([`init`]).
static BOOTARGS: spin::Once<&'static str> = spin::Once::new();
/// The NICs found at bring-up (`set_ports`): networks on a port this
/// machine lacks are left out of [`networks`].
static PORTS_PRESENT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(usize::MAX);

/// Port names by index, in PCI order: the first NIC is the WAN, the
/// others the LAN ports (docs/config-v2.md, `network.ports`), at most
/// [`MAX_PORTS`] (docs/dynamic-ports.md).
pub use schema::{MAX_PORTS, PORT_NAMES};

/// A port's index in [`PORT_NAMES`] (= `net::shared::Shared::ports`).
pub fn port_index(name: &str) -> Option<usize> {
    schema::port_index(name)
}

/// The ports the web page lists (`/api/status` `port_names`), in index
/// order: those this machine has, and those the stored config has
/// settings for (`[port.<name>]`), so a stored setting stays editable.
pub fn port_names() -> Vec<&'static str> {
    let stored = base();
    PORT_NAMES
        .iter()
        .enumerate()
        .filter(|&(i, name)| port_present(i) || stored.ports.contains_key(*name))
        .map(|(_, &name)| name)
        .collect()
}

/// Ports the stored config has settings for (`[port.<name>]`) that this
/// machine lacks: not an error (the same file boots on QEMU and on the
/// apu4), reported like [`missing_networks`].
pub fn missing_ports() -> Vec<&'static str> {
    let stored = base();
    PORT_NAMES
        .iter()
        .enumerate()
        .filter(|&(i, name)| !port_present(i) && stored.ports.contains_key(*name))
        .map(|(_, &name)| name)
        .collect()
}

/// Bring-up found `n` NICs (ports `PORT_NAMES[..n]`); `wan_mac` seeds the
/// derived ULA prefix ([`ula_prefix`]). The running config is rebuilt
/// from the stored one and the boot arguments, so that those which set
/// every port (`igb_itr_us=`) now set only the ports this machine has.
pub fn set_ports(n: usize, wan_mac: [u8; 6]) {
    PORTS_PRESENT.store(n, core::sync::atomic::Ordering::Relaxed);
    WAN_MAC.call_once(|| wan_mac);
    let base = BASE.lock().clone();
    if let Some(base) = base {
        let mut c = base.as_ref().clone();
        apply_bootargs(&mut c, bootargs());
        *CONFIG.lock() = Some(Arc::new(c));
    }
}

/// The WAN port's MAC (from bring-up): the seed of the derived ULA.
static WAN_MAC: spin::Once<[u8; 6]> = spin::Once::new();

/// IPv6 on the networks (`[ipv6] enabled`, boot argument `ipv6=0|1`).
pub fn ipv6() -> bool {
    get().ipv6.enabled
}

/// The networks' unique local /48 (RFC 4193 §3.2): `ipv6.ula_prefix`, else
/// `fd` + 40 bits of SHA-256 over a label and the WAN MAC, so it stays the
/// same across reboots without being stored. Network `i` (config order)
/// gets `<prefix>:<i>::/64`, the router `::1` in it.
pub fn ula_prefix() -> Ipv6Addr {
    if let Some(p) = get().ipv6.ula_prefix {
        return p.network();
    }
    let mac = WAN_MAC.get().copied().unwrap_or_default();
    let mut seed = [0u8; 16];
    seed[..10].copy_from_slice(b"leatos ULA");
    seed[10..].copy_from_slice(&mac);
    let mut id = [0u8; 5];
    auth::Pool::new(&seed).fill(&mut id);
    let mut a = [0u8; 16];
    a[0] = 0xfd;
    a[1..6].copy_from_slice(&id);
    Ipv6Addr::from(a)
}

/// The router's address in network `index`'s ULA /64.
pub fn ula_router(index: usize) -> Ipv6Addr {
    let p = u128::from(ula_prefix());
    Ipv6Addr::from(p | ((index as u128 & 0xffff) << 64) | 1)
}

/// How many ports this machine has (`wan0`, `lan0`, ...).
pub fn ports_present() -> usize {
    PORTS_PRESENT.load(core::sync::atomic::Ordering::Relaxed)
}

fn port_present(i: usize) -> bool {
    i < PORTS_PRESENT.load(core::sync::atomic::Ordering::Relaxed)
}
// Replaced as a whole when a saved config is applied live ([`apply`]).
// Readers take a snapshot (`Arc`), never hold the lock.
static CONFIG: spin::Mutex<Option<Arc<schema::Config>>> = spin::Mutex::new(None);
static BASE: spin::Mutex<Option<Arc<schema::Config>>> = spin::Mutex::new(None);
static SOURCE: spin::Mutex<String> = spin::Mutex::new(String::new());
static TRIAL: spin::Once<(config_store::Slot, config_store::RecordHeader)> = spin::Once::new();

pub fn init(bootargs: &'static str) {
    BOOTARGS.call_once(|| bootargs);
}

pub fn bootargs() -> &'static str {
    BOOTARGS.get().copied().unwrap_or("")
}

/// Build the configuration (needs the heap): defaults or the store's
/// `config.toml`, then boot arguments. Called once, before any service
/// starts and before anything reads [`get`].
/// `virtual_machine`: the lab's fixtures (the `nas` reservation) are added
/// to the defaults only there, never on hardware.
/// Running on a virtual machine (QEMU), as the platform reported it.
static VIRTUAL_MACHINE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[cfg_attr(feature = "smoke-test", allow(dead_code))] // the smoke test powers off before the line that uses it
pub fn virtual_machine() -> bool {
    VIRTUAL_MACHINE.load(core::sync::atomic::Ordering::Relaxed)
}

pub fn load(store: Option<&mut crate::store::Store>, virtual_machine: bool) {
    VIRTUAL_MACHINE.store(virtual_machine, core::sync::atomic::Ordering::Relaxed);
    let (stored, source) = stored(store);
    let from_store = stored.is_some();
    let mut c = stored.unwrap_or_default();
    if !from_store && virtual_machine {
        add_lab_reservation(&mut c);
    }
    *BASE.lock() = Some(Arc::new(c.clone()));
    apply_bootargs(&mut c, bootargs());
    if let Some(n) = c.lan() {
        println!(
            "  config          : {source}, lan {}, dhcp {}–{}, {} reservation(s)",
            n.ipv4,
            n.dhcp_range().0,
            n.dhcp_range().1,
            n.dhcp.statics.len()
        );
    }
    // Boot arguments are a developer override: report what validation
    // would reject, but run with it.
    if let Err(issues) = c.validate() {
        for i in issues {
            println!("  config          : warning: {i}");
        }
    }
    *SOURCE.lock() = source;
    *CONFIG.lock() = Some(Arc::new(c));
}

/// `config.toml` from the store's `config` area, and where the config came
/// from (for the log and the status page). Never fails the boot: any
/// problem means defaults (docs/config-and-storage.md §1).
///
/// Trials (§6): a trial record is marked booted, then used ([`trial`]);
/// one found already marked was never confirmed (the router lost power,
/// crashed or was reset first), so it is erased and the previous record
/// is used.
fn stored(store: Option<&mut crate::store::Store>) -> (Option<schema::Config>, String) {
    use crate::executor::block_on;
    use crate::store::{describe, slot_name};
    use config_store::{FLAG_BOOTED, FLAG_TRIAL};
    if arg(bootargs(), "config") == Some("defaults") {
        return (None, String::from("defaults (config=defaults: store ignored)"));
    }
    let Some(store) = store else {
        return (None, String::from("defaults (no store)"));
    };
    let mut reverted = None;
    let rec = loop {
        let (rec, state) = match block_on(store.read_current("config", schema::VERSION)) {
            Ok(r) => r,
            Err(e) => return (None, alloc::format!("defaults (store: {e})")),
        };
        println!(
            "  store config    : slot A {}, slot B {}",
            describe(&state.a),
            describe(&state.b)
        );
        let Some(rec) = rec else { break None };
        if !rec.header.is_trial() {
            break Some(rec);
        }
        let h = rec.header;
        if h.flags & FLAG_BOOTED == 0 && reverted.is_none() {
            let marked = h.with_flags(FLAG_TRIAL | FLAG_BOOTED);
            match block_on(store.rewrite_header("config", rec.slot, marked)) {
                Ok(()) => {
                    TRIAL.call_once(|| (rec.slot, marked));
                    println!(
                        "  config          : trial (slot {}, seq {}): confirm within {} s or the router reverts",
                        slot_name(rec.slot),
                        h.seq,
                        trial_secs()
                    );
                    break Some(rec);
                }
                Err(e) => println!("  config          : cannot mark the trial booted ({e}): reverting"),
            }
        } else {
            println!(
                "  config          : trial (slot {}, seq {}) was never confirmed: reverting",
                slot_name(rec.slot),
                h.seq
            );
        }
        if reverted.is_some() {
            // Erasing did not take: never boot an unconfirmable trial.
            return (None, String::from("defaults (trial could not be reverted)"));
        }
        if let Err(e) = block_on(store.erase("config", rec.slot)) {
            println!("  config          : erasing the trial failed: {e}");
        }
        reverted = Some(h.seq);
    };
    let note = reverted
        .map(|seq| alloc::format!(", trial seq {seq} reverted"))
        .unwrap_or_default();
    let Some(rec) = rec else {
        return (None, alloc::format!("defaults (store has no valid config{note})"));
    };
    let parsed = core::str::from_utf8(&rec.payload)
        .map_err(|_| String::from("not UTF-8"))
        .and_then(|t| schema::parse(t).map_err(|e| alloc::format!("{e}")))
        .and_then(|c| match supported(&c) {
            Ok(()) => Ok(c),
            Err(e) => Err(alloc::format!("{e}")),
        });
    match parsed {
        Ok(c) => (
            Some(c),
            alloc::format!(
                "stored (slot {}, seq {}{note})",
                slot_name(rec.slot),
                rec.header.seq
            ),
        ),
        Err(e) => (
            None,
            alloc::format!(
                "defaults (stored config slot {} rejected: {}{note})",
                slot_name(rec.slot),
                e.replace('\n', "; ")
            ),
        ),
    }
}

/// Settings this kernel does not implement yet (`schema::Config::
/// unsupported`) as an error: a save with them is refused, a stored config
/// with them is not used.
pub fn supported(c: &schema::Config) -> Result<(), schema::Error> {
    let u = c.unsupported();
    if u.is_empty() { Ok(()) } else { Err(schema::Error::Invalid(u)) }
}

/// The trial this boot runs (its slot and marked header), if the current
/// config is one: the web interface must confirm it within [`trial_secs`].
pub fn trial() -> Option<(config_store::Slot, config_store::RecordHeader)> {
    TRIAL.get().copied()
}

/// Seconds a trial waits for Confirm: 120, boot argument `trial_secs=`
/// (tests).
pub fn trial_secs() -> u64 {
    arg_u64(bootargs(), "trial_secs")
        .filter(|&s| s >= 5)
        .unwrap_or(120)
}

/// The config without boot-argument overrides ([`load`] must have run).
pub fn base() -> Arc<schema::Config> {
    BASE.lock().clone().expect("config::load not called")
}

/// Where the config came from, e.g. `stored (slot B, seq 2)`.
pub fn source() -> String {
    SOURCE.lock().clone()
}

/// A saved config becomes the running one without a reboot: `stored` is
/// the new base (what the store now holds); boot arguments still apply on
/// top. The services re-read their views ([`lan`], [`dns`], [`qos`]) and
/// reconfigure (`net::svc`). Not for trial changes (LAN address,
/// management): those reboot.
pub fn apply(stored: schema::Config, source: String) {
    let mut c = stored.clone();
    apply_bootargs(&mut c, bootargs());
    *BASE.lock() = Some(Arc::new(stored));
    *CONFIG.lock() = Some(Arc::new(c));
    *SOURCE.lock() = source;
}

/// The configuration ([`load`] must have run).
pub fn get() -> Arc<schema::Config> {
    CONFIG.lock().clone().expect("config::load not called")
}

/// Config fields a boot argument sets in this boot, as (field path, the
/// argument): such a field ignores the stored value, so the web form must
/// say so. Same keys as [`apply_bootargs`].
pub fn overrides() -> Vec<(String, &'static str)> {
    const MAP: &[(&str, &str)] = &[
        ("lan", "network.*.ipv4"),
        ("wan_vlan", "wan.vlan"),
        ("wan_pcp", "wan.vlan_pcp"),
        ("wan_mode", "wan.mode"),
        ("pppoe_user", "wan.pppoe.username"),
        ("pppoe_pass", "wan.pppoe.password"),
        ("pppoe_service", "wan.pppoe.service"),
        ("pppoe_ac", "wan.pppoe.ac_name"),
        ("pppoe_mtu", "wan.pppoe.mtu"),
        ("pppoe_echo", "wan.pppoe.lcp_echo_interval"),
        ("wan_ip", "wan.static.ipv4"),
        ("wan_gw", "wan.static.gateway"),
        ("wan_dns", "wan.static.dns"),
        ("shape_up", "shaping.up_kbit"),
        ("shape_down", "shaping.down_kbit"),
        ("shape_overhead", "shaping.overhead"),
        ("ecn_up", "shaping.ecn_up"),
        ("ecn_down", "shaping.ecn_down"),
        ("ecn", "shaping.ecn_up"),
        ("ecn", "shaping.ecn_down"),
        ("qdisc", "shaping.qdisc"),
        ("isolation", "shaping.isolation"),
        ("queue_ms", "shaping.queue_ms"),
        ("ack_filter", "shaping.ack_filter"),
        ("ntp", "time.ntp_servers"),
        ("ntp_serve", "time.serve"),
        ("dns", "dns.upstreams"),
        ("dns_tls", "dns.tls"),
        ("dns_prefetch", "dns.prefetch"),
        ("dns_stale", "dns.stale_secs"),
        ("dns_order", "dns.strict_order"),
        ("ipv6", "ipv6.enabled"),
        ("cpu_clock", "system.cpu_mhz"),
    ];
    let args = bootargs();
    let mut v = Vec::new();
    for kv in args.split_whitespace() {
        let key = kv.split('=').next().unwrap_or("");
        for &(k, path) in MAP {
            // ecn= only where no ecn_up= / ecn_down= takes precedence.
            let shadowed = k == "ecn" && arg(args, path.trim_start_matches("shaping.")).is_some();
            // `lan=` sets the first network.
            let path = match base().lan() {
                Some(n) => path.replace('*', &n.name),
                None => String::from(path),
            };
            if k == key && !shadowed && !v.iter().any(|(p, _)| *p == path) {
                v.push((path, if k == "pppoe_pass" { "pppoe_pass=***" } else { kv }));
            }
        }
    }
    if arg(args, "mgmt") == Some("wan") {
        v.push((String::from("mgmt.on_wan"), "mgmt=wan"));
    }
    // `igb_itr_us=` sets every port this machine has (a port it lacks has
    // no field to override).
    if let Some(kv) = args.split_whitespace().find(|kv| kv.split('=').next() == Some("igb_itr_us")) {
        for (_, name) in PORT_NAMES.iter().enumerate().filter(|(i, _)| port_present(*i)) {
            v.push((alloc::format!("port.{name}.rx_moderation_us"), kv));
        }
    }
    v
}

/// Boot arguments on top of the defaults or the stored config. Invalid
/// values are ignored, as before the config existed.
fn apply_bootargs(c: &mut schema::Config, args: &str) {
    if let Some(net) = arg(args, "lan")
        .and_then(|v| v.parse::<schema::Cidr>().ok())
        .filter(|n| (8..=29).contains(&n.prefix))
        && let Some(lan) = c.networks.first_mut()
    {
        lan.ipv4 = net;
        // Settings tied to the old subnet would point outside the new one.
        if lan
            .dhcp
            .range
            .is_some_and(|[lo, hi]| !net.is_host(lo) || !net.is_host(hi))
        {
            lan.dhcp.range = None;
        }
        lan.dhcp
            .statics
            .retain(|s| net.is_host(s.ip) && s.ip != net.addr);
    }
    match arg_u64(args, "wan_vlan") {
        Some(0) => c.wan.vlan = None,
        Some(v) if v <= u64::from(schema::MAX_VLAN_ID) => c.wan.vlan = Some(v as u16),
        _ => {}
    }
    if let Some(p) = arg_u64(args, "wan_pcp").filter(|&p| p <= 7) {
        c.wan.vlan_pcp = p as u8;
    }
    match arg(args, "wan_mode") {
        Some("pppoe") => c.wan.mode = schema::WanMode::Pppoe,
        Some("dhcp") => c.wan.mode = schema::WanMode::Dhcp,
        Some("static") => c.wan.mode = schema::WanMode::Static,
        _ => {}
    }
    // A static WAN: `wan_ip=a.b.c.d/len wan_gw=a.b.c.d [wan_dns=a,b]`
    // (`wan_dns=` = none). Each replaces its field of a stored
    // `[wan.static]`; without one, address and gateway are both needed.
    let ip = arg(args, "wan_ip").and_then(|v| v.parse::<schema::Cidr>().ok());
    let gw = arg(args, "wan_gw").and_then(|v| v.parse::<core::net::Ipv4Addr>().ok());
    let dns = arg(args, "wan_dns").map(|l| {
        l.split(',')
            .filter_map(|d| d.parse::<core::net::Ipv4Addr>().ok())
            .collect::<Vec<_>>()
    });
    match (&mut c.wan.static_ip, ip, gw) {
        (Some(s), ip, gw) => {
            if let Some(ip) = ip {
                s.ipv4 = ip;
            }
            if let Some(gw) = gw {
                s.gateway = gw;
            }
            if let Some(dns) = dns {
                s.dns = dns;
            }
        }
        (None, Some(ipv4), Some(gateway)) => {
            c.wan.static_ip = Some(schema::WanStatic {
                ipv4,
                gateway,
                dns: dns.unwrap_or_default(),
            })
        }
        _ => {}
    }
    let p = &mut c.wan.pppoe;
    if let Some(u) = arg(args, "pppoe_user") {
        p.username = String::from(u);
    }
    if let Some(pw) = arg(args, "pppoe_pass") {
        p.password = Some(String::from(pw));
    }
    if let Some(v) = arg(args, "pppoe_service") {
        p.service = String::from(v);
    }
    if let Some(v) = arg(args, "pppoe_ac") {
        p.ac_name = String::from(v);
    }
    if let Some(m) = arg_u64(args, "pppoe_mtu").filter(|m| (1280..=1500).contains(m)) {
        p.mtu = m as u16;
    }
    if let Some(e) = arg_u64(args, "pppoe_echo").filter(|e| *e <= 3600) {
        p.lcp_echo_interval = e as u32;
    }
    let s = &mut c.shaping;
    if let Some(r) = arg_u64(args, "shape_up") {
        s.up_kbit = Some(r).filter(|&r| r > 0);
    }
    if let Some(r) = arg_u64(args, "shape_down") {
        s.down_kbit = Some(r).filter(|&r| r > 0);
    }
    if let Some(o) = arg_u64(args, "shape_overhead") {
        s.overhead = o as u32;
    }
    if let Some(ms) = arg_u64(args, "queue_ms") {
        s.queue_ms = ms.min(u32::MAX as u64) as u32;
    }
    if let Some(v) = arg_u64(args, "ack_filter") {
        s.ack_filter = v != 0;
    }
    if let Some(v) = arg_u64(args, "ipv6") {
        c.ipv6.enabled = v != 0;
    }
    // `cpu_clock=0` is not a rate: [`cpu_clock_off`].
    if let Some(v) = arg_u64(args, "cpu_clock") {
        c.system.cpu_mhz = v as u32;
    }
    if let Some(us) = arg_u64(args, "igb_itr_us") {
        // Every port this machine has (all of them before bring-up,
        // [`set_ports`]), so no entry for a port it lacks.
        let us = us.min(schema::MAX_RX_MODERATION_US as u64) as u32;
        for (_, &name) in PORT_NAMES.iter().enumerate().filter(|(i, _)| port_present(*i)) {
            c.ports.entry(String::from(name)).or_default().rx_moderation_us = us;
        }
    }
    if let Some(v) = arg_u64(args, "ecn_up").or(arg_u64(args, "ecn")) {
        s.ecn_up = v != 0;
    }
    if let Some(v) = arg_u64(args, "ecn_down").or(arg_u64(args, "ecn")) {
        s.ecn_down = v != 0;
    }
    match arg(args, "qdisc") {
        Some("cake") => s.qdisc = schema::Qdisc::Cake,
        Some("fq_codel") => s.qdisc = schema::Qdisc::FqCodel,
        Some("codel") => s.qdisc = schema::Qdisc::Codel,
        _ => {}
    }
    match arg(args, "isolation") {
        Some("triple-isolate") => s.isolation = schema::Isolation::Triple,
        Some("dual-srchost") => s.isolation = schema::Isolation::DualSrcHost,
        Some("dual-dsthost") => s.isolation = schema::Isolation::DualDstHost,
        Some("flows") => s.isolation = schema::Isolation::Flows,
        _ => {}
    }
    if arg(args, "mgmt") == Some("wan") {
        c.mgmt.on_wan = true;
    }
    if let Some(list) = arg(args, "ntp") {
        // `ntp=` alone (or `ntp=off`): no SNTP.
        c.time.ntp_servers = list
            .split(',')
            .filter(|n| !n.is_empty() && *n != "off")
            .map(String::from)
            .collect();
    }
    if let Some(v) = arg_u64(args, "ntp_serve") {
        c.time.serve = v != 0;
    }
    // `dns=1.1.1.1#cloudflare-dns.com,1.0.0.1#cloudflare-dns.com`; `dns=`
    // alone: the WAN lease's servers again. Entries that do not parse are
    // ignored.
    if let Some(list) = arg(args, "dns") {
        c.dns.upstreams = list
            .split(',')
            .filter(|u| schema::Upstream::parse(u).is_ok())
            .map(String::from)
            .collect();
    }
    if let Some(v) = arg_u64(args, "dns_tls") {
        c.dns.tls = v != 0;
    }
    if let Some(v) = arg_u64(args, "dns_prefetch") {
        c.dns.prefetch = v != 0;
    }
    // `fixed` (the lab's negative control) is no setting: see `dns()`.
    match arg(args, "dns_order") {
        Some("strict") => c.dns.strict_order = true,
        Some("adaptive") => c.dns.strict_order = false,
        _ => {}
    }
    // Seconds; validated with the rest (at most a week).
    if let Some(v) = arg_u64(args, "dns_stale") {
        c.dns.stale_secs = v.min(schema::MAX_STALE_SECS as u64) as u32;
    }
    // Strict fails closed: servers without a certificate name cannot be
    // used over TLS and are left out, never asked in plain text; with none
    // left, every query gets SERVFAIL.
    if c.dns.tls {
        c.dns.upstreams.retain(|u| schema::Upstream::parse(u).is_ok_and(|u| u.name.is_some()));
    }
}

/// Without a stored config, on a virtual machine: the lab's `nas` reservation (host .10, MAC
/// 52:54:00:00:00:05), which `scripts/lab-test.sh` resolves as `nas.home.arpa`.
fn add_lab_reservation(c: &mut schema::Config) {
    let Some(lan) = c.networks.first_mut() else { return };
    let ip = lan.ipv4.host(10);
    if lan.ipv4.is_host(ip) && ip != lan.ipv4.addr {
        lan.dhcp.statics.push(schema::StaticLease {
            mac: schema::Mac([0x52, 0x54, 0x00, 0x00, 0x00, 0x05]),
            ip,
            hostname: Some(String::from("nas")),
        });
    }
}

/// A command line for logs, `mgmt_pass=` and `pppoe_pass=` values masked. Formats without
/// allocating (the boot report prints it before the heap exists).
pub struct Redacted<'a>(pub &'a str);

impl core::fmt::Display for Redacted<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for (i, kv) in self.0.split_whitespace().enumerate() {
            let kv = if kv.starts_with("mgmt_pass=") {
                "mgmt_pass=***"
            } else if kv.starts_with("pppoe_pass=") {
                "pppoe_pass=***"
            } else {
                kv
            };
            write!(f, "{}{kv}", if i > 0 { " " } else { "" })?;
        }
        Ok(())
    }
}

/// One network as the datapath and the services use it
/// (docs/config-v2.md): the first is the LAN (`lan=` applies to it).
#[derive(Clone)]
pub struct Lan {
    pub name: String,
    /// Its port: the index in [`PORT_NAMES`] (1 = `lan0`).
    pub port: usize,
    /// 802.1Q VLAN ID on its port, 0 = untagged.
    pub vid: u16,
    pub addr: Ipv4Addr,
    pub prefix: u8,
    /// The network's DNS domain (its own `domain`, else `dns.domain`).
    pub domain: String,
    /// Serve DHCP.
    pub dhcp: bool,
    pub dhcp_range: (Ipv4Addr, Ipv4Addr),
    pub lease_secs: u32,
    pub statics: Vec<StaticLease>,
    /// Firewall zone index ([`firewall`]) and name.
    pub zone: u8,
    pub zone_name: String,
    /// The web interface is reachable from this network's zone.
    pub mgmt: bool,
    /// Enabled `[[route]]`s through a router on this network: (subnet,
    /// prefix length, router), for DHCP option 121 and the router stack.
    pub routes: Vec<(Ipv4Addr, u8, Ipv4Addr)>,
    /// With IPv6 on: the router's address in the network's ULA /64
    /// ([`ula_router`] of its index in the config).
    pub ula: Option<Ipv6Addr>,
    /// Its global address in the delegated prefix ([`gua_router`]).
    pub gua: Option<Ipv6Addr>,
}

impl Lan {
    pub fn netmask(&self) -> Ipv4Addr {
        Ipv4Addr::from(if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - self.prefix as u32)
        })
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let m = u32::from(self.netmask());
        u32::from(ip) & m == u32::from(self.addr) & m
    }

    /// `ip` is on this network or behind one of its `[[route]]`s.
    pub fn reaches(&self, ip: Ipv4Addr) -> bool {
        self.contains(ip)
            || self.routes.iter().any(|&(dst, len, _)| {
                let m = if len == 0 { 0 } else { u32::MAX << (32 - u32::from(len.min(32))) };
                u32::from(ip) & m == u32::from(dst) & m
            })
    }
}

/// Zone names by index: `wan` is 0, then `lan` (built in or defined), then
/// the other defined zones in their order.
fn zone_names(c: &schema::Config) -> Vec<String> {
    let mut v = alloc::vec![String::from(schema::ZONE_WAN), String::from(schema::ZONE_LAN)];
    for z in &c.zones {
        if !v.contains(&z.name) {
            v.push(z.name.clone());
        }
    }
    v
}

fn zone_index(names: &[String], name: &str) -> u8 {
    names.iter().position(|n| n == name).unwrap_or(1) as u8
}

/// `[wireguard]` as the kernel uses it (docs/wireguard.md).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wireguard {
    pub listen_port: u16,
    pub private_key: [u8; 32],
    pub addr: Ipv4Addr,
    pub prefix: u8,
    pub addr6: Option<(core::net::Ipv6Addr, u8)>,
    /// Zone index (as `Lan::zone`).
    pub zone: u8,
    /// The configured MTU; `None` = the WAN's − 60.
    pub mtu: Option<u16>,
    pub peers: Vec<WgPeer>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WgPeer {
    pub name: String,
    pub public_key: [u8; 32],
    pub psk: Option<[u8; 32]>,
    pub allowed: Vec<schema::AnyNet>,
    pub endpoint: Option<schema::WgEndpoint>,
    pub keepalive: u16,
    /// Zone index: its own (`[[wireguard.peer]] zone`) or the tunnel's.
    pub zone: u8,
    /// Its DNS view bit ([`schema::Config::wg_peer_view`]).
    pub view: usize,
    /// The networks' internet goes through it (docs/wireguard-uplink.md).
    pub uplink: bool,
    /// With `uplink`: these networks only (names); empty = all.
    pub uplink_networks: Vec<String>,
}

/// The WireGuard server, if configured with a private key (a stored
/// config always has one: it is made at save).
pub fn wireguard() -> Option<Wireguard> {
    let c = get();
    let w = c.wireguard.as_ref()?;
    let key = |s: Option<&str>| s.filter(|k| !k.is_empty()).and_then(|k| k.parse::<schema::WgKey>().ok()).map(|k| k.0);
    let names = zone_names(&c);
    Some(Wireguard {
        listen_port: w.listen_port,
        private_key: key(w.private_key.as_deref())?,
        addr: w.address.addr,
        prefix: w.address.prefix,
        addr6: w.address6.map(|a| (a.addr, a.prefix)),
        zone: zone_index(&names, &w.zone),
        mtu: w.mtu,
        peers: w
            .peers
            .iter()
            .map(|p| WgPeer {
                name: p.name.clone(),
                public_key: p.public_key.0,
                psk: key(p.preshared_key.as_deref()),
                allowed: p.allowed_ips.clone(),
                endpoint: p.endpoint.clone(),
                keepalive: p.keepalive_secs(),
                zone: zone_index(&names, p.zone_in(w)),
                view: c.wg_peer_view(p),
                uplink: p.uplink,
                uplink_networks: p.uplink_networks.clone(),
            })
            .collect(),
    })
}

/// A network's port index: its (only) port, if this machine has it.
fn network_port(n: &schema::Network) -> Option<usize> {
    n.ports.first().and_then(|p| port_index(p)).filter(|&i| i > 0 && port_present(i))
}

/// The networks, in config order (the first is the LAN), without those
/// on a port this machine lacks ([`missing_networks`]).
pub fn networks() -> Vec<Lan> {
    let c = get();
    let names = zone_names(&c);
    let v6 = c.ipv6.enabled;
    c.networks
        .iter()
        .enumerate()
        .filter_map(|(i, n)| Some((i, n, network_port(n)?)))
        .map(|(i, n, port)| Lan {
            // `network.ipv6 = false`: IPv4 only (no addresses, RAs, DNS
            // or web over IPv6; the forwarder drops its IPv6).
            ula: (v6 && n.ipv6).then(|| ula_router(i)),
            gua: gua_router(i).filter(|_| n.ipv6),
            name: n.name.clone(),
            port,
            vid: n.vlan,
            addr: n.ipv4.addr,
            prefix: n.ipv4.prefix,
            domain: n.domain(&c.dns).into(),
            dhcp: n.dhcp.enabled,
            dhcp_range: n.dhcp_range(),
            lease_secs: n.dhcp.lease_secs,
            statics: n
                .dhcp
                .statics
                .iter()
                .map(|s| StaticLease {
                    mac: s.mac.0,
                    ip: s.ip,
                    hostname: s.hostname.clone(),
                })
                .collect(),
            zone: zone_index(&names, &n.zone),
            zone_name: n.zone.clone(),
            mgmt: c.zone(&n.zone).is_some_and(|z| z.reaches_mgmt()),
            routes: c.network_routes(&n.name),
        })
        .collect()
}

/// Networks left out because their port is missing here: (name, port).
pub fn missing_networks() -> Vec<(String, String)> {
    get()
        .networks
        .iter()
        .filter(|n| network_port(n).is_none())
        .map(|n| (n.name.clone(), n.ports.join(",")))
        .collect()
}

/// The enabled `[[route]]`s: (subnet, prefix length, router). The
/// forwarder puts each on the interface whose subnet holds its router.
pub fn static_routes() -> Vec<(Ipv4Addr, u8, Ipv4Addr)> {
    let c = get();
    c.routes
        .iter()
        .filter(|r| r.enabled)
        .filter_map(schema::Route::v4)
        .map(|(d, via)| (d.network(), d.prefix, via))
        .collect()
}

/// The enabled IPv6 `[[route]]`s whose router is in this boot's unique
/// local /48 (with IPv6 on): (prefix, length, router).
pub fn static_routes6() -> Vec<(Ipv6Addr, u8, Ipv6Addr)> {
    if !ipv6() {
        return Vec::new();
    }
    let ula = ula_prefix();
    let c = get();
    c.routes
        .iter()
        .filter(|r| r.enabled)
        .filter_map(schema::Route::v6)
        .filter(|(_, via)| schema::Cidr6::new(*via, 48).network() == ula)
        .map(|(d, via)| (d.network(), d.prefix, via))
        .collect()
}

/// The enabled IPv6 `[[route]]`s with their names and whether they are in
/// use ([`static_routes6`]): (name, prefix, length, router, active).
pub fn named_routes6() -> Vec<(String, Ipv6Addr, u8, Ipv6Addr, bool)> {
    let active = static_routes6();
    let c = get();
    c.routes
        .iter()
        .filter(|r| r.enabled)
        .filter_map(|r| r.v6().map(|(d, via)| (r.name.clone(), d.network(), d.prefix, via)))
        .map(|(n, d, l, via)| {
            let on = active.contains(&(d, l, via));
            (n, d, l, via, on)
        })
        .collect()
}

/// The enabled `[[route]]`s with their names: (name, subnet, prefix
/// length, router).
pub fn named_routes() -> Vec<(String, Ipv4Addr, u8, Ipv4Addr)> {
    let c = get();
    c.routes
        .iter()
        .filter(|r| r.enabled)
        .filter_map(|r| r.v4().map(|(d, via)| (r.name.clone(), d.network(), d.prefix, via)))
        .collect()
}

/// The enabled `[[route]]`s through a router on the WAN's subnet.
pub fn wan_routes() -> Vec<(Ipv4Addr, u8, Ipv4Addr)> {
    let c = get();
    c.routes
        .iter()
        .filter(|r| r.enabled && c.route_via(r) == schema::RouteVia::Wan)
        .filter_map(schema::Route::v4)
        .map(|(d, via)| (d.network(), d.prefix, via))
        .collect()
}

/// The zone firewall for the forwarder (docs/config-v2.md §6): zone
/// indices as in [`networks`]. The WAN zone drops everything for the
/// router (no RST, no port unreachable, no ping reply: nothing tells a
/// scanner a host is there) except the web interface with `mgmt.on_wan`;
/// replies to the router's own clients (DHCP, DNS upstream, SNTP, ICMP
/// errors) pass before the policy (`fwd::forwarder` `input`), PPPoE is
/// not IP, and `[[firewall.rule]]`s from `wan` to `router` can open more.
/// `reject` (zone input, rule action) answers: TCP RST, else ICMP port
/// unreachable, rate-limited; the WAN zone's input is never answered,
/// only an explicit `reject` rule from `wan` is.
pub fn firewall() -> fwd::forwarder::Policy {
    use fwd::forwarder::svc;
    let c = get();
    let names = zone_names(&c);
    let mut forward = Vec::new();
    let mut input = Vec::new();
    let mut reject_input = Vec::new();
    for (i, name) in names.iter().enumerate() {
        let z = c.zone(name).unwrap_or_else(schema::Zone::builtin_lan);
        forward.push(
            z.forward_to
                .iter()
                .map(|t| 1u32 << zone_index(&names, t))
                .fold(0, |a, b| a | b),
        );
        reject_input.push(i != 0 && z.input == schema::Policy::Reject);
        input.push(match z.input {
            _ if i == 0 => Some(if c.mgmt.on_wan { svc::MGMT } else { 0 }),
            schema::Policy::Accept => None,
            schema::Policy::Drop | schema::Policy::Reject => Some(
                z.allow
                    .iter()
                    .map(|s| match s {
                        schema::Service::Dhcp => svc::DHCP,
                        schema::Service::Dns => svc::DNS,
                        schema::Service::Ntp => svc::NTP,
                        schema::Service::Ping => svc::PING,
                        schema::Service::Mgmt => svc::MGMT,
                        schema::Service::Mdns => svc::MDNS,
                    })
                    .fold(0, |a, b| a | b),
            ),
        });
    }
    use fwd::forwarder::{Action, Rule, Rule6, RuleTo, proto};
    let net = |n: &Option<schema::AnyNet>| n.and_then(|n| n.v4()).map(|n| (n.0.network(), n.0.prefix));
    let net6 = |n: &Option<schema::AnyNet>| n.and_then(|n| n.v6()).map(|n| (n.network(), n.prefix));
    let rules = c
        .firewall
        .rules
        .iter()
        .filter(|r| r.enabled)
        .map(|r| Rule {
            from: (r.from != "any").then(|| zone_index(&names, &r.from)),
            to: match r.to.as_str() {
                "any" => RuleTo::Any,
                "router" => RuleTo::Router,
                z => RuleTo::Zone(zone_index(&names, z)),
            },
            protos: match r.proto {
                schema::Proto::Tcp => proto::TCP,
                schema::Proto::Udp => proto::UDP,
                schema::Proto::TcpUdp => proto::TCP | proto::UDP,
                schema::Proto::Icmp => proto::ICMP,
                schema::Proto::Any => proto::ANY,
            },
            src: net(&r.src),
            dst: net(&r.dst),
            v6: Rule6 { src: net6(&r.src), dst: net6(&r.dst), dst_iid: r.dst_iid.map(|i| u128::from(i) as u64) },
            dport: r.dst_port.map(|p| (p.lo, p.hi)),
            action: match r.action {
                schema::Action::Accept => Action::Accept,
                schema::Action::Drop => Action::Drop,
                schema::Action::Reject => Action::Reject,
            },
        })
        .collect();
    let forwards = c
        .firewall
        .forwards
        .iter()
        .filter(|f| f.enabled)
        .map(|f| fwd::forwarder::PortForward {
            protos: match f.proto {
                schema::Proto::Udp => proto::UDP,
                schema::Proto::TcpUdp => proto::TCP | proto::UDP,
                _ => proto::TCP,
            },
            lo: f.wan_port.lo,
            hi: f.wan_port.hi,
            to: f.to.ip,
            to_port: f.to.port,
            src: f.src.map(|n| (n.0.network(), n.0.prefix)),
            hairpin: f.hairpin,
        })
        .collect();
    let redirects = c
        .firewall
        .redirects
        .iter()
        .filter(|r| r.enabled)
        .map(|r| fwd::forwarder::Redirect {
            from: (r.from != "any").then(|| zone_index(&names, &r.from)),
            protos: match r.proto {
                schema::Proto::Tcp => proto::TCP,
                schema::Proto::TcpUdp => proto::TCP | proto::UDP,
                _ => proto::UDP,
            },
            lo: r.dst_port.lo,
            hi: r.dst_port.hi,
            to: match r.to {
                schema::RedirectTo::Host(t) => fwd::forwarder::RedirectTo::Host { ip: t.ip, port: t.port },
                schema::RedirectTo::Router => fwd::forwarder::RedirectTo::Router,
            },
        })
        .collect();
    // Replies from the DNS-over-TLS servers to the router's connections.
    let (router_tcp_peers, router_tcp_peers6) = if c.dns.tls {
        let ups = c.dns.upstream_list();
        (
            ups.iter().filter_map(|u| match u.ip {
                core::net::IpAddr::V4(a) => Some((a, u.port(true))),
                core::net::IpAddr::V6(_) => None,
            }).collect(),
            ups.iter().filter_map(|u| match u.ip {
                core::net::IpAddr::V6(a) => Some((a, u.port(true))),
                core::net::IpAddr::V4(_) => None,
            }).collect(),
        )
    } else {
        (Vec::new(), Vec::new())
    };
    fwd::forwarder::Policy {
        forward,
        input,
        reject_input,
        rules,
        forwards,
        redirects,
        router_tcp_peers,
        router_tcp_peers6,
        router_udp: c.wireguard.as_ref().map(|w| w.listen_port).into_iter().collect(),
        timeouts: conntrack_timeouts(&c.firewall.timeouts),
    }
}

/// `[firewall.timeouts]` (seconds; left out: the defaults) for the
/// forwarder (milliseconds).
fn conntrack_timeouts(t: &schema::Timeouts) -> fwd::conntrack::Timeouts {
    let [syn_sent, syn_recv, established, fin_wait, time_wait, close, udp, udp_stream, wk, wk_stream, icmp] =
        t.seconds().map(|s| s as u64 * 1000);
    fwd::conntrack::Timeouts {
        tcp_syn_sent: syn_sent,
        tcp_syn_recv: syn_recv,
        tcp_established: established,
        tcp_fin_wait: fin_wait,
        tcp_time_wait: time_wait,
        tcp_close: close,
        udp,
        udp_stream,
        udp_well_known: wk,
        udp_well_known_stream: wk_stream,
        icmp,
    }
}

// The config's defaults (shown on the web page, docs/config-v2.md) are the
// forwarder's.
const _: () = {
    use fwd::conntrack::timeout as t;
    let d = schema::Timeouts::DEFAULT;
    let ms = [
        t::TCP_SYN_SENT,
        t::TCP_SYN_RECV,
        t::TCP_ESTABLISHED,
        t::TCP_FIN_WAIT,
        t::TCP_TIME_WAIT,
        t::TCP_CLOSE,
        t::UDP,
        t::UDP_STREAM,
        t::UDP_WELL_KNOWN,
        t::UDP_WELL_KNOWN_STREAM,
        t::ICMP,
    ];
    let mut i = 0;
    while i < ms.len() {
        assert!(d[i].1 as u64 * 1000 == ms[i], "config and fwd timeout defaults differ");
        i += 1;
    }
};

/// The enabled `[[mdns.reflect]]` entries for `proto_mdns::Reflector`,
/// networks as indices into [`networks`] (validated: names exist, types
/// parse).
pub fn mdns_rules() -> Vec<proto_mdns::Rule> {
    let c = get();
    let idx = |name: &str| c.networks.iter().position(|n| n.name == name);
    c.mdns
        .reflect
        .iter()
        .filter(|r| r.enabled)
        .filter_map(|r| {
            Some(proto_mdns::Rule {
                from: idx(&r.from)?,
                to: r.to.iter().filter_map(|t| idx(t)).collect(),
                services: r.services.iter().filter_map(|s| proto_mdns::ServiceType::parse(s)).collect(),
            })
        })
        .collect()
}

/// The enabled `[[mdns.proxy]]` entries for `proto_mdns::Proxy`
/// (docs/mdns.md §9): `from` as an index into [`networks`], `to` as DNS
/// view bits (network `k` = bit `k`, the tunnel = bit
/// [`schema::WG_VIEW`] and its peers' zones' bits after it, as
/// `proto_dns::zone::View`).
pub fn mdns_proxy_rules() -> Vec<proto_mdns::ProxyRule> {
    let c = get();
    let idx = |name: &str| c.networks.iter().position(|n| n.name == name);
    c.mdns
        .proxy
        .iter()
        .filter(|r| r.enabled)
        .filter_map(|r| {
            let to = r.to.iter().filter_map(|t| c.view_mask(t)).fold(0u32, |m, k| m | k);
            Some(proto_mdns::ProxyRule {
                from: idx(&r.from)?,
                to,
                services: r.services.iter().filter_map(|s| proto_mdns::ServiceType::parse(s)).collect(),
                domain: proto_mdns::wire::Name::from_dotted(&r.domain_in(&c)?).ok()?,
            })
        })
        .collect()
}

/// Where clients look for browse domains (RFC 6763 §11): the local
/// domains, and the `in-addr.arpa` name of each network's (and the
/// tunnel's) subnet address.
pub fn mdns_browse_parents() -> Vec<proto_mdns::wire::Name> {
    let c = get();
    let subnet = |a: Ipv4Addr, prefix: u8| {
        let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix.min(32))) };
        let o = Ipv4Addr::from(u32::from(a) & mask).octets();
        alloc::format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
    };
    let reverse = c
        .networks
        .iter()
        .map(|n| subnet(n.ipv4.addr, n.ipv4.prefix))
        .chain(c.wireguard.iter().map(|w| subnet(w.address.addr, w.address.prefix)));
    c.local_domains()
        .into_iter()
        .chain(reverse)
        .filter_map(|d| proto_mdns::wire::Name::from_dotted(&d).ok())
        .collect()
}

/// Names of the enabled port forwards, in the order of the forwarder's
/// `forward_hits` (status page).
pub fn forward_names() -> Vec<String> {
    get()
        .firewall
        .forwards
        .iter()
        .filter(|f| f.enabled)
        .map(|f| f.name.clone())
        .collect()
}

/// Names of the enabled redirects, in the order of the forwarder's
/// `redirect_hits` (status page).
pub fn redirect_names() -> Vec<String> {
    get()
        .firewall
        .redirects
        .iter()
        .filter(|r| r.enabled)
        .map(|r| r.name.clone())
        .collect()
}

/// Names of the enabled rules, in the order of the forwarder's
/// `rule_hits` (status page).
pub fn rule_names() -> Vec<String> {
    get()
        .firewall
        .rules
        .iter()
        .filter(|r| r.enabled)
        .map(|r| r.name.clone())
        .collect()
}

/// The WAN's 802.1Q tag (TCI: VLAN ID + priority), `None` = untagged:
/// `[wan] vlan` / `vlan_pcp`, boot arguments `wan_vlan=848` (`0` = off),
/// `wan_pcp=0..7`.
pub fn wan_tci() -> Option<u16> {
    let c = get();
    c.wan
        .vlan
        .map(|v| fwd::wire::vlan_tci_of(v, c.wan.vlan_pcp))
}

/// The PPPoE client's settings when `wan.mode = "pppoe"` (boot argument
/// `wan_mode=pppoe`, credentials `pppoe_user=` / `pppoe_pass=`), else
/// `None` (DHCP on the WAN).
pub fn pppoe() -> Option<proto_pppoe::Config> {
    let c = get();
    if c.wan.mode != schema::WanMode::Pppoe {
        return None;
    }
    let p = &c.wan.pppoe;
    Some(proto_pppoe::Config {
        username: p.username.clone(),
        password: p.password.clone().unwrap_or_default(),
        service: p.service.clone(),
        ac_name: p.ac_name.clone(),
        mtu: p.mtu,
        echo_interval_secs: p.lcp_echo_interval,
        echo_failures: p.lcp_echo_failure,
        ipv6: c.ipv6.enabled,
    })
}

/// A fixed WAN address (`wan.mode = "static"`, `[wan.static]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WanStatic {
    pub addr: core::net::Ipv4Addr,
    pub prefix: u8,
    pub gateway: core::net::Ipv4Addr,
    /// The WAN's DNS servers (used unless `dns.upstreams` names its own).
    pub dns: Vec<core::net::Ipv4Addr>,
}

/// How the WAN gets its address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WanLink {
    /// DHCP client on the WAN Ethernet.
    Dhcp,
    /// A PPPoE session ([`pppoe`]).
    Pppoe(proto_pppoe::Config),
    /// A fixed address on the WAN Ethernet.
    Static(WanStatic),
}

impl WanLink {
    pub fn name(&self) -> &'static str {
        match self {
            WanLink::Dhcp => "DHCP",
            WanLink::Pppoe(_) => "PPPoE",
            WanLink::Static(_) => "static",
        }
    }
}

/// The WAN link in use: `wan.mode` with its settings. `mode = "static"`
/// without `[wan.static]` (only possible through boot arguments, reported
/// as a warning at boot) falls back to DHCP.
pub fn wan_link() -> WanLink {
    if let Some(p) = pppoe() {
        return WanLink::Pppoe(p);
    }
    let c = get();
    match (&c.wan.static_ip, c.wan.mode) {
        (Some(s), schema::WanMode::Static) => WanLink::Static(WanStatic {
            addr: s.ipv4.addr,
            prefix: s.ipv4.prefix,
            gateway: s.gateway,
            dns: s.dns.clone(),
        }),
        _ => WanLink::Dhcp,
    }
}

pub struct Dns {
    pub cache_entries: usize,
    pub rebind_protection: bool,
    pub prefetch: bool,
    pub stale_secs: u32,
    /// Servers of its own (`dns.upstreams`); empty = the WAN lease's.
    pub upstreams: Vec<schema::Upstream>,
    /// Strict DNS over TLS to `upstreams` (`dns.tls`).
    pub tls: bool,
    /// Extra trust anchors, PEM (`dns.tls_ca`).
    pub tls_ca: Option<String>,
    /// Special-use names answered locally (`proto_dns::special`); boot
    /// argument `dns_special=0` forwards them like any name (the lab's
    /// negative control).
    pub special_use: bool,
    /// Resolution failures cached (RFC 9520); boot argument
    /// `dns_fail_cache=0` asks again every time (the lab's negative
    /// control).
    pub fail_cache: bool,
    /// How `upstreams` are used (`dns.strict_order`,
    /// docs/dns-upstreams.md); boot argument `dns_order=fixed`: always the
    /// first, failures forgotten (the lab's negative control).
    pub order: proto_dns::upstream::Order,
    /// The servers' speed compared now and then; boot argument
    /// `dns_measure=0`: never (the lab's negative control).
    pub measure: bool,
    /// `dns.block`: blocked names get NXDOMAIN, not `0.0.0.0` / `::`.
    pub block_nxdomain: bool,
    /// `dns.block.allow` / `deny`.
    pub block_allow: Vec<String>,
    pub block_deny: Vec<String>,
    /// `[[dns.blocklist]]`: (URL, network bits; `None` = everyone).
    pub blocklists: Vec<(String, Option<u32>)>,
    pub block_refresh_hours: u32,
}

pub fn dns() -> Dns {
    let c = get();
    let d = &c.dns;
    Dns {
        cache_entries: d.cache_entries as usize,
        rebind_protection: d.rebind_protection,
        prefetch: d.prefetch,
        stale_secs: d.stale_secs,
        upstreams: d.upstream_list(),
        tls: d.tls,
        tls_ca: d.tls_ca.clone(),
        special_use: arg_u64(bootargs(), "dns_special") != Some(0),
        fail_cache: arg_u64(bootargs(), "dns_fail_cache") != Some(0),
        order: match (arg(bootargs(), "dns_order"), d.strict_order) {
            (Some("fixed"), _) => proto_dns::upstream::Order::Fixed,
            (_, true) => proto_dns::upstream::Order::Strict,
            (_, false) => proto_dns::upstream::Order::Adaptive,
        },
        measure: arg_u64(bootargs(), "dns_measure") != Some(0),
        block_nxdomain: d.block.reply == schema::BlockReply::Nxdomain,
        block_allow: d.block.allow.clone(),
        block_deny: d.block.deny.clone(),
        blocklists: c.blocklists(),
        block_refresh_hours: d.block.refresh_hours,
    }
}

/// Local DNS names per network (docs/dns-views.md): who resolves which
/// addresses' names, and the `[[dns.host]]` records.
pub fn dns_names() -> (schema::NameVisibility, Vec<schema::LocalHost>) {
    let c = get();
    (c.name_visibility(), c.local_hosts())
}

/// Management web interface (`net::mgmt`): HTTP on port 80.
pub struct Mgmt {
    /// Also listen on the WAN (`mgmt.on_wan`, boot argument `mgmt=wan`).
    /// Development only: a router's management belongs on the LAN.
    pub on_wan: bool,
    /// The password from the boot argument `mgmt_pass=` (user `admin`):
    /// wins over the config's `mgmt.password_hash` (development,
    /// recovery). Without either, pages are readable but nothing can be
    /// changed.
    pub password: Option<&'static str>,
}

pub fn mgmt() -> Mgmt {
    Mgmt {
        on_wan: get().mgmt.on_wan,
        password: arg(bootargs(), "mgmt_pass").filter(|p| !p.is_empty()),
    }
}

/// The stored management password hash (`mgmt.password_hash`), if any.
pub fn password_hash() -> Option<String> {
    get().mgmt.password_hash.clone().filter(|h| !h.is_empty())
}

/// SNTP servers (`time.ntp_servers`, boot argument `ntp=a,b`).
pub fn ntp_servers() -> Vec<String> {
    get().time.ntp_servers.clone()
}

/// Serve NTP to the networks (`time.serve`, boot argument `ntp_serve=0|1`).
pub fn ntp_serve() -> bool {
    get().time.serve
}

/// Watchdog settings (boot arguments only: platform and debugging knobs).
#[derive(Clone, Copy, Debug)]
pub struct Watchdog {
    /// `watchdog=0` turns the software check and the hardware timer off
    /// (debugging with gdb, where a stopped core looks hung).
    pub enabled: bool,
    /// `hw_watchdog=0`: the hardware timer stays off (stopped if a
    /// previous kernel left it running), the software check runs (QEMU
    /// raspi4b before 11.2, whose PM block resets at once when armed).
    pub hw: bool,
    /// Hardware timeout in seconds (`watchdog_secs=`, 10–600, default 30).
    pub hw_secs: u32,
}

pub fn watchdog() -> Watchdog {
    let args = bootargs();
    Watchdog {
        enabled: arg_u64(args, "watchdog") != Some(0),
        hw: arg_u64(args, "hw_watchdog") != Some(0),
        hw_secs: arg_u64(args, "watchdog_secs")
            .filter(|s| (10..=600).contains(s))
            .map_or(30, |s| s as u32),
    }
}

/// `panic=halt`: a panic or an unhandled exception halts (as before, for
/// debugging) instead of rebooting the machine.
pub fn panic_halts() -> bool {
    arg(bootargs(), "panic") == Some("halt")
}

/// `qga=0`: no QEMU guest agent on COM2 (docs/proxmox.md step 4).
pub fn qga_off() -> bool {
    arg(bootargs(), "qga") == Some("0")
}

/// The cores' clock to ask for, MHz; `None`: the full rate (`system.cpu_mhz`).
pub fn cpu_mhz() -> Option<u32> {
    Some(get().system.cpu_mhz).filter(|&m| m != 0)
}

/// `dma_uncached=1`: treat PCI DMA as not coherent, as on the CM4 (a test
/// of that path in QEMU, TCG only: docs/raspberry-pi.md step 5).
pub fn dma_uncached() -> bool {
    arg(bootargs(), "dma_uncached") == Some("1")
}

/// `cpu_clock=0`: never set the cores' clock, leave it to the Pi's firmware
/// (`drivers::rpi_firmware`); another value sets `system.cpu_mhz`.
pub fn cpu_clock_off() -> bool {
    arg(bootargs(), "cpu_clock") == Some("0")
}

/// A fixed speed for the fan, percent; `None`: by temperature
/// (`system.fan_percent`).
pub fn fan_percent() -> Option<u32> {
    Some(get().system.fan_percent).filter(|&p| p != 0)
}

/// `fan=0`: the fan controller is left alone (`crate::fan`); its own
/// watchdog then sets full speed.
pub fn fan_off() -> bool {
    arg(bootargs(), "fan") == Some("0")
}

/// `pci_ports=0`: without ECAM, no PCI at all, instead of the legacy
/// config ports (docs/proxmox.md step 5's negative control).
pub fn pci_ports_off() -> bool {
    arg(bootargs(), "pci_ports") == Some("0")
}

/// `power_button=0`: the power button is left alone (docs/proxmox.md
/// step 3): not armed, never polled.
pub fn power_button_off() -> bool {
    arg(bootargs(), "power_button") == Some("0")
}

/// `kbd=0`: no PS/2 keyboard (`arch::kbd`): the controller is left alone.
pub fn kbd_off() -> bool {
    arg(bootargs(), "kbd") == Some("0")
}

/// `screen=0`: no console mirror on the screen (`drivers::screen`).
pub fn screen_off() -> bool {
    arg(bootargs(), "screen") == Some("0")
}

/// `log=console`: log messages keep going to the serial console after
/// boot (tests read them there). Default: the RAM log (CLI `log`).
pub fn log_to_console() -> bool {
    arg(bootargs(), "log") == Some("console")
}

/// `pstore=0`: no persistent log (`crate::pstore`): its RAM stays heap
/// (the negative control of the tests' previous-boot checks).
pub fn pstore_off() -> bool {
    arg(bootargs(), "pstore") == Some("0")
}

/// `bootlog=0`: keep no boot log (`console::boot_log_off`; the negative
/// control of `cli-test.sh`'s boot log checks).
pub fn bootlog_off() -> bool {
    arg(bootargs(), "bootlog") == Some("0")
}

/// `counter_check_s=N`: how often core 0 checks the other cores' counters
/// against its own again at run time (`smp::spawn_recheck`; 0 = only at
/// boot). Default 3600, but 0 on hardware whose cores read one counter
/// (aarch64): nothing to find there, and both cores spin for the check.
pub fn counter_check_s() -> u64 {
    let default = if crate::arch::timer::ONE_COUNTER && !virtual_machine() { 0 } else { 3600 };
    arg_u64(bootargs(), "counter_check_s").unwrap_or(default)
}

/// `counter_skew_ns=N`: every secondary core answers `smp`'s counter check
/// N ns ahead of its counter, so the check must report the cores as
/// differing (the smoke `boot` case's negative control; never in a router).
pub fn counter_skew_ns() -> u64 {
    arg_u64(bootargs(), "counter_skew_ns").unwrap_or(0)
}

/// Boot argument `cores=N`: use at most N cores (default: all, up to
/// `smp::MAX_CORES`). `cores=1` runs everything on the boot core (A/B tests).
pub fn cores() -> Option<usize> {
    arg_u64(bootargs(), "cores")
        .map(|c| c as usize)
        .filter(|&c| c >= 1)
}

/// Boot argument `ctl_core=0`: keep the datapath's control task `dp_ctl`
/// next to `dp_down` even with a core to spare (the layout before it got
/// core 0 to itself, docs/smp.md step 4; A/B tests and the lab's control).
pub fn ctl_core() -> bool {
    arg_u64(bootargs(), "ctl_core") != Some(0)
}

/// Boot argument `task_reuse=0`: every spawned task gets a new slot in
/// the executor's task list, as before 2026-12-06 (the list then grows by
/// three every hour: the boot selftest's negative control).
pub fn task_reuse() -> bool {
    arg_u64(bootargs(), "task_reuse") != Some(0)
}

/// `key=value` from the kernel command line.
/// The boot argument `key=value`'s value (works before [`load`]).
pub fn arg_of(key: &str) -> Option<&'static str> {
    arg(bootargs(), key)
}

fn arg<'a>(bootargs: &'a str, key: &str) -> Option<&'a str> {
    // `key=value` only: `lan=` must not match `lan_x=`.
    bootargs
        .split_whitespace()
        .find_map(|kv| kv.strip_prefix(key)?.strip_prefix('='))
}

/// `fw_recheck=0`: a new firewall policy leaves tracked connections alone
/// (`Forwarder::recheck` skipped): the negative control of the lab check.
pub fn fw_recheck() -> bool {
    arg_u64(bootargs(), "fw_recheck") != Some(0)
}

/// The `[ipv6]` section in effect.
pub fn get_ipv6() -> schema::Ipv6 {
    get().ipv6.clone()
}

/// The WAN's IPv6 default route: its next hop and the WAN's own address,
/// if it has one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wan6 {
    pub addr: Option<(Ipv6Addr, u8)>,
    pub gateway: Ipv6Addr,
}

/// The development override (docs/ipv6.md step 2b): `wan6_ip=addr/len`
/// and `wan6_gw=addr` (global or link-local).
fn wan6_static() -> Option<Wan6> {
    let args = bootargs();
    let ip = arg(args, "wan6_ip")?.parse::<schema::Cidr6>().ok()?;
    let gw = arg(args, "wan6_gw")?.parse::<Ipv6Addr>().ok()?;
    Some(Wan6 { addr: Some((ip.addr, ip.prefix)), gateway: gw })
}

/// The WAN's IPv6 default route, with `ipv6` on: the development boot
/// arguments, else the ISP's router learned by `net::wan6` (from its
/// Router Advertisement; on PPPoE while IPv6CP is up, the peer without
/// one). None: the networks' RAs offer no default route either (it would
/// be a black hole).
pub fn wan6() -> Option<Wan6> {
    if !ipv6() {
        return None;
    }
    let st = crate::net::wan6::state();
    // The WAN's global address: from the delegated prefix (RFC 7084
    // WAA-? allows one from the prefix; many ISPs give no IA_NA).
    let addr = st.as_ref().and_then(|s| s.prefix).and_then(|(p, l)| wan_address6(p, l)).map(|a| (a, 128));
    if matches!(wan_link(), WanLink::Pppoe(_)) {
        crate::net::wan6::ppp_link()?;
        let g = st.and_then(|s| s.gateway).or_else(crate::net::wan6::ppp_gateway)?;
        return Some(Wan6 { addr, gateway: g });
    }
    if let Some(s) = wan6_static() {
        return Some(s);
    }
    let g = st?.gateway?;
    Some(Wan6 { addr, gateway: g })
}

/// The router's own global address in a delegated prefix: `::1` in its
/// last /64, which no network gets ([`gua_router`]). None for a /64 (the
/// one /64 is the first network's).
pub fn wan_address6(prefix: Ipv6Addr, len: u8) -> Option<Ipv6Addr> {
    if len >= 64 {
        return None;
    }
    let p = schema::Cidr6::new(prefix, len).network();
    let last = (1u128 << (64 - u32::from(len))) - 1;
    Some(Ipv6Addr::from(u128::from(p) | (last << 64) | 1))
}

/// Prefix delegation runs on the WAN: IPv6 and `ipv6.dhcpv6_pd` on, no
/// development override (on PPPoE: once IPv6CP is up, `net::wan6`).
pub fn pd_wanted() -> bool {
    let c = get();
    c.ipv6.enabled
        && c.ipv6.dhcpv6_pd
        && wan6_static().is_none()
        && arg(bootargs(), "lan6_prefix").is_none()
}

/// AAAA (and ip6.arpa PTR) for the networks' DHCP clients from the IPv6
/// neighbors seen (default); `dns_aaaa=0`: not (the lab's negative control).
pub fn dns_aaaa() -> bool {
    arg(bootargs(), "dns_aaaa") != Some("0")
}

/// Ask for the last delegated prefix again after a restart (default);
/// `pd_keep=0`: not (the lab's negative control).
pub fn pd_keep() -> bool {
    arg(bootargs(), "pd_keep") != Some("0")
}

/// `lan6_prefix=addr/len` (development, with `ipv6` on): the delegated
/// prefix; network `i` (config order) gets `<prefix>:<i>::/64`, if it
/// fits (a /56 holds 256).
fn lan6_prefix() -> Option<schema::Cidr6> {
    if !ipv6() {
        return None;
    }
    arg(bootargs(), "lan6_prefix")?.parse::<schema::Cidr6>().ok().filter(|p| p.prefix <= 64)
}

/// The prefix delegated to the router, with `ipv6` on: `lan6_prefix`
/// (development), else the DHCPv6-PD one. The forwarder answers what of it
/// no network holds with destination unreachable (RFC 7084 WPD-5).
pub fn delegated6() -> Option<(Ipv6Addr, u8)> {
    match lan6_prefix() {
        Some(p) => Some((p.network(), p.prefix)),
        None if ipv6() => crate::net::wan6::state()?.prefix,
        None => None,
    }
}

/// The router's global address in network `index`'s /64 of the prefix:
/// `lan6_prefix` (development), else the delegated one; none if the
/// prefix holds fewer /64s.
pub fn gua_router(index: usize) -> Option<Ipv6Addr> {
    let (a, l) = delegated6()?;
    let p = schema::Cidr6::new(a, l);
    if p.prefix > 64 {
        return None;
    }
    // A prefix's /64s, less the last one (the WAN's own address,
    // [`wan_address6`]) when there are several.
    let bits = 64 - u32::from(p.prefix);
    let usable = if bits == 0 { 1 } else { (1u128 << bits) - 1 };
    if index as u128 >= usable {
        return None;
    }
    Some(Ipv6Addr::from(u128::from(p.network()) | ((index as u128) << 64) | 1))
}

/// `wan_mtu=N`: the Ethernet WAN's MTU (both families), instead of the
/// lease's; not for PPPoE, which negotiates its own.
pub fn wan_mtu() -> Option<u16> {
    arg_u64(bootargs(), "wan_mtu").filter(|m| (1280..=9000).contains(m)).map(|m| m as u16)
}

/// `lan_antispoof=0`: forwarded packets from a network with a source that
/// is not its own (IPv4 outside its subnet, IPv6 outside its /64s) are not
/// dropped: the negative control of the lab checks.
pub fn lan_antispoof() -> bool {
    arg_u64(bootargs(), "lan_antispoof") != Some(0)
}

/// `v6_unreachable=0`: the unused part of the delegated prefix goes out
/// the default route instead of being unreachable (RFC 7084 WPD-5): the
/// negative control of the lab check.
pub fn v6_unreachable() -> bool {
    arg_u64(bootargs(), "v6_unreachable") != Some(0)
}

/// `icmp6_ext=0`: forwarded ICMPv6 errors quoting extension headers (a
/// Packet Too Big about a fragment) are dropped as not understood, as
/// before 2026-12-01: the negative control of the lab check.
pub fn icmp6_ext() -> bool {
    arg_u64(bootargs(), "icmp6_ext") != Some(0)
}

/// `fw_martians=0`: forwarded IPv4 martians (0/8, 127/8, 169.254/16,
/// 240/4, multicast sources, unicast in broadcast frames) are not dropped:
/// the negative control of the lab check.
pub fn fw_martians() -> bool {
    arg_u64(bootargs(), "fw_martians") != Some(0)
}

/// `nat_keep_ports=0`: a LAN endpoint's shard by keyed hash only, so NAT
/// keeps its source port 1 time in 16, as before 2026-12-01 (`fwd`
/// `ShardHints::hashed_ports`): the negative control of the lab check.
pub fn nat_keep_ports() -> bool {
    arg_u64(bootargs(), "nat_keep_ports") != Some(0)
}

/// `ip_ids=0`: the router's own IPv4 datagrams that may be fragmented
/// (UDP, TCP, echo, the WireGuard outer header) keep identification 0, as
/// before 2026-12-01: the negative control of the lab check.
pub fn ip_ids() -> bool {
    arg_u64(bootargs(), "ip_ids") != Some(0)
}

/// `wan_antispoof=0`: WAN packets with a source in our own networks (or
/// loopback) are not dropped: the negative control of the lab check.
pub fn wan_antispoof() -> bool {
    arg_u64(bootargs(), "wan_antispoof") != Some(0)
}

/// Forward IP fragments through NAT and the firewall (`fwd::frag`);
/// boot argument `fw_frag=0` drops them as before (the lab's negative
/// control).
pub fn fw_fragments() -> bool {
    arg_u64(bootargs(), "fw_frag") != Some(0)
}

/// `ct_bench=1`: time conntrack operations on a full synthetic table at
/// boot (`selftest::conntrack_bench`), for the target CPU's numbers.
pub fn ct_bench() -> bool {
    arg_u64(bootargs(), "ct_bench") == Some(1)
}

/// `rtc_lab_phase=N` (lab, 1–999): the first RTC write puts its tick N ms
/// into the second, later ones leave out the divider reset, so QEMU keeps
/// that phase as the apu4's FCH keeps its own (`wallclock::RtcSync`).
pub fn rtc_lab_phase_ms() -> Option<u64> {
    arg_u64(bootargs(), "rtc_lab_phase").filter(|ms| (1..1000).contains(ms))
}

/// `rtc_fixed_phase=0` (lab): never conclude that a write cannot move the
/// RTC's phase (the negative control: such a clock is rewritten until the
/// cap of missed writes).
pub fn rtc_fixed_phase() -> bool {
    arg_u64(bootargs(), "rtc_fixed_phase") != Some(0)
}

/// `auth_bench=1`: time one PBKDF2 password check at boot
/// (`selftest::auth_bench`), what a login with a new password costs.
pub fn auth_bench() -> bool {
    arg_u64(bootargs(), "auth_bench") == Some(1)
}

/// `fwd_bench=N`: time the per-packet forwarding path (forwarder, VLAN
/// tag, each queue kind) on synthetic flows at boot, N rounds (1–50;
/// `selftest::forward_bench`), for build-flag, offload and queue A/B tests.
pub fn fwd_bench() -> Option<usize> {
    arg_u64(bootargs(), "fwd_bench").map(|n| n.clamp(1, 50) as usize)
}

/// `wg_bench=N`: time WireGuard's crypto at boot, N rounds (1–50;
/// `selftest::wg_bench`): the go/no-go measurement of docs/wireguard.md §8.
pub fn wg_bench() -> Option<usize> {
    arg_u64(bootargs(), "wg_bench").map(|n| n.clamp(1, 50) as usize)
}

/// `heap=list`: the first-fit linked-list allocator instead of talc
/// (`mm::heap`): `heap_bench`'s control and a fallback. Read before the
/// heap exists: no allocation.
pub fn heap_list() -> bool {
    bootargs().split_ascii_whitespace().any(|a| a == "heap=list")
}

/// `install=1`: run the installer (docs/install.md, `crate::install`)
/// instead of the router.
pub fn install() -> bool {
    arg(bootargs(), "install") == Some("1")
}

/// `install_target=<PCI address>` (e.g. `00:04.0`): the installer writes
/// that disk without asking (unattended installs, tests).
pub fn install_target() -> Option<&'static str> {
    arg(bootargs(), "install_target")
}

/// `install_keep=0`: the installer does not carry the target's config over
/// (the image's config, or defaults, are used).
pub fn install_keep() -> bool {
    arg(bootargs(), "install_keep") != Some("0")
}

/// `install_data=0`: the installer makes no data partition in the free
/// space after the store (docs/data-partition.md §5.1).
pub fn install_data() -> bool {
    arg(bootargs(), "install_data") != Some("0")
}

/// Where `kexec` (in-RAM and persistent upgrades) loads the next kernel,
/// if it is position independent (docs/uefi-and-pie.md).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KexecBase {
    /// This physical address (`kexec_base=0x...`, hex).
    At(u64),
    /// A random free place other than the link address (`kexec_base=random`):
    /// the upgrade test's proof that the kernel runs anywhere.
    Random,
}

/// `kexec_base=`: none (or unparsable) = the link address, as before.
pub fn kexec_base() -> Option<KexecBase> {
    match arg(bootargs(), "kexec_base")? {
        "random" => Some(KexecBase::Random),
        v => u64::from_str_radix(v.strip_prefix("0x")?, 16).ok().map(KexecBase::At),
    }
}

/// `module_carve=0`: the heap does not leave the boot module out
/// (`mm::heap::regions`), the negative control of docs/install.md §3.2:
/// Limine puts the module right after the kernel, so the heap overwrites
/// it and its hash fails. Lab only. Read before the heap exists.
pub fn module_carve() -> bool {
    !bootargs().split_ascii_whitespace().any(|a| a == "module_carve=0")
}

/// `heap_bench=N` (N ≥ 1): time heap operations and a conntrack expiry
/// pass on the fresh heap, then again with N small holes in front of the
/// free space (`selftest::heap_bench`): what fragmentation costs on this
/// CPU. `heap_bench=1` (one hole) is its negative control.
pub fn heap_bench() -> Option<usize> {
    arg_u64(bootargs(), "heap_bench").filter(|&n| n >= 1).map(|n| n as usize)
}

/// Connections one host may initiate (`conn_per_host=N`, `0` = no limit):
/// default a quarter of the table, so one host never takes it all.
pub fn conn_per_host(table: usize) -> usize {
    arg_u64(bootargs(), "conn_per_host").map_or(table / 4, |n| n as usize)
}

/// Split packets without DF that exceed the egress MTU (RFC 791); boot
/// argument `fw_split=0` drops them as `too-big` (the lab's negative
/// control).
pub fn fw_split() -> bool {
    arg_u64(bootargs(), "fw_split") != Some(0)
}

/// The forwarder's neighbor entries: lifetime in ms (boot argument
/// `neigh_secs=`, default `fwd::neigh::REACHABLE_MS`; tests shorten it)
/// and whether entries in use are probed at its end instead of dropped
/// (`neigh_probe=0`: dropped, as before 2026-11-22, the lab's negative
/// control).
pub fn neigh_timing() -> (u64, bool) {
    let ms = arg_u64(bootargs(), "neigh_secs").filter(|&s| s > 0).map_or(fwd::neigh::REACHABLE_MS, |s| s * 1000);
    (ms, arg_u64(bootargs(), "neigh_probe") != Some(0))
}

/// The router's IGMP / MLD reports for its groups (`net::groups`); boot
/// argument `groups=0` sends none: the lab's negative control for the
/// mDNS join checks.
pub fn groups_on() -> bool {
    arg_u64(bootargs(), "groups") != Some(0)
}

/// Packets held per neighbor being resolved (`fwd::neigh::MAX_PENDING`;
/// boot argument `neigh_pending=0`: none, the first packet to an unknown
/// neighbor is dropped, the lab's negative control for first contact).
pub fn neigh_pending() -> usize {
    arg_u64(bootargs(), "neigh_pending").map_or(fwd::neigh::MAX_PENDING, |n| n as usize)
}

/// RX interrupt moderation of port `port`: the minimum time between two
/// RX interrupts of its NIC, in µs (igb `EITR0`; config
/// `port.<name>.rx_moderation_us`, boot argument `igb_itr_us=` for every
/// port, `0` = none, at most 8191; default 0). The NIC still interrupts at
/// once for a packet that arrives after a quiet interval, so sparse traffic
/// is not delayed; under load the interrupt rate is capped at 1/interval
/// (docs/igb-interrupt-moderation.md). Applied live: svc stores it in
/// `PortShared::rx_moderation_us` after a save, the link poll writes it.
pub fn rx_moderation_us(port: &str) -> u32 {
    get().port(port).rx_moderation_us.min(schema::MAX_RX_MODERATION_US)
}

/// TX-completion interrupt moderation of port `port`, µs (igb `EITR1`,
/// only with a TX vector; config `port.<name>.tx_moderation_us`, default
/// 0 = none). Applied live like [`rx_moderation_us`].
pub fn tx_moderation_us(port: &str) -> u32 {
    get().port(port).tx_moderation_us.min(schema::MAX_RX_MODERATION_US)
}

/// The WAN's link layer is the datapath's (ARP / ND for the WAN address,
/// the gateway resolved: docs/local-stack.md step 2) on a DHCP or static
/// WAN; PPPoE has none.
pub fn wan_ip_only(link: &WanLink) -> bool {
    !matches!(link, WanLink::Pppoe(_))
}

/// The datapath's ARP / ND answers on the LANs (`fwd::nd::Config`):
/// `nd_unicast=0` ignores unicast NS (as smoltcp did), `na_router=0`
/// clears the Router flag in NAs; both negative controls of the lab.
pub fn nd_config() -> fwd::nd::Config {
    fwd::nd::Config {
        unicast_ns: arg_u64(bootargs(), "nd_unicast") != Some(0),
        router: arg_u64(bootargs(), "na_router") != Some(0),
    }
}

/// The clients' IPv6 addresses for the Clients page and AAAA names
/// (`net::services`): how often the router solicits each lease's EUI-64
/// address and the known addresses about to be forgotten, in seconds
/// (boot argument `client6_probe=`, default 300; `0` = never, the lab's
/// negative control; the lab shortens it).
pub fn client6_probe_ms() -> u64 {
    arg_u64(bootargs(), "client6_probe").unwrap_or(300).saturating_mul(1000)
}

/// `wg_flows=0`: every packet into the WireGuard tunnel gets its peer's
/// one flow and host hash, so CAKE sees one flow per peer (as Linux's
/// qdisc does with the encrypted packets): the lab's negative control of
/// the CAKE-through-the-tunnel check (docs/wireguard.md §3).
pub fn wg_flows() -> bool {
    arg_u64(bootargs(), "wg_flows") != Some(0)
}

/// Addresses learned from duplicate address detection probes (the
/// datapath's ND snoop); boot argument `client6_dad=0` ignores them, the
/// lab's negative control.
pub fn client6_dad() -> bool {
    arg_u64(bootargs(), "client6_dad") != Some(0)
}

/// The management interface refuses DNS-rebound `Host`s and cross-site
/// requests (`proto_http::check_browser_origin`, docs/security-audit.md);
/// boot argument `mgmt_origin=0` turns that off (the lab's negative control).
pub fn mgmt_origin() -> bool {
    arg_u64(bootargs(), "mgmt_origin") != Some(0)
}

/// The management interface keeps a connection slot free per network by
/// cutting idle connections (`net::mgmt`, docs/security-audit.md §5 item
/// 6); boot argument `mgmt_evict=0` turns that off (the lab's negative
/// control).
pub fn mgmt_evict() -> bool {
    arg_u64(bootargs(), "mgmt_evict") != Some(0)
}

/// An event stream whose reader takes nothing for 15 s is cut (`net::mgmt`,
/// docs/web-ui.md §6 step 7); boot argument `events_stall=0` keeps it (the
/// lab's negative control).
pub fn events_stall() -> bool {
    arg_u64(bootargs(), "events_stall") != Some(0)
}

/// The management interface sends a `Content-Security-Policy` and the other
/// security headers (`proto_http::csp`, docs/security-audit.md §5 item 13);
/// boot argument `mgmt_csp=0` leaves them out (the lab's negative control).
pub fn mgmt_csp() -> bool {
    arg_u64(bootargs(), "mgmt_csp") != Some(0)
}

/// DNS over TCP keeps a connection slot listening per network by aborting
/// one when all are taken (`net::dns_tcp`, docs/security-audit.md §5 item
/// 14); boot argument `dns_tcp_evict=0` turns that off (the lab's negative
/// control).
pub fn dns_tcp_evict() -> bool {
    arg_u64(bootargs(), "dns_tcp_evict") != Some(0)
}

/// The forwarder passes UDP to the router's client range only to bound
/// ports (`fwd::forwarder::ClientPorts`); boot argument `fw_client_ports=0`
/// passes the whole range from anyone, as before (the lab's negative
/// control: unbound ports answer with port unreachable again).
pub fn fw_client_ports() -> bool {
    arg_u64(bootargs(), "fw_client_ports") != Some(0)
}

/// UDP to a router port nobody bound is dropped silently (`net::local`);
/// boot argument `udp_unbound_drop=0` answers it with an ICMP port
/// unreachable instead (the lab's negative control for its unbound-port
/// checks).
pub fn udp_unbound_drop() -> bool {
    arg_u64(bootargs(), "udp_unbound_drop") != Some(0)
}

/// TCP to a router port nobody listens on gets a RST (`proto_tcp`, RFC
/// 9293); boot argument `tcp_rst=0` drops it silently instead (the lab's
/// negative control for its closed-port check).
pub fn tcp_rst() -> bool {
    arg_u64(bootargs(), "tcp_rst") != Some(0)
}

/// Upstream DNS queries over UDP leave from a fresh random port each
/// (`net::services`, RFC 5452); boot argument `dns_port_random=0` keeps one
/// port for the whole boot, as before (the lab's negative control).
pub fn dns_port_random() -> bool {
    arg_u64(bootargs(), "dns_port_random") != Some(0)
}

/// The router's own DNS domains (`dns.domain` and the networks' own):
/// names under them may reach the management interface as `Host`.
pub fn local_domains() -> Vec<String> {
    let c = get();
    let mut v = alloc::vec![c.dns.domain.clone()];
    for n in &c.networks {
        let d = n.domain(&c.dns);
        if !v.iter().any(|x| x.eq_ignore_ascii_case(d)) {
            v.push(String::from(d));
        }
    }
    v
}

/// DNS over TCP from clients (port 53, RFC 7766); boot argument
/// `dns_tcp=0` serves UDP only (the lab's negative control).
pub fn dns_tcp() -> bool {
    arg_u64(bootargs(), "dns_tcp") != Some(0)
}

/// Truncated upstream answers asked again over TCP (`net::dns_up_tcp`);
/// `dns_up_tcp=0`: the truncated answer goes to the client (the lab's
/// negative control).
pub fn dns_up_tcp() -> bool {
    arg_u64(bootargs(), "dns_up_tcp") != Some(0)
}

fn arg_u64(bootargs: &str, key: &str) -> Option<u64> {
    arg(bootargs, key).and_then(|v| v.parse().ok())
}

/// Shaping (docs/bufferbloat-cake.md): `[shaping]`, or boot arguments in
/// kbit/s: `shape_up=42000` (WAN egress), `shape_down=50000` (the WAN
/// ingress stage: what arrives from the WAN, before it is forwarded; with
/// `shape_ingress=0`, a boot argument for A/B tests, LAN egress as before
/// M10, which caps traffic between networks too), `shape_overhead=38` (bytes per packet,
/// default 0), `ecn_up=0|1` / `ecn_down=0|1` (ECN marking instead of
/// dropping, per direction; default up off, down on; `ecn=` sets both),
/// `qdisc=cake|fq_codel|codel` (egress AQM, default `cake`; `codel` = one
/// queue, for A/B tests) and
/// `isolation=triple-isolate|dual-srchost|dual-dsthost|flows` (CAKE's
/// fairness, default `triple-isolate`) and `queue_ms=` (a shaped queue's
/// limit as time at its rate, default 100; `0` = the fixed limit) and
/// `ack_filter=0|1` (CAKE's ACK filter on the upload, default off) and
/// `queue_pkts=` (every queue's packet limit, boot argument only, default
/// [`QUEUE_PACKETS`]: the lab's negative control is the old `384`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AqmKind {
    Cake,
    FqCodel,
    /// FQ-CoDel with one queue: plain CoDel.
    Codel,
}

#[derive(Clone, Copy, Debug)]
pub struct Qos {
    pub up_kbit: Option<u64>,
    pub down_kbit: Option<u64>,
    pub overhead: u32,
    /// ECN marking in the AQM, per direction. Default (as OpenWrt's SQM):
    /// **off for upload** (WAN egress): the senders are local, a drop costs
    /// one retransmission on a short path and works on every path, while
    /// marks can be bleached on the way (seen on the developer's line,
    /// docs/bufferbloat-cake.md); **on for download** (LAN egress), where a
    /// mark saves data that already crossed the bottleneck.
    pub ecn_up: bool,
    pub ecn_down: bool,
    pub aqm: AqmKind,
    pub isolation: qdisc::cake::Isolation,
    /// The WAN is VLAN-tagged: its frames are 4 bytes longer on the wire
    /// than the qdisc sees (the tag is added after it, in
    /// `datapath::flush_port`), so the upload shaper adds them to
    /// `overhead`. `shape_overhead` must not include the tag.
    pub wan_vlan: bool,
    /// The WAN runs PPPoE: 8 more bytes per frame (PPPoE header and PPP
    /// protocol, added in `datapath::flush_port`), likewise added.
    pub wan_pppoe: bool,
    /// The download is shaped in the WAN ingress stage (default), not on
    /// LAN egress (boot argument `shape_ingress=0`; fixed at boot).
    pub ingress: bool,
    /// The ingress shaper's failsafe and charge cap (`qdisc::shaper`); off
    /// only for the lab's negative control (boot argument
    /// `ingress_failsafe=0`, `LAB_FLOOD=1`).
    pub ingress_failsafe: bool,
    /// A shaped queue's limit as time at its rate (ms); 0 = fixed.
    pub queue_ms: u32,
    /// CAKE's ACK filter on WAN egress (the upload) only.
    pub ack_filter: bool,
    /// Every queue's packet limit (boot argument `queue_pkts=`, fixed at
    /// boot; default [`QUEUE_PACKETS`]). The byte limits' ceiling is this
    /// many full frames.
    pub queue_pkts: usize,
}

/// A queue's packet limit unless `queue_pkts=` says otherwise. Large
/// enough that a download from hundreds of peers (a torrent swarm, small
/// packets) fills `queue_ms` of time before the packet count: with the
/// old 384 a 98 Mbit/s queue of ~800 B packets held only ~25 ms, and
/// overflow drops instead of the AQM decided (seen on the apu4,
/// 2026-11-21; lab check `LAB_SWARM=1`, negative control `queue_pkts=384`).
pub const QUEUE_PACKETS: usize = 2048;

pub fn qos() -> Qos {
    let c = get();
    let s = &c.shaping;
    Qos {
        up_kbit: s.up_kbit,
        down_kbit: s.down_kbit,
        overhead: s.overhead,
        ecn_up: s.ecn_up,
        ecn_down: s.ecn_down,
        aqm: match s.qdisc {
            schema::Qdisc::Cake => AqmKind::Cake,
            schema::Qdisc::FqCodel => AqmKind::FqCodel,
            schema::Qdisc::Codel => AqmKind::Codel,
        },
        isolation: match s.isolation {
            schema::Isolation::Triple => qdisc::cake::Isolation::Triple,
            schema::Isolation::DualSrcHost => qdisc::cake::Isolation::DualSrcHost,
            schema::Isolation::DualDstHost => qdisc::cake::Isolation::DualDstHost,
            schema::Isolation::Flows => qdisc::cake::Isolation::Flows,
        },
        wan_vlan: c.wan.vlan.is_some(),
        wan_pppoe: c.wan.mode == schema::WanMode::Pppoe,
        ingress: arg_u64(bootargs(), "shape_ingress") != Some(0),
        ingress_failsafe: arg_u64(bootargs(), "ingress_failsafe") != Some(0),
        queue_ms: s.queue_ms,
        ack_filter: s.ack_filter,
        queue_pkts: arg_u64(bootargs(), "queue_pkts").map_or(QUEUE_PACKETS, |n| (n as usize).clamp(16, QUEUE_PACKETS)),
    }
}

impl Qos {
    /// The shaper of a port's egress: the WAN (`up`) at the upload rate;
    /// the LAN only with `shape_ingress=0`, at the download rate. Unset =
    /// not shaped.
    pub fn port_rate(&self, up: bool) -> Option<qdisc::shaper::Rate> {
        if up {
            self.rate(self.up_kbit, self.wan_encap())
        } else if self.ingress {
            None
        } else {
            self.rate(self.down_kbit, 0)
        }
    }

    /// The WAN ingress stage's shaper: the download rate. It sees frames
    /// with the WAN's VLAN tag and PPPoE header already removed, so their
    /// bytes are added like on the upload. `None` = no ingress stage
    /// (unshaped, or `shape_ingress=0`).
    pub fn ingress_rate(&self) -> Option<qdisc::shaper::Rate> {
        if self.ingress {
            self.rate(self.down_kbit, self.wan_encap())
        } else {
            None
        }
    }

    /// Bytes per frame on the WAN that the qdiscs do not see.
    fn wan_encap(&self) -> u32 {
        let mut tag = 0;
        if self.wan_vlan {
            tag += fwd::wire::VLAN_HDR as u32;
        }
        if self.wan_pppoe {
            tag += proto_pppoe::wire::SESSION_OVERHEAD as u32;
        }
        tag
    }

    /// Byte limit of a queue shaped at `rate`: what it sends in
    /// `queue_ms` (`qdisc::shaper::Rate::queue_limit_bytes`), at least
    /// `min`, at most `max` (the fixed limit). Unshaped queues, and
    /// `queue_ms = 0`, keep `max`.
    pub fn queue_limit(&self, rate: Option<qdisc::shaper::Rate>, min: usize, max: usize) -> usize {
        match rate {
            Some(r) if self.queue_ms > 0 => {
                r.queue_limit_bytes(self.queue_ms as u64 * 1_000_000, min, max)
            }
            _ => max,
        }
    }

    fn rate(&self, kbit: Option<u64>, encap: u32) -> Option<qdisc::shaper::Rate> {
        kbit.map(|k| qdisc::shaper::Rate {
            overhead: self.overhead + encap,
            ..qdisc::shaper::Rate::kbit(k)
        })
    }
}

/// Hybrid-idle spin window (docs/bufferbloat-cake.md §3.2). Under QEMU on
/// macOS/HVF an idle vCPU wakes from `wfi` up to ~3 ms late (measured,
/// roughly 25 % of the sleep, capped at ~3 ms), so deadlines closer than
/// 4 ms are spun out and longer sleeps wake 4 ms early. Real hardware wakes
/// in microseconds: no spinning, and so does KVM (Proxmox, N100, 2026-12-02:
/// ping RTTs through the router no worse at 0 than at 4 ms, while 4 ms cost
/// 9 % of a host core idle; docs/proxmox.md step 2). Other hypervisors keep
/// 4 ms (unmeasured). Override: boot argument `idle_spin_us=N`.
/// A platform tuning knob, so a boot argument only (not in `config.toml`).
pub fn idle_spin_window(virtual_machine: bool, kvm: bool, bootargs: &str) -> core::time::Duration {
    if let Some(us) = arg_u64(bootargs, "idle_spin_us") {
        return core::time::Duration::from_micros(us);
    }
    if virtual_machine && !kvm {
        core::time::Duration::from_micros(4_000)
    } else {
        core::time::Duration::ZERO
    }
}
