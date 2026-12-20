//! Management web interface: HTTP on port 80 (`proto_tcp` ↔ `proto_http`).
//!
//! - `GET /`: the page (`mgmt.html`, compiled in, gzipped when the browser
//!   accepts it): a login screen first when a password exists, then the
//!   interface, which polls
//! - `GET /api/status`: JSON (interfaces, link, qdisc, DHCP leases, memory)
//! - `GET /api/info`: `{auth}`, without auth: whether a password exists
//!   (the page shows its login screen then). Nothing else is public.
//! - `POST /api/upgrade`: body = a kernel ELF; streamed straight into the
//!   staging area (`mm::heap::take_staging`), checked (`crate::upgrade`,
//!   optional `X-Image-CRC32` header), then the network task hands over to
//!   it in RAM. `X-Cmdline` replaces the kernel command line for the new
//!   kernel (default: keep the current one).
//! - `POST /api/upgrade/persist`: the same upload and checks, then the
//!   kernel is written to the store's `images` area as a trial and the
//!   router reboots into it (`crate::upgrade`, docs/upgrades.md). The
//!   stored kernel boots with the boot partition's command line, so
//!   `X-Cmdline` is refused. `POST /api/upgrade/confirm` keeps it; `POST
//!   /api/upgrade/revert`, or no confirm within `config::trial_secs`,
//!   erases it and reboots into the previous kernel. While a trial kernel
//!   runs, no upgrade and no config save is accepted (a config saved by a
//!   newer kernel might not be readable by the one a rollback returns to).
//! - `POST /api/reboot`: firmware reset.
//! - `GET /api/config` (TOML, export) and `GET /api/config.json` (the
//!   page's form): the configuration without boot-argument overrides
//!   (`config::base`).
//! - `GET /api/config/effective` (TOML) and `/api/config/effective.json`:
//!   the config in effect, boot arguments applied (`config::get`): what
//!   to save to move boot arguments into the stored config.
//! - `POST /api/config`: body = `config.toml`, or JSON with
//!   `Content-Type: application/json`; parsed and validated
//!   (`crates/config`; 422 with the message and, for inconsistencies, the
//!   `issues` with their paths), saved to the store by the services task
//!   (`crate::store`, canonical TOML from the parsed structs), then
//!   applied live (`net::svc`); only a trial reboots. 501 without a store.
//! - **Trials** (docs/config-and-storage.md §6): a save that changes the
//!   LAN address or management settings (`Config::needs_trial`) is stored
//!   as a trial. The next boot runs it; `POST /api/config/confirm` keeps it,
//!   `POST /api/config/revert` or no confirm within `config::trial_secs`
//!   erases it and reboots into the previous record. No save while a trial
//!   is pending (it would overwrite the only confirmed record).
//!
//! - `GET /api/backup` (Basic auth only: the password, not a session): the
//!   full backup, config with secrets + DHCP leases (docs/backup.md).
//!   `POST /api/restore/check`: what restoring the body would do;
//!   `POST /api/restore[?then=poweroff]`: store it, then reboot into it (a
//!   trial like `POST /api/config`), or stored for good and powered off.
//! - `GET /api/log`: the RAM log's tail as JSON (`{ram, dropped, text}`),
//!   always with auth: it names hosts and addresses. `GET /api/log/boot`:
//!   the boot log (`{off, took_ms, dropped, text}`, `took_ms` null while
//!   booting); `GET /api/log/prev`: the previous boot's log (`{state: ok |
//!   none | off, summary, seq, build, end, written, fatal, text}`), same auth.
//! - `POST /api/login` (Basic auth, the page's login screen): a session
//!   token (`{ok, token}`), sent as `Authorization: Bearer <token>`; it
//!   lasts while used at least every 12 h. `POST /api/logout` ends it.
//! - Requests with `X-Leatos-UI: 1` (the page's own) get a 401 without
//!   `WWW-Authenticate`, so the browser shows the page's login screen
//!   instead of its own password dialog.
//!
//! With a password, everything but the page itself and `/api/info` needs
//! auth, status and config reads included (as in OpenWrt's LuCI); without
//! one, reads are public and changes refused. Auth is a session token, or
//! HTTP Basic (user `admin`, scripts) with the password from the
//! `mgmt_pass=` boot argument or else the config's `mgmt.password_hash`
//! (PBKDF2-SHA256, checked once per login; scripts' repeats are cached).
//! Wrong passwords back off their source only (an IPv4 address or an IPv6
//! /64: 1 s, doubling per failure in a row, at most 30 s; `auth::Throttle`),
//! and PBKDF2 checks are limited to 4 per second in all (a password that
//! already verified needs none); 429 otherwise. Each network has 8
//! connection slots, one always kept listening: when the last is taken, a
//! connection whose request head has not arrived goes (the source holding
//! the most slots, oldest first), and a head must arrive within 5 s
//! (docs/security-audit.md §5 item 6; `/api/status` `mgmt.throttle`). A
//! saved `mgmt.password` (clear text, from the form or the CLI) is hashed
//! before it is stored, and ends all sessions.
//! Before routing or auth, [`check_origin`] refuses what only a browser
//! made to by another site sends (docs/security-audit.md §5): a `Host`
//! that is neither an address nor a name in the router's DNS domains
//! (DNS rebinding: 421) and a non-GET whose `Origin` is not that `Host`,
//! or whose `Sec-Fetch-Site` is cross-site (CSRF with cached Basic
//! credentials: 403). Scripts send neither header and pass; counters in
//! `/api/status` `mgmt.refused`; `mgmt_origin=0` turns it off.
//! Listens on the LAN; on the WAN too only with `mgmt=wan` (development:
//! a router's management belongs on the LAN). Plain HTTP: the password
//! crosses the network unencrypted, acceptable on a lab network only.
//!
//! Each connection serves one request (`Connection: close`). A response is
//! queued whole; the socket is closed once it is sent.

use crate::net::{datapath, stack};
use crate::net::services::LanServices;
use crate::net::shared::Shared;
use crate::net::svc::HostIf;
use crate::upgrade::{self, Prepared};
use crate::{config, println, timer};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use config_store::{RecordHeader, Slot};
use proto_http::{Error as HttpError, Head, Method, Parser, json_str, response};
use qdisc::Qdisc;
use proto_tcp::{Handle as SocketHandle, Socket, State as TcpState};

const PORT: u16 = 80;
/// Login sessions at once, and how long one lasts unused.
const SESSIONS: usize = 8;
const SESSION_IDLE_MS: u64 = 12 * 3600 * 1000;
/// Connection slots per network (docs/security-audit.md §5 item 6: one
/// listening socket is always kept free, see [`Mgmt::keep_one_listening`]).
const LAN_SOCKETS: usize = 8;
const WAN_SOCKETS: usize = 4;
const RX_BUF: usize = 64 * 1024;
const TX_BUF: usize = 16 * 1024;
const MAX_HEAD: usize = 8 * 1024;
/// Bodies of requests other than an upload are read and ignored, up to this.
const MAX_SMALL_BODY: usize = 64 * 1024;
/// A connection that takes longer is aborted (uploads get more time).
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
/// Until the request head (line + headers) is in: a client that sends it
/// slowly or not at all gives its slot back sooner (slowloris).
const HEAD_TIMEOUT: Duration = Duration::from_secs(5);
/// Sources whose wrong passwords are remembered, and PBKDF2 checks per
/// second for all of them ([`auth::Throttle`]).
const THROTTLE_SOURCES: usize = 64;
const HASH_CHECKS_PER_SEC: u32 = 4;
const UPLOAD_TIMEOUT: Duration = Duration::from_secs(120);
/// After the response to an upgrade/reboot: wait at most this long for the
/// client to receive it before acting anyway.
const FLUSH_TIMEOUT: Duration = Duration::from_millis(1000);
/// After our response is fully sent and acknowledged, the peer gets this
/// long to close; then the socket is aborted (a client that stopped an
/// upload early can leave the connection half-open).
const LINGER: Duration = Duration::from_secs(2);
/// Event streams (`GET /api/events`) at once per link: a LAN link has 8
/// connection slots, the WAN's 4; more are refused (503: the page polls).
const LAN_STREAMS: usize = 3;
const WAN_STREAMS: usize = 2;
/// A stream whose line has not gone into the socket for this long is cut
/// (`events_stall=0`: never, the lab's control): a stalled reader holds a
/// slot, never memory (one line at a time).
const STREAM_STALL: Duration = Duration::from_secs(15);
const PAGE: &str = include_str!("mgmt.html");
/// The page gzipped by `build.rs`, for browsers that accept it (docs/web-ui.md
/// §6 step 5): about a quarter of the bytes to send. The CSP hash and
/// `PAGE_ID` stay those of `PAGE`, which is what it unpacks to.
const PAGE_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/mgmt.html.gz"));
/// FNV-1a of the page, `/api/status` `page`: an open page reloads itself when
/// the router serves a different one (an upgrade). The build id cannot tell:
/// every uncommitted build is `<commit>-dirty`.
const PAGE_ID: u32 = {
    let b = PAGE.as_bytes();
    let mut h: u32 = 0x811c_9dc5;
    let mut i = 0;
    while i < b.len() {
        h ^= b[i] as u32;
        h = h.wrapping_mul(0x0100_0193);
        i += 1;
    }
    h
};
/// The page's `Content-Security-Policy` (its script's SHA-256), made on the
/// first request.
static PAGE_CSP: spin::Once<String> = spin::Once::new();
/// `GET /api/log`: at most this much of the RAM log's tail (all of it).
const LOG_MAX: usize = 64 * 1024;

/// Listening sockets on each network that reaches the web interface and
/// has none yet (`LAN_SOCKETS` per link). Returns the networks' names.
fn add_lan_sockets(conns: &mut Vec<Conn>, ifs: &mut [HostIf], links: &[usize]) -> Vec<String> {
    let nets = config::networks();
    let mut on = Vec::new();
    for (net, &link) in nets.iter().zip(links) {
        if !net.mgmt || conns.iter().any(|c| c.ifx == link) {
            continue;
        }
        for _ in 0..LAN_SOCKETS {
            conns.push(Conn::new(link, ifs[link].tcp.add(tcp_socket())));
        }
        on.push(net.name.clone());
    }
    // WireGuard's peers on the tunnel's link (the last), when their zone
    // reaches the web interface (docs/wireguard.md §7: on 10.99.0.1).
    let c = config::get();
    let tunnel = ifs.len() - 1;
    if let Some(w) = &c.wireguard
        && tunnel > 0
        && c.zone(&w.zone).is_some_and(|z| z.reaches_mgmt())
        && !conns.iter().any(|x| x.ifx == tunnel)
    {
        for _ in 0..LAN_SOCKETS {
            conns.push(Conn::new(tunnel, ifs[tunnel].tcp.add(tcp_socket())));
        }
        on.push(String::from("wireguard"));
    }
    on
}

/// What the network task must do after [`Mgmt::step`].
pub enum Action {
    /// Stop the devices and enter the prepared kernel.
    Exec(&'static mut [u8], Prepared, String),
    Reboot,
    /// The power button (ACPI): as a reboot, then ACPI S5.
    PowerOff,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Route {
    Index,
    /// Public: whether a password exists.
    Info,
    Status,
    /// `GET /api/events[?leases=0]`: the status as a stream of lines (docs/web-ui.md §6 step 7).
    Events,
    Upgrade,
    UpgradePersist,
    UpgradeConfirm,
    UpgradeRevert,
    Reboot,
    ConfigGet,
    ConfigJson,
    /// The config in effect: stored or defaults, plus boot arguments.
    EffectiveGet,
    EffectiveJson,
    ConfigPut,
    ConfigConfirm,
    ConfigRevert,
    /// The full backup (`net::backup`).
    Backup,
    RestoreCheck,
    Restore {
        power_off: bool,
    },
    /// Credentials check for the page's login form.
    Login,
    Logout,
    /// Fetch every DNS blocklist now (`net::blocklist`).
    BlockUpdate,
    /// `GET /api/dns/block/test?name=…[&network=…]`: is it blocked.
    BlockTest,
    Log,
    /// The boot log (`console::boot_log`).
    LogBoot,
    /// The previous boot's log (`pstore::previous`).
    LogPrev,
    /// Every disk's raw health data (docs/disk-health.md); logged in only.
    DiskRaw,
    /// Every disk's health, parsed.
    Disk,
    /// Start a self-test on the store disk: extended or short.
    DiskSelfTest(bool),
    /// `POST /api/storage/data/{create,format}[/confirm]`: the data
    /// partition (docs/data-partition.md §5.2): the plan, or with
    /// `/confirm` (within a minute of it) written.
    Storage(cli::StorageArg),
    /// `GET /api/log/disk[?before=SEQ]`: a page of the log saved on the
    /// data partition (a store op: `svc` reads it).
    LogDisk(Option<u64>),
}

/// Work for the store, done by the services task (it may take a while and
/// must not block this state machine): [`Mgmt::take_op`], then
/// [`Mgmt::op_done`].
pub enum StoreOp {
    /// Write a new `config` record (`flags`: trial or not); without a
    /// trial, the services task then applies `cfg` live.
    Save {
        toml: String,
        flags: u32,
        /// Reboot into it instead of applying it live: a trial, or a
        /// change to the networks (`Config::needs_reboot`).
        reboot: bool,
        cfg: alloc::boxed::Box<config::schema::Config>,
    },
    /// Write a backup's leases and config, then reboot or power off.
    Restore {
        backup: alloc::boxed::Box<backup::Backup>,
        /// The config's record: a trial or not.
        flags: u32,
        power_off: bool,
    },
    /// Write a kernel ELF to the `images` area as a trial (then reboot).
    SaveImage(Vec<u8>),
    /// Clear the trial flags of this boot's record in an area (`config`
    /// or `images`).
    Confirm(&'static str, Slot, RecordHeader),
    /// Erase this boot's trial record in an area.
    Revert(&'static str, Slot),
    /// Start a background self-test on the store disk (extended or short;
    /// docs/disk-health.md §2.4).
    SelfTest(bool),
    /// Create or format the data partition (`datapart::run`).
    Data(cli::StorageArg),
    /// Read a page of the saved log (`datapart::log_disk_json`): the
    /// result is the response's JSON.
    LogRead(Option<u64>),
}

/// A trial this boot runs (a config or a kernel).
struct Trial {
    area: &'static str,
    slot: Slot,
    header: RecordHeader,
    deadline: timer::Instant,
}

enum After {
    Nothing,
    Exec(Prepared, String),
    Reboot,
    PowerOff,
}

struct Conn {
    ifx: usize,
    handle: SocketHandle,
    parser: Parser,
    route: Option<Route>,
    head: Option<Head>,
    /// Upload: bytes received into the staging area, running CRC.
    upload_len: usize,
    crc: u32,
    /// `POST /api/config`, `/api/restore`: the body.
    body: Vec<u8>,
    /// Queued response and how much of it has been sent.
    out: Vec<u8>,
    sent: usize,
    after: After,
    /// Connection start (for the timeouts).
    since: Option<timer::Instant>,
    responded_at: Option<timer::Instant>,
    /// `X-Leatos-UI`: answer 401 without `WWW-Authenticate`.
    no_prompt: bool,
    /// The client's source ([`auth::source_key`]), once connected.
    peer: Option<u128>,
    /// `GET /api/events`: the stream's state once its head is sent.
    stream: Option<alloc::boxed::Box<Stream>>,
}

/// One event stream (docs/web-ui.md §6 step 7): a line per `cpuload` tick, the first the
/// whole status, each later one a patch against the line before (`proto_http::json_patch`).
/// A line is built only once the last has gone into the socket: the newest status wins, and a
/// slow reader costs one line of memory.
struct Stream {
    /// `?leases=0`.
    no_leases: bool,
    /// The session token it was opened with (re-checked for every line; `None`: Basic auth,
    /// or no password at all).
    token: Option<String>,
    /// The status the last line described: the next patch's base.
    last: Option<String>,
    /// The histories' sequence numbers in that status (the next `since`, `rate_since`).
    seq: Option<u64>,
    rate_seq: Option<usize>,
    /// When the last line was built, and when bytes last went into the socket.
    line_at: timer::Instant,
    progress_at: timer::Instant,
    /// The password changed: no more lines.
    end: bool,
}

impl Conn {
    fn new(ifx: usize, handle: SocketHandle) -> Self {
        Self {
            ifx,
            handle,
            parser: Parser::new(MAX_HEAD, usize::MAX),
            route: None,
            head: None,
            upload_len: 0,
            crc: 0,
            body: Vec::new(),
            out: Vec::new(),
            sent: 0,
            after: After::Nothing,
            since: None,
            responded_at: None,
            no_prompt: false,
            stream: None,
            peer: None,
        }
    }

    fn reset(&mut self) {
        *self = Self::new(self.ifx, self.handle);
    }

    fn respond(&mut self, status: u16, content_type: &str, extra: &[(&str, &str)], body: &[u8]) {
        if self.responded_at.is_none() {
            // Security headers on every response (proto_http::csp,
            // docs/security-audit.md §5 item 13); `mgmt_csp=0` leaves them
            // out (the lab's negative control).
            let mut headers: Vec<(&str, &str)> = extra.to_vec();
            if config::mgmt_csp() {
                let csp = if content_type.starts_with("text/html") {
                    PAGE_CSP.call_once(|| proto_http::csp::page_csp(PAGE)).as_str()
                } else {
                    proto_http::csp::OTHER_CSP
                };
                headers.push(("Content-Security-Policy", csp));
                headers.extend_from_slice(&proto_http::csp::HEADERS);
            }
            self.out = response(status, content_type, &headers, body);
            self.sent = 0;
            self.responded_at = Some(timer::Instant::now());
        }
    }

    /// The head of an event stream: its lines follow as they are built (`step`), until the
    /// connection closes.
    fn respond_stream(&mut self, stream: Stream) {
        if self.responded_at.is_none() {
            let mut headers: Vec<(&str, &str)> = Vec::new();
            if config::mgmt_csp() {
                headers.push(("Content-Security-Policy", proto_http::csp::OTHER_CSP));
                headers.extend_from_slice(&proto_http::csp::HEADERS);
            }
            self.out = proto_http::stream_head(200, "application/x-ndjson", &headers);
            self.sent = 0;
            self.responded_at = Some(timer::Instant::now());
            self.stream = Some(alloc::boxed::Box::new(stream));
        }
    }

    fn respond_json(&mut self, status: u16, body: &str) {
        self.respond(status, "application/json", &[], body.as_bytes());
    }

    fn error(&mut self, status: u16, msg: &str) {
        let body = format!("{{\"ok\":false,\"error\":{}}}", json_str(msg));
        if status == 401 && !self.no_prompt {
            self.respond(
                status,
                "application/json",
                &[("WWW-Authenticate", "Basic realm=\"leatos\"")],
                body.as_bytes(),
            );
        } else {
            self.respond_json(status, &body);
        }
    }
}

pub struct Mgmt {
    conns: Vec<Conn>,
    /// The staging area while no upload owns it.
    staging: Option<&'static mut [u8]>,
    /// Connection index currently uploading into the staging area.
    uploader: Option<usize>,
    /// `mgmt_pass=` (wins over the config's hash).
    boot_pass: Option<&'static str>,
    sessions: auth::Sessions,
    /// The last password that verified against the stored hash.
    pass_cache: auth::Cache,
    /// Wrong passwords per source, the global PBKDF2 budget.
    throttle: auth::Throttle,
    /// The save being written changes the password: end the sessions.
    password_changing: bool,
    on_wan: bool,
    wan_lease: String,
    wan_pppoe: Option<String>,
    /// A store exists: `POST /api/config` can save.
    has_store: bool,
    /// Store work waiting for the services task, and for which connection
    /// (`None`: the trial timed out).
    op: Option<(Option<usize>, StoreOp)>,
    /// A store operation is queued or running.
    op_busy: bool,
    trial: Option<Trial>,
    /// This boot's kernel is a trial from the store (`crate::upgrade`).
    image_trial: Option<Trial>,
    /// Reboot at the next step (after a timed-out trial was reverted).
    reboot_pending: bool,
    /// The LAN address of the config being saved (for the answer).
    saved_lan: Option<String>,
    /// The public key, if the config being saved got a new WireGuard key.
    saved_wg_key: Option<String>,
}

impl Trial {
    fn new(area: &'static str, slot: Slot, header: RecordHeader) -> Self {
        Self {
            area,
            slot,
            header,
            deadline: timer::Instant::now()
                .checked_add(Duration::from_secs(config::trial_secs()))
                .expect("trial deadline"),
        }
    }

    fn json(t: Option<&Trial>) -> String {
        match t {
            Some(t) => format!(
                "{{\"seq\":{},\"remaining_s\":{}}}",
                t.header.seq,
                t.deadline
                    .saturating_duration_since(timer::Instant::now())
                    .as_secs()
            ),
            None => String::from("null"),
        }
    }
}

/// Password checks refused for their source's backoff, or for the global
/// PBKDF2 budget; connections cut to keep a slot free (`/api/status`
/// `mgmt.throttle`).
static THROTTLED: AtomicU64 = AtomicU64::new(0);
static HASH_BUSY: AtomicU64 = AtomicU64::new(0);
static EVICTED: AtomicU64 = AtomicU64::new(0);
/// Event streams refused (the link's cap), cut for stalling, and lines sent.
static STREAMS_REFUSED: AtomicU64 = AtomicU64::new(0);
static STREAM_STALLS: AtomicU64 = AtomicU64::new(0);
static STREAM_LINES: AtomicU64 = AtomicU64::new(0);

/// Requests refused by [`check_origin`] (`/api/status` `mgmt.refused`).
static REFUSED_HOST: AtomicU64 = AtomicU64::new(0);
static REFUSED_CROSS_SITE: AtomicU64 = AtomicU64::new(0);

/// Refuse what only a browser made to by another site sends: a `Host`
/// that is not the router's (DNS rebinding) and a POST from another
/// origin (CSRF), before routing or auth (docs/security-audit.md §5).
/// Boot argument `mgmt_origin=0` turns it off (the lab's negative control).
fn check_origin(head: &Head) -> Result<(), (u16, &'static str)> {
    if !config::mgmt_origin() {
        return Ok(());
    }
    let domains = config::local_domains();
    let domains: Vec<&str> = domains.iter().map(String::as_str).collect();
    match proto_http::check_browser_origin(head, &domains) {
        Ok(()) => Ok(()),
        Err(proto_http::Foreign::Host) => {
            REFUSED_HOST.fetch_add(1, Ordering::Relaxed);
            Err((
                421,
                "Host is not this router: open it by its address or a name in its DNS domain (router.<domain>)",
            ))
        }
        Err(proto_http::Foreign::CrossSite) => {
            REFUSED_CROSS_SITE.fetch_add(1, Ordering::Relaxed);
            Err((403, "cross-site request refused (Origin is not this router)"))
        }
    }
}

fn tcp_socket() -> Socket {
    let mut s = Socket::new(RX_BUF, TX_BUF);
    s.set_timeout(Some(10_000)); // unacknowledged data, ms
    s.listen(PORT).expect("mgmt: listen");
    s
}

impl Mgmt {
    /// `ifs[0]` is the WAN; network `k` of `config::networks` is on
    /// `ifs[links[k]]`.
    pub fn new(ifs: &mut [HostIf], links: &[usize], has_store: bool) -> Self {
        let cfg = config::mgmt();
        let mut conns = Vec::new();
        // The WAN only with mgmt=wan.
        if cfg.on_wan {
            for _ in 0..WAN_SOCKETS {
                conns.push(Conn::new(0, ifs[0].tcp.add(tcp_socket())));
            }
        }
        let on = add_lan_sockets(&mut conns, ifs, links);
        let staging = crate::mm::heap::take_staging();
        println!(
            "  mgmt            : http :{PORT} on {}{}, upgrade {}",
            on.join(" + "),
            if cfg.on_wan {
                " + WAN (mgmt=wan: development only!)"
            } else {
                ""
            },
            match (&staging, cfg.password, config::password_hash()) {
                (None, ..) => "unavailable (no staging area on this platform)",
                (Some(_), None, None) => "disabled (no password: mgmt.password or mgmt_pass=)",
                (Some(_), Some(_), _) => "enabled (admin + mgmt_pass)",
                (Some(_), None, Some(_)) => "enabled (admin + the configured password)",
            }
        );
        Self {
            conns,
            staging,
            uploader: None,
            boot_pass: cfg.password,
            sessions: auth::Sessions::new(SESSIONS, SESSION_IDLE_MS),
            pass_cache: crate::entropy::with(auth::Cache::new),
            throttle: auth::Throttle::new(THROTTLE_SOURCES, HASH_CHECKS_PER_SEC),
            password_changing: false,
            on_wan: cfg.on_wan,
            wan_lease: String::from("null"),
            wan_pppoe: None,
            has_store,
            op: None,
            op_busy: false,
            trial: config::trial().map(|(slot, header)| Trial::new("config", slot, header)),
            image_trial: upgrade::trial()
                .map(|(slot, header)| Trial::new(upgrade::AREA, slot, header)),
            reboot_pending: false,
            saved_lan: None,
            saved_wg_key: None,
        }
    }

    /// Networks changed (live): listen on those whose zone now lets the
    /// web interface be reached. Sockets are never taken away (connection
    /// indices stay valid); the forwarder's input policy refuses what a
    /// zone may no longer reach, and a slot without a network has no
    /// address.
    pub fn add_sockets(&mut self, ifs: &mut [HostIf], links: &[usize]) {
        let on = add_lan_sockets(&mut self.conns, ifs, links);
        if !on.is_empty() {
            println!("  mgmt            : http :{PORT} now also on {}", on.join(" + "));
        }
    }

    /// Store work for the services task.
    pub fn take_op(&mut self) -> Option<(Option<usize>, StoreOp)> {
        self.op.take()
    }

    /// The services task finished `op` (for connection `conn`): answer;
    /// reboot after a save or a revert.
    pub fn op_done(&mut self, conn: Option<usize>, op: &StoreOp, result: Result<String, String>) {
        self.op_busy = false;
        let (status, body, reboot) = match (op, result) {
            (StoreOp::Save { flags, reboot, .. }, Ok(detail)) => {
                // A new password: every session ends (log in again).
                if core::mem::take(&mut self.password_changing) {
                    self.sessions.clear();
                    for c in &mut self.conns {
                        if let Some(st) = c.stream.as_mut() {
                            st.end = true;
                        }
                    }
                    println!("  mgmt            : password changed: sessions ended");
                }
                // A trial must boot to be confirmed, a new network layout
                // is built at boot; everything else was applied live by
                // the services task.
                let trial = *flags != 0;
                let reboot = *reboot || trial;
                let what = if trial {
                    "saved as a trial, rebooting"
                } else if reboot {
                    "saved, rebooting into the new networks"
                } else {
                    "saved and applied"
                };
                println!("  mgmt            : config {what} ({detail})");
                let lan = self.saved_lan.take().unwrap_or_default();
                let wg_key = self.saved_wg_key.take().map_or(String::from("null"), |k| json_str(&k));
                (
                    200,
                    format!(
                        "{{\"ok\":true,\"detail\":{},\"trial\":{trial},\"reboot\":{reboot},\"applied\":{},\"confirm_within_s\":{},\"lan\":{},\"new_wireguard_key\":{wg_key}}}",
                        json_str(&format!("{what} ({detail})")),
                        !reboot,
                        if trial { config::trial_secs() } else { 0 },
                        json_str(&lan)
                    ),
                    reboot,
                )
            }
            (StoreOp::Restore { flags, power_off, .. }, Ok(detail)) => {
                let trial = *flags != 0;
                let what = match (*power_off, trial) {
                    (true, _) => "restored, powering off",
                    (false, true) => "restored as a trial, rebooting",
                    (false, false) => "restored, rebooting",
                };
                println!("  mgmt            : backup {what} ({detail})");
                let lan = self.saved_lan.take().unwrap_or_default();
                (
                    200,
                    format!(
                        "{{\"ok\":true,\"detail\":{},\"trial\":{trial},\"power_off\":{power_off},\"confirm_within_s\":{},\"lan\":{}}}",
                        json_str(&format!("{what} ({detail})")),
                        if trial { config::trial_secs() } else { 0 },
                        json_str(&lan)
                    ),
                    true,
                )
            }
            (StoreOp::SaveImage(_), Ok(detail)) => {
                println!("  mgmt            : kernel stored as a trial ({detail}), rebooting");
                (
                    200,
                    format!(
                        "{{\"ok\":true,\"detail\":{},\"trial\":true,\"confirm_within_s\":{}}}",
                        json_str(&format!("stored as a trial ({detail}), rebooting")),
                        config::trial_secs()
                    ),
                    true,
                )
            }
            (StoreOp::Confirm(area, ..), Ok(_)) => {
                let what = what_trial(area);
                println!("  mgmt            : trial {what} confirmed");
                if *area == upgrade::AREA {
                    self.image_trial = None;
                } else {
                    self.trial = None;
                }
                (200, String::from("{\"ok\":true,\"detail\":\"confirmed\"}"), false)
            }
            (StoreOp::SelfTest(extended), Ok(_)) => {
                let what = if *extended { "extended" } else { "short" };
                println!("  mgmt            : {what} disk self-test started");
                crate::disk_health::poll_soon();
                (
                    200,
                    format!("{{\"ok\":true,\"detail\":\"{what} self-test started\"}}"),
                    false,
                )
            }
            (StoreOp::Data(arg), Ok(text)) => {
                let shown = matches!(arg, cli::StorageArg::Create { yes: false } | cli::StorageArg::Format { yes: false });
                if !shown {
                    println!("  mgmt            : data partition: {}", text.lines().next().unwrap_or(""));
                }
                (
                    200,
                    format!(
                        "{{\"ok\":true,\"detail\":{},\"confirm_within_s\":{}}}",
                        json_str(&text),
                        if shown { crate::datapart::CONFIRM_FOR.as_secs() } else { 0 }
                    ),
                    false,
                )
            }
            (StoreOp::LogRead(_), Ok(json)) => (200, json, false),
            (StoreOp::LogRead(_), Err(e)) => (409, format!("{{\"ok\":false,\"error\":{}}}", json_str(&e)), false),
            (StoreOp::Data(_), Err(e)) => (409, format!("{{\"ok\":false,\"error\":{}}}", json_str(&e)), false),
            (StoreOp::SelfTest(_), Err(e)) => {
                println!("  mgmt            : disk self-test refused: {e}");
                (409, format!("{{\"ok\":false,\"error\":{}}}", json_str(&e)), false)
            }
            (StoreOp::Revert(area, _), r) => {
                // Reboot even if erasing failed: the record is marked
                // booted, so the next boot reverts it.
                let what = what_trial(area);
                match &r {
                    Ok(_) => println!("  mgmt            : trial {what} reverted, rebooting"),
                    Err(e) => println!("  mgmt            : reverting the trial {what} failed ({e}), rebooting"),
                }
                if conn.is_none() {
                    self.reboot_pending = true;
                }
                (
                    200,
                    String::from("{\"ok\":true,\"detail\":\"reverted, rebooting\"}"),
                    true,
                )
            }
            (_, Err(e)) => {
                println!("  mgmt            : store operation failed: {e}");
                (
                    500,
                    format!("{{\"ok\":false,\"error\":{}}}", json_str(&format!("store: {e}"))),
                    false,
                )
            }
        };
        if let Some(i) = conn {
            let c = &mut self.conns[i];
            c.respond_json(status, &body);
            if reboot {
                c.after = match op {
                    StoreOp::Restore { power_off: true, .. } => After::PowerOff,
                    _ => After::Reboot,
                };
            }
        }
    }

    /// When a trial times out ([`Self::step`] reverts it then).
    pub fn wake_at(&self) -> Option<timer::Instant> {
        let now = timer::Instant::now();
        let after = |t: timer::Instant, d: Duration| t.checked_add(d);
        let streams = self.conns.iter().filter_map(|c| {
            let st = c.stream.as_ref()?;
            if c.sent < c.out.len() {
                // Waiting for the reader: the stall check.
                after(st.progress_at, STREAM_STALL)
            } else if st.seq.is_none() {
                Some(now)
            } else {
                // The next sampler tick: a second after the last line, then
                // soon again until it has come.
                after(st.line_at, crate::cpuload::INTERVAL).max(after(now, Duration::from_millis(20)))
            }
        });
        [&self.trial, &self.image_trial]
            .into_iter()
            .flatten()
            .map(|t| t.deadline)
            .chain(streams)
            .min()
    }

    /// This boot's kernel is an unconfirmed trial: no config saves (the
    /// serial console asks too).
    pub fn image_trial_pending(&self) -> bool {
        self.image_trial.is_some()
    }

    /// The WAN lease for the status page (already JSON).
    pub fn set_wan_lease(&mut self, json: String) {
        self.wan_lease = json;
    }

    /// The PPPoE client's state for the status page (JSON), `None` in
    /// DHCP mode.
    pub fn set_wan_pppoe(&mut self, json: Option<String>) {
        self.wan_pppoe = json;
    }

    /// A management password exists (boot argument or config).
    fn auth_configured(&self) -> bool {
        self.boot_pass.is_some() || config::password_hash().is_some()
    }

    /// A session token, or Basic auth with the password: Ok, or the error
    /// status and message.
    fn authorized(&mut self, head: &Head, peer: Option<u128>) -> Result<(), (u16, &'static str)> {
        if !self.auth_configured() {
            return Err((
                403,
                "disabled: no password (serial CLI: config set mgmt.password = \"...\", or boot with mgmt_pass=)",
            ));
        }
        let now = timer::uptime().as_millis() as u64;
        if let Some(token) = head
            .header("authorization")
            .and_then(|a| a.trim().strip_prefix("Bearer "))
        {
            return if self.sessions.check(token.trim(), now) {
                Ok(())
            } else {
                Err((401, "session expired: log in again"))
            };
        }
        let Some((u, p)) = proto_http::basic_auth(head) else {
            return Err((401, "wrong or missing credentials (user admin)"));
        };
        // Wrong passwords back off their own source only (an IPv4 address
        // or an IPv6 /64), docs/security-audit.md §5 item 6.
        let key = peer.unwrap_or(0);
        if self.throttle.check(key, now).is_err() {
            THROTTLED.fetch_add(1, Ordering::Relaxed);
            return Err((429, "wrong password from this address just now: wait a few seconds"));
        }
        let ok = u == "admin"
            && match (self.boot_pass, config::password_hash()) {
                (Some(pass), _) => proto_http::ct_eq(p.as_bytes(), pass.as_bytes()),
                (None, Some(hash)) => {
                    // A password that already verified costs one HMAC; any
                    // other a PBKDF2 run, from a global budget.
                    if !self.pass_cache.known(&p, &hash) && !self.throttle.take_hash_check(now) {
                        HASH_BUSY.fetch_add(1, Ordering::Relaxed);
                        return Err((429, "too many password checks just now: try again in a second"));
                    }
                    self.pass_cache.verify(&p, &hash)
                }
                (None, None) => false,
            };
        if ok {
            self.throttle.succeeded(key);
            Ok(())
        } else {
            self.throttle.failed(key, now);
            Err((401, "wrong or missing credentials (user admin)"))
        }
    }

    /// Who the password comes from (status page).
    fn auth_source(&self) -> &'static str {
        match (self.boot_pass, config::password_hash()) {
            (Some(_), _) => "boot argument",
            (None, Some(_)) => "config",
            (None, None) => "none",
        }
    }

    /// A request head arrived: route it, check auth, claim the staging area.
    fn on_head(&mut self, i: usize, head: Head) {
        let peer = self.conns[i].peer;
        crate::entropy::mix(head.path.as_bytes());
        self.conns[i].no_prompt = head.header("x-leatos-ui").is_some();
        let route = check_origin(&head).and(match (head.method, head.path.as_str()) {
            (Method::Get, "/" | "/index.html") => Ok(Route::Index),
            (Method::Get, "/api/info") => Ok(Route::Info),
            (Method::Get, "/api/status") => Ok(Route::Status),
            (Method::Get, "/api/events") => Ok(Route::Events),
            (Method::Post, "/api/upgrade") => Ok(Route::Upgrade),
            (Method::Post, "/api/upgrade/persist") => Ok(Route::UpgradePersist),
            (Method::Post, "/api/upgrade/confirm") => Ok(Route::UpgradeConfirm),
            (Method::Post, "/api/upgrade/revert") => Ok(Route::UpgradeRevert),
            (Method::Post, "/api/reboot") => Ok(Route::Reboot),
            (Method::Get, "/api/config") => Ok(Route::ConfigGet),
            (Method::Get, "/api/config.json") => Ok(Route::ConfigJson),
            (Method::Get, "/api/config/effective") => Ok(Route::EffectiveGet),
            (Method::Get, "/api/config/effective.json") => Ok(Route::EffectiveJson),
            (Method::Post, "/api/config") => Ok(Route::ConfigPut),
            (Method::Post, "/api/config/confirm") => Ok(Route::ConfigConfirm),
            (Method::Post, "/api/config/revert") => Ok(Route::ConfigRevert),
            (Method::Get, "/api/backup") => Ok(Route::Backup),
            (Method::Post, "/api/restore/check") => Ok(Route::RestoreCheck),
            (Method::Post, "/api/restore") => match query_param(&head.query, "then").as_deref() {
                None | Some("reboot") => Ok(Route::Restore { power_off: false }),
                Some("poweroff") => Ok(Route::Restore { power_off: true }),
                Some(_) => Err((400, "then= must be reboot or poweroff")),
            },
            (Method::Post, "/api/login") => Ok(Route::Login),
            (Method::Post, "/api/logout") => Ok(Route::Logout),
            (Method::Post, "/api/dns/block/update") => Ok(Route::BlockUpdate),
            (Method::Get, "/api/dns/block/test") => Ok(Route::BlockTest),
            (Method::Get, "/api/log") => Ok(Route::Log),
            (Method::Get, "/api/log/boot") => Ok(Route::LogBoot),
            (Method::Get, "/api/log/prev") => Ok(Route::LogPrev),
            (Method::Get, "/api/log/disk") => match query_param(&head.query, "before") {
                None => Ok(Route::LogDisk(None)),
                Some(b) => b.parse().map(|b| Route::LogDisk(Some(b))).map_err(|_| (400, "before= must be a batch number")),
            },
            (Method::Get, "/api/disk/raw") => Ok(Route::DiskRaw),
            (Method::Get, "/api/disk") => Ok(Route::Disk),
            (Method::Post, "/api/disk/selftest/short") => Ok(Route::DiskSelfTest(false)),
            (Method::Post, "/api/disk/selftest/extended") => Ok(Route::DiskSelfTest(true)),
            (Method::Post, "/api/storage/data/create") => Ok(Route::Storage(cli::StorageArg::Create { yes: false })),
            (Method::Post, "/api/storage/data/create/confirm") => Ok(Route::Storage(cli::StorageArg::Create { yes: true })),
            (Method::Post, "/api/storage/data/format") => Ok(Route::Storage(cli::StorageArg::Format { yes: false })),
            (Method::Post, "/api/storage/data/format/confirm") => Ok(Route::Storage(cli::StorageArg::Format { yes: true })),
            (
                _,
                "/" | "/index.html" | "/api/info" | "/api/status" | "/api/upgrade" | "/api/upgrade/persist"
                | "/api/upgrade/confirm" | "/api/upgrade/revert" | "/api/reboot"
                | "/api/config" | "/api/config.json" | "/api/config/effective"
                | "/api/config/effective.json" | "/api/config/confirm"
                | "/api/config/revert" | "/api/backup" | "/api/restore" | "/api/restore/check" | "/api/login" | "/api/logout" | "/api/log" | "/api/log/boot" | "/api/log/prev" | "/api/log/disk"
                | "/api/disk/raw" | "/api/disk" | "/api/disk/selftest/short"
                | "/api/disk/selftest/extended" | "/api/dns/block/update" | "/api/dns/block/test"
                | "/api/storage/data/create" | "/api/storage/data/create/confirm"
                | "/api/storage/data/format" | "/api/storage/data/format/confirm",
            ) => {
                Err((405, "method not allowed"))
            }
            _ => Err((404, "not found")),
        });
        let route = route.and_then(|r| {
            let changes_config =
                matches!(r, Route::ConfigPut | Route::ConfigConfirm | Route::ConfigRevert | Route::Restore { .. });
            let changes_image =
                matches!(r, Route::UpgradePersist | Route::UpgradeConfirm | Route::UpgradeRevert);
            // Reads are public only while there is no password at all.
            let reads = matches!(
                r,
                Route::Status
                    | Route::Events
                    | Route::BlockTest
                    | Route::ConfigGet
                    | Route::ConfigJson
                    | Route::EffectiveGet
                    | Route::EffectiveJson
            );
            if reads && self.auth_configured() {
                self.authorized(&head, peer)?;
            }
            // Every secret in the clear: a session token (which the page keeps
            // in the browser) is not enough, the password is asked again.
            if r == Route::Backup && proto_http::basic_auth(&head).is_none() && self.auth_configured() {
                return Err((401, "the full backup holds every secret: give the password itself (Basic auth)"));
            }
            if changes_config
                || changes_image
                || matches!(
                    r,
                    Route::Backup
                        | Route::RestoreCheck
                        | Route::Upgrade
                        | Route::Reboot
                        | Route::Login
                        | Route::Log
                        | Route::LogBoot
                        | Route::LogPrev
                        | Route::DiskRaw
                        | Route::Disk
                        | Route::DiskSelfTest(_)
                        | Route::Storage(_)
                        | Route::LogDisk(_)
                        | Route::BlockUpdate
                )
            {
                self.authorized(&head, peer)?;
            }
            if changes_config && !self.has_store {
                return Err((501, "no store: the config cannot be saved"));
            }
            if changes_image && !self.has_store {
                return Err((501, "no store: the kernel cannot be stored"));
            }
            let self_test = matches!(r, Route::DiskSelfTest(_));
            if self_test && !self.has_store {
                return Err((501, "no store: the self-test runs on the store's disk"));
            }
            let storage = matches!(r, Route::Storage(_) | Route::LogDisk(_));
            if storage && !self.has_store {
                return Err((501, "no store: the data partition goes on the store's disk"));
            }
            if (changes_config || changes_image || self_test || storage) && self.op_busy {
                return Err((409, "another store operation is in progress"));
            }
            match r {
                Route::ConfigPut | Route::Restore { .. } if self.trial.is_some() => {
                    return Err((409, "a trial config is pending: confirm or revert it first"));
                }
                Route::ConfigPut | Route::Restore { .. } if self.image_trial.is_some() => {
                    return Err((409, "a trial kernel is pending: confirm or revert it first"));
                }
                Route::ConfigConfirm | Route::ConfigRevert if self.trial.is_none() => {
                    return Err((409, "no trial config pending"));
                }
                Route::Upgrade | Route::UpgradePersist if self.image_trial.is_some() => {
                    return Err((409, "a trial kernel is pending: confirm or revert it first"));
                }
                Route::UpgradePersist if self.trial.is_some() => {
                    return Err((409, "a trial config is pending: confirm or revert it first"));
                }
                Route::UpgradePersist if head.header("x-cmdline").is_some() => {
                    return Err((
                        422,
                        "X-Cmdline: a stored kernel boots with the boot partition's command line",
                    ));
                }
                Route::UpgradeConfirm | Route::UpgradeRevert if self.image_trial.is_none() => {
                    return Err((409, "no trial kernel pending"));
                }
                _ => {}
            }
            Ok(r)
        });
        let route = route.and_then(|r| {
            if !matches!(r, Route::Upgrade | Route::UpgradePersist) {
                let max = match r {
                    Route::Restore { .. } | Route::RestoreCheck => backup::MAX_LEN,
                    _ => MAX_SMALL_BODY,
                };
                return if head.content_length > max {
                    Err((413, "body too large"))
                } else {
                    Ok(r)
                };
            }
            let Some(staging) = self.staging.as_deref() else {
                return Err((501, "in-RAM upgrade unavailable on this platform"));
            };
            if head.content_length == 0 {
                return Err((411, "send the kernel ELF as the request body"));
            }
            if head.content_length > upgrade::max_image(staging) {
                return Err((413, "image larger than the staging area allows"));
            }
            if self.uploader.is_some() {
                return Err((409, "another upload is in progress"));
            }
            self.uploader = Some(i);
            Ok(r)
        });
        let c = &mut self.conns[i];
        match route {
            Ok(r) => c.route = Some(r),
            Err((status, msg)) => c.error(status, msg),
        }
        c.head = Some(head);
    }

    /// The whole request is in: build the response.
    fn on_done(&mut self, i: usize, status_json: &mut dyn FnMut() -> String) {
        let Some(route) = self.conns[i].route else {
            return; // already answered with an error
        };
        match route {
            Route::Index => {
                let c = &mut self.conns[i];
                let gzip = c
                    .head
                    .as_ref()
                    .and_then(|h| h.header("accept-encoding"))
                    .is_some_and(proto_http::accepts_gzip);
                let (extra, body): (&[(&str, &str)], &[u8]) = if gzip {
                    (&[("Content-Encoding", "gzip"), ("Vary", "Accept-Encoding")], PAGE_GZ)
                } else {
                    (&[("Vary", "Accept-Encoding")], PAGE.as_bytes())
                };
                c.respond(200, "text/html; charset=utf-8", extra, body)
            }
            Route::Info => {
                let body = format!("{{\"auth\":{}}}", self.auth_configured());
                self.conns[i].respond_json(200, &body);
            }
            Route::Events => {
                let ifx = self.conns[i].ifx;
                let open = self.conns.iter().filter(|c| c.ifx == ifx && c.stream.is_some()).count();
                let cap = if ifx == 0 { WAN_STREAMS } else { LAN_STREAMS };
                let c = &mut self.conns[i];
                if open >= cap {
                    STREAMS_REFUSED.fetch_add(1, Ordering::Relaxed);
                    c.error(503, "too many event streams here: poll /api/status");
                    return;
                }
                let head = c.head.as_ref();
                let token = head
                    .and_then(|h| h.header("authorization"))
                    .and_then(|a| a.trim().strip_prefix("Bearer "))
                    .map(|t| String::from(t.trim()));
                let now = timer::Instant::now();
                c.respond_stream(Stream {
                    no_leases: StatusOpts::parse(head.map_or("", |h| h.query.as_str())).no_leases,
                    token,
                    last: None,
                    seq: None,
                    rate_seq: None,
                    line_at: now,
                    progress_at: now,
                    end: false,
                });
            }
            Route::Backup => {
                let s = status_json();
                println!("  mgmt            : full backup exported ({} bytes)", s.len());
                self.conns[i].respond(200, "application/toml", &[], s.as_bytes());
            }
            Route::RestoreCheck | Route::Restore { .. } => self.check_restore(i, route),
            Route::Status | Route::BlockTest => {
                // Built where the services are at hand (`step`).
                let s = status_json();
                self.conns[i].respond_json(200, &s);
            }
            Route::Reboot => {
                println!("  mgmt            : reboot requested");
                let c = &mut self.conns[i];
                c.respond_json(200, "{\"ok\":true,\"detail\":\"rebooting\"}");
                c.after = After::Reboot;
            }
            Route::Upgrade | Route::UpgradePersist => self.finish_upload(i, route),
            Route::ConfigGet => {
                let toml = config::base().without_secrets().to_toml();
                self.conns[i].respond(200, "application/toml", &[], toml.as_bytes());
            }
            Route::ConfigJson => {
                let json = config::base().without_secrets().to_json();
                self.conns[i].respond_json(200, &json);
            }
            Route::EffectiveGet => {
                let toml = config::get().without_secrets().to_toml();
                self.conns[i].respond(200, "application/toml", &[], toml.as_bytes());
            }
            Route::EffectiveJson => {
                let json = config::get().without_secrets().to_json();
                self.conns[i].respond_json(200, &json);
            }
            Route::ConfigPut => self.check_config(i),
            Route::Login => {
                let now = timer::uptime().as_millis() as u64;
                let token = crate::entropy::with(|p| self.sessions.create(p, now));
                self.conns[i].respond_json(200, &format!("{{\"ok\":true,\"token\":{}}}", json_str(&token)));
            }
            Route::Logout => {
                let token = self.conns[i]
                    .head
                    .as_ref()
                    .and_then(|h| h.header("authorization"))
                    .and_then(|a| a.trim().strip_prefix("Bearer "))
                    .map(String::from);
                if let Some(t) = token {
                    self.sessions.remove(t.trim());
                }
                self.conns[i].respond_json(200, "{\"ok\":true}");
            }
            Route::BlockUpdate => {
                crate::net::blocklist::request_update();
                self.conns[i].respond_json(200, "{\"ok\":true}");
            }
            Route::Log => {
                let ram = crate::console::logging_to_ram();
                let (text, dropped) = crate::console::log_tail(None, LOG_MAX);
                let body = format!(
                    "{{\"ram\":{ram},\"dropped\":{dropped},\"text\":{}}}",
                    json_str(&text)
                );
                self.conns[i].respond_json(200, &body);
            }
            Route::LogBoot => {
                let b = crate::console::boot_log();
                let took = b.took_ms.map_or(String::from("null"), |ms| format!("{ms}"));
                let body = format!(
                    "{{\"off\":{},\"took_ms\":{took},\"dropped\":{},\"text\":{}}}",
                    b.off,
                    b.dropped_lines,
                    json_str(&b.text)
                );
                self.conns[i].respond_json(200, &body);
            }
            Route::LogPrev => {
                use crate::pstore::Found;
                let summary = json_str(&crate::pstore::summary());
                let body = match crate::pstore::previous() {
                    Found::Prev(p) => format!(
                        "{{\"state\":\"ok\",\"summary\":{summary},\"seq\":{},\"build\":{},\"end\":\"{}\",\"written\":{},\"fatal\":{},\"text\":{}}}",
                        p.seq,
                        json_str(&p.build),
                        p.end.key(),
                        p.written,
                        p.fatal.as_deref().map_or(String::from("null"), json_str),
                        json_str(&p.text)
                    ),
                    Found::Off => format!("{{\"state\":\"off\",\"summary\":{summary}}}"),
                    Found::NoRoom | Found::Nothing(_) => {
                        format!("{{\"state\":\"none\",\"summary\":{summary}}}")
                    }
                };
                self.conns[i].respond_json(200, &body);
            }
            Route::DiskRaw => {
                let body = crate::disk_health::raw_json();
                self.conns[i].respond_json(200, &body);
            }
            Route::Disk => {
                let body = crate::disk_health::disk_json();
                self.conns[i].respond_json(200, &body);
            }
            Route::DiskSelfTest(extended) => {
                self.op = Some((Some(i), StoreOp::SelfTest(extended)));
                self.op_busy = true;
            }
            Route::Storage(arg) => {
                self.op = Some((Some(i), StoreOp::Data(arg)));
                self.op_busy = true;
            }
            Route::LogDisk(before) => {
                self.op = Some((Some(i), StoreOp::LogRead(before)));
                self.op_busy = true;
            }
            Route::ConfigConfirm
            | Route::ConfigRevert
            | Route::UpgradeConfirm
            | Route::UpgradeRevert => {
                let image = matches!(route, Route::UpgradeConfirm | Route::UpgradeRevert);
                let t = if image { &self.image_trial } else { &self.trial };
                let Some(t) = t else { return };
                let op = if matches!(route, Route::ConfigConfirm | Route::UpgradeConfirm) {
                    StoreOp::Confirm(t.area, t.slot, t.header.with_flags(0))
                } else {
                    StoreOp::Revert(t.area, t.slot)
                };
                self.op = Some((Some(i), op));
                self.op_busy = true;
            }
        }
    }

    /// `POST /api/config`: parse (TOML, or JSON by content type) and
    /// validate; queue the save, as a trial if it could lock the user out.
    fn check_config(&mut self, i: usize) {
        use config::schema;
        let c = &mut self.conns[i];
        let json = c
            .head
            .as_ref()
            .and_then(|h| h.header("content-type"))
            .is_some_and(|t| t.trim_start().starts_with("application/json"));
        let parsed = match core::str::from_utf8(&c.body) {
            Err(_) => Err(schema::Error::Syntax(String::from("not UTF-8"))),
            Ok(t) if json => schema::parse_json(t),
            Ok(t) => schema::parse(t),
        }
        .and_then(|cfg| config::supported(&cfg).map(|()| cfg));
        match parsed {
            Err(e) => {
                let msg = format!("{e}");
                println!("  mgmt            : config rejected: {}", msg.replace('\n', "; "));
                let issues = issues_json(&e);
                c.respond_json(
                    422,
                    &format!(
                        "{{\"ok\":false,\"error\":{},\"issues\":[{issues}]}}",
                        json_str(&msg)
                    ),
                );
            }
            Ok(mut cfg) => {
                // What GET returned has no secrets: keep the stored ones.
                cfg.keep_secrets(&config::base());
                // A new password in clear is stored as a hash only.
                self.password_changing = crate::entropy::with(|p| cfg.hash_new_password(p));
                // A WireGuard section without a private key gets one.
                self.saved_wg_key = None;
                if crate::entropy::with(|p| cfg.generate_wireguard_key(p))
                    && let Some(k) = cfg.wireguard_public_key()
                {
                    self.saved_wg_key = Some(format!("{k}"));
                    println!("  wireguard       : new private key, public key {k}");
                }
                let flags = if cfg.needs_trial(&config::base()) {
                    config_store::FLAG_TRIAL
                } else {
                    0
                };
                self.saved_lan = cfg.lan().map(|n| format!("{}", n.ipv4.addr));
                self.op = Some((
                    Some(i),
                    StoreOp::Save {
                        toml: cfg.to_toml(),
                        flags,
                        reboot: cfg.needs_reboot(&config::base()),
                        cfg: alloc::boxed::Box::new(cfg),
                    },
                ));
                self.op_busy = true;
            }
        }
    }

    /// `POST /api/restore[/check]`: check the backup in the body; answer
    /// with what it would do, or queue it.
    fn check_restore(&mut self, i: usize, route: Route) {
        let c = &mut self.conns[i];
        let body = core::mem::take(&mut c.body);
        let plan = match crate::net::backup::plan(&body) {
            Ok(p) => p,
            Err((msg, issues)) => {
                println!("  mgmt            : backup refused: {}", msg.replace('\n', "; "));
                c.respond_json(
                    422,
                    &format!("{{\"ok\":false,\"error\":{},\"issues\":[{issues}]}}", json_str(&msg)),
                );
                return;
            }
        };
        let Route::Restore { power_off } = route else {
            c.respond_json(200, &plan.json());
            return;
        };
        self.saved_lan = plan.backup.config.lan().map(|n| format!("{}", n.ipv4.addr));
        // Powered off for moving to the place of another router: nobody can
        // confirm a trial there within its time, so it is stored for good.
        let flags = if plan.trial && !power_off { config_store::FLAG_TRIAL } else { 0 };
        self.op = Some((Some(i), StoreOp::Restore { backup: plan.backup, flags, power_off }));
        self.op_busy = true;
    }

    fn finish_upload(&mut self, i: usize, route: Route) {
        let c = &mut self.conns[i];
        let len = c.upload_len;
        let head = c.head.as_ref().expect("upload without head");
        let want_crc = head
            .header("x-image-crc32")
            .map(|v| u32::from_str_radix(v.trim_start_matches("0x"), 16));
        // `image=ram`: the new kernel must not act as the loader and enter
        // the store's kernel instead of itself.
        let cmdline = upgrade::with_arg(
            head.header("x-cmdline").unwrap_or(config::bootargs()),
            "image",
            "ram",
        );
        let staging = self.staging.as_deref_mut().expect("upload without staging");
        let result = match want_crc {
            Some(Err(_)) => Err(String::from("X-Image-CRC32: not a hex number")),
            Some(Ok(want)) if want != c.crc => Err(format!(
                "CRC mismatch: received {:08x}, header says {want:08x}",
                c.crc
            )),
            _ => upgrade::prepare(staging, len).and_then(|p| match crate::arch::kexec::unavailable() {
                Some(why) if route != Route::UpgradePersist => {
                    Err(format!("in-RAM upgrade unavailable: {why}; a persistent upgrade works (it reboots)"))
                }
                _ => Ok(p),
            }),
        };
        match result {
            Ok(p) if route == Route::UpgradePersist => {
                println!(
                    "  mgmt            : kernel accepted for the store: {} bytes, crc32 {:08x}, {}",
                    len,
                    c.crc,
                    p.describe()
                );
                let image = staging[..len].to_vec();
                self.op = Some((Some(i), StoreOp::SaveImage(image)));
                self.op_busy = true;
            }
            Ok(p) => {
                let detail = format!("{} bytes, crc32 {:08x}, {}", len, c.crc, p.describe());
                println!("  mgmt            : upgrade accepted: {detail}");
                println!(
                    "  mgmt            : new command line: \"{}\"",
                    config::Redacted(&cmdline)
                );
                c.respond_json(
                    200,
                    &format!("{{\"ok\":true,\"detail\":{}}}", json_str(&detail)),
                );
                c.after = After::Exec(p, cmdline);
            }
            Err(e) => {
                println!("  mgmt            : upgrade rejected: {e}");
                c.error(422, &e);
                self.uploader = None;
            }
        }
    }

    /// Received bytes for connection `i`: parse; route the head as soon as
    /// it is complete; body bytes go to the staging area (upload) or are
    /// dropped.
    fn on_bytes(&mut self, i: usize, buf: &[u8]) {
        let c = &mut self.conns[i];
        if c.parser.is_done() || c.responded_at.is_some() && self.uploader != Some(i) {
            return; // request complete, or already answered: discard
        }
        let step = match c.parser.push(buf) {
            Ok(step) => step,
            Err(e) => {
                let msg = match e {
                    HttpError::BodyTooLarge => "body too large",
                    HttpError::HeadTooLarge => "request head too large",
                    HttpError::LengthRequired => "Content-Length required (no chunked uploads)",
                    HttpError::BadRequest => "bad request",
                };
                c.error(e.status(), msg);
                return;
            }
        };
        if let Some(h) = step.head {
            self.on_head(i, h);
        }
        let c = &mut self.conns[i];
        if self.uploader == Some(i) && c.responded_at.is_none() {
            let st = self
                .staging
                .as_deref_mut()
                .expect("uploader without staging");
            let end = c.upload_len + step.body.len();
            st[c.upload_len..end].copy_from_slice(step.body);
            c.crc = boot_image::crc32(c.crc, step.body);
            c.upload_len = end;
        } else if matches!(c.route, Some(Route::ConfigPut | Route::RestoreCheck | Route::Restore { .. }))
            && c.responded_at.is_none()
        {
            c.body.extend_from_slice(step.body);
        }
    }

    /// Serve all connections. Returns an action once its response is sent.
    pub fn step(
        &mut self,
        ifs: &mut [HostIf],
        sh: &Shared,
        services: Option<&LanServices>,
    ) -> Option<Action> {
        let mut action = None;
        if self.reboot_pending {
            return Some(Action::Reboot);
        }
        for image in [false, true] {
            let t = if image { &mut self.image_trial } else { &mut self.trial };
            if let Some(tr) = t
                && !self.op_busy
                && timer::Instant::now() >= tr.deadline
            {
                println!(
                    "  mgmt            : trial {} not confirmed within {} s: reverting",
                    what_trial(tr.area),
                    config::trial_secs()
                );
                self.op = Some((None, StoreOp::Revert(tr.area, tr.slot)));
                self.op_busy = true;
                *t = None;
            }
        }
        for i in 0..self.conns.len() {
            let (ifx, handle) = (self.conns[i].ifx, self.conns[i].handle);
            let sock = ifs[ifx].tcp.get_mut(handle);
            if sock.is_active() && self.conns[i].since.is_none() {
                self.conns[i].since = Some(timer::Instant::now());
                self.conns[i].peer = sock
                    .remote_endpoint()
                    .map(|e| auth::source_key(e.ip()));
            }
            while sock.can_recv() {
                if sock.recv(|buf| (buf.len(), self.on_bytes(i, buf))).is_err() {
                    break;
                }
            }
            let c = &self.conns[i];
            if c.head.is_some() && c.responded_at.is_none() && c.parser.is_done() {
                let mut json = match c.route {
                    Some(Route::Status) => {
                        let opts = StatusOpts::parse(c.head.as_ref().map_or("", |h| h.query.as_str()));
                        Some(status_json(ifs, sh, services, &self.wan_lease, self, opts, &mut Seqs::default()))
                    }
                    Some(Route::Backup) => services.map(crate::net::backup::export),
                    Some(Route::BlockTest) => Some(block_test_json(c.head.as_ref().map_or("", |h| h.query.as_str()), services)),
                    _ => None,
                };
                self.on_done(i, &mut || json.take().unwrap_or_default());
            }
            // An event stream: its next line, once the last is in the socket.
            // The reader closing its side (a tab closed, a reload) ends it at
            // once: nothing more is sent into a connection it will reset.
            let c = &self.conns[i];
            let peer_done = ifs[ifx].tcp.get(handle).state() == TcpState::CloseWait;
            if c.stream.is_some() && (peer_done || c.sent == c.out.len() && !self.stream_line(i, ifs, sh, services)) {
                // Ended (the session is gone): close once sent, as any answer.
                self.conns[i].stream = None;
                ifs[ifx].tcp.get_mut(handle).close();
            }
            // Send, close, recycle.
            let sock = ifs[ifx].tcp.get_mut(handle);
            let c = &mut self.conns[i];
            if c.sent < c.out.len() && sock.can_send() {
                if let Ok(n) = sock.send_slice(&c.out[c.sent..]) {
                    c.sent += n;
                    if let Some(st) = c.stream.as_mut().filter(|_| n > 0) {
                        st.progress_at = timer::Instant::now();
                    }
                }
                if c.sent == c.out.len() && c.stream.is_none() {
                    sock.close();
                }
            }
            let flushed = c.responded_at.is_some()
                && c.sent == c.out.len()
                && (sock.send_queue() == 0 || !sock.is_active());
            let flush_timeout = c.responded_at.is_some_and(|t| t.elapsed() > FLUSH_TIMEOUT);
            if (flushed || flush_timeout) && !matches!(c.after, After::Nothing) {
                match core::mem::replace(&mut c.after, After::Nothing) {
                    After::Reboot => action = Some(Action::Reboot),
                    After::PowerOff => action = Some(Action::PowerOff),
                    After::Exec(p, cmdline) => {
                        if let Some(st) = self.staging.take() {
                            action = Some(Action::Exec(st, p, cmdline));
                        }
                    }
                    After::Nothing => {}
                }
            }
            let limit = if self.uploader == Some(i) {
                UPLOAD_TIMEOUT
            } else {
                REQUEST_TIMEOUT
            };
            // Answered before the body was read (an early error): the client
            // has its answer, the rest of the body is unwanted.
            let early = flushed && !c.parser.is_done();
            let lingering = flushed && c.responded_at.is_some_and(|t| t.elapsed() > LINGER);
            let lingering = (lingering || early) && c.stream.is_none();
            // A stream has no deadline but its reader's: a line that does not
            // go into the socket for STREAM_STALL ends it.
            let stalled = c.stream.as_ref().is_some_and(|st| {
                c.sent < c.out.len() && st.progress_at.elapsed() > STREAM_STALL && config::events_stall()
            });
            if stalled {
                STREAM_STALLS.fetch_add(1, Ordering::Relaxed);
            }
            // The request gets `limit` to arrive; once answered, the answer
            // gets REQUEST_TIMEOUT to be delivered, counted from the answer
            // (a rejected upload releases the upload slot, but its 422 must
            // still go out after a long body).
            let wait = if c.head.is_none() { HEAD_TIMEOUT } else { limit };
            let timed_out = match c.responded_at {
                None => c.since.is_some_and(|t| t.elapsed() > wait),
                Some(_) if c.stream.is_some() => stalled,
                Some(t) => t.elapsed() > REQUEST_TIMEOUT,
            };
            if lingering || timed_out {
                sock.abort();
            }
            if !sock.is_open() {
                if self.uploader == Some(i) {
                    self.uploader = None;
                }
                c.reset();
                let _ = sock.listen(PORT);
            }
        }
        if config::mgmt_evict() {
            self.keep_one_listening(ifs);
        }
        action
    }

    /// Keep a listening socket on every interface, so a new client always
    /// gets in (docs/security-audit.md §5 item 6): when the last one was
    /// taken, a connection whose request head has not arrived yet goes,
    /// from the source holding the most slots there, the oldest first. A
    /// request that has arrived is never cut.
    fn keep_one_listening(&mut self, ifs: &mut [HostIf]) {
        use crate::net::shared::MAX_LINKS;
        let (mut used, mut listening) = ([false; MAX_LINKS], [false; MAX_LINKS]);
        for c in &self.conns {
            used[c.ifx] = true;
            listening[c.ifx] |= ifs[c.ifx].tcp.get(c.handle).state() == TcpState::Listen;
        }
        for ifx in (0..MAX_LINKS).filter(|&x| used[x] && !listening[x]) {
            let conns = &self.conns;
            let held = |peer: Option<u128>| conns.iter().filter(|c| c.ifx == ifx && c.peer == peer).count();
            let victim = (0..conns.len())
                .filter(|&i| conns[i].ifx == ifx && conns[i].head.is_none() && conns[i].since.is_some())
                // Most slots first; among those the oldest (earliest `since`).
                .max_by_key(|&i| (held(conns[i].peer), core::cmp::Reverse(conns[i].since)));
            if let Some(i) = victim {
                let sock = ifs[ifx].tcp.get_mut(self.conns[i].handle);
                sock.abort();
                self.conns[i].reset();
                let _ = sock.listen(PORT);
                EVICTED.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// A connection is in progress (poll again soon).
    /// Builds connection `i`'s next stream line if the sampler has ticked
    /// since the last: the whole status first, then patches. `false`: the
    /// stream ends (its session is gone, or the password changed).
    fn stream_line(&mut self, i: usize, ifs: &[HostIf], sh: &Shared, services: Option<&LanServices>) -> bool {
        let Some(st) = self.conns[i].stream.as_mut() else { return true };
        if st.end {
            return false;
        }
        if st.seq.is_some_and(|s| crate::cpuload::tick() <= s) {
            return true;
        }
        let (token, last) = (st.token.clone(), st.last.take());
        let opts = StatusOpts { since: st.seq, rate_since: st.rate_seq, no_leases: st.no_leases };
        // Logged out or expired (a check refreshes it, as a poll did).
        let now_ms = timer::uptime().as_millis() as u64;
        if token.is_some_and(|t| !self.sessions.check(&t, now_ms)) {
            return false;
        }
        let mut seqs = Seqs::default();
        let s = status_json(ifs, sh, services, &self.wan_lease, self, opts, &mut seqs);
        let line = match last.as_deref().and_then(|l| proto_http::json_patch::diff(l, &s)) {
            Some(p) => format!("{{\"patch\":{p}}}\n"),
            None => format!("{{\"full\":{s}}}\n"),
        };
        let c = &mut self.conns[i];
        let Some(st) = c.stream.as_mut() else { return true };
        st.last = Some(s);
        st.seq = Some(seqs.tick);
        st.rate_seq = seqs.rate;
        st.line_at = timer::Instant::now();
        c.out = line.into_bytes();
        c.sent = 0;
        STREAM_LINES.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// A request in progress (not an event stream: those wake `svc` by
    /// [`Self::wake_at`] and their socket's events).
    pub fn busy(&self) -> bool {
        self.conns.iter().any(|c| c.since.is_some() && c.stream.is_none())
    }
}

/// "config" or "kernel", for logs.
fn what_trial(area: &str) -> &'static str {
    if area == upgrade::AREA { "kernel" } else { "config" }
}

/// A refused config's issues as JSON objects (path, msg).
pub(super) fn issues_json(e: &config::schema::Error) -> String {
    let config::schema::Error::Invalid(v) = e else { return String::new() };
    v.iter()
        .map(|x| format!("{{\"path\":{},\"msg\":{}}}", json_str(&x.path), json_str(&x.msg)))
        .collect::<Vec<_>>()
        .join(",")
}

/// The router's TCP, all links summed (`/api/status` `local.tcp`).
fn tcp_json(ifs: &[HostIf]) -> String {
    let mut t = proto_tcp::Stats::default();
    for h in ifs {
        let s = h.tcp.stats();
        t.segments_in += s.segments_in;
        t.segments_out += s.segments_out;
        t.bad_checksum += s.bad_checksum;
        t.malformed += s.malformed;
        t.no_socket += s.no_socket;
        t.resets_sent += s.resets_sent;
        t.resets_dropped += s.resets_dropped;
        t.resets_received += s.resets_received;
        t.refused += s.refused;
        t.challenge_acks += s.challenge_acks;
        t.retransmits += s.retransmits;
        t.fast_retransmits += s.fast_retransmits;
        t.window_probes += s.window_probes;
        t.timeouts += s.timeouts;
        t.time_wait += s.time_wait;
    }
    format!(
        "{{\"segments_in\":{},\"segments_out\":{},\"bad_checksum\":{},\"malformed\":{},\"no_socket\":{},\"resets_sent\":{},\"resets_dropped\":{},\"resets_received\":{},\"refused\":{},\"challenge_acks\":{},\"retransmits\":{},\"fast_retransmits\":{},\"window_probes\":{},\"timeouts\":{},\"time_wait\":{},\"tx_drops\":{},\"no_socket_recent\":[{}],\"time_wait_recent\":[{}]}}",
        t.segments_in,
        t.segments_out,
        t.bad_checksum,
        t.malformed,
        t.no_socket,
        t.resets_sent,
        t.resets_dropped,
        t.resets_received,
        t.refused,
        t.challenge_acks,
        t.retransmits,
        t.fast_retransmits,
        t.window_probes,
        t.timeouts,
        t.time_wait,
        crate::net::device::tx_drops(),
        recent_json(ifs, false),
        recent_json(ifs, true)
    )
}

/// The last segments the TCP stacks answered themselves (newest first, at
/// most 32 per link): a closed port's RST, or the TIME-WAIT table.
fn recent_json(ifs: &[HostIf], time_wait: bool) -> String {
    let now = crate::timer::uptime().as_millis() as u64;
    let mut all: Vec<(usize, &proto_tcp::Seen)> =
        ifs.iter().enumerate().flat_map(|(i, h)| h.tcp.recent(time_wait).map(move |r| (i, r))).collect();
    all.sort_by_key(|(_, r)| core::cmp::Reverse(r.at));
    let flag = |f: u8, b: u8, c: char| if f & b != 0 { c } else { '.' };
    all.iter()
        .map(|(i, r)| {
            let f: String = [
                flag(r.flags, proto_tcp::wire::SYN, 'S'),
                flag(r.flags, proto_tcp::wire::ACK, 'A'),
                flag(r.flags, proto_tcp::wire::FIN, 'F'),
                flag(r.flags, proto_tcp::wire::RST, 'R'),
                flag(r.flags, proto_tcp::wire::PSH, 'P'),
            ]
            .iter()
            .collect();
            format!(
                "{{\"link\":{},\"ago_ms\":{},\"from\":\"{}\",\"port\":{},\"flags\":\"{}\",\"len\":{}}}",
                i,
                now.saturating_sub(r.at),
                r.remote,
                r.local_port,
                f,
                r.len
            )
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// The value of `key` in a query string (`%XX` and `+` decoded).
fn query_param(q: &str, key: &str) -> Option<String> {
    let v = q.split('&').find_map(|kv| kv.strip_prefix(key)?.strip_prefix('='))?;
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        match (b[i], b.get(i + 1).and_then(|&c| hex(c)), b.get(i + 2).and_then(|&c| hex(c))) {
            (b'%', Some(h), Some(l)) => {
                out.push((h * 16 + l) as u8);
                i += 3;
            }
            (b'+', ..) => {
                out.push(b' ');
                i += 1;
            }
            (c, ..) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

/// `GET /api/dns/block/test?name=…[&network=…]` (docs/dns-blocklists.md §6).
fn block_test_json(query: &str, services: Option<&LanServices>) -> String {
    let err = |m: &str| format!("{{\"error\":{}}}", json_str(m));
    let Some(svc) = services else { return err("no LAN services") };
    let Some(name) = query_param(query, "name").filter(|n| !n.is_empty() && n.len() <= 253) else {
        return err("name= missing");
    };
    let net = query_param(query, "network").filter(|n| !n.is_empty());
    match svc.block_test(&name, net.as_deref()) {
        Ok((label, v)) => svc.blocklists().verdict_json(&name, &label, v),
        Err(e) => err(&e),
    }
}

/// The histories' sequence numbers a status was built with: the next poll's
/// (or stream line's) `since` and `rate_since`.
#[derive(Clone, Copy, Debug, Default)]
struct Seqs {
    tick: u64,
    rate: Option<usize>,
}

/// What a poll of `/api/status` asks for (its query; docs/web-ui.md §5 A).
/// Without one: everything, the histories whole (scripts, the lab).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct StatusOpts {
    /// `since=N`: the CPU, temperature and memory histories only after
    /// `cpuload` tick N (the last answer's `cpu.seq`).
    since: Option<u64>,
    /// `rate_since=N`: the WAN's rate history only after its N-th sample
    /// (the last answer's `rate_seq`).
    rate_since: Option<usize>,
    /// `leases=0`: `dhcp_leases` null (`networks[].leases` still counts the
    /// bound ones).
    no_leases: bool,
}

impl StatusOpts {
    fn parse(query: &str) -> Self {
        let mut o = Self::default();
        for (k, v) in query.split('&').filter_map(|kv| kv.split_once('=')) {
            match k {
                "since" => o.since = v.parse().ok(),
                "rate_since" => o.rate_since = v.parse().ok(),
                "leases" => o.no_leases = v == "0",
                _ => {}
            }
        }
        o
    }
}

fn status_json(
    ifs: &[HostIf],
    sh: &Shared,
    services: Option<&LanServices>,
    wan_lease: &str,
    mgmt: &Mgmt,
    opts: StatusOpts,
    seqs: &mut Seqs,
) -> String {
    let mut s = String::with_capacity(2048);
    // The histories up to this tick; `since` applies only if not beyond it
    // (a larger one is from before a reboot: everything then, `since` null).
    let tick = crate::cpuload::tick();
    seqs.tick = tick;
    let since = opts.since.filter(|&n| n <= tick);
    let from = since.unwrap_or(0);
    let trial = Trial::json(mgmt.trial.as_ref());
    let image = format!(
        "{{\"source\":{},\"trial\":{}}}",
        json_str(upgrade::source()),
        Trial::json(mgmt.image_trial.as_ref())
    );
    let (pool_free, pool_cap, pool_fail) = crate::net::packet::pool_stats();
    let (heap_used, heap_free) = crate::mm::heap::usage();
    let heap_ops = {
        let h = crate::mm::heap::stats();
        let op = |o: crate::mm::heap::OpTimes| {
            format!(
                "{{\"count\":{},\"avg_ns\":{},\"max_ns\":{}}}",
                o.count,
                o.total_ns.checked_div(o.count).unwrap_or(0),
                o.max_ns
            )
        };
        format!(
            "\"allocator\":{},\"fragments\":{},\"live\":{},\"alloc\":{},\"dealloc\":{},\"lock_wait\":{}",
            json_str(h.allocator),
            h.fragments.map_or("null".into(), |n| format!("{n}")),
            h.live,
            op(h.alloc),
            op(h.free),
            op(h.wait)
        )
    };
    // CPU load history per core: [busy, datapath, service] in permille,
    // oldest first; `seq` = the newest sample's tick, `since` = the tick the
    // histories start after (null: whole).
    let mut cpu = format!(
        "{{\"interval_s\":{},\"seq\":{tick},\"since\":{},\"cores\":[",
        crate::cpuload::INTERVAL.as_secs(),
        since.map_or_else(|| String::from("null"), |n| format!("{n}"))
    );
    for core in 0..crate::smp::online() {
        cpu.push_str(if core > 0 { ",[" } else { "[" });
        let mut first = true;
        crate::cpuload::history(core, from, tick, |x| {
            let _ = write!(
                cpu,
                "{}[{},{},{}]",
                if first { "" } else { "," },
                x.busy,
                x.datapath,
                x.service
            );
            first = false;
        });
        cpu.push(']');
    }
    // The clock the router can set (null: none on this machine).
    cpu.push_str("],\"clock\":");
    let _ = match crate::drivers::rpi_firmware::clock() {
        Some(c) => write!(cpu, "{{\"min\":{},\"max\":{},\"set\":{}}}", c.min, c.max, c.set),
        None => write!(cpu, "null"),
    };
    // Each core's clock while it works (null: not known, e.g. in a VM).
    cpu.push_str(",\"mhz\":[");
    for core in 0..crate::smp::online() {
        let sep = if core > 0 { "," } else { "" };
        let _ = match crate::cpuclock::read(core) {
            Some(m) => write!(cpu, "{sep}{m}"),
            None => write!(cpu, "{sep}null"),
        };
    }
    // Cumulative CPU time per task, as in the log's "cpu" line
    // (scripts/lab-test.sh compares it before/after the load phase).
    // `max_poll_us`: the task's longest single poll, how long it kept its
    // core from the others.
    cpu.push_str("],\"tasks\":[");
    let mut first = true;
    let mut polls: alloc::vec::Vec<(&str, usize, u64)> = alloc::vec::Vec::new();
    crate::executor::task_ticks(|name, core, ticks, max| {
        let max_us = timer::ticks_to_duration(max).as_micros() as u64;
        let _ = write!(
            cpu,
            "{}{{\"name\":{},\"core\":{core},\"ms\":{},\"max_poll_us\":{max_us}}}",
            if first { "" } else { "," },
            json_str(name),
            timer::ticks_to_duration(ticks).as_millis()
        );
        polls.push((name, core, max_us));
        first = false;
    });
    // Per datapath task: the longest poll of another task on its core, the
    // most a packet waited for it to run (docs/smp.md step 4: `dp_ctl`'s
    // housekeeping next to `dp_down`, or alone on core 0).
    // `dp_block_by`: that task's name.
    let mut by = alloc::string::String::new();
    cpu.push_str("],\"dp_block_max_us\":{");
    let mut first = true;
    for &(name, core, _) in polls.iter().filter(|t| matches!(t.0, "dp_down" | "dp_up" | "dp")) {
        let (block, who) = polls
            .iter()
            .filter(|o| o.1 == core && o.0 != name)
            .map(|o| (o.2, o.0))
            .max()
            .unwrap_or((0, ""));
        let sep = if first { "" } else { "," };
        let _ = write!(cpu, "{sep}{}:{block}", json_str(name));
        let _ = write!(by, "{sep}{}:{}", json_str(name), json_str(who));
        first = false;
    }
    let _ = write!(cpu, "}},\"dp_block_by\":{{{by}}}");
    // Device interrupts handled per core since boot, as in the log's "cpu"
    // line (igb moderation, docs/bufferbloat-cake.md §7).
    cpu.push_str(",\"dev_irqs\":[");
    for core in 0..crate::smp::online() {
        let _ = write!(
            cpu,
            "{}{}",
            if core > 0 { "," } else { "" },
            crate::irq::dev_irqs(core)
        );
    }
    cpu.push_str("]}");
    // CPU temperature (milli-°C; null without a sensor, e.g. in QEMU),
    // with a history at the CPU load's interval.
    let temp = {
        use crate::drivers::cputemp;
        let mut hist = String::new();
        let found = cputemp::history(from, tick, |t| {
            let _ = write!(hist, "{}{t}", if hist.is_empty() { "" } else { "," });
        });
        match cputemp::read() {
            Some(now) if found => format!(
                "{{\"cpu_mc\":{now},\"htc_mc\":{},\"history_mc\":[{hist}]}}",
                cputemp::htc().map(|h| format!("{h}")).unwrap_or_else(|| "null".into())
            ),
            _ => "null".into(),
        }
    };
    // Heap use history (KiB per cpuload interval) and the RAM layout.
    let memory = {
        let mut hist = String::new();
        crate::cpuload::memory_history(from, tick, |k| {
            let _ = write!(hist, "{}{k}", if hist.is_empty() { "" } else { "," });
        });
        match crate::mm::heap::layout() {
            Some(l) => format!(
                "{{\"ram\":{},\"kernel\":{},\"staging\":{},\"heap\":{},\"history_used_kib\":[{hist}]}}",
                l.ram, l.kernel, l.staging, l.heap
            ),
            None => "null".into(),
        }
    };
    let microcode = crate::smp::microcode_json();
    let disk_health = crate::disk_health::status_json();
    let fan = crate::fan::status_json();
    let _ = write!(
        s,
        "{{\"version\":{},\"build\":{},\"page\":\"{PAGE_ID:08x}\",\"image\":{image},\"arch\":{},\"cmdline\":{},\"config\":{},\"overrides\":{{{}}},\"store\":{},\"disks\":[{}],\"data\":{},\"trial\":{},\"uptime_s\":{},\"forwarded\":{},\"dropped\":{},\"tx_failed\":{},\"nic_lock_waits\":{{\"rx\":{},\"tx\":{},\"rx_us\":{},\"tx_us\":{}}},\"vlan_drops\":{},\"conntrack\":{},\"early_drops\":{},\"conntrack_pass_us\":{{\"last\":{},\"max\":{}}},\"housekeeping_us\":{{\"last\":{},\"max\":{}}},\"revoked\":{},\"rejected\":{},\"icmp_errors\":{},\"unreachable6\":{},\"neigh_probes\":{},\"lan_nd\":{{\"arp_replies\":{},\"na_sent\":{},\"conflicts\":{},\"local_no_route\":{},\"local_queued\":{},\"local_dropped\":{}}},\"wan_nd\":{{\"medium\":\"{}\",\"arp_replies\":{},\"na_sent\":{}}},\"wan_dhcp\":{},\"local\":{{\"udp_dropped\":{},\"udp_unbound\":{},\"echo_replies\":{},\"other_dropped\":{},\"tcp\":{}}},\
         \"pool\":{{\"free\":{pool_free},\"capacity\":{pool_cap},\"alloc_failures\":{pool_fail}}},\
         \"heap\":{{\"used\":{heap_used},\"free\":{heap_free},{heap_ops}}},\"cpu\":{cpu},\"temp\":{temp},\"fan\":{fan},\"disk_health\":{disk_health},\"memory\":{memory},\"microcode\":{microcode},\"wan_lease\":{wan_lease},\"pppoe\":{},\"pppoe_drops\":{},\
         \"fragments\":{{\"forwarded\":{},\"parked\":{},\"park_drops\":{},\"split\":{},\"split_drops\":{}}},\"drop_reasons\":{{{}}},\"entropy\":{},\"mgmt\":{{\"on_wan\":{},\"auth\":{},\"password\":{},\"upgrade\":{},\"persist\":{},\"origin_check\":{},\"refused\":{{\"host\":{},\"cross_site\":{}}},\"throttle\":{{\"sources\":{},\"throttled\":{},\"hash_busy\":{},\"evicted\":{}}},\"streams\":{{\"open\":{},\"lines\":{},\"refused\":{},\"stalls\":{}}}}},\"port_names\":[{}],\"interfaces\":[",
        json_str(env!("CARGO_PKG_VERSION")),
        json_str(env!("LEATOS_BUILD")),
        json_str(if cfg!(target_arch = "x86_64") {
            "x86_64"
        } else {
            "aarch64"
        }),
        json_str(&format!("{}", config::Redacted(config::bootargs()))),
        json_str(&config::source()),
        config::overrides()
            .iter()
            .map(|(path, kv)| format!("{}:{}", json_str(path), json_str(kv)))
            .collect::<Vec<_>>()
            .join(","),
        mgmt.has_store,
        crate::store::probes()
            .iter()
            .map(|d| json_str(d))
            .collect::<Vec<_>>()
            .join(","),
        crate::datapart::json(),
        trial,
        timer::uptime().as_secs(),
        datapath::FORWARDED.load(Ordering::Relaxed),
        datapath::DROPPED.load(Ordering::Relaxed),
        datapath::TX_FAILED.load(Ordering::Relaxed),
        stack::NIC_LOCK_WAITS[0].load(Ordering::Relaxed),
        stack::NIC_LOCK_WAITS[1].load(Ordering::Relaxed),
        stack::NIC_LOCK_WAIT_NS[0].load(Ordering::Relaxed) / 1000,
        stack::NIC_LOCK_WAIT_NS[1].load(Ordering::Relaxed) / 1000,
        datapath::VLAN_DROPS.load(Ordering::Relaxed),
        sh.conntrack(),
        datapath::EARLY_DROPS.load(Ordering::Relaxed),
        datapath::EXPIRE_LAST_US.load(Ordering::Relaxed),
        datapath::EXPIRE_MAX_US.load(Ordering::Relaxed),
        datapath::HOUSEKEEPING_LAST_US.load(Ordering::Relaxed),
        datapath::HOUSEKEEPING_MAX_US.load(Ordering::Relaxed),
        datapath::REVOKED.load(Ordering::Relaxed),
        datapath::REJECTED.load(Ordering::Relaxed),
        datapath::ICMP_ERRORS.load(Ordering::Relaxed),
        datapath::UNREACHABLE6.load(Ordering::Relaxed),
        datapath::NEIGH_PROBES.load(Ordering::Relaxed),
        datapath::ARP_REPLIES.load(Ordering::Relaxed),
        datapath::NA_SENT.load(Ordering::Relaxed),
        datapath::ND_CONFLICTS.load(Ordering::Relaxed),
        datapath::LOCAL_NO_ROUTE.load(Ordering::Relaxed),
        datapath::LOCAL_QUEUED.load(Ordering::Relaxed),
        datapath::LOCAL_DROPPED.load(Ordering::Relaxed),
        match (sh.ports[0].is_pppoe(), sh.links[0].ip_only()) {
            (true, _) => "ppp",
            (false, true) => "ip",
            (false, false) => "eth",
        },
        datapath::WAN_ARP_REPLIES.load(Ordering::Relaxed),
        datapath::WAN_NA_SENT.load(Ordering::Relaxed),
        crate::net::wan4::status_json(),
        crate::net::local::dropped(),
        crate::net::local::unbound(),
        crate::net::local::echo_replies(),
        crate::net::local::other_dropped(),
        tcp_json(ifs),
        mgmt.wan_pppoe.as_deref().unwrap_or("null"),
        datapath::PPPOE_DROPS.load(Ordering::Relaxed),
        datapath::FRAGS_FORWARDED.load(Ordering::Relaxed),
        datapath::FRAGS_PARKED.load(Ordering::Relaxed),
        datapath::FRAGS_PARK_DROPS.load(Ordering::Relaxed),
        datapath::SPLIT.load(Ordering::Relaxed),
        datapath::SPLIT_DROPS.load(Ordering::Relaxed),
        fwd::forwarder::DropReason::all()
            .iter()
            .map(|r| format!(
                "{}:{}",
                json_str(r.name()),
                datapath::DROP_REASONS[r.index()].load(Ordering::Relaxed)
            ))
            .collect::<Vec<_>>()
            .join(","),
        json_str(&crate::entropy::status()),
        mgmt.on_wan,
        mgmt.auth_configured(),
        json_str(mgmt.auth_source()),
        mgmt.auth_configured() && (mgmt.staging.is_some() || mgmt.uploader.is_some()),
        mgmt.auth_configured()
            && mgmt.has_store
            && (mgmt.staging.is_some() || mgmt.uploader.is_some()),
        config::mgmt_origin(),
        REFUSED_HOST.load(Ordering::Relaxed),
        REFUSED_CROSS_SITE.load(Ordering::Relaxed),
        mgmt.throttle.tracked(),
        THROTTLED.load(Ordering::Relaxed),
        HASH_BUSY.load(Ordering::Relaxed),
        EVICTED.load(Ordering::Relaxed),
        mgmt.conns.iter().filter(|c| c.stream.is_some()).count(),
        STREAM_LINES.load(Ordering::Relaxed),
        STREAMS_REFUSED.load(Ordering::Relaxed),
        STREAM_STALLS.load(Ordering::Relaxed),
        // The ports this machine has and those the stored config has
        // settings for (the web page's per-port settings).
        config::port_names().iter().map(|p| json_str(p)).collect::<Vec<_>>().join(","),
    );
    for (n, nif) in sh.ports.iter().enumerate() {
        let snap = *nif.snap.lock();
        let st = snap.stats;
        let (q, rate, limit, ack_drops, (aqm_drops, blue_drops, overflow_drops), delay) = {
            let q = nif.qdisc.lock();
            (q.stats(), q.rate(), q.inner().limit_bytes(), q.inner().ack_drops(), q.inner().drop_split(), q.inner().delay)
        };
        let delay = delay.json();
        let link = match snap.link {
            Some((up, mbps, full)) => {
                format!("{{\"up\":{up},\"mbps\":{mbps},\"full_duplex\":{full}}}")
            }
            None => String::from("null"),
        };
        // The addresses of every link on the port.
        let addrs: Vec<String> = ifs
            .iter()
            .zip(&sh.links)
            .filter(|(_, l)| l.port() == Some(n))
            .flat_map(|(h, _)| h.addrs_text().into_iter().map(|a| json_str(&a)).collect::<Vec<_>>())
            .collect();
        let vlan = nif
            .vlan()
            .map(|t| format!("{{\"id\":{},\"pcp\":{}}}", t & 0x0fff, t >> 13))
            .unwrap_or_else(|| String::from("null"));
        let rate = rate
            .map(|r| format!("{}", r.bits_per_sec / 1000))
            .unwrap_or_else(|| String::from("null"));
        // Throughput history ([rx, tx] kbit/s per ~1 s, oldest first), so
        // the chart has the last 5 minutes when the page opens. Only the
        // WAN's (the one charted): ~5 KiB per port and poll otherwise.
        // `rate_seq` = samples written so far; with `rate_since` (not beyond
        // it) only those after it, and `rate_since` says so (null: whole).
        let mut rates = String::new();
        if n == 0 {
            // A `rate_since` beyond what was written is from before a
            // reboot: the whole history then.
            let applied = opts.rate_since.filter(|&r| r <= nif.rates.written());
            let mut hist = String::new();
            let mut first = true;
            let w = nif.rates.for_each_since(applied.unwrap_or(0), |rx, tx| {
                let _ = write!(hist, "{}[{rx},{tx}]", if first { "" } else { "," });
                first = false;
            });
            seqs.rate = Some(w);
            let _ = write!(
                rates,
                ",\"rate_seq\":{w},\"rate_since\":{},\"rate_history_kbit\":[{hist}]",
                applied.map_or_else(|| String::from("null"), |r| format!("{r}"))
            );
        }
        let us = |v: Option<u32>| v.map_or_else(|| String::from("null"), |us| format!("{us}"));
        let (moderation, tx_moderation) = (us(snap.rx_moderation_us), us(snap.tx_moderation_us));
        let _ = write!(
            s,
            "{}{{\"name\":{},\"model\":{},\"mac\":{},\"vlan\":{vlan},\"link\":{link},\"addrs\":[{}]{rates},\
             \"rx_moderation_us\":{moderation},\"tx_moderation_us\":{tx_moderation},\"rx_packets\":{},\"rx_bytes\":{},\"rx_no_buf\":{},\"rx_missed\":{},\"tx_packets\":{},\"tx_bytes\":{},\
             \"qdisc\":{{\"shaped_kbit\":{rate},\"limit_bytes\":{limit},\"ack_drops\":{ack_drops},\"sent\":{},\"dropped\":{},\"aqm_drops\":{aqm_drops},\"blue_drops\":{blue_drops},\"overflow_drops\":{overflow_drops},\"ecn_marked\":{},\"backlog_packets\":{},\"delay\":{delay}}}}}",
            if n > 0 { "," } else { "" },
            json_str(nif.name),
            json_str(nif.model),
            json_str(&crate::net::shared::mac_text(&nif.mac)),
            addrs.join(","),
            st.rx_packets,
            st.rx_bytes,
            st.rx_dropped_no_buf,
            st.rx_missed,
            st.tx_packets,
            st.tx_bytes,
            q.dequeued,
            q.dropped,
            q.marked,
            q.backlog_packets,
        );
    }
    // The WAN ingress stage (the download's shaper; `null` with
    // `shape_ingress=0`, where lan0 egress shapes it).
    s.push_str("],\"ingress\":");
    {
        let (on, q, rate, charged, failsafe, limit, (aqm_drops, blue_drops, overflow_drops), delay) = {
            let q = sh.ingress.lock();
            let split = q.inner().drop_split();
            (crate::config::qos().ingress, q.stats(), q.rate(), q.charged_bytes, q.failsafe_releases, q.inner().limit_bytes(), split, q.inner().delay)
        };
        if on {
            let rate = rate
                .map(|r| format!("{}", r.bits_per_sec / 1000))
                .unwrap_or_else(|| String::from("null"));
            let _ = write!(
                s,
                "{{\"shaped_kbit\":{rate},\"limit_bytes\":{limit},\"sent\":{},\"dropped\":{},\"aqm_drops\":{aqm_drops},\"blue_drops\":{blue_drops},\"overflow_drops\":{overflow_drops},\"ecn_marked\":{},\"backlog_packets\":{},\"charged_bytes\":{charged},\"failsafe_releases\":{failsafe},\"delay\":{}}}",
                q.dequeued, q.dropped, q.marked, q.backlog_packets, delay.json()
            );
        } else {
            s.push_str("null");
        }
    }
    s.push_str(",\"dhcp_leases\":");
    if opts.no_leases {
        s.push_str("null");
    } else {
        s.push('[');
    }
    if let Some(svc) = services.filter(|_| !opts.no_leases) {
        let now = timer::uptime().as_secs();
        // With the IPv6 addresses the client's MAC was seen at (neighbor
        // discovery, the last 30 min; empty without IPv6).
        for (n, (net, l, v6)) in svc.leases_with_ipv6(sh, timer::uptime().as_millis() as u64).into_iter().enumerate() {
            let ipv6: Vec<String> = v6.iter().map(|a| format!("\"{a}\"")).collect();
            let _ = write!(
                s,
                "{}{{\"network\":{},\"mac\":{},\"ip\":{},\"ipv6\":[{}],\"hostname\":{},\"bound\":{},\"restored\":{},\"expires_in_s\":{}}}",
                if n > 0 { "," } else { "" },
                json_str(net),
                // aa:bb:… like the config's reservations (the page compares them).
                json_str(&format!("{}", config::schema::Mac(l.mac))),
                json_str(&format!("{}", l.ip)),
                ipv6.join(","),
                l.hostname
                    .as_deref()
                    .map(json_str)
                    .unwrap_or_else(|| String::from("null")),
                l.state == proto_dhcp::v4::server::LeaseState::Bound,
                // Not renewed since the restart: expires_in_s is an upper bound.
                l.restored,
                l.expires.saturating_sub(now),
            );
        }
    }
    if !opts.no_leases {
        s.push(']');
    }
    // The networks: router interfaces on the LAN ports (docs/config-v2.md).
    s.push_str(",\"networks\":[");
    let v6 = services.map(LanServices::ipv6_status).unwrap_or_default();
    for (n, net) in config::networks().iter().enumerate() {
        let leases = services.map_or(0, |svc| {
            svc.leases_by_network()
                .filter(|(name, l)| *name == net.name && l.state == proto_dhcp::v4::server::LeaseState::Bound)
                .count()
        });
        // IPv6 (docs/ipv6.md step 1): the router's ULA and its RAs.
        let (ipv6, ra) = match (net.ula, v6.iter().find(|x| x.0 == net.name)) {
            (Some(u), Some(&(_, _, sent, rs))) => (json_str(&format!("{u}/64")), format!("{{\"sent\":{sent},\"solicits\":{rs}}}")),
            (Some(u), None) => (json_str(&format!("{u}/64")), String::from("null")),
            (None, _) => (String::from("null"), String::from("null")),
        };
        let gua = net.gua.map_or_else(|| String::from("null"), |g| json_str(&format!("{g}/64")));
        // Pool exhaustion attempts (docs/security-audit.md §5 item 5).
        let dhcp_stats = services.and_then(|svc| svc.dhcp_stats(&net.name)).map_or_else(
            || String::from("null"),
            |d| {
                format!(
                    "{{\"pool_full\":{},\"offers_reclaimed\":{},\"declines_refused\":{}}}",
                    d.pool_full, d.offers_reclaimed, d.declines_refused
                )
            },
        );
        let _ = write!(
            s,
            "{}{{\"name\":{},\"port\":{},\"vlan\":{},\"ipv4\":{},\"ipv6\":{ipv6},\"ipv6_global\":{gua},\"ra\":{ra},\"zone\":{},\"dhcp\":{},\"dhcp_stats\":{dhcp_stats},\"mgmt\":{},\"leases\":{leases}}}",
            if n > 0 { "," } else { "" },
            json_str(&net.name),
            json_str(config::PORT_NAMES[net.port]),
            net.vid,
            json_str(&format!("{}/{}", net.addr, net.prefix)),
            json_str(&net.zone_name),
            net.dhcp,
            net.mgmt,
        );
    }
    s.push(']');
    // The WAN's IPv6 (development boot arguments, docs/ipv6.md step 2b).
    match (crate::net::wan6::status_json(), config::wan6()) {
        (Some(pd), _) => {
            s.push_str(",\"wan_ipv6\":");
            s.push_str(core::str::from_utf8(&pd).unwrap_or("null"));
        }
        (None, Some(w)) => {
            let addr = w.addr.map_or_else(|| String::from("null"), |(ip, len)| json_str(&format!("{ip}/{len}")));
            let _ = write!(s, ",\"wan_ipv6\":{{\"source\":\"static\",\"addr\":{addr},\"gateway\":{}}}", json_str(&format!("{}", w.gateway)));
        }
        (None, None) => s.push_str(",\"wan_ipv6\":null"),
    }
    // The routing tables (IPv4, then IPv6), each followed by the
    // configured routes not in use.
    s.push_str(",\"routes\":[");
    for (n, r) in sh.route_rows().iter().enumerate() {
        let _ = write!(
            s,
            "{}{{\"dst\":\"{}/{}\",\"via\":{},\"dev\":{},\"kind\":\"{}\",\"name\":{},\"active\":{}}}",
            if n > 0 { "," } else { "" },
            r.dst.0,
            r.dst.1,
            r.via.map_or_else(|| "null".into(), |v| format!("\"{v}\"")),
            json_str(&r.dev),
            r.kind,
            r.name.as_deref().map_or_else(|| "null".into(), json_str),
            r.active
        );
    }
    s.push(']');
    // IPv6 [[route]]s: active while their router's /48 is this boot's ULA.
    s.push_str(",\"routes6\":[");
    for (n, (name, dst, len, via, on)) in config::named_routes6().iter().enumerate() {
        let _ = write!(
            s,
            "{}{{\"name\":{},\"dst\":\"{dst}/{len}\",\"via\":\"{via}\",\"active\":{on}}}",
            if n > 0 { "," } else { "" },
            json_str(name)
        );
    }
    s.push(']');
    // Firewall rules in effect (enabled ones) and the packets they decided.
    s.push_str(",\"rules\":[");
    let hits = sh.rule_hits.lock().clone();
    for (n, name) in config::rule_names().iter().enumerate() {
        let _ = write!(
            s,
            "{}{{\"name\":{},\"hits\":{}}}",
            if n > 0 { "," } else { "" },
            json_str(name),
            hits.get(n).copied().unwrap_or(0)
        );
    }
    s.push(']');
    // Port forwards in effect and the connections they took.
    s.push_str(",\"forwards\":[");
    let hits = sh.forward_hits.lock().clone();
    for (n, name) in config::forward_names().iter().enumerate() {
        let _ = write!(
            s,
            "{}{{\"name\":{},\"hits\":{}}}",
            if n > 0 { "," } else { "" },
            json_str(name),
            hits.get(n).copied().unwrap_or(0)
        );
    }
    s.push(']');
    // Redirects in effect and the connections they took.
    s.push_str(",\"redirects\":[");
    let hits = sh.redirect_hits.lock().clone();
    for (n, name) in config::redirect_names().iter().enumerate() {
        let _ = write!(
            s,
            "{}{{\"name\":{},\"hits\":{}}}",
            if n > 0 { "," } else { "" },
            json_str(name),
            hits.get(n).copied().unwrap_or(0)
        );
    }
    s.push(']');
    // mDNS reflector, per network taking part.
    s.push_str(",\"mdns\":[");
    for (n, (name, m)) in services.map(LanServices::mdns_status).unwrap_or_default().iter().enumerate() {
        let _ = write!(
            s,
            "{}{{\"network\":{},\"received\":{},\"sent\":{},\"filtered\":{},\"duplicate\":{},\"rate_limited\":{},\"malformed\":{},\"foreign\":{},\"oversize\":{},\"foreign_addresses\":{}}}",
            if n > 0 { "," } else { "" },
            json_str(name),
            m.received,
            m.sent,
            m.filtered,
            m.duplicate,
            m.rate_limited,
            m.malformed,
            m.foreign,
            m.oversize,
            m.foreign_addresses
        );
    }
    s.push(']');
    // The discovery proxy (docs/mdns.md §9), while an entry is on.
    if let Some(p) = services.and_then(LanServices::mdns_proxy_status) {
        let _ = write!(
            s,
            ",\"mdns_proxy\":{{\"queries\":{},\"answered\":{},\"no_data\":{},\"held\":{},\"mdns_queries\":{},\"purged\":{},\"truncated\":{},\"foreign_addresses\":{},\"records\":{}}}",
            p.queries, p.answered, p.no_data, p.held, p.mdns_queries, p.purged, p.truncated, p.foreign_addresses, p.records
        );
    }
    // DNS upstreams: where from, and the DNS-over-TLS connections.
    if let Some(svc) = services {
        let ups: Vec<String> = svc.upstreams().iter().map(|a| json_str(&format!("{a}"))).collect();
        let (st, fill) = svc.dns_stats();
        let cache = format!(
            "{{\"live\":{},\"stale\":{},\"expired\":{},\"limit\":{},\"bytes\":{},\"evictions\":{},\"live_evictions\":{}}}",
            fill.live, fill.stale, fill.expired, fill.limit, fill.bytes, fill.evicted, fill.evicted_live
        );
        // DNS over TCP from clients (null with `dns_tcp=0`).
        let (accepted, open, evicted) = svc.dns_tcp_status();
        let tcp = if config::dns_tcp() {
            format!(
                "{{\"queries\":{},\"accepted\":{accepted},\"open\":{open},\"evicted\":{evicted}}}",
                st.tcp_queries
            )
        } else {
            String::from("null")
        };
        // Truncated upstream answers asked again over TCP (null with
        // `dns_up_tcp=0` or over TLS).
        let u = svc.up_tcp_counters();
        let up_tcp = if config::dns_up_tcp() && !config::get().dns.tls {
            format!(
                "{{\"retries\":{},\"answers\":{},\"fallbacks\":{},\"connections\":{},\"failures\":{},\"busy\":{}}}",
                st.tcp_retries, st.tcp_answers, st.tcp_fallbacks, u.queries, u.failures, u.busy
            )
        } else {
            String::from("null")
        };
        let _ = write!(
            s,
            ",\"dns\":{{\"source\":{},\"upstreams\":[{}],\"tls\":{},\"cached\":{},\"queries\":{},\"local\":{},\"hidden\":{},\"cache_hits\":{},\"forwarded\":{},\"merged\":{},\"timeouts\":{},\"servfails\":{},\"rebind_blocked\":{},\"prefetches\":{},\"prefetch_failed\":{},\"stale_answers\":{},\"special\":{},\"cached_failures\":{},\"unpadded\":{},\"cache\":{},\"tcp\":{},\"upstream_tcp\":{}",
            json_str(svc.upstream_source()),
            ups.join(","),
            svc.dot_status_json().unwrap_or_else(|| "null".into()),
            fill.total(),
            st.queries,
            st.local_answers,
            st.hidden,
            st.cache_hits,
            st.forwarded,
            st.merged,
            st.timeouts,
            st.servfails,
            st.rebind_blocked,
            st.prefetches,
            st.prefetch_failed,
            st.stale_answers,
            st.special,
            st.cached_failures,
            st.unpadded,
            cache,
            tcp,
            up_tcp
        );
        // Which server is asked (docs/dns-upstreams.md).
        let (servers, switches) = svc.dns_servers();
        let _ = write!(
            s,
            ",\"hedged\":{},\"failovers\":{},\"copies\":{},\"switches\":{switches},\"servers\":[",
            st.hedged, st.failovers, st.copies
        );
        for (i, u) in servers.iter().enumerate() {
            let _ = write!(
                s,
                "{}{{\"ip\":\"{}\",\"preferred\":{},\"down_ms\":{},\"rtt_ms\":{},\"asked\":{},\"answered\":{},\"failures\":{}}}",
                if i > 0 { "," } else { "" },
                u.ip,
                u.preferred,
                u.down_ms.map_or(String::from("null"), |v| format!("{v}")),
                u.rtt_ms.map_or(String::from("null"), |v| format!("{v}")),
                u.asked,
                u.answered,
                u.failures
            );
        }
        s.push(']');
        // Blocked names (docs/dns-blocklists.md): null when off.
        let (set, hits, views) = svc.dns_block();
        let lists = svc.blocklists();
        if set.is_none() && lists.sources.is_empty() {
            s.push_str(",\"block\":null");
        } else {
            let cfg = config::get();
            let _ = write!(
                s,
                ",\"block\":{{\"reply\":\"{}\",\"names\":{},\"allow_names\":{},\"bytes\":{},\"blocked\":{},\"allowed\":{},\"longest_step_us\":{},\"longest_fetch_us\":{},\"longest_build_us\":{},\"build\":",
                if cfg.dns.block.reply == config::schema::BlockReply::Nxdomain { "nxdomain" } else { "null" },
                set.map_or(0, |b| b.blocked_len()),
                set.map_or(0, |b| b.allowed_len()),
                set.map_or(0, |b| b.bytes()),
                st.blocked,
                st.block_allowed,
                lists.longest_step.as_micros(),
                lists.longest_fetch.as_micros(),
                lists.longest_build.as_micros(),
            );
            match lists.last_build {
                Some((took, steps)) => {
                    let _ = write!(s, "{{\"ms\":{},\"steps\":{steps}}}", took.as_millis());
                }
                None => s.push_str("null"),
            }
            let _ = write!(s, ",\"stored\":{}", lists.stored.as_deref().map_or(String::from("null"), json_str));
            let _ = write!(s, ",\"sources\":[{{\"name\":\"config\",\"hits\":{}}}", hits.first().copied().unwrap_or(0));
            let now = crate::timer::Instant::now();
            let secs = |t: Option<crate::timer::Instant>, ago: bool| match t {
                Some(t) if ago => alloc::format!("{}", now.saturating_duration_since(t).as_secs()),
                Some(t) => alloc::format!("{}", t.saturating_duration_since(now).as_secs()),
                None => String::from("null"),
            };
            for (i, l) in lists.sources.iter().enumerate() {
                use crate::net::blocklist::Phase;
                let (state, error) = match &l.phase {
                    Phase::Waiting => ("waiting", None),
                    Phase::Fetching => ("fetching", None),
                    Phase::Loaded => ("loaded", None),
                    Phase::NotModified => ("not_modified", None),
                    Phase::Failed(e) => ("failed", Some(e.as_str())),
                    Phase::Stored => ("stored", None),
                };
                let st = l.list().map(|l| l.stats).unwrap_or_default();
                let _ = write!(
                    s,
                    ",{{\"name\":{},\"state\":\"{state}\",\"error\":{},\"entries\":{},\"blocks\":{},\"allows\":{},\"ignored\":{},\"lines\":{},\"bytes\":{},\"downloads\":{},\"not_modified\":{},\"failed\":{},\"last_ok_secs_ago\":{},\"next_in_secs\":{},\"hits\":{}}}",
                    json_str(&l.url),
                    error.map_or(String::from("null"), json_str),
                    l.list().map_or(0, |l| l.len()),
                    st.blocked,
                    st.allowed,
                    st.ignored,
                    st.lines,
                    l.bytes,
                    l.downloads,
                    l.not_modified,
                    l.failed,
                    secs(l.last_ok, true),
                    secs(l.next_at(), false),
                    hits.get(i + 1).copied().unwrap_or(0)
                );
            }
            s.push_str("],\"by_network\":[");
            let names = cfg
                .networks
                .iter()
                .map(|n| n.name.as_str())
                .enumerate()
                .chain(core::iter::once((config::schema::WG_VIEW, config::schema::WG_VIEW_NAME)));
            let mut first = true;
            // The tunnel: its bit and its peers' zones' after it.
            let count = |bit: usize| if bit == config::schema::WG_VIEW { views[bit..31].iter().sum() } else { views[bit] };
            for (bit, name) in names {
                let n: u64 = count(bit);
                if n > 0 {
                    let _ = write!(s, "{}{{\"name\":{},\"blocked\":{n}}}", if first { "" } else { "," }, json_str(name));
                    first = false;
                }
            }
            s.push_str("]}");
        }
        // Local names ([[dns.host]], config order) and the queries each
        // answered.
        s.push_str(",\"hosts\":[");
        let hits = svc.dns_host_hits();
        for (n, h) in config::get().dns.hosts.iter().enumerate() {
            let _ = write!(
                s,
                "{}{{\"name\":{},\"ip\":\"{}\",\"hits\":{}}}",
                if n > 0 { "," } else { "" },
                json_str(&h.name),
                h.ip,
                hits.get(n).copied().unwrap_or(0)
            );
        }
        s.push_str("]}");
    }
    // Wall clock (SNTP) and watchdog.
    let ntp = services.and_then(LanServices::ntp_status);
    let _ = write!(
        s,
        ",\"time\":{{\"utc\":{},\"unix_s\":{},\"servers\":[{}],\"server\":{},\"offset_from_boot_ms\":{},\"delay_ms\":{},\"stratum\":{},\"poll_s\":{},\"rate_ppm\":{},\"skipped\":{},\"serve\":{},\"served\":{},\"ignored\":{},\"rtc_hold\":{}}}",
        crate::wallclock::now()
            .map(|t| json_str(&format!("{t}")))
            .unwrap_or_else(|| String::from("null")),
        crate::wallclock::now()
            .map(|t| format!("{}", t.secs()))
            .unwrap_or_else(|| String::from("null")),
        ntp.as_ref()
            .map(|n| n.servers.iter().map(|x| json_str(x)).collect::<Vec<_>>().join(","))
            .unwrap_or_default(),
        ntp.as_ref()
            .and_then(|n| n.server)
            .map(|a| json_str(&format!("{a}")))
            .unwrap_or_else(|| String::from("null")),
        ntp.as_ref()
            .and_then(|n| n.synced)
            .map(|x| format!("{}", x.offset / 1_000_000))
            .unwrap_or_else(|| String::from("null")),
        ntp.as_ref()
            .and_then(|n| n.synced)
            .map(|x| format!("{:.1}", x.delay as f64 / 1e6))
            .unwrap_or_else(|| String::from("null")),
        ntp.as_ref()
            .and_then(|n| n.synced)
            .map(|x| format!("{}", x.stratum))
            .unwrap_or_else(|| String::from("null")),
        ntp.as_ref().map_or(0, |n| n.interval_s),
        ntp.as_ref()
            .filter(|n| n.synced.is_some())
            .map(|n| format!("{:.1}", n.freq_ppb as f64 / 1e3))
            .unwrap_or_else(|| String::from("null")),
        ntp.as_ref().map_or(0, |n| n.skipped),
        crate::config::ntp_serve(),
        ntp.as_ref().map_or(0, |n| n.served),
        ntp.as_ref().map_or(0, |n| n.ignored),
        crate::wallclock::holding().is_some(),
    );
    let _ = write!(s, ",\"wg\":{}", crate::net::wg::status());
    match crate::watchdog::status() {
        Some(w) => {
            let _ = write!(
                s,
                ",\"watchdog\":{{\"enabled\":{},\"hardware\":{},\"hw_secs\":{},\"last_reset_by_watchdog\":{}}}",
                w.enabled,
                w.hw.map(json_str).unwrap_or_else(|| String::from("null")),
                w.hw_secs,
                w.fired_last_boot
            );
        }
        None => s.push_str(",\"watchdog\":null"),
    }
    s.push('}');
    s
}
