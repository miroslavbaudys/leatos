//! The management API's routes: which request is which ([`route`]), who may
//! make it ([`Route::access`], [`Route::admit`]) and what must be so for it
//! ([`Route::ready`]). The kernel checks the credentials and does the work.
//!
//! [`Route::access`] names every route: a new one does not compile until
//! somebody decided who may use it.

use crate::{Head, Method, basic_auth, query_param};

/// The status and message a request is refused with.
pub type Refusal = (u16, &'static str);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    Index,
    /// Whether a password exists.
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
    /// The full backup, secrets included.
    Backup,
    RestoreCheck,
    /// `POST /api/restore[?then=reboot|poweroff]`.
    Restore {
        power_off: bool,
    },
    /// Credentials check for the page's login form.
    Login,
    /// Ends the session whose token it carries, nothing else.
    Logout,
    /// Fetch every DNS blocklist now.
    BlockUpdate,
    /// `POST /api/unifi/{adopt,forget,drop,retry}?mac=…`: a UniFi device
    /// (docs/unifi-devices.md).
    Unifi(UnifiAct, [u8; 6]),
    /// `GET /api/unifi/ssh`: the login of the configured devices, in clear.
    UnifiSsh,
    /// `GET /api/unifi/clients[?mac=…]`: where Wi-Fi clients were; of one,
    /// all of it.
    UnifiClients(Option<[u8; 6]>),
    /// `GET /api/unifi/channels`: what each access point hears.
    UnifiChannels,
    /// How busy they were, hour by hour.
    UnifiAir,
    /// `GET /api/unifi/traffic?mac=…[&of=…][&range=day]`: what went through a
    /// device.
    UnifiTraffic([u8; 6]),
    /// `GET /api/unifi/hosts`: the clients at the switches' ports.
    UnifiHosts,
    /// `GET /api/makers`: MAC address prefixes and who has them.
    Makers,
    /// `POST /api/unifi/clients/clear`: forget it, on the disk too.
    UnifiClientsClear,
    /// `GET /api/dns/block/test?name=…[&network=…]`: is it blocked.
    BlockTest,
    Log,
    /// The boot log.
    LogBoot,
    /// The previous boot's log.
    LogPrev,
    /// `GET /api/log/disk[?before=SEQ]`: a page of the log saved on the
    /// data partition.
    LogDisk(Option<u64>),
    /// Every disk's raw health data (docs/disk-health.md).
    DiskRaw,
    /// Every disk's health, parsed.
    Disk,
    /// Start a self-test on the store disk: extended or short.
    DiskSelfTest(bool),
    /// `GET /api/traffic[?range=day|week|month][&tz=MINUTES]`: per device
    /// (docs/traffic.md).
    Traffic,
    TrafficClear,
    /// `POST /api/storage/data/{create,format}[/confirm]`: the data
    /// partition (docs/data-partition.md §5.2): the plan, or with
    /// `/confirm` (within a minute of it) written.
    DataPartition {
        format: bool,
        confirm: bool,
    },
    /// `POST /api/storage/enlarge[/confirm]`: a bigger store (docs/upgrades.md §8), as above.
    StoreEnlarge {
        confirm: bool,
    },
}

/// What to do with a UniFi device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnifiAct {
    /// Take one in factory state.
    Adopt,
    /// Take one over from another controller; the body is its key.
    Take,
    /// What the settings in the body, from another controller, are here.
    /// Changes nothing.
    Settings,
    /// Reset it to factory state, then drop it.
    Forget,
    /// Drop it without telling it (it is gone).
    Drop,
    /// Send a configuration that failed again.
    Retry,
    /// Disconnect this client of an access point, so that it connects again.
    Kick([u8; 6]),
    /// And do not let it in for some minutes.
    Away([u8; 6]),
    /// Restart it.
    Restart,
    /// Blink, to find it; or stop.
    Locate(bool),
    /// Take the power from what this port feeds, and give it back.
    Power(u8),
}

fn mac(s: &str) -> Option<[u8; 6]> {
    let mut out = [0; 6];
    let mut parts = s.split(':');
    for b in &mut out {
        let p = parts.next().filter(|p| p.len() == 2 && p.bytes().all(|c| c.is_ascii_hexdigit()))?;
        *b = u8::from_str_radix(p, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

/// Who may make a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Anyone.
    Public,
    /// Anyone while no password exists, else who is logged in.
    Read,
    /// Who is logged in; nobody while no password exists.
    Login,
    /// Who sends the password itself: a session token is not enough.
    Password,
}

/// What [`Route::ready`] looks at.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// There is a store to save to.
    pub store: bool,
    /// A store operation runs.
    pub busy: bool,
    /// This boot's config is an unconfirmed trial.
    pub config_trial: bool,
    /// This boot's kernel is one.
    pub image_trial: bool,
    /// A reboot, power-off or new kernel is accepted and about to happen: a trial may be
    /// stored, and a save would now overwrite the confirmed record it falls back to.
    pub restarting: bool,
}

/// The route of a request: 404 for an unknown path, 405 for another method
/// than the path's, 400 for a parameter that does not say what to do.
pub fn route(head: &Head) -> Result<Route, Refusal> {
    use Method::{Get, Post};
    let (method, route) = match head.path.as_str() {
        "/" | "/index.html" => (Get, Route::Index),
        "/api/info" => (Get, Route::Info),
        "/api/status" => (Get, Route::Status),
        "/api/events" => (Get, Route::Events),
        "/api/upgrade" => (Post, Route::Upgrade),
        "/api/upgrade/persist" => (Post, Route::UpgradePersist),
        "/api/upgrade/confirm" => (Post, Route::UpgradeConfirm),
        "/api/upgrade/revert" => (Post, Route::UpgradeRevert),
        "/api/reboot" => (Post, Route::Reboot),
        "/api/config" if head.method == Post => (Post, Route::ConfigPut),
        "/api/config" => (Get, Route::ConfigGet),
        "/api/config.json" => (Get, Route::ConfigJson),
        "/api/config/effective" => (Get, Route::EffectiveGet),
        "/api/config/effective.json" => (Get, Route::EffectiveJson),
        "/api/config/confirm" => (Post, Route::ConfigConfirm),
        "/api/config/revert" => (Post, Route::ConfigRevert),
        "/api/backup" => (Get, Route::Backup),
        "/api/restore/check" => (Post, Route::RestoreCheck),
        "/api/restore" => (Post, Route::Restore { power_off: false }),
        "/api/login" => (Post, Route::Login),
        "/api/logout" => (Post, Route::Logout),
        "/api/dns/block/update" => (Post, Route::BlockUpdate),
        "/api/dns/block/test" => (Get, Route::BlockTest),
        "/api/unifi/adopt" => (Post, Route::Unifi(UnifiAct::Adopt, [0; 6])),
        "/api/unifi/take" => (Post, Route::Unifi(UnifiAct::Take, [0; 6])),
        "/api/unifi/settings" => (Post, Route::Unifi(UnifiAct::Settings, [0; 6])),
        "/api/unifi/forget" => (Post, Route::Unifi(UnifiAct::Forget, [0; 6])),
        "/api/unifi/drop" => (Post, Route::Unifi(UnifiAct::Drop, [0; 6])),
        "/api/unifi/retry" => (Post, Route::Unifi(UnifiAct::Retry, [0; 6])),
        "/api/unifi/restart" => (Post, Route::Unifi(UnifiAct::Restart, [0; 6])),
        "/api/unifi/locate" => (Post, Route::Unifi(UnifiAct::Locate(true), [0; 6])),
        "/api/unifi/unlocate" => (Post, Route::Unifi(UnifiAct::Locate(false), [0; 6])),
        "/api/unifi/power" => (Post, Route::Unifi(UnifiAct::Power(0), [0; 6])),
        "/api/unifi/away" => (Post, Route::Unifi(UnifiAct::Away([0; 6]), [0; 6])),
        "/api/unifi/kick" => (Post, Route::Unifi(UnifiAct::Kick([0; 6]), [0; 6])),
        "/api/unifi/ssh" => (Get, Route::UnifiSsh),
        "/api/unifi/clients" => (Get, Route::UnifiClients(None)),
        "/api/unifi/channels" => (Get, Route::UnifiChannels),
        "/api/unifi/air" => (Get, Route::UnifiAir),
        "/api/unifi/traffic" => (Get, Route::UnifiTraffic([0; 6])),
        "/api/unifi/hosts" => (Get, Route::UnifiHosts),
        "/api/makers" => (Get, Route::Makers),
        "/api/unifi/clients/clear" => (Post, Route::UnifiClientsClear),
        "/api/traffic" => (Get, Route::Traffic),
        "/api/traffic/clear" => (Post, Route::TrafficClear),
        "/api/log" => (Get, Route::Log),
        "/api/log/boot" => (Get, Route::LogBoot),
        "/api/log/prev" => (Get, Route::LogPrev),
        "/api/log/disk" => (Get, Route::LogDisk(None)),
        "/api/disk/raw" => (Get, Route::DiskRaw),
        "/api/disk" => (Get, Route::Disk),
        "/api/disk/selftest/short" => (Post, Route::DiskSelfTest(false)),
        "/api/disk/selftest/extended" => (Post, Route::DiskSelfTest(true)),
        "/api/storage/data/create" => (Post, Route::DataPartition { format: false, confirm: false }),
        "/api/storage/data/create/confirm" => (Post, Route::DataPartition { format: false, confirm: true }),
        "/api/storage/data/format" => (Post, Route::DataPartition { format: true, confirm: false }),
        "/api/storage/data/format/confirm" => (Post, Route::DataPartition { format: true, confirm: true }),
        "/api/storage/enlarge" => (Post, Route::StoreEnlarge { confirm: false }),
        "/api/storage/enlarge/confirm" => (Post, Route::StoreEnlarge { confirm: true }),
        _ => return Err((404, "not found")),
    };
    if head.method != method {
        return Err((405, "method not allowed"));
    }
    match route {
        Route::Restore { .. } => match query_param(&head.query, "then").as_deref() {
            None | Some("reboot") => Ok(Route::Restore { power_off: false }),
            Some("poweroff") => Ok(Route::Restore { power_off: true }),
            Some(_) => Err((400, "then= must be reboot or poweroff")),
        },
        Route::Unifi(act, _) => match query_param(&head.query, "mac").as_deref().and_then(mac) {
            Some(ap) => match (act, query_param(&head.query, "client").as_deref().and_then(mac)) {
                (UnifiAct::Kick(_), Some(client)) => Ok(Route::Unifi(UnifiAct::Kick(client), ap)),
                (UnifiAct::Away(_), Some(client)) => Ok(Route::Unifi(UnifiAct::Away(client), ap)),
                (UnifiAct::Kick(_) | UnifiAct::Away(_), None) => Err((400, "client= must be a client's MAC address")),
                (UnifiAct::Power(_), _) => match query_param(&head.query, "port").and_then(|p| p.parse().ok()) {
                    Some(port @ 1..) => Ok(Route::Unifi(UnifiAct::Power(port), ap)),
                    _ => Err((400, "port= must be the number of a port")),
                },
                _ => Ok(Route::Unifi(act, ap)),
            },
            None => Err((400, "mac= must be a device's MAC address")),
        },
        Route::UnifiClients(_) => match query_param(&head.query, "mac") {
            None => Ok(route),
            Some(m) => mac(&m).map(|m| Route::UnifiClients(Some(m))).ok_or((400, "mac= must be a client's MAC address")),
        },
        Route::UnifiTraffic(_) => {
            query_param(&head.query, "mac").as_deref().and_then(mac).map(Route::UnifiTraffic).ok_or((400, "mac= must be a device's MAC address"))
        }
        Route::LogDisk(_) => match query_param(&head.query, "before") {
            None => Ok(route),
            Some(b) => b.parse().map(|b| Route::LogDisk(Some(b))).map_err(|_| (400, "before= must be a batch number")),
        },
        _ => Ok(route),
    }
}

impl Route {
    pub fn access(self) -> Access {
        match self {
            Self::Index | Self::Info | Self::Logout => Access::Public,
            Self::Status
            | Self::Events
            | Self::BlockTest
            | Self::ConfigGet
            | Self::ConfigJson
            | Self::EffectiveGet
            | Self::EffectiveJson => Access::Read,
            Self::Upgrade
            | Self::UpgradePersist
            | Self::UpgradeConfirm
            | Self::UpgradeRevert
            | Self::Reboot
            | Self::ConfigPut
            | Self::ConfigConfirm
            | Self::ConfigRevert
            | Self::RestoreCheck
            | Self::Restore { .. }
            | Self::BlockUpdate
            | Self::Unifi(..)
            | Self::UnifiSsh
            | Self::UnifiClients(_)
            | Self::UnifiChannels
            | Self::UnifiAir
            | Self::UnifiTraffic(_)
            | Self::UnifiHosts
            | Self::Makers
            | Self::UnifiClientsClear
            | Self::Traffic
            | Self::TrafficClear
            | Self::Log
            | Self::LogBoot
            | Self::LogPrev
            | Self::LogDisk(_)
            | Self::DiskRaw
            | Self::Disk
            | Self::DiskSelfTest(_)
            | Self::DataPartition { .. }
            | Self::StoreEnlarge { .. } => Access::Login,
            // Every secret in the clear, and the page keeps its session
            // token in the browser: the password is asked again.
            Self::Backup => Access::Password,
            // A session must not make another: that one would outlive its logout.
            Self::Login => Access::Password,
        }
    }

    /// May this request be made? `authorize` checks its credentials (and
    /// refuses all while no password exists); it is called only where they
    /// matter, as a wrong password there counts against its sender.
    pub fn admit(
        self,
        head: &Head,
        password_exists: bool,
        authorize: impl FnOnce() -> Result<(), Refusal>,
    ) -> Result<(), Refusal> {
        match self.access() {
            Access::Public => Ok(()),
            Access::Read if !password_exists => Ok(()),
            Access::Password if password_exists && basic_auth(head).is_none() => {
                Err((401, "a session is not enough here: give the password itself (Basic auth)"))
            }
            Access::Read | Access::Login | Access::Password => authorize(),
        }
    }

    /// Can it be done now? For an admitted request.
    pub fn ready(self, head: &Head, now: &State) -> Result<(), Refusal> {
        const CONFIG_TRIAL: Refusal = (409, "a trial config is pending: confirm or revert it first");
        const IMAGE_TRIAL: Refusal = (409, "a trial kernel is pending: confirm or revert it first");
        let no_store = match self {
            Self::ConfigPut | Self::ConfigConfirm | Self::ConfigRevert | Self::Restore { .. } => {
                Some("no store: the config cannot be saved")
            }
            Self::UpgradePersist | Self::UpgradeConfirm | Self::UpgradeRevert => {
                Some("no store: the kernel cannot be stored")
            }
            Self::Unifi(..) => Some("no store: the devices' keys cannot be saved"),
            Self::DiskSelfTest(_) => Some("no store: the self-test runs on the store's disk"),
            Self::DataPartition { .. } | Self::StoreEnlarge { .. } | Self::LogDisk(_) => {
                Some("no store: the data partition goes on the store's disk")
            }
            _ => None,
        };
        if let Some(why) = no_store
            && !now.store
        {
            return Err((501, why));
        }
        if now.restarting && (no_store.is_some() || matches!(self, Self::Upgrade | Self::Reboot)) {
            return Err((409, "the router is about to restart"));
        }
        if no_store.is_some() && now.busy {
            return Err((409, "another store operation is in progress"));
        }
        match self {
            Self::ConfigPut | Self::Restore { .. } if now.config_trial => Err(CONFIG_TRIAL),
            Self::ConfigPut | Self::Restore { .. } if now.image_trial => Err(IMAGE_TRIAL),
            Self::ConfigConfirm | Self::ConfigRevert if !now.config_trial => Err((409, "no trial config pending")),
            Self::Upgrade | Self::UpgradePersist if now.image_trial => Err(IMAGE_TRIAL),
            Self::UpgradePersist if now.config_trial => Err(CONFIG_TRIAL),
            Self::UpgradePersist if head.header("x-cmdline").is_some() => {
                Err((422, "X-Cmdline: a stored kernel boots with the boot partition's command line"))
            }
            Self::UpgradeConfirm | Self::UpgradeRevert if !now.image_trial => Err((409, "no trial kernel pending")),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Access::{Login, Password, Public, Read};
    use Method::{Get, Other, Post};
    use alloc::string::String;
    use alloc::vec::Vec;

    /// The whole API as documented (kernel/src/net/mgmt.rs), written out a
    /// second time on purpose: opening a route takes a change here too.
    const API: &[(Method, &str, Route, Access)] = &[
        (Get, "/", Route::Index, Public),
        (Get, "/index.html", Route::Index, Public),
        (Get, "/api/info", Route::Info, Public),
        (Post, "/api/logout", Route::Logout, Public),
        (Get, "/api/status", Route::Status, Read),
        (Get, "/api/events", Route::Events, Read),
        (Get, "/api/config", Route::ConfigGet, Read),
        (Get, "/api/config.json", Route::ConfigJson, Read),
        (Get, "/api/config/effective", Route::EffectiveGet, Read),
        (Get, "/api/config/effective.json", Route::EffectiveJson, Read),
        (Get, "/api/dns/block/test", Route::BlockTest, Read),
        (Get, "/api/backup", Route::Backup, Password),
        (Post, "/api/login", Route::Login, Password),
        (Post, "/api/reboot", Route::Reboot, Login),
        (Post, "/api/upgrade", Route::Upgrade, Login),
        (Post, "/api/upgrade/persist", Route::UpgradePersist, Login),
        (Post, "/api/upgrade/confirm", Route::UpgradeConfirm, Login),
        (Post, "/api/upgrade/revert", Route::UpgradeRevert, Login),
        (Post, "/api/config", Route::ConfigPut, Login),
        (Post, "/api/config/confirm", Route::ConfigConfirm, Login),
        (Post, "/api/config/revert", Route::ConfigRevert, Login),
        (Post, "/api/restore/check", Route::RestoreCheck, Login),
        (Post, "/api/restore", Route::Restore { power_off: false }, Login),
        (Post, "/api/dns/block/update", Route::BlockUpdate, Login),
        (Get, "/api/traffic", Route::Traffic, Login),
        (Get, "/api/unifi/ssh", Route::UnifiSsh, Login),
        (Get, "/api/unifi/clients", Route::UnifiClients(None), Login),
        (Get, "/api/unifi/channels", Route::UnifiChannels, Login),
        (Get, "/api/unifi/air", Route::UnifiAir, Login),
        (Get, "/api/unifi/hosts", Route::UnifiHosts, Login),
        (Get, "/api/makers", Route::Makers, Login),
        (Post, "/api/unifi/clients/clear", Route::UnifiClientsClear, Login),
        (Post, "/api/traffic/clear", Route::TrafficClear, Login),
        (Get, "/api/log", Route::Log, Login),
        (Get, "/api/log/boot", Route::LogBoot, Login),
        (Get, "/api/log/prev", Route::LogPrev, Login),
        (Get, "/api/log/disk", Route::LogDisk(None), Login),
        (Get, "/api/disk", Route::Disk, Login),
        (Get, "/api/disk/raw", Route::DiskRaw, Login),
        (Post, "/api/disk/selftest/short", Route::DiskSelfTest(false), Login),
        (Post, "/api/disk/selftest/extended", Route::DiskSelfTest(true), Login),
        (Post, "/api/storage/data/create", Route::DataPartition { format: false, confirm: false }, Login),
        (Post, "/api/storage/data/create/confirm", Route::DataPartition { format: false, confirm: true }, Login),
        (Post, "/api/storage/data/format", Route::DataPartition { format: true, confirm: false }, Login),
        (Post, "/api/storage/data/format/confirm", Route::DataPartition { format: true, confirm: true }, Login),
        (Post, "/api/storage/enlarge", Route::StoreEnlarge { confirm: false }, Login),
        (Post, "/api/storage/enlarge/confirm", Route::StoreEnlarge { confirm: true }, Login),
    ];

    const UNIFI: [u8; 6] = [2, 0, 0, 0, 0, 8];

    #[test]
    fn a_unifi_device_is_named_by_its_mac() {
        for q in ["", "mac=", "mac=02:00:00:00:00", "mac=02:00:00:00:00:08:09", "mac=2:0:0:0:0:8", "mac=+2:00:00:00:00:08"] {
            let r = route(&head(Post, &alloc::format!("/api/unifi/adopt?{q}"), &[]));
            assert_eq!(r, Err((400, "mac= must be a device's MAC address")), "{q}");
        }
    }

    #[test]
    fn a_kick_names_the_client_too() {
        let kick = |q: &str| route(&head(Post, &(String::from("/api/unifi/kick?mac=02:00:00:00:00:08") + q), &[]));
        let r = kick("&client=02:00:00:00:01:01").unwrap();
        assert_eq!((r, r.access()), (Route::Unifi(UnifiAct::Kick([2, 0, 0, 0, 1, 1]), UNIFI), Login));
        for q in ["", "&client=", "&client=02:00:00:00:01"] {
            assert_eq!(kick(q), Err((400, "client= must be a client's MAC address")), "{q}");
        }
        let away = |q: &str| route(&head(Post, &(String::from("/api/unifi/away?mac=02:00:00:00:00:08") + q), &[]));
        assert_eq!(away("&client=02:00:00:00:01:01"), Ok(Route::Unifi(UnifiAct::Away([2, 0, 0, 0, 1, 1]), UNIFI)));
        assert!(away("").is_err());
    }

    #[test]
    fn the_history_of_one_client() {
        let get = |q: &str| route(&head(Get, &(String::from("/api/unifi/clients") + q), &[]));
        assert_eq!(get("?mac=02:00:00:00:00:08"), Ok(Route::UnifiClients(Some(UNIFI))));
        assert_eq!(get("?mac=x"), Err((400, "mac= must be a client's MAC address")));
    }

    #[test]
    fn a_power_cycle_names_the_port_too() {
        let traffic = |q: &str| route(&head(Get, &(String::from("/api/unifi/traffic") + q), &[]));
        let r = traffic("?mac=02:00:00:00:00:08&of=na%20Home&range=day").unwrap();
        assert_eq!((r, r.access()), (Route::UnifiTraffic(UNIFI), Login));
        assert!(traffic("").is_err() && traffic("?mac=x").is_err());
        let power = |q: &str| route(&head(Post, &(String::from("/api/unifi/power?mac=02:00:00:00:00:08") + q), &[]));
        let r = power("&port=3").unwrap();
        assert_eq!((r, r.access()), (Route::Unifi(UnifiAct::Power(3), UNIFI), Login));
        for q in ["", "&port=", "&port=0", "&port=256", "&port=-1", "&port=a"] {
            assert_eq!(power(q), Err((400, "port= must be the number of a port")), "{q}");
        }
    }

    const UNIFI_API: &[(&str, UnifiAct)] = &[
        ("/api/unifi/adopt", UnifiAct::Adopt),
        ("/api/unifi/take", UnifiAct::Take),
        ("/api/unifi/settings", UnifiAct::Settings),
        ("/api/unifi/forget", UnifiAct::Forget),
        ("/api/unifi/drop", UnifiAct::Drop),
        ("/api/unifi/retry", UnifiAct::Retry),
        ("/api/unifi/restart", UnifiAct::Restart),
        ("/api/unifi/locate", UnifiAct::Locate(true)),
        ("/api/unifi/unlocate", UnifiAct::Locate(false)),
    ];

    /// The routes that need a parameter: as [`API`]'s tests.
    #[test]
    fn unifi_routes_and_who_may_use_them() {
        for &(path, act) in UNIFI_API {
            let target = String::from(path) + "?mac=02:00:00:00:00:08";
            let h = head(Post, &target, &[]);
            let r = route(&h).unwrap();
            assert_eq!((r, r.access()), (Route::Unifi(act, UNIFI), Login));
            assert_eq!(route(&head(Get, &target, &[])), Err((405, "method not allowed")));
            assert_eq!(route(&head(Post, &target.replace('?', "/?"), &[])), Err((404, "not found")));
            let at = |s: State| status(r.ready(&h, &s));
            let fine = State { store: true, ..State::default() };
            assert_eq!([at(State::default()), at(State { busy: true, ..fine }), at(fine)], [501, 409, 200]);
        }
    }

    const DENIED: Refusal = (401, "denied");

    fn head(method: Method, target: &str, headers: &[(&str, &str)]) -> Head {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        Head {
            method,
            path: path.into(),
            query: query.into(),
            content_length: 0,
            headers: headers.iter().map(|&(n, v)| (n.into(), v.into())).collect(),
        }
    }

    fn status(r: Result<(), Refusal>) -> u16 {
        r.map_or_else(|(code, _)| code, |()| 200)
    }

    #[test]
    fn every_route_and_who_may_use_it() {
        for &(method, path, want, access) in API {
            assert_eq!(route(&head(method, path, &[])), Ok(want), "{path}");
            assert_eq!(want.access(), access, "{path}");
        }
    }

    #[test]
    fn other_methods_and_paths_are_refused() {
        for &(_, path, ..) in API {
            for method in [Get, Post, Other] {
                let known = API.iter().any(|&(m, p, ..)| (m, p) == (method, path));
                let r = route(&head(method, path, &[]));
                assert_eq!(r.is_ok(), known, "{method:?} {path}");
                assert!(known || r == Err((405, "method not allowed")), "{method:?} {path}");
            }
            // Nothing but the exact path: no way around by spelling it differently.
            for other in [
                String::from(path) + "/",
                String::from("/") + path,
                path.to_ascii_uppercase(),
                String::from(path) + "%20",
                path.replacen("/api", "/%61pi", 1),
                path.replacen("/api", "/x/../api", 1),
            ] {
                if API.iter().all(|&(_, p, ..)| p != other) {
                    for method in [Get, Post] {
                        assert_eq!(route(&head(method, &other, &[])), Err((404, "not found")), "{other}");
                    }
                }
            }
        }
        assert_eq!(route(&head(Get, "/api", &[])), Err((404, "not found")));
    }

    #[test]
    fn what_needs_the_password() {
        let basic = [("authorization", "Basic YWRtaW46eA==")];
        let bearer = [("authorization", "Bearer abc")];
        for &(method, path, r, access) in API {
            // (a password exists, headers, credentials good) → (status, credentials looked at)
            let ask = |exists: bool, headers: &[(&str, &str)], good: bool| {
                let mut asked = false;
                let res = r.admit(&head(method, path, headers), exists, || {
                    asked = true;
                    if good { Ok(()) } else { Err(DENIED) }
                });
                (status(res), asked)
            };
            let want = |open: bool| if open { (200, false) } else { (401, true) };
            // No password exists: the credentials check refuses all it is asked.
            assert_eq!(ask(false, &[], false), want(matches!(access, Public | Read)), "{path}");
            // One does.
            assert_eq!(ask(true, &basic, false), want(access == Public), "{path}");
            assert_eq!(ask(true, &basic, true), (200, access != Public), "{path}");
            let token = match access {
                Public => (200, false),
                // Refused before the token is looked at, even a good one.
                Password => (401, false),
                Read | Login => (200, true),
            };
            assert_eq!(ask(true, &bearer, true), token, "{path}");
            // No credentials at all.
            assert_eq!(ask(true, &[], false).0, if access == Public { 200 } else { 401 }, "{path}");
        }
    }

    #[test]
    fn restore_then() {
        let r = |q: &str| route(&head(Post, &(String::from("/api/restore") + q), &[]));
        for q in ["", "?then=reboot", "?x=1", "?then=reboot&then=poweroff"] {
            assert_eq!(r(q), Ok(Route::Restore { power_off: false }), "{q}");
        }
        assert_eq!(r("?then=poweroff"), Ok(Route::Restore { power_off: true }));
        // Never a reboot nobody asked for, unreadable text included.
        for q in ["?then=", "?then=off", "?then=Poweroff", "?then=%ff", "?then=poweroff%ff"] {
            assert_eq!(r(q), Err((400, "then= must be reboot or poweroff")), "{q}");
        }
    }

    #[test]
    fn saved_log_pages() {
        let r = |q: &str| route(&head(Get, &(String::from("/api/log/disk") + q), &[]));
        assert_eq!(r("?before=17"), Ok(Route::LogDisk(Some(17))));
        for q in ["?before=", "?before=-1", "?before=x", "?before=%ff", "?before=18446744073709551616"] {
            assert_eq!(r(q), Err((400, "before= must be a batch number")), "{q}");
        }
    }

    #[test]
    fn what_must_be_so() {
        let fine = State { store: true, ..State::default() };
        // Not allowed: (without a store, while it is busy, with a trial config, with a trial
        // kernel, with neither trial).
        let table: Vec<_> = API
            .iter()
            .map(|&(method, path, r, _)| {
                let h = head(method, path, &[]);
                let at = |s: State| status(r.ready(&h, &s));
                // With both trials, so that only the store decides.
                let trial = !matches!(r, Route::ConfigPut | Route::Restore { .. } | Route::Upgrade | Route::UpgradePersist);
                let t = State { config_trial: trial, image_trial: trial, ..fine };
                let codes = [
                    at(State { store: false, ..t }),
                    at(State { busy: true, ..t }),
                    at(State { config_trial: true, ..fine }),
                    at(State { image_trial: true, ..fine }),
                    at(fine),
                ];
                (path, r, codes)
            })
            .collect();
        for (path, r, codes) in table {
            let want = match r {
                Route::ConfigPut | Route::Restore { .. } | Route::UpgradePersist => [501, 409, 409, 409, 200],
                Route::Upgrade => [200, 200, 200, 409, 200],
                Route::ConfigConfirm | Route::ConfigRevert => [501, 409, 200, 409, 409],
                Route::UpgradeConfirm | Route::UpgradeRevert => [501, 409, 409, 200, 409],
                Route::DiskSelfTest(_) | Route::DataPartition { .. } | Route::StoreEnlarge { .. } | Route::LogDisk(_) => [501, 409, 200, 200, 200],
                _ => [200; 5],
            };
            assert_eq!(codes, want, "{path} {r:?}");
            // About to restart: nothing that saves or restarts.
            let h = head(Post, path, &[]);
            let now = State { restarting: true, config_trial: want[2] == 200, image_trial: want[3] == 200, ..fine };
            let changes = want[0] == 501 || matches!(r, Route::Upgrade | Route::Reboot);
            assert_eq!(status(r.ready(&h, &now)), if changes { 409 } else { 200 }, "{path} {r:?} restarting");
        }
        // A command line only goes with a kernel started right away.
        let h = head(Post, "/api/upgrade", &[("x-cmdline", "a=1")]);
        assert_eq!(status(Route::UpgradePersist.ready(&h, &fine)), 422);
        assert_eq!(status(Route::Upgrade.ready(&h, &fine)), 200);
    }
}
