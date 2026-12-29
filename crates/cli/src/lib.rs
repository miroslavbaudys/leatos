//! The serial console CLI, sans-IO:
//!
//! - [`LineEditor`]: bytes from the UART in, bytes to echo and finished
//!   lines out (backspace, Ctrl-U, Ctrl-C, history with the arrow keys)
//! - [`parse`]: a line → a [`Command`]
//!
//! The kernel (`kernel/src/cli.rs`) runs the commands.
//!
//! `#![no_std]` + `alloc`, no unsafe.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod editor;
#[cfg(test)]
mod tests;

pub use editor::{LineEditor, Output, MAX_LINE};

use alloc::string::String;

/// Which config `config show` prints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Which {
    /// What runs: stored config + boot arguments.
    Running,
    /// What the store holds (or the defaults).
    Stored,
    /// The edit in progress.
    Pending,
}

/// What `log` shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogArg {
    /// The last N lines.
    Last(usize),
    All,
    Clear,
    /// `log boot`: the boot log (what boot printed, kept from the first line).
    Boot,
    /// `log prev`: the previous boot's log (the persistent log).
    Prev,
    /// `log disk [N]`: the last N lines of the log saved on the data
    /// partition (all boots; docs/data-partition.md §7).
    Disk(usize),
    /// `log mark <text>`: a line of the operator's in the log (and so on
    /// disk), e.g. before a test or a change.
    Mark(String),
}

/// What `dns block` does (docs/dns-blocklists.md §6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageArg {
    /// Its areas and their use.
    Status,
    /// Make one in the free space after the store: shown, or with `yes`
    /// (after it was shown) written.
    Create { yes: bool },
    /// Format it again (erases it): shown, or with `yes` written.
    Format { yes: bool },
    /// A bigger store before it (docs/upgrades.md §8): shown, or with `yes` written.
    Enlarge { yes: bool },
}

impl StorageArg {
    /// Works on the disk for long: what writes, after its `yes`.
    pub fn writes(&self) -> bool {
        matches!(self, Self::Create { yes: true } | Self::Format { yes: true } | Self::Enlarge { yes: true })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlockArg {
    /// The lists and counters.
    Status,
    /// Fetch every list now.
    Update,
    /// Whether a name is blocked, for a network (default: the first).
    Test { name: String, network: Option<String> },
}

/// Lines `log` shows without an argument.
pub const LOG_DEFAULT_LINES: usize = 40;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Help,
    Status,
    Leases,
    Routes,
    /// `disk`: each disk's health (docs/disk-health.md).
    Disk,
    /// `storage data ...`: the data partition (docs/data-partition.md).
    Storage(StorageArg),
    /// `log [N|all|boot|prev|clear|disk [N]|mark <text>]`: the last N lines
    /// of the RAM log, all of it, the boot log, the previous boot's log, the
    /// log saved on the data partition, or a line of the operator's.
    Log(LogArg),
    Show(Which),
    /// `config set <path> = <value>`: the assignment, verbatim.
    Set(String),
    Unset(String),
    Diff,
    Save,
    Discard,
    Reboot,
    /// `reboot default`: on a Raspberry Pi started by tryboot, boot the
    /// firmware's default next (else as `reboot`).
    RebootDefault,
    /// `dns block [status|update|test <name> [network]]`.
    DnsBlock(BlockArg),
}

pub const HELP: &str = "\
commands:
  status                         system, ports, WAN, time, watchdog, CPU
  leases                         DHCP leases
  routes                         routing table
  disk                           disk health (SMART)
  storage data [status]          the data partition: areas, log ring
  storage data create [yes]      make one in the disk's free space (shows it; yes writes it)
  storage data format [yes]      erase and format it again (shows it; yes writes it)
  storage enlarge [yes]          room for bigger kernels (shows it; yes writes it)
  log [N|all|clear]              messages after boot (default: last 40 lines)
  log boot                       what boot printed (like dmesg)
  log prev                       the previous boot's log (after a reboot, crash or upgrade)
  log disk [N]                   the log saved on the data partition, all boots (default: 40 lines)
  log mark <text>                put a line of your own into the log
  config show [running|stored|pending]
  config set <setting> = <value> edit (TOML), e.g. config set shaping.up_kbit = 18000
  config unset <setting>         back to the default
  config diff                    pending edit vs stored config
  config save                    check, store and apply the edit
  config discard                 drop the edit
  dns block [status]             blocked names: lists, counters
  dns block update               fetch every blocklist now
  dns block test <name> [net]    is it blocked, and by which list
  reboot [default]               restart (default: a Pi started by tryboot
                                 boots the firmware's default next)
keys: Backspace, Ctrl-U clear line, Ctrl-C cancel, Up/Down history";

/// One line → a command. Empty lines are `Ok(None)`.
pub fn parse(line: &str) -> Result<Option<Command>, String> {
    let line = line.trim();
    let mut words = line.split_whitespace();
    let Some(first) = words.next() else {
        return Ok(None);
    };
    let rest: alloc::vec::Vec<&str> = words.collect();
    let bad = |m: &str| Err(String::from(m));
    let cmd = match (first, rest.as_slice()) {
        ("help" | "?", []) => Command::Help,
        ("status", []) => Command::Status,
        ("leases", []) => Command::Leases,
        ("routes", []) => Command::Routes,
        ("disk", []) => Command::Disk,
        ("storage", ["data"] | ["data", "status"]) => Command::Storage(StorageArg::Status),
        ("storage", ["data", "create"]) => Command::Storage(StorageArg::Create { yes: false }),
        ("storage", ["data", "create", "yes"]) => Command::Storage(StorageArg::Create { yes: true }),
        ("storage", ["data", "format"]) => Command::Storage(StorageArg::Format { yes: false }),
        ("storage", ["data", "format", "yes"]) => Command::Storage(StorageArg::Format { yes: true }),
        ("storage", ["enlarge"]) => Command::Storage(StorageArg::Enlarge { yes: false }),
        ("storage", ["enlarge", "yes"]) => Command::Storage(StorageArg::Enlarge { yes: true }),
        ("storage", _) => return bad("usage: storage data [status|create [yes]|format [yes]] | storage enlarge [yes]"),
        ("log", []) => Command::Log(LogArg::Last(LOG_DEFAULT_LINES)),
        ("log", ["all"]) => Command::Log(LogArg::All),
        ("log", ["clear"]) => Command::Log(LogArg::Clear),
        ("log", ["boot"]) => Command::Log(LogArg::Boot),
        ("log", ["prev"]) => Command::Log(LogArg::Prev),
        ("log", [n]) if n.parse::<usize>().is_ok_and(|n| n > 0) => {
            Command::Log(LogArg::Last(n.parse().unwrap_or(LOG_DEFAULT_LINES)))
        }
        ("log", ["disk"]) => Command::Log(LogArg::Disk(LOG_DEFAULT_LINES)),
        ("log", ["disk", n]) if n.parse::<usize>().is_ok_and(|n| n > 0) => {
            Command::Log(LogArg::Disk(n.parse().unwrap_or(LOG_DEFAULT_LINES)))
        }
        ("log", ["mark", _, ..]) => {
            // The text verbatim (one line: no control characters).
            let text = line.strip_prefix("log").unwrap_or("").trim_start();
            let text = text.strip_prefix("mark").unwrap_or("").trim();
            if text.len() > 200 || text.chars().any(char::is_control) {
                return bad("log mark: at most 200 characters, no control characters");
            }
            Command::Log(LogArg::Mark(text.into()))
        }
        ("log", _) => return bad("usage: log [N|all|boot|prev|clear|disk [N]|mark <text>]"),
        ("reboot", []) => Command::Reboot,
        ("reboot", ["default"]) => Command::RebootDefault,
        ("config", ["show"] | ["show", "running"]) => Command::Show(Which::Running),
        ("config", ["show", "stored"]) => Command::Show(Which::Stored),
        ("config", ["show", "pending"]) => Command::Show(Which::Pending),
        ("config", ["show", ..]) => return bad("usage: config show [running|stored|pending]"),
        ("config", ["set", ..]) => {
            // The assignment verbatim: values may contain spaces.
            let a = line
                .strip_prefix("config")
                .map(str::trim_start)
                .and_then(|l| l.strip_prefix("set"))
                .map(str::trim)
                .unwrap_or("");
            if !a.contains('=') || a.starts_with('=') {
                return bad("usage: config set <setting> = <value>");
            }
            Command::Set(a.into())
        }
        ("config", ["unset", path]) => Command::Unset((*path).into()),
        ("config", ["unset", ..]) => return bad("usage: config unset <setting>"),
        ("config", ["diff"]) => Command::Diff,
        ("config", ["save"]) => Command::Save,
        ("config", ["discard"]) => Command::Discard,
        ("config", _) => return bad("usage: config show|set|unset|diff|save|discard"),
        ("dns", ["block"] | ["block", "status"]) => Command::DnsBlock(BlockArg::Status),
        ("dns", ["block", "update"]) => Command::DnsBlock(BlockArg::Update),
        ("dns", ["block", "test", name]) => Command::DnsBlock(BlockArg::Test { name: (*name).into(), network: None }),
        ("dns", ["block", "test", name, net]) => {
            Command::DnsBlock(BlockArg::Test { name: (*name).into(), network: Some((*net).into()) })
        }
        ("dns", _) => return bad("usage: dns block [status|update|test <name> [network]]"),
        (
            "help" | "?" | "status" | "leases" | "routes" | "disk",
            _,
        ) => return Err(alloc::format!("{first} takes no arguments")),
        ("reboot", _) => return bad("usage: reboot [default]"),
        _ => return Err(alloc::format!("unknown command: {first} (try help)")),
    };
    Ok(Some(cmd))
}
