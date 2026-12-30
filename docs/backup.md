# Full backup and restore

Move a router to other hardware, or bring it back after a lost disk: one file with the
configuration, its secrets and the DHCP leases. Status: **done in QEMU** (2026-12-15, x86_64 ⇄
aarch64, `scripts/backup-test.sh`). On real hardware (2026-12-19): an apu4's backup seeded a CM4's
image (`pi-image.sh --backup`), with its leases; a restore from the web page not yet.

## 1. Why the config export is not enough
`GET /api/config` is for editing and sharing, so it leaves out every secret. Imported on a fresh
router, the config has no WireGuard private key and the router makes a new one: every peer stops
working. It has no leases either: clients get their addresses back as they renew, but until then
the server may offer an address somebody still uses, and local names are missing. The disk copies
(`apu-reflash.sh`, `build-image.sh --carry`) have all of it, but need the old disk in another
computer.

## 2. The file
TOML, readable, independent of board and CPU (`crates/backup`):

```toml
[backup]
format = 1
build = "8812be5"                  # who made it; shown, not used
arch = "x86_64"
created = "2026-12-15T10:00:00Z"   # absent while the clock is not set
wan_prefix = "2001:db8:910::/60"   # the last delegated IPv6 prefix, asked for again

[[lease]]
network = "lan"
mac = "52:54:00:00:00:a1"
ip = "10.40.0.120"
hostname = "laptop"
secs = 86400                       # only if given for longer than the config says now

[config]                           # config.toml (docs/config-v2.md) with its secrets
version = 2
```

- The config is the **stored** one. Boot arguments belong to the machine and are not in it.
- With IPv6 on, `ipv6.ula_prefix` is written out even if it was derived: the derived one comes from
  the WAN port's MAC and would change on another board.
- **Not in it:** kernels (another CPU), logs, blocklist sets (downloaded again), the RTC's mark (the
  old board's clock).
- **Cannot be kept:** the DHCPv6 client ID is made from the WAN's MAC, so the ISP may delegate
  another IPv6 prefix to the new board.

- **Leases:** at most 4096, as in the store (the largest networks give way). One of an address no
  device has (multicast, all zeros: the DHCP server gave them until 2026-12-30) is left out, when
  writing and when reading. A LeatOS from before that date refuses a file with a `secs`.
- **Errors** name the line and column, never the line's text: it may hold a password, and the
  message goes to the log.

A newer `format` is refused by name. The config goes through the same parser and checks as any
save: restoring on an older kernel fails if it does not know a setting; upgrade it first.

**The file is not encrypted.** The web interface is plain HTTP, so it also crosses the network in
clear, as the password does at every login. Make backups from a network you trust or through
WireGuard, and keep the file private.

## 3. API
- `GET /api/backup`: the file. Needs HTTP Basic auth even with a session: a token taken from a
  browser must not be enough for every key.
- `POST /api/restore/check`: the file as the body; changes nothing. Where it comes from, the
  networks, how many leases fit its own config (`Server::restore`, the code that runs at boot), the
  WireGuard public key, whether it would be a trial, and `notes`: networks on ports this machine
  lacks, pinned MACs no card here has, whose password counts, boot arguments that still override.
- `POST /api/restore`: store it and reboot. A change of the address, as almost always, boots as a
  trial (docs/config-and-storage.md §6): confirm it within 120 s or the old config comes back.
- `POST /api/restore?then=poweroff`: store it for good, without a trial, and power off: for taking
  another router's place, where nobody can confirm while cables are being moved.

422 with `error` (and `issues`) for a bad file; 409 during a trial or another store operation. A
`[wireguard]` section without its private key is refused: a new key is never made here. A backup
without a web password keeps the password this router has.

**UniFi devices** (`[[unifi_device]]`, docs/unifi-devices.md §7): their keys are added to the ones
this router has, never in place of one. They are written before the leases.

**Order:** the leases are written first, then the config. After a power cut in between, the old
config runs and keeps only the leases that fit it. The leases of the running router are then held
back (`LeaseStore::hold`): saving them on the way down would overwrite the restored ones. After a
trial that was not confirmed, the old config is back but the old lease list is not: clients keep
their addresses and reappear as they renew.

## 4. Moving to another board
1. New board: boot LeatOS with a store, at least as new as the old router's, and a password.
2. Old router: System → Full backup. Make it last, so the leases are fresh.
3. New board: System → Restore, read the summary, **Restore and power off**.
4. Take the old router off the network: both would use the same addresses. Move the cables, switch
   the new one on. The old router, untouched, is the way back.

Ports are taken in order: the first network card is `wan0`, the next ones `lan0`–`lan2`
(docs/dynamic-ports.md).

From disks and images: `leatstore backup IMG OUT`, `leatstore restore IMG FILE` (the derived ULA
prefix is not known there), and `scripts/build-image.sh --backup FILE` for a new image or installer.
A restore keeps what §3 keeps: the store's UniFi keys and, without one in the backup, its web
password. A backup holds the confirmed config, not an unconfirmed trial.

## 5. Tests
`scripts/backup-test.sh` (docs/lab-tests.md), host tests in `crates/backup` and `leatstore`,
fuzz target `backup`, `web/test/backup.test.ts`.
