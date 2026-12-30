# Configuration and persistent storage

How LeatOS keeps its configuration (and later, other state) across
reboots, and how the management web interface changes it. Part of M8.

## 1. Principles
- **No filesystem for writes.** The kernel never writes the FAT32 boot
  partition. Persistent data lives in a separate raw partition with a
  small, power-fail-safe record format.
- **Every write is atomic.** A power cut at any moment leaves either the
  old or the new version, never a mix, and never requires repair.
- **Config never prevents booting.** No store, a corrupt store or an
  unparsable config means compiled-in defaults plus a log line.
- **Config is intent, state is separate.** Things the user sets
  (addresses, reservations, firewall rules) and things the router learns
  (dynamic leases) live in different areas, written at different rates.
- **Sans-IO.** The format, slot selection and write planning are in
  `crates/config-store`; the schema and validation in `crates/config`.
  The kernel only moves sectors.

## 2. Disk layout
`scripts/build-image.sh` (and the QEMU scripts) create a second MBR
partition next to the boot partition:

```
p1  FAT32, 1–64 MiB    Limine + kernel (read-only for the kernel)
p2  type 0xda, 64 MiB  LeatOS store (64–128 MiB; formatted by tools/leatstore)
```
Installed before 2026-12-26: p2 is 16 MiB (64–80 MiB), its kernel slots 7 MiB instead of 31.

The store starts with a **store header** (sector 0) that lists the
**areas**. Each area has two equal **slots**, A and B:

| Area | Offset | Slot size | Contents | Written |
|---|---|---|---|---|
| `config` | 4 KiB | 256 KiB | `config.toml` (UTF-8 TOML) | on Save |
| `leases` | 1 MiB | 128 KiB | bound DHCP leases of every network (binary, `proto_dhcp::v4::persist`) | when the set of leases changed (checked every 60 s) and before a reboot or upgrade |
| `unifi` | 516 KiB | 32 KiB | UniFi devices' keys (docs/unifi-devices.md §7); only there once one was adopted | on adoption, and when a device takes its key or leaves |
| `blocked` | a free gap | 16 KiB | Wi-Fi clients kept away from an access point for 3 minutes (docs/unifi-devices.md §27); only there once one was | when that begins and ends |
| `images` | 2 MiB | rest / 2 | kernels from persistent upgrades (docs/upgrades.md) | on persistent upgrade |

The slot size is stored in the header, so areas can grow in a later
layout without reformatting the logic. Sector size is 512 bytes.

### Store header (sector 0)
| Bytes | Field |
|---|---|
| 0..8 | magic `RRSTORE1` |
| 8..10 | layout version (1) |
| 10..12 | sector size (512) |
| 12..14 | number of areas (≤ 16) |
| 16..24 | partition size in sectors when formatted |
| 24..280 | areas, 16 bytes each: name (8, NUL-padded), first sector (u32), slot size in sectors (u32) |
| 280..288 | store ID (u64, random, from `leatstore format`; 0 = none): `store_id=` picks the store by it (docs/install.md §3.5). Zero in every header from before it, so the layout version stayed 1 |
| 508..512 | CRC-32 of bytes 0..508 |

All integers little endian. Areas must lie inside the partition, after
sector 0, and must not overlap.

### Record (one per slot)
A slot is one header sector followed by the payload:

| Bytes | Field |
|---|---|
| 0..4 | magic `RREC` |
| 4..6 | record format (1) |
| 8..16 | area name (a record copied to the wrong place is rejected) |
| 16..24 | `seq`: sequence number, higher = newer |
| 24..28 | payload schema version (e.g. config `version`) |
| 28..32 | payload length in bytes |
| 32..36 | CRC-32 of the payload |
| 36..40 | flags: bit 0 trial, bit 1 trial booted (§6); 0 = confirmed |
| 508..512 | CRC-32 of bytes 0..508 |

## 3. Reading
For each area: read both header sectors, then each payload. A slot is
**valid** if both CRCs match, the magic and area name are right and the
payload fits the slot. The **current** record is the valid one with the
highest `seq` **whose schema version this kernel understands**. A slot
with a newer schema than the kernel supports is skipped, so a kernel
rollback lands on the last config it can read instead of on defaults.

Neither slot valid: the area is empty (defaults, no leases).

## 4. Writing
1. Validate the payload in RAM (for config: size ≤ 64 KiB, TOML parses,
   `deny_unknown_fields`, `validate()`). On failure, nothing is written.
2. Target = the slot that is **not current** (never overwrite what the
   router booted with). New `seq` = highest valid `seq` + 1.
3. Write the payload sectors, flush.
4. Write the header sector, flush. Read back and verify.

The header goes last, so a slot becomes valid only when everything else
is on disk:

| Power cut during... | Result at the next boot |
|---|---|
| payload write | target payload CRC fails → previous record |
| header write | header CRC fails → previous record |
| after the header | new record |

`crates/config-store` tests cut power after every sector of a write and
tear every sector in half, and check that the result is always exactly
the old or exactly the new record.

**Safety:** the kernel writes only a partition with type 0xda **and** a
valid store header. It never formats; only the image and QEMU scripts
do. A wrong disk or a foreign USB stick is never written. The one
exception is the installer (docs/install.md): only with `install=1`, an
install image whose SHA-256 checks, and the target's PCI address typed on
the console (or `install_target=`); the install medium itself is never
seen by the kernel.

**Wear:** one config save writes at most 513 sectors; areas alternate
between two slots. Negligible for SD cards and SSDs.

**Known limit (schema versions):** the previous slot survives one save.
After two saves with a new schema, a rollback to an old kernel finds no
config it can read and uses defaults. During a kernel trial (persistent
upgrades, docs/upgrades.md), the kernel therefore saves no config at
all until the kernel is confirmed (409, and refused on the console).

### Leases (`leases` area)
The bound DHCP leases of every network, as a snapshot: network name, then
MAC, address and hostname per lease (`proto_dhcp::v4::persist`). Since
2026-11-20 record version 2: the same plus the WAN's last delegated IPv6
prefix, asked for again after a restart (docs/ipv6.md step 5a). A kernel
that reads only version 1 takes the other slot's older record, or starts
without leases once both slots hold version 2. Since 2026-12-02 version 3:
also the RTC's last check against SNTP (Unix seconds, upstream stratum; its
bit 0x40: right to the nearest second only),
so the next boot may hold the RTC's time before SNTP
(docs/watchdog-and-time.md); stored once it is 6 h newer than the stored
one. A kernel reading up to version 2 likewise falls back. Version 4 adds
the lease times that are longer than the config's now (shortened since);
it is written only while there are such leases, so an older kernel can
nearly always read the newest record. A record holds 4096 leases: beyond
that the largest networks give way. No expiry is stored: at boot every
saved lease gets a full lease time again, or its own longer one
(`Server::restore`). A client's lease never outlives its
last renewal plus the lease time, so the router may hold an address too
long but never hands out one still in use, and renewals need not be
written. `svc` compares the bound leases with the stored ones every
60 s and writes only when they differ (a new client, an address or
hostname change, an expiry), plus once before a reboot or upgrade, so
the SD card sees a few writes per hour at most. A restore keeps only
what the current config still allows (subnet, pool, reservations), so a
changed config never resurrects a conflicting lease.

## 5. Configuration
### Format
One TOML document, `config.toml`, parsed with the `toml` crate (no_std,
`serde`, `#![forbid(unsafe_code)]` except for code paths we do not
enable). Unknown fields are errors, so typos are reported instead of
ignored. Nesting depth is bounded by the parser; size is bounded (64 KiB)
before parsing.

```toml
version = 2

[wan]                    # optional; written only when set
vlan = 848               # 802.1Q VLAN ID 1–4094; unset = untagged
vlan_pcp = 0             # priority in the tag, 0–7
mode = "pppoe"           # "dhcp" (default, not written) | "pppoe" | "static"

[wan.pppoe]              # written only when not all defaults
username = "user@isp.cz"   # optional: empty = no authentication (O2 CZ)
password = "secret"      # a secret: never shown by the API or CLI
service = ""             # Service-Name; empty = any
ac_name = ""             # only this access concentrator; empty = first
mtu = 1492               # 1280–1500 (above 1492: RFC 4638)
lcp_echo_interval = 10   # seconds, 0 = no keepalive
lcp_echo_failure = 5     # unanswered echoes before reconnecting

[[network]]              # more networks, VLANs, zones: docs/config-v2.md
name = "lan"
ipv4 = "10.10.0.1/24"

[network.dhcp]
range = ["10.10.0.100", "10.10.0.199"]   # optional: default .100–.199
lease_secs = 43200

[[network.dhcp.static]]
mac = "52:54:00:00:00:05"
ip = "10.10.0.10"
hostname = "nas"

[dns]
domain = "home.arpa"
cache_entries = 4096
rebind_protection = true

[shaping]
up_kbit = 18000          # optional: unset = not shaped
down_kbit = 90000
overhead = 20
ecn_up = false
ecn_down = true
qdisc = "cake"           # cake | fq_codel | codel
isolation = "triple-isolate"
queue_ms = 100           # shaped queue limit as time at its rate; 0 = fixed 384 packets
ack_filter = false       # CAKE's ACK filter on the upload (asymmetric lines)

[mgmt]
on_wan = false
```

Schema version 2 (`crates/config`, `docs/config-v2.md`) replaces `[lan]`
with `[[network]]` entries (and moves `lan.domain` to `dns.domain`);
version 1 is no longer read (refused with a hint, `docs/config-v2.md` §5).
Every field
has a default, so a file may set only what it changes. `[wan]` was added
within version 1: it is left out of the canonical form while it holds only
defaults, so a config that doesn't use it stays readable by older kernels
(which reject unknown sections), e.g. after a persistent upgrade rolls
back. The same holds inside `[wan]`: `mode` is written only when it is
not `dhcp` and `[wan.pppoe]` only when it differs from the defaults, so a
config with just a VLAN stays readable by the kernel that introduced
`[wan]`. Version 2 (`docs/config-v2.md`) adds networks and VLANs, zones,
`[[firewall.rule]]`, `[[firewall.forward]]`, `[[firewall.redirect]]`,
`[[mdns.reflect]]`, `[[mdns.proxy]]`, `[[route]]`, `[ipv6]`, `[wireguard]`,
`[port.<name>]`, per-network DNS domains, `dns.upstreams`/`tls`, and
`[mgmt] password_hash`.
List entries
(reservations, rules, forwards) carry a stable key (`name`, `mac`) so the
web interface can edit or delete one entry. The bounds the validation
enforces: prefix 8–29, lease 60 s–30 days, ≤ 1024
reservations, DNS cache 16–65536 entries, rates 64 kbit/s–10 Gbit/s,
overhead ≤ 256 bytes. Validation problems carry a path
(`network.lan.dhcp.static[2].ip`, indices from 0) for the web interface.

### Layering
```
compiled-in defaults ← stored config.toml ← boot arguments
```
Boot arguments (`lan=`, `shape_up=`, ...) still override, for
development and recovery. `config=defaults` ignores the store entirely
(recovery: add it in the Limine menu over serial).

### Moving boot arguments into the config
Boot arguments override the stored config, field by field. `/api/status`
lists them (`overrides`: field path → argument), and the form marks each
such field. `GET /api/config/effective` returns the config in effect;
saving it ("Use values in effect" on the page) and then removing the
arguments leaves the router with the same settings from the store. For a
new SD image: `scripts/build-image.sh --mgmt-pass --config FILE` writes
FILE (validated) into the store together with the web password's hash
(`mgmt.password_hash`), and no boot argument is needed. Lab fixtures (the
`nas` reservation) are added to the defaults on virtual machines only,
so they never end up in a hardware config.

### Validation
`crates/config` checks across sections before anything is saved: the
DHCP pool and reservations lie inside the LAN subnet, no two reservations
share an address or MAC, forward targets are on a LAN, names are unique.
Settings the kernel does not implement yet are rejected as unsupported
(`Config::unsupported`: today a network on several ports (a bridge),
ports other than `lan0`–`lan2` for networks, a WAN port other than `wan0`).

### Schema versions
`version` in the document. A newer kernel migrates older documents on
load and writes the new version only on the next save. See §4 for
rollbacks.

### Secrets
- The management password is stored as a PBKDF2-SHA256 hash
  (`[mgmt] password_hash`, `crates/auth`: `pbkdf2-sha256$<iterations>$<salt
  hex>$<hash hex>`, 20000 iterations, about 0.1 s on the apu4). It is set
  as `mgmt.password` in clear (web form: System page; serial CLI: `config
  set mgmt.password = "…"`; at least 8 characters); the kernel hashes it
  with a fresh salt before the config is stored or used, and ends every
  login session. `leatstore put` refuses a clear `mgmt.password`; `leatstore
  hash <password>` prints a hash for a config file, `leatstore set-password
  <img> <file>` puts one into an image's store. The boot argument
  `mgmt_pass=` wins over the stored hash (development, recovery): a password
  saved on the System page has no effect then, and the page says so. Images
  built with `--mgmt-pass` had that argument until 2026-12-19; now they have
  the hash in their config, so the page can change the password. Without
  either, nothing can be changed through the web interface; the first
  password is set over the serial console.
- **Sessions:** `POST /api/login` (HTTP Basic, once) returns a token the
  page sends as `Authorization: Bearer`; up to 8 at once, each valid while
  used at least every 12 h; `POST /api/logout` ends one. Scripts may keep
  using Basic auth: the last verified password is cached (HMAC under a
  random key), so PBKDF2 runs once. A wrong password blocks password
  checks for a second. Salts and tokens come from `kernel/src/entropy.rs`:
  a SHA-256 pool fed with boot time, boot arguments, MAC addresses and
  request arrival times, and on the apu4 the TRNG of the AMD CCP (PCI
  1022:1537, `kernel/src/drivers/ccp.rs`): as in Linux's ccpv3 the
  registers sit 0x20000 into BAR 2 (`TRNG_OUT` at +0x0c; an earlier
  driver read BAR 2 + 0x0c, saw only zeros and was wrongly blamed on
  missing PSP firmware). 64 words at boot after a startup test, 4 more
  per use; 0, 0xffffffff, repeats or no value switch it off for the
  boot, and it is only ever mixed in with the timing sources. Jaguar's
  RDRAND is not used (AMD family 15h/16h hardware RNGs have returned
  constants); on other x86_64 CPUs RDSEED / RDRAND are (8 words at boot,
  2 per use, same checks), and in a VM a virtio entropy device
  (`drivers/virtio_rng.rs`, Proxmox `rng0`): one fill in flight, collected
  at use time, never waited for. `/api/status` `entropy` names the
  sources.
- Secrets that must be usable in clear (PPPoE password) are stored as
  is, like on other SOHO routers.
- `GET /api/config` and the TOML export omit secret fields; an upload
  without a secret field keeps the current value
  (`Config::without_secrets`, `Config::keep_secrets`); an empty string
  clears it. The CLI's `config show` omits them too, and `config diff`
  prints `wan.pppoe.password = (secret)`. Only the full backup has them
  (`GET /api/backup`, docs/backup.md), for the password itself. Boot arguments with secrets
  (`mgmt_pass=`, `pppoe_pass=`) are masked in logs and `/api/status`.

### Comments
The web interface writes the document from the parsed structs, so
comments and custom ordering in an uploaded file are not kept. The file
is UI-managed, with import/export.

## 6. Management interface
The web interface (`kernel/src/net/mgmt.html`, one compiled-in file) is
hash-routed into pages: Overview (WAN state, throughput from the byte
counters, CPU per core), Interfaces, Clients (leases; "Reserve" adds a
reservation), WAN, Networks (every network: VLAN, zone, DHCP,
reservations), Routes, DNS (upstreams, DoT state), Firewall (zones, rules,
port forwards, redirects, mDNS reflect and browse rules, hit counters,
drops by reason), WireGuard, Traffic shaping, System (time, management
password, backup and restore, firmware, reboot) and Logs (`GET /api/log`,
`/api/log/boot`, `/api/log/prev`). All pages' forms
edit one working copy of the config. A bar at the bottom counts the
changes; Review shows the diff (setting, saved, new) and, after a refused
save, the validation issues with links to their pages; Save posts the
whole document. Login (as in OpenWrt's LuCI): with a password, a login
screen covers the page until `POST /api/login` (Basic auth, once) returns
a session token; the page keeps it in `localStorage` (shared by tabs,
kept across browser restarts) and sends it as `Authorization: Bearer`.
Everything but the page itself and `GET /api/info` (`{auth}`: whether a
password exists) needs auth then, status and config reads included; a
401 (session unused for 12 h, logout, reboot, password change) brings the
login screen back, pending changes kept, and the request is sent again
after the login. Without a password the page is read-only, its reads
public. The page's requests carry `X-Leatos-UI: 1`, so a 401 has no
`WWW-Authenticate` and the browser shows no password dialog of its own.
Scripts use Basic auth on every request (checked once, then cached).
Networks, zones, rules and port forwards are described in
`docs/config-v2.md`.

- `GET /api/config` (auth once a password exists): current config as TOML (secrets omitted), without
  boot-argument overrides (what a save starts from). `GET
  /api/config.json`: the same as JSON (the form).
- `POST /api/config` (auth: Bearer token or Basic): TOML, or JSON with `Content-Type:
  application/json` (the form). Validate, save, apply live (a trial:
  reboot). Errors: 422 with
  the parser or validation message (line and column) and, for
  inconsistencies, `issues: [{path, msg}]`; 409 while a trial is pending;
  501 without a store. The page sends the whole config, so it names the one it
  loaded (`X-Config-Rev`, from `config.json`; `config_rev` in the status): 409
  if another tab saved since, whose changes this save would undo. An open page
  without edits loads a config saved elsewhere by itself. The kernel stores the canonical TOML of the parsed
  structs. The save runs in the services task and yields while the disk
  works (DNS and DHCP wait for this short write; during the long ones,
  a kernel, the blocklists, reading the saved log, they are served:
  `svc::serve_during`).
- `POST /api/config/confirm`, `POST /api/config/revert` (auth; 409
  without a pending trial). `/api/status` has `config` (where it came
  from), `store` and `trial` (`{seq, remaining_s}` or `null`).
- **Applied live:** a save without a trial takes effect at once, no
  reboot (`config::apply`, then the services task reconfigures):
  - shaping: rate and overhead change in place (queue kept); another
    qdisc, fairness mode or ECN setting rebuilds the port's qdisc and
    drops the packets queued in it;
  - DHCP (`Server::reconfigure`): leases still valid under the new pool
    and reservations are kept, with their expiry. The rest are dropped,
    and their clients get a NAK at the next renewal. Until then such a
    client keeps using its address, even if a new reservation gave it to
    someone else;
  - DNS: the zone is rebuilt from the reservations and bound leases; the
    cache keeps what fits the new size;
  - networks, zones, rules, forwards, redirects, mDNS rules, WAN mode and
    VLAN (docs/config-v2.md §7).

  Boot arguments still override (`overrides`). Trial changes (the
  management network's address, VLAN or zone, its zone's input policy,
  rules to the router, `mgmt.on_wan`) reboot, because a trial must boot to be
  confirmed.

### Confirm or revert
A save that changes how management is reached (`Config::needs_trial`,
docs/config-v2.md §7: the management network's address, VLAN, ports or
zone, rules to the router, `mgmt.on_wan`) could cut the user off, so it is written as a
**trial** (record flag bit 0):

0. One this kernel cannot read (saved by a newer one) is erased at once: the previous config runs.
1. Boot finds a trial without the booted bit: rewrites its header with
   the booted bit (one sector) and runs it. The web interface shows a
   banner with a countdown; Confirm rewrites the header with flags 0.
2. No Confirm within 120 s (boot argument `trial_secs=` for tests), or
   Revert: the trial's header sector is zeroed (the slot becomes empty)
   and the router reboots into the previous record.
3. Boot finds a trial **with** the booted bit: the last boot never
   confirmed it (power cut, crash, reset). It is erased the same way
   before anything uses it.

Every step writes one header sector. A torn write fails the CRC, so the
previous record wins: the outcome is always the trial or the previous
config. No save is accepted while a trial is pending, since it would
overwrite the previous record, the only confirmed one. Without a previous
record, a revert lands on the defaults.

### Serial console (`kernel/src/cli.rs`, `crates/cli`)
For when the network is not an option: the console prompt `leatos> `.
- Commands:
  - `status`, `leases`, `help`, `reboot [default]`
  - `log [N|all|clear]` (the RAM log: after boot, log messages go there
    instead of the UART unless `log=console`); `log boot`: the boot log, what
    boot printed from its first line (also `GET /api/log/boot`, the Logs page);
    `log prev`: the previous boot's log, and how it ended (`pstore`, also
    `GET /api/log/prev`)
  - `config show [running|stored|pending]`
  - `config set <setting> = <value>` (a TOML assignment, `Config::with_assignment`), `config unset <setting>` (back to the default)
  - `config diff` (pending vs stored), `config save`, `config discard`
- Edits go to a pending copy of the stored config. Unknown settings and
  wrong types are refused at `set`. The cross-field checks run at `save`,
  with paths, so related changes can be made in any order.
- `config save` stores and applies like a web save. A change the web
  interface would boot as a trial (LAN address, management) is saved for
  good and reboots: on the console nobody can lock themselves out.
- `config save` is refused when the stored config changed since the first `config set` (a save on
  the web page, which the pending copy would undo); `config diff` says so too. `config discard`,
  then edit again.
- Long output (`log`, `leases`, `config show`, `config diff`) is written 512 bytes per step, so
  DNS and DHCP go on meanwhile; Ctrl-C stops it, and drops what was typed before the key.
- No authentication: the serial port is physical access. A line with a password or key in it
  stays out of the Up / Down history (`config::may_hold_secret`).
- Input arrives by the UART RX interrupt (PL011; on x86_64 COM1's ISA IRQ
  4 through an IOAPIC entry from the MADT) into a lock-free ring, so
  pastes survive the 16-byte FIFO; the line is redrawn after other
  output. On x86_64 the screen's PS/2 keyboard (ISA IRQ 1, `arch::kbd`,
  US layout) types into the same ring, and the console is drawn on the
  screen too (`drivers::screen`, docs/proxmox.md §8): the CLI works from
  a Proxmox noVNC console. The services task also polls the FIFO (every 50 ms, every 2 ms
  for 2 s after input) as a fallback without the interrupt (`status`
  shows `interrupt` or `polled`).
- The line editor handles Backspace, Ctrl-U, Ctrl-C and Up/Down history,
  on any VT100 terminal (`screen`, QEMU's stdio).

## 7. Drivers
- QEMU: virtio-blk (`drivers::virtio_blk`, its own requests on a
  `virtio-drivers` queue: `VirtIOBlk` there has only a blocking flush),
  aarch64 and x86_64. Polled, one request in flight; the
  request's buffers belong to the driver until the device completes it,
  so a dropped caller never leaves the device writing freed memory.
  Requests are at most 64 KiB (`crate::store` splits). virtio-blk and
  virtio-scsi: a request the host has not answered after 30 s fails, and the
  next ones at once until it is answered (no reset: QEMU would wait in it,
  with the whole virtual machine).
- Host tool `tools/leatstore`
  (`cargo run -p leatstore -- create|format|show|put|get|corrupt|hash|install-image`):
  creates and formats store images, writes and reads records through the
  same `config-store` code, and flips payload bytes for negative controls.
  An option a command does not have is an error, and so is one without its value.
  `create` replaces a file that holds something only with `--force`.
  `set-password`, `backup` and `put --keep-password` use the confirmed config, never an
  unconfirmed trial, which the next `put` replaces. A config that is `put` gets what a save on the
  router makes: the hash of `unifi.ssh_password`, the mesh link's password.
  `<img>` may be a disk (`/dev/sdb`, `/dev/disk4`), for a router that no longer starts.
  `QEMU_STORE=img scripts/qemu-run.sh` attaches an image as virtio-blk.
- apu4: the SD slot, `drivers::sdhci` (any standard SDHCI 2.0/3.0, PCI
  class 08:05). On the apu4 (checked 2026-11-14): AMD FCH SD host at
  00:14.7, SDHCI 2.00, base clock 50 MHz; an 8 GB SDHC card initialises
  and its MBR reads. PIO through the buffer data port, polled, no DMA and
  no interrupts. SD v1/v2, SDSC (byte addresses) and SDHC/SDXC (block
  addresses), 4-bit bus at 25 MHz, multi-block transfers with Auto CMD12.
  A write completes only after the card has programmed it, so the store's
  flush is a no-op there. Every wait yields. A transfer abandoned midway
  is cleaned up (line reset + CMD12) before the next one. Card detect
  that is not wired is overridden, and the commands decide whether a card
  is there.
- SATA (apu4 mSATA / SATA port, Proxmox `sata0`): `drivers::ahci` (AHCI 1.3.1, PCI class
  01:06:01), one disk per port, named `<PCI address>/<port>`; DMA through driver-owned buffers,
  polled, FLUSH CACHE as the store's flush. `QEMU_STORE_BUS=ahci` attaches the store image to
  port 0 of a `-device ahci` (both arches); store-, lease-, cli-, persist- and install-test
  pass over it (2026-11-28). Not yet checked on the apu4 (docs/install.md §3.1).
- NVMe (M20, docs/disk-health.md §3): `drivers::nvme` (PCI class 01:08:02), the first active
  namespace with 512-byte LBAs, named by its PCI address; admin + one I/O queue, polled, DMA
  through driver-owned buffers, requests split at MDTS, FLUSH as the store's flush, the
  shutdown notification before a power-off. `QEMU_STORE_BUS=nvme` (`-device nvme`).
- QEMU: `QEMU_STORE_BUS=sd` attaches the store image as an SD card behind
  `sdhci-pci` (image size a power of two; QEMU emulates SDSC up to 2 GiB
  and SDHC above). `scripts/store-test.sh` runs over it too.
- The CM4's eMMC (docs/raspberry-pi.md step 7): the same `drivers::sdhci`
  on the BCM2711's `emmc2`, found in the device tree (no PCI), named
  `emmc2`. An eMMC is told from an SD card by its silence to CMD8 and
  CMD55, then started as JEDEC 84 says: CMD1 with sector mode, RCA 1 set
  by the host, the size from EXT_CSD `SEC_COUNT`, a 4-bit bus by CMD6
  (checked with CMD13), 26 MHz. `QEMU_STORE_BUS=emmc` attaches the store
  image as QEMU's `emmc` behind `sdhci-pci`: store-, lease- and cli-test
  run over it (not data-test: QEMU wants a power-of-two eMMC, as for SD).
- `/api/status` lists what the store probe found on each block device
  (`disks`): model, size, partitions, store or why not.
- **Disk errors** (`scripts/disk-error-test.sh`): a request that fails is sent up to 3 times
  within 2 s (`drivers::Disk`, with a log line). A copy that still does not read is
  `SlotState::Unreadable`: the other copy is used, and the next save writes the bad one. A save
  that fails after its header went out takes the header back, so that what was reported as not
  saved is not used after a restart; if that fails too, the message says so.
- **SD card and eMMC errors**: the controller does not look at the card status, so
  `drivers::sdhci` does: in the answer to the read or write command, in the one to the automatic
  CMD12, and by CMD13 after each write.
- **A write-protected disk** (an SD card's switch) is read as any other; saving is refused with
  the reason, the data partition is not used. A trial that cannot be marked as reverted: the
  newest confirmed record is used. With several stores one that can be written comes first.
- Drivers are async and run at service priority: a store write never
  blocks the datapath.

## 8. Tests
- `crates/config-store`: layout and record round trips, every corruption
  case, slot selection with schema versions, power cuts and torn sectors
  at every point of a write.
- `scripts/store-test.sh` (`LEATOS_ARCH=x86_64` too): empty store →
  defaults; stored config used; a stored config that fails validation →
  defaults; `config=defaults` ignores the store; save through the web
  interface (401 without password, 422 for invalid or inconsistent
  configs, store unchanged after them), reboot, the router uses the new
  record. Trials: a LAN change boots as a trial, 409 for saves meanwhile,
  confirm keeps it across a reboot; controls: no confirm → reverted after
  `trial_secs`, Revert → reverted, router killed during the trial → the
  next boot reverts. Negative controls: corrupt the new record → the previous one;
  corrupt both → `config: defaults`.

- `scripts/lease-test.sh` (`LEATOS_ARCH=x86_64`, `QEMU_STORE_BUS=sd` too):
  the lab client takes a lease; the router is killed after its periodic
  save and started again (a power cut), then a second lease (other MAC)
  is followed at once by `POST /api/reboot`. After each restart, before any
  new DHCP, the router lists the lease and resolves the name. Negative
  control: `LEASE_TEST_NO_STORE=1`.

- `scripts/cli-test.sh` (`LEATOS_ARCH=x86_64`, `QEMU_STORE_BUS=sd` too)
  types into the UART: help, status, leases, line editing, unknown
  commands and settings, a refused invalid save, a live save, a LAN
  change that reboots and is kept. Negative control:
  `CLI_TEST_SKIP_SAVE=1` fails the persistence checks.

## 9. Status
| Step | Status |
|---|---|
| `crates/config-store`: layout, records, MBR lookup, write plans | ✅ host-tested |
| `crates/config`: schema v1 (LAN, DHCP + reservations, DNS, shaping, mgmt), defaults, validation, TOML; schema v2 (networks, zones, rules, forwards; `docs/config-v2.md`) (version 1 no longer read since 2026-11-18) | ✅ host-tested |
| Kernel: one `Config` loaded at boot (refactor, no behaviour change) | ✅ `config::load()`; boot arguments overlay it |
| virtio-blk + store partition in QEMU, lab check | ✅ `drivers::virtio_blk`, `store`, `tools/leatstore`, `GET`/`POST /api/config`, `scripts/store-test.sh` (aarch64 + x86_64) |
| DHCP leases in the `leases` area | ✅ (2026-11-15) `proto_dhcp::v4::persist` + `Server::restore` (host-tested), `net/svc.rs` `LeaseStore`, `scripts/lease-test.sh` (both arches, virtio + SD) |
| Web interface: config pages, save + reboot, confirm/revert | ✅ form + import/export on the status page, JSON API, trial records (flags), `scripts/store-test.sh` covers confirm, timeout, revert and a kill during the trial (aarch64 + x86_64) |
| apu4: SD driver, store partition in `build-image.sh` | ✅ in QEMU (`sdhci-pci`, SDSC + SDHC, both arches, full `store-test.sh`) and SeaBIOS → Limine with the apu4 image as the SD card; on the apu4 ✅ (2026-11-14): image with the store and `--config`, boots from the stored config with only `mgmt_pass=` on the command line; saves write both slots (~0.1 s each including HTTP, applied live) and survive a reboot |
