# UniFi switches and access points, managed by leatos

Status: step 1 done 2026-12-24 (roadmap M32): a USC-8 takes port VLANs from `system.cfg` and keeps
them (§5). Steps 2 and 3 done the same day: `crates/unifi-proto`, `crates/unifi-control` and
`tools/unifi-tool` adopted that switch from a computer and set its port VLANs. Step 4 (§6): the
router finds devices and lists them; step 5 (§7): it adopts them and keeps their keys. Both in
QEMU, not yet with the real switch. Next is step 6.
Every crate of this work is named `unifi-*`.

The aim: leatos finds UniFi devices on the LAN, adopts them after a click, and sets their VLANs
and Wi-Fi from its own web page. No UniFi controller anywhere: the devices keep their stock
firmware and talk to leatos directly. In scope: switch ports (VLANs, name, on / off, PoE), Wi-Fi
(SSID, password, VLAN, channel, power), status. Not in scope: guest portals, mesh, RADIUS, other
UniFi products.

## 1. How the devices talk

- **Inform**: the device POSTs to `http://<controller>:8080/inform` every few seconds. A 40-byte
  header (`TNBU`, MAC, flags, IV), then JSON, zlib-compressed and AES-128 encrypted: CBC or
  GCM, also with the factory key (16-byte nonce, the header as additional data); the answer uses
  the cipher of the report. The reply has the same form:
  `noop` (with the next interval), `setparam` (settings), `cmd`, `reboot`, `setdefault`, `upgrade`.
- **Key**: 16 bytes per device. A factory device uses the public default key (MD5 of `ubnt`);
  adoption gives it its own.
- **Configuration**: `setparam` carries `mgmt_cfg` (key, inform address, `cfgversion`) and
  `system_cfg`, a text of `key=value` lines that **replaces the whole configuration**. The device
  reports the `cfgversion` it has: that confirms that the text arrived, **not that it works**
  (§5).
- **Discovery**: a factory device announces itself on UDP 10001 (broadcast and 233.89.188.1)
  about every 10 s with MAC, address, model and firmware, and tries to resolve `unifi` for its
  inform address.

Sources: open-unifi and go-unifi (MIT), unifi-openwrt (GPL-2.0), OpenInform (AGPL-3.0). We write
our own code from the protocol's facts and copy no code from the GPL / AGPL projects.

## 2. Discover, adopt, configure

1. **Discover.** With `[unifi]` on, the services task listens on UDP 10001 and TCP 8080 on the
   LAN side only, and the resolver answers `unifi` with the router's address. The page lists
   devices waiting: model, MAC, address, firmware. Not adopted devices get HTTP 404 and wait. The
   list is bounded (32) and expires.
2. **Adopt**, only by a click, never automatically: the default key is public, so anyone on the
   LAN can pose as a factory device. leatos makes a random key and sends it with its inform
   address (an IP address, not a name). The device is adopted once it uses the new key; until
   then both keys are accepted, as the reply can get lost. That first key travels under the
   public key: adopt on a network you trust.
3. **Configure.** Networks come from `[[network]]`, so a port or an SSID names a network, not a
   VLAN number. Saving works out the device's `system_cfg` with a new `cfgversion`; its next
   inform fetches it. The page shows *waiting*, *applied* or *failed*.
4. **Forget**: give the device the default key back, or reset it to factory settings.

A device that has another controller's key cannot be read: it is listed as "managed elsewhere", with
the hint to reset it.

### Config (draft)

```toml
[unifi]
enabled = true

[[unifi.device]]
mac = "02:00:00:00:00:01"
name = "switch-office"

[[unifi.device.port]]
port = 3
network = "iot"          # untagged
tagged = []              # other networks, tagged; "all" is the default without a port entry
poe = "auto"

[[unifi.wifi]]
ssid = "Home-IoT"
network = "iot"
password = "..."
devices = ["ap-office"]  # empty = every access point
```

Device keys are not in `config.toml`: they go into the store as their own record and into the
full backup (docs/backup.md). Wi-Fi passwords are secrets like the PPPoE password.

### Web page

*Devices* in the menu, with a waiting count:
- **Waiting**: one row per device, with Adopt.
- **Adopted**: name, model, state, uptime, firmware. A switch opens into its ports: link, speed,
  traffic, connected devices, and per port the network, tagged networks, name, on / off, PoE.
- **Wi-Fi**: SSIDs with network, password and access points; per access point channel and power.

## 3. Safety

- **Profile per model and firmware.** An unknown one can be adopted and watched, never configured.
- **The uplink stays**: the port a switch reports as its uplink and VLAN 1 on it cannot be
  changed from the page; a mistake there cuts off everything behind the switch.
- **leatos checks, the device does not** (§5): only complete configurations made from a profile
  are sent, and the page compares the ports' reported state with what was asked for.
- **One device at a time**, the next only after the first confirmed. One that does not come back
  within 3 minutes is shown as failed and nothing more is sent to it by itself.
- **The last confirmed configuration is kept** per device, to go back to.
- **Untrusted input**: bounds on body, inflated size, JSON depth and connections; a fuzz target;
  no panic on any packet. Port 8080 only from networks whose zone allows it, never from the WAN.
- Devices keep their configuration while leatos restarts or is down.

## 4. Steps

| # | Step | Done when |
|---|---|---|
| 1 | Trial by hand on a spare switch: VLAN lines in `system.cfg`, applied over SSH | VLAN passes, access port works, survives a reboot; it failed before the change |
| 2 | ✅ `crates/unifi-proto`: packets, both ciphers, inflate, replies, discovery; fuzz target | known packets decode; fuzzing clean |
| 3 | ✅ Host tool: adopt and configure the spare switch from a computer | adopted, VLAN set, confirmed; a bad configuration is recovered from |
| 4 | ✅ **Discovery in leatos**: UDP 10001, port 8080, `unifi` in DNS, the waiting list | the switch appears by itself on the page, in QEMU with an emulated device |
| 5 | ✅ **Adoption in leatos**: keys in the store and backup, Adopt / Forget, status | adopted by a click, still adopted after a router restart |
| 6 | **Config page, switch ports** | port VLANs set from the page, on the spare switch |
| 7 | Access points: Wi-Fi on one, then the rest | an SSID on a VLAN set from the page; clients get that network's address |
| 8 | More models, each from its own configuration first | per model |

Negative controls: a wrong key, a replayed packet and an unadopted device get no configuration;
without the VLAN lines the VLAN test must fail.

## 5. What is known, what is not

- Port VLANs as plain lines (`switch.port.N.pvid`, `switch.vlan.V.port.N.mode` = `untagged`,
  `tagged` or `exclude`) are seen in controller output for several switch models. V is the entry's
  number, not the VLAN ID. Other models get port VLANs outside `system_cfg`, in a form nobody has
  published.
- **USC-8** (model `USC8`, firmware 7.6.11, VSC7514 chip; trial 2026-12-24): takes port VLANs as
  plain lines. In factory state it announces itself on UDP 10001 and tries
  `http://unifi:8080/inform`; its `system.cfg` has no VLAN lines. With `switch.vlan.*`,
  `switch.port.N.*` and STP lines added, `ubntconf` turned the difference into switch commands
  (`switchport hybrid ...`) applied live: 100 of 100 pings through the switch and to it, no
  restart. The chip then had VLAN 1 on ports 1-2 and 4-8, VLAN 2 on 1-8, port 3 native VLAN 2.
  Tagged test frames: the address on VLAN 2 was learned, the one on VLAN 5 (not configured) was
  not. Access port: 20 of 20 pings between a tagged VLAN 2 host on port 2 and an untagged one on
  port 3, no tagged frame and no VLAN 1 or 3 test frame out of port 3; the same after a reboot
  (about 100 s until the switch and the host behind it were back).
- **The same switch by inform** (`unifi-tool`, 2026-12-24): adopted 129 s after the tool started,
  78 s of it between sending the key and its first use, so the page must say *adopting* for a
  minute or two. Its first configuration took 125 s and stopped its ports: 39 s without pings
  through it, 52 s to it, no reboot. That was sent without `fastapply-bg` in `mgmt_cfg`'s
  `capability`. With it, a changed port VLAN is confirmed in 3-4 s and no ping is lost (0 of 39,
  each of 6 changes). Not tried: a first configuration after an adoption with the capability,
  and a reboot after a configuration by inform.
- **It checks nothing**: VLAN 9999, port VLAN 99999 and the mode `bogus` were confirmed like any
  other configuration, and port 3 was dead (0 of 20 pings). One without `users.*` and `sshd.*`
  was confirmed too, with its port VLANs working. The next good configuration repaired both within
  15 s. Not tried: a configuration that cuts the switch off from leatos (management VLAN, address);
  nothing seen so far suggests that it would go back by itself.
- **Saving** on it: `apply-config` writes to flash only when `/etc/persistent/cfg/mgmt` exists,
  so only on an adopted device; without it the change is silently lost at a reboot. For the trial:
  `cfgmtd -w -p /etc /tmp/system.cfg`. With inform, adoption (`mgmt_cfg`) must come first.
- Tools on it: `ubntconf -c NEW -p OLD -d SCRIPT` writes the change without running it (the
  commands are in `/tmp/.apply.scr`); `syswrapper.sh apply-config FILE nopersist` applies without
  saving. Read the VLANs from `icli` (interactive only: `show vlan`); `swctrl vlan show` lists
  VLANs 3-8 even when they are not there.
- `mgmt.is_default=true` in `system.cfg` restores the factory configuration at every boot (in the
  USC-8's boot script; on access points: open-unifi): it must not be in what we send.
- Firmware upgrades through leatos: left out for now.

## 6. Finding devices: as built (step 4)

- **Config** `[unifi] enabled`, off by default, applied live. The zone service `unifi` (TCP 8080,
  UDP 10001) says on which networks: those whose zone accepts everything or allows it. Validation
  refuses it if no network's zone does, and a redirect that would take one of the two ports.
- **`kernel/src/net/unifi.rs`**, in the services task: per network 4 connections on TCP 8080, one
  always listening, each at most 15 s and 128 KiB; announcements on UDP 10001 by broadcast (their
  multicast group is not joined). `unifi_control::Control` decides; a device that is not ours gets
  a 404. At most 10 reports per second of unknown devices are opened.
- **DNS**: `unifi` and `unifi.<domain>` are the router's address on the network that asks, unless
  a reservation or `[[dns.host]]` has that name (somebody's own controller). A DHCP client that
  calls itself `unifi` does not get the name.
- **`/api/status` `unifi`**: `null` while off, else `networks`, `reports`, `announcements`,
  `waiting` (mac, model, version, hostname, ip, network, factory, reports, seen_s). The page
  *UniFi devices* shows it.
- **Test**: `LAB_UNIFI=1`, control `LAB_UNIFI=0`; `scripts/matrix/unifi.txt`.

## 7. Adopting devices: as built (step 5)

- **Page and API**: Adopt, Forget and Remove now on *UniFi devices*; `POST /api/unifi/adopt`,
  `forget`, `drop` with `?mac=` (login). `/api/status` `unifi` has `devices` (mac, state =
  `adopting`, `adopted`, `reset`, `leaving`, model, version, hostname, ip, network, uptime_s,
  seen_s) and `can_adopt`, false when no key can be stored.
- **Keys** are in their own store area `unifi` (2 × 32 KiB, `unifi_control::saved`), made in the
  gap after `config` with the first adoption: the store header's one sector is rewritten
  (`Layout::with_area`). A router without devices keeps its store as it was. A kernel from before
  leaves the area alone, so going back to one loses no key; in the lease record it would have.
- **Stored before it is sent**: the change is made on a copy, its keys are written, and only then
  does the copy count (`svc::unifi_op`). If the write fails nothing has happened. A record this
  kernel cannot read is never written over: nothing can be adopted then.
- **Inform address**: the router's address on the network the device reports from. If that address
  changes, adopted devices still report to the old one: not handled, not tried.
- **Forget**: each report is answered with `setdefault`. The device leaves the list, and its key
  the store, once it reports with the factory key **after 60 s without a report with its own**:
  the factory key is public, and a forged report must not make the router drop the key of a
  device that is still there. One that is given a key gets 3 minutes to use it (a USC-8 took
  78 s). *Remove now* drops one that is gone; if it still has its key, only its reset button
  helps. That also holds for one that was switched off while somebody posed as it.
- **Backup** (docs/backup.md): `[[unifi_device]]`; restoring adds the backup's devices and never
  replaces one the router has. The installer, `build-image.sh --carry` and `apu-reflash.sh carry`
  take the keys along. A leatos from before refuses a backup that has devices in it.
- **Tests**: `scripts/unifi-test.sh` (with `unifi-tool fake` as the device; control: the stored
  keys destroyed), `install-test.sh`, fuzz `unifi_control`.
- **Not tried**: the real USC-8 with the router (it is adopted by `unifi-tool`, whose key the
  router does not have).
