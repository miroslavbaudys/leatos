# UniFi switches and access points, managed by LeatOS

Status: step 1 done 2026-12-24 (roadmap M32): a USC-8 takes port VLANs from `system.cfg` and keeps
them (§5). Steps 2 and 3 done the same day: `crates/unifi-proto`, `crates/unifi-control` and
`tools/unifi-tool` adopted that switch from a computer and set its port VLANs. Step 4 (§6): the
router finds devices and lists them; step 5 (§7): it adopts them and keeps their keys; step 6
(§8): it sets switch ports, also on the real USC-8. Step 7 (§13–§18): access points and their
Wi-Fi, on real U6 Pros and, by mesh, a UK Ultra (2026-12-25). Tested switches: USC-8, USW Lite 8
PoE, USW Flex (§10). What was only tried in QEMU: roadmap, "Open milestones".
Every crate of this work is named `unifi-*`.

The aim: LeatOS finds UniFi devices on the LAN, adopts them after a click, and sets their VLANs
and Wi-Fi from its own web page. No UniFi controller anywhere: the devices keep their stock
firmware and talk to LeatOS directly. In scope: switch ports (VLANs, name, on / off, PoE), Wi-Fi
(SSID, password, VLAN, channel, power), mesh links (§18), status. Not in scope: guest portals,
RADIUS, other UniFi products.

## 1. How the devices talk

- **Inform**: the device POSTs to `http://<controller>:8080/inform` every few seconds. A 40-byte
  header (`TNBU`, MAC, flags, IV), then JSON, zlib-compressed (or Snappy, §10) and AES-128
  encrypted: CBC or GCM, also with the factory key (16-byte nonce, the header as additional data);
  the answer uses the cipher of the report. The reply has the same form: `noop` (with the next
  interval), `setparam` (settings), `cmd`, `reboot`, `setdefault`, `upgrade`.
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
   LAN can pose as a factory device. LeatOS makes a random key and sends it with its inform
   address (an IP address, not a name). The device is adopted once it uses the new key; until
   then both keys are accepted, as the reply can get lost. That first key travels under the
   public key: adopt on a network you trust.
3. **Configure.** Networks come from `[[network]]`, so a port or an SSID names a network, not a
   VLAN number. Saving works out the device's `system_cfg` with a new `cfgversion`; its next
   inform fetches it. The page shows *waiting*, *applied* or *failed*.
4. **Forget**: give the device the default key back, or reset it to factory settings.

A device that has another controller's key cannot be read: it is listed as "managed elsewhere", with
the hint to reset it.

### Config

```toml
[unifi]
enabled = true
country = "CZ"           # for Wi-Fi: channels and power (European countries)

[[unifi.device]]
mac = "02:00:00:00:00:01"
name = "Office switch"
management = "mgmt"      # the network of its own address (§9); left out: the untagged one

[[unifi.device.port]]
port = 3
name = "TV"
enabled = true           # false: no link
network = "iot"          # untagged; left out: the switch's untagged network
tagged = []              # other networks, tagged; left out: all of them
poe = false              # feeds no device; left out: on (only ports with PoE)

[[unifi.wifi]]
ssid = "Home-IoT"
network = "iot"          # left out: the access point's untagged network
password = "..."
bands = ["2.4"]          # left out: both
devices = ["02:00:00:00:00:02"] # left out: every access point
iot = true               # for simple devices (§14); also: hidden, isolated, enabled

[unifi.mesh]             # the mesh link (§18); made up when a device first needs it
ssid = "vwire-..."
password = "..."

[[unifi.device]]
mac = "02:00:00:00:00:02"
mesh_parent = true       # access points without a cable can connect to it (§18)
mesh_connect = false     # it has no cable and connects to a parent
refuse = ["02:00:00:00:01:01"] # Wi-Fi clients it does not take (§27)

[[unifi.device.radio]]   # of an access point; a band left out is automatic
band = "5"
channel = 48
width = 40               # MHz
power = "low"            # medium, high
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

- **One configuration for all switches**, from what each reports (§10). A model that was never
  tried has to be allowed and starts with the defaults; what is no such switch is only watched.
- **The uplink stays**: the port a switch reports as its uplink and VLAN 1 on it cannot be
  changed from the page; a mistake there cuts off everything behind the switch.
- **LeatOS checks, the device does not** (§5): only complete configurations made by LeatOS
  are sent, and the page compares the ports' reported state with what was asked for.
- **One device at a time**, the next only after the first confirmed. One that does not come back
  within 3 minutes is shown as failed and nothing more is sent to it by itself.
- **The last confirmed configuration is kept** per device, to go back to.
- **Untrusted input**: bounds on body, inflated size, JSON depth and connections; a fuzz target;
  no panic on any packet. Port 8080 only from networks whose zone allows it, never from the WAN.
- Devices keep their configuration while LeatOS restarts or is down.

## 4. Steps

| # | Step | Done when |
|---|---|---|
| 1 | Trial by hand on a spare switch: VLAN lines in `system.cfg`, applied over SSH | VLAN passes, access port works, survives a reboot; it failed before the change |
| 2 | ✅ `crates/unifi-proto`: packets, both ciphers, inflate, replies, discovery; fuzz target | known packets decode; fuzzing clean |
| 3 | ✅ Host tool: adopt and configure the spare switch from a computer | adopted, VLAN set, confirmed; a bad configuration is recovered from |
| 4 | ✅ **Discovery in LeatOS**: UDP 10001, port 8080, `unifi` in DNS, the waiting list | the switch appears by itself on the page, in QEMU with an emulated device |
| 5 | ✅ **Adoption in LeatOS**: keys in the store and backup, Adopt / Forget, status | adopted by a click, still adopted after a router restart |
| 6 | ✅ **Config page, switch ports** | port VLANs set from the page, on the spare switch |
| 7a | ✅ **Access points, watched**: radios, Wi-Fi networks and clients on the page (§13) | in QEMU with an emulated one; a real one's report reads |
| 7b | ✅ Wi-Fi settings in the config, and the access point's configuration made from them | the emulated one gets each network in its VLAN; passwords in no status or log (§14) |
| 7c | ✅ Import from another controller's settings, as for switches (§12) | a real one's settings give the same networks |
| 7d | ✅ Wi-Fi on one real access point, then the rest | an SSID on a VLAN set from the page; clients get that network's address |
| 8 | More models: ✅ one configuration for all switches, with PoE (§10); others are added as they are tried | on a real switch with PoE |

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
- **`sshd.status=disabled` without `users.*`**: the USC-8 confirmed three such configurations and
  applied nothing of them (port 3 stayed in its old VLAN); the same with a login worked. So a login
  is always sent (§8).
- **A port off**: `switch.port.N.status=disabled` takes its link down within 5 s, and up again
  without the line. `switch.port.N.enable=false` is confirmed and does nothing. PoE: not tried, this
  switch supplies none.
- Its first report after the inform address changed has an empty `port_table`.
- **It checks nothing**: VLAN 9999, port VLAN 99999 and the mode `bogus` were confirmed like any
  other configuration, and port 3 was dead (0 of 20 pings). One without `users.*` and `sshd.*`
  was confirmed too, with its port VLANs working. The next good configuration repaired both within
  15 s. Not tried: a configuration that cuts the switch off from LeatOS (management VLAN, address);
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
- Firmware upgrades through LeatOS: left out for now; it says when there is a newer one (§34).

## 6. Finding devices: as built (step 4)

- **Config** `[unifi] enabled`, off by default, applied live. The zone service `unifi` (TCP 8080,
  UDP 10001) says on which networks: those whose zone accepts everything or allows it. Validation
  refuses it if no network's zone does, and a redirect that would take one of the two ports.
- **`kernel/src/net/unifi.rs`**, in the services task: per network 4 connections on TCP 8080, one
  always listening, each at most 15 s and 128 KiB; announcements on UDP 10001 by broadcast (their
  multicast group is not joined). `unifi_control::Control` decides; a device that is not ours gets
  a 404. At most 10 reports per second of unknown devices are opened, and 10 more that name a
  device of ours but open only with the factory key, which is public. Announcements push neither a
  device that reports nor a key entered for one out of the list.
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
- **Forget**: each report is answered with `setdefault`. The device leaves the list, and its key the
  store, once it reports with the factory key **after 60 s without a report with its own**: the
  factory key is public, and a forged report must not make the router drop the key of a device that
  is still there. One that is given a key gets 3 minutes to use it (a USC-8 took 78 s). For the same
  reason (2026-12-29) a device counts as **reset**, and can be adopted again, only after these 60 s:
  else somebody could pose as one that is there, and get its settings with the Wi-Fi passwords once
  *Adopt again* is clicked. *Remove now* drops one that is gone; if it still has its key, only its
  reset button helps. That also holds for one that was switched off while somebody posed as it.
- **Backup** (docs/backup.md): `[[unifi_device]]`; restoring adds the backup's devices and never
  replaces one the router has. The installer, `build-image.sh --carry` and `apu-reflash.sh carry`
  take the keys along. A LeatOS from before refuses a backup that has devices in it.
- **Tests**: `scripts/unifi-test.sh` (with `unifi-tool fake` as the device; control: the stored
  keys destroyed), `install-test.sh`, fuzz `unifi_control`.
- **On the real USC-8** (2026-12-24): first with its key from `unifi-tool`, by a backup file
  (`unifi-tool run --router A` told it to report to the router). Then Forget: reset, the network
  behind it gone for about 75 s, *leaving* until it reported again. That took `set-inform` over
  SSH, as nothing answered to `unifi` on that network. Adopted again: its new key in use after
  10 s, its first configuration confirmed after 36 s, 233 of 233 pings through it. The switch
  itself then did not answer for up to a minute, and the port VLAN worked only after that.
- **On the CM4** (2026-12-24): with `unifi` answered by the network's own router, the reset switch
  was in the waiting list 136 s after Forget, with nothing typed on it.

## 8. Switch ports: as built (step 6)

- **Config**: `[[unifi.device]]` with `[[unifi.device.port]]` (§2). A device that is not there is
  only watched. Taken out again, it keeps what it was last sent. `unifi.ssh_password` (user
  `leatos`) is kept in clear so that the page can show it, a secret like the PPPoE password, and
  as the SHA-512 crypt hash (`auth::crypt`) the devices get. `GET /api/unifi/ssh` (login) is the
  only answer it is in; a full backup holds it too. The hash changes only with the password, as a
  new one configures every device again. Kept as a hash only (before 2026-12-25): typed once more,
  it can be shown. Without a password the devices get a hash no password is known for.
- **From networks to VLANs** (`unifi_control::switch::plan`): the network a switch reports from
  is its VLAN 1; the others on the same port of the router keep their VLAN. A network elsewhere
  does not get there: refused. Made again after each report and each save, so a network that
  changes its VLAN changes the switches too.
- **Refused** with a reason, and nothing sent: a changed or disabled uplink port, no uplink in the
  reports for 2 minutes (a USC-8 names none for a minute after its first configuration), an
  unknown model or firmware.
- **One device at a time**; not confirmed 3 minutes after the first of 3 sends means *failed*. It is
  not sent again until *Send again* (`POST /api/unifi/retry`), a changed setting or a restart.
- **`/api/status`**: per device `config` (`none`, `refused`, `waiting`, `sent`, `applied`,
  `failed`), `problem` and `ports` (port, up, speed, uplink, hosts, vlans).
- **Confirmed is not applied**, so the page compares: a port that is on though switched off, or
  whose devices were heard in the last 30 s in a VLAN it should not carry, is *Not as set*. An idle
  port shows nothing.
- **Not built**: going back to the last confirmed configuration (§3).
- **On the USC-8** (LeatOS in a VM, 2026-12-24): port 3 in a VLAN: DHCP address and 10 of 10 pings
  there, 0 of 10 in another VLAN; off and on again; 0 of 169 pings lost through the switch and to
  it over three saves. Confirmed after 5 to 31 s (it reports every 10 to 15 s).
- **Tests**: `scripts/unifi-test.sh` (*configure*), `web/test/unifi.test.ts`.

## 9. Management network: as built

A switch is adopted in its untagged network. `management` puts its own address into a tagged one,
for example one without internet whose zone allows only `dhcp`, `dns`, `ntp` and `unifi`.

- **Moved only if it can come back**: the switch first gets everything but the move, so it carries
  the network. It is moved when one of its reports lists the router's MAC address in that VLAN,
  heard in the last 60 s. The router broadcasts there after each report, so that there is something
  to hear: a UniFi discovery and an ARP request (for the last address of the subnet). A USW Lite 8
  PoE refreshes what it reports of a host on ARP, not on the other (tried 2026-12-24). Until then
  `/api/status` has `config` = `checking` and says which VLAN is missing.
- **One configuration** changes `switch.managementvlan` and the inform address to the router's
  address in the new network. It counts as applied only once the switch reports **from there**.
- **The way back** (or on to another network) is the same: `management` left out is the untagged
  network, and it is checked as well.
- **The untagged network** (VLAN 1 at the switch) stays the router port's untagged one; ports keep
  their settings. A switch adopted in a tagged network cannot be moved (refused, with the reason).
  That a switch was moved is in the first bit of its configuration's version, so a restarted
  router, or another one after a restore, knows it from its reports. A USC-8's first report from the
  new network can still name the old version; then it counts as moved because it was just sent
  there, or because it hears the router tagged in that VLAN.
- **Refused in the config**: no such network, one without a VLAN or without DHCP, a zone that does
  not allow `unifi`.
- **Uplink**: besides the port the switch names (its way to the internet), any port where it hears
  the router's MAC address is protected (§3).
- **Not covered**: the VLAN is lost later, or DHCP fails after the move. Then the switch does not
  report; LeatOS cannot reach it, and only its reset button helps. After a reset it is adopted
  again in the untagged network, and moved again if `management` is still set.
- **On the USC-8** (LeatOS in a VM, 2026-12-24): `switch.managementvlan` is obeyed. Moved to a
  VLAN without internet, it took an address there, reported tagged only and was gone from its old
  address; 15 to 80 s from the save to *applied*. No ping lost through it on the way there and
  back (330 pings), a port in another VLAN kept working. A VLAN dropped on the way: it stayed, from
  both networks. Known after a restart of the router; Forget from there resets it as usual.
- **On the USW Lite 8 PoE** (a CM4, 2026-12-24): `checking` for 3 minutes, though the VLAN reached
  it, as LeatOS sent only the UDP broadcast then. Once ARP was seen there it was moved: 20 s from
  hearing the router to *applied*, no restart, no ping through it lost.
- **On the USW Flex** (the same day, with ARP sent by LeatOS): 39 s from the save to *applied*, 15 s
  of them until it heard the router, no restart. Nothing passed the switch for 7 s.
- **Tests**: `scripts/unifi-test.sh` (*move*), `web/test/unifi.test.ts`.

## 10. All switch models: as built

Tried on three models, the USC-8, the USW Lite 8 PoE and the USW Flex. Others differ in their number
of ports and in PoE, and both are in their reports, so there is one configuration for all
(`unifi_control::switch`, fixed part in `profiles/switch.cfg`). For the USC-8 it is to the letter
what was tried on it (a test pins it).

- **Which** (`switch::support`, by model code and firmware, so also for a switch that another
  controller still manages): *tested* (`USC8`, `USL8LPB` and `USF5P` with 7.6.11); *untested* (other
  codes that start with `US`, firmware 7); everything else is only watched, also the Flex Mini
  (`USMINI`), power units, gateways and access points.
- **What others found**: https://github.com/bprochazka-bit/unicli reports a USW Lite 8 PoE
  (`USL8LPB`, firmware 7.1.26 and 7.6.11) with the same VLAN lines, and `switch.port.N.poe` =
  `auto` or `shutdown`, where anything else means `auto`.
- **Tried on a USW Lite 8 PoE** (7.6.11.17272, 2026-12-24), a home's main switch taken over from a
  UniFi controller (§11): applied 2 s after it was sent, no restart, every link back, and the three
  devices it feeds kept their power at every look (once a second, from its reports). Pings through
  it from a computer on Wi-Fi stopped for 6 to 8 s about 10 s after that. Most likely the switch,
  over its first configuration from here: the USW Flex did the same (below). Its move to the
  management network later stopped nothing. Access points on it carry tagged networks. Its own
  address in a management network was tried too (§9). Marked as tested by the owner's decision,
  though not all of the list below was tried: **open** are a port off, PoE off, and an adoption from
  factory state.
- **Compared before that**: its configuration under the UniFi controller (read only). Its
  `system.cfg` has the same `switch.vlan.*`, `switch.port.N.{name,opmode}` and `poe=auto` lines (72
  of our 92 lines are there with the same value; the others are fixed lines it does not have,
  `pvid=1` said explicitly, and the STP priority: 4096 there). An access port has no `pvid` line.
  Its report names ports, PoE, watts and uplink as `Control::first` needs them. The controller's
  extra lines are options at their defaults (EEE, LLDP-MED, BPDU guard, ...).
- **PoE** is said for every port that has it (`port_poe`), on unless `poe = false`. Refused on a
  port without it, and on the one to the router: it may feed the router. The page shows the watts,
  and *Not as set* when a port that is off still feeds something. A port switched off has no link;
  that alone does not switch off its power.
- **An untested model** is sent nothing until `untested = true` (a check box on the page). Then its
  first configuration is the defaults: every network on every port, PoE on. The port settings and
  the management network follow once every port that had a link or fed a device has it back for
  30 s; until then `config` is `first`, with the missing ports. *Go on anyway*
  (`POST /api/unifi/retry`) ends the wait, for example when a device was unplugged meanwhile. A
  restart of the router ends it too.
- **Tried on a USW Flex** (7.6.11.17272, 2026-12-24), fed by the USW Lite 8 PoE and feeding an
  access point, taken over from a UniFi controller with its ports filled in: applied 2 s after it
  was sent, no restart, every link back, the access point kept its power. 9 s after that nothing
  passed the switch for 7 s; the access point behind it answered all the time, so it was not the
  Wi-Fi. Its own address in a management network was tried too (§9). Marked as tested by the owner's
  decision: **open** are a port off, PoE off, and an adoption from factory state.
- **No spanning tree** (`switch::NO_STP`): the USW Flex (`USF5P`). Its reports have no
  `stp_priority` and every port's `stp_state` is `disabled`, also with a link; its UniFi controller
  sends it no `switch.stp.*` (read only, 2026-12-24). So it is sent none. It is also the only one so
  far that compresses its reports with Snappy (`unifi_proto::snappy`; the others: zlib). The rest of
  its configuration is like the others', one port that takes PoE (1) and four that can give it.
- **Limits**: 64 ports, 64 VLANs, 64 KiB of text; 51 ports with settings of their own fit with 15
  VLANs, more is refused with the reason.
- **To make a model tested**: try VLANs, a port off, PoE off and the management network on it with
  real traffic (it confirms anything), then add it to `TESTED`.
- **Tests**: `UNIFI_TEST_MODEL="USL16LPB 16 8" scripts/unifi-test.sh` (model, ports, PoE ports),
  `web/test/unifi.test.ts`.

## 11. Taking over a device without a reset: as built

Another controller's device keeps its key when it is sent here (`set-inform
http://ROUTER:8080/inform` on it), so its reports do not open and it is *Managed elsewhere*. With
that key it becomes ours and keeps running what it has. Tried on the
USC-8 (2026-12-24): from one LeatOS to another and back, no reset or restart, no ping through it
lost at the takeover, its first configuration and a move from a tagged network to the untagged one.
The same day a USW Lite 8 PoE from a real UniFi controller (11.1), with its ports filled in from
its own settings (§12); what came of it is in §10.

- **Page and API**: *Take over*; `POST /api/unifi/take?mac=...`, the key as the body, never in the
  URL. It is on the device: `grep authkey /etc/persistent/cfg/mgmt`. Tried on its next report:
  *Wrong key* (or a report that cannot be read for another reason) changes nothing, and a later
  report that opens still counts. The factory key is refused. The key is kept as it is, so the old
  controller can have the device back.
- **Nothing is sent** until its ports are set here (`[[unifi.device]]`). Its reports do
  not hold its settings: every port has to be as it was before the first save, by hand or
  filled in from its configuration file (§12).
- **`foreign`** (flag 4 of the stored key, `foreign = true` in a backup): from then until our first
  configuration is applied. Its version is another controller's, so it does not say whether the
  switch's own address is in a tagged VLAN (§9). Only where it hears the router does; until it
  hears it nothing is sent. A kernel from before this refuses a stored record with the flag.
- **First configuration**: with the port settings at once, also for an untested model (§10): the
  defaults first would open its ports to every network. A port whose link or power does not come
  back is named (`config` = `lost`); *That is fine* ends that.
- **Coming back** to a router that still has its key needs no takeover: it is configured again. If
  it reports from another network than last time, a new plan is made from that report first; what
  was planned for the old place sent the USC-8 back and forth. Nor is a changed configuration sent
  while one is on its way (until it is confirmed, or 60 s): the switch works through both.
- **It has to reach the router**: one in a management network without access to others needs the
  router's address in that network for `set-inform` (`mca-cli-op set-inform` on the USC-8).
- **Going back**: before our configuration *Let go* (it is not reset), and `set-inform` to the old
  controller. After it the switch has the login of `[unifi]` instead of the old one, so set an SSH
  password first, or only a reset is left. *Forget* in the old controller while the device reports
  there resets it.
- **Tests**: `UNIFI_TEST_TAKE=1 scripts/unifi-test.sh`, `web/test/unifi.test.ts`, fuzz
  `unifi_control`.

## 12. Another controller's settings: as built

A device's reports hold no VLAN settings, but the switch keeps its whole configuration in
`/tmp/system.cfg`, in the lines LeatOS writes too. For a switch that was taken over (§11) the page
fills in its ports from them: `grep '^switch' /tmp/system.cfg` on it, pasted (2026-12-24, in QEMU,
and for a real USW Lite 8 PoE: every port right, nothing left out).

- **`unifi_control::import`** makes the port settings from it; `POST /api/unifi/settings?mac=...`,
  the text as the body. It changes nothing: the page shows them, a person saves. Only lines that
  start with `switch.` are read.
- **Nothing is opened.** VLAN 1 is the switch's untagged network, others go by their VLAN ID. A
  port that cannot be said here (untagged VLAN unknown to the router, none or several, a mirror
  or an aggregate) is filled in as off, with a note. A tagged VLAN the router does not have is
  left out, other settings that are not at their defaults are named.
- Refused with the reason: no VLANs in the text, a VLAN line that is not understood, or a switch
  whose own VLAN is not known yet (§11).
- **Tests**: what LeatOS writes comes back the same (unit test, fuzz `unifi_control`), any text
  gives settings that can be sent (fuzz), `UNIFI_TEST_TAKE=1`, `web/test/unifi.test.ts`.

## 13. Access points: watched, as built (step 7a)

- **What is shown**: per Wi-Fi network and radio the band, channel, width, power, how busy the
  channel is and the clients with signal and speed; names and addresses from the DHCP leases,
  otherwise as the access point says. An adopted or taken over access point is sent its key and no
  configuration until its Wi-Fi is set from here (§14).
- **From the reports**: `radio_table` and `vap_table` with `sta_table` (`unifi_proto::report`), at
  most 4 radios, 16 networks and 128 clients on each.
- **Reports about an event** (`inform_as_notif`) come in between and have neither table: the router
  keeps what the last full one said.
- **Mesh**: an access point can carry others by radio, over a hidden network (`usage` =
  `downlink`). The page warns when one hangs on it: a configuration without that network cuts it
  off.
- **Seen on a U6 Pro** (`UAP6MP`, 8.8.16, 2026-12-24, read only, under a UniFi controller): reports
  are zlib and AES-GCM, about 12 KB, and open with its key. Every second there, because that
  controller asks for it; here every 10 s. No ports in them.
- **Its configuration** (580 lines): `radio.N` (channel, mode, power), `aaa.N` and
  `wireless.N` for each network on each radio, one bridge per VLAN (`br0.V` with `eth0.V` and the
  networks' interfaces), `vlan.N`, `netconf.N`, `ebtables` rules that drop tagged frames from
  clients, the mesh as one more hidden network. Wi-Fi passwords are in it in clear.
- **Tests**: `UNIFI_TEST_MODEL="U7UKU 0 0" scripts/unifi-test.sh`, unit tests, fuzz `unifi_proto`,
  `web/test/unifi.test.ts`.

## 14. Wi-Fi from the config: as built (step 7b, 7d)

- **On a real U6 Pro** (8.8.16, 2026-12-24), taken over from a UniFi controller with its Wi-Fi
  filled in (§15): confirmed after 44 s, no restart or reset, 35 s without an answer to pings, every
  network up with the channels and power it had. Clients in the untagged network and in a VLAN
  (`iot`) work through it. Its SSH login is `leatos` from then on.
- `unifi_control::ap` makes the lines a UniFi
  controller gave a U6 Pro (fixed parts in `profiles/ap*.cfg`). For the same networks, all but the
  following is the same, line by line: other keys, other
  numbers in `aaa.N.id`, none of the controller's own lines (its log, time zone, monitoring).
- **Which**: `UAP6MP` with firmware 8.8 and `U7UKU` (UK Ultra) with 6.8, both *tested*: real ones
  run this (2026-12-25). Others are only watched until their settings were read.
- **Networks**: WPA2 only. Each is in the VLAN of its network at the router, at most four per radio.
  Clients cannot send tagged frames. `iot` leaves out the hints to change band or access point and
  sets what that controller sets for such networks.
- **Roaming**: `iapp_key` is by what access points tell each other that a client moved. Without the
  same one on both, the one it left kept it in its list for minutes (hostapd: `FT(RRB): Failed to
  decrypt`), as the first configuration sent to a real one had none. `auth::roaming_key` makes it
  from the network's name and password, so it is the same on all of ours; not on those that still
  belong to another controller.
- **What access points talk to each other with**: `unifi.key` and `unifi.mcip` (a multicast group),
  the same on all of a controller's. Without them `wevent` on the U6 Pro ended and started again 90
  times a minute; its Wi-Fi went on. `auth::group_key` makes them from all networks and the mesh
  link, before there are any from the device's key. With them it stays up (2026-12-24).
- **A change of keys only** is taken without stopping the Wi-Fi (*fast apply*, 5 s).
- **Radios**: automatic (2.4 GHz on channel 1, 6 or 11 with 20 MHz, 5 GHz with 40 MHz) or as set.
  Channels are checked against the rules in Europe, so `country` takes only those countries. The
  modes for 80 MHz and for medium and high power were not seen on a U6 Pro.
- **Mesh**: the link is one more hidden network on 5 GHz that carries every VLAN of the networks in
  the config (§18). While another access point hangs on this one, nothing is sent without it.
- **Not sent either**: to one without a cable, unless it has Mesh Connect; a network without a password (never an
  open one instead: it holds up the whole configuration); to one taken over in a network with a
  VLAN.
- **Passwords** are secrets: no status, config, log or console shows them, a save without them
  keeps them **by the network's name**, so a renamed network needs its password again.
- **Applied means that it confirmed**, not that it works: the page names saved networks that it does
  not report as up.
- **Reports about an event** do not say how the access point is connected: kept from the last full
  one, otherwise it is taken for one without a cable every other time.
- **Not tried on a real one**: 80 MHz, medium and high power, a wrong setting, one adopted from
  factory state.
- **Tests**: `UNIFI_TEST_MODEL="U7UKU 0 0" scripts/unifi-test.sh`, unit tests, fuzz
  `unifi_control`, `web/test/unifi.test.ts`.

## 15. An access point's old Wi-Fi: as built in QEMU (step 7c)

As §12 for one that was taken over: the page fills in its Wi-Fi networks, radios, country and mesh
link from `grep -E '^(aaa|bridge|mesh|radio|wireless)' /tmp/system.cfg` on it, pasted.

- **`unifi_control::import_ap`**, by the same `POST /api/unifi/settings?mac=...`. It changes and
  sends nothing: a person looks and saves. The text and the answer hold the Wi-Fi passwords; they
  are in no log.
- **Never weaker**: a network that is not plain WPA2, a guest network, one in a VLAN the router
  does not have or set differently per band is left out, with a note.
- **Every other difference is named**: it makes our configuration of what it read and compares the
  two, so a setting nobody thought of is not lost silently. Only names of settings are shown.
- **A second access point** joins the networks of the same name in the list; what is set there
  stays, a difference is named.
- Read from the real U6 Pro's file: all its networks, the radios and the mesh link, no notes.
- **Tests**: what LeatOS writes comes back the same (unit test, fuzz `unifi_control`),
  `UNIFI_TEST_TAKE=1 UNIFI_TEST_MODEL="UAP6MP 0 0"`, `web/test/unifi.test.ts`.

## 16. An access point's own address in a management network

`management` works for access points too. Tried on a U6 Pro (2026-12-24): applied from there 81 s
after saving, one of its clients without an answer to pings for 7 s, clients of the untagged network
and of a tagged one with an address of theirs. A restart in this layout was not tried yet.

- **Its address stays on `br0`**: the untagged cable `eth0` moves to a bridge `br1` with the Wi-Fi
  networks that belong there, and `br0` gets `eth0.V`. The mesh link follows the cable. Which VLAN
  the address is in is read from the ports of `br0`.
- **Not on `br0.V`**, as first built: its setup program accepts that, and it moved (2026-12-24), but
  what reports to the router (`mcad`) logged "Waiting for IP" until `/var/run/ipready.br0` was
  there. That file is written for the interface with the address. Creating it by hand made it report
  within seconds; the way back by the page worked.
- **Everything set up anew at each move**: a U6 Pro applies small changes the quick way. That one
  deletes a bridge that goes together with its VLAN interfaces (`del_bridge_vlans`), then adds
  `eth0.V` to `br0`, which is gone: no cable until a restart. Any change to its SSH server makes it
  take the full way, so a second one, disabled, has the VLAN's number as its port. Found with the
  dry run below on a real one (2026-12-24): each move full, Wi-Fi changes there still quick.
- **Moved only if it can come back**: its reports do not say which networks reach it, as a switch's
  do (§9), and it answers no ARP request where it has no address. So first it gets a second address
  there and keeps the old one (`dhcpc.2` with `ip_only`: no route, no name server). After each
  report the router pings the address it gave out. Once an answer comes, both ways and DHCP work, and
  the next configuration moves it. Until then `config` is `checking`.
- **Without an answer to DHCP** a U6 Pro takes 192.168.1.20, which may be in a network in use. With
  `ip_only` it takes none; `dhcpc.2.fallback=0.0.0.0` says the same should that be ignored.
- **The way back** is the same, with the second address in the untagged network.
- **A move that is not taken** (2026-12-29) is sent three times, a minute apart, then it failed, and
  the page says that the device did not report from there: while it moves nobody asks at the second
  address (or, of a switch, whether it hears the router there), so that counts as answered until
  then (`Control::moving`). Before, it was sent again and again.
- **Every port on the way** has to carry the VLAN: nothing changes those of a switch by itself.
- **Not covered**: as in §9, the VLAN lost after the move.
- **What a configuration would do**, without doing it:
  `ubntconf -c NEW -p /tmp/running.cfg -d FILE -o DIR -s DIR/startup`: 0 = the quick way, by the
  script in FILE, else the full one. It leaves files in `/var/run/fast_apply` and `/tmp/diff.cfg`.
- **Tests**: `UNIFI_TEST_MODEL="U7UKU 0 0" scripts/unifi-test.sh` with `scripts/lab/vlan-client.py`
  as the second address: raw frames with a VLAN tag, in a zone that allows no pings. The emulated
  one reports nothing without an address on `br0` either; the layout of before fails there.

## 17. The page: as built (2026-12-25)

- **Tabs**, at first three (*Topology*: §33): *Devices* (`#/unifi`), *Wi-Fi* (`#/unifi/wifi`, with
  an access point or a network), *Settings* (`#/unifi/settings`: on or off, the SSH login with Show
  and Copy).
- **Devices**: a row each; new ones on top, those of another controller below. A click
  opens the device (`#/unifi/device/MAC`): its ports or its Wi-Fi and clients, name and management
  network, details. Forget is only there, at the bottom.
- **Ports as squares**: name or networks, link, PoE power; red with one that is not as set. A click
  opens the port's settings under them.
- **What is plugged into a port**: `connected` of a port in `/api/status`, MAC addresses. By LLDP
  (`lldp_table` of the report), which names only the device right there. A port without: the UniFi
  devices heard on it; the page leaves out those another switch there has on a port of its own. The
  device's details say the same the other way round. An unknown one is named by its MAC address.
- **Remove from the list**: for a device that does not report (another controller has it now), which
  could not be told to reset. Forget waits for its next report instead.

## 18. Mesh: as built in QEMU (2026-12-25)

Two switches per access point, as a UniFi controller has them. **Mesh Parent** (`mesh_parent`):
others without a cable can connect to it. **Mesh Connect** (`mesh_connect`): it has no cable and
connects to a parent; others can connect to it, too.

- **One hidden network for all of them**, on 5 GHz. A UniFi controller makes up its name (`vwire-`
  and 16 more characters) and password and shows them nowhere; so does LeatOS, at the save that
  turns on the first switch (`Config::generate_mesh`). They stay for as long as `[unifi.mesh]` is
  there; a save that leaves it out while a device uses it keeps it. The password is a secret.
- **From another controller** (§15): its name and password are taken over with the settings, and the
  switch that fits. So access points without a cable still find their parent, whichever is moved
  first.
- **The parent** has the network as one more access point interface (`vwireapN`, `usage` =
  `downlink`, `vwire`, `wds`).
- **The one that connects** has that, too, and a client interface on the same radio: `vwirestaN`,
  `mode` = `managed`, `usage` = `uplink`, `vport`, `wds`, its `aaa` part off, named
  `vport-` and its MAC address. `connectivity.uplink_wds` names it, `mesh.essid` and `mesh.psk` say
  what it joins. Both are in `br0` and, with a VLAN interface each, in the bridge of every VLAN.
  Seen in the settings a UniFi controller gave a UK Ultra (2026-12-25).
- **Its 5 GHz channel** is that of its parent, so one set for it is not used.
- **Never cut off by LeatOS**: one that reports `vwirestaN` as its uplink is sent nothing without
  Mesh Connect, one that names no uplink nothing at all, and a parent nothing without Mesh Parent
  while another hangs on it.
- **Its own address** stays in the untagged network (`management` is refused): with a VLAN this was
  never seen.
- **By cable and radio at once** the network can go round in a loop. The page says so when Mesh
  Connect is on for one with a cable.
- **Who hangs on whom**: `joined` of a device in `/api/status` is the address of its parent's radio
  interface, `bssid` of that one's mesh link. The page lists them apart from the clients, by name.
- **Not built**: a choice of the parent (*Uplink Priority*); the access point chooses.
- **UK Ultra** (`U7UKU`, 6.8.2): reports `vwirestaN` as its uplink. For the same networks LeatOS
  makes the settings its controller gave it, but for numbers, keys and that controller's own lines.
  Two things differ from a U6 Pro: `radio.N.antenna` is 4, the built-in one of several (another one
  cannot be chosen here), and automatic power is `txpower=auto`.
- **On real ones** (2026-12-25): two U6 Pros as parents. While the second one took its settings, a UK
  Ultra still run by a UniFi controller moved over to the first by itself. Then it was
  taken over by the mesh link, with *Mesh Connect*: back after about a minute.
- **Tests**: unit tests, fuzz `unifi_control`, `UNIFI_TEST_TAKE=1 UNIFI_TEST_RADIO=1
  UNIFI_TEST_MODEL="U7UKU 0 0" scripts/unifi-test.sh`, `web/test/unifi.test.ts`.

## 19. A client to connect again: as built (2026-12-25)

- *Reconnect* at a client of an access point: `POST /api/unifi/kick?mac=...&client=...` (login). The
  access point gets `{"_type":"cmd","cmd":"kick-sta","mac":...}` as the answer to its next report,
  one client per report, and disconnects it. The client chooses an access point anew, which can be
  the same one.
- Only one that is connected there now, and never another access point on the mesh link (409).
- **On a real one** (2026-12-25): a U6 Pro (8.8.16) disconnected a client that held on to it with a
  weak signal; the client joined the nearer UK Ultra within half a minute.
- **Tests**: unit tests, fuzz `unifi_control`, `UNIFI_TEST_MODEL="U7UKU 0 0"
  scripts/unifi-test.sh`, `web/test/unifi.test.ts`.

## 20. Restarting a device: as built in QEMU (2026-12-25)

- *Restart* in a device's details: `POST /api/unifi/restart?mac=...` (login), sent as `reboot`
  (`reboot_type` = `soft`) with its next report. The page asks first and names the UniFi devices
  behind it, by cable or mesh.
- Refused (409) for one that does not report, and while it takes a key or settings. If it falls
  silent right after it was asked, it is not restarted when it comes back later.
- **Tried on a real USC-8** (7.6.11.17272, 2026-12-25) with its address in a management network:
  it reported again after a little over 2 minutes, with its address and its configuration kept.
  Not tried yet on an access point.
- **Tests**: unit tests, fuzz `unifi_control`, `scripts/unifi-test.sh`, `web/test/unifi.test.ts`.

## 21. Next features: analysis (2026-12-25)

From reports of real devices (U6 Pro 8.8.16, UK Ultra 6.8.2, USW-Lite-8-PoE and USW Flex 7.6.11).
Order of work: A = 4, 2; B = 5, 1; C = 3, 7; D = 8, 6 once their settings are known.

1. **A client with a weak signal connects again by itself**: `kick-sta` works (§19). An access point
   does not report how well *another* one hears a client, so the only proof that it can do better is
   that it did: the history (5). Kicked only when weak for minutes, heard clearly better at another
   access point that is up and has its network, and with a wait that doubles when it comes back to
   the same one. Never one on the mesh link.
2. **PoE off and on**: no command needed. The configuration already has `switch.port.N.poe`; LeatOS
   sends it off, waits until the report says so, and sends the normal one again. The wish is in
   memory only, so a router that restarts in between makes the normal configuration: the port cannot
   stay off. Not for a port that leads to the router.
3. **Warnings**: a device silent, a port with new `rx_errors` / `tx_errors` or whose
   `link_down_count` keeps growing, a link slower than before, an access point with a cable that
   reports `vwirestaN` as its uplink. On the overview, with a time; messages to a phone later.
4. **Blink**: `set-locate` / `unset-locate`; the report has `locating`, so the page shows what the
   device does. Off by itself after some minutes.
5. **History of clients**: from `sta_table` (`uptime`, `signal`, `tx_retries`): which access point,
   since when, signal over time; bounded, in memory, later on the data partition as traffic is.
6. **Choice of the mesh parent**: the lines for it are not known. A UniFi access point takes it as a
   preference.
7. **Channels**: `scan_table` (neighbors: channel, width, signal, age) and `athstats` (`cu_interf` =
   others) on all; `spectrum_table` (use per channel) on the U6 Pro only, and as old as its last
   scan. A suggestion, never changed by itself.
8. **Block a client**: every network has `mac_acl` with `policy=deny` and an empty list; how an
   entry is written is not known. A device that makes up its MAC address comes back with another
   one.

## 22. Blink, and a port's power off and on: as built in QEMU (2026-12-25)

- **Blink** (`POST /api/unifi/locate` / `unlocate`): `set-locate` / `unset-locate`. Said up to three
  times while the report's `locating` disagrees, and once if it never says. Ends by itself after
  5 minutes. A router that restarts meanwhile forgets it: the page still shows what the device
  reports, and can stop it.
- **Power off and on** (`POST /api/unifi/power?mac=...&port=N`, *Switch power off and on* at a
  port): the switch gets its configuration with `poe=shutdown` for that port, then its normal one,
  once it reports the port without power and 5 s have passed; after 60 s in any case. As a device
  reports every 10 s, the port is off for about 10 to 20 s.
- **It cannot stay off**: `shutdown` is only on its way, never what the switch shall have. A router
  that restarts, a switch that was silent, settings changed or taken away meanwhile: each ends with
  the normal configuration (a unit test each, the restart in the lab too).
- Refused (409): a port towards the router, one that feeds nothing or is off in the config, and
  while the switch takes settings or runs none of ours. The page asks first and names what restarts.
- **Tried on real devices** (7.6.11.17272, 2026-12-25): a USC-8 blinked and stopped. A USW Lite 8
  PoE took the power from the port that feeds the USC-8 and gave it back within about 40 s of the
  click; the other ports kept theirs, and the USC-8 came back with its settings. Not tried yet:
  blinking of an access point.
- **Tests**: unit tests, fuzz `unifi_control`, `web/test/unifi.test.ts`, `scripts/unifi-test.sh`
  (blink in all modes, power with a model that has PoE).

## 23. Where Wi-Fi clients were: as built in QEMU (2026-12-25)

- **Kept** (`unifi_control::history`): per client its stays, each with the access point, Wi-Fi and
  band, start and end, how often it connected again there, and the signal as an average per 5
  minutes, per hour once older than a day. At most 256 clients with 512 stays each.
- **For how long**: `unifi.history_days`, 30 if left out, at most 31; on the page in Settings. It
  tells who was at home when, so 0 keeps a day in memory only, and *Delete history* (`POST
  /api/unifi/clients/clear`) takes it off the disk, too.
- **On the disk** (`net/unifi_history.rs`, `datapart.rs`): area `clients` of the data partition,
  two slots of 2 MiB written in turn: 10 minutes after the start, then every hour, and before a
  restart. A power cut loses at most the last hour. It is in Unix time, so what was read at boot
  waits until the clock is known, and nothing is written before that. What does not fit is of the
  clients not seen for longest. Without a data partition, or without room on it: in memory only.
  Not in a backup file.
- **After a restart** a client that stayed connected goes on in the same stay: its connection is as
  old as before.
- **A move**: an access point can go on listing a client that left it. So what counts is when a
  client connected (`uptime` in its entry): the later connection is where it is, and the stay before
  ends at that time. An older entry counts only if nobody else has seen the client for a minute and
  this access point still hears it.
- **`GET /api/unifi/clients`** (login): each client's last stay and its moves; with `?mac=` all its
  stays. The page asks every 10 s while its *Clients* tab (`#/unifi/clients`, `#/unifi/client/MAC`)
  is shown; it is not in `/api/status`.
- **The list** is by access point; click a heading to sort by it, again to reverse (the browser
  remembers it). Filters: text, access point, connected or weak ones only.
- **Not seen on real access points yet**: how long they list a client that left.
- **Tests**: `history::tests`, fuzz `unifi_control`, `web/test/unifi.test.ts`,
  `scripts/unifi-test.sh` with an access point.

## 24. A weak client connects again by itself: as built in QEMU (2026-12-25)

- **Setting**: `unifi.reconnect_below`, −90 to −60 dBm; left out (the default) it is off. On the
  page in Settings.
- **When** (`unifi_control::roam`): the client was below that for 5 minutes, all values of them;
  and the last time it stayed at another access point for 10 minutes or longer, that one heard it at
  least 10 dB better and 5 dB above the limit. That access point must report now, have the same Wi-Fi
  up and run for 5 minutes. No access point says how well it would hear a client now, so for one that
  is carried around this is a guess; the client chooses where it goes.
- **How often**: one client a minute, the same one an hour after the last time at the earliest. If it
  did not help, 2, 4, 8, 16, then 24 hours.
- **At the same one again** (5 minutes later): from then on it is not only disconnected but kept away
  from there for 3 minutes (§27), so that it has to choose another one; the first time at once.
- **Never seen at another one**: kept away at once, but only after 30 weak minutes and, if it does not
  help, once a day. If no other access point is in reach, it is offline for those minutes.
- **Whether it helped** is looked at after 5 minutes: at another access point and 5 dB better. The
  log and the client's page say so. The tries are in memory only: a restart starts the waiting anew.
- **Never** the link of an access point by mesh: the history has only clients of the user networks.
  Not from or to an access point that is taking a configuration.
- **Tests**: `roam::tests`, fuzz `unifi_control`, `UNIFI_TEST_ROAM=1 scripts/unifi-test.sh`.
  Not tried on real devices yet.

## 25. Problems of the devices: as built in QEMU (2026-12-25)

`unifi_control::warn` looks at the reports every 5 s. What is wrong now or was in the last day shows
on the Overview (nothing: no card), the last 30 in Devices, each also in the log, when it began and
when it was over. In memory only: a restart of the router forgets them.

| Problem | When |
|---|---|
| Does not report | silent for 3 minutes; after the router's start it gets 3 minutes, too |
| Restarted by itself | its uptime went back; not for 10 minutes after a restart, or a port's power off and on, from the page |
| Too hot | the device says so |
| Its settings are not in place | refused, failed or ports lost, for 5 minutes |
| Its cable does not work | an access point that is not set to Mesh Connect uses the mesh, for 5 minutes |
| Damaged packets | 10 new ones at a port in an hour (`rx_errors`, `tx_errors`) |
| Link lost | 4 times in an hour (`link_down_count`) between UniFi devices or to the router; 12 times at a port to anything else, which may sleep |
| Port blocked | by the spanning tree for a minute, with a link (§32) |
| Slower | a link between UniFi devices or to the router is slower than it was, for 5 minutes |

- What a port counted before the first report, or before a restart of the device, never counts.
- While a device does not report, what else was wrong with it stays as it was.
- A device that is let go, reset, or not adopted yet has no problems.
- **Tests**: `warn::tests`, fuzz `unifi_control`, `UNIFI_TEST_WARN=1 scripts/unifi-test.sh`.

## 26. Channels: as built in QEMU (2026-12-25)

*Channels* on the UniFi page, from `GET /api/unifi/channels` (asked for only while it is shown) and
the status. Per band and access point: channel, how busy it is and how much of that is others
(`cu_total`, `cu_interf`), how many networks of others are on it, and advice. **Nothing is changed by
itself.**

- **Shares its air with** another access point of ours: their channels overlap and they hear each
  other at −82 dBm or better, or it is not known. Not the ends of a mesh link: they must share it.
- **Others use it a lot**: 50 % or more right now.
- **A quieter channel** is named only from a measurement of the access point itself
  (`spectrum_table`) not older than a week, and only one that none of ours uses.
  `spectrum_table_time` is its age in seconds: on two U6 Pros it led back to 03:00 sharp, when their
  controller had measured. LeatOS does not start one, so after a restart there is none.
- An access point hears others mostly on its own channel (`scan_table`): no count for a channel that
  nobody is on.
- **Tests**: `unifi-proto` tests and fuzz, `web/test/unifi.test.ts`, the `ap` case of
  `scripts/matrix/unifi.txt`.

## 27. A client that always chooses the wrong access point: as built in QEMU (2026-12-25)

**Seen on a real one**: a device with an ESP chip came back to an access point that heard it at
−79 dBm each time it was disconnected. Refused there (by hand: `iwpriv wifi0ap0 addmac ...`,
`maccmd 2`, on a UK Ultra), it was at another one after some seconds, at −43 dBm, and stayed. Such
chips take the first access point they find, in the order of the channels, not the best one.

- **For good** (`refuse` of an access point; *Access points it may use* on the client's page): sent
  as `wireless.N.mac_acl.K.mac` for each network, not for the mesh link. A client that is still
  there once that is applied is disconnected, three times at most. All unticked: it cannot use the
  Wi-Fi. The Wi-Fi of that access point stops for some seconds when the list changes.
- **For 3 minutes** (*Try another access point*, and §24): `block-sta`, `kick-sta`, and at the end
  `unblock-sta`, twice, should an answer be lost; if the access point is silent then, as soon as it
  reports. No configuration changes, so nobody else is disturbed.
- **A restart of the router** (2026-12-29): who is kept away is in the store (area `blocked`,
  `unifi_control::away`), written before the access point is told and again once it has let the
  client in. After the restart `unblock-sta` goes out with that access point's next reports, twice.
  Before, it was guessed from the history: not for a client that had joined another access point,
  not for more than 16 at one, and not without the history or the time.
- **Not tried on real devices**: `block-sta` and `unblock-sta` (their names are in a UK Ultra's
  `mcad`), and whether they touch the list for good.
- **Tests**: `unifi-control`, `config`, `unifi_control` fuzz, the `ap` case of
  `scripts/matrix/unifi.txt`.

## 28. How busy the channels were, and choosing one: as built in QEMU (2026-12-25)

A moment says little, so before anything changes a channel by itself, it is recorded how it was.

- **Kept** (`unifi_control::air`): per access point and band an average per hour of `cu_total` and
  `cu_interf` with the channel and its width, for 14 days; a new entry when the channel changes. At
  most 64 radios.
- **Others** are everybody but the access point and its own clients. Another access point of ours on
  the same channel counts, too, so the ends of a mesh link see each other.
- **On the disk**: area `air` of the data partition, two slots of 1 MiB, when the client history is
  written (§23) and with the same rule for the clock. It says nothing about who was at home, so there
  is no setting for it. Without a data partition, or without room on it: in memory only.
- **`GET /api/unifi/air`** (login); a chart per band and the average of the last 24 hours on the
  *Channels* tab. The page asks every 5 minutes.
- **Tests**: `air::tests`, fuzz `unifi_control`, `web/test/unifi.test.ts`, the `ap` case of
  `scripts/matrix/unifi.txt`.

**Choosing one** (`unifi_control::channel`, `unifi.choose_channels`, off by default: `automatic` =
radios without a channel set, `all` = also those with one):

- **When**: others used its channel at least 50 % of the time in 6 hours of the last 24, of which 18
  must be known. Between 3 and 5 o'clock (from the country; `unifi_night=`), one change a day of all
  access points, and only of one that reports and runs what it was sent.
- **Which**: 1, 6 or 11 on 2.4 GHz with 20 MHz; on 5 GHz 36 to 48 with 20 or 40 MHz (those above have
  radar rules: silence first, and the access point may leave them by itself). None that another
  access point of ours uses, unless they hear each other below −82 dBm. The quietest by the record
  of that access point there, else by what it measured, else a guess by the networks it heard,
  worse than most measured ones; not one known to be less than 10 points better.
- **Judged** a day later by the average of the 6 busiest hours: 10 points less than before, or it
  goes back (that is that day's change) and that channel is not tried for 28 days. The same if the
  access point never went there.
- **Left alone**: 5 GHz with Mesh Parent or Mesh Connect; a channel shared with another of ours nearby,
  whose use looks like that of others (the page says so).
- **Kept** behind the hours in area `air`, used from the first report after a restart, so that nothing
  is sent again. The config is not changed; a channel set there meanwhile wins. Turned off, or
  without that record, the config's own channels go out. An older kernel does not read it.
- **Three access points near each other** use 1, 6 and 11 already: then there is nowhere to go on
  2.4 GHz, and the page says that.
- **Tests**: `channel::tests`, fuzz `unifi_control`, `UNIFI_TEST_CHANNEL=1 scripts/unifi-test.sh`
  (cases `channel`, `channel-x86`). Not tried on real devices yet.

## 29. The status light: as built in QEMU (2026-12-25)

`leds = false` on a `[[unifi.device]]` (its page, "Status light on"): `led_enabled=false` in `mgmt_cfg`,
where a controller has its LED setting. It is part of the version of a configuration only while off, so
a new router sends nothing to devices whose light stays on. The whole configuration goes with it: an
access point's Wi-Fi may stop for some seconds. On a real UK Ultra (2026-12-25): the light went off, it
confirmed the configuration, did not restart, and its mesh link stayed. Open: whether a device takes
`led_enabled` alone, and whether "Blink" still works with the light off.
Tests: `lights_off_and_on`, `unifi_lights`, the end of `UNIFI_TEST_CHANNEL=1 scripts/unifi-test.sh`.

## 30. Traffic now: as built in QEMU (2026-12-26)

Every report has counters of bytes received and sent: per switch port, per Wi-Fi network on each
radio, and per client. Two reports make a speed (`unifi_control::speed`, `Device::speeds`).

- **An average between two reports**, about 10 s; reports closer than 5 s are not compared, as
  access points send some at once. Older than 35 s: not known, not zero.
- **Counters that went back** (a client connected again, the device restarted) give no speed until
  the report after. A client on the other band is another connection.
- **`bps` in `/api/status`**: `[down, up]` in bit/s or `null`. Down is away from the router: what
  a port or a network sends; on the port that leads to the router, what it receives.
- **Shown** on each port, network and client, in the *Clients* list (sortable), and in the list of
  devices as a sum: all networks and mesh links of an access point; the ports of a switch but the
  one to the router. Traffic between two ports of a switch counts there twice, once down and once
  up. Below 1 kbit/s both ways: "idle".
- **Not the same as** *Traffic* (docs/traffic.md): that counts what the router forwards; this also
  has what stays between two devices of a network, and does not know where it goes.
- **On real devices** (2026-12-26): on all six at home the speeds of a switch port, of the access
  point behind it and of its clients agree; all of them give CPU and memory.
- **CPU and memory** in percent (`system-stats`), and how much memory there is (`sys_stats`), are in a
  device's details. The switches here say that they have no temperature sensor.
- **Tests**: `speed::tests`, fuzz `unifi_control`, `web/test/unifi.test.ts`, "how much goes
  through it now" in `scripts/unifi-test.sh`.

## 31. Traffic history: as built in QEMU (2026-12-26)

When a cable or a Wi-Fi network was busy, and how much. From the speeds of §30
(`unifi_control::flow`), so what no report told is a gap, not a zero: the device or the router was
off, a counter started anew, a port had no link.

- **Kept** per switch port, per Wi-Fi network on each band, per mesh link, and per device as a
  whole (a switch without its port to the router, an access point's radios): steps of 5 minutes
  for 24 hours, hours for as long as `unifi.history_days` says, at least 24 hours. Each step has
  the average over the time that was measured, and the highest speed between two reports (about 10
  s), which an average of an hour hides. Down is away from the router, as in §30.
- **Not per client**: *Traffic* (docs/traffic.md) has the internet traffic of each device.
- **At most** 128 ports, networks and devices; a new one is then not kept until one is too old.
- **One setting and one button** with the client history (§23): `history_days = 0` keeps both in
  memory only and takes them off the disk, `POST /api/unifi/clients/clear` deletes both. Port
  traffic, too, tells who was at home. No new setting, so an older kernel still takes the config.
- **On the disk**: area `flows` of the data partition, two slots of 3 MiB; when: as the client
  history (10 minutes after a start, every hour, before a restart). A power cut loses up to an
  hour. An older kernel ignores the area.
- **`GET /api/unifi/traffic?mac=…[&of=…][&range=day]`** (login): `of` lists what is known (`all`,
  a port's number, `na Home`, `mesh na`), `steps` those of the one asked for: seconds ago, seconds
  measured, bit/s down and up, highest down and up; 5 minutes each with `range=day`, else hours.
- **Shown** in the card *Traffic* of each device: 24 hours, 7 or 30 days (4 hours a bar), solid
  the average, light the highest. A click on a port shows that port.
- **Tests**: `flow::tests`, fuzz `unifi_control`, `web/test/unifi.test.ts`,
  `scripts/unifi-test.sh` (its history; the `ap` case: kept over a restart, deleted).

## 32. Spanning tree: as built in QEMU (2026-12-26)

Every switch but the USW Flex, which has none (`switch::NO_STP`), is sent RSTP. Until now always
with priority 32768, also one its UniFi controller had given 4096.

- **`spanning_tree_priority`** on a `[[unifi.device]]` (a multiple of 4096, 0 to 61440; left out:
  32768): `switch.stp.priority`. The switch with the lowest is the root; best the one right at the
  router.
- **`spanning_tree = false`**: `switch.stp.status=disabled`. The page warns: a loop then stops the
  whole network. This line was not seen on a real switch yet, only `enabled`.
- Both are left out of the config while they hold the defaults, so an older kernel still reads it;
  set, it refuses the config. A switch with the defaults is sent nothing new.
- **Taken over** with a switch's old settings (§12); a priority that is none is named in a note.
- **What the switch says**: `stp_priority` and `root_switch` of its report (`stp` in `/api/status`,
  `null`: it has none) are on its page. `stp_priority` is the root's, not the switch's own (seen on
  a USC-8 set to 8192 below a root with 4096), so only the root's page warns if it is not the one
  set.
- **A port blocked** (`stp_state` `discarding` or `blocking`, with a link) is marked on the page,
  and after a minute a problem (§25): a loop, or a spare cable.
- **Not built**: per port (`stp.port_mode`, `stp.bpdu_guard`, `stp.edge`). Of these only the
  controller's defaults are known.
- **Tests**: `no_spanning_tree_for_a_switch_without_one`, `another_controllers_settings_are_read`,
  `warn::tests::a_loop`, `unifi_spanning_tree`, fuzz `unifi_control`, `web/test/unifi.test.ts`,
  `scripts/unifi-test.sh` (default case; the loop: `UNIFI_TEST_WARN=1`).

## 33. Topology: as built (2026-12-27)

The tab *Topology* (`#/unifi/topology`): the router, switches and access points, and who is at
them, drawn from left to right. `web/src/pages/unifitopology.tsx`: `topology` finds who hangs on
whom, `layout` where the boxes go.

- **Who hangs on whom**: an access point without a cable on its mesh parent (`joined`); else a
  device at the switch port that names it (`connected`, §17), nearest first, never a blocked port;
  else at the router's port of its network. One that does not report has no place: listed below.
- **Clients**: of the Wi-Fi from the status; by cable from a call of its own, asked for every 10 s
  while the tab is open, as `/api/status` would grow with every client.
- **`GET /api/unifi/hosts`** (login): `hosts` = `at` (the switch), `port`, `mac`, `ip` (may be
  empty), `vlan` (1: the switch's untagged network), `age_s`. From the `mac_table` of the
  switches' reports.
- **Left out of it** (`switch::clients`): the ports to the router, where all the others are, so
  everything while a switch does not say which these are; UniFi devices, also by the 7 addresses
  after their own (a USC-8 talks from the next one); clients of the Wi-Fi,
  unless heard again a minute after they left it; what another switch of ours behind that port has
  at a port of its own, however long ago (they note a quiet client minutes apart);
  what was not heard for 5 minutes.
- **Asleep**: a client heard only above a switch of ours is drawn at that switch, "asleep, port not
  known": the nearer one had forgotten it. Seen on real switches with an Apple TV.
- **Without a name**: the maker by the MAC address (docs/web-ui.md §8), in grey.
- **Room**: more switches in a row make it wider, more devices only higher. If it does not fit,
  the Wi-Fi clients go under their access point and the boxes get narrower, then it scrolls. More
  than 4 wired clients of a switch are one box. Below 640 pixels it is a list.
- **It cannot tell** what is at the router itself, or at a switch that is not UniFi's: several
  clients at one port get "another switch?".
- **Tests**: `the_clients_at_a_switchs_ports`, fuzz `unifi_control`,
  `web/test/unifitopology.test.ts`, `scripts/unifi-test.sh` (needs a model with PoE: only then the
  fake one has a link at port 2).

## 34. Newer firmware: as built (2026-12-27)

A notice, no upgrade: the page of a device and its row in the list say when there is a newer
release for its model, and whether LeatOS works with it.

- **Where from**: Ubiquiti's public list, no login, once a day (± 10 %) for each model of the
  adopted devices: `GET https://fw-update.ubnt.com/api/firmware-latest`, filtered by `platform` (the
  model code devices report) and `channel` = `release`; about 1 KiB. After a failure again in 15
  minutes, 1 hour, 4 hours, then daily. Kept in memory: a restart asks again.
- **What Ubiquiti learns**: the internet address and the model codes. No MAC address, no version.
  Only a code of letters and digits gets into the address (`firmware::url`): what a device calls
  itself is not to be trusted. `unifi.firmware_check = false` (page: *Settings*) turns it off.
- **Compared** as numbers (`firmware::compare`): the list has `v8.8.16+20189`, devices say
  `8.8.16.20189`. One that says no build number is not older for that. An answer that cannot be
  read, or a version that cannot be compared, gives no notice.
- **What LeatOS knows of it** (`switch::support`, `ap::support` with the new version):
  tested; never tried (a switch with firmware 7: its settings need `untested = true` after an
  update); or not known (an access point with another version: only watched then). The page says so if
  the device would lose something by the update.
- **`/api/status`** `unifi`: `firmware` = `checked_s`, `error` (`null`: off); of a device `release`
  = `version`, `date`, `newer`, `support` (`null`: not known).
- **Download**: `kernel/src/net/https.rs`, taken out of the blocklists' code (docs/dns-blocklists.md
  §5) and used by both; never while a blocklist is being fetched.
- **An upgrade from the page** is not built. The controller's answer for it (`upgrade`) is known by
  name only; its fields must be tried on a real device, with a release newer than what that has.
- **Tests**: `unifi_proto::firmware` tests, fuzz `unifi_proto`, `unifi_firmware_check` (config),
  `web/test/unifi.test.ts`, `scripts/unifi-test.sh` with a list of its own
  (`scripts/lab/firmware-server.py`, boot argument `unifi_firmware=`).
