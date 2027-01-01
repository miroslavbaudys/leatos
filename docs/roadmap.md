# Roadmap

LeatOS is built for one developer's home network first: it has been the home router since
2026-11-15, on the apu4, and since 2026-12-19 on a Raspberry Pi CM4. The milestone numbers are
stable references, not an order. **Bufferbloat mitigation (CAKE) is a core design driver**
(🎂, `docs/bufferbloat-cake.md`).

Each milestone's scope, "done when" criteria, estimate and full progress notes up to 2026-12-01
are in **docs/roadmap-history.md**. New progress goes into the milestone's design doc; this file
keeps one short status line per milestone. A milestone is done when its "done when" criteria hold;
what it leaves undone moves to [Later](#later-not-scheduled).

## Milestones

| # | Milestone | Status | Doc |
|---|---|---|---|
| M0 | Workspace scaffold, aarch64 boot, smoke test | ✅ | architecture.md |
| M1 | Kernel core: W^X, GICv3, tickless timers 🎂, priority executor 🎂, PCIe | ✅ | smp.md |
| M2 | virtio-net, pull-based TX 🎂, packet pool, x86_64 skeleton | ✅ | architecture.md |
| M3 | QEMU lab, DHCPv4 server, DNS forwarder (+ DoT, DNS over TCP) | ✅ | lab-tests.md |
| M4 | Forwarding plane: routes, conntrack, NAT, firewall, fragments | ✅ | config-v2.md |
| M5 | PPPoE, WAN VLAN tag | ✅ 2026-11-15 (QEMU + apu4) | soho-features.md |
| M6 | CAKE: CoDel → FQ-CoDel → CAKE, ingress, ACK filter | ✅ 2026-12-01 ¹ | bufferbloat-cake.md |
| M7 | IPv6: DHCPv6-PD, RA, firewall, over PPPoE | ✅ 2026-11-27 | ipv6.md |
| M8 | Store, SNTP, watchdog, panic → reboot, CLI, web UI | ✅ 2026-11-14 | config-and-storage.md |
| M9b | x86_64 port (PVH, ACPI, LAPIC, MSI-X) | ✅ 2026-11-09 | safety-and-portability.md |
| M10 | apu4 bare metal: igb, networks + zones, routed LAN ports | ✅ 2026-12-01 ² | config-v2.md |
| M11 | Multicore: a datapath core per direction, services core; control alone on core 0 with 4+ (step 4, QEMU 2026-12-06) | ✅ 2026-11-14 | smp.md |
| — | Mac integration (`mac-lab.sh`, `mac-internet.sh`) | ✅ | README.md |
| M12 | WireGuard server, CAKE inside the tunnel 🎂 | ✅ 2026-11-29 (QEMU + apu4) | wireguard.md |
| M13 | KVM / Proxmox VE guest | ✅ 2026-12-04 ⁴ | proxmox.md |
| M14 | Router-local stack: smoltcp for TCP only | ✅ 2026-12-02 ³ | local-stack.md |
| M15 | Own router-local TCP, smoltcp removed | ✅ 2026-12-02 ³ | own-tcp.md |
| M16 | Installer ISO / USB, AHCI | ✅ 2026-12-03 (apu4 on mSATA) | install.md |
| M17 | Ports from what is detected (cap 4) | ✅ 2026-11-28 (QEMU) | dynamic-ports.md |
| M18 | UEFI boot, position-independent kernel | ⏳ steps 1–6 in QEMU; real UEFI hardware open | uefi-and-pie.md |
| M19 | Disk health: SMART (ATA) now, NVMe health with M20 | ✅ ATA 2026-12-03 (QEMU + apu4); NVMe in QEMU 2026-12-04 | disk-health.md |
| M20 | NVMe storage: driver, store, installer target | ⏳ QEMU + Proxmox 2026-12-04; real disk open | disk-health.md |
| M21 | DNS blocklists from URLs (HTTPS), allow / deny, per network | ✅ 2026-12-12 (apu4, OISD big) ⁵ | dns-blocklists.md |
| M22 | Data partition: rest of the disk for blocklists, logs | ✅ 2026-12-12 (apu4, mSATA p3) ⁵ | data-partition.md |
| M23 | WireGuard uplink: the networks' internet through a peer (VPS) | ⏳ steps 1–6 2026-12-07 (QEMU, Proxmox); a real VPS open | wireguard-uplink.md |
| M24 | WireGuard site-to-site: a peer's subnets routed without NAT | ✅ 2026-12-07 (QEMU, Proxmox; endpoint by name too) | wireguard-site.md |
| M25 | Redirect improvement: iptables-style redirects to the router, IPv6 redirects | ✅ 2026-12-12 (DNS and NTP to the router, per service; IPv6) ⁶ | redirect-improvement.md |
| M27 | Raspberry Pi 4 / CM4 with an Intel PCIe NIC | ⏳ steps 1–4, 7, 8 done 2026-12-14 (on the CM4: GENET, RTC, RNG, watchdog, eMMC store, upgrades, temperature); PCIe host driver and an RTL8111H card in the slot 2026-12-19 (5, 6: 941 Mbit/s routed, both ways at once); i210 in the same slot, same speeds; LeatOS alone on the eMMC from `pi-image.sh`, stored upgrade; the IO board's fan; open: the board checks below | raspberry-pi.md |
| M28 | Full backup and restore: config with secrets + leases, to another board | ✅ 2026-12-15 (QEMU, x86_64 ⇄ aarch64); an apu4 backup seeded the CM4's image 2026-12-19; open: a restore from the web page on hardware | backup.md |
| M29 | Realtek PCIe NICs: RTL8111H, later RTL8125 | ✅ 2026-12-19 RTL8111H (real chip in a VM: 940 Mbit/s routed, 1 h full load, upgrades, latency; in the CM4's slot: 941 Mbit/s, CAKE 800 / 800); later: RTL8125 (needs a card) | realtek-nic.md |
| M30 | MSI-X on aarch64 (GICv2m, the CM4's PCIe controller), no INTx | ✅ 2026-12-19, 3 days of home use on the CM4 open | msi-x-arm.md |
| M31 | Traffic per device: conntrack bytes, page | ⏳ 2026-12-22 (QEMU, the CM4), history on the data partition; open: ping on a full line, recording on and off | traffic.md |
| M32 | UniFi switches and access points: discovery, adoption, VLANs and Wi-Fi from the web page, no controller | ✅ 2026-12-25 on real devices (USC-8, USW Lite 8 PoE, USW Flex, U6 Pro, UK Ultra by mesh; takeover from a UniFi controller without a reset); since then traffic, client and channel history, spanning tree, topology ⁷ | unifi-devices.md |
| M33 | Client of a WireGuard VPN server: the networks reach it from one address, nothing to change there | ✅ 2026-12-26 (QEMU, the CM4 against a real server) | wireguard-client.md |
| M26 | Web interface from sources: `web/` (modules, types, tests, Preact) built into one page | ✅ 2026-12-12 (apu4; `web/`, esbuild, `web-check.sh`; modules; TypeScript, tests; Preact; gzip; status `?since=`; `/api/events`); redesign ✅ 2026-12-13 (apu4; QEMU, browser) | web-ui.md |
| M9 | Hardening: fuzzing, conntrack, audit, soaks, autorate | ✅ 2027-01-01 ⁸ | security-audit.md |

¹ Closed with its core done (2026-11-09), the ingress stage (2026-11-19), the ACK filter and a
queue limit that follows the rate; A+ on the real line, IPv4 and IPv6. Tuning left: Later.
² Closed: every "done when" holds on the apu4 (routing between modem and LAN, A+ with CAKE at
the line rate, VLAN separation with a negative control, bounded rings, 72 h soak 2026-11-25),
and the per-packet cost is measured (`fwd_bench`: 2.7 µs, 2026-11-29). The software bridge
across LAN ports was optional ("if wanted"): Later.
³ Closed together by one 72 h soak on the apu4 (f097ac2 with WireGuard on, home traffic,
2026-11-29 19:31 → 12-02 19:30), also M9's "72 h soak of the current build": no reboot, 4310
samples (none missed), 64 M packets forwarded, no pool allocation failure or early drop, free pool
7168 → 7168, conntrack pass max 74 µs, CPU max 46 °C. The heap less the DNS cache (~940 B per
entry; 727 → 2911 entries, never full) moved +12 KiB (allowed +1348 KiB): no leak. The script
first said INVALID, as it waited for the cache to fill; it now subtracts the cache instead.
⁴ Closed: LeatOS routes in a Proxmox VM (smoke + lab under KVM, SeaBIOS and OVMF), bufferbloat
A+ on an emulated line and the real ISP (2026-12-03), clean shutdown and the guest agent's
addresses in Proxmox; steps 1–10 done, the cores' counters rechecked hourly (2026-12-04, step
2). `VIRTIO_F_EVENT_IDX` (needs an own virtqueue: virtio-drivers 0.13 cannot switch interrupts
off with it) and NIC drivers for passthrough (step 11): Later.
⁵ A soak of about 6 days on the apu4 with the blocklist refreshed hourly (2026-12-12): PASS
(no reboot, no leak, no pool failure); longest build step 678 µs, longest fetch step 23.5 ms
(the TLS handshake: 21 ms for a 304 answer without a body; on the services core). Then a
reboot kept the saved set and the log.
⁶ Closed with stage 0, which does what was needed. Steps 1–3 (DNAT to the router in `fwd`)
would replace its code in each service: Later.
⁷ Closed: every device at home runs on LeatOS without a controller. What was not tried on a real
device: Later.
⁸ Closed: fuzzing, conntrack, the audit and the soaks are done; autorate: Later. Fuzzing and code
reviews go on with every change (CLAUDE.md), not as a milestone.

## Open milestones

**M27 CM4** (docs/raspberry-pi.md), not yet seen on the board: 3 days of home use without a restart
(also M30's last open item; docs/msi-x-arm.md, "Open"), WireGuard from outside, the rollback of a
crashing trial with LeatOS alone on the eMMC, the fan's curve above 50 °C and its full speed after a
hang. CAKE on the real line is measured both ways: download 2026-12-21, upload 2026-12-23.

**M23 WireGuard uplink** (docs/wireguard-uplink.md §5): a home router against a real VPS. Before
all traffic goes that way: IPv6 of the uplink's networks and the router's DNS queries for them still
leave directly, so the kill switch covers IPv4 only. Decided 2026-12-21, not started: DNS through
the tunnel (`uplink_dns` or `dns.upstreams`) and IPv6 refused, a kill switch setting, DNS servers
per domain, IPv6 with a prefix routed by the VPS (no NAT).

**M20 NVMe** (docs/disk-health.md): driver, store, installer target and health done in QEMU and
Proxmox; a real disk is left. M19's open questions (poll interval, scheduled self-tests, alarms)
are in §6 there.

**M18 UEFI + PIE** (docs/uefi-and-pie.md): real UEFI hardware, x86_64 or aarch64. The first aarch64
board is the CM4 (M27), but the Pi's firmware starts the flat Image there, not `leatos-efi`.

### Known problems

- **Upload delay with many flows** 🎂: 16 parallel macOS uploads kept about 500 ms in the queue
  (apu4 2026-11-23, CM4 2026-12-22): macOS answers a loss by resending its whole send buffer into
  one flow's queue. Now CoDel's target follows the bulk flows and each flow is limited to its share of
  the queue: 121–147 ms on the CM4, 26 % resent instead of 34 %, 10 % more new data (2026-12-23,
  docs/bufferbloat-cake.md, "Many uploads"). Left: the resends that remain.
- **Stored upgrade under KVM with an SD store**: `persist-test.sh` with `LEATOS_ARCH=x86_64
  QEMU_STORE_BUS=sd` gets no HTTP reply to the upload in 180 s on the Proxmox host (2026-12-09);
  it passes under TCG. Not investigated.

### Done outside a milestone

- Costs measured on the apu4 2026-12-04 (in RAM, release, core 3 at 1 GHz):
  `ct_bench=1` with 16384 connections in one shard: fill 12.0 µs a connection,
  a pass with none expired 688 µs, 32 removals (a shard's share) 100 µs, 256 (a pass) 753 µs, the
  other 16095 42 ms; when full, refuse 1.6 µs, early drop 11.4 µs (about 14× HVF). `auth_bench=1`:
  one PBKDF2 check (20000 iterations) 79 ms (docs/security-audit.md §5 item 6).
- Storing a kernel no longer stops DNS, DHCP and the web interface (about 260 ms on the CM4): the
  CRC uses tables, the services run between the slots. On the CM4 2026-12-21, a DNS query every
  5 ms during a stored upgrade: worst answer 12.7 ms, none lost before the reboot.
- Several upstream DNS servers: failover, the faster one preferred (2026-12-20,
  docs/dns-upstreams.md).
- A router with one NIC, for a VPS (2026-12-15, QEMU; docs/wireguard.md §12); its DHCP lease may
  name the MTU, which the tunnel follows, or be a `/32` (2026-12-21, QEMU).

## Later (not scheduled)

From closed milestones and the feature lists (docs/soho-features.md, the design docs):

- **CAKE** (from M6): DiffServ tins, a rate-aware CoDel target, repeated-run measurements, a
  second lab host; autorate for variable-rate links (M9).
- **LAN** (from M10): a software bridge across the LAN ports with per-port VLAN membership; i211
  VLAN tag offload.
- **PPPoE** (from M5): long-run stability with forced daily disconnects (not yet recorded on the
  real line; in the lab both a PADT and a silent loss reconnect, `LAB_PPPOE_KICK=silent`).
- **WireGuard uplink** (from M23): the kill switch setting and the steps after it
  (docs/wireguard-uplink.md §5).
- **Redirects** (from M25, docs/redirect-improvement.md §8): steps 1–3, DNAT to the router in `fwd`
  instead of stage 0's code in each service; redirects to a host over IPv6.
- **UniFi** (from M32, docs/unifi-devices.md), not yet tried on real devices: a port or PoE off for
  good and an adoption from factory state on the PoE switches, an access point from factory state,
  80 MHz and medium or high power, a restart of an access point, a weak client that connects again
  by itself, a client kept off an access point, another channel at night, spanning tree switched
  off.
- **DNS**: DoH, DNSSEC validation (blocklists: M21).
- **DHCP**: conflict probe, relay; stateful DHCPv6; WAN client options 60/61
  and MAC cloning.
- **WireGuard** (from M12): an IPv6 outer header (DNS over TCP and IPv6, AAAA names for peers
  done 2026-12-04; site-to-site is M24).
- **Security** (docs/security-audit.md): signed kernel upgrades (deferred).
- **Proxmox** (from M13, docs/proxmox.md): i350 / igc drivers for passthrough (step 11);
  `VIRTIO_F_EVENT_IDX` with an own virtqueue, measured as CPU per Mbit/s under KVM (step 10);
  the counter recheck's verdict over days on the Proxmox host (§5).
- **Ports**: raising the cap of 4 (docs/dynamic-ports.md §5).
- **Screen console on the apu4**: its log lines for no framebuffer / no i8042 not read yet.

## Main risks

1. **Hidden queues:** any buffer outside the qdisc (driver rings, RX backlog) silently defeats
   CAKE. Review every new queue against `docs/bufferbloat-cake.md` §3.1.
2. **Timer latency:** a long task poll delays the shaper. Keep polls short and give the datapath
   priority.
3. **No isolation:** one panic stops routing. Mitigated by the watchdog, reboot on panic and
   upgrade rollback; keep `unsafe` confined to drivers and arch code.
4. **Security:** a new network stack facing the internet. Fuzzing is mandatory (38 targets);
   kernel upgrades are not signed yet.
5. **New hardware:** each NIC family (i350, igc), aarch64 board or hypervisor needs its own
   driver work and measurements; under KVM, TSCs may not agree across cores (proxmox.md step 2).
