# Boot arguments

Kernel runtime options come from the kernel command line: DTB `/chosen/bootargs` on aarch64 (the
Multiboot2 one under `leatos-efi` or after kexec), the PVH / Multiboot2 command line on x86_64,
QEMU `-append` via `QEMU_APPEND`. Those with a config field are applied by
`crates/config/src/bootargs.rs` (`apply`), the others read in `kernel/src/config.rs` (`arg`,
`arg_u64`, `arg_of`), always as `key=value` (`lan=` does not match `lan_x=`).

- **Precedence:** compiled-in defaults ← stored `config.toml` ← boot arguments
  (docs/config-and-storage.md). An argument with a config field overrides it and is listed by
  `config::overrides()` (shown on the web form); `GET /api/config/effective` shows the config with
  them applied, for moving them into the store. The others are boot-argument only: platform knobs,
  tests and the lab's negative controls.
- **Secrets:** `mgmt_pass=` and `pppoe_pass=` are masked in logs (`config::Redacted`).
- **Scripts:** `scripts/qemu-run.sh` adds `log=console` unless `QEMU_APPEND` sets `log=`;
  `scripts/lab-test.sh` passes extra ones via `LAB_ROUTER_ARGS` (docs/lab-tests.md).
- **Completeness:** `scripts/doc-check.sh` (CI) fails when an argument the kernel parses has no row
  here. Each row starts with `` | `name= ``.

## WAN

| Argument | Config field | Meaning |
|---|---|---|
| `wan_mode=pppoe\|dhcp\|static` | `wan.mode` | how the WAN gets its address |
| `wan_vlan=N` | `wan.vlan` | 802.1Q tag on the WAN, `0` = untagged |
| `wan_pcp=0..7` | `wan.vlan_pcp` | priority bits of that tag |
| `wan_ip=a.b.c.d/len` | `wan.static.ipv4` | static WAN address; without a stored `[wan.static]` both `wan_ip=` and `wan_gw=` are needed |
| `wan_gw=a.b.c.d` | `wan.static.gateway` | static WAN gateway |
| `wan_dns=a,b` | `wan.static.dns` | static WAN DNS servers |
| `wan_mtu=N` | – | Ethernet WAN MTU, both families; wins over the DHCP lease's (option 26, taken from 1280 to 1500) |
| `pppoe_user=` | `wan.pppoe.username` | optional: empty = no authentication |
| `pppoe_pass=` | `wan.pppoe.password` | masked like `mgmt_pass=` |
| `pppoe_service=` | `wan.pppoe.service` | service name in discovery |
| `pppoe_ac=` | `wan.pppoe.ac_name` | access concentrator to pick |
| `pppoe_echo=N` | `wan.pppoe.lcp_echo_interval` | LCP echo every N s (0–3600), a session is down after `lcp_echo_failure` (5) unanswered; `0` = no keepalive: a session the ISP lost silently is never noticed (the negative control of `LAB_PPPOE_KICK=silent`) |
| `pppoe_mtu=N` | `wan.pppoe.mtu` | 1280–1500; above 1492 = RFC 4638: PPP-Max-Payload in discovery, MRU 1500 only if the AC echoes it, a full-size LCP echo must pass, else back to 1492 |

## LAN

| Argument | Config field | Meaning |
|---|---|---|
| `lan=a.b.c.d/len` | `network.*.ipv4` | the first network's subnet; pool .100–.199 |

## Shaping and queues (docs/bufferbloat-cake.md)

| Argument | Config field | Meaning |
|---|---|---|
| `shape_up=N` | `shaping.up_kbit` | upload rate in kbit/s (WAN egress) |
| `shape_down=N` | `shaping.down_kbit` | download rate in kbit/s (the WAN ingress stage) |
| `shape_overhead=N` | `shaping.overhead` | bytes added per packet, default 0 |
| `shape_ingress=0` | – | download shaped on LAN egress instead of the ingress stage (the pre-M10 design), which also caps traffic between networks: the lab's negative control for its LAN-to-guest check |
| `cake_flow_target=0` | – | CAKE's fixed 5 ms CoDel target on the upload, instead of at least two full packets per bulk flow at the shaped rate: the negative control for many parallel uploads |
| `cake_flow_limit=0` | – | CAKE without the limit per flow on the upload (each flow's share of the queue limit): a sender's burst waits behind itself for up to the number of flows × `queue_ms`; the negative control |
| `ingress_failsafe=0` | – | the ingress shaper without its failsafe and charge cap (before 2026-12-05: delivery collapses when traffic that ignores drops arrives faster than the rate): the lab's negative control for `LAB_FLOOD=1` |
| `ecn_up=0\|1` | `shaping.ecn_up` | ECN marking on upload, default 0 = drop |
| `ecn_down=0\|1` | `shaping.ecn_down` | ECN marking on download, default 1 = mark |
| `ecn=0\|1` | `shaping.ecn_up`, `shaping.ecn_down` | sets both; `ecn_up=` / `ecn_down=` win |
| `qdisc=cake\|fq_codel\|codel` | `shaping.qdisc` | `cake` default; `codel` = a single queue |
| `isolation=triple-isolate\|dual-srchost\|dual-dsthost\|flows` | `shaping.isolation` | CAKE host isolation, `triple-isolate` default |
| `queue_ms=N` | `shaping.queue_ms` | a shaped queue's byte limit as time at its rate, default 100; `0` = the fixed 384 × 1514 B (`config::Qos::queue_limit`) |
| `ack_filter=0\|1` | `shaping.ack_filter` | CAKE's ACK filter on WAN egress, default off (`crates/qdisc/src/ack_filter.rs`) |
| `queue_pkts=N` | – | every queue's packet limit, default `config::QUEUE_PACKETS` = 2048, byte ceiling N × 1514; `384` is the swarm check's negative control |
| `igb_itr_us=N` | `port.*.rx_moderation_us` | igb RX interrupt moderation (`EITR0`) on every port the machine has (no `[port.*]` entry for a missing one): at most one RX interrupt per N µs under load, immediate after a quiet interval; default 0 = none (apu4 measurement and decision: docs/igb-interrupt-moderation.md); max 8191; TX completions only by the config (`port.*.tx_moderation_us`); the config sets it per port, live |

## DNS and time

| Argument | Config field | Meaning |
|---|---|---|
| `dns=ip#name,…` | `dns.upstreams` | upstream servers; `dns=` = the WAN lease's |
| `dns_tls=0\|1` | `dns.tls` | strict DNS over TLS: fails closed, unnamed servers dropped |
| `dns_prefetch=0\|1` | `dns.prefetch` | default on: cache hits in the last tenth of the TTL renew the entry |
| `dns_stale=SECS` | `dns.stale_secs` | serve-stale (RFC 8767), default 86400, `0` = off |
| `dns_order=strict\|adaptive` | `dns.strict_order` | strict: always the first upstream that works (docs/dns-upstreams.md); `fixed`: always the first, failures forgotten: the lab's negative control |
| `dns_measure=0` | – | the upstreams' speed is not compared: the lab's negative control |
| `dns_tcp=0` | – | no DNS over TCP from clients: the lab's negative control |
| `dns_tcp_evict=0` | – | no DNS-over-TCP connection cut to keep a slot listening: the lab's negative control |
| `dns_up_tcp=0` | – | a truncated upstream answer is not asked again over TCP: the lab's negative control |
| `dns_aaaa=0` | – | no AAAA names for DHCP clients from neighbor discovery: the lab's negative control |
| `client6_probe=N` | – | every N s (default 300) the router solicits each lease's EUI-64 address and the clients' known IPv6 addresses not seen since the last round (`net::services`); `0` = never: the lab's negative control (the lab uses 2) |
| `client6_dad=0` | – | the targets of DAD probes not noted as the clients' addresses: the lab's negative control |
| `dns_port_random=0` | – | one upstream DNS port per boot: the lab's negative control for its port check |
| `dns_fail_cache=0` | – | resolution failures not cached (RFC 9520): every query for a failing name is asked again; the lab's negative control |
| `dns_special=0` | – | special-use names (`localhost`, `onion`, private reverse names, …, `proto_dns::special`) forwarded like any name: the lab's negative control |
| `nat_keep_ports=0` | – | NAT keeps a LAN source port only 1 time in 16 (shard by keyed hash, as before 2026-12-01): the lab's negative control |
| `ntp=a,b` | `time.ntp_servers` | SNTP servers; `ntp=` = off |
| `ntp_serve=0\|1` | `time.serve` | NTP server for the networks (UDP 123, DHCP option 42); default 1 |

## IPv6 (docs/ipv6.md)

| Argument | Config field | Meaning |
|---|---|---|
| `ipv6=0\|1` | `ipv6.enabled` | IPv6 (default 1): link-local + ULA and global /64 per network, RAs, DNS, web, forwarding |
| `wan6_ip=addr/len` | – | development IPv6 WAN (step 2b; DHCPv6-PD replaces it): the WAN's address |
| `wan6_gw=addr` | – | development IPv6 WAN: its gateway |
| `lan6_prefix=prefix` | – | development IPv6 WAN: network `i` gets `<prefix>:<i>::/64` |
| `icmp6_ext=0` | – | Forwarded ICMPv6 errors quoting extension headers (a Packet Too Big about a fragment) dropped, as before the fix: the lab's negative control |
| `ip_ids=0` | – | The router's own IPv4 datagrams without DF (UDP, TCP, echo replies, the WireGuard outer header) keep identification 0 instead of a unique keyed one (RFC 6864): the lab's negative control |
| `lan_antispoof=0` | – | Forwarded packets from a network with a source not its own (IPv4: outside its subnet and routes, IPv6: its /64s) not dropped: the lab's negative control |
| `v6_unreachable=0` | – | the delegated prefix's unused /64s go out the default route instead of ICMPv6 no-route (RFC 7084 WPD-5): the lab's negative control |
| `pd_keep=0` | – | don't ask for the last delegated prefix again after a restart: the lab's negative control |

## Firewall, forwarding, neighbors

| Argument | Config field | Meaning |
|---|---|---|
| `conn_per_host=N` | – | connections one initiating host may hold, default a quarter of the 16384-entry table, `0` = no limit |
| `fw_client_ports=0` | – | UDP to the whole router client range from anyone (the old behaviour): the lab's negative control for its client-port check |
| `udp_unbound_drop=0` | – | UDP to a router port nobody bound gets an ICMP port unreachable (`net::local::other`) instead of being dropped silently: the lab's negative control for its unbound-UDP checks |
| `tcp_rst=0` | – | TCP to a router port nobody listens on is dropped silently instead of answered with a RST (`proto_tcp`): the lab's negative control for its closed-port check |
| `fw_martians=0` | – | Martians not dropped: forwarded IPv4 with 0/8, 127/8, 169.254/16, 240/4 at either end, multicast sources, unicast in a broadcast frame; IPv6 ULAs crossing the WAN, `::` and IPv4-mapped addresses: the lab's negative control |
| `fw_recheck=0` | – | a new firewall policy leaves tracked connections alone: the lab's negative control |
| `fw_frag=0` | – | IP fragments dropped instead of forwarded: the lab's negative control |
| `fw_split=0` | – | non-DF packets above the egress MTU dropped as `too-big` instead of split: the lab's negative control |
| `wan_antispoof=0` | – | WAN packets from our own networks' or loopback sources not dropped as `spoofed`: the lab's negative control |
| `nd_unicast=0` | – | the datapath ignores unicast NS for the router's addresses (as smoltcp did): the lab's negative control |
| `na_router=0` | – | the datapath's NAs without the Router flag: the lab's negative control |
| `neigh_secs=N` | – | the forwarder's neighbor lifetime, default 300 (tests) |
| `neigh_probe=0` | – | entries in use dropped at the end of their lifetime instead of probed: the lab's negative control |
| `groups=0` | – | no IGMP / MLD reports for the router's groups (`net::groups`: mDNS, solicited-node, all-routers): the lab's negative control for the mDNS join checks (`LAB_MDNS=1`) |
| `neigh_pending=0` | – | the neighbor table holds no packet while it resolves a neighbor (default `fwd::neigh::MAX_PENDING` = 3): the first packet to an unknown neighbor is dropped; the lab's negative control for first contact (`LAB_NEIGH=1`) |

## Management and configuration

| Argument | Config field | Meaning |
|---|---|---|
| `mgmt_pass=` | – | the web interface password (enables upgrade, reboot, config save); masked in logs; else `mgmt.password_hash` |
| `mgmt=wan` | – | web interface on the WAN too: development only |
| `mgmt_evict=0` | – | no idle connection cut to keep a web interface slot free: the lab's negative control |
| `events_stall=0` | – | an event stream (`GET /api/events`) whose reader stopped is kept, not cut after 15 s: the lab's negative control |
| `mgmt_csp=0` | – | no `Content-Security-Policy`, `X-Frame-Options` and the other security headers on the web interface: the lab's negative control |
| `mgmt_origin=0` | – | no `Host` / `Origin` check on the web interface: the lab's negative control for its DNS-rebinding and CSRF refusals |
| `config=defaults` | – | ignore the stored config (recovery) |
| `trial_secs=N` | – | confirm window of a trial config or kernel, default 120 (tests) |
| `image=golden` | – | ignore stored kernels (recovery); `image=` is otherwise set by the loader / an in-RAM upgrade (docs/upgrades.md) |
| `image_trial=0\|1` | – | set by the loader next to `image=<slot>:<seq>`: that kernel is confirmed / a trial, for one that cannot read its record (docs/upgrades.md §4) |

## Loader (`leatos-efi`, docs/uefi-and-pie.md §3)

Read by the UEFI loader from the same command line (`\boot\cmdline`); the kernel ignores them.

| Argument | Config field | Meaning |
|---|---|---|
| `efi_base=0x<hex>\|random` | – | where `leatos-efi` loads the kernel: this address, or a random 2 MiB step in the lower half of the largest free region (never the link address; `LEATOS_BOOT=uefi` smoke test). Default: the start of the largest free region below 4 GiB, or the link address when it lies in it |

## System

| Argument | Config field | Meaning |
|---|---|---|
| `cores=N` | – | use at most N cores (docs/smp.md) |
| `ctl_core=0` | – | keep the datapath's control task `dp_ctl` beside `dp_down` on core 0 even with a core to spare (the layout before docs/smp.md step 4; A/B tests, the lab's placement control) |
| `task_reuse=0` | – | lab control: every spawned task gets a new slot in the executor's task list (it then grows by three an hour); the smoke `boot` case's `task slots` check must fail |
| `service_share=N` | 10 | percent of a core its service tasks (DNS, DHCP, web page, console) get while more packets arrive than the core can forward (`executor::run`, docs/smp.md), at most 50; 0 = none (control for the smoke boot case) |
| `counter_check_s=N` | 3600 (0 on aarch64 hardware: one counter for all cores) | how often core 0 rechecks the other cores' counters against its own at run time (`smp::spawn_recheck`, the boot check's ping-pong; logged when the verdict changes; docs/smp.md); 0 = only at boot |
| `counter_skew_ns=N` | – | lab control: every secondary core answers the boot-time counter check N ns ahead, so `counter sync` reports `cores DIFFER` (docs/smp.md; never in a router) |
| `idle_spin_us=N` | – | hybrid idle spin window, default 4000 on virtual machines, 0 under KVM and on hardware (`timer::set_spin_window`) |
| `watchdog=0` | – | no watchdog (gdb) |
| `watchdog_secs=N` | – | hardware watchdog timeout, default 30 (cut to the timer's limit: the Pi's PM block counts 15 s) |
| `hw_watchdog=0` | – | the hardware watchdog stays off (stopped if a previous kernel left it running); the cross-core check runs. `qemu-run.sh` sets it for QEMU raspi4b before 11.2, whose PM block resets at once when armed |
| `fatal_test=boot\|twice` | – | test option: a panic during the boot; `twice`: and another while it is reported (`scripts/boot-test.sh`; never in a router) |
| `watchdog_stagger_ms=N` | – | test option: each core's watchdog check starts N ms after the one before, as after days of drift (`scripts/boot-test.sh`) |
| `panic=halt` | – | halt instead of rebooting on panics and exceptions |
| `kexec_base=0x<hex>\|random` | – | where in-RAM and persistent upgrades (`kexec`) load the next kernel, if it is position independent (docs/uefi-and-pie.md §2.4): this physical address (refused unless it keeps the image's alignment, lies between 1 MiB and the staging area, below 4 GiB, in available RAM), or a random free place 2 MiB steps above the link address (the upgrade test's proof that the kernel runs anywhere). Default: where the running kernel runs (else the link address, else the lowest free step) |
| `fault_wx=relro` | – | `fault-wx` builds only: write to the relocated constants (vtables, pointers patched by boot.S, docs/uefi-and-pie.md) instead of `.text`; must fault (smoke case `fault-relro`) |
| `qga=0` | – | no QEMU guest agent (Proxmox `agent: 1`: a virtio-serial port `org.qemu.guest_agent.0`; `agent: 1,type=isa`: COM2; otherwise run on virtual machines with either; the negative control of the smoke `qga` and `qga-virtio` cases) |
| `cpu_clock=N` | `system.cpu_mhz` | Raspberry Pi: the cores' clock in MHz, kept within the board's range (CM4: 600-1500); without it and the setting: the full rate. `0`: never set it, leave it to the firmware (1500 MHz for the first minute, then 600), whatever the config says (docs/raspberry-pi.md step 6) |
| `connection_quality=0\|1` | `connection_quality.enabled` | Connection quality: pings once a second and a list of connection problems (docs/connection-quality.md); default off |
| `connection_target=a.b.c.d` | `connection_quality.target` | The internet address it pings; default 1.1.1.1 |
| `connection_target6=ADDR` | `connection_quality.target6` | The same over IPv6, while the WAN has a global address; default 2606:4700:4700::1111 |
| `traffic=0\|1` | `traffic.enabled` | Traffic per device (docs/traffic.md); default off |
| `fan=0` | – | CM4 IO board: the fan controller (EMC2301) is left alone; its own watchdog then runs the fan at full speed (docs/raspberry-pi.md, "The fan"; the negative control of the smoke `raspi` case's fan check) |
| `igb_tx_stall=N` | – | test option: every igb port stops sending after N frames, until the driver notices and restarts it (`scripts/nic-test.sh`) |
| `igb_reset_fails=N` | – | test option: the first N resets that should restart an igb port do not finish (`NIC_TEST_RESETS`, `scripts/nic-test.sh`) |
| `igb_tx_watch=0` | – | an igb port that stopped sending is not restarted (that test's negative control) |
| `disk_fault=NAME` | – | test option: the store disk misbehaves once, as QEMU's disks do not. AHCI, at the first write: `busy` (until its link is reset), `hang` (that, within the command), `late` (a read given up before writes the buffer); `flush` (the first flush ends with a device fault). NVMe: `slow` (never reports itself disabled). virtio-scsi: `short_read`, `short_write` (the first one ends well, but for half the bytes) (`scripts/disk-error-test.sh`) |
| `dma_uncached=1` | – | aarch64 test option: descriptor rings in uncached memory and cache maintenance around every packet, as the CM4's PCIe slot needs (docs/raspberry-pi.md step 5). QEMU with TCG only: under HVF the host's own caches get in the way |
| `pci_ports=0` | – | x86_64 without ECAM (no ACPI MCFG: QEMU `pc` / i440fx, Proxmox's default machine): no PCI at all instead of the legacy config ports 0xCF8/0xCFC (the negative control of `QEMU_MACHINE=pc`) |
| `power_button=0` | – | the ACPI power button is left alone: not armed, never polled (otherwise a press, e.g. Proxmox's "Shutdown", shuts down cleanly: leases saved, PPPoE PADT, ACPI S5; x86_64 only; the negative control of the smoke `power-button` case and `pppoe-test.sh` step 5) |
| `kbd=0` | – | no PS/2 keyboard (`arch::kbd`): the i8042 is left alone, the console reads the UART only (the negative control of `cli-test.sh`'s keyboard check) |
| `screen=0` | – | no console on the screen (`drivers::screen`: otherwise drawn whenever a PCI display controller exists, e.g. Proxmox `vga: std`: the loader's framebuffer, or VGA text mode) |
| `log=console` | – | log messages stay on the serial console after boot, besides the RAM log |
| `pstore=0` | – | no persistent log (CLI `log prev`, `GET /api/log/prev`: the previous boot's log, kept in 128 KiB at RAM start + 64 MiB across reboots, crashes, watchdog resets and upgrades); that RAM stays heap. The negative control of the smoke `panic` / `wdt-*`, `upgrade-test.sh`, `persist-test.sh` and `cli-test.sh` previous-boot checks |
| `bootlog=0` | – | keep no boot log (CLI `log boot`, `GET /api/log/boot`: what boot printed, kept from the first line; the negative control of `cli-test.sh`'s boot log checks) |
| `store_id=<16 hex digits>` | – | use only the store with this ID (store header, `leatstore id`); none if no disk has it. `scripts/build-image.sh` passes its store's: a machine with two leatos disks uses the one it booted from (docs/install.md §3.5). Without it: the first store found, with a warning when there are several |
| `install=1` | – | run the installer instead of the router (docs/install.md): write the boot module (install image) to a disk after a confirmation, keeping its config; set by the ISO's Limine entry |
| `install_target=<PCI address>` | – | with `install=1`: write this disk without asking (e.g. `00:04.0`, as the installer lists it) |
| `install_keep=0` | – | with `install=1`: do not carry the target's stored config over; also the way on when the installer stops because it cannot read or understand it |
| `install_data=0` | – | with `install=1`: make no data partition in the rest of the disk (docs/data-partition.md §5.1) |
| `enlarge_stop=N` | – | `storage enlarge` stops after step N (the power cut of `scripts/enlarge-test.sh`, docs/upgrades.md §8) |
| `module_carve=0` | – | lab only: the heap does not leave the boot module (install image) out, so it overwrites it and the image's hash fails (docs/install.md §3.2: the negative control) |
| `smart_sig=0` | – | lab only: SMART commands go out without their 4Fh/C2h signature, so a disk (QEMU's) aborts them: no health verdict, self-tests refused (the negative control of store-test's disk health check, docs/disk-health.md) |
| `disk_poll_s=<N>` | 1800 | seconds between health reads of the store disk (docs/disk-health.md); the lab sets a few seconds, so a changed health log shows at once (store-test's NVMe critical-warning check) |
| `disk_shutdown=0` | – | lab only: no cache flush or STANDBY IMMEDIATE on the store disk before a reboot, power-off or kexec (the negative control of the smoke `power-disk` case, docs/disk-health.md §6.1) |
| `unifi_night=A-B` | `3-5` | the hours of the night, local time, in which the router may change the channel of a UniFi access point (docs/unifi-devices.md §28); for the lab: `0-24` always, `0-0` never |
| `unifi_firmware=<URL>` | Ubiquiti's | lab only: the server whose list says what the newest firmware of UniFi devices is (docs/unifi-devices.md §34) |
| `kexec_quiesce=0` | – | lab only: before a kexec (in-RAM upgrade, the loader entering a stored kernel) the store disk keeps its DMA and PCI bus mastering stays on (docs/upgrades.md §6); the negative control of the `upgrade-test.sh` / `persist-test.sh` "no bus master at entry" checks |
| `restore_hold=0` | – | lab only: after `POST /api/restore` the running router's leases are still saved on the way down, over the restored ones (the negative control in `backup-test.sh`, docs/backup.md §3) |
| `heap=list` | – | the old first-fit linked-list allocator: the heap bench's control, fallback |
| `fwd_bench=N` | – | time the per-packet forwarding path at boot on the last core, no NICs: 256 NATed TCP flows through the forwarder, the VLAN tag and each queue kind (sparse and bulk, in context and alone), N rounds (1–50), best / median ns per packet (`selftest::forward_bench`); for build-flag, offload and queue A/B tests |
| `wg_bench=N` | – | time WireGuard's crypto at boot on the last core, no NICs: seal / open of 1420 B and 64 B transport packets (ns per packet, Mbit/s), the handshake's initiate / respond / complete (µs), N rounds (1–50), best / median (`selftest::wg_bench`); the go/no-go measurement of docs/wireguard.md §8 |
| `wg_flows=0` | – | every packet into the WireGuard tunnel gets its peer's one flow and host hash (CAKE sees one flow per peer, as Linux's qdisc sees the encrypted packets): the lab's negative control of the CAKE-through-the-tunnel check |
| `ct_bench=1` | – | time conntrack operations on a full synthetic table at boot on the last core (`selftest::conntrack_bench`) |
| `rtc_lab_phase=N` | – | lab only (1–999): the first RTC write puts its tick N ms into the second, later ones leave out the divider reset so QEMU keeps that phase, as the apu4's FCH keeps its own even with one (`wallclock::RtcSync`, docs/watchdog-and-time.md) |
| `smp_lab_hang=1` | – | lab only: core 1 hangs while it starts; after an in-RAM upgrade the next kernel says whether it still runs (`scripts/boot-test.sh`) |
| `rtc_lab_fail=FROM:COUNT` | – | lab only: COUNT reads of the RTC fail, from the FROM-th since boot (the first is 1), as a broken clock's do (`scripts/ntp-test.sh`) |
| `rtc_fixed_phase=0` | – | lab only: never conclude that a write cannot move the RTC's phase: such a clock is rewritten until the cap of 3 missed writes (the negative control of lab-test's RTC check) |
| `auth_bench=1` | – | time one PBKDF2 password check (`auth::ITERATIONS`) at boot on the last core, five runs (`selftest::auth_bench`): what a login with a new or wrong password costs |
| `heap_bench=N` | – | time alloc/free and a conntrack fill + expiry pass on the fresh heap, then with N 64-byte holes in front of the free space (`selftest::heap_bench`); `heap_bench=1` and `heap=list` are its controls |
