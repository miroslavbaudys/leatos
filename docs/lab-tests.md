# Tests

Which test covers what, how to run it, and its negative controls. Every check needs a negative
control (a setting under which it must fail), and a measurement without proof that the load
happened is INVALID. The per-variable reference of the lab is the header of `scripts/lab-test.sh`;
`scripts/doc-check.sh` (CI) fails when a `LAB_*` variable the lab scripts read is missing there,
or when a test script or fuzz target is missing from the table of tests per change:
[tests-by-change.md](../.claude/skills/verify-change/tests-by-change.md), which says what to run
after which change.

Variables that work with any QEMU-based script:

- `QEMU_ACCEL=tcg`: run without hardware acceleration.
- `QEMU_SMP=4`: four cores. The smoke boot case then requires all cores online, the SMP self-test
  and the cores' counters in agreement (`counter sync : all cores agree`; negative controls:
  `QEMU_APPEND=cores=1`, `QEMU_APPEND=counter_skew_ns=1000000`), a core 0 busy for 200 ms not
  holding another core in the counter recheck (`counter recheck`), and a busy services core not
  counted as a forwarding one (`forwarding load`). With any number of cores: services get a share
  of a core whose datapath never waits (`service share`; negative control
  `QEMU_APPEND=service_share=0`). All three fail on the code before 2026-12-28.
- `QEMU_NIC=igb`: router NICs are QEMU's 82576 instead of virtio-net.
- `QEMU_GIC=2|3` (aarch64): QEMU `virt` with a GICv2, as the Raspberry Pi 4 / CM4's GIC-400
  (default with `QEMU_ACCEL=tcg`; HVF emulates none), or a GICv3 (default with HVF); the boot line
  `irqchip : GICv2 up` shows which. TCG's GICv3 has no MSI receiver LeatOS can use, so its NICs
  are polled: the negative control of the smoke `boot` case's `(MSI-X)` check
  (docs/msi-x-arm.md).
- `QEMU_MACHINE=raspi4b` (aarch64 `-kernel` boots; scripts/qemu-run.sh): QEMU's Raspberry Pi 4B
  with the CM4's device tree (pinned, `scripts/lab/fetch-pi-dtb.sh`), TCG, no PCIe or Ethernet.
  Smoke case `raspi` (docs/raspberry-pi.md): translated console, GICv2, 4 cores through the
  spin table, the firmware's spin table outside the heap, the PM watchdog's power-off ending
  QEMU and its reset after a panic; controls `QEMU_APPEND=cores=1` and `QEMU_APPEND=panic=halt`
  fail it. The IO board's RTC: its bus from the DTB, none at 0x51 without a device; an
  `at24c-eeprom` at 0x51 holding the PCF85063A's registers is read and becomes `wallclock`'s
  hint, and with the OS flag set the time is refused; `SMOKE_RTC_BUS=1` (the EEPROM on another
  controller's bus) fails the read. The fan controller the same way, at 0x2f: its speed is read,
  full speed set (QEMU has no temperature) and its watchdog started, all checked in the EEPROM's
  file; a chip with another product ID is not written to; controls `SMOKE_FAN_BUS=1` and
  `QEMU_APPEND=fan=0`. The eMMC: `emmc2` from the DTB, `NoCard` without one; QEMU's
  `emmc` with a store on `emmc2`'s bus is read and its store found; control
  `SMOKE_EMMC_BUS=/bcm2835-sdhost/sd-bus` (on another controller) fails it. The firmware's
  mailbox answers with QEMU's revision (346337). Every core's clock (`clock self-test`) is the
  1000 MHz of QEMU's cycle counter. Upgrades: this kernel as a trial in the
  eMMC's store is entered by the boot partition's kernel on one core and starts the others;
  booted again, the unconfirmed trial is rolled back; control `QEMU_APPEND=image=golden`
  fails both. The PM watchdog: armed
  at 15 s on QEMU ≥ 11.2 (and a hung single core reset by it), else the boot line must show
  `hw_watchdog=0` (the hang test SKIPs).
- `LEATOS_ARCH=x86_64`: the x86_64 kernel (TCG; the client and ISP VMs stay aarch64).
- `QEMU_STORE=img`: attach a store image as virtio-blk, as an SD card with `QEMU_STORE_BUS=sd`,
  as an eMMC with `QEMU_STORE_BUS=emmc` (QEMU's `emmc` behind the same `sdhci-pci`),
  as a SATA disk with `QEMU_STORE_BUS=ahci`, on virtio-scsi with `QEMU_STORE_BUS=scsi`
  (`QEMU_SCSI_LUN=N`: at LUN N), or as an NVMe SSD with `QEMU_STORE_BUS=nvme` (`QEMU_EXTRA=
  "-global nvme.mdts=1"`: 8 KiB transfers, so requests are split) (written in place).
- `QEMU_DISK=img scripts/qemu-run.sh`: boot any disk image.
- `QEMU_PROXMOX=1` (x86_64): the device layout of a Proxmox VE q35 VM (bridges, fixed addresses,
  `ide2` CD, `virtio0` / `sata0`, bootindex; docs/proxmox.md §1.1). For install- and lab-test.
- `QEMU_APPEND`: boot arguments (docs/boot-arguments.md).

## Many tests at once: `scripts/test-matrix.sh`

`scripts/test-matrix.sh [-j N] [-o DIR] [-t SECS] [-n] CASES` runs a list of cases, one per line
(`NAME [solo] [fails=REGEX] [VAR=value ...] SCRIPT [ARGS ...]`), N at once (default 4). Lists
live in `scripts/matrix/` (`kexec.txt`: every path into a new kernel, every disk bus, controls).

- Lanes: each has its own cargo output (`CARGO_TARGET_DIR=target/lane-<n>`, which every test
  script and `build-image.sh` honour), so one lane's build never replaces the kernel another is
  about to boot, and its own ports (20000 + 100 × lane: `LAB_*_PORT`, `*_TEST_PORT`).
- `solo` cases run alone after the rest: lab-test's shaping and latency phases, `LAB_SWARM`,
  `LAB_FLOOD` and bufferbloat measure time and are wrong under CPU contention.
- A case is OK only with exit 0 and its script's `… TEST …: PASS` line. A negative control
  (`fails=REGEX`) is OK only with a FAIL verdict whose every failed check matches REGEX: it
  failed for the reason it controls. `-t` (default 3600 s) kills a case and all it started.
- Shared downloads and initrds in `lab/cache` are renamed into place whole
  (`fetch-alpine.sh`, `build-initrd.sh`; the ISP's with Kea is a file of its own), and
  fetched once before the lanes start.
- Output: `DIR` (default `target/matrix/<date-time>`), a log per case and `summary.txt`.

## Smoke test: `scripts/smoke-test.sh`

- Cases: boot (DHCP + ping), fault-wx, fault-relro (the relocated constants are read-only,
  docs/uefi-and-pie.md), fault-stack, panic (reboots), wdt-task (cross-core watchdog, 2+ cores),
  wdt-hw (i6300esb with `cores=1`), image (aarch64: the arm64 Image at `text_offset`
  0x2000000 through QEMU's Linux loader boots away from its link address; control
  `SMOKE_IMAGE_OFFSET=0`), rng (`QEMU_RNG=1`: virtio-rng found, its first fill checked, and the
  entropy self-test sees fills arrive at use time with no use waiting, also under Proxmox's
  1 KiB/s limit with `QEMU_PROXMOX=1`; x86_64 also RDSEED or RDRAND; controls `SMOKE_RNG=0`,
  x86_64 `QEMU_EXTRA="-cpu max,-rdrand,-rdseed"`), power-button (x86_64: a normal build, once
  booted `system_powerdown` over the QEMU monitor; the router logs the press, enters ACPI S5, and
  QEMU exits by itself; also `QEMU_PROXMOX=1`, `LEATOS_BOOT=uefi`, `=limine`; control
  `QEMU_APPEND=power_button=0`), power-disk (x86_64: the same press with the store on an AHCI
  disk and QEMU's `ide_bus_exec_cmd` traced: FLUSH CACHE EXT then STANDBY IMMEDIATE after the
  press, docs/disk-health.md §6.1; control `QEMU_APPEND=disk_shutdown=0`), efi-files (only
  `LEATOS_BOOT=uefi`: a `\boot\cmdline` or `\boot\module` that is there but does not read, or a
  command line that is no text, stops leatos-efi with a message; control: the image as built),
  power-disk-nvme
  (the same on an NVMe store: `pci_nvme_flush_ns` then `pci_nvme_mmio_shutdown_set` traced after
  the press, and no `pci_nvme_mmio_stopped` = reset after them; same control), qga
  (x86_64: a normal build with `QEMU_QGA`, the guest agent's
  isa-serial on COM2; `scripts/qga-client.py` syncs as Proxmox does, pings, reads the interfaces
  (wan0 with its lease), has `guest-exec` refused and sends `guest-shutdown`: clean S5, QEMU exits;
  also `QEMU_PROXMOX=1`, `QEMU_MACHINE=pc`, `LEATOS_BOOT=uefi`; control `QEMU_APPEND=qga=0`),
  qga-virtio (the same over Proxmox's default `agent: 1`, `QEMU_QGA_TYPE=virtio`: a
  virtio-serial port; the boot log names it; same variants and control).
- `QEMU_MACHINE=pc` (x86_64, i440fx: no ECAM, PCI through the legacy config ports; Proxmox's
  default machine): the smoke suite, lab and store-test pass; control `QEMU_APPEND=pci_ports=0`
  (no PCI: the boot case fails).
- Negative controls: `QEMU_APPEND=panic=halt`, `QEMU_APPEND=watchdog=0`, `QEMU_WDT=0`. QEMU gets
  `-device i6300esb` unless `QEMU_WDT=0`.
- Persistent log (`pstore`): panic, wdt-task and wdt-hw also check the second boot's `pstore`
  lines: previous boot #1, ended by a fatal error (and its report's first line: the panic, the
  watchdog report) or, after the hardware watchdog, not recorded. Control
  `QEMU_APPEND=pstore=0`: only these checks fail. Skipped (said so) when `efi_base=random`
  put the second kernel on the log's place.
- `LEATOS_BOOT=limine scripts/smoke-test.sh` boots the apu4 image through SeaBIOS + Limine.
- `LEATOS_BOOT=uefi scripts/lab-test.sh`: the router boots from a `--uefi` image under OVMF (its
  command line in `\boot\cmdline`, `log=console` added); fails unless it came up through
  `leatos-efi`. Modes that seed a store are refused.
- `LEATOS_BOOT=uefi LEATOS_ARCH=aarch64 scripts/smoke-test.sh`: the aarch64 image (`build-image.sh
  --arch aarch64`) through AAVMF and `leatos-efi`.
- `LEATOS_BOOT=uefi scripts/smoke-test.sh` boots the same image built with `--uefi` through OVMF
  and `leatos-efi` (`QEMU_FIRMWARE=uefi`), the kernel at `efi_base=$SMOKE_EFI_BASE` (default
  `random`); the boot case also checks that it runs where `leatos-efi` placed it. Negative control
  `SMOKE_UEFI_FIRMWARE=bios` (Limine boots the image: the check fails). With `QEMU_STORE_BUS=nvme`
  (or `ahci`, `scsi`, `virtio`) the image boots from a copy on that bus (`QEMU_DISK=store`, which
  takes `LEATOS_ARCH=aarch64` with AAVMF too): the firmware's own NVMe driver hands the
  controller to the kernel (M20; both arches pass, the resets of panic and wdt included).

## Lab: `scripts/lab-test.sh`

A client VM, the router and an ISP VM (Alpine; overlays in `lab/client/`, `lab/isp/`, downloads in
`lab/cache/`, pinned by SHA-256 in `scripts/lab/fetch-alpine.sh`). The router always gets
`mgmt_pass=lab-pass`; `LAB_ROUTER_ARGS` adds boot arguments, `LAB_VERBOSE=1` prints the consoles.

### Default checks

- DHCP, DNS, NAT, ICMP, traceroute.
- DNS cache prefetch: ISP TTL 12 s; negative control `LAB_ROUTER_ARGS=dns_prefetch=0`.
- Serve-stale with the ISP's DNS stopped (via `cgi-bin/dns` / `lab-dns`), plus EDE 3 on a crafted
  EDNS query; negative control `LAB_ROUTER_ARGS=dns_stale=0`.
- DNS cache fill (`dns.cache`) after the prefetch loop: prefetch.isp.example live,
  stale.isp.example stale, live + stale + expired = `cached`, bytes > 0; negative control
  `LAB_ROUTER_ARGS=dns_stale=0` (the expired entry counts as expired, stale 0).
- DNS failure cache (RFC 9520), the ISP's DNS still stopped: down.isp.example times out (SERVFAIL;
  else INVALID), asked again at once it is SERVFAIL from the cache (`cached_failures` +1, nothing
  forwarded); negative control `LAB_ROUTER_ARGS=dns_fail_cache=0`.
- DNS over TCP: big.isp.example (850 B TXT from the ISP's cacheless dnsmasq in front of dnsd)
  truncated over UDP, whole over TCP; negative control `LAB_ROUTER_ARGS=dns_tcp=0`.
- Upstream DNS over TCP: huge.isp.example (2 KB TXT, above the router's EDNS 1232: the ISP's
  dnsmasq truncates it over UDP) whole to a TCP client, longer than 1232 bytes (only a TCP retry
  upstream gives that); negative control `LAB_ROUTER_ARGS=dns_up_tcp=0`.
- DNS special-use names (`proto_dns::special`): `localhost` → 127.0.0.1; `leakcheck.onion`, the
  single label `leakcheck` (crafted A query) and 172.31.250.1's reverse name → NXDOMAIN; the
  resolver's `forwarded` stays, `special` grows by 4, and none of them is in the router's WAN
  capture (valid only with forwarded `isp.example` queries in it; not with DoT). Negative control
  `LAB_ROUTER_ARGS=dns_special=0` (both checks fail).
- Full-size ICMP: `LAB_BIG_PING=1473 LAB_ROUTER_ARGS=fw_frag=0` is its negative control.
  Fragmented `ping -s 3000` both ways; negative control `LAB_ROUTER_ARGS=fw_frag=0`.
- Web interface origin checks, raw requests from the client: a rebound `Host` gets 421, a cross-site
  POST with Basic 403; address, `router.home.arpa`, same-origin and script requests pass.
  Negative control `LAB_ROUTER_ARGS=mgmt_origin=0`.
- Web interface lockout: a second client address guesses wrong passwords while the client's own
  logs in (always answered); 8 idle connections from it, the client is still answered and
  `mgmt.throttle.evicted` rises; with `LAB_IPV6` also over IPv6, from another address of the same
  /64 (`web lockout ipv6`). Negative controls `LAB_MGMT_SAME_SOURCE=1`,
  `LAB_ROUTER_ARGS=mgmt_evict=0`.
- DNS over TCP slots: 8 idle connections to :53 from that second address; the client's TCP query
  is still answered and `dns.tcp.evicted` rises. Negative control
  `LAB_ROUTER_ARGS=dns_tcp_evict=0`.
- Security headers: the page's `Content-Security-Policy` names its inline script's SHA-256 (the
  host computes it from `mgmt.html` with openssl, `lab_csp_sha=`), `form-action 'none'`,
  `frame-ancestors 'none'`, `X-Frame-Options: DENY`; `/api/info` gets `default-src 'none'` and
  `nosniff`. Negative control `LAB_ROUTER_ARGS=mgmt_csp=0`.
- Firewall end to end.
- Martians: the client pings 169.254.7.7 and 240.0.0.7; the router drops them (`martian` +2).
  Negative control `LAB_ROUTER_ARGS=fw_martians=0`.
- NAT port preservation: TCP from source ports 33333, 49999, 51234, 58001 reaches the ISP
  (`cgi-bin/srcport`) from the same ports. Negative control `LAB_ROUTER_ARGS=nat_keep_ports=0`.
- LAN anti-spoofing (BCP 38): the client pings the ISP from 198.18.0.77, outside its network;
  the router drops it (`spoofed` rises). Negative control `LAB_ROUTER_ARGS=lan_antispoof=0`.
- Client ports, from the router's WAN capture: the ISP's UDP probes to unbound client ports and 68
  draw no ICMP unreachable (any code), and they never reach the router's own UDP (the client's
  `local.udp_unbound` before and after); upstream DNS queries use many ports. Negative controls
  `LAB_ROUTER_ARGS=fw_client_ports=0` (the client's check), `"fw_client_ports=0
  udp_unbound_drop=0"` (the capture check), `dns_port_random=0`.
- NTP server: once synced to the ISP (stratum 1) the router answers the client's request on UDP
  123: mode 4, leap 0, stratum 2, `time.served` rising, and its transmit time lies between those of
  two requests to the ISP's stratum 1 server sent at the same moment (± 20 ms; INVALID if those
  are over 1 s apart; the client's own clock is seconds off under TCG); the lease carries DHCP
  option 42 = the router. Negative controls
  `LAB_ROUTER_ARGS=ntp_serve=0` (no answer, no option 42), `LAB_ROUTER_ARGS=ntp=203.0.113.99`
  (never synced: no answer, option 42 still given).
- IP identification (RFC 6864), from the router's WAN capture: its IPv4 upstream DNS queries (DF
  clear) carry distinct identifications, not 0. Negative control `LAB_ROUTER_ARGS=ip_ids=0`.
- Unbound UDP from the LAN: the client's UDP to router ports nobody bound is dropped by the
  router's own UDP (`local.udp_unbound` rises) and draws no ICMP unreachable (LAN capture).
  Negative control `LAB_ROUTER_ARGS=udp_unbound_drop=0`.
- The router's own TCP (docs/own-tcp.md): the web page byte-exact (SHA-256 against
  `kernel/src/net/mgmt.html`); a closed router port refused at once with a RST (negative control
  `LAB_ROUTER_ARGS=tcp_rst=0`: silent, the client's `nc` times out).
- The web interface's data (docs/web-ui.md §6 steps 5–7): the page asked gzipped unpacks to
  the same SHA-256, `gzip;q=0` gets it plain (control: the kernel's choice inverted);
  `/api/status?since=SEQ&leases=0` echoes `since`, sends only new CPU samples and no leases
  (control: the query ignored); `GET /api/events` sends the whole status, then a line a second,
  and a ping to the router shows in `local.echo_replies` within 2 s; a reader stopped by
  SIGSTOP with a 4 KiB receive buffer is cut (`mgmt.streams.stalls`, its slot freed). Negative
  control `LAB_ROUTER_ARGS=events_stall=0`: the stream stays open (and still holds one line).
- Other protocols: the host injects 4 frames with IP protocol 253 (`LAB_OTHER_PROTO`) from the
  client to the router (`scripts/lab/inject.py`); the router drops them (`local.other_dropped`
  rises) and the LAN capture shows no ICMP unreachable back. Negative control `LAB_OTHER_PROTO=17
  LAB_ROUTER_ARGS=udp_unbound_drop=0` (UDP to port 9: a port unreachable comes back).
- WAN input silent to the ISP's probes (TCP 22, 80, 61000, ping). Negative controls
  `LAB_ROUTER_ARGS=mgmt=wan`, `LAB_WAN_OPEN=1` (a rule accepting wan → router).
- Router-side ECN per direction, from the router's counters (`LAB_EXPECT_ECN=U:D` for the negative
  control).
- SNTP from the ISP's ntpd, ±5 s of the host; negative control `LAB_ROUTER_ARGS=ntp=203.0.113.99`.
- Per-task CPU split (`dp_down`, `dp_up` vs `svc`, over the client's load phase, from `/api/status`
  `cpu.tasks`) and core placement (`dp_ctl` on 0; `dp_down` / `dp_up` on 1 / 2 with `QEMU_SMP` ≥ 4,
  0 / 1 with 3; controls `LAB_ROUTER_ARGS=ctl_core=0` and `cores=2` with `QEMU_SMP=4`); info line
  `datapath blocked at most`: `cpu.dp_block_max_us`.

### WAN variants

- `LAB_WAN_STATIC=1`: the ISP runs no DHCP server; the router gets
  `wan_mode=static wan_ip=203.0.113.60/24 …`: static line + NATed source 203.0.113.60, all checks
  through it. The client's `wan arp` (ISP `cgi-bin/arp` forgets and re-ARPs the WAN address) must
  be answered by the datapath (`wan_nd` medium `ip`, `arp_replies` rising; docs/local-stack.md
  step 2). Negative control `LAB_ROUTER_ARGS=wan_mode=dhcp`. (`wan_medium=eth`, smoltcp
  answering, was the control of the datapath part until the fallback went, 2026-11-26.)
- Every IPv4 run without PPPoE: `wan arp`, the ISP's ARP for the router's WAN address answered.
  On a DHCP WAN also `dhcp wan ip-only` (docs/local-stack.md step 2b): medium `ip` and the
  router's own DHCP client bound at the end (`wan_dhcp`); negative control
  `LAB_WAN_LEASE=60 LAB_WAN_LEASE_STOP=1` (the lease lost: not bound).
- `LAB_WAN_LEASE=N`: the ISP's leases last N s; the router must renew during the run (a third
  reply taken) and never lose the lease. Negative control `LAB_WAN_LEASE_STOP=1` (the ISP's DHCP
  server stopped first: lease lost).
- `LAB_WAN_MTU=N`: the ISP's lease names the MTU N (option 26) and its link has it. From the
  client N bytes must pass without loss, and of N + 1 only the first packet be lost
  ("fragmentation needed"). Negative control `LAB_ROUTER_ARGS=wan_mtu=1500`.
  With `LAB_WG=1` the tunnel's MTU must be N − 60 the same way, in the status and for packets to
  the peer; negative control `LAB_WG_MTU=1420` (`wireguard.mtu` in the router's config).
- `LAB_WAN_LEASE32=1`: the ISP's leases are a `/32`, so the gateway is outside the router's subnet;
  all checks run over it, and the router's gateway ping must be answered. Negative control: the
  kernel before 2026-12-21, which ignored the gateway's ARP replies (everything outside fails).
- `LAB_PPPOE=pap|chap|none`: the ISP is rp-pppoe `pppoe-server` only (user mode). `none` = no
  authentication and no router user name (negative control `LAB_PPPOE=pap LAB_PPPOE_ANON=1`).
  - All checks run through the session, plus a reconnect after the ISP ends it (pppd sends an
    LCP Terminate and a PADT).
  - `LAB_PPPOE_KICK=silent`: the ISP's access concentrator crashes and restarts instead
    (`cgi-bin/pppoe?silent`: `pppoe-server` stopped, the session and then the server killed with
    SIGKILL, so no PADT, started again), the session lost without a word. The router must notice
    by its LCP echoes (10 s × 5 unanswered) and reconnect (about 57 s in the lab). Valid only if
    pings failed for at least 10 s and the router's `pppoe.last_error` says "no answer to LCP
    echo" (no PADT or Terminate reached it), else INVALID. Negative control
    `LAB_ROUTER_ARGS=pppoe_echo=0` (no echoes: never noticed, no reconnect).
  - IPv6CP comes up (IPv6 is on by default); with `LAB_ROUTER_ARGS=ipv6=0` the ISP's offer is
    logged and rejected instead (negative control for both `LAB_PPPOE_IPV6=0`).
  - With `LAB_IPV6=1`, IPv6 over the session instead (docs/ipv6.md step 4: pppd `ipv6-up` routes
    the prefixes over ppp0 and starts Kea there): IPv6CP line, PD, all IPv6 WAN checks, prefix
    change, IPv6 back after the reconnect. Negative controls `LAB_PPPOE_IPV6=0`, `LAB_IPV6_PD=0`.
  - The router splits the 1500 B fragments, checked by `fragments.split`; negative control
    `fw_split=0`.
  - Negative controls `LAB_ROUTER_ARGS=pppoe_pass=wrong` / `wan_mode=dhcp`, `LAB_PPPOE_KICK=stop`,
    `LAB_BIG_PING=1465 LAB_ROUTER_ARGS=fw_frag=0` (1465 alone passes: the client's DF ping learns
    MTU 1492 and fragments itself).
  - Combines with `LAB_VLAN=848`.
- `LAB_VLAN=N`: the ISP VM on VLAN N only (8021q from `modloop-virt`, `fetch-alpine.sh modloop`),
  the router on `wan_vlan=N`. Negative controls `LAB_ROUTER_ARGS=wan_vlan=0` / another VID.

### `LAB_TCP_LOSS=N`: loss on the path to the router's TCP

A relay (`scripts/lab/relay.py`) between the router's LAN NIC and the client drops N % of the TCP
frames in both directions (nothing else). The default checks run through it; the web page must
still arrive byte-exact. Valid only if the relay dropped frames and the router retransmitted
(`local.tcp.retransmits` over the page), else INVALID. Negative control `LAB_TCP_LOSS=100`
(nothing gets through: the page and the other TCP checks fail).

### `LAB_TCP_RST=blind`: blind RSTs into the router's TCP (RFC 5961)

The same relay (0 % loss unless `LAB_TCP_LOSS` is set) knows the router's next expected sequence
number from the client's last segment. The client leaves a request to the web interface
half-sent for 4 s; meanwhile the relay injects RSTs with the client's addresses and ports, four
in the window but off the exact number and one far outside it. The request must still be
answered and `local.tcp.challenge_acks` rise (else INVALID: the RSTs missed the window); INVALID
too if the relay injected nothing. Negative control `LAB_TCP_RST=exact` (one RST at the exact
number: the connection ends, the check fails). No shaping phase, ECN or queue checks.

### `LAB_DNS_SERVERS=fail|slow|outage`: two upstream servers (docs/dns-upstreams.md)

Upstreams 203.0.113.2, then 203.0.113.1 (the ISP VM has both addresses); also with `LAB_DOT=1`.
Every query is for a new name under `servers.isp.example`.

- `fail`: the first server's address goes away. 12 names must each resolve within 1 s, at most 5
  queries may go to the dead server, and it must be reported down. INVALID if it was not in use
  before. Negative control `LAB_ROUTER_ARGS=dns_order=fixed`: each name takes 1.5 s.
- `slow`: `scripts/lab/delay.py` on the WAN link holds the first server's frames for 60 ms. The
  second must become the preferred one within 170 s (about 110 s). INVALID if the router did not
  time the first at 50 ms or more. Negative control `LAB_ROUTER_ARGS=dns_measure=0`.
- `outage`: 60 s leases, and the ISP's DHCP server away for 110 s, so the router loses its WAN
  address. No name may fail within 2 s meanwhile, and names resolve when it is back. INVALID if
  the address was not lost. Negative control: the kernel of 16b141c785, which failed at once.

### `LAB_DOT=1`: DNS over TLS (docs/dns-over-tls.md)

- The router boots from a store with `dns.tls`, upstream the ISP's stunnel + dnsmasq on :853 (a CA
  made per run, in `dns.tls_ca`).
- The client resolves `dot.isp.example` (DoT server only), not `plain.isp.example` (plain dnsd
  only); the router's connection and the ISP's query log are checked.
- Negative controls `LAB_DOT_NAME=wrong.example`, `LAB_DOT_CA=0`, `LAB_ROUTER_ARGS=dns_tls=0`.
- The key exchange is X25519MLKEM768 (the router's log). Negative control `LAB_DOT_KX=P-384` (all
  the ISP's stunnel accepts): DNS works, only this check fails.
- Certificate dates before SNTP: the RTC on x86_64, the issue time on aarch64 (`LAB_EXPECT_DATES`).
  RTC control: `LEATOS_ARCH=x86_64 QEMU_EXTRA="-rtc base=2040-01-01" LAB_EXPECT_DATES=expired`
  (DNS keeps working, the RTC is corrected after SNTP).

### `LAB_WG=1`: WireGuard (docs/wireguard.md)

- The router boots from a store with `[wireguard]` (wg0 10.99.0.1/24 and fd00:99::1/64, key pairs
  made per run with `leatstore wg-key`) and one peer: the ISP VM (10.99.0.2, fd00:99::2, Linux's
  wireguard module from the modloop and Alpine's `wg`, pinned), like a phone outside. The client
  drives the ISP's `cgi-bin/wg` (peer up toward the router's WAN address, ping, fetch through the
  tunnel).
- Checks: the router answers ping on 10.99.0.1 through the tunnel (handshake, its own stack), the
  ISP reaches the client through it (ping and TCP: forwarding both ways, the shard hints, MSS
  clamped to the tunnel MTU), the peer resolves `labclient.home.arpa` through the tunnel (DNS on the
  router's tunnel address, the tunnel's view), also over IPv6 from fd00:99::1, and gets
  `big.isp.example` (too big for UDP) whole over TCP: ID, TC clear, one answer, > 512 bytes, as long
  as its prefix says (controls: the build before 2026-12-04 answers neither;
  `LAB_ROUTER_ARGS=dns_tcp=0` fails the TCP one). The LAN resolves the peer's name `isp.home.arpa`
  (A 10.99.0.2, AAAA fd00:99::2, and the PTR of fd00:99::2; the peer gets the AAAA through the
  tunnel too; control: the build before, no AAAA, no PTR), the peer resolves `router.home.arpa` to
  10.99.0.1 and loads the page there while the LAN keeps 192.168.1.1 (control: the build before
  `Zone::set_router_for`, the peer gets 192.168.1.1 and the check fails), `/api/status` `wg` has the
  session with traffic both ways.
- Negative controls, each failing the checks it breaks: `LAB_WG_KEY=wrong` (the router expects
  another key: no session), `LAB_WG_ALLOWED=0` (the peer's address outside its `allowed_ips`: the
  router drops the inner packets, `wg.src` counts), `LAB_WG_ZONE=closed` (zone without
  `forward_to`: the router answers, the client does not), `LAB_WG_ZONE=peer-closed` (the tunnel in
  `lan`, the peer alone in that closed zone through `[[wireguard.peer]] zone`: fails like `closed`),
  `LAB_WG_SECTION=0` (no section: the WAN stays silent).
- A zone per peer: `LAB_WG_ZONE=peer` puts the tunnel in the closed zone and the peer in `lan`;
  every check must pass (with the peer's zone ignored it fails like `closed`). 2026-12-07: passes
  on aarch64 HVF, TCG, over PPPoE and on x86_64 `QEMU_SMP=4 QEMU_NIC=igb`; `peer-closed` fails
  exactly the checks `closed` fails (client ping, TCP, the CAKE check INVALID).
- Live peer change (docs/wireguard.md §6): with the session up the client posts the config with
  a second peer `lab2`, then without it; after each the ISP pings 10.99.0.1 through the tunnel
  at once and the router's handshake message counter must not move. Control
  `LAB_WG_LIVE=psk`: the posts also give the ISP's peer a pre-shared key, which restarts its
  session (both checks fail, ping silent, and the later CAKE check is INVALID);
  `LAB_WG_LIVE=0` skips. Then an old initiation: the ISP's peer gets a pre-shared key live, and
  `wg-replay.py` sends its last initiation again from port 51999; `/api/status` must not show the
  peer there (routers before 2026-12-29 do), INVALID if it did not arrive. 2026-12-07: passes on aarch64 HVF, TCG, `LAB_PPPOE=pap`, x86_64
  `QEMU_SMP=4 QEMU_NIC=igb` and with `LAB_WG_ZONE=peer`; the control fails as described.
- Uplink (docs/wireguard-uplink.md, `LAB_WG_UPLINK=on`, the default with `LAB_WG=1`): the client
  posts the config with the ISP's peer as the uplink; its fetch of the ISP's
  `http://192.0.2.80/cgi-bin/ip` (beyond the WAN subnet, which stays direct) must come from the
  router's tunnel address 10.99.0.1, `/api/status` must mark the peer `uplink`, and with the
  original config back the fetch comes from the WAN address again. Control
  `LAB_WG_UPLINK=control` (posted without `uplink = true`): the first check fails.
  Meanwhile the ISP pings the router from 10.99.0.77, a tunnel address no peer has: silence, as
  that is the WAN's side, while its own 10.99.0.2 is answered (`wg uplink pose`). Control
  `LAB_WG_UPLINK=wide` (the peer also gets 10.99.0.64/26): answered, only that check fails.
  2026-12-07: passes on aarch64 HVF, TCG, `LAB_PPPOE=pap`, x86_64 `QEMU_SMP=4 QEMU_NIC=igb`; the
  control fails the first check only.
- Site-to-site (docs/wireguard-site.md, `LAB_WG_SITE=on`, the default with `LAB_WG=1`): the
  client posts the config with 10.77.0.0/24 added to the ISP's peer's `allowed_ips` (the ISP
  has 10.77.0.1 on its loopback and routes 192.168.1.0/24 back through its wg0); its fetch of
  `http://10.77.0.1/cgi-bin/ip` must come with the client's own LAN address (into the tunnel,
  no NAT), and from the WAN address once the original config is back. Control
  `LAB_WG_SITE=control` (posted without the subnet: out of the WAN, masqueraded): the first
  check fails. 2026-12-07: passes on aarch64 HVF, TCG, `LAB_PPPOE=pap`, x86_64 `QEMU_SMP=4
  QEMU_NIC=igb`; the control fails the first check only.
- Client of a VPN server (docs/wireguard-client.md, `LAB_WG_CLIENT=on`, the default with
  `LAB_WG=1`): the ISP's wg1 has 172.16.0.1/24 and takes only 172.16.0.10 from the router, while
  the ISP routes 192.168.1.0/24 to wg0 (as if another client had the same LAN). The client adds
  a peer for wg1 with `address = "172.16.0.10"`, live: wg1 must record a handshake with no traffic
  sent, `http://172.16.0.1/cgi-bin/ip` must see 172.16.0.10 and a ping be answered, 192.0.2.80
  must still see the WAN address; without the peer the fetch leaves by the WAN. Control
  `LAB_WG_CLIENT=control` (posted without `address`): no handshake by itself, and wg1 drops the
  client's LAN address. List: `scripts/matrix/wg-client.txt`. 2026-12-26: passes on aarch64 HVF,
  `QEMU_SMP=4`, TCG, `LAB_PPPOE=pap`, x86_64 `QEMU_SMP=4 QEMU_NIC=igb` (shaped; with
  `LAB_SHAPE_KBIT=0` the `wg cake` check fails there, before this change too: 2.1 ms); the
  control fails as described.
- Endpoint by name (docs/wireguard-site.md §6, `LAB_WG_NAME=on`, the default with
  `LAB_WG=1`): the ISP's second WireGuard interface wg1 (UDP 51821, no endpoint of its own)
  and `wg2.isp.example` in its DNS; the client adds a peer for wg1 with that name as endpoint,
  live; wg1 must record a handshake (only the router can start it) and the router's status
  must show `203.0.113.1:51821` for `wg2.isp.example:51821`. Control `LAB_WG_NAME=control`
  (`nowhere.isp.example`): fails, no endpoint and no handshake. 2026-12-07: passes on aarch64
  HVF, TCG, `LAB_PPPOE=pap`, x86_64 `QEMU_SMP=4 QEMU_NIC=igb`; the control fails as described.
- Passes also with `LAB_PPPOE=pap`, `LEATOS_ARCH=x86_64 QEMU_SMP=4 QEMU_NIC=igb` and TCG
  (2026-11-29; again 2026-11-30 with the `router.home.arpa` checks, the replay one too over
  PPPoE; 2026-12-04 with the DNS checks over IPv6 and TCP).
- Replay: when the client says, `scripts/lab/wg-replay.py` sends three of the ISP's data messages
  from the WAN capture again into the router's WAN link; the client wants `wg.replay` +3 or more
  and `wg.decrypt` unchanged (the copies were intact). INVALID if nothing was sent (none in the
  capture). Over PPPoE the helper finds them inside the session frames and sends them as captured
  (session header included). Negative control
  `LAB_WG_REPLAY_OFF=1`: the router built with `wg-replay-off` (`proto-wg` `replay-off`, no replay
  window) decrypts them again (replay +0).
- CAKE inside the tunnel (docs/wireguard.md §3): a 6 MB upload from the client to the peer's
  sink (10.99.0.2:5001) fills the shaped WAN queue while 20 pings to the peer go through the same
  tunnel; the router's own count of the pings' wait in `wan0` (`delay.echo_us`, taken as they
  leave the queue, before encryption) must average ≤ 2 ms. Valid only if the sink got all 6 MB and
  ≥ 15 pings passed the queue. 2026-11-29: pings 0.54 ms, all packets 8.4 ms (x86_64 SMP igb:
  0.04 / 10.3 ms). Negative control `LAB_ROUTER_ARGS=wg_flows=0` (one flow and host hash per peer,
  as Linux's qdisc sees the encrypted packets): pings 7.97 ms, all packets 8.37 ms, client RTT
  8.7 ms instead of 1.3: fails.
- Not yet in the lab: IPv6 inside the tunnel.

### `LAB_GUEST=1`: networks, zones, rules, forwards

The router boots from a store with a second network (VLAN 20, zone guest) and two rules; the client
adds eth0.20.

- Guest lease, ISP, allowed DNS and ping, blocked web interface, refused main LAN (router firewall
  drop counter).
- Rule guest-ping-nas (accept, hit counter) and guest-no-isp-web (reject guest TCP 80 to the WAN).
- Port forward lab-web (WAN :8080 → the client): the ISP fetches through it
  (`lab/isp/www/cgi-bin/fetch`), the client through the WAN address (hairpin).
- The guest network's own DNS domain `guest.home.arpa`: lease domain, `labguest.guest.home.arpa`,
  `router.guest.home.arpa`, `labclient.guest.home.arpa` NXDOMAIN.
- Redirect lab-ntp (UDP 123 → 192.168.1.101, a second client address running `busybox ntpd -l`):
  NTP to 203.0.113.99 answered from the main LAN and from the guest, hit counter.
- Forward target out: forward lab-src (WAN :8090 → client :8090); a connection from the client's
  :8090 reaches the ISP (`cgi-bin/srcport`) from the WAN's :8090 and survives a live rule change
  (`cgi-bin/slow`; negative control `LAB_FWD_CUT=1`).
- Anti-spoofing: the ISP connects to the forward from the forged source 192.168.1.77
  (`cgi-bin/spoof`): dropped as `spoofed`, forward hits unchanged.
- Connection timeouts: `[firewall.timeouts]` `udp = udp_stream = 5` set live; 40 idle UDP flows
  to the ISP leave the `conntrack` count within 12 s; the config is restored.
- Reject: the refused guest HTTP fails at once with a RST (`rejected` counter).
- Recheck: a running guest ping stops when a live config takes the guest zone's internet away
  (`revoked`).
- LAN to guest (WAN ingress shaping): eth0.20 moves into its own network namespace and serves 5 MB
  to the main LAN through rule lab-lan-to-guest (TCP 8081), faster than twice the download rate.
- Negative controls:
  - `LAB_ROUTER_ARGS=shape_ingress=0`: LAN to guest fails (held to the download rate).
  - `LAB_GUEST_ZONE=lan`: isolation fails.
  - `LAB_GUEST_RULES=0`: both rule checks fail.
  - `LAB_GUEST_REJECT=drop`: the reject check fails.
  - `LAB_ROUTER_ARGS=fw_recheck=0`: the recheck check fails.
  - `LAB_ROUTER_ARGS=wan_antispoof=0`: the anti-spoofing check fails.
  - `LAB_CT_TIMEOUT=0`: the timeouts are not set; the connection timeouts check fails.
  - `LAB_FORWARD=0`: forward, hairpin and forward-target-out fail.
  - `LAB_REDIRECT=0`: both redirect checks fail.
- `LAB_REDIRECT=router`: the redirect goes to the router itself (`to = "router"`): NTP to
  203.0.113.99 from both networks answered from that address with the router's stratum 2,
  hits and `time.served` rising. Control: `LAB_ROUTER_ARGS=ntp_serve=0` (hits still rise, no
  answer: the router's NTP server is what answers; the forwarder's side has unit tests).
  With it redirect lab-dns (`tcp+udp` 53 → `router`): `router.home.arpa` A asked of
  203.0.113.99 over UDP from both networks and over TCP from the main LAN (nc's connected
  socket and the TCP tuple take answers from that address only), answered with the query's ID,
  the main LAN's holding 192.168.1.1; lab-dns hits rise. Control: `LAB_REDIRECT_DNS=0` (no
  lab-dns: no answers, no hits). With `LAB_IPV6=1` also over IPv6, to 2001:db8:53::99 (no such
  host) from the client's global address: NTP, DNS over UDP and TCP.
  - `LAB_GUEST_DOMAIN=0`: lease domain, labguest and router checks fail.
- `LAB_GUEST_LIVE=1`: the router boots with the main LAN only and the client adds the rest live
  through `/api/config` (combines with the controls).

Modes that imply `LAB_GUEST=1`:

- `LAB_DNS_VIEWS=1` (docs/dns-views.md): `dns.views = "firewall"` + `[[dns.host]]`
  split.home.arpa per network (its entries' hits rise) + files.isp.example overridden for the
  LAN. From the guest, labclient.home.arpa and its PTR are NXDOMAIN (`hidden` counter);
  nas.home.arpa still resolves (rule guest-ping-nas). Negative controls `LAB_DNS_VIEWS=0`,
  `LAB_DNS_HOSTS=0`, `LAB_GUEST_RULES=0`.
- `LAB_BLOCK=1` (docs/dns-blocklists.md, M21 step 1): `[dns.block]` denies ads.lab.example (and
  below) and ntp.isp.example, allows ok.ads.lab.example. From the LAN ads.lab.example →
  `0.0.0.0` and x.ads.lab.example AAAA → `::`, from the guest x.y.ads.lab.example → `0.0.0.0`;
  ntp.isp.example → `0.0.0.0` for clients while the router's own SNTP still syncs from it (the
  ntp check: router lookups are exempt); ok.ads.lab.example is forwarded (the ISP's NXDOMAIN);
  `/api/status` `dns.block.blocked` rises. Negative control `LAB_BLOCK=0` (no `[dns.block]`).
  Blocklists (M21 step 3): the ISP serves `https://lists.isp.example/blocklist-hosts.txt` (for
  everyone; it lists its own host) and `blocklist-adblock.txt` (`networks = ["guest"]`) through
  stunnel on :443 with the lab CA (in `dns.tls_ca`). Checks: both lists load; from the LAN
  tracker.isp.example → `0.0.0.0` / `::`, lists.isp.example → `0.0.0.0` (yet the router fetched
  from it: its own lookups are exempt), x.tracker.isp.example not blocked (hosts entries are
  exact), adhost.isp.example resolves; from the guest x.adhost.isp.example → `0.0.0.0`, and
  `/api/dns/block/test` names the adblock list for it (pass for the LAN); metrics.isp.example, a
  CNAME to adhost.isp.example, → `0.0.0.0` on the guest and its address on the LAN, before and
  after (one cache, each network its own answer), and the test names the CNAME target; the list
  changed (`cgi-bin/blocklist?v2`) + `POST /api/dns/block/update`: later.isp.example blocked,
  tracker.isp.example resolves; a second update gets 304; the list removed (`?gone`): failed
  with HTTP 404, later.isp.example still blocked. Negative controls `LAB_BLOCK_LISTS=0` (no
  `[[dns.blocklist]]`) and `LAB_BLOCK_CA=0` (lab CA not trusted: the lists fail with a TLS
  error); the list checks fail. Saved set (docs/data-partition.md §6): the store has a data
  partition; once both lists load, `/api/status` `dns.block.stored` says "saved … (slot A
  seq 1)", and after the run the host decodes the record (`leatstore data blocklist`): both
  lists with entries. Control `LAB_BLOCK_DATA=0` (no data partition): both checks fail.
- `LAB_UNIFI=1` (docs/unifi-devices.md §6): `[unifi]` on, the guest zone without `unifi`. `unifi`
  and `unifi.home.arpa` are the router in the LAN's DNS and do not exist for the guest; a USC-8's
  factory report on TCP 8080 gets a 404 and is listed in `/api/status`, one from the guest gets no
  answer; an announcement by broadcast on UDP 10001 is listed. Control `LAB_UNIFI=0` (`[unifi]`
  off): names, report and announcement fail. `scripts/matrix/unifi.txt`.
- `LAB_MDNS=1` (docs/mdns.md): rule guest-printers reflects `_ipp._tcp` guest → lan. The client
  announces on VLAN 20 (crafted, `nc -u`), checked by the router's counters and on the LAN capture
  (copy from 192.168.1.1, TTL 255, `_ipp` only; IGMP joins on both networks, with `LAB_IPV6=1`
  also the MLDv2 report with ff02::fb from the router's link-local address: `net::groups`).
  The discovery proxy (rule guest-printers-dns, docs/mdns.md §9): from the LAN over unicast DNS,
  `lb._dns-sd._udp.home.arpa` → guest.home.arpa, `_ipp._tcp.guest.home.arpa` → the printer (from
  the cache), nothing for `_ssh`, and a SRV not heard is asked on VLAN 20 (`mdns_proxy`
  `mdns_queries`, the question from 10.20.0.1 on the capture). Negative answers: `labbot.local`
  announced with A 10.20.0.99 and only fe80::99: its LAN copy holds the A and an NSEC, no AAAA;
  answered with fe80::99 alone (no A), its copy is an NSEC that still lists A (bytes on the
  capture). A host outlives its SRV's TTL: `labold.local` announced with SRV and A of TTL 2 s,
  its A asked from the LAN 4 s later must be copied onto VLAN 20 from 10.20.0.1 (router counter
  `guest sent` and the capture; control: the pre-83ea25a reflector fails only these two). The
  mode gives the client 30 s more (`LAB_TIMEOUT` 240).
  Negative controls `LAB_MDNS_RULES=0` (both rules off: all fail but the `_ssh` check),
  `LAB_ROUTER_ARGS=groups=0` (no reports: both join checks fail).
- `LAB_ROUTES=1`: `[[route]]` lab-behind 10.30.0.0/24 via the client, 10.30.0.5 on its loopback:
  option 121 (route + default), NAT to the ISP and ping to the router from 10.30.0.5, `/api/status`
  `routes`, the ISP forging 10.30.0.5 dropped as `spoofed` (`cgi-bin/spoof?8080&src=`); the
  router's own answers to 10.30.0.5 over UDP (DNS `router.home.arpa`) and TCP (`GET /api/info`) with
  `lan_nd.local_no_route` unchanged. Negative control `LAB_ROUTES=0` (route disabled).
- `LAB_PORTS=1`: every port up to the 4-port cap (docs/dynamic-ports.md): the router gets `lan1`
  and `lan2` and a 5th NIC (`LAB_LAN_PORTS` in `scripts/qemu-run.sh`), networks wired
  10.40.0.1/24 on lan1 and wired2 10.41.0.1/24 on lan2, untagged; the client's second and third
  NICs (`VM_NIC2`, `VM_NIC3` in `scripts/lab/common.sh`) each move into a network namespace:
  lease, ping router and ISP, `/api/status` the network on its port; lan0 → lan1 above twice the
  download rate; router log: lan2 up, the 5th NIC `not used (at most 4 ports)`. Negative controls
  `LAB_PORTS_NET=lan0` (both networks on lan0, VLANs 40 and 41: no lease on either wire) and
  `LAB_PORTS_EXTRA=0` (no 5th NIC: its check fails). On `QEMU_PROXMOX=1 QEMU_NIC=igb` the 5th NIC
  is left out (its root port is scanned first, it would be wan0; an INFO line says so). With
  `LAB_GUEST_LIVE=1` the networks are added live.
- `LAB_PORT_PINS=1` (ports by MAC, docs/proxmox.md step 6): the router's config pins wan0 to mac
  :01 and lan0 to :02; router log: wan0 on :01. `LAB_NIC_SWAP=1` puts the LAN NIC first in PCI
  order (`QEMU_NIC_SWAP`: swapped slots for igb and the Proxmox layout, swapped command-line
  order otherwise); with the pins the whole lab passes. Negative control: `LAB_NIC_SWAP=1` alone
  (wan0 is the LAN NIC: the lab and the check fail).

### `LAB_IPV6=1`: IPv6 (docs/ipv6.md)

- Prefix delegation (step 3): the ISP VM runs dnsmasq RAs + Kea (`lab-kea`, `fetch-alpine.sh kea`,
  `LAB_INITRD_KEA`); the router gets `ipv6=1 wan_mtu=1400` only. Checks the delegated
  2001:db8:100::/56 and a prefix change to 2001:db8:200::/56 (`cgi-bin/pd?change`: new address, old
  deprecated, ping through it). Negative control `LAB_IPV6_PD=0`.
  The ISP's RA names MTU 1380 (`LAB_RA_MTU`, negative control `LAB_RA_MTU=0`: 1500): a 1390 B
  packet draws a Packet Too Big. With a store, last: `ipv6.prefix_hint` changed live gives the
  prefix back and asks for the new length.
- Step 5a: WAN address + router source in status; the router's DNS over IPv6 via the ISP's
  IPv6-only resolver with its IPv4 DNS stopped (negative control `LAB_IPV6_DNS6=0`). With a store
  (`LAB_GUEST=1`) the prefix is kept across a reboot while Kea forgot it (`cgi-bin/pd?fresh`;
  negative control `LAB_ROUTER_ARGS=pd_keep=0`, which also checks that the client's address from
  before the reboot becomes deprecated; router-side checks read the log up to that reboot).
- Step 1 (router `ipv6=1`): SLAAC address from the main LAN's ULA /64, no default route (router
  lifetime 0), ping the router's ULA and link-local, `router.home.arpa` AAAA over IPv6, web
  interface on the ULA, RA counters. With `LAB_GUEST=1`: the guest's ULA, DNS over IPv6 allowed,
  web refused, RS answered. Negative controls `LAB_ROUTER_ARGS=ipv6=0` (every IPv6 check fails),
  `LAB_GUEST_ZONE=lan` (guest web-refused fails).
- The clients' addresses (the Clients page), right after DHCP, before the client sends any IPv6:
  its SLAAC ULA (made without DAD) listed on its lease from the router's probes of its EUI-64
  address (`client6_probe=2` from the script; negative control
  `LAB_ROUTER_ARGS=client6_probe=0`), and an address it adds with DAD and never uses, from its DAD
  probe (negative control `LAB_ROUTER_ARGS=client6_dad=0`).
- The WAN side (step 2b): the ISP VM gets 2001:db8:ffff::1/64 and routes 2001:db8:100::/56 to the
  router (`wan6_ip=… wan6_gw=… lan6_prefix=… wan_mtu=1400`, IPv4 big ping 1372).
  - Global SLAAC + default route, ping6/HTTP to the ISP, the ISP sees the client's own address,
    traceroute6.
  - Inbound refused (`cgi-bin/fetch` back to `[::]:8086`), Packet Too Big (`icmp_errors` rises), a
    forged source `spoofed`, the guest's global address out, fragmented `ping6 -s 3000` both ways
    (negative control `LAB_ROUTER_ARGS=fw_frag=0`).
  - Packet Too Big about a fragment (not over PPPoE): the ISP routes 2001:db8:dead::/64 with MTU
    1280 (`cgi-bin/ptb`); the client's `ping6 -s 2000` there draws Packet Too Big quoting the
    first fragment, and a later `ping6 -s 1300` draws none (the client learned 1280; valid only if
    the ISP sent some). Negative control `LAB_ROUTER_ARGS=icmp6_ext=0`.
  - A ping6 to the ISP from the client's ULA stops at the router (`martian`, RFC 4193). Negative
    control `LAB_ROUTER_ARGS=fw_martians=0`.
  - With `LAB_GUEST=1`: the guest's HTTP to the ISP over IPv6 is refused at once with a RST (rule
    guest-no-isp-web, `rejected` rises). Negative control `LAB_GUEST_REJECT=drop`.
  - Negative controls `LAB_IPV6_OPEN=1` (a wan → lan accept rule: inbound reaches the client),
    `LAB_ROUTER_ARGS=wan_mtu=1500` (no PTB), `LAB_ROUTER_ARGS=lan_antispoof=0`.
  - An unused /64 of the prefix is unreachable at the router (`/api/status` `unreachable6`);
    negative control `LAB_ROUTER_ARGS=v6_unreachable=0`.
- `LAB_ND_FLOOD=1` (implies `LAB_GUEST=1` and `LAB_IPV6=1`): the WAN's IPv6 neighbor cache under a
  flood (docs/security-audit.md §4.2). Rule lab-wan-ping6 lets the ISP ping the router's WAN
  address from 2001:db8::/32; the ISP (`cgi-bin/ndflood`) pings it once from each of 1500
  addresses of 2001:db8:eeee::/64, whose replies all go via the router's default router: at most
  2 lost. INVALID unless 100+ were answered. Its negative control was `wan_hints6=all` (every
  source into smoltcp's cache: 10 of 1500 lost in the first run), gone with the hints
  (2026-11-26): the datapath's table holds on-link neighbors only.
- Neighbor discovery as a client sees it (pd mode, docs/lan-neighbors.md §4): with a 2 s reachable
  time and a 1 s probe delay the client keeps probing the router (its default router) with unicast
  NS while it pings the ISP through it for 15 s: no resolution fails (`res_failed` in
  `/proc/net/stat/ndisc_cache`) and the default route stays. INVALID unless the router sent NAs
  (`lan_nd.na_sent`). Negative controls `LAB_ROUTER_ARGS=nd_unicast=0` (resolutions fail) and
  `na_router=0` (the default route goes).
- `LAB_IPV6=static`: step 2b's boot arguments.
- `LAB_GUEST_IPV6=0` (with `LAB_GUEST=1`): the guest network has `ipv6 = false`: no IPv6 reported
  there, no SLAAC address, its IPv6 dropped as `unsupported`. Negative control
  `LAB_GUEST_IPV6_CONTROL=1`.

### `LAB_NEIGH=1`: neighbor tables

Unshaped unless `LAB_SHAPE_KBIT` is set; router `neigh_secs=10`. The client pins the router's MAC
(never ARPs) and pings the router from `LAB_NEIGH_HOSTS` (40) addresses of its own, 3 rounds,
without loss (round 1 = first contact: each answer waits in the datapath's neighbor table while it
ARPs; rounds 2–3 find them resolved), then downloads for `LAB_NEIGH_SECS` (35) across several
neighbor lifetimes with no `neighbor` drops and some probes. Negative controls
`LAB_ROUTER_ARGS=neigh_pending=0` (nothing waits: round 1 fails), `LAB_ROUTER_ARGS=neigh_probe=0`
(forwarded). The old controls (`lan_medium=eth arp_hints=0`, `LAB_NEIGH_CACHE=8`) went with the
smoltcp path on 2026-11-26; rounds 2–3 guarded smoltcp's 8-entry cache, the datapath's table has
no such limit.

Two more parts (docs/lan-neighbors.md §4):

- **Readdress** (with `LAB_GUEST=1` or `LAB_GUEST_LIVE=1` for the store, and `LAB_IPV6=1`): the
  LAN's ULA prefix moved to fd99:1:2::/48 and back by two live `/api/config` saves (as a new
  delegated prefix would), then a fourth IPv4 round loses nothing; INVALID unless the router showed
  the new ULA. It guarded smoltcp emptying its cache on every address update (40 of 40 lost on
  the old path, its negative control until 2026-11-26); no control now.
- **Conflicts** (`lan_nd.conflicts`): an RFC 5227 probe for 192.168.1.1 is answered and counted, a
  gratuitous claim from the client's MAC counted, the router still answers ARP after; a claim
  for another address and one from the router's own MAC (eth0 set to it for a moment) are the
  controls that must not count.
- **Local queue** (`lan_nd.local_queued` / `local_dropped`): in round 1 the router's first answer to
  each new address waits for ARP, so `local_queued` rises by at least one per address and
  `local_dropped` stays; rounds 2–3 are INFO. Negative control
  (2026-11-25, a one-off build without the `LOCAL_QUEUED` increment): FAIL "not counted".

### `LAB_ACK=1`: ACK filter

CAKE's ACK filter on an asymmetric line (upload `LAB_ACK_UP_KBIT`, default 150 kbit/s, with
`ack_filter=1`; download 10 Mbit/s): the client runs only the download, whose ACKs queue on the
upload; checks the router's wan0 `ack drops` and the download arriving whole. With `LAB_IPV6=1` a
second download over IPv6 must have ACKs dropped too (routers before 2026-12-29 fail: the filter saw
IPv4 only). Negative control `LAB_ACK_FILTER=0` (both checks).

### `LAB_SWARM=1`: many flows

256 flows (`LAB_SWARM=N` for N; 64 are too few to fill the queue at the lab's ~1 ms RTT): a
torrent-like download, shaped at `LAB_SWARM_KBIT` (98000), N parallel loops of 256 KB HTTP
downloads with MTU `LAB_SWARM_MTU` (680) for `LAB_SWARM_SECS` (15), HVF only (TCG cannot reach the
rate: INVALID). The ingress queue's `overflow_drops` must stay ≤ `LAB_SWARM_OVF` (10) % of its drops
(`/api/status` `ingress`); invalid unless the queue was pushed and half the rate moved. The usual
shaping phase is skipped. Negative control `LAB_ROUTER_ARGS=queue_pkts=384`.

### `LAB_TRAFFIC=1`: traffic per device

The router runs with `traffic=1` (docs/traffic.md). The client loads one 5 MB file and 16 short
ones from the ISP and uploads 1.5 MB. `/api/traffic` must have that as the client's, by its host
name, with 0 to 6 % more than was sent (headers); after `/api/traffic/clear` it is empty. Invalid
unless every byte arrived. The router has a data partition from before there was a `traffic` area:
the client reboots it before the clear, the amounts must still be there, and at the end the host
finds the area added and all zeros. Negative controls: `LAB_ROUTER_ARGS=traffic=0` (nothing there),
`LAB_TRAFFIC_DATA=0` (no data partition: gone after the reboot). All of it:
`scripts/matrix/traffic.txt`.

### `LAB_FLOOD=1`: a download that ignores drops

The ISP's iperf3 (pinned in `scripts/lab/fetch-alpine.sh`, in both initrds) sends UDP to the
client (`iperf3 -u -R`, through NAT) at `LAB_FLOOD_LOAD` (130) % of the shaped download
(`LAB_SHAPE_KBIT`) for `LAB_FLOOD_SECS` (15), with pings to the ISP alongside. The ingress stage
charges every drop to the rate; before 2026-12-05 (`qdisc::shaper`, docs/bufferbloat-cake.md)
nothing capped that, and delivery collapsed. Pass: >= 60 % of the shaped rate reaches the client
(`lan0` `tx_bytes`; the failsafe's floor is 2/3), <= 10 % of the pings lost and none above
100 ms. Invalid unless the ingress queue dropped. Prints the ingress drops and
`failsafe_releases`. The usual shaping phase is skipped. Negative control
`LAB_ROUTER_ARGS=ingress_failsafe=0`. 2026-12-05, HVF: 6593 kbit/s of 10000, pings 75/75 (max
5 ms), failsafe 8621; control: 154 kbit/s, pings 2/75.

### `LAB_UPLOAD=N`: parallel uploads (info only)

N parallel TCP uploads from the client to the ISP's byte sink (port 5001) for `LAB_UPLOAD_SECS`
(30), upload shaped at `LAB_UPLOAD_KBIT` (18000, the home line), download 98000; the usual shaping
phase is skipped. No check: prints the router's `qdisc wan0` lines (max sojourn, overflow drops,
backlog, flows) and the client's `/api/status` deltas, to compare with the apu4
(docs/bufferbloat-cake.md, 2026-11-23: 16 macOS uploads ~500 ms there, Linux ~45 ms here).
`LAB_UPLOAD_WG=1` (with `LAB_WG=1`): the same uploads through the WireGuard tunnel to the peer's
sink (the peer starts the handshake); 2026-11-29, 16 flows: plain 43 overflow drops / 106 ms peak,
tunnel 46 / 101 ms. Without a WAN capture in this mode, `LAB_WG`'s replay check is skipped.

### `LAB_BIDIR=N`: both directions at once (info only)

N downloads from the ISP's zero source (port 5002) and N uploads to its sink (5001) at the same
time for `LAB_BIDIR_SECS` (20), unshaped, so both datapath cores use the same NICs at once (each
port's NIC lock: RX by one direction, TX by the other, docs/smp.md). The usual shaping phase is
skipped. No check: the client prints the rates (lan0 / wan0 `tx_bytes`), packets forwarded,
the `/api/status` `nic_lock_waits` deltas and the datapath tasks' CPU time; INVALID if a
direction moved under 1 Mbit/s.

## Feature tests

- `scripts/enlarge-test.sh` (also `LEATOS_ARCH=x86_64`, `QEMU_STORE_BUS=ahci|nvme`,
  `ENLARGE_TEST_LOADER=ELF`, an older kernel as the boot partition's): `storage enlarge`
  (docs/upgrades.md §8) on a disk with a 16 MiB store: the power cut after each of its 4 steps,
  then the stored kernels, config, blocklist and log as before, and the command again finishes it; a
  kernel too big before is entered after. Controls: `yes` without the plan, a partition in the way,
  the big kernel before; `ENLARGE_TEST_CONTROL=1` (the fallback kernel's copy damaged) fails.
  Also over `POST /api/storage/enlarge[/confirm]`; controls: no password, confirm without the plan.
- `scripts/data-test.sh` (also `LEATOS_ARCH=x86_64`, `QEMU_STORE_BUS=ahci|nvme`): the data
  partition (docs/data-partition.md): one made by `leatstore create --data-mib 32` is found,
  the boot log is batch 1 of its `log` ring; a `log mark` before `reboot` is in batch 2 (the
  lines saved before the reboot), the next boot is batch 3; `log disk` lists boot 1, the mark,
  boot 3 in order (a mark after the reboot not yet), `leatstore data batches` reads them back;
  `storage data status` shows it, the store ID is unchanged. Controls: boot 3's batch torn
  (dropped, written again as 3, the mark still listed); both header copies damaged, and another
  store's p3 copied in: not used, nothing recorded, p3's bytes unchanged. A batch of another
  format put where the next one would be, with the right `seq`: not read, written over (control:
  read in its own image; the kernel before the format ID reads it).
  `storage data create` on a grown 17 MiB store image: shown (MBR unchanged), `yes` writes it,
  in use at once, found by the next boot and by `leatstore`; controls: `yes` before the plan,
  `create` again, no free space (MBR hash unchanged). `storage data format` on the damaged and
  the foreign p3: shown, `yes`, in use, batch 3 after the next boot. A saved blocklist set
  (`leatstore data blocklist-put`) for a list URL that cannot be fetched: loaded at boot, its
  names blocked before any fetch and after the fetch fails; controls: no saved set, a set for a
  URL the config no longer has: not blocked. The web interface (run 8, mgmt on the WAN): the
  status shows the disk, the store's areas and the plan; create and format over
  `POST /api/storage/data/…` with confirm; `GET /api/log/disk` holds this boot's boot log on
  the new partition; controls: confirm without a plan (409), no password (401, also for the
  log), MBR unchanged until confirmed.
- `scripts/disk-error-test.sh` (also `LEATOS_ARCH=x86_64`, `QEMU_STORE_BUS=ahci|scsi|nvme`; not
  sd, emmc: QEMU's card hides the host's errors; `scripts/lab/disk-errors.py`): a router per case
  on a disk with injected errors (`QEMU_STORE_FAULTS`, QEMU's blkdebug), under a minute. One
  unreadable copy of the config: the other is used, the next save rewrites the bad one; one read
  or write error: tried again; a save whose read-back fails is not used after a restart; an
  unreadable traffic history is not saved over, though traffic was counted since (a LAN and a WAN
  peer, NTP from the latter); a restart saves it once; the record of a newer kernel is the one
  replaced; `history_days = 0` also deletes a client history that does not read; a bad block of
  the log ring, one bad header copy of p3: used all the same; a format that fails leaves p3 in
  use, and one repairs a p3 whose headers do not read; a write-protected disk: its settings are
  used (a trial: those before it), a save says why not; DNS answers within 1 s while a disk of 4
  writes/s is formatted. With `=ahci` also (`disk_fault=`): a disk busy between commands, or
  hanging in one, is reset and the save succeeds; a read given up before does not change what is
  written; a flush that ends with a device fault is no saved config; 23 empty SATA ports do not use
  up the uncached pool (aarch64, TCG). With `=nvme`: a disk slow to disable does not stall a core
  (no watchdog reset). The drivers before 2026-12-30 fail these six. With virtio and `=scsi`
  also, the image behind a small NBD server: a flush of 7 s does not stall a core; a disk that
  stops answering fails a save after 30 s and the next at once, and once it answers a save
  succeeds. With `=scsi`: a read or write that ends well but short (`disk_fault=`) is sent again.
  The drivers of 9728ac7 fail these (virtio-scsi only the last two). List:
  `scripts/matrix/disk.txt`. Every case fails if the kernel crashed. Control: with both copies
  unreadable the router runs on defaults. The kernel before 2026-12-30 fails every other case.
- `scripts/store-test.sh` (also `LEATOS_ARCH=x86_64`): store read at boot, config save via the web
  interface + reboot, trials (confirm, timeout, revert, kill during the trial), corruption negative
  controls. Also with `QEMU_STORE_BUS=sd` (and `STORE_MIB=4096` for SDHC), `=emmc` (and
  `STORE_MIB=4096`: sector mode), `=ahci`, `=scsi`
  (also `QEMU_SCSI_LUN=3`: no LUN 0) and `=nvme` (also with `nvme.mdts=1`). With
  `QEMU_NIC=igb`: `port.lan0.rx_moderation_us` 0 → 50 → 0 and `tx_moderation_us` 0 → 20 → 0
  applied live, wan0 left at 0 (each state and port the others' control; `null` on
  virtio-net). `port_names` = the ports present (`wan0`,
  `lan0`), plus `lan2` while a save holds `[port.lan2]` (no such NIC), with an "unused" log line;
  control: the next save drops `[port.*]` and the list shrinks back.
  Disk health (docs/disk-health.md): with `=ahci` the store disk reads passed, 31 °C, 1 h, QEMU's
  7 attributes, a boot line, `/api/disk` needs the password, a short self-test lands in the
  self-test log as passed; control `smart_sig=0` (QEMU aborts the SMART commands): no verdict,
  "SMART commands refused", self-test 409, the store still works. On the other buses (the control
  for "no health data"): `disk_health` empty, `/api/disk` `available` false, self-test 409.
  With `=nvme` (`disk_poll_s=2`, a QMP socket, `scripts/lab/qmp-cmd.py`): passed, 50 °C, spare
  0 % of 0 %, a boot line, `/api/disk` shows the controller and its log; a config save raises the
  log's write commands (the log is live); control: still passed after several polls with nothing
  changed; then `qom-set /machine/peripheral/nvme0 smart_critical_warning 4` → failing within
  seconds, "reliability degraded", a `passed -> FAILING` log line; self-test 409 (QEMU has none).
- `scripts/lease-test.sh` (also `LEATOS_ARCH=x86_64`, `QEMU_STORE_BUS=sd`): router + lab client:
  leases listed and resolvable after a power cut (router killed after its periodic save) and after
  `POST /api/reboot`; each one `"restored":true` in `/api/status` (expiry an upper bound) until the
  client asks for it again, then `false`. Negative control `LEASE_TEST_NO_STORE=1`; a restore that
  leaves the flag clear fails the "marked restored" checks.
- `scripts/backup-test.sh` (also `BACKUP_TEST_FROM=aarch64 BACKUP_TEST_TO=x86_64`,
  `QEMU_STORE_BUS=sd`): the full backup (docs/backup.md) of an x86_64 router, restored over HTTP on
  an aarch64 one with an empty store and another WAN MAC (`QEMU_WAN_MAC`): password asked again,
  refusals leave the store empty, power-off restore without a trial, leases / ULA / WireGuard key
  moved, the same backup out again; a reboot restore as a trial, reverted and confirmed. Negative
  controls run inside: the machine's own ULA differs, a `config.toml` import makes another
  WireGuard key, `restore_hold=0` loses the restored leases.
- `scripts/unifi-test.sh` (also x86_64, `QEMU_SMP=4`, `QEMU_NIC=igb`, `QEMU_STORE_BUS`): adopting
  UniFi devices (docs/unifi-devices.md §7). `unifi-tool fake` reaches the router's LAN port 8080
  through QEMU (`QEMU_LAN_USER`). Not adopted by itself; login needed; the key is in the store with
  the answer and in no status, log or console; still adopted after a power cut, and on another
  router after a restore; Forget resets it and removes its key. Newer firmware (§34): said once a list
  of our own (`scripts/lab/firmware-server.py`) has a newer version, asked once per model (controls:
  off, or with an untrusted certificate, nothing is said). Switch ports (§8): nothing sent
  until the config names the device, then VLANs, a port off and the login; a changed uplink port is
  refused; not sent again after a restart. Management network (§9): the fake switch is moved only
  once it hears the router's MAC address in the new VLAN (control: nothing is sent before, nor for
  another host there), which it does once the router's ARP requests are on the wire (control: none
  before), and a confirmation from the old network is not enough. Spanning tree (§32): the default
  (control), a priority, off, a wrong one refused. Control, run inside: with the
  stored keys destroyed the device is not ours. `UNIFI_TEST_MODEL="CODE PORTS POE"` is another
  switch instead (§10): sent nothing until it is allowed, the defaults first, its settings only
  once every port is back (control: one without its link holds them up), PoE off, known after a
  restart. `UNIFI_TEST_TAKE=1`: another controller's switch taken over with its key (§11): nothing
  with a wrong one or before it hears the router (controls), then its port settings at once, its spanning tree
  priority read; a USW Flex (`UNIFI_TEST_MODEL="USF5P 5 4"`) without
  spanning tree settings.
  `UNIFI_TEST_MODEL="U7UKU 0 0"`: an access point (§13), its Wi-Fi networks and clients in the
  status, also after reports about events, which name none (control, by hand: a `Control::inform`
  that keeps nothing of the last report fails it). Then its Wi-Fi from the config (§14): sent
  nothing until there is a country and the mesh link another one hangs on is given (controls),
  then each in its VLAN, which it reports; the passwords in no status,
  config, log or console, kept by a save without them; a renamed network without one is not sent.
  Then its own address to a tagged network (§16), not before it has an address there and answers
  (controls).
  With `UNIFI_TEST_TAKE=1` too: its old Wi-Fi read (§15), one with another encryption or an unknown
  VLAN left out (controls), then saved and sent. With `UNIFI_TEST_RADIO=1` as well: one without a
  cable (§18), sent nothing without Mesh Connect (control), still there after it with it.
- `UNIFI_TEST_GUARD=1 scripts/unifi-test.sh` (2 minutes): others with a device's address, and a
  restart. 60 reports with nothing but its address add no traffic to its history (control: its own
  do); one with the factory key does not make it look reset, and it cannot be adopted; a client kept
  away is let in, twice, after a power cut without a client history, though it is connected, and
  not again at the start after that (control). Fails on kernels from before 2026-12-29.
- `UNIFI_TEST_STAYS=1 scripts/unifi-test.sh` (5 minutes: the sends are a minute apart): an access
  point that does not take the move to another network is sent it three times, then it failed, and
  the page says why. Before 2026-12-29 it was sent again without end.
- `UNIFI_TEST_ROAM=1 scripts/unifi-test.sh` (7 minutes): a client that was heard well at one
  access point and is weak at another one is disconnected there once, after 5 minutes (control: not
  after 4).
- `UNIFI_TEST_CHANNEL=1 scripts/unifi-test.sh` (5 minutes): another channel for an access point whose
  channel others used all day (the record put on the disk by `leatstore data put`): planned, sent at
  night once, kept over a restart; off: the config's. Controls: not by day, not one that is set.
  Then the status light off and on (§29).
- `UNIFI_TEST_WARN=1 scripts/unifi-test.sh` (8 minutes): the problems on the Overview: damaged
  packets and lost links of a port, a restart by itself, a silent device; each once, then over;
  a port blocked by the spanning tree. Controls: that one not at once, what the port counted before, a few more, a restart from the page, 2 minutes of silence.
- `scripts/ntp-test.sh` (x86_64: it has an RTC; `scripts/lab/ntp-cases.py`): a small router per
  case, about a minute. No WAN address and a late datagram to the SNTP port: the CPU stays idle; a
  pool name whose first address is dead: synced to the second; a new server in the config that does
  not answer: the LAN is still served; echo replies "from" the gateway sent on the LAN do not count
  (control: the gateway's own do, in the pool case); an RTC two hours ahead: held, but no WireGuard
  handshake until SNTP answers, then one; an RTC that never reads (`rtc_lab_fail=2:1000000`): at
  most 3 writes; one failed read (`rtc_lab_fail=4:1`): its time is still held; an RTC with a fixed
  phase (`rtc_lab_phase=300`): after a restart the LAN is told it may be 0.55 s off. The kernel
  before 2026-12-30 fails every case.
- `scripts/holdover-test.sh` (x86_64 only: aarch64 has no RTC): the router boots without NTP
  servers on a store whose lease record (version 3, written with `leatstore put --raw`) says its
  RTC was checked against a stratum 2 source an hour ago; it logs that it holds the RTC's time and
  the client gets NTP answers (stratum 4, reference `LOCL`, dispersion ≥ 100 ms, within 5 s of its
  clock) and `time.rtc_hold`. Negative controls `HOLDOVER_TEST_MARK=old` (8 days), `=future` (a
  reset RTC reads before the mark), `=none` (no record).
- `scripts/connection-test.sh` (also `LEATOS_ARCH=x86_64`, `QEMU_ACCEL=tcg`, `QEMU_SMP=4`,
  `QEMU_NIC=igb`): connection quality (docs/connection-quality.md) against
  `scripts/lab/connection-isp.py`, an ISP that delays pings by a schedule: one slow ping (no
  event), the internet slow (`beyond`), the gateway too (`isp`), IPv6 alone dead. Controls
  `CONNECTION_CONTROL=calm`, `=gateway`, `=v4`, `=off` must fail. All of it:
  `scripts/matrix/connection.txt`.
- `scripts/wan-only-test.sh` (also `LEATOS_ARCH=x86_64`, `QEMU_ACCEL=tcg`, `QEMU_SMP=4`,
  `QEMU_NIC=igb`): a router with one NIC, its WAN (`QEMU_NET=wan`), as on a VPS
  (docs/wireguard.md §12). The ISP VM is its WireGuard peer and checks through the tunnel
  (`lab-wanonly`): the web interface, SNTP synced from a server by name, DNS for the peer, a
  session the router starts to a peer by name, and live changes (tunnel address, zone). Negative
  controls `WAN_ONLY_CONTROL=ntp` (ntp and handshake fail), `=dns`, `=live`, and
  `WAN_ONLY_KERNEL=ELF` with a kernel from before 2026-12-15 (all but address and ping fail).
- `scripts/cli-test.sh` (also `LEATOS_ARCH=x86_64`, `QEMU_STORE_BUS=sd`): types into the UART via a
  FIFO on QEMU's stdin. Runs with the RAM log (the other scripts get `log=console` from
  `qemu-run.sh`). x86_64 also types on the PS/2 keyboard through QMP `send-key`
  (`scripts/lab/qmp-type.py`: Shift, a command runs). Negative controls `CLI_TEST_SKIP_SAVE=1`,
  `CLI_TEST_LOG=console`, `CLI_TEST_KBD=0` (`kbd=0`: the keyboard checks fail). `log boot`: the
  banner, the PCI scan, the CLI-ready line, the boot time, nothing from after boot (control
  `CLI_TEST_BOOTLOG=0`: `bootlog=0`, these fail). After the save's reboot, `log prev` and
  `status`: the previous boot #1 ended by the reboot, with its save in the log (control
  `CLI_TEST_PSTORE=0`). `disk`: the
  verdict line with `QEMU_STORE_BUS=ahci`, else "no health data". `dns block`: the save also
  sets `dns.block.deny`; `dns block test` names the entry, "not blocked" for another name, an
  unknown network refused, the status line, `update` without lists (`CLI_TEST_SKIP_SAVE=1`:
  these fail too). Ctrl-C typed right after `log boot`, `leases`, `config show`, `config diff`:
  their end is not printed (each first in full, as the control). A password typed in `config set`
  does not come back with Up, the line after it does. A save on the web page during an edit here:
  `config save` is refused and the page's setting stays; done again, both are stored.
- `scripts/pppoe-test.sh` (also `LEATOS_ARCH=x86_64`): the ISP VM as a PPPoE-only AC, the router
  driven over the CLI: DHCP → PPPoE live (password never printed), PADT at reboot + PPPoE from the
  store, `wan.vlan` changed with the session up (the ISP must see it end, on the old VLAN, within
  8 s: its own LCP echo needs 30 s; IPv6 down with it; the same with another queue type in one
  save), back to DHCP; x86_64 also step 6: PPPoE again, then the ACPI power button over the QEMU
  monitor (`system_powerdown`): PADT, the ISP ends the session, ACPI S5, QEMU exits. Negative
  controls `PPPOE_TEST_SKIP_SAVE=1`, `PPPOE_TEST_POWER_ARGS=power_button=0` (step 6 fails).
  A last boot is rebooted while an upload keeps the NIC's queue full (QEMU's virtio-net sending
  every 10 ms): the ISP still gets the PADT (before 2026-12-29 it was lost, and logged as sent).
- `scripts/vlan-test.sh` (also `LEATOS_ARCH=x86_64`): WAN VLAN changed live through the CLI (lease
  lost when tagged against slirp, regained when untagged; shaper overhead +4 B and back), then a
  static WAN live (10.0.2.50 on slirp, the gateway pings answer) and back to DHCP. Negative control
  `VLAN_TEST_SKIP_SAVE=1`.
- `scripts/live-net-test.sh` (also `LEATOS_ARCH=x86_64`, `QEMU_SMP=4`, `QEMU_NIC=igb`): networks and
  the WAN changed live through the CLI, every frame read with its tag by
  `scripts/lab/live-net-peer.py`. The last RA (router lifetime 0) of a removed VLAN network goes out
  on its own VLAN, never untagged, also when a new network takes its slot in the same save and when
  a network moves and loses IPv6 at once; a new network's RAs never go out untagged; a static WAN
  moved to a VLAN whose gateway has the same address and another MAC pings the new one. MLD reports:
  a moved network or WAN leaves its groups on the old VLAN and joins them on the new one, a removed
  one never leaves untagged. The hosts a moved network leaves behind get its last RA and those on
  the new VLAN its first one at once; a renamed network, or one whose VLAN another takes in the
  same save, sends none (before 2026-12-29 all three went wrong). A second boot takes its IPv6 router from the peer's RA: a WAN moved to
  another VLAN asks for one there. A network that takes another's subnet in the same save has a
  route to it. A host that advertises 300,000 IPv6 addresses (`scripts/lab/nd-flood.py`; 60,000 on
  an emulated CPU) takes no memory. `INVALID` when the networks were not up as the checks need.
  Negative control `LIVE_NET_SKIP_SAVE=1`. On the code before the fixes (2026-12-28) the last-RA
  checks fail with one core (with 4 it depends on timing), the new networks' with `QEMU_SMP=4`, the
  gateway checks always; the taken subnet has no route and the advertisements take 36 MiB.
- `scripts/nic-test.sh` (igb; also `LEATOS_ARCH=x86_64`, `QEMU_SMP=1`, `QEMU_ACCEL=tcg`;
  `scripts/matrix/nic.txt` runs them all): a card that stops sending. Both ports go silent after
  300 frames (`igb_tx_stall=`) while a LAN host pings the router and uploads through it; each must
  be noticed, restarted and send again within 3.5 s, as fast as before (so its interrupts work too),
  with one line in the log. INVALID when a card did not stop. Negative control `NIC_TEST_WATCH=0`:
  no check, both stay silent, FAIL. 2026-12-29: silent for 1.2 to 1.6 s in QEMU; on a real card
  the link takes some seconds more to come back. `NIC_TEST_RESETS=2`: the first two resets do not
  finish, the ports send again after the third (tried 2 and 4 s apart). `NIC_TEST_RESETS=1000`: a
  dead card gets few tries and at most 4 log lines in 20 s, none of them "restarted" (the code
  before 2026-12-30's fix: 37 lines for two cards). Not covered: the Realtek card's and the Pi's own
  port's restart (no QEMU model).
- `scripts/datapath-test.sh` (four cores by default; also `LEATOS_ARCH=x86_64`, `QEMU_NIC=igb`):
  what the datapath may let through for a moment, on the wire (`scripts/lab/datapath-peer.py`). A
  guest's IP fragment with another network's source address does not join that host's datagram
  when it comes before the first one, and a false first one does not end it. With 60,000 tracked
  connections and a flood from the guest VLAN: a zone removed (the others get new numbers) lets no
  packet through with the old zone's rights, a network removed with a trusted one in its slot in
  the same save none as the new network's. Controls inside: the host's own fragments pass, the
  trusted network reaches the LAN. Before the fixes (2026-12-29) every one of these fails, about
  90 and 280 packets of 220,000 got through. INVALID when a change was not applied live or the
  flood was too small.
- `scripts/dns-net-test.sh` (also `LEATOS_ARCH=x86_64`, `QEMU_SMP=4`, `QEMU_NIC=igb`): DNS on
  several networks, every frame read by `scripts/lab/dns-net-peer.py`: an answer counts only on the
  VLAN, at the MAC and from the address it was asked on. A `[[route]]` through one network lies
  around another's subnet; a host with a global IPv6 address asks the router's unique local one, one
  with a link-local address the link-local one. The config's first network has no port here: the
  others still get their own `[[dns.host]] networks` names. A name in `dns.domain`, which no network
  uses. A DHCP client called `wpad` gets no name, one called like a reservation no AAAA under it.
  Controls inside: a host behind the route, an honest client's A and AAAA, a name asked where it is
  not seen. Then mDNS from `iot` to `lan` (reflector and DNS proxy): a lamp's announcement comes on
  the right network although the first one is missing, a DHCP client's name is not taken over by a
  device that announces it, and after a config saved on the console the lamp is still found both
  ways (before: taken over, and forgotten at the save; with the networks numbered by the config
  instead, no announcement at all). Before 2026-12-29 eight of the DNS checks fail.
  INVALID when the networks never came up.
- `scripts/wg-test.sh` (also `LEATOS_ARCH=x86_64`): WireGuard against peers that misbehave
  (`tools/wg-peer`, on the raw WAN link). `packets`: a host behind a peer gets its DNS answer from
  the tunnel address (control: the peer itself), a message in fragments is counted, a flood of
  30,000 handshakes/s (3,000 on an emulated CPU, `WG_TEST_FLOOD`) from one address with a valid
  cookie leaves another peer at least 80 % of its own, malformed inner packets under an outer
  congestion mark crash nothing. `WG_TEST_PART=shaping`:
  7 Mbit/s of small packets through the tunnel, both ways, at a shaper of 5: no more leave (before
  2026-12-29 all of them). `WG_TEST_PART=timers` (4 min): after 180 s a packet starts a
  handshake, a persistent keepalive connects by itself and outlives the key, a name's addresses in
  another order change nothing, a new address gets a handshake. INVALID without the flood, the
  keepalives or the lookups. Before the fixes (2026-12-28) every one of these checks failed.
- `scripts/console-test.sh` (also `LEATOS_ARCH=x86_64`): the serial console next to the web
  interface: a password saved there ends the web sessions (another setting does not), and a save
  during a config trial is refused, so the trial's revert finds the confirmed config. Negative
  control `CONSOLE_TEST_SKIP_SAVE=1` (the session check fails).
- `scripts/dot-test.sh` (also `LEATOS_ARCH=x86_64`, `QEMU_SMP=4`, `QEMU_NIC=igb`; a minute): DNS
  over TLS against servers that misbehave: raw frames with a small TCP and Python's TLS
  (`scripts/lab/dot-peer.py`), one router per part at once (`DOT_TEST_PARTS`). `dead`: an open
  connection the path lost costs one try, not the question. `slow`: one that is only slow to answer
  is kept. `mute`: a server that closes without an answer counts as failing, is not dialled for
  every question, and is used again soon after it answers. `poison`: one that closes at one question
  only still answers the others. `full`: one that stops reading is given up. `noipv6`: with a router on the WAN
  but only a link-local address, an IPv6 server is not dialled. `address`: a changed WAN address
  ends the old connection and the backoff. `ca`: so does the right `dns.tls_ca` (the backoff); a
  second server at the same address is not saved. `clock` (x86_64): an RTC two days late and held
  as the time does not refuse a certificate of today. Negative control `DOT_TEST_CA=0`: the
  servers' CA is not trusted, every part but `ca` is invalid (`ca` ends with the right one saved).
- `scripts/blocklist-test.sh` (also `LEATOS_ARCH=x86_64`, `QEMU_SMP=4`, `QEMU_NIC=igb`; a minute or
  two): blocklist downloads from a server that misbehaves (`scripts/lab/blocklist-peer.py`: DNS,
  HTTPS and NTP on this computer), checked through `/api/status`; one router per part, at once
  (`BLOCKLIST_TEST_PARTS`). `interim`: 1150 1xx heads in one record are refused (before
  2026-12-29: kernel stack overflow, reboot). `wan`: a changed WAN address starts the download
  again. `addresses`: the first of two is dead; control: only a dead one fails. `keep`: a web page
  and a gzip body sent as 200 leave the names in place. `settings`: the right `dns.tls_ca` after a
  wrong one, `refresh_hours` 168 → 1 and an `allow` entry during a download count at once.
  `clock` (aarch64, no RTC): a certificate that expired before NTP answered, the list is fetched
  again; it binds UDP 123 of this computer, so run one of these at a time. Before 2026-12-29 every
  part fails. INVALID when a condition was not reached (no download began, NTP not answered).
- `scripts/mgmt-test.sh` (also `LEATOS_ARCH=x86_64`, `QEMU_SMP=4`, `QEMU_NIC=igb`; a minute): the
  web interface against clients that misbehave, as raw TCP (`scripts/lab/mgmt-peer.py`) on a disk
  slowed to 4 writes/s (`QEMU_STORE_WRITES`); five routers at once, one per part
  (`MGMT_TEST_PARTS`). `clients`: one client holding every connection (a body that never comes,
  answers never taken, also spread over three addresses) keeps nobody out, wrong passwords count
  against who sent them also after another address's aborted handshake, a slow answer ends without a
  reset, non-ASCII text in `Accept-Encoding` crashes nothing. `saves`: an imported password hash
  ends the sessions, a login and a save let in before it but complete after it are refused, the
  owner logs in during a flood of wrong passwords from many addresses, saves that arrive during
  another are all answered, a config too long as TOML is refused. `trial`: no save between a trial's
  save and its reboot. `gone`: the reboot happens although the client left, a second confirm is
  answered. `key`: the router's own WireGuard key as a peer's is refused (the page never sends the
  private key; before 2026-12-29 it was saved, and the next boot ran the defaults), a refused
  config's values are not in the log. Negative control `MGMT_TEST_EVICT=0` (the first two checks
  fail).
  Before the fixes (2026-12-28) each of these failed but the overlapping saves.
- `scripts/net-case-test.sh` (also `LEATOS_ARCH=x86_64`; `scripts/lab/net-cases.py`): peers that
  misbehave towards the router's own services, raw frames, a small router per case, under a minute.
  A DNS client over TCP that never opens its window (`svc` stays idle); a slot of port 53 whose
  handshake once failed (the next client there is not the one cut); 24 truncated upstream answers
  within 2 s (all whole); `dns.tls` saved while a plain TCP query waits (its answer is not taken,
  the query goes to port 853); a PPPoE server whose LCP request holds 740 options (no panic, no
  frame above 1514 bytes); a trial config with an unknown setting (the confirmed one runs, not the
  defaults; control: a good trial). Kernels before 2026-12-30 fail all but the control. x86_64: a
  program that asks the guest agent on COM2 and never reads an answer (`svc` goes on, the next
  program gets its answer; the kernel of 9728ac7 is reset by the watchdog).
- `scripts/boot-test.sh` (also `LEATOS_ARCH=x86_64`; `scripts/lab/boot-cases.py`): machines whose
  memory or cores are not as usual, a small router per case, under a minute. aarch64: PCIe
  registers in the first GiB (`highmem-ecam=off`): boots, finds its card; 64 KiB reserved below
  the top of RAM: the staging area goes below them. x86_64: a CPU without 1 GiB pages gets more
  page tables (TCG lets a 1 GiB page pass, so the crash itself is not seen); a 64 MiB boot module
  at the top of 256 MiB: the staging area is there, the log gives way. Both: core 1 hangs while
  it starts (`smp_lab_hang=1`), then an in-RAM upgrade: x86_64 stops the core first (the next
  kernel sees its counter stand still), aarch64 refuses. The kernel before 2026-12-30 fails
  every case. Also both, which the kernel of 9728ac7 fails: `panic=halt` during the boot stays
  halted beyond the hardware watchdog's 10 s (`fatal_test=boot`); a panic within a panic's report
  restarts without a hardware watchdog (`fatal_test=twice`); QEMU stopped five times for 4.1 to
  4.7 s, the cores' checks spread out (`watchdog_stagger_ms=240`), is no stuck core.
  Since 2026-12-31, which the kernel of d639f6a fails: aarch64: six reserved nodes of two ranges
  each are kept out of the heap (`many_reserved`); a PCIe host whose first bus is 16 boots
  (`high_buses`). x86_64: no 8254 timer: a message that says so (`no_pit`); a CPU the
  firmware lists as absent is not counted (`absent_cpu`); a BAR of 16 GiB is
  mapped in time, and its card, without a driver, has bus mastering off (`big_bar`).
- `scripts/traffic-test.sh` (also `LEATOS_ARCH=x86_64`; `scripts/lab/traffic-cases.py`): the saved
  traffic history, a small router per case, under a minute: one of a newer format, or one that does
  not read, is still on the disk after a boot; what was counted before counting was switched off
  survives a restart within the hour. The kernel of 7229cd7 (2026-12-30) fails every case.
- `scripts/upgrade-test.sh`: the in-RAM upgrade end to end in QEMU (401/422/404 negative controls,
  two chained upgrades, reboot). The first upgrade loads the kernel at its link address, the
  second with `kexec_base=random` elsewhere (docs/uefi-and-pie.md): it must run there, get DHCP
  and serve the API. Negative control `UPGRADE_KEXEC_BASE=` (empty): "runs elsewhere" fails. The
  first upgrade loads the kernel where the old one ran. `LEATOS_BOOT=uefi`: the first kernel boots
  from a `--uefi` image under OVMF, so both upgrades run from a UEFI-booted kernel.
  `LEATOS_ARCH=aarch64`: on QEMU virt (with `LEATOS_BOOT=uefi`: AAVMF, 512 MiB). With more than
  one core (`QEMU_SMP`) every upgraded kernel must bring up as many cores as the first (not under
  HVF, whose PSCI CPU_OFF returns); control: a kernel that does not power its cores off fails it.
  "Booted with gen=N and got DHCP" looks at the last boot only. After each upgrade and the
  reboot, `GET /api/log/prev` must be the kernel before (its boot number, ended by the upgrade
  or the reboot, its own `gen=` in the text); control `UPGRADE_PSTORE=0`. Each upgraded
  kernel's PCI line must say no endpoint had bus mastering on at entry, and no disk may log
  "running at entry" (docs/upgrades.md §6); control `UPGRADE_QUIESCE=0` (`kexec_quiesce=0`).
- `scripts/install-error-test.sh` (x86_64, TCG; `scripts/lab/install-errors.py`): the installer with
  a small install image (`-kernel`, `-initrd`) on a target that fails (QEMU's blkdebug) or holds
  something odd. The partition table, the store header, the only or the newest config slot does
  not read, a config of a newer version or with an unknown setting: refused, nothing written. A
  write that fails for a while: installed on the second try, with the target's config; one that
  keeps failing: the message says the config is lost. The first sector breaks while the data
  partition is made: FAILED, not done. A config just under 64 KiB without a web password stays
  readable; clients kept away from an access point are carried over; a disk that once held the ISO
  and was partitioned since is offered. A command line over 1024 bytes: the boot log warns.
  Controls: a healthy target, `install_keep=0`, the ISO's own partition table. The installer
  before 2026-12-30 fails all but the controls. List: `scripts/matrix/install.txt`.
- `scripts/install-test.sh` (also `QEMU_STORE_BUS=sd`, `=ahci`, `=scsi`; x86_64, TCG): the
  installer ISO as a CD, prompt answered on the console: fresh install (gaps zero, GPT backup
  zero, the data partition in the rest: header bound to the store, its other sectors untouched;
  the disk boots with its config and records its boot in p3), config kept,
  `install_target=` + `install_keep=0` + `install_data=0` (control: no data partition, the
  earlier one's MBR entry gone), an ISO built with `--carry` puts the old disk's config
  and leases on a blank one (control: the fresh install has no leases), the ISO as a disk
  offers no disk. Negative controls: an unlisted address, an unconfirmed trial, a flipped
  module byte: nothing written, target hash unchanged
  (docs/install.md §4).
  `LEATOS_BOOT=uefi`: every case under OVMF (ISO built with `--uefi`; the installer and the
  installed disk must come up through `leatos-efi`; `stick` boots the ISO through its EFI
  partition). The `corrupt` control flips every copy of the install image.
- `scripts/trial-test.sh` (also `LEATOS_ARCH=x86_64`; under a minute, a QEMU per case at once):
  what a trial kernel cannot do itself. Without a network card, or unable to read the store (also
  with a loader that says no `image_trial=`), it reboots after `trial_secs` and is rolled back;
  controls: confirmed kernels stay up. A command line with no room for `image=`: the boot
  partition's kernel runs and the trial stays; an `X-Cmdline` too long gets 422 (control: 900 bytes
  run). aarch64: `kexec_base=` in memory the device tree reserves gets 422 (control: 4 MiB on).
  Before the fixes (2026-12-28) each of these failed. `TRIAL_TEST_KERNEL=elf`: another kernel.
- `scripts/persist-test.sh` (also `QEMU_STORE_BUS=sd`): persistent upgrades, confirm, rollbacks
  (panic, hang, no confirm, revert, kill), `image=golden`, corrupt record. Negative control
  `PERSIST_TEST_CONTROL=no-confirm`. After the panicking trial, the confirmed kernel's previous
  log is the panic (the loader that entered it left the log alone); control
  `PERSIST_TEST_PSTORE=0`. The kernel the loader enters and the one an in-RAM upgrade enters
  find no endpoint with bus mastering on and no AHCI port or NVMe controller running
  (docs/upgrades.md §6: the store disk quiesced, `Pci::stop_bus_masters`); control
  `PERSIST_TEST_QUIESCE=0` (`kexec_quiesce=0`; with `QEMU_STORE_BUS=ahci` / `=nvme` the disk
  line shows up too).

## Measurements

- `scripts/bufferbloat.sh [--label X]`: latency idle vs. under download/upload load, throughput and
  grade. Runs are INVALID if the load failed; results go to `lab/cache/bufferbloat.csv`.
- `scripts/soak-test.sh [--host H] [--hours 72] [--interval 60] [--label X]` (M9): polls
  `/api/status` into `lab/cache/soak-LABEL.csv` and probes the router each sample (DNS upstream,
  cached, blocked with `--block-probe NAME`, NTP, `/api/info`; `--no-probes`). FAIL on:
  - a reboot;
  - a rising heap minimum (first vs. last window after warm-up; the heap less `dns_cached` ×
    `--dns-entry-bytes`, default 900, and less the blocklist set; the report prints the
    per-entry cost fitted to the run, ~940 B on the apu4);
  - a falling free-pool maximum;
  - a probe failing `--probe-fails` (10) samples in a row;
  - a blocklist without a good fetch for `--block-max-hours` (26);
  - the log ring idle for `--log-max-min` (60);
  - new disk media / link errors, or disk health not polled for 2 h;
  - NTP unsynchronised or the IPv6 prefix unbound for over an hour (outside a boot's first hour).

  INVALID without enough forwarded packets, coverage or room for both windows; `--report CSV`
  judges a run so far. At the end it saves the router's log from the data partition next to the
  CSV and counts lines that look like trouble (info only). The load comes from real use (the
  apu4) or another driver. Negative controls: `--controls` builds synthetic runs with one fault
  each (reboot, leak, blocklist growth not subtracted, overdue fetch, stuck log ring, disk error,
  disk polling stopped, NTP lost, prefix lost, failing probes) and checks each is caught while
  a clean run and a growing blocklist pass. Older apu4 CSVs: a synthetic 50 KiB/h leak on
  f097ac2 FAILs (fitted cost 3327 B per entry); on 7896fbb, whose cache filled 123 → 4096
  entries, `--dns-entry-bytes 0` FAILs (+2.1 MB) where 900 PASSes.

## Fuzzing

`cd fuzz && cargo +nightly fuzz run <target> -- -max_total_time=600` (own workspace, nightly;
fuzz/README.md). Run the targets of crates you changed, and `cargo +nightly fuzz build` after
changing a fuzzed crate's API. A crash becomes a host regression test in its crate before the fix.
