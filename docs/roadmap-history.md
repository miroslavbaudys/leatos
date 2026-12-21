# Roadmap history

The full status notes of each milestone, moved out of `docs/roadmap.md` on 2026-12-01 so its
table stays short. Text unchanged, only wrapped; new progress goes into the milestone's own
design doc, with a one-line status in the roadmap.

## M0

**Scope:** Workspace scaffold: aarch64 boot, MMU identity map, PL011 console, DTB discovery, heap,
generic timer, PSCI off, smoke test

**Done when:** `scripts/smoke-test.sh` passes under HVF and TCG

**Status:** ✅ done

## M1

**Scope:** Kernel core: 4 KiB page tables with W^X + WXN and guard pages, separate exception stack,
GICv3 + IRQs, **tickless high-resolution timers** 🎂, async executor with **priority classes** 🎂,
PCIe enumeration + BAR assignment

**Done when:** self-tests pass (sleep accuracy, priorities); W^X and guard-page faults caught; 2×
virtio-net found

**Estimate:** 3–4 wk

**Status:** ✅ done (HVF `wfi` wake-up latency found, see qemu.md)

## M2

**Scope:** virtio-net ×2 (INTx, NAPI-style), **pull-based TX with byte-limited rings** 🎂, bounded
packet pool with **`PacketMeta`** 🎂, smoltcp, DHCPv4 client on WAN, static LAN; **arch-neutral
restructure + unsafe confinement + x86_64 skeleton**

**Done when:** WAN gets a DHCP lease and the gateway answers ping (smoke test)

**Estimate:** 3–4 wk

**Status:** ✅ done (client-VM lab moved to M3; adaptive BQL to M6)

## M3

**Scope:** QEMU lab (Alpine client VM over `-netdev dgram`), DHCPv4 server (`crates/proto-dhcp`),
DNS forwarder/cache/`.home.arpa` zone (`crates/proto-dns`)

**Done when:** `scripts/lab-test.sh`: client gets a lease; `nas.home.arpa`, `router.home.arpa`, the
client's own name and reverse lookups resolve; NXDOMAIN; upstream forwarding; ping

**Estimate:** 4–6 wk

**Status:** ✅ done (ISP VM moved to M4). Follow-up ✅ (2026-11-16): own upstreams (`dns.upstreams`)
and strict DNS over TLS (`dns.tls`, `crates/proto-dot`, docs/dns-over-tls.md, `LAB_DOT=1`); DNS over
TCP from clients ✅ (2026-11-19, QEMU: TCP :53 per network, RFC 7766; lab check with negative control
`dns_tcp=0`)

## M4

**Scope:** ISP VM in the lab; forwarding plane (`crates/fwd`): LPM routes, ARP neighbor cache,
conntrack, NAPT (EIM), stateful firewall, ICMP error generation and translation; **qdisc hook for
all egress** + **pre-NAT flow/host hashes in `PacketMeta`** 🎂

**Done when:** `scripts/lab-test.sh`: HTTP/ICMP through NAT, NATed source seen by the ISP,
traceroute through NAT, 20 connections, firewall blocks WAN→LAN

**Estimate:** 8–12 wk

**Status:** ✅ done. Follow-ups ✅ (2026-11-15/16, docs/config-v2.md): port forwarding (DNAT) with
hairpin, redirects, zone firewall with rules and `reject`, WAN anti-spoofing. IP fragments ✅
(2026-11-18, `fwd::frag`): forwarded through NAT and the firewall with the first fragment's decision
(no reassembly; lab: fragmented ping both ways, negative control `fw_frag=0`); packets and fragments
above the egress MTU without DF are split (RFC 791, `wire::SplitPlan`; lab over PPPoE: `split`
counter, negative control `fw_split=0`)

## M6

**Scope:** **Bufferbloat mitigation:** hybrid idle (timer precision under QEMU/HVF) → CoDel →
FQ-CoDel → **CAKE** (shaper, overhead compensation, COBALT, host isolation, ingress mode, diffserv
tins, ACK filter) in `crates/qdisc`

**Done when:** flent RRUL in the lab: < 10 ms added latency under load, fair per-host sharing

**Estimate:** 6–10 wk

**Status:** ⏳ in progress: hybrid idle ✅, CoDel ✅, shaper ✅ (boot-arg rates, lab-verified), FQ-CoDel
✅ (flow isolation, lab-verified with negative control), CAKE core ✅ (8-way hashing, host isolation,
COBALT/BLUE; default qdisc), per-direction ECN ✅ (real-line A/B done). **Core done (2026-11-09)**;
ingress mode ✅ (2026-11-19, QEMU: the WAN ingress stage shapes the download, so traffic between
networks is no longer held to the download rate; docs/bufferbloat-cake.md §3.4). Tuning deferred to
real hardware (M10): DiffServ tins, ACK filter, rate-aware target, second lab host, repeated-run
measurements (reordered before M5)

## M5

**Scope:** PPPoE WAN, reconnect, MSS clamp; **WAN VLAN tag** (802.1Q, `wan.vlan`, e.g. 848 for some
Czech ISPs; software tag push/pop in packet headroom); **exposes encapsulation overhead** 🎂 (PPPoE 8
B + VLAN 4 B, so `overhead = "auto"` follows the WAN mode)

**Done when:** stable session against `pppoe-server`; survives a PADT; lab ISP VM speaks PPPoE on a
tagged VLAN, with a negative control (untagged or wrong tag: no session)

**Estimate:** 5–7 wk

**Status:** ✅ done in QEMU and on the apu4 (2026-11-15). **WAN VLAN tag ✅ (QEMU, 2026-11-15)**:
`[wan] vlan`/`vlan_pcp`, boot arguments `wan_vlan=`/`wan_pcp=`, software tag at the datapath's two
ends, +4 B WAN shaper overhead, live change restarts the WAN DHCP client; `LAB_VLAN=848
scripts/lab-test.sh` (ISP VM serves on a tagged VLAN only) with negative controls (untagged or wrong
VID: no lease). **PPPoE ✅ (QEMU, 2026-11-15)**: `crates/proto-pppoe` (discovery, LCP + echo
keepalive, PAP, CHAP-MD5, IPCP + DNS, backoff; host tests against a simulated AC, fuzzed),
encapsulation at the datapath's ends, MSS clamp + ICMP frag-needed in `crates/fwd`, +8 B WAN shaper
overhead, `[wan] mode` / `[wan.pppoe]` (password a secret), live switch DHCP ⇄ PPPoE, PADT at
shutdown. `LAB_PPPOE=pap|chap scripts/lab-test.sh` (ISP VM = `pppoe-server` only, also on VLAN 848):
all lab checks through the session plus a reconnect after the ISP ends it; negative controls (wrong
password, `wan_mode=dhcp`, `LAB_PPPOE_KICK=stop`, `LAB_BIG_PING=1465`); `scripts/pppoe-test.sh`
(live switch, reboot keeps it). **On the apu4 against the developer's ISP ✅ (2026-11-15)**: session
up, traffic, switched over the serial CLI (no web/password needed). Open: long-run stability (forced
daily disconnects), bufferbloat run and shaper overhead on the PPPoE line

## M7

**Scope:** IPv6: DHCPv6-PD, RA/RDNSS, v6 firewall (CAKE handles v6 the same way)

**Done when:** client gets a global v6 address and reaches the ISP

**Estimate:** 5–7 wk

**Status:** ✅ done (2026-11-27; on by default, `ipv6=0` turns it off): `docs/ipv6.md` (plan
2026-11-15, revised 2026-11-20). Step 0 ✅ (AAAA rebind protection, Kea pinned for the lab, smoltcp
limits, the ISP's IPv6CP offer logged); step 1 ✅ in QEMU (2026-11-20): `[ipv6]`, a ULA /64 per
network with RAs (SLAAC, RDNSS, DNSSL), DNS and the web interface over IPv6, the zone input policy
for IPv6, `LAB_IPV6=1` with negative controls. Step 2a ✅ (2026-11-20): conntrack generic over the
address family (`Conntrack<A: Addr>`), IPv4 behaviour and cost unchanged (interleaved `ct_bench` and
lab measurements). Step 2b ✅ in QEMU (2026-11-20): IPv6 forwarded with a static WAN prefix (boot
arguments): stateful firewall (inbound blocked), anti-spoofing, ICMPv6 errors incl. Packet Too Big,
CAKE (ECN, ACK filter) for IPv6, `LAB_IPV6=1` WAN side with negative controls. Step 2c ✅
(2026-11-20): IPv6 fragments forwarded without reassembly (`fwd::frag` for both families). Step 3 ✅
in QEMU (2026-11-20): DHCPv6 prefix delegation and the ISP's RA on a DHCP WAN (`net::wan6`,
`proto_dhcp::v6::pd`), live renumbering with deprecated old prefixes; lab ISP with Kea + dnsmasq RA,
prefix change checked. Step 4 ✅ in QEMU (2026-11-20): IPv6 over PPPoE (IPv6CP in `proto-pppoe`, IPv6
in the session, PD over it; lab with pppd + Kea on `ppp0`, reconnect checked). apu4 on the home ISP
(2026-11-20, in RAM): IPv6CP, a /60, clients online over IPv6. Step 5a ✅ in QEMU (2026-11-20): the
WAN's own address from the prefix, the ISP's IPv6 DNS servers, the prefix kept across reboots, RA
source in status. Step 5b ✅ in QEMU (2026-11-20): IPv6 firewall rules and pinholes by interface
identifier, AAAA names for DHCP clients, IPv6 upstreams/DoT/NTP/routes, mDNS over ff02::fb. apu4:
b3079ef persisted with IPv6 in the stored config (2026-11-20). IPv6 bufferbloat run on the apu4 ✅
(2026-11-20: A+/A+, same as IPv4). 72 h soak with IPv6 on ✅ (2026-11-22 → 25, the M9 soak). On by
default ✅ (2026-11-27; `[ipv6]` always written, so a rollback keeps it). Optional later: stateful
DHCPv6

## M8

**Scope:** Persistence (virtio-blk), SNTP, watchdog, panic → reboot, serial CLI, then HTTP UI

**Done when:** config survives a reboot

**Estimate:** 4–6 wk

**Status:** ✅ done (2026-11-14). Design in `docs/config-and-storage.md` (2026-11-14);
`crates/config-store` ✅ host-tested (A/B slots, power-cut tests); `crates/config` ✅ (schema v1,
validation, TOML); kernel loads one `Config` at boot ✅; virtio-blk store in QEMU ✅ (2026-11-14):
config read at boot, `GET`/`POST /api/config` saves and reboots into it, `tools/leatstore`,
`scripts/store-test.sh` on both arches; web config pages ✅ (2026-11-14): form, import/export,
confirm-or-revert trials for LAN/management changes; SD driver ✅ (2026-11-14): `drivers::sdhci`
(PIO), store partition in `build-image.sh`, passes the store test in QEMU, reads on the apu4. Saves
apply live (shaping, DHCP, DNS; trials reboot) ✅; boot arguments movable into the config
(`--config`, "Use values in effect") ✅. On the apu4 ✅ (2026-11-14): config from the SD store, saves
written and kept across a reboot. SNTP ✅, watchdog ✅, panic → reboot ✅ (2026-11-14,
`docs/watchdog-and-time.md`): `crates/proto-sntp` + `net::ntp` (lab-checked against the ISP's ntpd,
with a negative control); cross-core software watchdog + hardware timer (QEMU i6300esb on both
arches; AMD FCH on the apu4, verified on hardware: petting, reset after a hang, reset cause
reported); panics and exceptions reboot (`panic=halt` to debug); smoke cases `panic`, `wdt-task`,
`wdt-hw` with negative controls. Serial CLI ✅ (2026-11-14): `crates/cli` + `kernel/src/cli.rs`
(status, leases, config show/set/unset/diff/save, reboot), `scripts/cli-test.sh` on both arches and
SD, checked on the apu4 over serial. **M8 done**. Serial console follow-up ✅ (QEMU + apu4,
2026-11-15): UART RX interrupt (PL011; COM1 through the IOAPIC) into a ring, so pastes survive the
16-byte FIFO; input line redrawn after log output; log messages go to a RAM log after boot (`log`
command, `log=console`)

## M9b

**Scope:** **x86_64 port**: PVH boot (QEMU `-kernel`; multiboot2 for hardware bootloaders in M10),
ACPI (MADT/MCFG/FADT/`\_S5`), local APIC, TSC + LAPIC one-shot timer, MSI-X, 16550, IDT/TSS (see
safety-and-portability.md §3)

**Done when:** same smoke tests pass on QEMU q35

**Estimate:** 4–6 wk

**Status:** ✅ done (2026-11-09): smoke tests and the full lab pass with an x86_64 router (TCG);
Limine replaced by PVH for QEMU, LAPIC one-shot instead of TSC-deadline (apu4 has none)

## M10

**Scope:** **PC Engines apu4b4 bare metal** (AMD GX-412TC, 4× Jaguar 1 GHz, 4 GB, **4× Intel
i211AT** GbE (PCI ID 8086:1539), coreboot + SeaBIOS, serial console only): Limine BIOS boot from
USB/SD/mSATA, **`igb` NIC driver** from the Intel datasheet (i211 first, i210 shares the driver;
i211 has 2 RX + 2 TX queues and no NVM flash; descriptor rings, MSI-X, **BQL-style TX limit** 🎂,
unsafe confined to the driver module), hybrid idle off (spin window 0), per-packet CPU cost
measured. **Several LAN ports:** shaping LAN egress no longer equals shaping the download, so this
needs a **WAN ingress shaping stage** 🎂 (CAKE ingress mode) and a LAN model: **software bridge**
with MAC learning across the LAN ports, **VLAN-aware** (per-port tagged/untagged membership, e.g.
one trunk to a managed switch or AP), **one router interface per VLAN** (own subnet, DHCP pool, DNS;
main / guest / IoT), **firewall zones** between them (guest → internet only, IoT cannot reach main),
all VLANs behind **one shared WAN shaper** so CAKE's host fairness spans every network; tags in
software first (works on virtio, testable in the lab), i211 tag offload later

**Done when:** leatos routes on the apu4 between modem and LAN: smoke and lab checks on hardware,
real-line `bufferbloat.sh` with CAKE at the line rate, VLAN separation checked in the lab and on
hardware (with a negative control: a guest client must fail to reach main), no hidden NIC queue
(ring bytes bounded), 72 h soak

**Estimate:** 8–12 wk

**Status:** ⏳ in progress: **igb driver ✅ on QEMU (2026-11-10)**: QEMU's 82576 (`QEMU_NIC=igb`)
passes smoke + full lab on aarch64 (INTx) and x86_64 (MSI-X); i210/i211 IDs wired, untested on
hardware. Boot image ✅ in QEMU (2026-11-14): `scripts/build-image.sh` (MBR + FAT32 + Limine BIOS,
Multiboot2 entry next to PVH), SeaBIOS → Limine → leatos smoke-tested (`LEATOS_BOOT=limine`).
**First boot on the apu4 ✅ (2026-11-14)**: coreboot ACPI/MCFG (64 buses), spurious PIC IRQ 7 fixed
(PICs remapped to 224–239), all four i211 found, wan0 link 1000/full, DHCP lease and gateway ping on
the real line. **Management web interface + in-RAM upgrade ✅ (QEMU)**: `net::mgmt` (status page/API,
upload, reboot), `upgrade` + `arch::kexec` (x86_64), `scripts/upload.sh`,
`scripts/upgrade-test.sh`; `lan=` boot argument. **Persistent upgrades ✅ (QEMU, 2026-11-14)**
(docs/upgrades.md): kernels stored in the store's `images` area as trials, the boot partition's
kernel enters them (`upgrade::boot`), confirm or automatic rollback (panic, hang, no confirm, power
cut), `upload.sh --persist`, `scripts/persist-test.sh` (virtio + SD, 1 and 4 cores, negative
control). **Networks + zones ✅ (QEMU, 2026-11-15)** (docs/config-v2.md): router interfaces per VLAN
on `lan0` (own subnet, DHCP pool), firewall zones (forwarding between them, input policy), all
behind the one LAN qdisc; web Networks/Firewall pages; `LAB_GUEST=1 scripts/lab-test.sh` with
negative control `LAB_GUEST_ZONE=lan`. Rules and port forwards with hairpin ✅ (QEMU, 2026-11-15);
firewall polish ✅ (2026-11-16): `reject` answers (RST / port unreachable), a new policy ends the
tracked connections it refuses, ICMP errors about forwarded connections find their shard; **On the
apu4 as the home router ✅ (2026-11-15/16)**: three networks (untagged + VLANs 2 and 3 through a
managed switch), PPPoE on VLAN 848, port forward reachable from outside, NTP redirect, hairpin,
persistent upgrades, isolation (a client on the no-internet iot zone gets a lease, no internet;
firewall drops counted). What is left of the config/LAN work is listed in docs/config-v2.md ("What
is left"): static WAN ✅ in QEMU (2026-11-18), DNS hosts with split-horizon views ✅ in QEMU
(2026-11-18, docs/dns-views.md); WAN ingress shaping ✅ in QEMU (2026-11-19: CAKE ingress stage for
the download, LAN egress unshaped; lab `lan to guest` with negative control `shape_ingress=0`);
routed LAN ports ✅ in QEMU (2026-11-19: `lan1`/`lan2`, a network per port, moved live; `LAB_PORTS=1`
with negative control `LAB_PORTS_NET=lan0`); then (if wanted) the software bridge across the LAN
ports with per-port membership. Next: per-packet cost

## M11

**Scope:** **Multicore** (the apu4 has 4 Jaguar cores; only core 0 runs today). **Step 1, services
split** (useful on one core too): DHCP server, DNS forwarder and the web interface leave the `net`
task and run as `Priority::Service` tasks, connected to the datapath by bounded, drop-when-full
channels for router-local packets only (forwarded packets never wait outside the qdisc 🎂); the CPU
graph gets a real datapath/services split. **Step 2, SMP bring-up**: secondary cores (aarch64 PSCI
`CPU_ON`; x86_64 INIT-SIPI-SIPI with a real-mode trampoline below 1 MiB), per-core stacks with guard
pages, per-core TSS/GDT slot, per-core data (`TPIDR_EL1` / GS base), per-core GICR/LAPIC and timer
comparator, per-core executor queues with pinned tasks and a **cross-core wakeup IPI**, NIC IRQ
affinity. **Step 3, one datapath core per direction** 🎂: core A = WAN RX → LAN qdisc/TX (download),
core B = LAN RX → WAN qdisc/TX (upload), each CAKE instance owned by exactly one core; conntrack/NAT
shared between the two (sharded locks or ownership by direction), each port's RX and TX on different
cores (built: one queue pair per NIC, shared under a lock; docs/smp.md); services on a third core.
Not RSS across many cores: one CAKE per direction must see every flow

**Done when:** smoke + lab pass with `QEMU_SMP=1` and `=4` on both arches (TCG too); a check shows
each direction's datapath on its own core (per-core CPU graph) and services on another; latency
under load no worse than single-core; on the apu4, forwarded throughput with CAKE measured single-
vs. dual-core at the line rate and unshaped

**Estimate:** 6–9 wk

**Status:** ✅ done (2026-11-14). Step 1 ✅ (2026-11-14): `net` (datapath) and `svc` (services) tasks
share only `net::shared`; lab checks the per-task CPU split. Step 2 on aarch64 ✅ (2026-11-14): PSCI
`CPU_ON`, per-core stacks/GICR/timers/run queues, wake IPI, `svc` on core 1, `cores=`; smoke + lab
pass with `QEMU_SMP=4` (HVF, TCG, igb). Step 2b x86_64 ✅ (2026-11-14): INIT-SIPI-SIPI trampoline via
the boot page tables (W^X kept), per-core TSS/GDT/GS/LAPIC, cores parked (INIT) before an in-RAM
upgrade; smoke, Limine, lab and upgrade-test pass with `QEMU_SMP=4`. Step 3 ✅ (2026-11-14):
`dp_down`/`dp_up` direction tasks on cores 0/1, services on core 2; lab checks split + placement
(negative control `cores=2`); all suites pass with 1, 2 and 4 cores. apu4 measured (2026-11-14,
docs/bufferbloat-cake.md): A+ both; 90/18 costs 33 % of one core, or 21 % (download core) + 13 %
(upload core). Follow-ups ✅: NIC interrupts to the RX core (x86 MSI-X, aarch64 IROUTER), 16
forwarder shards (no shared lock between directions)

## Mac integration

**Scope:** **Mac integration** (`scripts/mac-lab.sh`: Mac on leatos's LAN;
`scripts/mac-internet.sh`: Mac's real IPv4 internet through leatos, WAN bridged on Wi-Fi)

**Done when:** both `--check` runs pass on the developer's MacBook

**Status:** ✅ done

## M12

**Scope:** **WireGuard server** (docs/wireguard.md): `crates/proto-wg` (sans-IO Noise_IKpsk2,
cookies, transport, replay window, timers; host tests vs. boringtun, fuzzed), `wg0` link with its
own zone, decrypt before the forwarder on `dp_down`, **encrypt on dequeue from the WAN qdisc** on
`dp_up` so CAKE sees the flows inside the tunnel 🎂 (per-packet shaper overhead), handshakes in
`svc`, `[wireguard]` config with secrets, web page with peer configs

**Done when:** `LAB_WG=1 scripts/lab-test.sh`: an outside peer reaches the router, the LAN and the
internet through the tunnel, with negative controls (wrong key, `allowed_ips`, replay, zone);
latency stays low with a bulk transfer in the same tunnel; on the apu4 a phone on mobile data
reaches the LAN

**Estimate:** 4–6 wk

**Status:** ✅ done (2026-11-29; QEMU and the apu4): design 2026-11-18, refreshed 2026-11-29; step 1
done 2026-11-29: `crates/proto-wg` (boringtun interop, fuzzed), apu4 `wg_bench` 32.5 µs / 1420 B,
2.3 ms / handshake: go for 90/18 (not gigabit); step 2 done 2026-11-29: `[wireguard]` schema,
validation, secrets, key generation; step 3 done 2026-11-29: tunnel link without a port
(`LinkKind`), no behaviour change; step 4 done in QEMU 2026-11-29: `net/wg.rs`, `LAB_WG=1` with 4
negative controls (also PPPoE, x86_64 SMP igb, TCG); step 5 done in QEMU 2026-11-29: CLI status, DNS
for and of the peers, web page with peer configs and QR codes made in the browser; step 6 on the
apu4 2026-11-29 (f097ac2): a laptop outside reaches the router page (10.99.0.1), the LAN and the
internet through it, no errors; replay check in `LAB_WG` with control `LAB_WG_REPLAY_OFF=1` and
CAKE-in-the-tunnel check (pings 0.5 ms vs 8.4 ms bulk) with control `wg_flows=0` (8.0 ms)
2026-11-29; the WAN overflow drops seen under full-tunnel load on the apu4 are the known many-flows
issue, not the tunnel (`LAB_UPLOAD=16`: plain 43, through the tunnel 46; docs/bufferbloat-cake.md).
Later: AAAA names and DNS over TCP for peers, site-to-site routes, an IPv6 outer header

## M13

**Scope:** **KVM / Proxmox VE guest** (docs/proxmox.md): entropy in VMs (virtio-rng, RDRAND off
Jaguar), KVM timer defaults (spin window, TSC from CPUID), orderly shutdown on the ACPI power
button, QEMU guest agent over ISA serial (`crates/proto-qga`), PCI without MCFG (`i440fx`), ports by
MAC, VM image + setup guide; later screen console, virtio-scsi, `EVENT_IDX`, i350/igc for
passthrough

**Done when:** leatos routes in a Proxmox VM: smoke + lab with `QEMU_ACCEL=kvm`, real-line
`bufferbloat.sh` comparable to the apu4, clean shutdown and IPs shown through the Proxmox GUI

**Estimate:** 4–8 wk

**Status:** 📝 planned (2026-11-24); Proxmox's q35 device layout emulated (`QEMU_PROXMOX=1`,
2026-11-28): install-test (`virtio0`, `sata0`) and x86_64 lab pass behind its bridges; step 6 ✅ in
QEMU (2026-11-28): ports by MAC (`[port.<name>] mac`, `config::assign_ports`, trial on change),
`LAB_PORT_PINS=1` + `LAB_NIC_SWAP=1` (control: swap alone fails); UEFI (`bios: ovmf`) via M18 ✅ in
QEMU (2026-11-30): smoke, lab, upgrade and install tests under OVMF, the Proxmox layout under OVMF,
the screen console on the GOP framebuffer; Secure Boot not supported (`leatos-efi` unsigned: the
guide must say `pre-enrolled-keys=0`, Proxmox's default unchecked); step 1 ✅ in QEMU (2026-11-30):
virtio-rng (`rng0`, never waited for under its 1 KiB/s limit) and RDSEED / RDRAND off Jaguar, smoke
case `rng` (controls `SMOKE_RNG=0`, `-cpu max,-rdrand,-rdseed`); step 3 ✅ in QEMU (2026-11-30): ACPI
power button (fixed event, polled, no `SMI_CMD`) → leases saved, PADT, S5; smoke `power-button`
(SeaBIOS, OVMF, Limine, Proxmox layout) and `pppoe-test.sh` step 5 (control `power_button=0`); step
4 ✅ in QEMU (2026-11-30): QEMU guest agent on COM2 (`agent: 1,type=isa`, `crates/proto-qga` + fuzz
target `qga`: ping, interfaces, osinfo, fsfreeze, `guest-shutdown`; exec / file / password refused),
smoke `qga` (control `qga=0`); step 5 ✅ in QEMU (2026-11-30): PCI over the legacy config ports
without MCFG (`QEMU_MACHINE=pc` = i440fx: smoke, lab, store pass; control `pci_ports=0`); tier 3
step 8 ✅ in QEMU (2026-11-28): the console on noVNC's screen (Limine framebuffer, 182x50) and its
PS/2 keyboard into the CLI; the apu4 boots unchanged with it (4bc7445, 2026-11-28; serial lines for
no framebuffer / no i8042 not yet read); no real Proxmox / KVM run yet. ✅ Closed 2026-12-04: first
real host 2026-12-02 (N100, Proxmox VE 9.3: smoke + lab under KVM, SeaBIOS and OVMF, setup guide
followed end to end; step 2: spin window 0 under KVM, boot-time cross-core counter check, TSC
frequency from CPUID or kvmclock); 2026-12-03: virtio-net ~0.2 → ~2.3 Gbit/s under KVM (step 10),
bufferbloat A+ on an emulated bloated line and the real ISP behind the apu4, the guest agent on
virtio-serial (Proxmox's default) and virtio-scsi (step 9) checked on the host; 2026-12-04: the
counter check repeated hourly at run time (`counter_check_s=`, smoke boot case, control
`counter_skew_ns=`). Moved to Later: `VIRTIO_F_EVENT_IDX` (virtio-drivers 0.13 ignores
`set_dev_notify` with it and re-arms `used_event` on every pop, and its `should_notify` does not
handle index wrap: an own virtqueue first), i350 / igc for passthrough (step 11)

## M14

**Scope:** **Router-local stack: smoltcp for TCP only** (docs/local-stack.md): sans-IO DHCPv4 client
(`proto_dhcp::v4::client`), the WAN on `Medium::Ip` with ARP / ND in the datapath (no neighbor hints
left), a router-local UDP path in `svc` (DNS, DHCP, DHCPv6, SNTP, mDNS; headers via `fwd::wire`, out
through `Datapath::send_local`), ICMP echo and IGMP / MLD in `fwd`; smoltcp trimmed to `medium-ip` +
`socket-tcp`

**Done when:** lab suites pass with smoltcp built with only `medium-ip`, `proto-ipv4/6`,
`socket-tcp`; DHCP WAN renew / rebind / NAK in the lab with negative controls; on the apu4 a day per
step against the previous build, then a soak

**Estimate:** 6–10 wk

**Status:** ⏳ in progress: step 1 ✅ (2026-11-26, host + fuzz: `proto_dhcp::v4::client`, in the
kernel since step 2b); step 2a ✅ in QEMU (2026-11-26: static WAN IP-only, the datapath answers its
ARP / ND, `wan_medium=eth` fallback, lab `wan arp` with negative control; not yet on the apu4, which
runs PPPoE); step 2b ✅ in QEMU (2026-11-26: DHCP WAN IP-only, `net::wan4` = `v4::client` over the
router's own UDP (`net::local`, `fwd::udp`); lab: bound + `LAB_WAN_LEASE=60` renewal, negative
controls `wan_medium=eth`, `LAB_WAN_LEASE_STOP=1`); fallbacks removed 2026-11-26 (`lan_medium=eth`,
`wan_medium=eth`, the neighbor hints, `arp_hints=`, `wan_hints6=`, `neigh-cache-256`,
`medium-ethernet`, smoltcp's DHCP socket; first-contact control now `neigh_pending=0`); the whole
migration goes to the apu4 at once after the soak; steps 3–5 ✅ in QEMU (2026-11-26: DNS, DHCP
server, DHCPv6, SNTP, mDNS on `net::local` (PPPoE send path too); ICMP echo, the gateway pinger,
IGMP / MLD reports (`net::groups`) ours; smoltcp built with `medium-ip`, `proto-ipv4/6`,
`socket-tcp` only); UDP to unbound router ports dropped silently instead of smoltcp's protocol
unreachable (2026-11-27, lab `unbound udp`); apu4 ✅ (2026-11-27: 1e506ad / 7a0be73 in RAM, §6 checks
passed: PPPoE + IPv6CP, DNS UDP/TCP v4/v6, DHCP, RA, mDNS, ping, WAN silent; the per-step days
skipped deliberately; persisted with M15, 25.8 h of soak without a FAIL, stopped 2026-11-28 for a
bench); left: a full 72 h soak (with M15); step 0 = docs/lan-neighbors.md to the end

## M15

**Scope:** **Own router-local TCP, smoltcp removed** (docs/own-tcp.md): sans-IO `crates/proto-tcp`
(RFC 9293 states, RFC 6298 RTO, MSS, bounded out-of-order store, zero-window probes, RFC 5961, RFC
6528 ISN) driven by `svc` over `net::local`; DNS over TCP, the DoT client and the web interface
moved to it one at a time; addresses and routes kept only in `LocalLink`; other IP protocols to the
router dropped silently; no fallback boot argument (reflash or the other slot)

**Done when:** every lab suite passes without smoltcp in the kernel; transfers survive 5 % loss
(with validity check); blind-RST and closed-port checks with negative controls; `tcp` fuzz target
clean; kernel upload time measured against smoltcp; on the apu4 a day in RAM, an upgrade over the
new TCP, then `--persist` and a 72 h soak

**Estimate:** 4–6 wk

**Status:** ⏳ steps 1–5 ✅ in QEMU (2026-11-27): `crates/proto-tcp` (host tests incl. smoltcp
interop, fuzz target `tcp`), `fwd::tcp`, the kernel without smoltcp (`HostIf` = `LocalLink` +
`proto_tcp::Tcp`), mgmt / DNS over TCP / DoT on it; lab checks: web page byte-exact, closed port RST
(control `tcp_rst=0`), other protocols dropped (control `LAB_OTHER_PROTO=17`), `LAB_TCP_LOSS=N`
relay (control 100); kernel upload (5.6 MB, TCG) 40 s with smoltcp → 1.07 s; blind RST
`LAB_TCP_RST=blind` (control `exact`). apu4: 7896fbb persisted 2026-11-27 (slot B seq 26, uploaded
over the new TCP); TIME-WAIT fix aaa0f7c; soak stopped 2026-11-28 at 25.8 h without a FAIL (0 pool
failures, 72.7 M forwarded) to bench 37b07f0; 4bc7445 persisted 2026-11-28 (slot B seq 28). Left: a
full 72 h soak

## M16

**Scope:** **Installer** (docs/install.md): a Limine hybrid ISO (CD in a VM, `dd` to a USB stick)
loads leatos plus the install image as a Multiboot2 module; `install` mode writes it to a disk
leatos has a driver for (virtio-blk, SD, new **AHCI** driver for the apu4 mSATA and Proxmox SATA)
after a console confirmation, keeping the target's config; extent image format (zeros for unlisted
sectors, hash checked); store ID + `store_id=` so two leatos disks never mix

**Done when:** `install-test.sh` (ISO as CD and USB stick, virtio-blk + AHCI targets, negative
controls); a Proxmox VM installed from the GUI; the apu4 installed to mSATA from a stick

**Estimate:** 3–4 wk

**Status:** ⏳ in progress: step 1 ✅ in QEMU (2026-11-28): boot module (Multiboot2 / PVH) kept out of
the heap and mapped read-only, `crates/install-image` + `leatstore install-image`, checked at boot
(controls: flipped byte, `module_carve=0`); step 2 ✅ in QEMU (2026-11-28): `install=1` mode (disk
list, PCI address typed or `install_target=`, write + read-back, config kept, `install_keep=0`),
`build-image.sh --iso` (Limine hybrid ISO), `scripts/install-test.sh` on virtio-blk and SD
(controls: unlisted address, unconfirmed trial, flipped byte). step 3 ✅ in QEMU
(2026-11-28): `drivers::ahci` (one disk per port, `<PCI address>/<port>`, polled, driver-owned DMA
buffers), `QEMU_STORE_BUS=ahci` for store-, lease-, cli-, persist- and install-test, the installer
skips its own ISO on a SATA disk.
step 4 ✅ in QEMU (2026-11-28): store ID in the header (bytes 280..288, no layout bump), `store_id=`
from `build-image.sh`'s `limine.conf`, the installer refuses a second disk with the image's ID.
Step 5 (apu4) started 2026-11-28: SeaBIOS boots the hybrid ISO from a USB stick; FCH SATA 00:11.0
(AHCI 1.3, port 0 = mSATA slot, port 1 = SATA connector) found; the Transcend mSATA is faulty (no
signature, also under Linux), so AHCI got Linux's recovery steps and register logs (35a8366). Next:
install to a new mSATA SSD, boot order; the SD card gets a store ID only when reflashed

## M17

**Scope:** **Ports from what is detected** (docs/dynamic-ports.md): still at most 4 ports (`wan0`,
`lan0`–`lan2`), but one cap everything derives from (compile-time asserts for the limits that do
not), names from bring-up, NICs beyond the cap logged, configured ports the box lacks reported,
`/api/status` `port_names` = detected ∪ configured, `igb_itr_us=` on detected ports only; raising
the cap is later work (§5)

**Done when:** lab with 3 LAN NICs (aarch64 INTx, x86_64 MSI-X, igb and virtio, `QEMU_PROXMOX=1`):
every port named, a network on `lan2` routes; negative controls: a 5th NIC reported unused,
`igb_itr_us=` adds no phantom ports; the apu4 unchanged

**Estimate:** 3–5 d

**Status:** ✅ done in QEMU (2026-11-28; nothing to deploy: the apu4 keeps its 4 ports, names and
order, checked by the default lab layout). Steps 1–2: one cap `config::MAX_PORTS` = 4 with
`PORT_NAMES`, compile-time asserts (`PortSet`, MSI-X vectors), NICs past the cap logged, `[port.*]`
for missing ports logged unused, `port_names` = present ∪ stored, `igb_itr_us=` on present ports;
store-test checks with control. Step 3 ✅ in QEMU (2026-11-28): `LAB_LAN_PORTS`, `LAB_PORTS=1` with
lan1, lan2 and a 5th NIC (controls `LAB_PORTS_NET=lan0`, `LAB_PORTS_EXTRA=0`), aarch64 / x86_64, igb
/ virtio, `QEMU_PROXMOX=1`; found and fixed: polled disks interrupting on a NIC's shared INTx line
hung the boot (`Pci::disable_intx`); on Proxmox a 5th passthrough NIC is scanned first (needs ports
by MAC). Step 4 ✅ in QEMU (2026-11-28): checked in Chrome with 3 LAN ports and 1; fixed the
networks' port menus (built before the first status, they held only lan0 and their own port) and
three "the LAN port" texts. Step 5 ✅: docs. Raising the cap: docs/dynamic-ports.md §5 (not planned)

## M18

**Scope:** **UEFI boot and a position-independent kernel** (docs/uefi-and-pie.md): the kernel
relocates itself in `boot.S` (x86_64 + aarch64, RELRO kept read-only), `boot-image` accepts `ET_DYN`
at a chosen base (`kexec_base=`), arm64 Image header, own UEFI stub `leatos-efi` (x86_64 + aarch64)
handing over Multiboot2 info, aarch64 `kexec`, UEFI images and installer ISO; groundwork for real
aarch64 hardware

**Done when:** the current tests pass with the PIE kernel; smoke + lab + upgrade boot at a random
base under OVMF and AAVMF; each relocation check has its negative control

**Estimate:** 5–7 wk (+ per aarch64 board)

**Status:** ⏳ steps 1–6 done in QEMU (2026-11-30), step 7 (first aarch64 board) deferred: no board
chosen; step 6 ✅ in QEMU (2026-11-30): installer ISO boots on UEFI (`build-image.sh --iso --uefi`:
El Torito EFI + EFI partition), installs a BIOS + UEFI image, `LEATOS_BOOT=uefi` install-test (all
cases, CD and USB stick); step 5 ✅ in QEMU (2026-11-30): `leatos-efi` on aarch64 (AAVMF), aarch64
`kexec` (PSCI CPU_OFF, MMU-off trampoline), the kernel takes Multiboot2 info on aarch64, high BARs
moved into reach; found: SPSel at entry, boot only on affinity 0, active SGIs after CPU_OFF; HVF
never restarts a core after CPU_OFF (QEMU bug); step 4 ✅ in QEMU (2026-11-30): `leatos-efi` (x86_64
UEFI loader, `build-image.sh --uefi`), OVMF smoke, upgrade- and lab-test, Proxmox layout, GOP
framebuffer (control `SMOKE_UEFI_FIRMWARE=bios`), kernel at the start of the largest free region (1
MiB under OVMF has 7 MiB), kexec loads where the old kernel ran, secrets masked; step 3 ✅ in QEMU
(2026-11-30): aarch64 static PIE (`adr_l`, relocation with the MMU off + stale lines invalidated),
arm64 Image header (smoke `image`: boots at +30 MiB via QEMU's Linux loader), DTB kept out of the
heap (`BootInfo::keep`), boot map from the DTB's RAM (4 GiB boots); step 2 ✅ in QEMU (2026-11-30):
`LoadPlan::rebase`, `kexec_base=` (an address or `random`), upgrade-test runs the second kernel
elsewhere (control `UPGRADE_KEXEC_BASE=`); step 1 ✅ in QEMU (2026-11-30): x86_64 kernel is a static
PIE that relocates itself in `boot.S` (2624 `R_X86_64_RELATIVE`), patched data read-only
(`relro_self_test`, smoke `fault-relro`; controls: data in `.data`, pass skipped), PVH + Limine take
`ET_DYN`, `boot_image` accepts it; not on the apu4 (its boot-partition loader refuses `ET_DYN`, §6)

## M9

**Scope:** Hardening: fuzzing all parsers and qdisc, conntrack stress tests, 72 h soak test; CAKE
**autorate** for variable-rate links

**Done when:** no leaks or panics over 72 h

**Estimate:** ongoing

**Status:** ⏳ started (2026-11-19). Conntrack stress ✅ (host): a new connection that finds the table
full or its shard's NAT ports taken early-drops a sampled connection that is not assured
(`EVICT_SCAN` slots, the one closest to expiry), so a scan or SYN flood no longer locks other hosts
out; TCP counts as established only after the handshake's last ACK (a SYN flood to an answering port
forward used to pin 2 h entries); NAT port search steps through the shard's own ports; `expire`
without allocation; tests: flood with survivors, SYN flood to a forward, NAT port exhaustion,
200k-step churn with invariants, all failing with early drop off; `/api/status` `early_drops`, CLI
`status`. Per-host limit ✅: one initiator holds at most `conn_per_host=` connections (default a
quarter of the table) across the shards (keyed buckets in the shared `Budget`), beyond it its own
unassured ones are early-dropped, else drop reason `host-limit`. Expiry cost ✅ (QEMU): `ct_bench=1`
times a full one-shard table at boot (release, HVF: pass 13 µs with nothing expired, but removing
all 16k took 4.8 ms with the lock held on the datapath task), so a pass now removes at most
`EXPIRE_PER_PASS` = 256 (74 µs), expired connections wait invisible (`lookup_live`) and
early-droppable; `/api/status` `conntrack_pass_us`. Heap fragmentation ✅ (QEMU, 2026-11-22): on the
apu4 the pass slowed from 75 to 1186 µs over a day at a flat connection count: the first-fit
linked-list allocator walks every free hole on each alloc and free. `heap_bench=N` (HVF, 20000
holes): list alloc+free 72 ns → 62 µs, pass 56 → 1703 µs; `talc` (now the default, `heap=list` =
control) 82 → 82 ns, pass 59 → 57 µs with 20001 fragments counted. Every alloc/free timed
(`/api/status` `heap`, `housekeeping_us`, soak CSV); apu4 numbers after the soak. Soak script ✅:
`scripts/soak-test.sh` (CSV of `/api/status`; reboot, heap-minimum and pool-maximum checks with
negative controls; INVALID without load or coverage). Fuzzing ✅: `fuzz/` (own workspace, `cargo
+nightly fuzz`, fuzz/README.md), 17 targets (18 with `dhcp_client`, M14, 2026-11-26): `fwd`,
`pppoe`, `dns`, `dhcp6`, `sntp`, `http`, `dhcp`, `mdns`, `qdisc`, `ack_filter`, `boot_image`, and
since 2026-11-22 `cli`, `config` (seeds in `fuzz/seeds/config`), `store`, `dns_tcp` (framing moved
to `proto_dns::tcp`), `auth`, `dot`; stateful ones generate operations (packets with valid checksums
over the configured addresses, replies to what the code just sent) and check invariants (NAT keeps
checksums valid, replies only to askers, qdisc conservation and limits, DHCP addresses unique, mDNS
only along rules, config round trips, a planned store write becomes current); negative control: a
checksum-update bug is caught by `fwd` in < 2 min. Long runs (2026-11-22, overflow checks on):
`pppoe` 36 M, `dhcp6` 71 M, `dns` 10 M, `fwd` 24 M runs in 40 min each, the six new ones 30 min each
(0.9–51 M runs), clean; `store` found a sequence-number overflow (a record at `u64::MAX` silently
ignored every later save), fixed with a regression test. Security audit ✅ (QEMU/lab, 2026-11-22;
docs/security-audit.md: threat model, attack surface, findings): CSRF via cached Basic credentials
and DNS rebinding refused (Host/Origin check), DHCP pool exhaustion (DECLINE, offer reclaim, address
index, pool ≤ 4096), web lockouts (per-source login backoff, PBKDF2 budget, a slot always free),
router client ports silent to scans and a random DNS upstream port per query, stored hashes ≤ 100000
PBKDF2 iterations, the DoT crypto glue reviewed with rejection tests for every signature algorithm;
WAN parsers reviewed, no remote panic found; each fix with host tests and lab checks with negative
controls. Deferred: signed kernel upgrades; accepted: the PPPoE password in clear on the SD card.
**72 h soak on the apu4 ✅ (2026-11-22 12:25 → 11-25 12:25, 457cb97, home traffic): no leak, no
reboot**: 4310 samples (none missed), 503 M packets forwarded, no pool allocation failure or early
drop, free pool 7936 → 7936, conntrack pass max 144 µs (was 1186 µs on the list allocator), CPU max
55.4 °C. The heap check first said FAIL: one +1.6 MB step (+8.6k allocations at a flat connection
count) on the second evening, then flat for 41 h at 4x the traffic; that was the DNS cache filling
to its 4096-entry cap (serve-stale keeps entries; `dns.cached` = 4096 after the run), and with the
baseline after the fill the heap minimum moved +13 KiB (PASS). The soak script now logs `dns_cached`
and starts the heap baseline once the cache is full (negative controls: a 50 KiB/h leak and a cache
full from the start still FAIL, a cache still filling is INVALID). Audit fixes on the apu4 since the
2026-11-27 deploys. Housekeeping expiry ≤ 32 per shard without allocation (37b07f0, apu4 2026-11-28:
conntrack pass max 48 µs, housekeeping max 347 µs in the first hour). Open: a 72 h soak of the
current build (4bc7445), `ct_bench` and the PBKDF2 cost on the apu4, autorate
