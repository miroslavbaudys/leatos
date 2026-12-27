# LeatOS

A home and small-office router written in Rust as a **bare-metal unikernel**: no
Linux underneath. It is built around keeping latency low under load
(bufferbloat), with **CAKE** shaping on upload and download.

> A *leat* is an open channel that carries water to a mill wheel at a steady,
> controlled rate.

**Status:** a one-person project, under heavy development. It runs on real
hardware: the PC Engines apu4, and a Raspberry Pi CM4 with a PCIe network card.
Expect breaking changes.

## Features

- **WAN:** DHCP, PPPoE (PAP/CHAP, RFC 4638 MTU), static; 802.1Q VLAN tag
- **LAN:** several networks (VLANs or their own routed ports, no bridge),
  DHCPv4 server with leases kept across reboots and pool-exhaustion defences,
  static routes (option 121)
- **Forwarding:** NAT (NAPT), zone firewall with rules, port forwards, redirects,
  hairpin, IP fragments, MSS clamping, WAN anti-spoofing
- **IPv6** (on by default, `[ipv6] enabled`; on or off per network):
  DHCPv6 prefix delegation on DHCP and PPPoE (IPv6CP) WANs, prefix kept
  across reboots, a ULA and a global /64 per network with RAs (SLAAC, RDNSS,
  DNSSL), unused parts of the prefix unreachable (no loop through the ISP),
  stateful firewall with pinholes by interface identifier, anti-spoofing,
  ICMPv6 errors incl. Packet Too Big, fragments, CAKE for both families,
  DNS/NTP/DoT over IPv6, AAAA names for DHCP clients, mDNS over `ff02::fb`
- **WireGuard:** a server for phones and laptops (own zone, or one per peer), with
  names in DNS for the peers and the web interface over the tunnel; CAKE sees the
  flows inside the tunnel (encryption on dequeue from the WAN qdisc)
  ([docs/wireguard.md](docs/wireguard.md)); site-to-site without NAT, peers by name
  ([docs/wireguard-site.md](docs/wireguard-site.md)); a network's internet traffic
  sent through a peer, e.g. a VPS
  ([docs/wireguard-uplink.md](docs/wireguard-uplink.md))
- **One network port is enough** for a WireGuard gateway, e.g. on a VPS (tested in QEMU,
  not yet at a provider)
- **Queueing:** CAKE (default), FQ-CoDel or CoDel; shaped upload and a shaped
  download stage, ECN; short waits also with many uploads at once
  ([docs/bufferbloat-cake.md](docs/bufferbloat-cake.md))
- **Connection quality** (off by default): notes when the internet was slow or lost,
  and the likely cause: the router, a full line, the ISP or beyond
  ([docs/connection-quality.md](docs/connection-quality.md))
- **Traffic per device** (off by default): how much each device used over 24 hours, 7 or
  30 days; no packet inspection, and never with whom
  ([docs/traffic.md](docs/traffic.md))
- **UniFi switches and access points without a controller** (off by default): LeatOS finds
  them, adopts them after a click, or takes them over from a UniFi controller without a reset,
  and sets switch ports (VLANs, PoE), Wi-Fi networks, channels and mesh links from its own web
  page; the devices keep their stock firmware, and the page says when there is a newer one.
  Tested models: USC-8, USW Lite 8 PoE, USW Flex,
  U6 Pro, UK Ultra ([docs/unifi-devices.md](docs/unifi-devices.md))
- **DNS:** caching forwarder with prefetch and serve-stale, DNS over TCP,
  DNS over TLS upstream, a fresh random upstream port per query, local names
  under `home.arpa` with split-horizon views; mDNS reflector and DNS-SD
  discovery proxy (browsing other networks' services over unicast DNS)
- **DNS blocklists:** lists from URLs fetched over HTTPS (hosts and adblock
  formats, e.g. OISD), a local allow / deny list, per network; the set is kept
  on disk, so blocking starts at boot before the WAN is up
  ([docs/dns-blocklists.md](docs/dns-blocklists.md))
- **Storage:** a power-fail-safe store for config, DHCP leases and two kernels (A/B), which
  older installs can enlarge in place for bigger kernels ([docs/upgrades.md](docs/upgrades.md)
  §8); a data partition on the rest of the disk for the blocklist set, traffic history and a log
  that survives reboots, created from the web page or the CLI
  ([docs/data-partition.md](docs/data-partition.md)); disk health from SMART and NVMe logs;
  virtio, AHCI, NVMe, SD and virtio-scsi disks
- **Own network stack:** ARP / ND, UDP, TCP (web interface, DNS over TCP,
  DNS over TLS), ICMP echo, IGMP / MLD and the DHCP client are LeatOS's own
  sans-IO code; no host stack
- **Time:** SNTP client, NTP server for the networks, a hardware clock where the
  board has one
- **Multicore:** download, upload and services on their own cores; hardware and
  cross-core watchdogs
- **Management:** web interface (with a live WAN throughput chart), CLI on
  the serial console or on the screen and keyboard (framebuffer console, PS/2
  keyboard: a Proxmox noVNC console works), config in TOML with trial changes
  that revert unless confirmed, kernel upgrades over HTTP with rollback, the
  log readable across reboots, CPU load, clock and temperature
- **Full backup:** one file with the config, its secrets and the DHCP leases, to
  restore on the same or another board, x86_64 or aarch64 (tested in QEMU); it is not
  encrypted, so keep it private ([docs/backup.md](docs/backup.md))
- **Network cards:** virtio-net, Intel i210 / i211 (and QEMU's 82576), Realtek RTL8111H
  ([docs/realtek-nic.md](docs/realtek-nic.md)), the Raspberry Pi 4's built-in port; cards
  interrupt by MSI-X on both architectures ([docs/msi-x-arm.md](docs/msi-x-arm.md))
- **Boot:** BIOS (Limine, Multiboot2) and UEFI (LeatOS's own loader, `leatos-efi`) on x86_64
  and aarch64; the kernel is position independent and relocates itself wherever a loader puts
  it ([docs/uefi-and-pie.md](docs/uefi-and-pie.md)); the Raspberry Pi's own firmware; in-RAM
  kernel upgrades on both architectures (not on the Pi: stored upgrades only); an installer
  ISO that boots on BIOS and UEFI, as a CD or a USB stick
- **Hardening:** silent to scans from the WAN (no RST, no port unreachable),
  DNS-rebinding and cross-site request refusals and per-source login backoff
  on the web interface, a security audit
  ([docs/security-audit.md](docs/security-audit.md)), 38 fuzz targets

IPv6 (M7), WireGuard (M12), the installer (M16), DNS blocklists (M21) and the data partition
(M22) are done and tested on real hardware; LeatOS also runs as a KVM / Proxmox VE guest (M13,
on a real Proxmox host). In progress ([docs/roadmap.md](docs/roadmap.md)): UEFI boot and a
position-independent kernel (M18; done in QEMU under OVMF and AAVMF, real UEFI hardware is
left); NVMe storage (M20; done in QEMU and Proxmox, a real NVMe disk is left); the Raspberry Pi
4 / CM4 (M27; a CM4 boots LeatOS from its eMMC and routes 941 Mbit/s between its own port and a
card in the IO board's PCIe slot, 800 / 800 Mbit/s shaped with CAKE; a run of hours under load
is left); UniFi devices (M32; tried on the real models listed above, some functions so far only
in QEMU).

## Web interface

Served by the router itself, one page with no external resources. The screenshots show demo
data (documentation addresses, made-up devices), not a real network.

![Overview: WAN, live throughput, latency under load, CPU per core](docs/images/ui-overview.png)

<table>
<tr>
<td><img src="docs/images/ui-firewall.png" alt="Firewall rules, one opened for editing"></td>
<td><img src="docs/images/ui-clients.png" alt="DHCP clients with their IPv6 addresses"></td>
</tr>
<tr>
<td><img src="docs/images/ui-shaping.png" alt="Traffic shaping: the CAKE queues"></td>
<td><img src="docs/images/ui-wireguard.png" alt="WireGuard server and peers"></td>
</tr>
<tr>
<td colspan="2"><img src="docs/images/ui-unifi.png" alt="A UniFi switch: its ports with networks, PoE and traffic, and the last 24 hours"></td>
</tr>
</table>

## Platforms

| Platform | How |
|---|---|
| QEMU aarch64 `virt` (HVF on Apple Silicon) | `cargo krun` |
| QEMU x86_64 q35 | `cargo krun-x86` |
| PC Engines apu4 (4× Intel i211) | `scripts/build-image.sh` → SD card image (Limine + Multiboot2); `--iso`: the installer, e.g. onto the mSATA disk |
| Raspberry Pi CM4 on its IO board (WAN: the built-in port; LAN: an Intel i210 or Realtek RTL8111H card in the PCIe slot) | `scripts/pi-image.sh` → eMMC image ([docs/raspberry-pi.md](docs/raspberry-pi.md) §4) |
| QEMU Raspberry Pi 4B (no network) | `QEMU_MACHINE=raspi4b cargo krun` |
| Proxmox VE (KVM) | `scripts/proxmox-create.sh` prints the `qm` commands for a VM ([docs/proxmox.md](docs/proxmox.md)) |
| A Proxmox VE q35 VM's layout (emulated) | `QEMU_PROXMOX=1` with `QEMU_DISK=` an image, or `QEMU_CDROM=` the installer ISO (`scripts/build-image.sh --iso`) |
| QEMU x86_64 q35 with UEFI (OVMF) | `scripts/build-image.sh --uefi` (boots on BIOS and UEFI), then `QEMU_FIRMWARE=uefi QEMU_DISK=` the image; installer ISO: `--iso --uefi` |
| QEMU aarch64 `virt` with UEFI (AAVMF) | `scripts/build-image.sh --arch aarch64`, then `LEATOS_ARCH=aarch64 QEMU_FIRMWARE=uefi QEMU_DISK=` the image |

## Building

Needs Rust (edition 2024) and QEMU. Use the cargo aliases, never `build.target`:

```sh
cargo kbuild            # aarch64 kernel → target/aarch64-unknown-none/debug/leatos
cargo krun              # boot it in QEMU (Ctrl-A X quits)
cargo kbuild-x86        # x86_64 kernel
cargo kbuild-efi        # the UEFI loader, BOOTX64.EFI (kbuild-efi-a64: BOOTAA64.EFI)
cargo test              # host tests for the sans-IO protocol crates
scripts/smoke-test.sh   # boot, faults, panic, watchdogs in QEMU
scripts/lab-test.sh     # client VM + router + ISP VM: DHCP, DNS, NAT, firewall, …
```

## Testing a change

Which tests a change needs is listed in
[tests-by-change.md](.claude/skills/verify-change/tests-by-change.md), how each one works in
[docs/lab-tests.md](docs/lab-tests.md). CI runs the host tests, clippy and the builds; the QEMU
tests are run by hand, several at once with `scripts/test-matrix.sh`.

With [Claude Code](https://claude.com/claude-code), the repository's `verify-change` skill does
this: it picks the tests from the diff, runs them and reports what was not covered. It loads by
itself when Claude Code is opened here, or type `/verify-change`.

## Layout

- `kernel/`: the unikernel (`arch/` holds all CPU-specific code; `unsafe` is
  denied except in modules that opt in with a reason)
- `efi/`: `leatos-efi`, the UEFI loader (x86_64 and aarch64)
- `crates/`: `no_std`, sans-IO protocol and logic crates (DHCP, DNS, PPPoE,
  forwarding, CAKE and other qdiscs, config, store, …), `forbid(unsafe_code)`
- `tools/leatstore`: host tool for store and data partition images
- `tools/unifi-tool`: finds and adopts UniFi devices from a computer, without the router
- `fuzz/`: cargo-fuzz targets
- `web/`: the web interface's sources, built into one page
- `scripts/`: running, testing, images and upgrades
- `.claude/skills/`: skills for Claude Code
- `docs/`: design notes ([architecture](docs/architecture.md),
  [bufferbloat and CAKE](docs/bufferbloat-cake.md),
  [NIC interrupt moderation measured on the apu4](docs/igb-interrupt-moderation.md),
  [safety and portability](docs/safety-and-portability.md), …)

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option.
