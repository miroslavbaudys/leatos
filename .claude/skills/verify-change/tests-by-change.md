# Which tests to run after which change

Every row that matches the change applies. What each test covers, its options and its negative
controls: `docs/lab-tests.md`. A new test, driver or feature gets its row here.

`smoke`, `lab`, `store-`, … stand for `scripts/smoke-test.sh`, `scripts/lab-test.sh`,
`scripts/store-test.sh`, …; `LAB_ACK=1` alone means
`LAB_ACK=1 scripts/lab-test.sh`; "TCG" means
`QEMU_ACCEL=tcg`; "igb" means `QEMU_NIC=igb`; "x86_64" means `LEATOS_ARCH=x86_64`; "fuzz `x`"
is `cd fuzz && cargo +nightly fuzz run x -- -max_total_time=600`.

Every QEMU test also takes `QEMU_ACCEL=tcg`, `QEMU_SMP=4`, `QEMU_NIC=igb`, `LEATOS_ARCH=x86_64`
where the table asks for them. Always: `cargo kcheck-x86`; for crates you changed, `cargo test`,
`cargo clippy` and their fuzz targets.

| Change | Run |
|---|---|
| any network code | `lab-test.sh`, also with TCG |
| boot, MMU, IRQ, timer, drivers | `smoke-test.sh`, also with TCG |
| memory layout (`mm/`, `boot_image::ram`), `smp::start`, kexec refusals | `boot-test.sh` (both arches), `upgrade-test.sh` |
| arch, boot, IRQ, timer, PCI, drivers | `boot-test.sh` (both arches); smoke + lab with `LEATOS_ARCH=x86_64` |
| executor, timer, IRQ, smp, arch, datapath | smoke + lab with `QEMU_SMP=4` (HVF and TCG) |
| aarch64 GIC (`gicv2`, `gicv3`, `irqchip`), IRQ entry | smoke, lab and aarch64 upgrade-test with `QEMU_ACCEL=tcg QEMU_SMP=4` (GICv2), smoke with HVF (GICv3) |
| MSI receivers (`arch/aarch64/msi.rs`), MSI-X, `pci.rs` | the row above, lab with `QEMU_NIC=igb QEMU_SMP=4`; smoke control `QEMU_ACCEL=tcg QEMU_GIC=3` (no receiver) must fail; the BCM2711's only on the board |
| device tree (`crates/devtree`, `platform/dtb.rs`), aarch64 boot, spin table, PM power | `boot-test.sh`; smoke (HVF; TCG `QEMU_GIC=2`; `SMOKE_CASES=raspi` and its controls), `LEATOS_BOOT=uefi LEATOS_ARCH=aarch64` smoke, aarch64 upgrade-test; fuzz `dtb` |
| x86 boot, linker scripts | `LEATOS_BOOT=limine scripts/smoke-test.sh` |
| igb driver, `crates/nic-common`, datapath | smoke + lab with `QEMU_NIC=igb`; `nic-test.sh` (also x86_64, `QEMU_SMP=1`, TCG, `NIC_TEST_RESETS=2` and `=1000`) and its control `NIC_TEST_WATCH=0` |
| Realtek driver (`drivers/rtl8168.rs`, `crates/rtl8168`) | no QEMU model: the Proxmox host's free port passed through (docs/realtek-nic.md §7, §10); fuzz `rtl8168` |
| datapath, VLAN, zones, services | `LAB_GUEST=1` (also `QEMU_SMP=4`, `QEMU_NIC=igb`, x86_64, TCG) |
| datapath, ports, tasks, NICs | `LAB_PORTS=1` (also `QEMU_SMP=4`, `QEMU_NIC=igb`, x86_64) |
| neighbors, ARP, device, datapath | `LAB_NEIGH=1` (also `QEMU_SMP=4`, `QEMU_NIC=igb`, x86_64) |
| routes, DHCP, datapath | `LAB_ROUTES=1` |
| IPv6, DNS, services, device, datapath, zones | `LAB_IPV6=1` (also `QEMU_NIC=igb`, x86_64, `QEMU_SMP=4`, TCG) |
| DNS, DoT, TCP, firewall, `svc` | `LAB_DOT=1` (also x86_64, TCG) |
| WireGuard (`net/wg.rs`, `crates/proto-wg`), datapath, `svc` | `wg-test.sh` (all parts: `WG_TEST_PART=shaping`; `=timers` takes 4 min); `LAB_WG=1` (also `LAB_PPPOE=pap`, x86_64 + `QEMU_SMP=4` + igb, TCG) and its controls |
| `svc`, services, WireGuard, DNS, NTP on a router with one NIC | `wan-only-test.sh` (also x86_64, `QEMU_SMP=4`, `QEMU_NIC=igb`) and its controls |
| DNS, zones, services | `LAB_DNS_VIEWS=1`, `dns-net-test.sh` (also x86_64, `QEMU_SMP=4`, `QEMU_NIC=igb`) |
| DNS blocking (`proto_dns::block`, `resolver`, `cache`, `net/blocklist.rs`) | `LAB_BLOCK=1` (also x86_64) and its controls `LAB_BLOCK=0`, `LAB_BLOCK_LISTS=0`, `blocklist-test.sh`, `cli-test.sh`; fuzz `dns`, `blocklist` |
| upstream DNS servers (`proto_dns::upstream`, `resolver`, `net/dot.rs`) | `LAB_DNS_SERVERS=fail`, `=slow` and `=outage`, `LAB_DOT=1 LAB_DNS_SERVERS=fail` and `=outage`, `LAB_IPV6=1`, and their controls; fuzz `dns` |
| DNS over TLS connections, their clock and addresses (`net/dot.rs`, `crates/proto-dot`) | `dot-test.sh` (also x86_64, `QEMU_SMP=4`, `QEMU_NIC=igb`) and its control, `LAB_DOT=1` (also x86_64, TCG), `holdover-test.sh`; fuzz `dot` |
| connection quality (`net/connection_quality.rs`, `crates/connection-quality`), the router's pings (`net::local`) | `connection-test.sh` (also x86_64, TCG) and its controls |
| traffic per device (`net/traffic.rs`, `crates/traffic`, `take_traffic`), housekeeping | `traffic-test.sh` (also x86_64), `LAB_TRAFFIC=1` (also x86_64, `QEMU_SMP=4`, `LAB_PPPOE=pap`) and its controls: `scripts/matrix/traffic.txt`; fuzz `traffic` |
| mDNS, services, multicast | `LAB_MDNS=1` and `LAB_MDNS_RULES=0`, `dns-net-test.sh` (also x86_64); fuzz `mdns` |
| HTTPS downloads (`net/https.rs`, `proto_http::client`) | `blocklist-test.sh` (also x86_64; part `clock`: one at a time), `LAB_BLOCK=1` (also x86_64) and `LAB_BLOCK=1 LAB_BLOCK_CA=0`, `unifi-test.sh`; fuzz `http_client` |
| UniFi devices, switch ports, Wi-Fi (`net/unifi*.rs`, `crates/unifi-*`), DNS names of the router, zone services | `LAB_UNIFI=1` (also x86_64, TCG) and its control, `unifi-test.sh` (also x86_64, `QEMU_SMP=4`, igb, `UNIFI_TEST_MODEL`, `UNIFI_TEST_TAKE`, `UNIFI_TEST_RADIO`, `UNIFI_TEST_WARN=1`, `UNIFI_TEST_GUARD=1`, `UNIFI_TEST_STAYS=1`, `UNIFI_TEST_ROAM`, `UNIFI_TEST_CHANNEL=1`): `scripts/matrix/unifi.txt`; fuzz `unifi_proto`, `unifi_control` |
| the router's own TCP (`crates/proto-tcp`, `svc::poll_stacks`) | `LAB_TCP_LOSS=5` (control `=100`), `LAB_TCP_RST=blind` (control `=exact`), `LAB_DOT=1`, `dot-test.sh`, `mgmt-test.sh`, `blocklist-test.sh`, `upgrade-test.sh`; fuzz `tcp` |
| qdisc, classification | `LAB_ACK=1`, also with `LAB_IPV6=1`, and its control `LAB_ACK_FILTER=0` |
| qdisc, queue limits, packet pool | `LAB_SWARM=1` |
| ingress shaper (`qdisc::shaper`), datapath ingress | `LAB_FLOOD=1` (control `LAB_ROUTER_ARGS=ingress_failsafe=0`) |
| DNS over TCP (`net/dns_tcp.rs`, `net/dns_up_tcp.rs`), trial configs (`config.rs`) | `net-case-test.sh` (also x86_64), `LAB_TCP_RST=blind`, `store-test.sh`, `trial-test.sh`; fuzz `dns_tcp`, `dns` |
| PPPoE, config apply, `svc` | `net-case-test.sh`, `pppoe-test.sh` (also x86_64), `LAB_PPPOE=pap scripts/lab-test.sh` |
| console saves next to the web interface: sessions, config trials | `console-test.sh` (also x86_64) and its control |
| web interface connections, logins, saves, trials, reboots (`mgmt.rs`, `proto_http::{api, slots}`, `auth::Throttle`; logins also `store-test.sh`, `lab-test.sh`), what a save refuses (`Config::unusable`) | `mgmt-test.sh` (also x86_64, `QEMU_SMP=4`, `QEMU_NIC=igb`) and its control `MGMT_TEST_EVICT=0`; fuzz `http`, `config` |
| networks and zones applied (`Datapath::apply`), IP fragments (`fwd::frag`), receive path | `datapath-test.sh` (also x86_64, `QEMU_NIC=igb`); fuzz `fwd` |
| networks or the WAN changed live, link placement (`LinkShared`), RAs, neighbors, multicast groups, `wan6` | `live-net-test.sh` (also x86_64, `QEMU_SMP=4`, `QEMU_NIC=igb`), smoke `boot` with `QEMU_SMP=4` (`link self-test`) |
| the WAN's IPv6 (`net/wan6.rs`, `proto_dhcp::v6`) | `LAB_IPV6=1` (also `LAB_GUEST=1`, x86_64 igb, `LAB_PPPOE=pap`, and with `LAB_PPPOE_KICK=silent`), controls `LAB_RA_MTU=0`, `LAB_IPV6_PD=0`; fuzz `dhcp6` |
| VLAN, config apply, `svc` | `vlan-test.sh` (also x86_64), `LAB_VLAN=848 scripts/lab-test.sh` |
| store, virtio-blk, config loading, mgmt | `store-test.sh` (also x86_64, `QEMU_STORE_BUS=sd`, `=ahci`), `disk-error-test.sh` |
| disk errors: `drivers::Disk`, `store.rs`, `datapart.rs`, the histories' saving | `disk-error-test.sh` (also x86_64, `QEMU_STORE_BUS=ahci`, `=scsi`, `=nvme`) |
| SD / eMMC driver (`drivers/sdhci.rs`) | `QEMU_STORE_BUS=sd scripts/store-test.sh` (and `STORE_MIB=4096`), `QEMU_STORE_BUS=emmc` store- (also `STORE_MIB=4096`), lease-, cli-test; smoke `raspi` (control `SMOKE_EMMC_BUS=/bcm2835-sdhost/sd-bus`) |
| `pi-image.sh`, `build-image.sh`, the Pi's boot files | smoke `raspi` (needs mtools), `LEATOS_BOOT=limine` smoke, `LEATOS_BOOT=uefi LEATOS_ARCH=aarch64` smoke |
| AHCI driver | `scripts/matrix/disk.txt`; `QEMU_STORE_BUS=ahci` disk-error-, store-, lease-, cli- (also x86_64), persist-, install-test |
| NVMe driver (`drivers/nvme.rs`, `crates/nvme`) | `scripts/matrix/disk.txt`; `QEMU_STORE_BUS=nvme` disk-error-, store- (also x86_64, `QEMU_EXTRA="-global nvme.mdts=1"`), lease-, cli-, persist- (also mdts=1), install-test (also `LEATOS_BOOT=uefi`), `LEATOS_BOOT=uefi` smoke (both arches); fuzz `nvme` |
| virtio-scsi driver | `QEMU_STORE_BUS=scsi` disk-error-, store- (also `QEMU_SCSI_LUN=3`), lease-, cli-, persist-, install-test (x86_64; also `QEMU_PROXMOX=1`, `LEATOS_BOOT=uefi`) |
| data partition (`config_store::data`, `datapart.rs`, the store probe) | `data-test.sh` (also x86_64, `QEMU_STORE_BUS=ahci`), `store-test.sh`; fuzz `data` |
| a bigger store (`config_store::enlarge`, `storage enlarge`) | `enlarge-test.sh` (also x86_64, `QEMU_STORE_BUS=nvme`), `data-test.sh`; fuzz `data` |
| DHCP, store, `svc` | `lease-test.sh` (also x86_64, `QEMU_STORE_BUS=sd`) |
| full backup (`crates/backup`, `net/backup.rs`), `LeaseStore`, `StoreOp` | `backup-test.sh` (also `BACKUP_TEST_FROM=aarch64 BACKUP_TEST_TO=x86_64`); fuzz `backup` |
| RTC, `wallclock`, NTP, lease record | `ntp-test.sh`, `holdover-test.sh` and its controls, `lab-test.sh` (x86_64) |
| the Pi's RTC (`rtc.rs`, `drivers/bcm2835_i2c.rs`, `crates/pcf85063`) | smoke `raspi` (TCG `QEMU_GIC=2`; control `SMOKE_RTC_BUS=1`), holdover-test; fuzz `rtc` |
| the Pi's fan and I2C bus (`fan.rs`, `i2c.rs`, `crates/emc2301`) | smoke `raspi` (TCG `QEMU_GIC=2`; controls `SMOKE_FAN_BUS=1`, `QEMU_APPEND=fan=0`); fuzz `fan`; the curve only on the board |
| the Pi's upgrades, mailbox, temperature (`upgrade.rs`, `smp` start order, `drivers/rpi_firmware.rs`, `cputemp.rs`, `boot-image`) | smoke `raspi` (control `QEMU_APPEND=image=golden`), smoke (HVF, TCG GICv2, x86, both UEFI), upgrade-test (both arches, UEFI), persist-, cli-test; on the board: a trial in the eMMC's store, its rollback, `reboot default` |
| PCIe host and non-coherent DMA (`drivers/bcm2711_pcie.rs`, `crates/bcm2711-pcie`, `mm/dma.rs`, `pci.rs`) | smoke + lab with `QEMU_ACCEL=tcg QEMU_NIC=igb` and `dma_uncached=1` (`QEMU_APPEND`, `LAB_ROUTER_ARGS`), smoke `raspi`, aarch64 upgrade-test; the controller only on the board |
| crashes and the watchdog (`fatal.rs`, `watchdog.rs`, `drivers/watchdog.rs`) | smoke `panic wdt-task wdt-hw` (both arches), `boot-test.sh` (both arches), `persist-test.sh` |
| the Pi's watchdog and RNG (`arch/aarch64/watchdog.rs`, `drivers/rng200.rs`) | smoke `raspi` (its hang test needs QEMU ≥ 11.2; before it on the CM4: `fault-hang`, `cores=1 watchdog_secs=10`), smoke (both arches: `wdt-*`); the RNG only on the board |
| `tools/leatstore` | `cargo test -p leatstore`; store-, data-, backup-, unifi-, trial-, install-error-test; reading or writing a disk: a scratch image attached as one (`hdiutil attach -nomount`) |
| console, CLI, config, `svc`, keyboard | `cli-test.sh` (also x86_64, `QEMU_STORE_BUS=sd`) |
| screen, framebuffer, Multiboot2 header | `LEATOS_BOOT=limine` smoke; `QEMU_PROXMOX=1` + `-device VGA` and a disk image: screendump (docs/proxmox.md §8) |
| trial kernels, the loader's command line, kexec placement (`upgrade.rs`, `boot_image::place`, `arch/*/kexec.rs`) | `trial-test.sh` (also x86_64), `upgrade-test.sh` (both arches, `QEMU_SMP=4`), `persist-test.sh`; fuzz `boot_image` |
| mgmt, upgrade, kexec, store, watchdog, boot, x86 NIC path | `upgrade-test.sh`, `persist-test.sh` (also `QEMU_STORE_BUS=sd`) |
| installer (`install.rs`, `crates/install-image`), `leatos-efi` (`efi/`), the command line's length limit | `scripts/matrix/install.txt` (`install-error-test.sh`, install-test, UEFI smoke with `efi-files`); fuzz `install_image`, `boot_image` |
| installer, boot module, heap layout, store probe, `build-image.sh` | `install-test.sh` (also `QEMU_STORE_BUS=sd`, `=ahci`, `=nvme`, `LEATOS_BOOT=uefi`) |
| `efi/`, `boot-image` (efi, multiboot2, x86), `kexec`, boot | `LEATOS_BOOT=uefi` smoke- and upgrade-test (also `LEATOS_ARCH=aarch64`), `LEATOS_BOOT=limine` smoke, `kclippy-efi[-a64]` |
| aarch64 kexec, smp, GIC | `LEATOS_ARCH=aarch64 scripts/upgrade-test.sh` (also `QEMU_ACCEL=tcg QEMU_SMP=4`: cores after upgrade) |
| `virtio-drivers` version, `mm/dma.rs`, how a virtio driver notifies | `scripts/matrix/virtio.txt`; speed under KVM: `proxmox-bench.sh forward`, old kernel against new |
| PCI, bridges, Proxmox / VM layout | `QEMU_PROXMOX=1` install-test (virtio, ahci), lab with `LEATOS_ARCH=x86_64` |
| PCI config access, ACPI MCFG | smoke + lab + store-test with `LEATOS_ARCH=x86_64 QEMU_MACHINE=pc` (control `QEMU_APPEND=pci_ports=0`) |
| guest agent (`net/qga.rs`, `crates/proto-qga`, COM2) | smoke `qga` (`LEATOS_ARCH=x86_64`, also `QEMU_PROXMOX=1`, `QEMU_MACHINE=pc`, `LEATOS_BOOT=uefi`; control `QEMU_APPEND=qga=0`), `LEATOS_ARCH=x86_64 scripts/net-case-test.sh`, fuzz `qga` |
| power button, ACPI, shutdown path | smoke `power-button` (`LEATOS_ARCH=x86_64`, also `LEATOS_BOOT=uefi`, `QEMU_PROXMOX=1`), `LEATOS_ARCH=x86_64 scripts/pppoe-test.sh` |
| disk health (`disk_health.rs`, AHCI SMART, `crates/ata`, `crates/nvme`, `crates/disk-health`) | `QEMU_STORE_BUS=ahci` and `=nvme` store-test (their controls run inside) and cli-test (also x86_64), store-test on virtio (the "no health data" control), fuzz `ata`, `nvme` |
| disk shutdown (`Disk::shutdown`, AHCI standby, NVMe shutdown notification, the action path in `svc`) | `LEATOS_ARCH=x86_64 SMOKE_CASES="power-disk power-disk-nvme"` smoke (control `QEMU_APPEND=disk_shutdown=0`), `QEMU_STORE_BUS=ahci` persist-test |
| boot arguments, `LAB_*` variables, their docs, test scripts, fuzz targets, this skill | `scripts/doc-check.sh` |
| web interface (`web/`, `mgmt.html`) | `scripts/web-check.sh`, `lab-test.sh` (page and CSP checks), the changed pages in a browser |

## Fuzz targets

By the crate in `crates/` that changed; what each target checks: `fuzz/README.md`.

| Crate | Targets |
|---|---|
| `ata`, `disk-health` | `ata`, `nvme` |
| `auth` | `auth`, `config`, `http`, `pppoe`, `wg` |
| `backup` | `backup` |
| `boot-image` | `boot_image` |
| `cli` | `cli` |
| `config` | `config`, `backup` |
| `config-store` | `store`, `data` |
| `devtree` | `dtb` |
| `emc2301` | `fan` |
| `fwd` | `fwd` |
| `install-image` | `install_image` |
| `nvme` | `nvme` |
| `pcf85063` | `rtc` |
| `proto-dhcp` | `dhcp`, `dhcp_client`, `dhcp6`, `backup` |
| `proto-dns` | `dns`, `dns_tcp`, `blocklist` |
| `proto-dot` | `dot` |
| `proto-http` | `http`, `http_client`, `json_patch` |
| `proto-mdns` | `mdns` |
| `proto-pppoe` | `pppoe` |
| `proto-qga` | `qga` |
| `proto-sntp` | `sntp` |
| `proto-tcp` | `tcp` |
| `proto-wg` | `wg` |
| `ps2-kbd` | `ps2_kbd` |
| `qdisc` | `qdisc`, `ack_filter` |
| `rtl8168` | `rtl8168` |
| `text-screen` | `text_screen` |
| `traffic` | `traffic` |
| `unifi-proto` | `unifi_proto`, `unifi_control` |
| `unifi-control` | `unifi_control`; `tools/unifi-tool` with its `fake` device |
