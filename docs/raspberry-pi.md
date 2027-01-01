# LeatOS on the Raspberry Pi 4 / Compute Module 4 (M27)

Status (2026-12-21): **all steps done, a home router since 2026-12-19** on a real CM4 (Rev 1.0, 2
GB, eMMC), started by the Pi's firmware. The goal was a CM4 on its IO board with an Intel PCIe NIC:
a cheap aarch64 board that reuses the aarch64 backend and the igb driver, and the first real aarch64
hardware (docs/uefi-and-pie.md step 7). Reached 2026-12-19: PCIe, an RTL8111H and an i210 in the
slot (steps 5, 6), and LeatOS alone on the eMMC from its own image (§4). Open: 3 days of
home use without a restart (docs/msi-x-arm.md), and the checks in the roadmap.

## 1. Target hardware

- **SoC:** BCM2711, 4× Cortex-A72. GIC-400 (GICv2), ARM generic timer, PL011 UARTs, the
  PM block (reset and watchdog). RAM from address 0.
- **PCIe:** one Gen2 x1 lane behind Broadcom's own host controller (`brcm,bcm2711-pcie`, not
  ECAM). The CM4 IO board has an open-ended x1 slot.
- **NIC:** an Intel i210 or a Realtek RTL8111H card in the slot (step 6; the plan was an Intel
  82576, never tried on the board). The CM4's own Ethernet (BCM GENET v5 + a BCM54210PE
  PHY, RGMII) is `drivers/genet.rs`: always `wan0` (unless ports are pinned by MAC), so putting a
  card into the slot or taking it out does not move the WAN; the card's ports are `lan0` and up.
- **Firmware:** the Pi's own (`config.txt`): no PSCI, cores in a spin table, the device tree
  edited by the firmware (with NOP tokens) and passed in x0. Alternatively the community UEFI
  firmware (pftf `rpi4-uefi`): PSCI through TF-A, boots `BOOTAA64.EFI` (leatos-efi).

## 2. What LeatOS does for it

- GICv2 beside GICv3, chosen from the DTB (`arch/aarch64/gicv2.rs`, `irqchip.rs`): tested with
  `QEMU_GIC=2` on virt and on raspi4b.
- Device tree reader (`crates/devtree`): NOPs, `ranges` to CPU addresses, aliases; host tests,
  fuzz target `dtb`, raspi4b.
- Console from `/chosen/stdout-path`, else the first enabled PL011 (`platform/dtb.rs`); nothing
  is written before it is known (`main.rs`, `arch/aarch64/console.rs`): virt's UART address is
  RAM on the Pi.
- Device registers mapped from the DTB (`BootInfo::mmio`, `mm/mmu.rs`); virt's blanket first
  GiB only on virt (`arch::mmu::platform_mmio`).
- `/memreserve/` and `/reserved-memory` kept out of the heap (`BootInfo::reserved`,
  `mm/heap.rs`): the firmware's spin table at 0..4 KiB.
- Spin-table SMP (`cpu-release-addr` ← `_secondary_spin`; `arch/aarch64/smp.rs`, `boot.S`).
- Reset and power-off without PSCI through the PM watchdog, Linux's `bcm2835_wdt` sequence
  (`arch/aarch64/power.rs`): QEMU exits on power-off, a panic reboots.
- In-RAM upgrades refused without PSCI once other cores run (`kexec::unavailable`; boot line
  `image :`).

Tests: `SMOKE_CASES=raspi scripts/smoke-test.sh` (docs/lab-tests.md), and every aarch64 case
with `QEMU_ACCEL=tcg QEMU_GIC=2`. QEMU's `raspi4b` (`QEMU_MACHINE=raspi4b`, TCG only) has the
BCM2711's GIC, UARTs, spin table and PM block but **no PCIe and no Ethernet**: the network
needs the real board.

## 3. Steps

1. ✅ GICv2 (QEMU virt `gic-version=2`; an in-RAM upgrade found the stale running priority).
2. ✅ Boot on the Pi's firmware in QEMU: device tree reader, console, MMIO, reserved memory,
   spin table, PM reset / power-off.
3. ✅ Test harness: `QEMU_MACHINE=raspi4b`, the CM4 DTB pinned (`scripts/lab/fetch-pi-dtb.sh`),
   smoke case `raspi` with negative controls.
4. ✅ Non-coherent DMA and the CM4's own port (on the board, 2026-12-14):
   `arch::cpu::dma_to_device` (`dc cvac`) / `dma_from_device` (`dc civac`, before the device
   writes and again after; the range must own its cache lines), on the CPU's address (never
   `mm::dma::bus_addr`: the PCIe card's bus addresses are offset), no-ops on x86_64. Packet
   buffers come from one 64-byte-aligned slab (`net::packet::BUF_ALIGN`), so each owns its
   lines; GENET refuses a CPU with longer lines (`arch::cpu::dcache_line`). GENET
   (`drivers/genet.rs`, found by `brcm,bcm2711-genet-v5` in the DTB, `BootInfo::genet`):
   descriptors live in the controller's own registers, so only packet buffers need cache
   maintenance; one RX and one TX ring (ring 16, 256 descriptors each), RX buffers from
   `net::packet` lent whole (the 2 KiB receive area), the PHY over MDIO with
   Linux's RGMII delay set-up, link speed into the UMAC, RX interrupt SPI 157 (level).
   `net::stack::bring_up` takes NICs from PCI and the DTB. Control: the same build with the
   cache operations removed got no DHCP lease and answered nothing.
5. ✅ Broadcom PCIe host driver (2026-12-19):
   `crates/bcm2711-pcie` (registers, window arithmetic, host tests) and
   `drivers/bcm2711_pcie.rs`: resets the bridge and the card, trains the link, opens the windows of
   the DTB (`ranges`, `dma-ranges`), sets up the root port; `pci.rs` enumerates bus 0 and 1 through
   its index window (`PcieAccess::Bcm2711`). BARs hold bus addresses, `Bar::addr` the CPU's. Cards
   interrupt through the controller's MSI receiver (docs/msi-x-arm.md; INTx until then, as in the
   numbers of step 6).
   - **An empty slot** is found within 0.1 s, the controller goes back into reset and its registers
     are given up: while the bridge is in reset or its SerDes off, reading any register but the
     reset one hangs the SoC. (Seen with a read from Linux, which turns the controller off when
     the slot is empty: the board froze until its watchdog reset it.)
   - **DMA** (`mm::dma`): cards see RAM at an offset (`bus_addr`) and past the caches. Descriptor
     rings come from a 1 MiB pool mapped uncached (`Perm::Uncached`, MAIR attribute 2), since four
     16-byte descriptors share a cache line; igb and rtl8168 do cache maintenance around each
     packet (`dma::to_device`, `from_device`). All RAM must lie in the cards' window, else PCIe
     stays off with a line saying so.
   - **Tested in QEMU** with `dma_uncached=1`: smoke and the whole lab with `QEMU_NIC=igb` under
     TCG. That shows the path breaks nothing, not that it is sufficient: TCG has no caches; the
     board showed that (step 6).
6. ✅ A card on real hardware, routed traffic (2026-12-19): an RTL8111H card in the CM4 IO board's
   slot (link up after 22 ms, gen 1 x1), `lan0` = the card, `wan0` = GENET, a Linux client behind
   the card, iperf3 server on the WAN side, no shaping, no IPv6:
   | Check | Result |
   |---|---|
   | TCP up / down / 8 flows down | 930–941 / 941 / 941 Mbit/s |
   | both directions at once | 931 + 931–933 Mbit/s |
   | UDP up, 1400 B | 85 kpps, 0 % lost |
   | UDP up, 64 B | 290 kpps offered, 47 % lost (the NIC's ring overflows: one core's limit) |
   | ping through the router, idle / TCP load up / down | 0.2 / 2.1 / 2.2 ms |
   | 200 MB files compared byte for byte | 5 of 5 down, 10 of 10 up; 0 TCP checksum errors |
   | 20 link drops under load | all back in 3–4 s (autonegotiation), 941 Mbit/s after |

   **Control:** the same build with `to_device` / `from_device` doing nothing: link up, not one
   packet through. Open: a long run, the 82576 (same
   slot, one card at a time; not tried on the board).
   **Intel i210** (2026-12-19, `drivers/igb.rs`, INTx, 1500 MHz, same setup): TCP up / down 929 /
   941 Mbit/s, both at once 931 + 930; ping 0.14 ms to the router, 0.19 through it; 64-byte packets
   at least 238 kpps each way; 200 MB files 10 of 10 up; 20 link drops under load, all back; CAKE
   as with the Realtek card (800 / 800: 761 + 761, ping avg 1.11 ms, max 2.42).
   - **Bug found:** the first boot had pings of up to 1 s: no interrupt ever came, packets waited
     for the once-a-second poll (under load polling hid it). INTx passes only with `EIMS` bit 31
     ("other cause") set; it is at power-up, but `disable_irqs` clears all of `EIMS`, and a reset
     does not restore it. MSI-X (apu4) does not use the bit, QEMU's igb does not need it. Linux
     forced to INTx (`msi_bus` = 0) on the same card showed the hardware was fine.
   - **Interrupt rate** at full TCP load: 81 000 a second on the card's core, one per packet.
     `rx_moderation_us` on the card's port (two runs each, 1500 MHz; the `dp_up` core, which also
     serves the card's interrupts; ping = 300 Mbit/s UDP up, average, ms):
     | µs | interrupts/s | core, TCP up | core, TCP down | TCP up, Mbit/s | ping |
     |---|---|---|---|---|---|
     | 0 (default) | 81 000 | 65 % | 46 % | 923-941 | 0.12 |
     | 20 | 50 000 | 52 % | 28 % | 941 | 0.12 |
     | 50 | 20 000 | 35 % | 23 % | 941 | 0.15 |
     | 100 | 10 000 | 32 % | 19 % | 940 | 0.19 |
     | 200 | 5 600 | 28 % | 18 % | 763 | 0.25 |

     Idle ping stays 0.18 ms at every setting. 200 is too much: the upload drops to 763 Mbit/s
     and 800 Mbit/s of UDP to 507. Probably `genet.rs`'s `TX_BYTE_LIMIT` (12 KB in flight): refilled
     once per 200 µs, it allows 484 Mbit/s.
   - **MSI-X** replaced INTx the same day (docs/msi-x-arm.md §3): 50 % instead of 65 % of the core
     at 0 µs, 31 % instead of 35 % at 50 µs.
   **Shaping** (2026-12-19, same setup, CAKE on both directions, 4 TCP flows each way, 100 pings
   a second through the router, cores at 600 MHz, see below). TCP is up + down at the same time:
   | Shaper up / down, Mbit/s | TCP, Mbit/s | ping avg / p99 / max, ms |
   |---|---|---|
   | none | 939 + 939 | 2.86 / 3.14 / 3.19 |
   | 18 / 90 | 15 + 85 | 0.49 / 0.85 / 0.93 |
   | 18 / 90, `codel` (control) | 15 + 78 | 26.6 / 34.1 / 34.6 |
   | 300 / 300 | 280 + 280 | 0.21 / 0.46 / 0.52 |
   | 500 / 500 | 470 + 470 | 0.45 / 1.03 / 1.15 |
   | 800 / 800 | 759 + 759 | 1.14 / 1.97 / 2.23 |
   | 930 / 930 | 885 + 872 | 2.15 / 3.15 / 3.68 |

   With 20 ms of added delay (netem): 18 / 90, 300 / 300 and 800 / 800 add at most 0.9, 0.5 and
   2.1 ms to it. No ping was lost with CAKE.
   **On a real internet line** (2026-12-21, download shaped to 98 Mbit/s, CAKE, a PC on cable, 20 s
   full-speed downloads): ping to the internet 9.0 ms idle, 9.2-9.6 median under load; the slowest 5
   % above 10 ms with nobody else downloading, above 14-25 ms while other devices did. The router
   itself answered in 0.3 ms throughout.
   - **CPU clock:** the firmware runs the cores at 1500 MHz for the first 60 s, then at 600 unless
     asked. LeatOS asks for the highest rate at boot since then (`rpi_firmware::full_clock`,
     mailbox tag 0x38002; `cpu_clock=0` = not), or for `system.cpu_mhz` (System page, CPU clock). With it the clock stayed at 1500 for the 5 minutes
     of the run, at most 47 °C: 64-byte packets 250 kpps up (600 MHz: 150), down at least 285
     (143); datapath cores at 18 / 90 both ways 19 % and 18 % busy (37 % and 34 %). TCP rates and
     latency are the same.
   - **Unshaped at line rate, small pings are lost** (0-20 % per run, intermittent, always in the
     saturated direction): not in LeatOS. Its counters, the sender's and the receiver's show the
     frames sent and not received, also for the Proxmox host's own; full-size pings sent at the same
     time all arrived (8 runs). Probably the switch's full queue. A shaper below the line rate
     avoids it.
7. On the board: serial console (USB-TTL on GPIO 14/15), `config.txt`, first boot. Then storage ✅
   (2026-12-14): `drivers/sdhci.rs` on `emmc2`, eMMC start-up (CMD1, EXT_CSD, CMD6 4-bit, 26 MHz);
   on the board `BJTD4R`, 29820 MiB, EXT_CSD rev 8, caps state the 100 MHz base clock. Raspberry Pi
   OS filled the eMMC, so its root was shrunk by 1 GiB from a Mac (`rpiboot`, `e2fsck`, `resize2fs`)
   for p3 = store (64 MiB, type 0xda) and p4 = data (960 MiB); Pi OS still boots from p2. A config
   saved from the CLI and the log ring's batches were found again on the next boot. QEMU: raspi4b
   `-device emmc` on `emmc2`'s bus (smoke `raspi`), `QEMU_STORE_BUS=emmc` on `virt` for the store
   tests with writes. ✅ The hardware watchdog (2026-12-14): the PM block's
   (`arch/aarch64/watchdog.rs`, beside the reset and halt in `power.rs`, as Linux's
   `bcm2835_wdt`): WDOG counts 65536 ticks a second in 20 bits, so at most 15 s
   (`watchdog_secs` is cut to it); a hung single core was reset about 10.4 s after the hang
   with `watchdog_secs=10`. ✅ The RNG (2026-12-14): `drivers/rng200.rs`, started as Linux's
   bcm2711 init (0x40000 warm-up bits discarded), 16 words at boot (482 ms on the board),
   then the words already in its FIFO at every use (`crate::entropy`). ✅ The IO board's RTC
   (2026-12-14): an NXP PCF85063A at I2C address 0x51
   on I2C0, pins GPIO 44/45 (the mux group `i2c_csi_dsi`; GPIO 0/1 are the other group).
   `platform::dtb::rtc_i2c` finds the controller and the pins on a CM4 whatever the nodes'
   status (the base DTB disables them, `dtparam=i2c_vc=on` enables them for Linux);
   `drivers/bcm2835_i2c.rs` = the BSC, polled, about 100 kHz (DIV 5000 of the 500 MHz core
   clock); `crates/pcf85063` = its registers; `crate::rtc` puts it behind `wallclock`'s RTC
   (`arch::rtc` stays the CPU platform's clock). Its OS flag (oscillator stopped: no battery)
   means no time. Smoke case `raspi`: an EEPROM posing as the chip in QEMU.
8. ✅ Upgrades (2026-12-14): persistent ones as on the apu4 (docs/upgrades.md): the kernel in the
   store's `images` area as a trial, entered at boot by the boot partition's kernel. Without PSCI
   started cores cannot be stopped, so on a spin table `kmain` starts the other cores only after
   `upgrade::boot`: while they still wait in the firmware, the loader enters the stored kernel
   (kexec), which starts them. In-RAM upgrades stay refused there ("a persistent upgrade works"); a
   persistent upload is only checked, not entered. `boot_image::parse` no longer holds a
   position-independent kernel to its link address (0x4020_0000, above the Pi's 1 GiB bank 0):
   `rebase` checks where it goes. The firmware's mailbox (`drivers/rpi_firmware.rs`, property
   channel): a boot the firmware started by tryboot (`/chosen/bootloader/tryboot`) sets the tryboot
   flag again before every orderly reboot (`RPI_FIRMWARE_SET_REBOOT_FLAGS`, as Linux's `reboot "0
   tryboot"`), so a board with Raspberry Pi OS as its default comes back to LeatOS after a reboot or
   an upgrade's; `reboot default` (CLI) boots the default. On the board: the trial entered in about
   1 s, all 4 cores up, rolled back after 120 s without a confirm, back in LeatOS through the flag;
   `reboot default` went to Raspberry Pi OS. The firmware's own A/B (a second kernel file on the
   boot partition) is not needed: the loader's rollback covers a bad kernel, a hang resets through
   the PM watchdog into the boot partition's kernel (on a board with Raspberry Pi OS as its default:
   into it). Not planned: TF-A as `armstub` (`PLAT=rpi4`, checked 2026-12-14: it adds `/psci` with
   SMC and reserves 0–0x80000; "This port isn't secure"), only for in-RAM upgrades.

### The fan

On the board since 2026-12-19: 1707 rpm at 30 % (39 °C, nearly idle). Not yet seen there: the curve
above 50 °C, a fixed speed, full speed after a hang. The IO board's connector J17 (4-pin, 12 V
straight from the board's input) is driven by a Microchip EMC2301 at I2C address 0x2f, on the RTC's
bus (`src/i2c.rs` shares it). `crates/emc2301` = registers and control, `src/fan.rs` = one round a
second on the services core, each register its own transfer (about 0.4 ms, polled) with other tasks
in between.

- Without a driver the chip starts with the PWM at 0 and, 4 s after power-on, its watchdog sets full
  speed for good.
- LeatOS sets the duty (direct mode) by the CPU's temperature: 30 % up to 50 °C, rising evenly to
  100 % at 70 °C, slower again only 3 °C below. No temperature: 100 %.
- The chip's watchdog runs continuously: 4 s without an access and it sets full speed. So a hang, a
  reboot or a kernel without this driver gives a loud fan, not a stopped one. A watchdog that
  fired, or a chip that was reset, is set up again by the next round.
- The speed comes from the tachometer (two pulses a turn, from about 480 rpm). Five rounds without a
  turn: 100 % until it turns again, and from then on at least 10 % more than it stopped at. A
  slow, large fan below 480 rpm looks the same and ends up faster than it needs to be.
- A fan without a tacho signal (or no fan) therefore stays at 100 %. A 3-pin fan ignores the duty.
- CLI `status`: `fan : 1240 rpm, set to 30 %`; the log has the first speed, stops and failed
  transfers. `fan=0` leaves the chip alone.
- `system.fan_percent` (System page, Fan; docs/config-v2.md) sets a fixed speed instead of the
  curve, still 100 % at 70 °C; a change also forgets the speed the fan stopped at.
- QEMU has no EMC2301 and no CPU temperature: the smoke case `raspi` uses an EEPROM at 0x2f, so the
  curve itself is checked by host tests and on the board only.

## 4. Booting on the board

### An image of its own

`scripts/pi-image.sh` (2026-12-18) builds `target/cm4/leatos-cm4.img`, 128 MiB, as `build-image.sh`
does for the apu4: a FAT32 partition with the Pi's firmware (pinned,
`scripts/lab/fetch-pi-firmware.sh`), `config.txt`, the arguments in `cmdline.txt` and the kernel as
a flat Image, then the 64 MiB store. `--config` or `--backup` seed the store. It replaces everything
on the eMMC, Raspberry Pi OS too. To write it: fit the IO board's jumper that disables eMMC boot
(J2), run `rpiboot` (github.com/raspberrypi/usbboot) so that the eMMC shows up as a USB disk, then
Raspberry Pi Imager ("Use custom") or `dd`. Without a PCIe card the board has only the WAN port:
build with `--mgmt-wan` (or `[mgmt] on_wan = true` in the config) to reach the web interface.
Later kernels: `scripts/upload.sh --pi --host H --persist`. `--mgmt-pass` and `--mgmt-wan` set
the web password in `target/cm4/mgmt-pass` (stored as a hash, so the System page can change it;
put a new one into that file too, `upload.sh` reads it).

Tested: the image's kernel, arguments and store in QEMU (smoke `raspi`, control: another
`store_id`). QEMU does not run the Pi's firmware, so this part is tested on the board alone.

**On the board** (2026-12-19, RTL8111H in the slot): the image's firmware (revision of
2026-12-11) first through `tryboot` beside Raspberry Pi OS, with `start_file`, `fixup_file`,
`device_tree` and `overlay_prefix` naming copies of the image's files, so a failure would have
cost nothing. Then the image written over the whole eMMC (`rpiboot`, `dd`, read back and
compared): it boots by itself, with the config seeded by `--config`; DHCP and DNS on the LAN,
941 Mbit/s routed each way. A stored upgrade after that (`--persist`): trial, 30 s, confirmed;
the LAN did not answer for about 8 s. Trials not confirmed (timed out or reverted) went
back to the previous kernel (2026-12-21); a kernel that crashes: not tried on this installation.

Give the image a `--config`: the default LAN is 192.168.1.1/24, which clashes with the WAN if the
board is first tried behind a home router that uses that network. The data partition is not in the
image: create it from the web page (docs/data-partition.md §5.2).

### Beside Raspberry Pi OS

Tried 2026-12-14 on a CM4 with eMMC, beside Raspberry Pi OS, which stays the default:

- Serial: a 3.3 V USB-TTL adapter on header pins 6 (GND), 8 (GPIO 14, the Pi's TX) and 10
  (GPIO 15, RX), 115200 8N1. `config.txt`: `enable_uart=1`, `dtoverlay=disable-bt` (the PL011
  on these pins instead of the mini UART; Linux's console becomes `ttyAMA0`).
- The flat Image (`llvm-objcopy -O binary`) as `/boot/firmware/leatos.img`, and a
  `tryboot.txt` = `config.txt` plus `kernel=leatos.img`, `cmdline=leatos-cmdline.txt`
  (`log=console`), `auto_initramfs=0`, `os_check=0`. `sudo reboot "0 tryboot"` boots LeatOS
  once; the next reset boots Raspberry Pi OS again. No jumper, no `rpiboot`.
- The firmware loads the kernel at 0x200000 (offset −0x40000000 from the link address) and
  puts its own Linux arguments before the `cmdline` file's in `/chosen/bootargs` (LeatOS
  ignores the ones it does not know).

Found on the board:

- Fixed: the CLI ran only in `svc`, which starts only with a NIC, so without the PCIe card
  nothing read the console. Without a NIC it now runs in a `console` task of its own
  (`cli::console_only`: `status`, `log`, `config show`, `reboot [default]`; no network, no
  saves).
- Fixed: only the RAM bank holding the kernel was used (948 MiB of 2 GB). The DTB's other
  banks (`BootInfo::ram_extra`) now go to the heap: 1916 MiB free. A kernel started by
  another (every one in the store) still lost them until 2026-12-18 (891 MiB free): it took
  only its own region of the memory map handed to it (`platform::free_banks`). QEMU's raspi4b gives
  one bank only, so this is shown on the board alone.
- The persistent log survives the PM watchdog's reset (and Raspberry Pi OS booting in
  between): the boot after a panic showed its report.
- GENET (step 4): the first board boot with it took a DHCP lease and served the web
  interface (`mgmt=wan`, 340 KiB) 20 times byte for byte.
- Aligned buffers allocated one by one left a 56-byte free fragment below each (8192
  fragments, about 450 KiB), and talc 4's debug check (`scan_for_errors`, every free fragment
  on every allocation) made the debug pool fill quadratic: 8 s under TCG, so the raspi smoke
  case's pstore check timed out. One slab for the whole pool has neither (fill 10 ms).
- The RTC (step 7), measured under Raspberry Pi OS: the first second after the clock is
  restarted (Control_1 STOP cleared) ends 499.6–501.4 ms later, the 500 ms `wallclock`'s
  contract wants; writing the time without stopping it keeps the phase. It counted from its
  reset date (OS flag set) until set: the board had lost power, a battery is untested. On the
  board LeatOS reads it at boot as `wallclock`'s hint; setting it from SNTP (`RtcSync`) is not
  yet seen there: until 2026-12-15 a router with one port ran no SNTP client (it does now,
  `scripts/wan-only-test.sh`).
- CPU temperature: the AVS monitor's `AVS_RO_TEMP_STATUS` (Linux `bcm2711_thermal`), with the
  DTB's coefficients (−487, 410040): 34.0 °C at idle where Raspberry Pi OS read 32.6 °C; in the
  web interface's tile and chart as the apu4's. QEMU disables the sensor's node.
- CPU clock per core (`src/cpuclock.rs`): the PMU's cycle counter around each task run, shown
  beside the core's load. On the board (2026-12-18): 1500 MHz on every core for the first 60 s
  (`initial_turbo`), then 600 MHz, as nothing asked for more (since 2026-12-19 LeatOS does,
  `cpu_clock=0` = not: 1500 MHz after 2 minutes too); the firmware's own reading said the same. It
  costs 11 ns per task run. QEMU's counter always runs at 1000 MHz.
- The mailbox's firmware revision is the build time: 1746020019 = 2025-04-30 13:33:39, the
  date Linux reports for the same firmware.
- The RNG's soft-reset bits are levels: set and not cleared again, the block stayed in reset
  and gave nothing (the first board boot); Linux sets and clears them. QEMU's model resets on
  the write, so it cannot show this, and QEMU disables the RNG's DTB node anyway (no rng200
  check in QEMU).
- QEMU before 11.2 (commit 21fcfb6, in the 11.2 release candidates) resets as soon as RSTC is
  set to a full reset: no countdown, so an armed watchdog reset-looped every boot (615 boots
  in 2 minutes). `qemu-run.sh` adds `hw_watchdog=0` for raspi4b on those versions; the smoke
  case checks the line saying so, and runs its hang test only on 11.2 and later. On the board
  the hang test used a `fault-hang` build without its network self-check (the board's DHCP
  lease takes about 14 s, the check 10).
- Found with the RTC: `BootInfo::mmio` held 6 regions and dropped more without a word; the
  board's DTB enables GENET (the base DTB does not), so the 7th, the GPIO block, was left
  unmapped and the first access faulted. Now 12, and more panics at boot.
- PCIe windows on the 2 GB board: outbound CPU 0x6_0000_0000 → bus 0xc000_0000 (1 GiB), inbound
  RAM 0..2 GiB at bus 0x4_0000_0000. Boards with more RAM: not tried.
