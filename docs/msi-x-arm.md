# MSI-X on aarch64, no INTx (M30)

Status: **done in QEMU and on the CM4** (2026-12-19), but for a long run. PCI devices
have one interrupt path on both architectures: MSI-X, or polling for a device without it. INTx is
gone from the kernel, and off at every device (`pci.rs`).

## 1. Why

- **One path to test.** An i210 in the CM4 never interrupted, as the INTx setup of `igb.rs` had only
  ever run on QEMU's igb (docs/raspberry-pi.md step 6). The same driver's MSI-X path had run on the
  apu4 for weeks.
- **Less code:** shared lines, the `ICR` acknowledge and `interrupt-map` parsing are gone.
- **An interrupt per queue, each to the core that wants it,** where the receiver allows it (§2).
- **Less CPU on the CM4** (§3), though that was not the reason.

INTx had been the fallback for a board without a usable receiver. Every current aarch64 board with
PCIe has some receiver for MSI, so LeatOS needs the driver for that, not a second path.

## 2. Receivers

`arch/aarch64/msi.rs` holds both that exist:

| Where | Receiver | Core per vector | |
|---|---|---|---|
| QEMU `virt`, HVF (GICv3) | GICv2m frame: a write raises an SPI | yes (SPI routing) | ✅ |
| QEMU `virt`, TCG, GICv2 | GICv2m, the same | yes | ✅ |
| CM4 / Pi 4 | BCM2711 PCIe controller, 32 messages → one SPI (0x94) | no, all on one | ✅ |
| QEMU `virt`, TCG, GICv3 | ITS only (`its=off` gives no GICv2m) | yes | polled |
| ARM servers, KVM guests, bigger boards (GICv3) | usually ITS | yes | polled |

The QEMU rows are from the device trees of QEMU 11.1.3.

- **GICv2m:** a vector is an SPI, edge-triggered. The GIC routes it to the core `msi_message` was
  asked for, not to the one that enables it, as for other SPIs. The table entry is unmasked last:
  a message before the SPI is edge-triggered could get lost.
- **BCM2711:** vectors are numbers past the GIC's (1004 to 1019). `msi::deliver` runs for the SPI:
  reads the status, clears it, then dispatches, so a message that arrives meanwhile raises the SPI
  again. Cards write to an address above the DMA window (`bcm2711_pcie::msi_address`). The
  receiver starts once the link is up (`irqchip::pcie_started`): before, its registers hang the SoC.
- **Upgrades:** the old kernel switches MSI-X off at every function before it enters the new one
  (`Pci::stop_bus_masters`), which may be a kernel that knows only INTx.

**The ITS is not built.** It needs tables in memory, a command queue and LPIs, a new kind of
interrupt. On a machine with only an ITS the NICs are polled (1 ms; the boot log says `no irq:
polling`), which works but is no state to run a router in. It is the next piece when such a board
or an ARM KVM guest comes. Until then `qemu-run.sh` uses GICv2 under TCG, and HVF covers GICv3.

## 3. Results

**QEMU:** smoke, lab, upgrade-, store- and persist-test on MSI-X (docs/lab-tests.md). The smoke
`boot` case demands `(MSI-X)` on the NICs. Control: `QEMU_ACCEL=tcg QEMU_GIC=3` fails it.

**CM4, i210 in the slot** (setup of docs/raspberry-pi.md step 6): TCP 941 Mbit/s up and down, 931 +
931 at once, 200 MB files 10 of 10 intact, 20 of 20 link drops recovered. CPU of the core with the
card's interrupts, INTx from the same day:

| `rx_moderation_us`, load | INTx | MSI-X | interrupts/s |
|---|---|---|---|
| 0, TCP up 941 Mbit/s | 65 % | 50 % | 81 000 |
| 0, TCP down 941 Mbit/s | 46 % | 18 % | 2 900 on MSI-X |
| 50, TCP up 941 Mbit/s | 35 % | 31 % | 20 000 |

Downloads gain most: finished transmissions no longer interrupt (TX has its own vector, armed only
while sending waits for room). One run per row for MSI-X, two for INTx.

In-RAM upgrades on the CM4 (`cores=1`), under load: twice to the same kernel, then back to the last
INTx kernel and forward again. The card came back each time, with 920 to 941 Mbit/s each way
(one core for everything).

**CM4, RTL8111H in the slot** (same day, same setup): TCP up 930 to 941, down 941 Mbit/s, 932 + 932
at once; ping 0.13 ms to the router, 0.18 through it; 200 MB files 10 of 10 intact; 20 of 20 link
drops recovered. The core with the card's interrupts, two runs:

| Load | Core | interrupts/s |
|---|---|---|
| TCP up 941 Mbit/s | 66 % | 81 000 |
| TCP down 941 Mbit/s | 48 % | 82 000 |
| UDP up, 64 B, 100 kpps | 52 % | 34 000 |

More than the i210, above all for downloads: the chip has one vector, so sent frames interrupt too,
and `rtl8168.rs` has no moderation setting. The last INTx kernel used the same: 64 % at
921 Mbit/s up, 48 % down, so here MSI-X saves nothing.

In-RAM upgrades as with the i210, all four came back, 925 to 941 Mbit/s each way after them. A
stored upgrade with this card in use, on 4 cores: docs/raspberry-pi.md §4.

Open:
- 3 days of normal home use on the CM4 (i210) without a restart. Passed if `/api/status` then shows
  no reset by the watchdog, no `tx_failed`, no `pool.alloc_failures`, `pool.free` back near its
  start, and both ports' interrupts still counting. Not a load test: the home line (about 100 / 18
  Mbit/s) is far below the card's 941 Mbit/s, which only the short runs above reached.
  Start: d16cf0a, up since 2026-12-31 19:29. After 22 h: none of these errors, 7679 of 8192
  buffers free, 29 M and 44 M device interrupts on cores 1 and 2, CPU 38 °C.
