# MSI-X on aarch64, then no INTx (M30)

Status: **plan** (2026-12-19), nothing built. The goal is one interrupt path for PCI devices on both
architectures. x86_64 uses MSI-X only; aarch64 uses INTx only, because leatos has no driver for any
of its MSI receivers (`arch::irqchip::msi_vector` returns `None`).

## 1. Why

- **One path to test.** An i210 in the CM4 never interrupted, as the INTx setup of `igb.rs` had only
  ever run on QEMU's igb (docs/raspberry-pi.md step 6). The same driver's MSI-X path had run on the
  apu4 for weeks.
- **Less code:** shared lines, `ICR` acknowledge, `interrupt-map` parsing go (§4).
- **Interrupts per queue, each to the core that wants it,** where the receiver allows it (§2).
- **Not for speed on the CM4.** INTx reaches 941 Mbit/s there. MSI-X would save about 9 % of one
  core at that rate (calculated from measured register times); `rx_moderation_us = 50` saves 30 %
  today.

The cards are ready: igb, i210, RTL8111H and virtio-net have MSI-X, and their drivers use it on
x86_64.

## 2. Receivers

| Where | Receiver | Core per vector | Size |
|---|---|---|---|
| CM4 / Pi 4 | BCM2711 PCIe controller, 32 messages → one SPI (0x94) | no, all on one | small |
| QEMU `virt`, HVF (GICv3) | GICv2m frame: a write raises an SPI | yes (SPI routing) | small |
| QEMU `virt`, TCG, GICv2 | GICv2m, the same | yes | small |
| QEMU `virt`, TCG, GICv3 | ITS only (`its=off` gives no GICv2m) | yes | large |
| ARM servers, KVM guests, bigger boards (GICv3) | usually ITS | yes | large |

The QEMU rows are from the device trees of QEMU 11.1.3. The **ITS** (interrupt translation service)
needs tables in memory, a command queue and LPIs, a new kind of interrupt, in `gicv3.rs`. The other
two are a few registers each.

## 3. Steps

| # | Step | Check |
|---|---|---|
| 1 | GICv2m: find `arm,gic-v2m-frame` in the DTB, `msi_vector` / `msi_message` / `attach_msix` for aarch64, SPIs edge-triggered. MSI-X if there is a receiver, else INTx. `msix=0` forces INTx while both exist | smoke + lab, HVF and TCG GICv2, virtio and igb, `QEMU_SMP=4`: log says MSI-X, interrupts on the planned cores; control: `msix=0` says INTx |
| 2 | BCM2711: MSI target address outside the DMA window, unmask, a handler on SPI 0x94 that reads the status, clears it and dispatches each vector | host tests in `crates/bcm2711-pcie`; the board with both cards: the tables of docs/raspberry-pi.md step 6 again, no worse than INTx |
| 3 | A long run on the CM4 and an upgrade with the card in use, on MSI-X | no stall, no lost interrupt |
| 4 | Decide on TCG + GICv3 (§5), then build the ITS or move those tests | the regression table in CLAUDE.md still covers GICv3 |
| 5 | Remove INTx (§4) | all aarch64 tests; a device without MSI-X is logged as not used |

Step 1 comes before the CM4: it can be tested at every build, and it builds the neutral part
(`irqchip` API, the choice in `stack.rs`) that step 2 uses.

Details to get right:
- **Step 2, order:** clear the status bit *before* waking the task, so that a message arriving in
  between sets it again. The status is a level into the GIC, so it must be empty on return.
- **Step 2, wrong core:** every vector lands on the core that has the SPI. Waking a task pinned to
  another core then costs an IPI. With one card only the second vector (TX) is affected: measure
  with
  and without it, and leave it out if it does not help.
- **Upgrades:** the old kernel masks the MSI-X entries and the receiver before it enters the new
  one, which may be a kernel that only knows INTx. Test both directions (old → new → old).
- **Memory order:** no read of the card is needed before the rings, as MSI-X messages do not
  overtake its earlier DMA writes. Today the `ICR` read does that job.

## 4. What goes, what stays

Goes: `IntxMap` and its DTB parser, `disable_intx`, the INTx branches of `igb.rs`, `rtl8168.rs` and
virtio-net, several sharers per line in `irq.rs` (`line_done`).

Stays: level-triggered interrupts masked at the GIC. The Pi's own port (GENET) is not on PCI and
works that way.

## 5. Open questions

- **TCG + GICv3:** the ITS only for this is much work. Alternative: network tests under TCG use
  GICv2, and GICv3 stays covered by HVF. The ITS is then built when a board or a KVM guest on ARM
  needs it. Recommended, unless such a machine is planned by then.
- **Cards or boards whose MSI-X does not work:** INTx is the fallback until step 5. None is known.
