# Realtek NICs: RTL8111H, later RTL8125 (M29)

Status: **driver written, routes 935 Mbit/s on the chip** (2026-12-18, §10), in a VM with the NIC
passed through. Open: the rest of steps 4–7 (long runs, latency, upgrades).
The goal is a driver for the Realtek PCIe NICs found in most cheap mini PCs and many ARM router
boards, next to `drivers/igb.rs`. First the RTL8111H (also sold as RTL8168H, 1 Gbit/s), because two
of them are at hand; then the RTL8125 (2.5 Gbit/s), which shares the design but not all registers.

## 1. Why, and what it opens

- **x86 mini PCs** (N100 class): leatos on bare metal, or in a VM with the NIC passed through,
  instead of virtio behind a host bridge whose queues CAKE cannot see (docs/proxmox.md §2).
- **ARM boards** with Realtek NICs on PCIe. Each also needs its PCIe host controller and, where
  DMA is not coherent, step 8 below: out of scope here.
- **Not covered:** USB Realtek NICs (RTL8153) and MACs built into an ARM SoC with a Realtek PHY
  (RTL8211).

## 2. The hardware at hand

The Proxmox test host (docs/proxmox.md §1.2) has two RTL8111H. One carries the host's own network
and stays with Linux; **the other is free**. Read from Linux on 2026-12-18:

| Fact | Value | Consequence |
|---|---|---|
| PCI ID | `10ec:8168`, revision 15 | the ID is shared by many chip generations: the driver must read the chip's own version (§3) |
| BARs | 0 = I/O ports, 2 = 4 KiB registers, 4 = 16 KiB | registers through BAR2; BAR4 holds the MSI-X table (offset 0) and PBA (0x800) |
| Interrupts | MSI-X with 4 entries, MSI, INTx | entry 0 as for igb |
| Link | PCIe 2.5 GT/s x1, max payload 128 B | enough for 1 Gbit/s both ways |
| Function-level reset | **none** (`FLReset-`, `NoSoftRst+`) | a VM restart relies on VFIO's bus reset; the driver must be able to take over a running chip |
| ASPM | off in the link, but L0s, L1 and L1.2 offered | another board's firmware may turn it on (§5) |
| IOMMU | alone in its group | can be passed through; a stray DMA of our driver stays inside the VM |
| PHY firmware | not loaded on the free port, loaded by Linux on the one in use | the free port shows whether the chip works without it (§5) |

## 3. The chip

From the BSD drivers (§4), checked 2026-12-18; everything here is to be confirmed on the chip.

- **Version:** `TXCFG` (0x40) under the mask 0x7cc00000; RTL8111H = 0x54000000. Any other version
  is refused with its value in the log, not driven by guesswork.
- **Descriptors:** 16 bytes: command/status, VLAN, 64-bit buffer address. Rings are aligned to
  256 bytes, at most 1024 entries; RX buffers are aligned to 8 bytes (ours: 64). The `OWN` bit
  passes each descriptor to the chip and back; the last one carries `EOR` (end of ring).
- **No tail register.** The chip owns a descriptor as soon as `OWN` is set, so `OWN` is written
  last, after a barrier. RX refills need no register write at all (igb needs one per batch).
- **TX doorbell:** a write of 0x40 to `TxPoll` (0x38, 8 bits). **It can be lost** when it arrives
  while the chip is finishing the previous batch: frames then sit in the ring with nothing in
  progress. FreeBSD rings again whenever it reaps and finds frames left; so must we.
- **Interrupts:** `IMR` (0x3c) and `ISR` (0x3e, write 1 to clear), 16 bits each. Moderation is
  `INTRMOD` (0xe2).
- **RX length includes the 4-byte FCS:** to be cut off. `MAXRXPKTLEN` (0xda) bounds a frame.
- **Start:** RX and TX are enabled *after* they are configured, and the `RXDV` gate (`MISC` 0xf0,
  bit 19) is opened. **Stop:** close the gate, wait for the TX queue (`TXCFG` bit 11) and both
  FIFOs (0xd3, bits 4 and 5) to drain, clear the enable bits, then reset. The older chips' stop
  command (`STOPREQ`) can wedge this one.
- **It switches itself off:** about 11 ms after some PHY mode changes (leaving power-down, for one)
  the chip clears its own RX / TX enable bits, before the link comes up (found on the chip, §10;
  not in the BSD drivers' code or comments that we read).
- **Registers are slow:** 6.1 µs per read on the bare host, whatever the link does. Writes are
  posted (the CPU goes on at once), but the chip takes about 6 µs for each, and a read waits for
  those before it: 18 writes and a read take 122 µs.
- **A reset** clears only the two enable bits and the chip's place in the rings; every other
  register keeps its value. It is done at the first look.
- **PHY:** internal, through `PHYAR` (0x60); link state in one byte at 0x6c.
- **Drop counter:** in a 64-byte block the chip writes to memory on request (`DUMPSTATS`, 0x10);
  the missed-packet count in it is only 16 bits wide.

## 4. Sources and licence

Realtek publishes no full datasheet for this chip. leatos is MIT / Apache-2.0, so:

- **Reference:** FreeBSD `sys/dev/re/if_re.c` + `sys/dev/rl/if_rlreg.h`, OpenBSD
  `sys/dev/ic/re.c` (RTL8111H) and `rge(4)` (RTL8125). They carry the four-clause BSD licence:
  learn the register facts and write our own code; copying a passage or a table would bring its
  notice along.
- **Linux `r8169` is GPL-2.0:** use it running, to compare behaviour (register dumps with
  `ethtool -d`, counters, throughput on the same port). No code or tables from it.
- **No firmware blob** in the repository or the image.

## 5. Risks

1. **The lost doorbell (§3).** It would show up as rare latency spikes, the thing this router
   exists to prevent. The driver rings again at every reap that leaves frames, keeps the TX-done
   interrupt on so that a reap happens, and reports and restarts a ring stuck for a second. Step 5
   tests for it.
2. **No QEMU model.** QEMU has the RTL8139, a different chip. CI-style lab runs cannot cover this
   driver; it is tested on the Proxmox host only, so as much as possible goes into a host-tested
   crate (§6).
3. **ASPM.** Link power saving has a history of lost packets and TX timeouts on this chip, on some
   boards. FreeBSD turns L0s, L1 and CLKREQ off by default. leatos should too, in the NIC's link
   control register; whether the port above it needs the same is open (§9).
4. **PHY without firmware.** Linux loads a PHY patch (`rtl8168h-2.fw`); the BSD drivers do not.
   Test after a **power cycle** of the host, since a patch Linux loaded might survive a reboot.
5. **Taking over a running chip** (in-RAM upgrade, VM restart without function-level reset):
   the chip must be stopped before its rings' memory is reused. `Drop` does it, and
   `pci::stop_bus_masters` covers a chip that did not stop.

## 6. Design

**`crates/rtl8168`** (`no_std`, no `unsafe`, as `crates/nvme` is for NVMe): register offsets and
bits, version decoding, building and reading descriptors, `PHYAR` commands, link byte, the
counter block. Host tests, and a fuzz target `rtl8168` for what the chip writes: RX status words
and the counter block (length below the FCS, over the buffer, a frame without start or end).

**`kernel/src/drivers/rtl8168.rs`**, following `igb.rs`:

- **Same ownership rule:** a `PacketBuf` lent to the chip sits in its descriptor's slot and comes
  out only after `OWN` is clear. `unsafe` = the register window and the two hand-offs of a buffer
  address, as in igb. `mmio::Region` has `write8` but no `read8`: add it.
- **Rings:** RX 256, TX 64, one queue each. In-flight byte limit of `DEFAULT_TX_BYTE_LIMIT`
  (8 × 1514) as igb: that limit, not the ring, is what keeps the queue in CAKE.
- **TX:** `transmit` fills the descriptor, `kick_tx` rings once per batch. `reap_tx` rings again
  when frames are left.
- **Restart:** `keep_enabled` (when an interrupt reports a link change, and once a second) looks
  whether the chip switched itself off; then it resets it, refreshes both rings in memory and
  enables it again: one register read. Nothing cheaper works (§10). Frames in flight are lost.
- **RX:** one buffer per frame; a frame that spans descriptors is dropped up to and including its
  end (igb's `rx_discard`). If the pool is empty the buffer is reused and the frame dropped.
- **Interrupts:** one vector. The chip does not mask itself when it fires, so `ack_interrupt`
  writes `IMR` = 0, and `unmask_irq` clears `ISR`, restores `IMR`, reads `ISR` once (which also
  tells of a link change) and reports work that came in between, as virtio does. One slow read
  (§3) per interrupt. TX completions interrupt on the same vector (the lost doorbell needs it), so a
  blocked sender is woken by them; `has_tx_vector` = false. Step 7 measures the cost, and whether
  that read can go too (if a cause already pending fires when `IMR` is restored) or moderation pays.
- **Moderation off** (`INTRMOD` = 0), no flow control, no checksum or segmentation offload, no
  jumbo frames. Promiscuous mode off; broadcast, all multicast and our own MAC accepted.

**Wiring:** `Nic::Rtl8168` in `drivers/mod.rs` (`is_nic`, `Nic::new` and each method), the name in
`pci.rs`. Config, web interface and `/api/status` need nothing: a NIC without moderation already
reports `null`.

## 7. Test set-up

- A test VM (q35) with the store on `virtio0`, `net0` on an isolated bridge and the free NIC as
  `hostpci0` with `pcie=1`. **Ports pinned by MAC** (`[port.<name>] mac`), since PCI order would
  decide WAN and LAN otherwise.
- The free port needs **a cable to a second machine** that can run `iperf3` (the CM4 under
  Raspberry Pi OS, or a laptop), not to the home network: as a LAN port leatos would serve DHCP
  there.
- **Baseline first:** the same port and peer under Linux `r8169`, so every number has something to
  be compared with.
- The host keeps its network on the other NIC, so a hung test VM never cuts it off.

## 8. Steps

| # | Step | Done when |
|---|---|---|
| 1 | Set-up: cable, VM with the NIC passed through, baseline under Linux | a Linux VM reaches line rate through it; the VM restarts 10 times and the NIC returns each time |
| 2 ✅ | `crates/rtl8168`, tests, fuzz target | `cargo test`, 10 minutes of fuzzing clean |
| 3 ✅ | Probe: version, MAC, reset, PHY, link | boot log shows version and MAC as Linux does; pulling the cable is reported. Control: a wrong version mask is refused, and the boot goes on |
| 4 | RX, TX, interrupts | a client gets a lease and reaches the web interface; 24 h idle without an interrupt storm or a lost one |
| 5 | Load: 1 Gbit/s each way and both ways, 64-byte frames, the doorbell | no "no progress" line in 1 h, also with the cable pulled under load. Control: the re-ring removed, frames get stuck (if not, the case was not reached) |
| 6 | Restart paths: in-RAM upgrade under load, VM reset under load, watchdog reset | link and traffic return each time. Control: `Drop` without the stop sequence, judged by the IOMMU faults in the host's log |
| 7 | Latency: `bufferbloat.sh` shaped, compared with virtio and Linux | no worse than virtio in the same VM; CPU per Mbit/s recorded; decide on TX interrupts and moderation |
| 8 | INTx and aarch64 | only once an aarch64 board has working PCIe (docs/raspberry-pi.md steps 5, 6) |
| 9 | RTL8125 | needs a card; a separate register set (32-bit `IMR` / `ISR`, other doorbell) over the same rings and design |

**M29 is done with steps 1–7.** Steps 8 and 9 wait for hardware.

Step 8 is more than routing an interrupt. Where DMA is not coherent (the CM4), four 16-byte
descriptors share one 64-byte cache line, so writing back one could overwrite what the chip just
put into its neighbour. The rings then need uncached memory, which `DmaRegion` does not offer
today. The same holds for igb on that board.

After each kernel step: `cargo kcheck-x86`, clippy for both architectures, and smoke + lab with
`LEATOS_ARCH=x86_64` and `QEMU_NIC=igb`, to show the other NICs still work.

## 9. Open questions

- Which machine goes on the other end of the cable? (step 1)
- Does VFIO's bus reset bring this chip back reliably, without function-level reset? (step 1)
- With MSI-X, does a cause already pending in `ISR` raise a message when `IMR` is restored, or
  must `unmask_irq` look at the rings itself? The plan assumes the latter. (step 4)
- After the RX ring ran full, does reception go on by itself once descriptors return? (step 5)
- Is turning ASPM off at the NIC enough? A VM cannot reach the port above it, so this needs
  bare metal.
- Bare metal on an N100 box: boot from USB through `leatos-efi` would also test the rest of such a
  machine. The Proxmox host is the only one at hand; not planned.

## 10. Results on the chip (2026-12-18)

On the Proxmox host's free port, passed through to a KVM guest (`-device vfio-pci`, kernel started
with `-kernel`), no cable:

- **Probe:** version, MAC (as Linux shows it) and PHY (`0x001cc800`) found; MSI-X. 10 VM restarts in
  a row found it again: VFIO's bus reset works for this chip. No IOMMU fault in any run. `ethtool`
  had shown no PHY patch loaded on this port.
- **Control:** with another version in `rtl8168::model`, the chip is refused
  (`UnknownVersion(54000000)`) and the router boots on with its other ports.
- **Fuzzing:** target `rtl8168`, 10 minutes, 85 M runs, clean.
- **Loopback** (throwaway code in the driver's start: PHY control = 0x4140, frames with a pattern to
  its own MAC, rings polled): 1,000,000 frames of 60–1514 bytes back, every byte right, 737 Mbit/s
  with 32 frames outstanding; 200,000 of 60 bytes in 414 ms. The MAC's own loopback (`TXCFG` bits
  17, 18) moves no frame without a link.
- **Found this way:** the chip switching itself off (§3). At first no frame moved at all; with the
  enable bits merely set again, a link drop under load left 12 frames stuck for good. With the
  restart: 4 × 5 link drops under load, traffic went on each time, about 96 of 200,000 frames lost
  per run, none damaged. Runs with drops took 2–3 s longer, which is not explained: look again with
  a cable (step 5).
- **Cheaper than a reset?** No: setting the enable bits again, or loading the TX ring's address
  again before, between or after that, left the port dead in 120 of 120 link drops, also with
  nothing in flight; a reset worked each time. The first restart also wrote all settings again, for
  nothing: 231 µs. Without that: 120 of 120 link drops recovered, the longest hold of the core
  118 µs in the VM with the interrupt's own accesses in it (277 µs before).
- **QEMU traps every register access** to this chip: its `vfio-rtl8168-window` quirk sits in the
  register page (0x70–0x77), so KVM cannot map the page. A read takes 14–16 µs in the VM, a write
  8 µs. No option turns it off. Bare metal will do better than any number from a VM here.
- **With a cable** to a Raspberry Pi CM4 (Raspberry Pi OS), the chip as `lan0`, the WAN virtio to an
  iperf3 server on the host; Linux's PHY patch was loaded by then (until a power cycle):
  - TCP routed with NAT 935 Mbit/s each way; 200 pings, none lost, 0.40 ms on average.
  - CPU: idle 0 %; at 100 Mbit/s about 12 % of each datapath core; at full rate both about 100 %,
    with QEMU's traps in it.
  - The link dropped 6 times under full load (3 renegotiations, 3 times the CM4's port down for
    1 s): traffic went on each time, 4 to 6 s after the drop with the renegotiation in
    it. **The chip did not switch itself off in any of them**, so the restart ran for none. Seen so
    far only when our side's PHY leaves power-down or changes mode: at start-up, and not every time.

Not tested yet: latency under load, small frames, the drop counter, upgrades, an hour of load, the
chip without the PHY patch under traffic.
