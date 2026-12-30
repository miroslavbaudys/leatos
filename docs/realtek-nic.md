# Realtek NICs: RTL8111H, later RTL8125 (M29)

Status: **works on the chip** (2026-12-19, §10), in a VM with the NIC passed through: 935 Mbit/s
routed, an hour of full load, upgrades and VM resets under load, latency as with virtio; and on
aarch64, in the CM4's slot (step 8). **RTL8111H: done**; not run on the CM4: hours of load. Later:
the RTL8125 (step 9), which needs a card.
The goal is a driver for the Realtek PCIe NICs found in most cheap mini PCs and many ARM router
boards, next to `drivers/igb.rs`. First the RTL8111H (also sold as RTL8168H, 1 Gbit/s), because two
of them are at hand; then the RTL8125 (2.5 Gbit/s), which shares the design but not all registers.

## 1. Why, and what it opens

- **x86 mini PCs** (N100 class): LeatOS on bare metal, or in a VM with the NIC passed through,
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
- **PCIe read requests** are 512 bytes after a reset; the chip needs at least 1024 to send at line
  rate (§10).
- **`TXCFG` bit 7** (the chip manages its transmit FIFO) must stay set: §10.
- **Interrupt causes** stay latched in `ISR` while `IMR` masks them, and a latched one raises a
  message as soon as it is unmasked. One 32-bit write to 0x3c sets `IMR` and clears `ISR`.
- **A reset** clears only the two enable bits and the chip's place in the rings; every other
  register keeps its value. It is done at the first look.
- **PHY:** internal, through `PHYAR` (0x60); link state in one byte at 0x6c.
- **Drop counter:** in a 64-byte block the chip writes to memory on request (`DUMPSTATS`, 0x10);
  the missed-packet count in it is only 16 bits wide.

## 4. Sources and licence

Realtek publishes no full datasheet for this chip. LeatOS is MIT / Apache-2.0, so:

- **Reference:** FreeBSD `sys/dev/re/if_re.c` + `sys/dev/rl/if_rlreg.h`, OpenBSD
  `sys/dev/ic/re.c` (RTL8111H) and `rge(4)` (RTL8125), and Realtek's own FreeBSD driver
  (`realtek-re-kmod`), which knows this chip best. They carry the four-clause BSD licence:
  learn the register facts and write our own code; copying a passage or a table would bring its
  notice along.
- **Linux `r8169` is GPL-2.0:** use it running, to compare behaviour (register dumps with
  `ethtool -d`, counters, throughput on the same port). No code or tables from it.
- **No firmware blob** in the repository or the image.

## 5. Risks

1. **The lost doorbell (§3).** It would show up as rare latency spikes, the thing this router
   exists to prevent. The driver rings again at a reap that leaves frames (§6), keeps the TX-done
   interrupt on so that a reap happens, and reports and restarts a ring stuck for a second. Step 5
   tests for it.
2. **No QEMU model.** QEMU has the RTL8139, a different chip. CI-style lab runs cannot cover this
   driver; it is tested on the Proxmox host only, so as much as possible goes into a host-tested
   crate (§6).
3. **ASPM.** Link power saving has a history of lost packets and TX timeouts on this chip, on some
   boards. FreeBSD turns L0s, L1 and CLKREQ off by default. LeatOS should too, in the NIC's link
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
  for frames left behind a completed one, or 100 µs after the last time; the sender comes back by
  then (`tx_look_in`), at most 3 times without a completed frame (no link).
- **Restart:** `keep_enabled` (when an interrupt reports a link change, and once a second) looks
  whether the chip switched itself off; then it resets it, refreshes both rings in memory and
  enables it again: one register read. Nothing cheaper works (§10). Frames in flight are lost.
  A reset that does not finish (0.1 s with the port locked) is tried again after 2, 4 … 64 s.
- **`Drop`** of a chip that does not stop keeps its packet buffers for good: it may still write.
- **RX:** one buffer per frame; a frame that spans descriptors is dropped up to and including its
  end (igb's `rx_discard`). If the pool is empty the buffer is reused and the frame dropped.
- **Interrupts:** one vector. The chip does not mask itself when it fires, so `ack_interrupt` masks
  it and clears the causes in one write, before the rings are drained. `unmask_irq`: if the RX ring
  has frames again, it stays masked and the task polls on, with no register access; else it reads
  `ISR` once, looks at the rings again and unmasks. What came in since the clearing is still latched
  and fires then. The read makes sure the clearing has arrived: without it, a cause could be
  cleared after the ring was looked at, and its frame would wait for the next one. It also tells of
  a link change. TX completions use the same vector (the lost doorbell needs them), so a blocked
  sender is woken by them; `has_tx_vector` = false.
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
  Raspberry Pi OS, or a laptop), not to the home network: as a LAN port LeatOS would serve DHCP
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
| 4 ✅ | RX, TX, interrupts | a client gets a lease and reaches the web interface; 5 h idle (planned: 24) without an interrupt storm or a lost one |
| 5 ✅ (control not reached, §10) | Load: 1 Gbit/s each way and both ways, 64-byte frames, the doorbell | no "no progress" line in 1 h, also with the cable pulled under load. Control: the re-ring removed, frames get stuck (if not, the case was not reached) |
| 6 ✅ | Restart paths: in-RAM upgrade under load, VM reset under load, watchdog reset | link and traffic return each time. Control: `Drop` without the stop sequence, judged by the IOMMU faults in the host's log |
| 7 ✅ | Latency: `bufferbloat.sh` shaped, compared with virtio and Linux | no worse than virtio in the same VM; CPU per Mbit/s recorded; decide on TX interrupts and moderation |
| 8 | ✅ INTx (removed by M30) and aarch64 (2026-12-19) | a card in the CM4's slot: 941 Mbit/s routed, both directions at once (docs/raspberry-pi.md step 6; on MSI-X: docs/msi-x-arm.md §3) |
| 9 | RTL8125 | needs a card; a separate register set (32-bit `IMR` / `ISR`, other doorbell) over the same rings and design |

**M29 is done with steps 1–7.** Steps 8 and 9 wait for hardware.

Step 8 is more than routing an interrupt. Where DMA is not coherent (the CM4), four 16-byte
descriptors share one 64-byte cache line, so writing back one could overwrite what the chip just
put into its neighbour. The rings then come from uncached memory, and packets get cache
maintenance (docs/raspberry-pi.md steps 5 and 6: without it no packet gets through).

After each kernel step: `cargo kcheck-x86`, clippy for both architectures, and smoke + lab with
`LEATOS_ARCH=x86_64` and `QEMU_NIC=igb`, to show the other NICs still work.

## 9. Open questions

- After a VM reset the chip runs on until the driver stops it (§10), so frames received in that
  time are written to memory the new kernel may already use. No harm seen in 10 resets.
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
  per run, none damaged. Runs with drops took 2–3 s longer, which is not explained.
- **Cheaper than a reset?** No: setting the enable bits again, or loading the TX ring's address
  again before, between or after that, left the port dead in 120 of 120 link drops, also with
  nothing in flight; a reset worked each time. The first restart also wrote all settings again, for
  nothing: 231 µs. Without that: 120 of 120 link drops recovered, the longest hold of the core
  118 µs in the VM with the interrupt's own accesses in it (277 µs before). Repeated on 2026-12-19
  with the FIFO bit right (below), in case that had been the reason: still dead in 120 of 120
  without a reset, recovered in 30 of 30 with one.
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

### Long runs, latency, restarts (2026-12-19)

The same set-up, the CM4 as the client behind the NAT, Linux's PHY patch on the chip.

- **The sender got stuck** under two-way full load, 1 to 5 times in 2 minutes, until the
  once-a-second check restarted the chip. The cause was ours: the driver wrote `TXCFG` with bit 7
  clear, which the chip has set by itself and which lets it manage its transmit FIFO. The FIFO then
  held data for good, and no doorbell helped. Linux on the same port: none in 4 minutes. With the
  bit set: none in 7 minutes of short runs, and none in the hour below.
- **An hour of two-way full load**, the CM4 renegotiating the link every 5 minutes: 331 M frames
  received, 236 M sent, 11 link drops, no stuck sender, no restart, heap steady.
- **Interrupts:** a cause latched while masked does raise a message once unmasked (counted on the
  chip). Interrupts per second, before and after the change to one write per interrupt: full upload
  14,664 → 3, full download 13,548 → 7,170, both ways 12,499 → 1, 100 Mbit/s up 1,261 → 296,
  down 1,794 → 2,009. Same throughput.
- **CPU** (with QEMU's register traps): 10–12 % per datapath core at 100 Mbit/s, unchanged; both
  100 % at full rate, where they poll.
- **64-byte UDP:** 49,000 packets/s each way and 146,000/s down: the router lost none. What iperf3
  misses on the way down is the CM4's own socket buffer (its overflow counter rose by exactly the
  missing 5,660 and 264,816). 130,000/s up: the chip missed 592 and 468 of 2.6 M (0.02 %).
- **Latency** (900 pings from the CM4 per case). Idle: median 0.75 ms, 99 % below 0.85 ms (virtio in
  the same VM: 0.82 / 0.94). Through an emulated 100/20 Mbit/s line with a 200 ms queue, LeatOS
  shaping to 90/18, under load: download 0.21 / 0.81 ms, upload 0.55 / 0.87 ms; virtio's 99 % is
  0.91 ms. Control, unshaped: medians 44 ms down and 172 ms up.
- **At a full gigabit of upload** pings take hundreds of ms, with virtio too: that queue is in the
  CM4's own sender. With the CM4 held to 900 Mbit/s: 0.6 ms, 99 % 0.86 ms.
- **VM reset under two-way load:** 10 of 10, link back in 5.4 s, no IOMMU fault. The chip was
  **still running each time**: QEMU's reset of the VM does not stop it. The driver stops it when it
  starts; what comes in before that is written to the old kernel's buffers.
- **In-RAM upgrade under two-way load:** 10 of 10, link back in 5.1 s, no bus master on at entry, no
  IOMMU fault. Control, `Drop` without the stop sequence (4 upgrades, kernel from before the FIFO
  fix): the next kernel found the chip "still running at entry" each time. No IOMMU fault there
  either, so that log proves nothing here: `pci::stop_bus_masters` had cut the chip off.
- **The doorbell:** control with the re-ring removed, 2 × 2 minutes of two-way load: no stuck frame.
  So the lost doorbell (§3) was not reached on this chip; the re-ring stays as a precaution that
  costs next to nothing, not as a proven need.
- **Missed frames:** the counter works (7 to 4,400 of about 10 M frames in 2 minutes of two-way
  load), and reception went on by itself afterwards.
- **5 hours idle:** about 2 interrupts per second, heap steady, no link drop; five connections
  through the port every 10 minutes, all answered.
- **Watchdog:** a `fault-hang` build with QEMU's i6300esb was reset 4 times in a row, and each next
  boot started the chip, which was still running. It hangs before the link is up; the link's return
  after such a reset is shown by the VM resets above.

### The sender comes back by itself (2026-12-30)

The port as LAN of a KVM guest, its peer behind a switch in a VLAN of their own; the kernel before
(`6df0608`) and after `tx_look_in`, 4 runs each in turn. 30,000 small requests a run, alone and 2 or
3 of them 5 to 40 µs apart: all answered, half within 0.2 ms, the longest 5.2 ms with either. So the
lost doorbell was not reached this time either. Routed TCP the same: 939 Mbit/s up, 929 down, 930 +
870 both ways. Not tried on the chip: a reset that does not finish.

### Without Linux's set-up (2026-12-19)

The host was powered off and on, and Linux never opened the port (`ethtool -i` shows no PHY patch
loaded since). The patch level the chip reports (PHY page 0xa43, 0x801e) is no evidence: it reads 0
with the patch as well.

- 10 minutes of two-way full load with 4 link drops, 3 upgrades and 3 VM resets under load, 1000
  pings: no stuck sender, all came back, none lost.
- **Sending reached only 882 Mbit/s**, not 940. All registers were compared before and after Linux
  used the port. The cause was not the patch but the PCIe **maximum read request**: 512 bytes after
  a reset, 4096 set by Linux. Switched back and forth on the running router: 882 at 512, 940 at
  1024, 2048 and 4096. The driver now sets 4096 itself.
