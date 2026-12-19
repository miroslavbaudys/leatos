# Ports from what is detected (M17, done in QEMU 2026-11-28)

2026-11-28. Today leatos has exactly four port names, `wan0` and `lan0`–`lan2` (the apu4's four
i211). NICs are detected (PCI scan, supported models, PCI order), but at most four are used, a
fifth is dropped without a word, and the 4 is spread over several places. Goal of M17: **still at
most 4 ports**, but with one cap everything derives from, names from what bring-up finds, NICs
beyond the cap reported, and configured ports the box lacks reported, so that raising the cap
later (a Proxmox VM with `net0`–`net31`, a 6-port mini PC, an apu with an extra card) is a
deliberate, bounded change: §5 lists what it needs.

## 1. Where the 4 is today

| Place | What | Limit it sets |
|---|---|---|
| `crates/config/src/lib.rs:61` | `PORTS = ["wan0", "lan0", "lan1", "lan2"]` | the names, everywhere |
| `crates/config` `unsupported()` | `[[network]] ports` other than `lan0`–`lan2` refused | networks |
| `crates/config/src/validate.rs` | `[port.<name>]` must be in `PORTS` | per-port settings |
| `kernel/src/net/shared.rs:200` | `MAX_PORTS = PORTS.len()` | ports brought up |
| `kernel/src/net/stack.rs:187` | `devs.iter().take(MAX_PORTS)`, `name = PORTS[i]` | extra NICs silently ignored |
| `kernel/src/net/stack.rs:427` | `PortSet(u8)` bitmask (`has` checks `i < 8`) | 8 ports |
| `kernel/src/net/stack.rs:266, 275` | MSI-X vector `i` (RX), `i + MAX_PORTS` (TX) | see vectors |
| `kernel/src/arch/x86_64/exceptions.rs:27` | `MSI_VECTORS = 48..=63`: 16 vectors | 8 ports × (RX + TX) |
| `kernel/src/arch/x86_64/irqchip.rs:30` | MSI-X entries `[Option<Region>; 16]` | 16 vectors |
| `kernel/src/net/datapath.rs:99` | `Touched = [bool; MAX_PORTS]` (per batch, on the stack) | compile-time size |
| `kernel/src/irq.rs:101` | `MAX_SHARERS = 4` per INTx line (aarch64 `virt`) | NICs per shared line |
| `kernel/src/net/mgmt.rs:1468` | `/api/status` `port_names` = the constant | web card rows |
| `kernel/src/net/mgmt.rs:1616`, `stack.rs:194, 695` | `PORTS[i]` indexed directly | safe via validation |
| `kernel/src/config.rs:35–51` | `port_index`, `set_ports` | names from `PORTS` |
| `kernel/src/main.rs:171` | packet pool: 8192 buffers, fixed | see §5 |
| `fwd::IfIndex = u8`, `MAX_LINKS = 1 + 16` | links are networks, not ports | not affected |
| `scripts/qemu-run.sh` | NICs: wan0, lan0, optional lan1 (`LAB_LAN1_PORT`) | lab coverage |

Already dynamic: `Shared::ports`, the datapath's per-port vectors (`port_links`, `ecn_seen`), the
Interfaces page and the Networks page's port choice (`lanPorts()`, from `/api/status`), the
per-port moderation values (`PortShared`). `config::set_ports` already records how many came up.

## 2. Design

- **One cap, `MAX_PORTS = 4`, in the config crate.** Everything else derives from it: the name
  table, `shared::MAX_PORTS`, `Touched`, the MSI-X TX vector offset. Compile-time asserts make
  the limits that do not derive from it explicit, so raising the cap fails to build until §5 is
  done: `MAX_PORTS <= 8` (`PortSet(u8)`) and `2 * MAX_PORTS <= 16` (`MSI_VECTORS`, the
  `irqchip` MSI-X table).
- **Names follow detection:** port `i` is `wan0` for `i = 0`, else `lan{i-1}`, so `lan0`–`lan2`
  with the cap, as today. One WAN (more than one WAN is out of scope). The names come from one
  const table in the config crate (`PORT_NAMES`, length `MAX_PORTS`), with `port_index(name)` /
  `is_port_name(name)`; `PORTS` goes, the kernel's `&'static str` port names stay.
- **The config accepts any name below the cap** in `[[network]] ports` and `[port.<name>]`: the
  config crate does not know the hardware. The kernel, which does, logs a line at load and after
  a save for each named port the box does not have (networks on a missing port are already left
  out with a line, `config::missing_networks`; `[port.*]` gets the same).
- **`igb_itr_us=` touches detected ports only** (✅ done 2026-11-28, ahead of the rest). It
  used to create a `[port.<name>]` entry for every name in `PORTS`, so on a box with fewer NICs
  (QEMU's default 2) the running config (`/api/config/effective`, CLI) and the boot-argument
  overrides in `/api/status` listed `lan1`, `lan2`, which would also have become missing-port
  lines and empty web rows under `port_names` = detected ∪ configured. Saves start from the
  stored config (`config::base`), so nothing was written back. Now the boot argument sets only
  present ports, `set_ports` rebuilds the running config from the stored one plus the boot
  arguments once bring-up knows the count (before it, every port counts as present, so
  bring-up reads the same values), and `overrides()` skips absent ports. Checked in QEMU (2
  NICs, `igb_itr_us=100`): only `wan0`, `lan0`; control (old code): `lan1`, `lan2` too.
- **Indexes from the config never pass `present`.** `PORTS[net.port]` (mgmt, stack) is safe
  only because validation bounds it; every such index is bounded by the detected count
  (networks on missing ports are already left out).
- **Bring-up:** all supported NICs up to the cap; a NIC beyond it is logged (`net: 5th NIC
  00:0a.0 not used (at most 4 ports)`), not silently dropped.
- **`/api/status` `port_names`:** the detected ports plus any port the config names, in index
  order; each interface keeps its entry in `interfaces`. The web card (already built from
  `port_names`) then shows exactly the box's ports and the ones with stored settings.
- **Order stays PCI order** (on the Pi its own port comes first, docs/raspberry-pi.md).
  Choosing which NIC is `wan0` by MAC is M13 step 6 ("ports by MAC", docs/proxmox.md); it builds
  on this and is not part of it (done 2026-11-28: `[port.<name>] mac`).
- **Cores:** unchanged. `dp_down` receives on wan0, `dp_up` on every LAN port.

## 3. Steps

1. ✅ (2026-11-28) **Config crate** (small): `MAX_PORTS = 4`, `PORT_NAMES`, `port_index`,
   `is_port_name`;
   `PORTS` goes (its users move to these); validation of `[[network]] ports` and
   `[port.<name>]` against `is_port_name`; `unsupported()` keeps refusing several ports per
   network (bridge) and takes its message from `PORT_NAMES`. The existing `validate::MAX_PORTS`
   (ports listed per network, 8) is renamed so the two do not mix. Host tests: every name up to
   the cap accepted, `lan3` refused, round trip; `config` fuzz target.
2. ✅ in QEMU (2026-11-28) **Kernel** (small): `shared::MAX_PORTS` from the config crate; the
   compile-time asserts
   (§2); bring-up up to the cap with the log line beyond it; missing-port lines for `[port.*]`;
   `port_names` = detected ∪ configured; every `PORTS[i]` user bounded by `present`
   (`igb_itr_us=` over the detected ports only: done, §2). `kcheck-x86`, `kclippy` on both
   arches.
3. ✅ in QEMU (2026-11-28) **QEMU and lab** (medium): `qemu-run.sh` `LAB_LAN_PORTS="p1 p2 p3"`
   (instead of `LAB_LAN1_PORT`; unset = today's layout) adds LAN NICs `lan1`, `lan2` and one past
   the cap on dgram sockets, in fixed slots. Lab check `LAB_PORTS=1` extended: with 3 LAN NICs every
   port comes up and named, a network on `lan2` (not covered in QEMU before) gets a lease and
   routes; the 5th NIC is reported unused (controls: `LAB_PORTS_NET=lan0`, `LAB_PORTS_EXTRA=0`).
   `igb_itr_us=` on the default layout was checked by hand in QEMU (§2), not as a lab check. Smoke +
   lab on aarch64 (INTx) and x86_64 (MSI-X), `QEMU_NIC=igb` and virtio, `QEMU_PROXMOX=1`.
4. ✅ in QEMU (2026-11-28) **Web interface** (small): checked in Chrome with 3 LAN ports and
   with 1 (`QEMU_NET=user`, which now also takes `LAB_LAN_PORTS`; igb, a store with networks on
   lan0–lan2 and `[port.lan2]`). 3 ports: Interfaces lists wan0, lan0–lan2 with their queues and
   networks; Network cards has four rows, lan2 at its stored 30 µs in effect; Networks shows
   wired on lan1, wired2 on lan2. 1 port: the log says wired / wired2 left out and `[port.lan2]`
   unused; Network cards shows wan0, lan0 and lan2 ("none on this port now", 30 kept, "applies
   when a NIC appears"); the two networks stay editable on their ports (clients "–"; no hint on
   the page that the port is missing, as before M17). Fixed: the networks' port menus were
   built before the first `/api/status` arrived and then held only lan0 and their own port
   (seen in Chrome; reproduced in the page: config first → `lan0,lan1`; now refilled on the
   next status, `refreshPortMenus`, keeping each choice); three texts still said "the LAN
   port" / "lan0".
5. ✅ (2026-11-28) **Docs** (small): CLAUDE.md "Ports" line, kernel/CLAUDE.md, docs/config-v2.md
   (port names), docs/boot-arguments.md (`igb_itr_us=`: detected ports only), docs/lab-tests.md,
   docs/proxmox.md (at most 4 NICs, step 6 builds on this), roadmap M17 status.

Steps 1–2 change nothing for the apu4 (four NICs, same names, same order); step 3's lab run with
the default layout is the check for that.

Done so far (2026-11-28): steps 1–2. The asserts fire (cap 9: both; cap 8 builds on x86_64).
`store-test.sh` now checks `port_names` (present ports; `[port.lan2]` with no such NIC listed and
logged unused; control: the next save drops it). Passed: host tests, `config` fuzz 5 min
(1.8 M runs), kclippy for every feature on both arches, store-test (aarch64, x86_64, igb),
cli-test x86_64, smoke both arches, lab aarch64 / x86_64, `LAB_PORTS=1` aarch64 and x86_64 igb
(the latter once failed its ECN download check on a cut-off console read, passed on rerun).

Step 3 (2026-11-28). It found a kernel bug: with the store disk on an INTx line shared with a
NIC (aarch64 `virt`, here once the extra NICs moved the disk to slot 5 or 6) the router hung
after the watchdog line. virtio-drivers negotiates `RING_EVENT_IDX` for virtio-blk and then
ignores `disable_interrupts`, so the polled disk interrupted, nobody acknowledged it, and the
NIC's datapath task never stopped running. Fix: `Disk::open` sets Interrupt Disable in the PCI
command register for every polled disk (`Pci::disable_intx`); before and after on the same
layout is the control (hang / boots). Also found: on Proxmox with igb passthrough a 5th NIC
(`hostpci4`, root port at 10.0) is scanned first and becomes `wan0` (§5), so the lab leaves it
out there. Passed: `LAB_PORTS=1` on aarch64 virtio and igb, x86_64 virtio and igb,
`QEMU_PROXMOX=1` virtio and igb; controls `LAB_PORTS_NET=lan0` (no lease on either wire) and
`LAB_PORTS_EXTRA=0` (only the 5th-NIC check fails) fail as they should; lab default, smoke both
arches, store-test (virtio, sd, ahci, x86_64), install-test (virtio, ahci), lease-test ahci,
kclippy for every feature on both arches. One aarch64 virtio run failed the queue-limit check
(wan0 sojourn 121 ms, limit 120; 96–99 ms in 14 other runs), two reruns passed at 97 ms.

## 4. Open questions

None at the cap of 4: the pool, the MSI-X vectors (8 of 16), the INTx sharing and the name shift
after a failed NIC are all as today. They come back when the cap is raised (§5).

## 5. Raising the cap (later, not M17)

When a box needs more than 4 ports, raising `MAX_PORTS` is the one change; the asserts (§2)
point at the rest:

- **Up to 8:** `PortSet(u8)` and the 16 MSI-X vectors fit exactly (8 × RX + TX). Past 8:
  `PortSet(u16)`, 32 MSI vectors (the IDT has room above 63) and a larger MSI-X table in
  `irqchip` (small, but arch code).
- **Pool budget.** The pool is a fixed 8192 buffers (`main.rs:171`). igb pre-posts `RX_RING` =
  256 per port plus up to `TX_RING` = 64 in flight, so 8 igb ports hold about 2560 buffers in
  rings before anything is queued; the WAN ingress stage and every LAN qdisc (`queue_pkts`) draw
  from the rest (the swarm overflow was one such limit). Write down the worst case (rings +
  every qdisc limit) against the pool, and scale the pool with the port count or accept the
  shortfall (on exhaustion we drop, never grow). Lab: `LAB_SWARM` with every LAN NIC, no pool
  allocation failure.
- **INTx on aarch64 `virt`:** every PCI device lands on one of four lines (slot + pin, mod 4),
  `irq::MAX_SHARERS = 4` each. 8 NICs + the store disk + the watchdog is at most 3 per line if
  spread evenly: `qemu-run.sh` places the NICs in explicit slots rather than relying on the
  default order.
- **Name shift:** a NIC that fails bring-up renames every unpinned port after it (PCI order);
  with more ports, more networks move without a word. Ports by MAC (`[port.<name>] mac`, M13
  step 6, done 2026-11-28) pins the ones that matter; bring-up logs each port's PCI address and
  MAC.
- **PCI order on Proxmox with passthrough** (seen in the lab, 2026-11-28): `hostpci4` and up sit
  on root ports at `pcie.0` 10.x, scanned before `hostpci0`–`3` at 1c.x, so a 5th passthrough
  NIC becomes `wan0` and the rest shift. Past 4 passthrough NICs, ports by MAC (M13 step 6,
  `[port.<name>] mac`, done 2026-11-28) is needed, not optional. virtio `net0`–`net4`
  (0x12–0x16) keep their order.
- **Cores:** `dp_up` serves every LAN port; with many busy ones it is the bottleneck (the
  small-packet test: one core about 235k pkt/s); spreading LAN ports over more cores is separate
  work (docs/smp.md).
- **Lab:** `LAB_LAN_PORTS` up to the new cap + 1, the web card and Interfaces page with every
  row, `QEMU_PROXMOX=1`.
