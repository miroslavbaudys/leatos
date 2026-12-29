# Bufferbloat mitigation with CAKE

**Goal:** low latency under load is a first-class feature of LeatOS, not an
add-on. The target behaviour is that a saturated uplink or downlink adds no
more than about 5–10 ms of queueing delay (in Linux terms, "A+" on bufferbloat
tests), with fair sharing between flows and between LAN hosts.

The chosen algorithm is **CAKE** (Common Applications Kept Enhanced, Linux
`sch_cake`, 2018; paper: Høiland-Jørgensen, Täht, Morton, *"Piece of CAKE"*).

## 1. The problem
The real bottleneck is the ISP link (DSL, cable, fibre or LTE), and the modem
or ISP equipment in front of it has large, dumb FIFO buffers. Under load,
packets wait there for hundreds of milliseconds. The fix is to **shape slightly
below the bottleneck rate** in the router, so the queue forms in the router,
where a smart queue manages it.

## 2. What CAKE consists of (what we have to implement)

| Component | What it does | Notes for LeatOS |
|---|---|---|
| **Shaper** | Rate-based (not token bucket): computes when the next packet may leave, with ns precision | Needs **high-resolution, tickless timers** |
| **Overhead compensation** | Counts real on-wire bytes: PPPoE (8), Ethernet (14+4 FCS), VLAN (4), ATM cells (48/53), PTM (64/65), MPU | Essential with PPPoE. The PPPoE layer knows the encapsulation, so derive defaults automatically |
| **Flow queueing** | 1024 queues, 8-way set-associative hash (very few collisions), DRR++ scheduling, sparse-flow boost | Needs a flow hash per packet |
| **Host isolation** | `triple-isolate` (default) / `dual-srchost` / `dual-dsthost`: fairness per *host* first, then per flow | Must use **pre-NAT internal addresses**. Linux needs the `nat` keyword plus a conntrack lookup; **we own conntrack, so we get this for free** |
| **AQM: COBALT** | CoDel (sojourn-time based, 5 ms target, 100 ms interval) combined with BLUE (handles unresponsive flows); ECN marking | Needs an **enqueue timestamp per packet** |
| **DiffServ tins** | `besteffort`, `diffserv3/4/8`: priority tins with bandwidth thresholds, classified by DSCP | Classification at enqueue time |
| **ACK filter** | Drops redundant pure TCP ACKs on asymmetric links (upload-limited DSL) | Optional, but useful for SOHO |
| **Ingress mode** | Shapes *download* traffic. Linux needs an IFB device; drops still count toward the rate | We can do it natively (see §3.4) |
| **Memory limit** | Caps bytes queued, dropping from the fattest flow on overload | Interacts with the packet buffer pools |

We'll port the logic from Linux `sch_cake.c` (about 3k lines of C). It is
dual-licensed GPL-2.0/BSD (**verify the SPDX header before porting**; our
project is MIT/Apache, so we need the BSD option). Related specs: RFC 8289
(CoDel) and RFC 8290 (FQ-CoDel).

## 3. Architectural consequences: design for this now

These constraints affect milestones that come **long before** CAKE itself,
which is why they are recorded here.

### 3.1 No hidden queues (M2, drivers)
The qdisc must be the **only** place where packets wait. Any other buffer
(NIC TX ring, driver software queue, RX backlog) is a "dumb FIFO" that undoes
CAKE.
- **TX is pull-based:** the egress scheduler *pulls* packets from the qdisc
  only when the driver has room and the shaper allows it. Nothing ever pushes
  into a driver queue.
- **Byte-limited TX rings (BQL-style):** limit the bytes in flight in the NIC
  ring and tune the limit from completion events. On virtio the ring drains
  almost instantly, but real NICs (M8+) need this.
- **Drain RX promptly** so the RX ring doesn't become the hidden queue for ingress shaping.
- **Status (M2):** implemented in `drivers/virtio_net.rs` + `net/device.rs`:
  `can_transmit()` = free descriptor **and** in-flight bytes below
  `tx_byte_limit` (fixed: igb 8 × 1514 B; virtio-net 32 × 1514 B since 2026-12-03, as its
  ring empties into the host's memory, where these bytes are microseconds, and 8 capped KVM
  at ~1.1 Gbit/s: docs/proxmox.md §1.3).
  (The router's own frames go into the same qdisc; smoltcp, which carried
  them until 2026-11-27, got a TX token only when there was room.) Adaptive (BQL) limits
  are still open (fixed limits so far, also on the apu4). The bounded packet pool
  (`net/packet.rs`, 8192 × 2 KiB + headroom, `main.rs` `net_pool_size`) carries
  `PacketMeta` and has 128 B of headroom on every received packet, for
  re-encapsulation without a copy.

### 3.2 Timers and scheduling (M1, kernel core)
- A 1500-byte packet at 50 Mbit/s takes 240 µs, and at 500 Mbit/s 24 µs. The shaper
  needs **µs-precision wakeups**, so timers are **tickless**: program
  `CNTV_CVAL` (x86_64: the LAPIC one-shot timer) to the next deadline. No
  periodic jiffies tick.
- The generic timer runs at 24 MHz under HVF (about 42 ns resolution), which is good enough.
- **Measured in M1:** tickless sleeps land within 0–6 µs while the CPU is
  busy, but when idle in `wfi` the *host* (macOS HVF) adds 0.3–3 ms of wake-up
  latency (roughly 25 % of the sleep, capped at ~3 ms).
- **Hybrid idle (implemented, M6 step 1):** `timer::set_spin_window(w)`. The
  comparator is armed `w` early; when the next deadline is within `w`, the
  executor spins with IRQs enabled instead of `wfi`, and the exact-deadline
  interrupt arrives in microseconds. `w` = 4 ms on virtual machines
  (aarch64: the DTB root `linux,dummy-virt`; x86_64: the CPUID hypervisor
  bit) and 0 on physical machines and under KVM (x86_64: CPUID's
  `KVMKVMKVM` leaf; KVM wakes a halted vCPU fast, docs/proxmox.md §1.2)
  (`config::idle_spin_window`; boot
  argument `idle_spin_us=`). `timer::pending()` also checks the deadline
  directly, so a late or lost interrupt cannot stall timers. Measured (HVF):

  | sleep | wfi only (M1) | hybrid idle | idle-poll |
  |---|---|---|---|
  | 1 ms | +270 µs | **+1 µs** | +1 µs |
  | 10 ms | +2.5 ms | **+1–4 µs** | +1 µs |
  | 100 ms | +0.04–3 ms | **+1–2 µs** | +0–3 µs |
  | idle host CPU | ~0 % | **~0 %** | 100 % |

  TCG: +35–38 µs, previously 0.6–3 ms. The 100 µs sleep in the boot
  self-test shows +220–350 µs **with NICs present, in every idle mode,
  including pure polling** (+5 µs without NICs). That's CPU contention, not
  timer slack: the Datapath-priority network task is busy with boot-time
  DHCP/stack work, and the Service-priority self-test waits, as designed.
  CAKE's datapath work runs at Datapath priority itself, but long datapath
  polls still matter; keep them short.
- **Executor priorities:** the datapath (RX → forward → qdisc → TX) must
  never wait behind a slow service task (DNS, CLI). M1's executor gets at
  least two priority classes, and the datapath work runs first on every loop
  iteration.
- Interrupt handlers only acknowledge and flag. All work happens in executor
  context, so timer latency stays bounded by the longest task poll. Keep polls short.

### 3.3 Packet buffer metadata (M2, M4)
Every packet buffer carries metadata, computed once:
```rust
struct PacketMeta {
    enqueue_ts: u64,        // CoDel sojourn time
    flow_hash: u32,         // pre-NAT 5-tuple (from conntrack)
    src_host_hash: u16,     // pre-NAT internal host, for host isolation
    dst_host_hash: u16,
    tin: u8,                // from DSCP
    ecn_capable: bool,
    wire_extra: u32,        // beyond the frame: the tunnel's headers
    is_pure_ack: bool,      // ACK filter
}
```
Pool size: the packet buffer pools must be able to hold CAKE's memory limit
(several MB per instance) plus the rings.

### 3.4 Pipeline position (M4)
**Status (M4):** the egress hook exists. `crates/qdisc` defines the `Qdisc`
trait, with `BFifo` (bounded tail-drop) as the placeholder. Every port's
egress, including the router's own traffic, goes through it, and
the NIC pulls from it (`net::datapath::flush_port`). `PacketMeta` is filled from
conntrack: a keyed flow hash of the **pre-NAT** original tuple (identical
in both directions), pre-NAT host hashes, DSCP, ECN and pure-ACK. The
only other buffering is the neighbor table's ≤ 3 packets per unresolved
next hop. Not done yet: the DSCP→tin mapping.

```
WAN RX ─► decap (VLAN/PPPoE) ─► conntrack/NAT ─► classify ─► [CAKE ingress] ─► forward ─► LAN TX
LAN RX ─► conntrack/NAT ─► classify ─► forward ─► [CAKE egress on WAN] ─► encap ─► WAN TX (pull)
```
- **Egress (upload):** one CAKE instance on the WAN interface, at the
  configured upload rate, with overhead matching the WAN encapsulation.
- **Ingress (download):** one CAKE instance in *ingress mode* between WAN RX
  and forwarding, at the configured download rate. This replaces Linux's IFB
  trick and also covers traffic to the router itself and multiple LAN ports.
- Classification happens **after conntrack**, so the flow and host hashes
  use the internal (pre-NAT) addresses in both directions.

**Status: WAN ingress stage ✅ (2026-11-19).** Before it, the download was
shaped on `lan0` egress, so everything leaving `lan0` was held to the
download rate: traffic routed *between* the networks (main → guest/IoT,
all on `lan0`) and the router's own replies too, and it competed with the
internet download. Now (`net::datapath`, `Shared::ingress`):
- `dp_down` runs forwarded packets from the WAN through the forwarder
  (conntrack, NAT, classification as before), then into the ingress
  qdisc: CAKE (`ecn_down`, `isolation`, `qdisc=` as for the ports) behind
  `Shaper::ingress` at `shaping.down_kbit`. The egress link and next hop
  ride in `PacketMeta`; `Datapath::drain_ingress` (each `dp_down` pass,
  which also sleeps until the shaper's next release) hands what the
  shaper releases to the neighbor table and the egress qdisc.
- **Ingress mode** (`qdisc::shaper`): every byte that arrived used the
  downlink, so AQM drops at dequeue and overflow drops at enqueue are
  charged to the rate, and so is WAN traffic that never enters the queue
  (frames for the router, firewall drops, PPPoE control: `Shaper::charge`,
  once per RX batch). The shaper sees frames with the WAN's VLAN tag and
  PPPoE header removed, so their 4 + 8 bytes are added to the overhead as
  on the upload.
- **Failsafe and cap** (2026-12-05, after a 417 ms wait behind the 97 ms
  ingress queue on the apu4): traffic that ignores drops and arrives a
  little faster than the shaped rate (the line is faster than the
  shaping) was all charged, the release time ran ahead of `now` without
  bound and delivery collapsed (host simulation: 16 % of the rate at
  1.05x, nothing at 1.2x; a stall also drives BLUE up for seconds). As
  CAKE's `failsafe_next_packet`, a second release time that only released
  packets advance (by 1.5x their time) lets kept packets out at >= 2/3 of
  the rate; unlike CAKE's it restarts at `now` unless it released the
  packet, so a long backlog at the full rate can't push it ahead. It has
  no release window (2026-12-06): with the 1 ms window it came before the
  main clock in any backlog, and the apu4's soak counted ~20 % of busy
  downloads as failsafe releases with nothing charged (host test
  `ingress_backlog_at_the_rate_is_not_failsafe`: 1250 of 2500 before). Charges
  reach at most 50 ms ahead (`MAX_CHARGE_LEAD_NS`; CAKE has no cap), so
  the link is back at the full rate right after an overload. Tests:
  `ingress_overload_keeps_delivering`, `ingress_recovers_after_an_overload`
  (controls: each part removed fails one of them); lab `LAB_FLOOD=1` (UDP
  at 130 % of the rate: 66 % delivered; control `ingress_failsafe=0`: 2 %,
  docs/lab-tests.md). The `qdisc` stats line
  shows `held max` (longest hold-back of a waiting packet per 10 s) and
  `failsafe` (packets it released); `/api/status` `ingress`
  `failsafe_releases`. Under AQM drops it fires about once per drop (a
  charged drop leaves 2 packet times to the next release, the failsafe
  allows 1.5), more when a dequeue drops several: the apu4's soak counted
  1.45 per drop in a saturating download (2026-12-11), host simulation
  1.5 with 2 drops per dequeue, 1.67 with 3; that is no overload. It
  counts the packet the main clock let out in the dequeue that dropped
  (read after that dequeue's charge) instead of the next one, which the
  failsafe lets out early: same totals and rates (lab `LAB_FLOOD=1` with
  the order swapped: 6367 vs 6327 kbit/s, failsafe 8566 vs 8522).
- LAN egress (`lan0`–`lan2`) is CAKE **without a rate**: the NIC's pull-based TX is the
  limit, so between-network traffic runs at what the router can forward
  (lab, HVF: ~230 Mbit/s main → guest with a 10 Mbit/s download shaper;
  9.3 Mbit/s with the old placement).
- Lab (`LAB_GUEST=1`): `lan to guest` (the client's VLAN 20 interface in
  its own network namespace serves 5 MB to the main LAN; must exceed twice
  the download rate; negative control `LAB_ROUTER_ARGS=shape_ingress=0`,
  the old placement); download ECN read from `qdisc ingress`; latency
  under load pings the ISP, so the replies cross the ingress queue
  (negative control `qdisc=codel`: ~7 ms).
- `/api/status` `ingress` (`null` with `shape_ingress=0`), CLI `status`
  line `ingress`, a row in the web page's queue table.
- Packet pool 1536 buffers then (three qdiscs of 384 + RX rings); 8192 since
  2026-11-21 ("Queue packet limit for swarms").
- Routed LAN ports `lan1`, `lan2` (M10 step A, no bridge) put more than one
  port behind this stage, which needed no change here.

### 3.5 Sans-IO implementation (crates/qdisc)
CAKE is pure logic, so it lives in `crates/qdisc` (`no_std`, no I/O). Time is
passed in as a parameter:
```rust
trait Qdisc {
    fn enqueue(&mut self, pkt: PacketRef, now: Nanos) -> EnqueueResult; // may drop or ECN-mark
    fn dequeue(&mut self, now: Nanos) -> Dequeue;  // Packet | WaitUntil(Nanos) | Empty
}
```
The benefit is **deterministic simulation tests** on the host: synthetic
flows, simulated time, and assertions on fairness, sojourn targets and drop
behaviour without any VM.

## 4. Implementation plan (incremental)
1. **CoDel** single queue: get the sojourn-time logic right (RFC 8289).
2. **FQ-CoDel** (RFC 8290): useful on its own and the base of CAKE.
3. **CAKE shaper + overhead compensation**: shape egress at a fixed rate.
4. **COBALT, set-associative hashing, host isolation (via conntrack)**.
5. **Ingress mode** for download shaping ✅ (2026-11-19, §3.4).
6. **DiffServ tins, ACK filter**.
7. **Autorate** (later): adjust the shaper rate for variable links (LTE,
   cable) from latency probes, like `cake-autorate`. This is easy to integrate natively.

### Status: CoDel (M6 step 2)
`crates/qdisc/src/codel.rs`: RFC 8289 CoDel (target 5 ms, interval 100 ms,
integer control law, ECN marking via `Packet::mark_ce`, resume-count
logic, hard limits with tail drop). It is the egress qdisc on both ports
(384 packets / 384 × 1514 B hard limit). Host simulation with one
Reno-like flow (48 Mbit/s, RTT 20 ms):

| queue | median sojourn | p99 | utilisation |
|---|---|---|---|
| deep FIFO | 250 ms | – | ~100 % |
| CoDel, drop | 0.2 ms | 15.6 ms | 0.86 |
| CoDel, ECN | 0.2 ms | – | 0.86 (21 marks, 0 drops) |

The utilisation follows single-flow Reno theory (≈ 0.89 with a queue of
≈ 0.25 BDP); more flows fill the gaps. The kernel prints per-port qdisc
statistics every 10 s while there's traffic (sent, AQM drops, ECN marks,
overflow drops, backlog, max sojourn), and a boot self-test checks ECN
marking on a real packet buffer.

**Expected effect on the real line:** CoDel only acts where LeatOS's
*own* queue builds. If the bottleneck is upstream (home router/ISP/Wi-Fi,
§6b), LeatOS's queue stays short and nothing changes. The qdisc stats
show which case applies. The **shaper** (next step) makes LeatOS the
bottleneck on purpose, so that CoDel/CAKE control the queue.

### Status: shaper (M6 step 3)
`crates/qdisc/src/shaper.rs`: a rate shaper around any qdisc (CAKE-style:
rate-based `next_tx` instead of a token bucket; 1 ms release window so the
datapath wakes ~1×/ms; no credit after idle). In the kernel, each port is
`Shaper<Codel>` (later `Shaper<FqCodel>`, now CAKE by default, see below): the **WAN egress** is
shaped at the upload rate and the
**LAN egress** at the download rate. With one LAN port, shaping LAN egress
is equivalent to an ingress hook for download traffic, except that it also
caps traffic between networks on that port; the WAN ingress stage (§3.4,
2026-11-19) replaced it (`shape_ingress=0` brings it back). The network task
sleeps until the shaper's next release (`FlushResult::shaper_wake_ns`), and
hybrid idle makes that wake-up µs-precise.

Rates are **boot arguments**: `shape_up=` / `shape_down=` (kbit/s) and
`shape_overhead=` (bytes per packet). Pass them with `QEMU_APPEND`, or with
`scripts/mac-internet.sh --shape 42:50` (Mbit/s).

| Evidence | Result |
|---|---|
| host simulation: rate accuracy (1–100 Mbit/s) | within 1 % |
| host simulation: TCP-like flow, deep dumb downstream buffer at 48 Mbit/s | unshaped **434 ms** downstream queue (util 1.00); shaped at 43 Mbit/s + CoDel **0.10 ms** (util 0.78, single Reno flow) |
| lab (`scripts/lab-test.sh`, shaped 10/10 Mbit/s), HVF | down 9.55 Mbit/s, up 9.50 Mbit/s, ping to router *during* the download avg 7.9 ms / max 19 ms |
| lab, TCG | down 9.53, up 8.2 Mbit/s (TCG overhead on 20 short uploads; near the 8.0 bound) |
| negative control: unshaped router, same client expectations | fails (221 / 137 Mbit/s) |

### First real-line run with shaping (42/50 Mbit/s)
The queue **moved into LeatOS**: the WAN shaper throttled 113k times, and
the macOS Wi-Fi path no longer holds the standing queue. But CoDel's
signals barely slowed the senders:

```
qdisc wan0 : shaped 42000 kbit/s, … aqm drops 16, ecn marks 5673, overflow drops 842, backlog 363 pkts, max sojourn 106 ms
```
Upload: 40.4 Mbit/s with **+106 ms** added (p90), down from +199 ms
unshaped. That's exactly the ~105 ms that 363 packets take at 42 Mbit/s: the
queue sat at the hard limit despite ~380 ECN marks per second. Hypotheses:
macOS TCP reacting weakly to ECN (or disabling it per connection), ECN
feedback lost on the path, or a marking problem visible only end to end.
The download phase was invalid (Cloudflare rate limit), so the download
fallback sources were added.

**A/B, ECN on vs off (2026-11-09, shaped 42/50, one run each):**

| run | upload Mbit/s | upload added p90 | WAN max sojourn | download Mbit/s | download added p90 | LAN max sojourn |
|---|---|---|---|---|---|---|
| ECN on | 40.3 | **+104 ms** | 106 ms (4842 marks, queue at limit) | 44.3 | +83 ms | 90 ms (702 marks) |
| ECN off (`ecn=0`) | 37.6 | **+41 ms** | 41–45 ms (163 drops) | 44.7 | +85 ms | 89 ms (545 drops) |

- **Upload: drops work, CE marks mostly don't.** macOS has classic ECN on
  (`net.inet.tcp.ecn=1`, L4S off), so L4S isn't the explanation. Leading
  hypothesis: **ECN bleaching** upstream (the home router or ISP clears the
  ECN bits after LeatOS marks them), so the receiver never echoes ECE.
  Diagnostic added: per-port counters of ECN codepoints and TCP ECE/CWR
  flags on forwarded packets (`ecn rx …` console lines). ECE on ACKs
  arriving from the WAN would show that the marks survived.
- **Download: even drops don't contain the queue** (545 drops, still ~89 ms).
  Likely the senders (CDNs, often BBR) barely react to loss. A single-queue
  AQM can't fix that. **Flow isolation** (FQ-CoDel / CAKE: per-flow queues,
  sparse flows first) is the fix: a bulk flow then only delays itself, and
  the ping (or a game, a call, DNS) bypasses it.
- Download throughput (44.5 Mbit/s) was below the 50 Mbit/s shaping rate,
  so at times the real downlink was the bottleneck. Ingress shaping needs
  more margin (CAKE recommends ~85–90 % for ingress).

### Status: FQ-CoDel (M6 step 4)
`crates/qdisc/src/fq_codel.rs` implements RFC 8290. Packets are hashed by
`PacketMeta::flow_hash` (keyed, pre-NAT 5-tuple from conntrack) into 1024
flow queues, each with its own CoDel state. The CoDel control law was
factored out of `codel.rs` (`Vars`, `Source`) for this, so both qdiscs share
one implementation.

- **DRR:** deficit round robin, quantum 1514 B, so sharing is byte-fair
  whatever the packet size.
- **New-flows list:** flows that become active are served first. Sparse
  flows (ping, DNS, games, VoIP, TCP handshakes) always arrive to an empty
  queue, so they always take this fast path.
- **Overflow:** head-drops from the *fattest* flow, never the arriving
  packet.
- **Memory:** a preallocated slab of `max_packets` slots with linked lists
  per flow, so nothing is allocated per packet.
- **Kernel:** each port is `Shaper<FqCodel>`. Router-local frames (DNS,
  DHCP, ping replies, the router's TCP) have `flow_hash` 0 and share one sparse queue.
- **A/B:** boot argument `qdisc=fq_codel`; `qdisc=codel` is a single CoDel queue (was `fq_flows=1`).
- **Stats:** the `qdisc` console line shows active flows and activations.

| Evidence | single CoDel | FQ-CoDel |
|---|---|---|
| sim: sender ignoring drops at 125 % of the link + ping every 20 ms | ping p50 **81 ms** | ping p99 **< 0.01 ms**, no ping loss |
| sim: 4 Reno flows, RTT 10/20/40/80 ms + ping (drops) | ping p99 73 ms, Jain fairness 0.64, util 0.95 | ping p99 **0.7 ms**, fairness **0.99**, util 0.98 |
| same with ECN | ping p99 93 ms, fairness 0.59 | ping p99 0.7 ms, fairness 0.99, util 0.97, 0 drops |
| lab, 10/10 Mbit/s, ping to router during the download, HVF | avg 8 ms, max 21 ms (`LAB_ROUTER_ARGS=qdisc=codel`: check **fails**, the negative control) | avg **0.7 ms**, max 1.4 ms |
| lab, TCG | | avg 1.6 ms, max 5.6 ms |

The lab check now requires an average below 3 ms, so it fails without flow
isolation. The simulated single-queue result (ping p99 73–93 ms behind
competing flows) matches the ~85 ms seen on the real line.

### Status: CAKE core (M6 step 5)
`crates/qdisc/src/cake.rs` builds on FQ-CoDel's lists, DRR, overflow drop
and slab, and adds three CAKE features:

- **Set-associative hashing (8 ways):** a flow whose bucket is taken uses a
  free queue in the same set. Only a ninth simultaneous flow in one set
  shares a queue, counted as `collisions`. A queue that changes owner starts
  with fresh AQM state.
- **Host isolation** (`Isolation::{Flows, DualSrcHost, DualDstHost, Triple}`,
  CAKE's names). Each host counts its bulk flows, and a flow's DRR quantum is
  `quantum / bulk flows of its busier host`. Host identities are the keyed
  **pre-NAT** host hashes from conntrack. That makes isolation work per LAN
  host on WAN egress (upload, by source) and on LAN egress (download, by
  destination).
  - `Triple` uses the busier of a flow's two hosts. Many flows to one
    remote server are therefore only flow-fair, which is also how CAKE
    behaves.
- **COBALT = CoDel + BLUE per flow.** BLUE's drop probability rises by 1/256
  each time a flow overflows (at most once per `target`) and falls by 1/4096
  while its queue runs empty. Like CAKE, BLUE drops ECN-capable packets too.
  It therefore contains senders that ignore marks, or whose marks are
  bleached on the path, which was the real-line upload symptom.
  An overflow counts toward BLUE only once CoDel has been signalling that
  flow for two intervals (`CakeParams::blue_after`; CAKE counts every
  overflow): a TCP flow in slow start overflows before CoDel's first
  signal reaches its sender, and counting that made BLUE drop its packets
  for seconds after it had backed off (see "Queue limit follows the rate").

Not yet implemented: DiffServ tins, a rate-aware CoDel target, and
COBALT's own CoDel variant (RFC 8289 CoDel is used). Ingress mode came
later (§3.4), and so did a queue limit that follows the rate and the ACK
filter (below).

**Kernel:** CAKE is the default egress AQM on every port (and in the WAN ingress stage).
- Boot args `qdisc=cake|fq_codel|codel` for A/B tests, and
  `isolation=triple-isolate|dual-srchost|dual-dsthost|flows`.
- The `qdisc` stats line adds collisions, active hosts and BLUE drops.

| Evidence | Control | CAKE |
|---|---|---|
| sim: host A 1 flow vs host B 8 flows, backlogged, all 4 isolation modes in their direction | `Flows` or the wrong side isolated: A/B ≈ 0.125 | A/B within 0.8–1.25 |
| sim: host A 1 Reno flow vs host B 4 Reno flows | FQ-CoDel: A gets **0.20** | A gets **0.42** (one Reno flow can't fill its half; B takes the slack), util 0.95 |
| sim: sender ignoring ECN at 125 % of the link + ping | FQ-CoDel: flood's own sojourn p50 **77 ms** (queue at the limit), 20.6k overflow drops | p50 **12 ms**, 245 overflow drops, BLUE contains it; ping p99 0.1 ms |
| sim: 4 responsive Reno flows + ping (drops and ECN) | | BLUE drops **0**; util 0.97–0.98, fairness 0.99, ping p99 0.7 ms (as FQ-CoDel) |
| lab 10/10 Mbit/s, ping during the download, HVF | `qdisc=codel`: avg 7 ms, check **fails** | avg 0.8 ms (FQ-CoDel 0.8 ms) |
| lab, TCG | | avg 1.7 ms |

The lab has a single client, so host isolation is tested in simulation
only for now. A second LAN host in the lab is a follow-up.

**Real line, CAKE vs single queue (2026-11-09, shaped 42/45, one run each):**

| run | download Mbit/s | download added p90 | upload Mbit/s | upload added p90 |
|---|---|---|---|---|
| CAKE (default) | 41.9 | **+46 ms** (p50 only +4 ms) | 39.4 | **+14 ms** (grade A) |
| `qdisc=codel` | 35.5 | +73 ms | 40.5 | +102 ms |
| CAKE, download shaped at **36** | 29.1 | **+9.6 ms** (grade A) | 39.1 | +37 ms |

- **Upload is solved for latency-sensitive traffic:** the ping bypasses the
  bulk uploads.
  - The bulk flows' own queues still reach the hard limit (WAN max sojourn
    166–238 ms, 383 overflow drops, only 91 BLUE drops).
- **ECN marks on upload are lost on the path (confirmed).** During the
  upload LeatOS set ~7,700 CE marks on WAN egress. The Mac's upload data
  was ECT(0), so ECN was negotiated. Yet ACKs arriving from the WAN carried
  ECE only 7 more times (17 → 24). Something between LeatOS and the
  server clears the CE bits (*ECN bleaching*: the home router at
  192.168.8.1 or the ISP). The single-queue run shows the same (5,484 marks,
  ECE 13 → 17).
- **ECN works on download.** LeatOS's CE marks on LAN egress reach the
  Mac. The Mac echoes ECE (18.5k → 35.5k ACKs), and the servers answer
  with CWR (279 → 526).
- **The remaining download latency is upstream of LeatOS.**
  - The ping's own queue in LeatOS is the sparse fast path.
  - Download throughput (41.9) stayed below the 45 Mbit/s shaping rate, so
    the real downlink was at times the bottleneck and queued in front of
    LeatOS.
  - Idle latency already varies (p50 8 ms, max 26 ms): the line's rate
    varies. A lower download rate, or later CAKE autorate (M9), addresses
    this.
  - **Confirmed** with the download shaped at 36 Mbit/s: added latency fell
    from +46 to **+9.6 ms**, and the LAN queue's max sojourn from 119–152 ms
    to 40 ms. CAKE got there with ECN marks only (2,303 marks, no BLUE or
    overflow drops).
  - Upload in the same run: +37 ms (vs +14 ms before, same 42 Mbit/s
    setting). ECN bleaching again (2,616 marks, ECE 33 → 40). Upload
    throughput 39.1 < 42 suggests the uplink also dips below its shaping
    rate at times.

### Per-direction ECN (default: drop on upload, mark on download)
The bleaching finding could have led to a "bleaching detector" (switch to
drops when marks get no echo). We decided against it, because it would
overfit one line and one server:
- **Blind to QUIC:** QUIC's ECN feedback is encrypted.
- **Misreads AccECN:** Accurate ECN (used by L4S) reports marks in a
  counter, not with the classic ECE flag, so a detector would wrongly
  call those flows bleached.
- **CAKE already has a safety net:** BLUE, for flows that ignore marks.

Instead LeatOS follows common SQM practice (OpenWrt's sqm-scripts default
to ECN on ingress, off on egress):
- **`ecn_up` = 0 (upload, WAN egress: drop).** The senders are local, a drop
  costs one retransmission over a short path, and it works on every path.
  On the developer's line it cut upload added latency from +104 to +41 ms
  (single-queue A/B above).
- **`ecn_down` = 1 (download, LAN egress: mark).** A mark saves data that
  already crossed the bottleneck, and the marks demonstrably reach the
  receiver.
- **`ecn=` sets both.** The boot log shows `(drop only)` or `+ ECN` per
  port.

**Lab check** (`scripts/lab-test.sh`):
- **Setup:** the client enables `tcp_ecn=1` and adds one long 3 MB upload
  (`nc` to a `tcpsvd` sink on the ISP), so CoDel acts on WAN egress.
- **Check:** the router's final counters per port. Where ECN is on there
  must be marks; where it is off, drops and no marks.

| router args | upload (wan0) | download (lan0) | result |
|---|---|---|---|
| default | 29 drops, 0 marks | 0 drops, 52 marks | PASS |
| `ecn=1` | 0 drops, 29 marks | 52 marks | PASS |
| `ecn_up=1 ecn_down=0` | 29 marks | 52 drops, 0 marks | PASS |
| `ecn=1` with the default expectation (`LAB_EXPECT_ECN=0:1`), the negative control | 29 marks | | **FAIL** (as it must) |
| default, TCG | 29 drops | 52 marks | PASS |

**Real line with the new defaults (2026-11-09 22:32, shaped 38/36, one run):**
- **Upload:** 28.8 Mbit/s, +35.7 ms. LeatOS's upload queue now drops
  instead of marking (141 drops, 0 marks). The bulk uploads' own max
  sojourn fell to **41 ms** after the start (121 ms in the first interval),
  against 123–130 ms with marks.
- **Download:** 33.1 Mbit/s, +39.4 ms, against +9.6 ms at the same 36 Mbit/s
  earlier. ECN marks only (3,252); LAN max sojourn 127 → 89 → 48 ms.
- **The line was noisier this time:** idle ping max 134 ms, p99 28 ms.
  The ping bypasses LeatOS's bulk queues, so its remaining variation
  comes from the line.
- **Conclusion:** single runs on this line can't separate configurations
  that differ by less than ~30 ms. Comparisons need repeated, interleaved
  runs, and a variable-rate line ultimately needs autorate.

### Queue limit follows the rate (2026-11-19)
Every qdisc had the same fixed limit, 384 packets or 384 × 1514 B. That
is a different delay at every rate: 4.6 ms at 1 Gbit/s, 52 ms at
90 Mbit/s, **260 ms at 18 Mbit/s**. CoDel keeps standing queues near 5 ms,
but TCP slow start fills the queue faster than CoDel can stop it (CoDel
waits one interval before its first signal, and the sender reacts a round
trip later), so the limit is what bounds that spike. On the apu4 the
upload started with 130 overflow drops and a 355 ms peak sojourn.

Now a shaped queue's byte limit is the full-size packets its rate (with
overhead) sends in `shaping.queue_ms` (default 100 ms; boot argument
`queue_ms=`, `0` = the fixed limit, since 2026-11-21 2048 × 1514 B), at least 16 × 1514 B and at most
the fixed limit (`qdisc::shaper::Rate::queue_limit_bytes`,
`config::Qos::queue_limit`). Unshaped queues keep the fixed limit; the
384-packet count limit stays everywhere (it protects the packet pool;
raised to 2048 on 2026-11-21, see "Queue packet limit for swarms").
Live saves change the limit with the rate, keeping the queue. At 18 Mbit/s
the upload queue holds 145 packets (~100 ms); at 90 Mbit/s the download
stays at 384 packets (the cap: 52 ms). The boot log's `qos` lines and
`/api/status` (`limit_bytes`) show it, and the web page's queue table.

The first simulation run showed a trap: with the smaller limit, slow
start's overflow raised BLUE's drop probability (+1/256 per overflow
event, −1/4096 per empty event), and BLUE then dropped the flow's packets
for seconds after it had already backed off: utilisation **0.24** for one
flow. So overflows now count toward BLUE only for a flow CoDel has been
signalling for two intervals (§ CAKE core). The flood test (a sender
ignoring ECN) is contained as before (p50 12 ms, 0.1 ms ping p99).

| Evidence (host simulation, `rate_based_limit_caps_the_slow_start_spike`: TCP-like senders in slow start, 18 Mbit/s, CAKE) | fixed limit | `queue_ms` 100 | control: every overflow counts toward BLUE |
|---|---|---|---|
| 1 flow, RTT 20 ms | peak **208 ms**, util 0.95 | peak **98 ms**, util 0.95 | util **0.24** |
| 4 flows, RTT 20 ms | peak 228 ms, util 0.92 | peak 97 ms, util 1.00 | util 0.95 |
| 1 flow, RTT 80 ms | peak 189 ms, util 0.62 | peak 97 ms, util 0.83 | util 0.06 |
| 4 flows, RTT 80 ms | peak 183 ms, util 0.82 | peak 95 ms, util 0.83 | util 0.25 |

**Lab** (`scripts/lab-test.sh`, 10/10 Mbit/s, HVF): the client's TCP
upload never reaches either limit (max sojourn ~30 ms, no overflow), so
the client also sends a 2.5 MB UDP burst at its line rate; overflow drops
prove the queue filled. Check `queue limit follows the rate`: worst WAN
sojourn ≤ `LAB_EXPECT_QUEUE_MS` (100) + 20 ms. Default **97 ms** (1610
overflow drops): PASS. Negative control `LAB_ROUTER_ARGS=queue_ms=0`:
**419 ms**: FAIL. All other checks pass in both runs (shaper 9.5/9.4
Mbit/s, latency under load avg 2 ms, ECN per direction).

**apu4, 2026-11-23** (457cb97, home line, shaper 98/18, `limit_bytes`
219530 ≈ 98 ms; peak = the 10 s `qdisc wan0` log line's max sojourn):

| Upload load | Shaper held? | Overflow drops | Peak sojourn | Client view |
|---|---|---|---|---|
| 2026-11-14, Waveform, Windows, fixed 384-pkt limit | yes | 130 | 355 ms | A+ |
| Waveform, Mac on Wi-Fi, tab in the background | yes (66 overflows) | 66 | 148 ms, then 93 / 65 / 68 | A, +9 ms up, 12.0 Mbit/s |
| `networkQuality -d`, Mac mini wired, 16 flows | yes, 18.06 Mbit/s | 577 | 241 / **589** / 553 / 470 / 589 ms | responsiveness Low (1.97 s) |

The limit itself holds (total bytes ≤ `limit_bytes`, backlog ≤ 171 pkts), so the long sojourns
are packets of flows that wait for their DRR turn: with n bulk flows (here up to 20, 5 hosts) a
packet's sojourn is bounded by about n × limit / rate, not limit / rate. The Waveform-like case
improved (148 vs 355 ms); under 16 parallel flows, CoDel did not bring the per-flow sojourn down
for ~40 s (aqm drops ~1700 per 10 s, no ECN).
Through WireGuard (2026-11-29, M12): a full-tunnel `networkQuality` from a laptop outside gave
1259 overflow drops on the same uplink; the lab shows the tunnel adds none (16 uploads at
18 Mbit/s: plain 43 overflow / 106 ms peak, through the tunnel 46 / 101 ms; `LAB_UPLOAD=16`,
`LAB_UPLOAD_WG=1`), so it is this case.

Follow-up the same day, max sojourn per 10 s on `wan0`:

| Upload load | Peak sojourn | Overflow drops |
|---|---|---|
| host simulation, 16 Reno-like flows, RTT 30 / 80 ms, also with a 2nd host | 34–78 ms after a 127–164 ms start | start only |
| QEMU lab `LAB_UPLOAD=16` (Linux senders), `ack_filter` 0 and 1 | 118–120 ms, then 43–46 ms | ~60, start only |
| apu4, Mac mini wired, `networkQuality -d` (16 flows), quiet home | 207 / 502 / 514 ms | ~1,170 |
| apu4, Mac mini, 16 × `curl` upload (speed.cloudflare.com) | 462 / 484 / 496 ms | ~4,240 (~250/s) |
| apu4, Mac mini, 1 × `curl` upload | 81 / 63 / 27 ms | 0 |

So it is not `networkQuality` and not the ACK filter: many parallel macOS TCP uploads on the
real line keep the queue at its limit (overflow drops as many as AQM drops), and a few flows
with long per-flow queues wait ~500 ms for their 1/16 share. Linux senders back off and the
queue settles. Not separated yet: the line's ~28 ms RTT (the lab has almost none). To try after
the soak: `ecn_up=1` (marks instead of drops; macOS supports ECN) and `blue_after=0`
(overflows count toward BLUE at once).

### Many uploads: the target follows the flows (2026-12-22)
**Cause**, measured on the CM4 (home line, 98/18, uploads to speed.cloudflare.com, RTT ~10 ms):

| Sender | resent | mean wait | longest wait |
|---|---|---|---|
| Mac mini, 4 uploads | 3.6 % | 10–16 ms | – |
| Mac mini, 8 | 17 % | 14–53 ms, falling | 350–420 ms |
| Mac mini, 16 | 34–41 % | ~50 ms | 380–530 ms |
| Linux (cubic), 16 | 7.8 % | ~18 ms | ~89 ms |

A ping during the Mac's runs rose by 0.3–0.6 ms, none lost: only the uploads suffer. Two things
meet:
- With `n` bulk flows a flow sends one packet per round of `n`: 11 ms at 18 Mbit/s and 16 flows,
  above CoDel's fixed 5 ms target. It drops from flows already at their smallest window.
- macOS in loss recovery resends about its whole send buffer (up to 118 packets in 50 ms with a
  window of 2, `TCP_CONNECTION_INFO` every 50 ms; 76 % of what it resent came in such bursts), which
  overflows the queue and causes the next loss.

`ecn_up=1` cannot help (the Mac's connections did not negotiate ECN), `blue_after=0` changed nothing
in simulation.

**Change:** on the shaped upload CAKE's target is at least the time of `2 n + 1` full packets, up to
half of the queue limit (`Cake::target_ns`; boot argument `cake_flow_target=0` = the fixed target).
Linux scales its target by the bulk flows in ingress mode only (`cobalt_should_drop`), so on the
upload this is our own choice. Bulk flows wait longer for it; sparse flows (a ping) do not.

**Proxmox** (x86_64 KVM, 18 Mbit/s, netem RTT, 17 s a run, both kernels at the same time; "bursts" =
a UDP sender with TCP's window rules that resends 110 packets when a retransmission is lost, an
imitation of macOS, not macOS): resent / goodput in Mbit/s / mean wait.

| flows, RTT | sender | fixed target (control) | by flows |
|---|---|---|---|
| 8, 10 ms | Linux | 4.2 % / 16.8 / 11 ms | 2.8 % / 16.8 / 17 ms |
| 8, 10 ms | bursts | 11.0 % / 17.0 / 24 ms | 4.8 % / 17.6 / 25 ms |
| 16, 10 ms (2 runs) | Linux | 5.6–5.7 % / 16.8 / 17 ms | 4.6–4.7 % / 16.8 / 30–31 ms |
| 16, 10 ms (2 runs) | bursts | **70–71 %** / 11.8–11.9 / 55–56 ms | **25–29 %** / 16.2–16.3 / 51 ms |
| 16, 28 ms | Linux | 4.5 % / 16.7 / 15 ms | 2.8 % / 16.7 / 25 ms |
| 16, 28 ms | bursts | 6.9 % / 17.6 / 25 ms | 4.3 % / 17.7 / 30 ms |
| 32, 10 ms | Linux | 24.2 % / 15.9 / 22 ms | 7.6 % / 15.8 / 50 ms |
| 32, 10 ms | bursts | **74.4 %** / 13.0 / 54 ms | **12.5 %** / 17.8 / 59 ms |

The ping's median stayed at the RTT + 0.8 ms in every run. The longest wait is not cured: a burst
still fills its own flow's queue (8 flows: 296 against 552 ms; 32 flows: 708 against 524 ms). In
simulation 100 and more bursting flows are worse with it than without.

**CM4, real macOS** (2026-12-22, Mac mini, 16 uploads, 18 s a run, 98/18, the same hour; the new
kernel as an unconfirmed trial just after its boot):

| | fixed target | by flows |
|---|---|---|
| resent | 41 %, 44 % | 28 %, 23 % |
| mean wait, 2 s samples | 40–52 ms | 35–61 ms |
| longest wait per 10 s | 420–492 ms | 523–587 ms (298 at the start) |
| ping median, idle → loaded | 9.3 → 9.5 ms | 9.1 → 9.5 ms |

Fewer retransmissions, but the longest wait is no better: macOS's bursts still happen, and one fills
its own flow's queue.

**Limit per flow (2026-12-23):** the byte limit is shared, so a burst into one of `n` flows, served
at `1/n` of the rate, waited up to `n` times the limit's 100 ms. On the shaped upload a flow now
gets its share of the limit (`Cake::flow_limit`): the limit divided by its host's bulk flows and by the
hosts with bulk flows, as DRR divides the rate; at least 4 full packets, 10 for a flow that is not
bulk yet (a new connection's first window). Over it, the new packet is refused (at first
the oldest was dropped: see below); BLUE counts it like an overflow.
Boot argument `cake_flow_limit=0` = off (the control);
counter `flow limit drops` in the `qdisc wan0` log line (part of "overflow" in `/api/status`).
Linux CAKE has no such limit.

Neither part is enough alone. Proxmox as above, 16 flows, RTT 10 ms, bursting senders, dropping the
oldest:

| | resent | goodput | mean wait | longest wait per 10 s |
|---|---|---|---|---|
| neither (2 runs) | 71–72 % | 11.7–11.8 Mbit/s | 56–58 ms | 467–514 ms |
| target by flows only | 14 % (25–29 % the day before) | 16.8 | 53 ms | 797 ms |
| limit per flow only | 73 % | 14.8 | 23 ms | 116 ms |
| **both** (2 runs) | **11–13 %** | 17.6–17.7 | 36–37 ms | **98–128 ms** |

32 flows: 76 % → 14 % resent, 517 → 115 ms; 8 flows: 6.3 → 4.3 %, 497 → 138 ms; 16 flows at
RTT 28 ms: 6.3 → 4.3 %, 943 → 103 ms. Linux senders (cubic) with both: 16 flows resend 4.7 %
instead of 5.6 % and wait 27–28 instead of 17 ms, at the same goodput. The ping stayed at the RTT
+ 0.8 ms in every run.

**CM4, real macOS** (2026-12-23, as the day before; two runs each, both parts as an unconfirmed
trial just after its boot):

| | neither | both |
|---|---|---|
| longest wait per 10 s | 428–524 ms | **115–161 ms** |
| mean wait, 2 s samples | 38–54 ms | 28–40 ms |
| resent | 33 %, 35 % | **45 %, 40 %** |
| new data sent in 18 s | 31.3, 30.8 MB | 30.4, 31.3 MB |
| ping median, idle → loaded | 9.0 → 9.5 ms | 9.0 → 9.5 ms |

The wait is as on Proxmox, the resends are not: the imitated sender does not predict them. The
uploads are as fast as before, so the extra copies are dropped in the router and cost only LAN
bandwidth. The goal was at most 28 % resent and 150 ms: missed, so the limit now refuses the
newest packet: the front of a burst is what the server lacks.

**Real macOS through a test line** (2026-12-23): the Mac mini uploads by TCP through a LeatOS VM on
the Proxmox host (KVM, 98/18, overhead 20, netem 8 ms, the server's MSS 1400), WAN by PPPoE on VLAN
848 or plain Ethernet; 16 flows, 18 s. It gives the CM4's numbers, which the imitated sender did not
(for that one, dropping the newest was the worse choice: 45 % against 11 %):

| | WAN | resent | new data | longest wait |
|---|---|---|---|---|
| neither | PPPoE | 34 % | 31.6 MB | 330–381 ms |
| neither | Ethernet | 30 % | 32.9 MB | 322–469 ms |
| target by flows only | PPPoE | 29 % | 33.2 MB | 331–558 ms |
| both, oldest dropped (2 runs) | PPPoE | 39 %, 47 % | 32.9, 30.9 MB | 107–121 ms |
| both, oldest dropped | Ethernet | 48 % | 31.5 MB | 106–112 ms |
| limit only, newest refused | PPPoE | 32 % | 35.0 MB | 129–178 ms |
| **both, newest refused** (2 runs) | PPPoE | **24 %, 20 %** | 36.5, 36.8 MB | 103–188 ms |
| **both, newest refused** | Ethernet | 26 % | 36.3 MB | 107–132 ms |

PPPoE and its MTU matter little. After repeated losses macOS suspects a path MTU black hole and
lowers its MSS from 1388 to 1188 (`net.inet.tcp.pmtud_blackhole_mss`), even 500; with the newest
refused it hardly ever does.

**CM4 again, real line** (the same day, an unconfirmed trial): resent **27 %, 26 %** (the old kernel
just before: 34 %), longest wait per 10 s **121–147 ms** (476), new data 34.1, 35.2 MB (30.9), ping
median 9.0 → 9.5 ms as before. Both goals met.

### ACK filter (2026-11-19)
On an asymmetric line the download's ACKs take a real share of the
upload: at 90 Mbit/s with delayed ACKs about 3,900 ACKs/s, ~3 Mbit/s with
the PPPoE/VLAN overhead, ~17 % of an 18 Mbit/s upload. While the upload
is idle they pass as a sparse flow; once it is busy (an upload next to the
download, a video call) they queue, and only the newest ACK of a
connection carries information the sender still needs.

`crates/qdisc/src/ack_filter.rs` decides on the packets' bytes whether a
new pure ACK makes a queued one redundant (same connection, both pure
ACKs with the same flags and IP ECN bits, not CE; the new one
acknowledges strictly more, so **duplicate ACKs are never filtered**;
only NOP/EOL/SACK/timestamp options, timestamps not going backwards; the
old one's SACK blocks above the new ACK number covered by the new one's,
and no report of a segment received twice, D-SACK; IPv4 without IP
options, IPv6 without extension headers: in the router only since
2026-12-29, before it handed the filter IPv4 alone). CAKE (`CakeParams::ack_filter`) checks at
enqueue, within the first 64 packets of the ACK's flow queue: if at
least two queued ACKs are redundant, it drops the oldest, like CAKE's
conservative mode, so one older ACK always stays next to the new one.
Dropped ACKs count in `dropped` and `ack_drops`, not as AQM actions (no
CoDel or BLUE state). The forwarder marks pure ACKs (`is_pure_ack`); ACKs
with ECE/CWR/AE are not pure and stay.

Config `shaping.ack_filter` (boot argument `ack_filter=0|1`), **off by
default** (as in CAKE), WAN egress only, switched live. The `qos wan0`
boot line says `ACK filter`, the `qdisc wan0` stats line counts `ack
drops`, `/api/status` `ack_drops`, the web queue table "redundant ACKs".

| Evidence | without | with the filter |
|---|---|---|
| host sim: 3 Mbit/s upload, a greedy upload + a download's ACKs at 4/ms (above their fair share) | ACK sojourn p50 **13.8 ms** (5,218 ACKs dropped by CoDel), upload 1,251 packets | ACK sojourn p50 **0.30 ms** (31,887 filtered), upload **2,208** packets (+76 %), the newest ACK delivered |
| host tests | | ten ACKs back to back → the newest two; duplicate ACKs, other connections in the same queue and data packets kept |
| lab `LAB_ACK=1` (10 Mbit/s down, 150 kbit/s up: the download's ACKs exceed the upload), HVF, one run each | `LAB_ACK_FILTER=0`: 0 ACK drops, check **fails**; download **7.8 Mbit/s** (fails its 8–10.5 range: the queued ACKs hold the sender back) | **748** of ~2,200 ACKs filtered; download **9.1 Mbit/s**, file whole; all checks pass |

Fuzz targets: `ack_filter` (the decision on arbitrary bytes: no panic,
never supersedes itself, never mutual) and `qdisc` (with ACK packets,
well-formed and garbage, and the filter on: conservation and limits).

### Review of the queue (2026-12-29)
Eleven fixes, each with a host test that failed before. What differs from
Linux CAKE now, on purpose:
- **Two counts of bulk flows.** A light flow in debt for its only packet
  counts for its host's share of the rate (else a host with many of them
  gets more than its share: 0.37 instead of over 0.38 for one flow
  against four in the host test), but not for the CoDel target and the
  flow limit, which are about flows with a queue. Linux leaves it out of
  both.
- **Rounds skipped.** When two whole rounds find every flow in debt, the
  rounds in which nobody could send are added at once
  (`Cake::skip_rounds`; same packets, same order). 300 uploads of one
  host: the longest dequeue 135-190 µs -> 14-23 µs, the mean 1.0 ->
  0.25 µs with equal packets, unchanged with mixed sizes (host, M-series
  Mac; a CM4 is slower).
- **A flow that had to share a queue** gets its own only when none of its
  packets are left in the shared one, so it stays in order.
- BLUE's penalty also wears off while a flow is idle, and never takes a
  flow's last packet; a full packet limit takes from the flow with the
  most packets, not bytes; a smaller byte limit trims at once; the
  ingress shaper charges every packet an enqueue drops, not one.

### Queue packet limit for swarms (2026-11-21)
On the apu4 a torrent download (90 Mbit/s line shaped at 98, ~750
tracked connections, packets of 650–1000 B on average) swung between 30
and 100 Mbit/s. The WAN ingress stage's counters showed why: of its drops,
**73 % were overflow** (queue full), 20 % AQM and 7 % BLUE, in bursts of
up to 2,000/s (13 % of the traffic in a 5 s window). The queue's
384-packet limit bound before its byte limit: 384 packets of ~850 B are
~330 KB, ~25 ms at 98 Mbit/s, about one packet per active flow. Every
burst overflowed, many flows lost packets at once, backed off together
and ramped up together. The CPU only followed the packet rate (~27 µs per
packet on `dp_down`, peaks of 45 %), it was not the limit.

Now every queue holds `config::QUEUE_PACKETS` = 2048 packets (boot
argument `queue_pkts=`, 16..2048), and the byte ceiling is that many full
frames (3.1 MB; a shaped queue's limit still follows `queue_ms`: 1.2 MB at
98 Mbit/s). The packet pool grew from 1536 to 8192 buffers (~17 MiB) so
a full download queue leaves buffers for the other direction.
`/api/status` gives each queue's drops by cause: `aqm_drops` (incl. BLUE),
`blue_drops`, `overflow_drops`.

**Lab** `LAB_SWARM=1 scripts/lab-test.sh` (256 flows by default; download
shaped at 98 Mbit/s, the client runs 256 loops of 256 KB HTTP downloads
with MTU 680 for 15 s; check `swarm`: overflow ≤ 10 % of the ingress
drops, valid only if the queue was pushed and the swarm moved at least
half the rate), HVF, one run each:

| | `queue_pkts=384` (negative control) | default (2048) | default, `QEMU_SMP=4` |
|---|---|---|---|
| overflow / AQM drops in the 15 s | **40,585** / 38,766 (BLUE 461): **FAIL** | **1,836** (slow start only) / 51,375 (BLUE 0): PASS | 1,789 / 46,615: PASS |
| ingress backlog (10 s samples) | pinned at 343–384 packets | 390–490 packets | |
| max sojourn | ~60 ms | ~77 ms | |
| swarm throughput | 63.3 Mbit/s | 69.5 Mbit/s | 75.8 Mbit/s |

`LEATOS_ARCH=x86_64` (TCG) cannot run it: the emulated router forwards
only ~25 Mbit/s of these packets, so the check reports INVALID (below half
the rate); at a rate it reaches, the byte limit binds before the packet
limit and the check cannot tell the two apart.

64 flows do not reproduce it in the lab (backlog ~230 packets, overflow
only during slow start, PASS with either limit): the lab's RTT is ~1 ms,
so only the flows' minimum windows fill the queue, and 64 of them fit.
The same RTT is why throughput is equal in both runs: 256 flows at 1 ms
need ~18 % AQM drops, which the ingress shaper charges to the rate (a
dropped packet used the line). Whether the home download steadies is for
the apu4 to show (after the soak ending 2026-11-24).

## 5. Configuration UX
**Implemented** (`[shaping]`, docs/config-and-storage.md §5; boot
arguments `shape_up=`, `shape_down=`, `shape_overhead=`, `qdisc=`,
`isolation=`, `ecn_up=`, `ecn_down=`, `queue_ms=`, `ack_filter=`):
```toml
[shaping]
up_kbit = 18000              # unset = not shaped
down_kbit = 90000
overhead = 20                # bytes per packet; the WAN VLAN (+4) and PPPoE (+8) are added automatically
ecn_up = false
ecn_down = true
qdisc = "cake"               # cake | fq_codel | codel
isolation = "triple-isolate" # dual-srchost | dual-dsthost | flows
queue_ms = 100               # shaped queue limit as time at its rate (§4); 0 = fixed
ack_filter = false           # CAKE's ACK filter on the upload (§4)
```
**Target** (not implemented: framing/MPU, DiffServ; the ACK filter and the
ingress stage are in `[shaping]` above):
```toml
[qos]
enabled = true

[qos.egress]                 # upload, shaped on the WAN interface
rate = "18mbit"              # ~85–95 % of the measured line rate
[qos.ingress]                # download
rate = "90mbit"

[qos.cake]
overhead = "auto"            # derive from WAN mode: pppoe + vlan + ethernet
# or explicit: overhead = 34, mpu = 64, framing = "ptm" | "atm" | "none"
isolation = "triple-isolate" # dual-srchost | dual-dsthost | flows | hosts
diffserv = "diffserv4"       # besteffort | diffserv3 | diffserv4 | diffserv8
ack_filter = true
ecn = true
```

## 6. Testing
- **Host:** simulation tests in `crates/qdisc` (fairness, latency targets,
  memory limit, overhead math), plus fuzzing.
- **QEMU lab:** the ISP VM emulates a bloated bottleneck link
  (`tc qdisc ... tbf rate 20mbit burst ... limit 1mb` or `netem`). Run
  **flent RRUL** (from bufferbloat.net) and `irtt` from the client VM through
  LeatOS. Compare latency under load with QoS off and on. Track the results
  per release.
- **Real line:** the Waveform bufferbloat test, and flent against a remote netserver.

## 6b. Baseline measurements (before CAKE)
Measured with `scripts/bufferbloat.sh` on the developer's MacBook: Wi-Fi to
the home router (192.168.8.1), line ≈ 55 Mbit/s down / 46 Mbit/s up.
LeatOS runs in QEMU/HVF via `scripts/mac-internet.sh` with a BFifo qdisc
(128 KB tail drop) and NIC rings limited to 8 frames in flight. "Added" is
loaded p90 minus idle p50. Only valid runs are shown (2026-11-08/09):

| Path | Runs | Download added (p90) | Upload added (p90) | Upload max | ↓ / ↑ Mbit/s |
|---|---|---|---|---|---|
| direct | 2 | 66.9, 47.5 ms (≈ 57) | **243.5, 241.7 ms** | 369–403 ms | 54–56 / 46 |
| leatos-release | 3 | 50.7, 58.6, 45.0 ms (≈ 51) | **52.0, 69.2, 100.1 ms (≈ 74)** | 172–206 ms | 54–55 / 38–48 |
| leatos-debug | 1 | 55.7 ms | 58.0 ms | 129 ms | 55 / 45 |
| leatos-release + hybrid idle + CoDel | 1 | 47.8 ms | **199.2 ms** | 323 ms | 53 / 47 |

**Findings:**
1. **Download is the same with or without LeatOS** (≈ +50–57 ms at the
   same throughput). The queue builds upstream (home router / ISP), and
   LeatOS adds nothing measurable. A fix needs **ingress shaping** in LeatOS
   slightly below ~54 Mbit/s (§3.4), so the queue moves into LeatOS.
2. ~~Upload is ~3× better through LeatOS~~, **corrected 2026-11-09.**
   The early LeatOS runs (+52–100 ms vs direct +242 ms) were most likely an
   *accident of LeatOS being slow*: before hybrid idle it woke up to 3 ms
   late, and its 128 KB FIFO tail-dropped. Both throttled the Mac's TCP and
   kept the downstream queue short. With hybrid idle + CoDel (384-packet
   hard limit), upload went to **+199 ms**, close to direct. The qdisc
   statistics from that run show why:

   ```
   qdisc wan0 : aqm drops 0, ecn marks 0, overflow drops 2456, max sojourn 15.8–23.2 ms
   ```
   CoDel never acted, because LeatOS's queue never *stood* above 5 ms. It
   overflowed in **bursts** (the Mac pushes multi-Gbit/s through vmnet;
   LeatOS's TX drains at ~200 Mbit/s), so the standing queue lives
   **downstream of LeatOS**: the macOS Wi-Fi transmit path behind
   vmnet-bridged, or the access point, at ~46 Mbit/s. That's a hidden queue
   (§3.1) created by the host, invisible to LeatOS.
   **Consequence:** an AQM alone can't help. LeatOS must **shape** below
   the real bottleneck (≈ 42 Mbit/s up, ≈ 50 Mbit/s down) to become the
   bottleneck itself; then the queue forms where CoDel/CAKE control it.
   Hybrid idle vs. queue limit as the cause of the change wasn't separated
   (no A/B); neither is a design property worth keeping.
3. **Upload via LeatOS still varies (52–100 ms):** the BFifo has no AQM and
   no flow isolation (a ping waits behind the upload). This is what COBALT
   + flow queueing address.
4. **The build type doesn't matter at this rate** (debug ≈ release), so CPU
   is not the limit.

**Implications for M6:** shaping must be accurate at sub-millisecond
granularity (1500 B at 50 Mbit/s = 240 µs), but QEMU-on-macOS `wfi` wake-up
adds up to ~3 ms (§3.2). The **hybrid idle** (early wake + spin) is
therefore a prerequisite for meaningful CAKE results in this setup.

## 7. Performance
CAKE costs more CPU than fq_codel. On Linux, low-end ARM routers saturate at a
few hundred Mbit/s with CAKE (approximate; varies by SoC), and modern x86
handles gigabit. Requirements for us: no allocation in the datapath, batching,
O(1) queue operations, and cache-friendly flow tables. Benchmark early in QEMU
to catch regressions; absolute numbers only mean something on real hardware.

### apu4: CPU cost with CAKE, 1 core vs 4 (2026-11-14, M11)
PC Engines apu4 (AMD GX-412TC, 4 × Jaguar 1 GHz, i211), VDSL2 100/20
behind the home router, Windows PC on the LAN, Waveform bufferbloat test.
Kernel `a24541e`, `shape_down=90000 shape_up=18000 shape_overhead=20`.
Router-side record: `/api/status` every 2 s (interface counters, qdisc
counters) and the per-core CPU history (1 s samples).

| | `cores=4` (default) | `cores=1` |
|---|---|---|
| Waveform grade | A+ | A+ |
| Throughput, best 10 s window (router counters) | ~90 / 17.4 Mbit/s | 87.4 / ~18 Mbit/s |
| Layout | download on core 0, upload on core 1, services on core 2 | everything on core 0 |
| Busiest 20 s, average | core 0 20.8 %, core 1 12.9 %, core 2 0.5 % | core 0 33.2 % |
| Peak 1 s | 26.4 % / 13.5 % | 38.5 % |

**Valid:** in both runs CAKE dropped in both directions (WAN 7810 / 9154,
LAN 3545 / 4826 drops), about 450k packets were forwarded, no pool
allocation failures. Window rates above the shaped 90/18 are timing error
(the recorder polled over Wi-Fi with the Mac's clock).

**Reading:**
- The total work is about the same (34 % of one core across two cores
  vs 33 % on one), so the lock and wakeup overhead of the split is
  small.
- At this line rate one core has roughly 3× headroom, so the split buys
  headroom, not throughput. Per direction, the download core runs at
  ~21 % at 90 Mbit/s. A linear extrapolation (optimistic: bursts and
  cache effects grow with rate) puts the single-core limit near
  300 Mbit/s combined, and the split one near 400 Mbit/s download.
- Not measured: gigabit (needs a faster line or a LAN test host).

### igb (i211) interrupts (2026-11-22)
An analysis of the i211's interrupt use on the apu4 (MSI-X, x86_64) found
five costs. Four are fixed; interrupt moderation (step 5) followed on 2026-11-28 (below).

**Done** (`drivers/igb.rs`, `net/stack.rs`, `net/datapath.rs::flush_port`):
1. *TX completions on their own vector* (`12a65e8`). Before, RX and TX of
   a NIC shared one vector, delivered to the receiving core: each batch
   sent to the LAN interrupted `dp_up` on core 1, which polled an empty RX
   ring and woke `dp_down` on core 0 with an IPI to free the packets (the
   reverse for uploads on wan0). Now TX queue 0 is on MSI-X entry/vector 1,
   delivered to the transmitting core.
2. *TX interrupt only when blocked* (`12a65e8`). The vector stays masked and
   is armed (`Nic::arm_tx_irq`) only while the qdisc has a backlog and the
   ring or the 8 × 1514 B in-flight limit is full: clear `EICR` bit 1,
   flush the write with a read, reap, then `EIMS` (a completion after the
   reap fires; no lost wakeup). Otherwise the next flush reaps. The 1 ms
   fallback poll remains only for NICs without a TX vector.
3. *No `ICR` read per interrupt in MSI-X mode* (`ed6e10f`): `EIAC` clears
   the cause; the read was a wasted non-posted PCIe read (~0.5–1 µs).
4. *Self-masking via `EIAM`* (`ed6e10f`): the NIC masks its vector when the
   message goes out, the IRQ action only signals, re-arming is one posted
   `EIMS` write, and the MSI-X table lock is off the per-packet path.

INTx (then aarch64 QEMU's, gone since M30) and virtio-net kept the old scheme. Since then also:
`EITR` "off" is its 1 µs minimum (0x4), not 0, which the datasheet calls
invalid; and `disable_irqs` (reset, `Drop` before a kexec) clears `EIAM`,
`EIAC`, `GPIE` and `EICR`. Those survive even `CTRL.DEV_RST`, so a kernel
kexec'd from this one that never writes `EIAM` (older than `ed6e10f`)
would have had its RX vector mask itself on the first interrupt for good.

**QEMU is not the hardware here** (`hw/net/igb_core.c`): it ignores `EIAM`
and `GPIE.EIAME`, so in QEMU the RX vector is never masked during a poll
and an armed TX vector stays armed. The QEMU counts above are an upper
bound, and the masked path (EIMS re-arm with a pending cause, §8.8.5) is
first exercised on the apu4.
Any non-zero `EITR` also adds interrupts in QEMU: its throttle timer
sends the vector's message when it expires
(`igb_intrmgr_on_msix_throttling_timer`, no cause or mask check). The same
lab run with `EITR` 0x4 instead of 0: 19342 vs 13090 device interrupts,
datapath CPU about the same (4353 vs 4262 ms). Compare QEMU interrupt
counts only at the same `EITR`.

QEMU x86_64, `QEMU_NIC=igb QEMU_SMP=4 scripts/lab-test.sh`, load phase,
before vs. after 1+2 (both with 3+4):

| | before | after |
|---|---|---|
| Device interrupts, core 0 / core 1 | 12819 / 13095 | 6554 / 6463 |
| `dp_down` + `dp_up` CPU | 5673 ms | 4317 ms |
| Shaped down / up | 9554 / 9275 kbit/s | 9554 / 9275 kbit/s |
| Download packets' queue wait | 8.9 ms | 9.0 ms |

QEMU's 82576 is not the i211: the apu4 numbers are under step 5's
results below (2026-11-28).

**Step 5, RX interrupt moderation (`EITR`): implemented, measured on the
apu4 (2026-11-28, results below), default kept at 0.** Boot argument
`igb_itr_us=N` sets `EITR0` (now per port: `config::rx_moderation_us`, default 0 =
none, i.e. the 1 µs minimum); `EITR1` (TX) stays at the minimum (since 2026-11-28
settable: `tx_moderation_us`). With it: `RX_RING` 64 → 256, and the NIC's own
RX drops (`MPC` = receive FIFO full + `RQDPC0` = ring full) are counted
once a second in the link poll and shown as `rx_missed` per interface in
`/api/status` and on the interfaces page. The boot log shows
`rx moderation N us` per igb port.

*Why at all.* Nothing is broken without it: this is CPU efficiency, and
the saving is unproven on the hardware. Without moderation, each received
packet can cost a full interrupt cycle (interrupt, wake the datapath task,
often from `hlt`, a poll that finds one packet, re-arm). NAPI batching only
helps when packets arrive faster than one cycle takes. At 90/18
(~7.5 kpps down, one packet per ~130 µs, forwarding takes far less) the
poll nearly always finds one, which is likely much of the 21 % / 33 % CPU
above. It matters more with higher packet rates (a faster line, unshaped
LAN-to-LAN traffic at up to gigabit, small-packet floods), with future CPU
work (WireGuard, M12), and for idle power and temperature. At today's 90/18
the apu4 has ~3× headroom, so it buys headroom, not a fix users notice.
Cost: ≤ N µs extra wait for packets within N µs of the previous interrupt
(25 µs = 0.5 % of CAKE's 5 ms target; one 1500 B packet takes ~670 µs on
the 18 Mbit/s upload), and ~760 more packet buffers held by the RX rings
(4 NICs × 255 of 8192). The wait is in the RX ring for microseconds, not a
FIFO that grows.

*What Linux does* (`drivers/net/ethernet/intel/igb`, `igb_update_ring_itr`
/ `igb_set_itr`; OpenWrt on an apu runs the same): default
`IGB_DEFAULT_ITR = 3`, dynamic "conservative". Each vector starts at
`IGB_START_ITR` 648 (~6000/s, ~160 µs). With one vector per queue (MSI-X,
the i211's normal case) the interval follows the average frame size since
the last interrupt (+24 B, capped at 3000; /2, or /3 for 300–1200 B
frames), never below `IGB_20K_ITR` (~50 µs) in conservative mode:

| Traffic | Linux interval | Max interrupts/s |
|---|---|---|
| Full-size frames (bulk) | ~190 µs | ~5000 |
| ~600 B frames | ~52 µs | ~19000 |
| Small frames (ACKs, games, DNS) | floor ~50 µs | 20000 |
| Link below 1 Gbit/s | fixed ~250 µs (`IGB_4K_ITR` 980) | 4000 |

With one shared vector (`igb_set_itr`) it switches between ~14 µs
(`IGB_70K_ITR` 56), ~50 µs (196) and ~250 µs (980) by bytes and packets
per interrupt (conservative mode never uses ~14 µs). `ethtool -C
rx-usecs`: 0 = off (written 0x4), 1 = dynamic, 3 = dynamic conservative
(default), 10–10000 = fixed. Linux CAKE routers on i211s run with these
defaults (≥ 50 µs, up to ~190–250 µs under bulk) and still grade A+, which
supports the datasheet's point that moderation costs little latency. Our
fixed interval is smaller than Linux's floor; Linux needs its adaptive
part because its intervals are large (the sparse-traffic level keeps
~250 µs off pings), while a small fixed interval plus the NIC's
"interrupt at once after a quiet interval" gives most of that without it.
- *The register* (I210/I211 datasheet rev. 3.7, §8.8.14, one `EITR` per
  MSI-X vector, 5 vectors on the I211): Interval = bits 14:2 in 1 µs
  steps, so the value is `µs << 2` (max 8191 µs); 0 is not valid.
  Bit 15 `LLI_EN` and bits 20:16 = low latency interrupts (matching
  packets bypass moderation, credit-limited, §7.3.6); bits 30:21 the
  down counter; bit 31 `CNT_INGR` = the write leaves the counters alone.
  Not reset by `CTRL.DEV_RST`. No link-speed dependence documented (Linux
  fixes 4k/s below gigabit as its own policy). Linux's values agree:
  `IGB_20K_ITR` 196 (49 µs), `IGB_70K_ITR` 56, `IGB_4K_ITR` 980, ethtool
  `rx-usecs << 2`, "off" written as 0x4.
- *Behaviour* (§7.3.5): the counter is loaded when an interrupt is sent
  and counts down; if it reaches zero with no cause, it stays at zero and
  the next packet interrupts at once ("Case B"). So sparse traffic (pings,
  DNS, games) is never delayed; only packets within the interval after the
  previous interrupt wait, at most the interval, and under load the rate
  is capped at 1/interval. A fixed interval is therefore enough: no need
  for Linux's adaptive ITR. With auto-mask, re-arming `EIMS` after the
  counter ran out fires immediately.
- *QEMU:* the delay is `(value & 0x7FFE) × 1024 ns`, about 4× the
  hardware's (50 µs = value 200 waits ~205 µs). QEMU only shows it works;
  latency and CPU numbers come from the apu4.

*apu4 test plan* (after the soak run, 2026-11-25 ~12:24):
1. Prerequisite ✅ (2026-11-28): per-core device interrupts
   (`irq::dev_irqs`) in `/api/status` `cpu.dev_irqs` (before: only the
   10 s `cpu` log line), so a recorder samples them with the rest.
2. Same line, same shaping (90/18, `shape_overhead=20`), same Waveform /
   `scripts/bufferbloat.sh` run per setting, a router-side recorder
   polling `/api/status` every 2 s as in the CPU run above. Settings via
   `scripts/upload.sh --cmdline "... igb_itr_us=N"` (in RAM, so a
   reboot returns to the stored kernel): `igb_itr_us=0` (baseline, = the
   behaviour before step 5 apart from the bigger ring), `25`, `50`
   (Linux's floor); optionally `100`/`200` to see where latency starts to
   show.
3. Per setting, over the loaded phases: device interrupts per core and per
   forwarded packet, CPU of `dp_down` / `dp_up` (`cpu.tasks`), the
   router's queue delay (`delay` per queue and in `ingress`), the grade
   and added latency, throughput, and `rx_missed` / `rx_no_buf` on every
   port.
4. Valid only if the load happened in every run: CAKE drops or marks in
   both directions, throughput near the shaped rates, a similar number of
   forwarded packets; otherwise INVALID.
5. Pass: CPU and interrupts lower than `igb_itr_us=0`; queue delay and
   grade not worse; `rx_missed` stays 0. Negative control for `rx_missed`:
   a very large interval (e.g. `igb_itr_us=8000`) under the LAN-to-LAN
   load must make it rise (on the hardware: QEMU's igb probably holds
   packets back in its backend instead of dropping them; not verified).
6. Then set the default from the data (or keep 0 if nothing is
   saved; it stayed 0) and record the numbers here.

*apu4 results (2026-11-28, 4bc7445 + `cpu.dev_irqs` in `/api/status`, in
RAM per setting, 4 cores; a write-up for readers outside the project:
docs/igb-interrupt-moderation.md).* Recorder: `/api/status` every 2 s, deltas over
each run.

WAN, 90/18 (stored config 98/18, `overhead = 20`, CAKE, ingress stage),
`scripts/bufferbloat.sh` from the wired Mac mini (4 streams, ~50 s per run,
idle phase included):

| `igb_itr_us` | irqs/s | irqs / pkt | `dp_down` / `dp_up` CPU | Mbit/s down / up | added p90 down / up |
|---|---|---|---|---|---|
| 0 | 5174 | 1.00 | 6.0 / 4.1 % | 89.0 / 16.9 | 0.2 / 0.4 ms A+ |
| 25 | 5362 | 0.98 | 6.2 / 4.4 % | 88.9 / 15.6 | 0.3 / 0.5 ms A+ |
| 50 | 5056 | 0.95 | 5.9 / 4.2 % | 89.8 / 15.8 | 0.3 / 0.5 ms A+ |
| 100 | 4957 | 0.92 | 6.0 / 4.3 % | 89.0 / 16.1 | 0.2 / 0.4 ms A+ |
| 200 | INVALID | | | 79.3 / 8.2 | |

The 200 run is INVALID: throughput far below the shaped rates while the
router forwarded 28 % more packets (another host loaded the line). At this
rate one packet arrives about every 130 µs, so up to 100 µs nearly every
packet still finds the counter at zero and interrupts at once ("Case B"):
moderation saves nothing measurable on the WAN at 90/18.

LAN to LAN at line rate: a temporary network `bench` on `lan1` (removed
after the run), iperf3 20 s Mac mini (lan0) → Windows PC (lan1), then
20 s back (`-R`), ping from the mini to the router meanwhile. Both
directions are received by `dp_up` (core 1):

| `igb_itr_us` | Mbit/s → / ← | irqs/s | irqs / pkt | `dp_up` / `dp_down` CPU | ping avg / max | `rx_missed` lan0 / lan1 |
|---|---|---|---|---|---|---|
| 0 | 940 / 885 | 55755 | 0.65 | 75.2 / 34.2 % | 0.93 / 2.0 ms | 0 / 0 |
| 50 | 938 / 884 | 28502 | 0.33 | 55.1 / 24.2 % | 0.95 / 3.8 ms | 0 / 0 |
| 100 | 940 / 890 | 19325 | 0.22 | 46.8 / 23.2 % | 0.97 / 1.9 ms | 0 / 0 |
| 200 | 931 / 883 | 16197 | 0.19 | 40.8 / 30.5 % | 1.04 / 1.7 ms | 0 / 0 |
| 8000 (control) | 318 / 239 | 13970 | 0.58 | 12.3 / 19.5 % | 4.5 / 8.8 ms | 358 / 242 |

The negative control passed: an 8 ms interval overflows the 256-entry RX
ring at gigabit, `rx_missed` rises on both ports and throughput collapses;
every other setting kept `rx_missed` at 0, so the counter works and the
rings did not overflow. Moderation pays off only at high packet rates:
100 µs cuts the LAN-to-LAN interrupts by 2.9× and `dp_up` from 75 to 47 %
of core 1, with the same throughput and ping.

*Decision (2026-11-28):* the default stays **0**. The home router
forwards 90/18, where moderation saves nothing measurable, and LAN-to-LAN
traffic at line rate is rare there. Revisit with a faster line, routed
LAN-to-LAN use or CPU-heavy features (M12); 50–100 µs is then the range
(no latency cost seen, 100 µs is 2 % of CAKE's 5 ms target). Since
2026-11-28 it is a per-port config setting,
`port.<name>.rx_moderation_us`, applied live by the link poll (boot
argument `igb_itr_us=` sets every port), so users can experiment without a
reboot.

### Per-packet CPU cost (2026-11-29)

Boot argument `fwd_bench=N` (`selftest::forward_bench`) times the CPU part of forwarding on the
last core, without NICs: 256 NATed TCP flows, full-size frames, both directions, batches of 32.
apu4 (GX-412TC, 1 GHz), release build, ns per packet, best of 10 rounds:

| Part | Sparse | Bulk |
|---|---|---|
| forwarder (`Forwarder::process`, buffer, header write) | ~1150–1200 | same |
| buffers in rotation, metadata, clock read, VLAN tag | ~180 | same |
| any queue (even CoDel, a single queue): in and out | ~540 | ~540 |
| + CAKE flow queueing (set-associative hashing, DRR) | +170 | +60 |
| + CAKE host isolation (Triple) | +400 | +20 |

Sparse = consecutive packets of different flows (each activates and retires a flow), bulk =
16 in a row per flow (the usual case for a download or upload). Each queue timed alone costs
what it adds in context, so the forwarder and the queue do not evict each other's cache lines.
Ruled out as causes: the divisions in CAKE's set lookup (a shift/mask version measured no
change), the `rep movsq` copies of the 80-byte `PacketBuf` (~2.5 ns each), BLUE, the number
of ways, the table size. Open: the same CoDel queue takes 15 ns in a native host build and
56 ns in the kernel on one Mac, so the ~540 ns floor is in the kernel's queue wrapper or packet
handling, not CoDel itself; finding it needs an instruction-level profile.

In proportion: at 90/18 Mbit/s (~8k packets/s) the whole path is ~2 % of a core; at gigabit
between LAN ports (~86k packets/s) its ~1.9 µs is ~16 % of the core that measured 75 % busy
with RX moderation off ("igb (i211) interrupts" above), so interrupts and wake-ups, not
CAKE, are the per-packet cost to cut first.

Build flags on the same bench (two boots each, ±1 %): `lto = "fat"` + `codegen-units = 1`
cut the full path by 13 % (2694 → 2344); adding `+popcnt,+lzcnt,+bmi1,+movbe` saved another
1.5 % but would fault on CPUs without them (Proxmox's default x86-64-v2). Software VLAN tag
push + pop is 25–28 ns (~1 %), so hardware VLAN offload is not worth doing.
