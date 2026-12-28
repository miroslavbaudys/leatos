# Multicore (M11)

The apu4 has four Jaguar cores. LeatOS used one until M11. This document
describes how the others are used and why it is done this way.

## Constraint: one CAKE per direction
CAKE shapes and shares bandwidth fairly only if one instance sees every
flow of a direction. So LeatOS does not spread packets over cores by
flow (RSS), the usual way routers scale. It parallelises by **direction**
and by **kind of work** instead:

| Cores online | Core 0 | Core 1 | Core 2 | Core 3 |
|---|---|---|---|---|
| 1 | datapath (both directions, control) + services | | | |
| 2 | datapath (both directions, control) | services (`svc`) | | |
| 3 (step 3) | download datapath + control | upload datapath | services | |
| ≥ 4 (step 4) | control (`dp_ctl`) | download datapath | upload datapath | services |

The boot argument `cores=N` caps the cores used, for A/B measurements
(`cores=1` = the single-core layout); `ctl_core=0` keeps the 3-core layout
with more cores. The placement is `net::stack::layout`; interrupts follow it.

## Step 1: services split ✅
The datapath task (`net` at the time, now `dp_down`/`dp_up`, step 3; `Priority::Datapath`) owns the
NICs and the forwarder. The services task `svc` (`Priority::Service`) owns the router's own stack
(smoltcp then, now `net::local` + `proto_tcp`) and everything on it (WAN DHCP client, LAN DHCP
server, DNS, web interface). They share only `net::shared` (see `docs/architecture.md` "Tasks").
Forwarded packets never leave the datapath, and router-local TX goes straight into the qdisc, so no
queue was added.

## Step 2: SMP bring-up (aarch64 ✅, x86_64 ✅)
- **Start:** `smp::start` (core 0, after the MMU, interrupt controller
  and timer are up) starts cores 1..`MAX_CORES` (4) through
  `arch::smp::start`.
  - aarch64: PSCI `CPU_ON` into `_secondary_start` (`boot.S`). It
    enables the MMU with the kernel's final tables (`secondary_ttbr`,
    cleaned to the point of coherency because the core reads it with
    the MMU off), takes its stacks from `secondary_stacks`, sets the
    vectors and `TPIDR_EL1` = core index, and calls
    `smp::secondary_main`.
  - x86_64: the boot core copies the trampoline (`boot.S`
    `ap_trampoline_start`) to 0x8000 (must be free RAM in the firmware
    map; mapped read-write, never executable, in the kernel's tables),
    then sends INIT-SIPI-SIPI. The trampoline goes from real to protected
    mode and into long mode on the **boot** page tables (identity
    0..4 GiB, executable), so W^X in the final tables is never relaxed.
    `ap_start64` (kernel text) then loads the final tables and the
    core's stack from `ap_boot` and calls `ap_rust`. Per core: a TSS
    (IST1 = its exception stack) and GDT slot (selector 0x18 + 16 ×
    core), a GS block holding the core index (`cpu::core_id`), and the
    local APIC set up like the boot core's (LAPIC timer, wake IPI vector
    33). The core list comes from the MADT with the boot core (CPUID
    APIC ID) moved first.
  - In-RAM upgrade with several cores: `upgrade::exec` stops the others
    and sends them INIT (wait-for-SIPI), so none runs in code that is
    being overwritten. The new kernel starts them again.
  - Microcode (x86_64, report only): each core reads its revision
    (MSR 0x8B: AMD family ≥ 10h patch level, Intel after the write-0 +
    CPUID sequence) before it counts as online, and `smp::start` prints
    `microcode : <cpu>, patch level … on all N cores`, or each core's
    level when they differ; `/api/status` has the same as `microcode`
    (`{"cpu", "levels": [...]}`). Nothing is loaded; under a hypervisor the
    value is the hypervisor's. Not shown for QEMU's default `qemu64` /
    `max` models (AMD family 0Fh); `QEMU_EXTRA="-cpu EPYC"` shows it.
- **Stacks:** linker script `__ap_stacks`: per secondary core
  `[guard] 16 KiB exception stack [guard] 256 KiB kernel stack`.
  `mm::mmu::init` maps them and leaves the guard pages unmapped
  (`mm::stacks`).
- **Per core:**
  - interrupt controller interface: GICv3 redistributor found by
    affinity, CPU interface
  - timer: the comparator is per-core hardware; `timer.rs` keeps a
    timer queue, a deadline mirror and a fired flag per core. A sleep
    registers on the core that polls it.
  - executor run queues and CPU accounting (`cpuload` keeps one history
    per core; the status page draws one chart per core)
- **Tasks are pinned** (`executor::spawn_on`). Waking a task on another
  core queues it there and sends a wake IPI (aarch64: SGI 0), so a core
  in `wfi` sees it.
  - No wakeup is lost: the idle path masks IRQs, re-checks for work and
    only then runs `wfi`, and a pending IPI ends `wfi` even while masked.
- **Device interrupts** went to core 0 in this step; step 3 routes each
  NIC to its RX core.
- **Stopping:** on a panic (any core) and before replacing the kernel in
  RAM, `smp::stop_others` halts the other cores (stop flag + IPI).

### HVF note
macOS HVF's in-kernel GICv3 returns 0 for `GICR_TYPER` read as two 32-bit
halves, so the redistributor search read affinity 0 for every frame:
core 0 found its frame by luck, core 1 found none. `mmio::Region::read64`
does one 64-bit access. TCG answered either way.

### Checks
- `QEMU_SMP=4 scripts/smoke-test.sh`: the boot case requires
  `smp : 4 of …` and the SMP self-test. That test wakes a task on core 1
  from core 0 (wake latency printed, 18 µs under HVF) and runs a 10 ms
  sleep on core 1 (+2 µs).
  - Negative control: `QEMU_SMP=4 QEMU_APPEND=cores=1` fails the boot
    case.
- **Counter check** (2026-12-02, docs/proxmox.md step 2): as each core
  comes up, core 0 plays 1000 ping-pong rounds with it over one cache
  line, reading its own counter before and after each round
  (`arch::timer::ticks_ordered`: MFENCE + LFENCE + RDTSC on x86_64); the new
  core's counter minus core 0's lies within the tightest bounds found.
  Boot line `counter sync : all cores agree with core 0 (core 1
  -41..+41 ns, …)` or `cores DIFFER` (AHEAD / BEHIND / INCONSISTENT);
  logged only. The smoke boot case with `QEMU_SMP` > 1 requires
  agreement; negative control `QEMU_APPEND=counter_skew_ns=1000000` (the
  other cores answer 1 ms ahead) fails it. Seen: HVF ±41 ns (one tick of
  the 24 MHz counter), TCG 0, KVM on Proxmox about ±90 ns.
- **Counter recheck** (2026-12-04): `smp::recheck_counters` repeats it at
  run time from a task on core 0: each other core in turn gets a short
  answer task (Service priority), core 0 waits for it to run (polling
  every 50 µs, at most 1 s), then the same 1000 rounds, both cores
  spinning for them (about 0.1 ms). An answer task that started late,
  for an earlier core, stops at once. Hourly (`counter_check_s=`, 0 =
  boot only, the default on aarch64 hardware: its cores read one system
  counter, and the check held a CM4 core for 0.35 ms), logged when the verdict changes; the boot selftest runs it
  once and logs `counter sync : recheck: …`, which the smoke boot case
  requires with `QEMU_SMP` > 1 (control `counter_skew_ns=1000000`:
  `recheck: cores DIFFER`, +1 ms AHEAD).
- `QEMU_SMP=4 scripts/lab-test.sh`: the full lab, with `svc` on core 2
  after step 3 (the per-task CPU line shows `svc@2`; `svc@1` with 2 cores).

## Step 3: one datapath core per direction ✅
- **Tasks:** `dp_down` (WAN RX → forwarder → WAN ingress stage → LAN
  qdiscs → every LAN port's TX; it owns the ingress stage's queue) and
  `dp_up` (every LAN port's RX → forwarder → WAN qdisc → WAN TX),
  `net::stack::run_dir` (a direction is a `PortSet` to receive on and one
  to send on; traffic between LAN ports crosses from `dp_up` to `dp_down`
  through the egress qdisc, like traffic between networks).
  With 3 cores they run on cores 0 and 1 and the services on core 2;
  with 2 cores both directions are on core 0 and the services on core 1
  (4+ cores: step 4). Control messages, housekeeping and the status
  snapshot were `dp_down`'s ("primary") until step 4 moved them to
  `dp_ctl`.
- **Shared between the two** (`net::datapath::Datapath`, no outer lock):
  - the forwarder in 16 shards (`fwd::forwarder::shard_of`), each with
    its own conntrack and lock. Both directions of a connection hit the
    same shard: LAN ingress picks it by the internal endpoint (so EIM
    keeps one external port per endpoint), WAN ingress by the NAT port,
    which the shard allocated from its residue class (`port % 16`).
    ICMP errors go by their embedded header.
  - per link: the neighbor table (ARP replies arrive on the other
    direction's RX) and the interface address, each with its own lock;
    counters are atomics
  - per port `Mutex<Option<Nic>>`: RX by one direction, TX by the other.
    A batch is taken off the NIC under a short lock, then forwarded
    without it. Each NIC runs one RX and one TX queue (queue 0), although
    the i211 has 2 + 2 (i210 4 + 4, 82576 16 + 16); virtio-net does not
    negotiate multiqueue. More RX queues only help with RSS (ruled out
    above, and RSS can't hash inside PPPoE), and a second TX queue would
    be a queue next to CAKE that the NIC arbitrates. The lock's cost:
    `/api/status` `nic_lock_waits` counts the times a direction found it
    held, and the µs it spun. apu4, 2026-11-26, `networkQuality` (82/19
    Mbit/s, 248 k packets in ~15 s): 8.3 k RX + 2.0 k TX waits, 8.4 ms of
    spinning in all (~0.06 % of a core, < 1 µs each). Saturated in QEMU
    (`LAB_BIDIR=8`, HVF, debug build, 4 cores, both datapath cores 100 %
    busy): igb 238 + 238 Mbit/s, 60 k pkt/s, 4.8 s of RX-side spinning in
    20 s (~12 % of the two cores, ~100 µs per wait); virtio-net 122 + 122
    Mbit/s, 2.2 s. The igb driver then wrote `TDT` per frame (an MMIO exit
    each, under the lock); it now writes it every 16 frames and at the end
    of a flush (`Nic::kick_tx`): 366 + 367 Mbit/s, 91 k pkt/s (+51 %), CPU
    per packet 33 → 21 µs, but the spinning per packet stayed (~3.7 µs:
    5.7 s RX + 1.1 s TX side, ~17 %), now also behind the RX side's hold.
    Splitting the igb driver into an RX and a TX half (own locks; possible
    because ring 0's registers and the MSI-X `EIMS`/`EICR` bits are
    independent) would remove that; not done yet, since the apu4 is far
    from saturation.
  - **Lock order:** NIC, then one forwarder shard, then the egress
    neighbor table, then the qdisc; each released before the next is
    taken, except the NIC around a batch.
- **Wakeups:**
  - `net::stack::WaitAny` (the direction tasks' and `svc`'s wait) always
    returns to the executor once, even when an event already fired. Under
    load in both directions the tasks kick each other without pause, and
    `dp_down` never ended its poll: core 0's `watchdog` task starved and
    rebooted the router after 5 s (found with `LAB_BIDIR=8`, 2026-11-26).
  - Per port `tx_kick` wakes whoever transmits on that port: the other
    direction (ARP-released packets), `svc` (router-local frames), or the
    RX task after its NIC's interrupt (TX completions share the NIC's
    vector, unless igb has its MSI-X TX vector: then vector 1 goes to the
    transmitting core, armed only while it waits for room, `arm_tx_irq`).
    GENET's interrupt reports no TX completions: there the RX task kicks
    only while the TX side waits for room (`Port::tx_blocked`, read and
    written under the NIC lock), which also polls every 1 ms then. Before,
    each download packet woke `dp_up` for nothing (measured on the CM4:
    4.9 rounds per uploaded packet).
  - Each NIC's interrupt goes to its RX task's core (`net::stack::layout`):
    x86_64 programs the MSI-X destination APIC at bring-up; aarch64 routes
    the SPI to the core that unmasks it (`GICD_IROUTER`, written with one
    64-bit access: HVF ignores 32-bit halves, so before this fix every
    interrupt stayed on core 0). The console's `cpu` line and the lab's
    `irq placement` check show device interrupts per core. (MSI-X vectors, since
    M30: to the core the message was set up for, whoever unmasks it.)
  - **Services next to a full datapath** (`executor::run`): when packets
    arrive faster than the core forwards them, its datapath tasks never wait,
    and `svc` on the same core (one core only) or core 0's `cpuload` got no
    poll at all: no DNS, DHCP, web page or console, and no watchdog, whose
    task has datapath priority. A waiting service task now gets one poll
    after 10 ms of that, and services at most `service_share` = 10 % of the
    core. A datapath that waits in between, as below that load, is not
    interrupted. One x86_64 core (TCG), 130,000 packets/s offered: 0 of 16
    console commands answered before, 16 after (2026-12-28).
  - The counter recheck's answer task spins on its core at most 2 ms
    without a round from core 0, which tries again up to 5 times: with core
    0 busy forwarding it held that core until the watchdog's 5 s.
- **Checks (lab):**
  - `cpu split`: each direction's task did more work than `svc` (the
    client's download and upload phases load them).
  - `cpu placement`: `dp_up` on core 1 with `QEMU_SMP` = 3, else core 0
    (4+: step 4). Negative control: `QEMU_SMP=4 LAB_ROUTER_ARGS=cores=2`
    fails it.
- **Later, if needed:** separate RX/TX MSI-X vectors for igb (done: TX
  completions on vector 1, `Igb::arm_tx_irq`).

## Step 4: core 0 for control, the rest one core up (2026-12-06)
With 4 cores the 4th one had nothing to do, while `dp_down` also did the
control work: once a second the forwarder's housekeeping (conntrack
expiry, rule hit counters, stats: up to 347 µs on the apu4, about 0.7 ms
with many connections in `ct_bench`) and the link poll, and every change
of the WAN or the networks. No download packet moved meanwhile.
- **Task `dp_ctl`** (`net::stack::run_ctl`, `Priority::Datapath`): the
  `Control` messages (`dp_kick`), housekeeping, the link poll and the
  action path (PADT, NICs stopped, reboot / power-off / kexec). Ports a
  pass touched get their `tx_kick`, as `dp_ctl` transmits on none.
- **Always on core 0**: the action path parks the other cores, and on
  x86_64 `park_others` sends INIT to cores 1..n; INIT to the boot core
  would reset it into the firmware. So instead of moving `dp_ctl` to the
  spare core, the others move up one.
- **Placement** (`layout`): the directions and `svc` want 3 cores (2 with
  one port); with more, `dp_ctl` keeps core 0 alone and `dp_down`,
  `dp_up`, `svc` take 1, 2, 3. Otherwise `dp_ctl` shares core 0 with
  `dp_down` (the executor is cooperative: as before step 4). Core 0's
  other tasks leave the download path too: `cpuload`, the hourly counter
  recheck (about 0.1 ms per core), anything `executor::spawn` starts.
  NIC interrupts follow the RX task's core. Benchmarks (`fwd_bench=`,
  `wg_bench=`, `ct_bench=`, `auth_bench=`) take a core no network task
  is on (`Layout::spare`), else the last one.
- **Measured**: the executor keeps each task's longest poll
  (`/api/status` `cpu.tasks[].max_poll_us`); `cpu.dp_block_max_us` is,
  per datapath task, the longest poll of another task on its core since
  boot, the most a packet waited for that task to run (`cpu.dp_block_by`
  names that task). With `dp_ctl`
  alone on core 0 `dp_down`'s is only the watchdog's and the counter
  recheck's answer task; a forwarder shard `dp_ctl` holds still makes a
  packet of that shard wait (≤ one shard's pass, `conntrack_pass_us`).
- **QEMU (debug build, 2026-12-06):** with 4 cores `dp_down` waited at
  most 0.8 ms (HVF) / 1.2 ms (x86_64 TCG, igb), for its core's
  `watchdog` (a pet is an exit to QEMU) and the recheck's answer task;
  with one core `dp_ctl` held it 24 ms and under TCG `svc` 54 ms.
- **Checks (lab):** `cpu placement` expects `dp_ctl@0`, `dp_down@1`,
  `dp_up@2` with `QEMU_SMP=4`; negative controls `ctl_core=0` and
  `cores=2`. The client logs `datapath blocked at most (us)` (info).
- **Open:** the apu4 A/B (`ctl_core=0` against the default) with the
  same load, comparing `dp_block_max_us` with `housekeeping_us`.
