# NIC interrupt moderation on a small router: measured on a PC Engines apu4 (Intel i211)

2026-11-28. At gigabit between two LAN ports, a 100 µs moderation interval cut interrupts 2.9×
and the receiving core's load from 75 % to 47 %, with the same throughput and latency. On a
90/18 Mbit/s internet line it saved nothing measurable, so leatos keeps moderation off for now.

Even with moderation off, the apu4 routes at gigabit line rate: 940 Mbit/s one way and
885 Mbit/s back (the lower direction was the same at every interval, so the Windows PC is the
likely limit). Moderation changes what that costs in CPU, not whether it is reached. Not tested:
gigabit in both directions at once, or small packets, where core 1's 75 % would leave too little.

Implementation details, the register and Linux's behaviour: docs/bufferbloat-cake.md §7
"igb (i211) interrupts".

## What interrupt moderation is

A network card (NIC) raises an interrupt to tell the CPU that packets have arrived. Each
interrupt has a fixed cost: the CPU wakes up, often from sleep, switches to the driver, polls the
receive ring and re-arms the interrupt. If packets come in one at a time, that cost is paid for
every packet.

Moderation puts a minimum gap between two receive interrupts. On the Intel i210/i211 this is the
`EITR` register: after an interrupt, the card waits at least N µs before raising the next one,
and the packets that arrive meanwhile are picked up together in one poll. leatos sets it with the
boot argument `igb_itr_us=N`; 0 means no moderation.

The card does not delay a packet that arrives after a quiet period: once the timer has run out,
the next packet interrupts at once. So pings, DNS and games are never held back. Only packets
that arrive close behind each other wait, for at most N µs. Linux's `igb` driver does the same
thing adaptively, with intervals of about 50–250 µs by default.

## Test setup

Each interval was run on the same router, loaded into RAM with only `igb_itr_us` changed, so a
reboot returned to the normal build.

| Item | Value |
|---|---|
| Router | PC Engines apu4: AMD GX-412TC (4 × Jaguar, 1 GHz), 4 × Intel i211 |
| Software | leatos 4bc7445 + `cpu.dev_irqs` in `/api/status`; MSI-X, one RX and one TX vector per NIC, 256-entry RX ring |
| Cores | core 0 forwards the download (`dp_down`), core 1 the upload and LAN to LAN (`dp_up`) |
| Internet test | PPPoE line, CAKE shaped to 98/18 Mbit/s; `scripts/bufferbloat.sh` (4 streams, idle + download + upload) from a wired Mac mini |
| LAN test | iperf3 Mac mini (`lan0`) → Windows PC (`lan1`, a temporary network) for 20 s, then the reverse (`-R`) for 20 s; ping from the mini to the router meanwhile |
| Recorder | `/api/status` every 2 s: interrupts per core, CPU time per task, packets forwarded, NIC drops (`rx_missed`) |

A run counts only if the load really happened: both directions shaped (CAKE drops or marks) on
the internet test, throughput near line rate on the LAN test. Other runs are marked INVALID.

## Gigabit between two LAN ports: moderation pays off

At about 86,000 forwarded packets per second, 100 µs cut interrupts from 55.8k/s to 19.3k/s and
core 1's load from 75 % to 47 %. Throughput stayed at line rate and the ping to the router did
not change.

| Interval | Throughput → / ← (Mbit/s) | Interrupts/s | Interrupts per packet | Core 1 / core 0 load | Ping avg / max (ms) | NIC drops |
|---|---|---|---|---|---|---|
| 0 (off) | 940 / 885 | 55,755 | 0.65 | 75 % / 34 % | 0.93 / 2.0 | 0 |
| 50 µs | 938 / 884 | 28,502 | 0.33 | 55 % / 24 % | 0.95 / 3.8 | 0 |
| 100 µs | 940 / 890 | 19,325 | 0.22 | 47 % / 23 % | 0.97 / 1.9 | 0 |
| 200 µs | 931 / 883 | 16,197 | 0.19 | 41 % / 31 % | 1.04 / 1.7 | 0 |

Most of the saving comes from the first 50–100 µs; going to 200 µs buys little more. Without
moderation, the receiving core spends three quarters of its time on one gigabit flow, so headroom
for anything else on that core is thin.

## A 90/18 Mbit/s internet line: no measurable saving

On the shaped internet line, interrupts per packet only fell from 1.00 to 0.92 at 100 µs, and
both cores stayed at about 6 % and 4 %. Bufferbloat grades were A+ in both directions at every
valid setting.

| Interval | Interrupts/s | Interrupts per packet | Core 0 / core 1 load | Download / upload (Mbit/s) | Added latency down / up (ms) |
|---|---|---|---|---|---|
| 0 (off) | 5,174 | 1.00 | 6.0 % / 4.1 % | 89.0 / 16.9 | 0.2 / 0.4 (A+) |
| 25 µs | 5,362 | 0.98 | 6.2 % / 4.4 % | 88.9 / 15.6 | 0.3 / 0.5 (A+) |
| 50 µs | 5,056 | 0.95 | 5.9 % / 4.2 % | 89.8 / 15.8 | 0.3 / 0.5 (A+) |
| 100 µs | 4,957 | 0.92 | 6.0 % / 4.3 % | 89.0 / 16.1 | 0.2 / 0.4 (A+) |

The reason is packet spacing: at 90 Mbit/s a full-size packet arrives about every 130 µs, so the
timer has usually run out before the next one and the card interrupts at once. A 200 µs run was
discarded as INVALID: throughput fell to 79/8 Mbit/s while the router forwarded 28 % more
packets, so another device was using the line at the same time.

## Negative control: too long an interval makes the NIC drop

A zero drop count only means something if the counter can show drops. With an 8 ms interval at
gigabit, the 256-entry receive ring overflows before the CPU is told: the NIC counted 358 and 242
missed packets on the two LAN ports, throughput fell to 318 / 239 Mbit/s and the ping rose to
4.5 ms average, 8.8 ms max. At 0–200 µs the same counter stayed at 0, so those runs really had no
ring overflows.

## Decision: off for now, 50–100 µs when it is needed

The default (`port.<name>.rx_moderation_us`) stays at 0 (no moderation). This router forwards a
90/18 Mbit/s line, where moderation saves nothing measurable, and gigabit traffic between its LAN
ports is rare.

Revisit it with a faster internet line, heavy routing between LAN networks, or CPU-heavy features
such as a VPN (WireGuard, M12, done 2026-11-29). Then 50–100 µs is the range: it cuts
interrupts 2–3× at gigabit with no latency cost seen, and 100 µs is only 2 % of CAKE's 5 ms
target delay.

## Try it on your router

The interval is a setting per port, applied within a second of a save, without a reboot. A
port's value affects only what that port receives: `wan0` the download, the LAN ports uploads and
traffic between networks. So the measurements above suggest the LAN ports first. It only affects
Intel igb NICs (i210, i211, QEMU's 82576); other NICs ignore it.

- Web interface: Interfaces page (Traffic shaping until 2026-11-28), card "Network cards":
  every port, with or without a NIC right now, so a stored value can always be changed; beside
  each field what is in effect.
- Serial console: `config set port.lan0.rx_moderation_us = 100`, then `config save`.
- `config.toml` (a port without a table stays at 0):

  ```toml
  [port.lan0]
  rx_moderation_us = 100   # µs, 0 = off (the default), at most 8191
  tx_moderation_us = 0     # TX-completion interrupt (EITR1), same range
  ```

- Boot argument `igb_itr_us=100`: the same value on every port, overriding the config, for a test
  that a reboot undoes.

`/api/status` shows the values in effect per port (`interfaces[].rx_moderation_us`,
`tx_moderation_us`; `null` where the NIC has no such interrupt), and the log says
`net lan0 : rx moderation now 100 us` when it changes.

`tx_moderation_us` sets the other `EITR`, of the interrupt for finished transmissions. It exists
only where that interrupt has its own MSI-X vector (igb on x86_64, as on the apu4), and leatos
turns it on only while a port's transmit ring is full; otherwise finished packets are collected on
the next send. A longer interval there delays refilling a full ring, so it may cost throughput
rather than save CPU. It has not been measured; the measurements above are all RX.

To judge a setting, compare CPU per core (Overview page) and the NIC's own drops (`rx_missed` on
the Interfaces page) under the same load, as in the tables above; `rx_missed` must stay 0.

A kernel older than this setting refuses a config with `[port.*]` tables and boots with defaults:
remove them before rolling back to one.
