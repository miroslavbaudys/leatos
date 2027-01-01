# Traffic per device

How much of the internet traffic was which device's, over the last 24 hours, 7 or 30 days. No
packet is inspected: the amounts come from connection tracking. Nothing is blocked or prioritised
by it.

No apps, on purpose: guessed from DNS answers they need a long list kept up to date, are never
complete (devices with their own DNS), and record what each person at home does.

Off by default: `[traffic]` (docs/config-v2.md), Traffic page, applied live; boot argument
`traffic=0|1`. Only amounts per device and hour are kept, never with whom; networks can be left
out (`exclude`); the history can be deleted.

## How it works

1. **Amounts** (`fwd::Forwarder::take_traffic`). Every tracked connection already counts its
   bytes (IP packets, both directions). Once a second the housekeeping (`dp_ctl`) copies what is
   new from each connection between a device and the internet into a buffer, shard by shard, in
   the pass that expires connections. It copies only: no names, no allocation, and what does not
   fit (4096 connections) waits a second. A connection outlives its last packet by its timeout
   (5 s at least), so short ones are not missed; one cut by a rule change loses up to a second.
2. **Device**: by MAC, from the leases, reservations and IPv6 neighbors, so IPv4 and IPv6 are one
   device; a WireGuard peer by its name; an IPv4 host without a lease by its address. At most 255,
   the rest together are "Other devices". Known on several networks (a reservation or an old lease
   on another), it is listed under the one it last sent from.
3. **History** (`traffic::Book`): one row per hour and device, 12 bytes; at most 150,000 rows
   (1.8 MB), then the oldest hours go. Before the clock is set, all counts for the hour in which
   it is. A clock set back goes on with the hour it is again; later ones go.
4. **Saving** (`traffic::saved`, `datapart::traffic_job`), with a data partition
   (docs/data-partition.md §3.4): the whole history (it always fits the 2 MiB), every hour when
   the hour closes, when counting is switched off and before a restart, an upgrade or a power-off;
   loaded at boot. A power cut loses up to an hour. A history this kernel cannot use (a newer
   format, say) stays on the disk until there is one to save. "Delete history" also overwrites
   both copies on the disk with zeros. Without a data partition, or without room in it, the
   history is in memory only (`/api/status` `traffic.disk`).

`GET /api/traffic?range=day|week|month&tz=MINUTES` (login) sums it for the page in steps of 1, 6
or 24 hours, each device with its name, network and MAC address (`null` if not known). The page
adds devices of one name on a network to one line, as a phone makes up a new address now and then,
but not UniFi devices of this router. `POST /api/traffic/clear` deletes it. `/api/status`
`traffic`: rows, hours and the longest time a report took.

## What it cannot see

- Traffic between networks and the router's own (updates, block lists, WireGuard's outer packets)
  is not counted. Amounts include IP and TCP headers, not Ethernet's or PPPoE's.

## Not done

- A live view.

## Tests

- `cargo test -p traffic -p fwd`; `web/test/traffic.test.ts`.
- `scripts/traffic-test.sh`: what stays on the disk, and what gets there.
- `LAB_TRAFFIC=1 scripts/lab-test.sh`: known amounts against the report. They must still be there
  after a reboot, and nothing on the disk once deleted. Controls: `LAB_ROUTER_ARGS=traffic=0`,
  `LAB_TRAFFIC_DATA=0`. All: `scripts/matrix/traffic.txt`. Fuzz: `traffic` (the saved history).
- On the CM4, 2026-12-22, a home line (a version that also copied ports), switched off and on in turn: the longest
  shard of a pass (`conntrack_pass_us`) takes about 12 µs more with counting on (1300 to 1630
  connections: off 44-57 µs, on 62-70 µs; at 2130: 104 and 116; the limit set before was 20 µs).
  It grows with the connections: at the 16,384 allowed it was not measured. Over 100 s (64 MB
  down, 21 MB up) the sum was 99.8 % and 99.7 % of the WAN's bytes less link headers.
- **Ping on a full line**, CM4, 2027-01-01 (d16cf0a, about 4200 connections): a Mac mini on the LAN
  with 4 downloads and 2 uploads, 90–96 / 16–17 Mbit/s, recording on and off in turn, 16 runs in
  two rounds. Two "off" runs of round 2 are invalid (download only 30 and 34 Mbit/s).
  - To the router: median 0.37 ms on and off (round 1), none lost.
  - To 1.1.1.1: median 9.8 ms on, 9.7 ms off (round 1). Answers over 12 ms, after the first 5 s:
    round 1 10 % on, 3 % off; round 2, in the opposite order, 13 % on, 13 % off in the valid runs.
    So no effect that repeats; a small one on the slowest answers is not excluded.
  - The pass took 243 µs on, 190 µs off (median, once a second; longest 278 and 226 µs): 53 µs
    more, above the 20 µs limit set before, which was for about 1500 connections.
