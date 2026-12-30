# Connection quality

"I just lagged: whose fault was it?" Once a second the router pings the WAN's gateway and an
address on the internet, over IPv4 and, while the WAN has a global IPv6 address, over IPv6. When
an internet ping stays well above its usual time, it notes when, for how long and the likely
cause. It changes no traffic and recognises no games.

Off by default: `[connection_quality]` (docs/config-v2.md), Connection quality page, applied live;
boot arguments `connection_quality=0|1`, `connection_target=`, `connection_target6=`. The owner of
the targets (default Cloudflare's 1.1.1.1 and 2606:4700:4700::1111) sees one ping a second while
the line is up.

## How it decides (`crates/connection-quality`, sans-IO)

- A round is 1 s; a reply later than that is lost. Usual ping = the median of the last 120 calm
  readings, known after 10.
- Slow = lost, or more than 20 ms and half as much again above the usual ping.
- An event takes 2 slow rounds of one family (IPv4 or IPv6) to the *internet*, without a good
  round between them, and ends after 3 good ones. One slow or lost ping is nothing; nor is a
  slow gateway alone (many answer late when busy).
- IPv4 and IPv6 slow at the same time are one event; it names the families affected. IPv6 that
  dies while IPv4 works is an event of IPv6 alone.
- A round in which no internet ping could be sent is neither slow nor good.
- After 300 rounds an event is closed and the usual ping learned again (a new route). The gateway's
  is too, after 300 slow or silent rounds in a row, event or not.

The first that fits, over the event's slow rounds:

| Cause | When |
|---|---|
| `queue` | the pings waited in the WAN's own send queue for at least half of the extra time, and at least half of the rounds got a late reply |
| `cpu` | a core that forwards packets was over 90 % busy, in at least half of the rounds |
| `line-full` | gateway slow too (or never answers), download or upload over 85 % of the rate |
| `isp` | gateway slow too, the line had room |
| `beyond` | the gateway answered as usual |
| `outside` | the gateway never answers pings: the ISP and beyond cannot be told apart |
| `wan-down` | the WAN's address went away during the event |

## In the kernel (`net::connection_quality`)

- Runs in `svc`; the requests go through the WAN's CAKE like a game's packets. The replies' times
  are taken by the datapath (`local::Pong::at_ns`), so a busy `svc` does not count.
- The first ping goes 3 s after the WAN came up: only 3 packets may wait for the gateway's
  address, and the monitor's would push out others.
- `/api/status` `connection` (`null` while off): targets, usual pings, the event under way, the
  last 50
  events, a 5-minute history (with `?since=`, as the CPU load's). Each ended event is a log line.
  Events are in RAM; the log goes to the data partition if there is one.
- Web interface: the page "Connection quality" (pings, chart, events, settings) and a tile on the
  Overview while it is on (`web/src/pages/connection.tsx`).

## What it cannot see

- The game's own server and the route to it; the PC and the home network.
- Waiting in the *download* queue: replies to the router do not pass the ingress stage. That
  queue's delay is on the Overview, "Latency under load".
- The gateway is pinged over IPv4 only: both families share the line and nearly always the
  ISP's router. Without IPv4 the cause is `outside` or `line-full`.
- `line-full` and `queue` need shaped rates.

## Tests

Unit tests in the crate; `scripts/connection-test.sh` (QEMU, a scripted ISP with delays) and its
controls.
Causes `queue`, `cpu` and `line-full` are covered by the unit tests only.
