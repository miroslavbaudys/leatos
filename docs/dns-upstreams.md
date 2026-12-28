# Several upstream DNS servers

**Status:** done 2026-12-20, in use on a CM4.

Until then the resolver sent every query to the first server of the list and the next one only
after a timeout (1.5 s, 3 s over TLS), and remembered nothing: with the first server down every
name not in the cache took that long.

## What it does

`crates/proto-dns`: `upstream.rs` chooses the server, `resolver.rs` asks. One server is
**preferred**: the first of the list (`dns.upstreams`, or the WAN lease's servers), until one of
the changes below.

1. **Failures are remembered.** A server is *down* after 3 queries in a row without an answer (each
   sent at least 1 s ago), after 3 REFUSED in a row, or at once when its TLS connection fails.
   It is skipped for 2 s, doubling to 60 s while it keeps failing; any answer ends that. The next
   server of the list becomes the preferred one and stays it. The WAN coming back clears all of
   this, and the failure cache (which another list of servers, or saved settings, clear too).
   When no server can be reached at all (no WAN address yet), queries wait as long as before
   (3 timeouts) and go out again as soon as the WAN changes: clients remember a SERVFAIL.
   A query that could not be sent for want of an address counts for nothing in the statistics.
2. **A failed connection moves its queries at once** (`Resolver::upstream_failed`), no timeout. A
   connection the server closed with queries unanswered: they are sent again.
3. **SERVFAIL, REFUSED and other errors** are kept while the next server is asked; the first error
   is the answer only if nobody does better. After a REFUSED servers that are down are tried too.
4. **A slow answer gets company:** after 150 ms (or three times the server's usual time, at most
   750 ms) a second server is asked as well and the first good answer counts. Further servers
   follow after 1 s each; every server is asked before giving up.
5. **A clearly faster server takes over.** A minute after the first query, then every 10 minutes
   (every minute until each server has been compared), up to 8 queries are copied to one other
   server. Both are timed on the same question at the same moment; pairs with a connection still
   opening do not count. After 8 pairs, if the other's median is 20 % and 5 ms lower, it is
   preferred. A copy's answer is not used unless the preferred server is late or fails.

Why copies of client queries and not cache renewals: over TLS the other server's connection is
usually closed, so a single renewal would time the handshake; and renewals are too rare for a few
of them to fall within the 30 s the connection then stays open.

Cost: about 2 % more queries at most; the servers in the list see a few of each other's.

## Strict order

`dns.strict_order = true` (web: DNS page; boot argument `dns_order=strict`): always the first server
that is up, back to it once it works again, no early second query, no measuring. For a first
server that knows names the others do not (a private zone, a filter of its own): by default
another server's answer may be used when the first is slow, and it may become the preferred one.
Errors (point 3) and timeouts still go to the next server.

## Counters

`/api/status` `dns`: `hedged` (point 4), `failovers` (2, 3), `copies` and `switches` (5, 1), and
`servers`: per server `preferred`, `down_ms`, `rtt_ms` (median of the last 9 answers), `asked`,
`answered`, `failures`. Also on the DNS page and in the CLI's `status` (`dns-up`).

## Others (sources read 2026-12-20)

- dnsmasq: one server; every 50 queries or 20 s a query to all, the first to answer is the next
  one; SERVFAIL / REFUSED and client retries go to all.
- unbound: random among servers within 400 ms of the fastest, timeouts back off.
- Knot Resolver: fastest, 5 % of queries to a random one, a fixed 2 s timeout when forwarding.
- systemd-resolved: one server until it fails, then the next.
- CoreDNS: random (or in order), health checks every 0.5 s while a server is down.
- AdGuard's dnsproxy: random, weighted by response time; all in parallel as an option.

None sends a second query early by default.

## Tests

- Unit tests in both modules; fuzz target `dns` (late answers, failed connections, every order;
  each question must end).
- `LAB_DNS_SERVERS=fail`, `=slow` and `=outage` (docs/lab-tests.md), also with `LAB_DOT=1`.
