# DNS servers of your own, and DNS over TLS

The forwarder (`crates/proto-dns`) asks the WAN lease's DNS servers by
default. `dns.upstreams` replaces them; with `dns.tls` every upstream
query goes through TLS (RFC 7858), strict (RFC 8310): never plain DNS,
not even when TLS fails.

```toml
[dns]
tls = true
upstreams = ["1.1.1.1#cloudflare-dns.com", "1.0.0.1#cloudflare-dns.com"]
```

| Provider   | `upstreams` |
|------------|-------------|
| Cloudflare | `1.1.1.1#cloudflare-dns.com`, `1.0.0.1#cloudflare-dns.com` |
| Quad9      | `9.9.9.9#dns.quad9.net`, `149.112.112.112#dns.quad9.net` |
| Google     | `8.8.8.8#dns.google`, `8.8.4.4#dns.google` |

IPv6 servers are written `[2606:4700:4700::1111]:853#cloudflare-dns.com`
or, without a port, `2606:4700:4700::1111#cloudflare-dns.com` (docs/ipv6.md
step 5b). They need the WAN's own IPv6 address (from the delegated prefix);
until it has one they are not asked (never from the link-local address: no
answer could come back), so mixing IPv4 and IPv6 servers keeps DNS working
either way.

Any DoT server works whose certificate chains to a root in Mozilla's
bundle (built in, `webpki-roots`) and carries the name after `#` (a host
name, or the address itself for servers with IP certificates). A private
server with its own CA: put the CA in `dns.tls_ca` (PEM).

Also on the CLI (`config set dns.tls = true`, `config set dns.upstreams =
["1.1.1.1#cloudflare-dns.com"]`), in the web interface (DNS page) and as
boot arguments `dns=1.1.1.1#cloudflare-dns.com,1.0.0.1#cloudflare-dns.com`
and `dns_tls=1|0`.

## Settings (`crates/config`)

- `dns.upstreams`: up to 4 entries `ip[:port][#name]`, in order of
  preference; which one is asked: docs/dns-upstreams.md. Port: 53, or
  853 with TLS. Empty = the WAN lease's servers (DHCP option 6, PPPoE
  IPCP).
- `dns.tls`: needs at least one server, and a `#name` on every one
  (validated). Boot arguments fail closed: servers without a name are left
  out, and with none left every query gets SERVFAIL.
- A save (web, CLI, backup, `leatstore put`) refuses servers that could
  never be asked (`Config::unusable`): a second one at the same address
  (the resolver knows a server by its address, so one port each), and with
  TLS a name no certificate can carry (`1.1.1.1#853`, a port in the wrong
  place). A stored config with one still loads, with a warning in the boot
  log.
- `dns.tls_ca`: up to 8 PEM certificates, 16 KiB, added to Mozilla's
  roots. A save refuses a damaged one; one that is stored is left out (logged)
  and the others stay in use. Before 2026-12-29 it left no trust anchors at
  all after a boot: SERVFAIL for every query.

## How it works

```text
LAN client ──UDP 53──> Resolver (zone → cache → upstream)
                          │ Action::Upstream { server, query }
                          ▼
            net::services ── dns.tls? ──no──> UDP to server:53
                          │ yes
                          ▼
            net::dot: one proto_dot::Conn per server
              TCP (proto_tcp, WAN, local port 61000–64999) ⇄ rustls (unbuffered)
              ⇄ 2-byte-length framing, pipelined queries
```

- **TLS**: rustls 0.23 without `std` through its unbuffered API, in
  `crates/proto-dot` (sans-IO: TCP bytes and DNS messages in and out).
  TLS 1.3 and 1.2 (ECDHE, AEAD only).
- **Crypto provider** (`proto_dot::provider`): RustCrypto, pure Rust, no C
  or assembly to cross-compile. AES-GCM, ChaCha20-Poly1305, ML-KEM-768,
  X25519, P-256, P-384; signatures ECDSA P-256/P-384, Ed25519, RSA PKCS#1 v1.5 and
  PSS (2048–8192 bits). x86_64-unknown-none has no SSE: the crates' SIMD
  backends are switched off there (`.cargo/config.toml`, sha2's
  `force-soft`). Debug builds still optimise these crates (`Cargo.toml`
  `[profile.dev.package]`): a handshake would otherwise take seconds.
- **Key exchange**, most preferred first: X25519MLKEM768 (RFC 10024, TLS 1.3
  only), secp384r1, X25519, secp256r1. The first is ML-KEM-768 and X25519
  together: the session stays secret while either holds, also against
  traffic recorded now and attacked later. P-384 comes next because doubts
  about 256-bit curves were raised in December 2026 (no public break); the
  other two stay for servers with neither. The first message carries a
  share for the first two, so only a server that wants X25519 or P-256 costs
  another round trip (and is remembered). Cloudflare, Quad9 and Google
  accept X25519MLKEM768 (2026-12-18); Google refuses P-384. Not covered:
  the servers' certificates (their choice) and WireGuard (X25519 by
  design; a peer's `preshared_key` adds a secret that is not a curve).
  Nearly all of the cost is the P-384 share. It uses a table of the base
  point's multiples (`p384`'s `precomputed-tables`, 56 KiB), which makes it
  about four times cheaper; the first connection after boot fills the table
  (IRQs masked on the services' core meanwhile, `kernel/src/critical.rs`).
  On the CM4 at 600 MHz a connection computes for 37 ms (Cloudflare), 30 ms
  (Quad9) or 14 ms (Google), 7 ms less than without the table; filling it
  took 15 ms once.
  Certificate checks gain nothing from it. NEON would not help: the curves
  need 64-bit multiplications; ML-KEM uses it where it is enabled.
- **Connections** (`net::dot`): opened when a query needs one, closed
  after 30 s without queries; session tickets (TLS 1.3 resumption) make
  the next handshake one round trip and skip the certificate check. A
  handshake has 5 s; a failure (bad certificate, refused, timeout) backs
  the server off 2 s doubling to 60 s; its queries go to the next server
  at once (docs/dns-upstreams.md; clients get SERVFAIL when all fail).
  The resolver waits 3 s per try with TLS (1.5 s without).
- **Padding** (RFC 7830, RFC 8467 block-length padding): every query is
  padded to a multiple of 128 bytes with an EDNS Padding option
  (`proto_dns::wire::pad`, in `net::dot` before it goes into TLS), so the
  record sizes on the wire do not tell which name was asked. Plain UDP
  queries are not padded. Checked once from a lab WAN capture (2026-12-01,
  TLS 1.3 AES-128-GCM): every application-data segment to port 853 was a
  multiple of 152 bytes (5 record header + 2 length + 128 query + 17), or
  24 (an alert). The servers pad their answers too (Cloudflare: to 468
  bytes); the resolver removes the Padding option from every upstream
  answer before it is cached or passed on (`wire::strip_padding`; padding
  is for the encrypted hop, RFC 7830 §5), so clients on plain DNS get
  `example.com A` in about 70 bytes, not 468. Counter `/api/status`
  `dns.unpadded`. Only unit-tested and seen on the apu4: the lab's DoT
  server (dnsmasq behind stunnel) does not pad.
- **Answers** are matched by ID and question like UDP ones. With TLS on,
  UDP datagrams on the upstream socket are ignored: no query went out by
  UDP, so a datagram with a pending ID would be spoofed.
- **Firewall**: replies to the router's own TCP clients pass only from the
  configured DoT servers (address, port 853) to ports ≥ 60000
  (`fwd::forwarder::Policy::router_tcp_peers`); every other TCP to those
  ports stays WAN input and is dropped silently (lab: the WAN probe of TCP
  61000).
- **Large answers**: over TCP an answer may be up to 64 KiB. Answers to
  LAN clients are cut to the client's EDNS size (512 without EDNS, at most
  1232: one datagram on any link) with TC set (`proto_dns::wire::fit`).

## When a connection ends

- 30 s without a query, or the server closes it: normal, the next query
  opens another. Queries on it are asked again.
- The handshake fails or takes 5 s: a failure, the server is left alone for
  2 s, doubling to 60 s. Only an answer resets that, not a handshake.
- The server closes without a single answer: counted as a failure, and
  asked again at once. After three in a row, each at another question, it
  is left alone for 2 s at a time until it answers. One question is not
  enough: a good server may close at one it cannot handle, and the others
  must not lose the server for it.
- Bytes on the way for 3 s and none acknowledged (the path lost the
  connection, or the server stopped reading): given up, and its queries
  asked again on a new one at once, before the resolver's third try. A
  server that is only slow to answer acknowledges the query and keeps it.
- The router's address toward the server changes (a new prefix, IPv6 off
  or on): the old connection is dropped, the backoff forgotten. So is the
  backoff when `dns.tls_ca` changes.

## The clock before SNTP

Certificates have dates; the router learns the time from SNTP, whose
server names it resolves through this resolver, over TLS. Until the first
sync (`proto_dot::verify`):

- a chain is checked as of the moment its leaf became valid (`notBefore`),
  never earlier than the kernel's build time (`LEATOS_BUILD_TIME`, the
  built commit's date, from `build.rs`), so signatures, the name and the
  chain are checked as always, and a certificate that expired before the
  kernel was built is still refused;
- once the clock is set, a connection opened before is closed, and the
  next one checks the dates for real (lab: the ISP's stunnel log shows
  the close at the moment of the sync). It resumes no session from before
  the sync, as resumption skips the certificate check: those are kept
  apart (`proto_dot::Config`).

SNTP is unauthenticated, so the dates were only ever as good as it is;
this ordering gives up nothing more.

The battery-backed RTC (x86_64: the CMOS clock, the apu4's included;
`arch::rtc`, read once at boot by `wallclock::init_rtc`) narrows the
window, where it cannot lock DNS out (`proto_dot::verify::unknown_clock_time`):

| RTC (now) | Chain checked at | Log (`up: …`) |
|---|---|---|
| none, or before the build time (reset, dead battery) | leaf `notBefore` (≥ build time) | `dates checked at issue time until SNTP (no usable RTC)` |
| after the leaf's `notBefore`, before its `notAfter` | the RTC's time | `dates checked against the RTC until SNTP` |
| at or after the leaf's `notAfter` | leaf `notBefore` | `expired by the RTC: accepted until SNTP checks the dates` |

Time held from the RTC (docs/watchdog-and-time.md) counts as the RTC's
here, not as the clock: a certificate younger than a slow RTC would
otherwise be refused, and with it DNS and so SNTP.

The last row is deliberate: an RTC that is ahead (set wrong) would
otherwise refuse every certificate, and DNS (so SNTP, which needs it, so
the fix for the RTC) would stay dead. So an expired leaf is not refused on
the RTC's word alone before SNTP; what the RTC adds is a real time for the
intermediates (one that expired by then fails) and the log line. SNTP then
checks every date (reconnect) and sets the RTC if it is more than 100 ms
off (`rtc : was N s off, set to …`, docs/watchdog-and-time.md). Trust anchors' own dates are never
checked (webpki). aarch64 has no RTC driver (QEMU's PL031 is not mapped).

## Randomness

TLS key shares and randoms come from the kernel's entropy pool
(`kernel/src/entropy.rs`): timing jitter, boot data, management request
and DoT arrival times through SHA-256, plus every hardware source there
is: on the apu4 the AMD CCP's TRNG, in a VM virtio-rng (Proxmox `rng0`)
and RDSEED / RDRAND (never Jaguar's), each health-checked and one input
among the others. In QEMU without `virtio-rng` and on aarch64 there is
no hardware source, so it is best effort there, as for password salts.

## Observability

- Boot log: `dns-over-tls    : strict, 1.1.1.1#cloudflare-dns.com, …
  (N trust anchors)`, then per connection `… up: TLSv1_3
  TLS13_AES_128_GCM_SHA256 X25519MLKEM768` (`, resumed` on resumption) and
  how long it took: since the query, and computing (the services task is
  busy for that long); failures with the reason and the backoff.
- `/api/status` `dns`: `source`, `upstreams`, `tls` per server (state,
  protocol, queries, answers, dropped, connects, failures, last error);
  the web interface's DNS page shows them.
- CLI `status`: `dns` and one `dns-tls` line per server.

## Tests

- `cargo test -p proto-dot`: handshakes against a rustls server (ring;
  aws-lc-rs for X25519MLKEM768) for
  every TLS 1.3 and 1.2 suite, key exchange group and certificate type
  (ECDSA P-256/P-384, Ed25519, RSA), resumption, wrong name, unknown and
  forged issuers, expired / not yet valid certificates, the unknown-clock
  rule and the build-time floor, split records, close_notify, garbage.
- `cargo test -p config`, `-p fwd` (`tcp_replies_pass_only_from_the_routers_own_tcp_servers`),
  `-p proto-dns` (`udp_limits_and_fitting`).
- `scripts/dot-test.sh` (also x86_64): servers that misbehave, each on a
  router of its own (docs/lab-tests.md).
- `LAB_DOT=1 scripts/lab-test.sh`: the ISP serves DoT (stunnel + dnsmasq)
  with a certificate under a CA made per run (`dns.tls_ca`); the client
  resolves `dot.isp.example` (only the DoT server has it) but not
  `plain.isp.example` (only plain dnsd has it). Negative controls:
  `LAB_DOT_NAME=wrong.example`, `LAB_DOT_CA=0` (both: no connection, and
  still no plain DNS), `LAB_ROUTER_ARGS=dns_tls=0` (plain DNS: both name
  checks fail). The connection must use X25519MLKEM768 (control
  `LAB_DOT_KX=P-384`).
