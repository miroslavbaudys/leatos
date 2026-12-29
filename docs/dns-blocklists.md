# DNS blocklists

Status (2026-12-05): steps 1–4 done in QEMU and on the apu4 (`[dns.block]` allow / deny,
matcher, resolver step; TLS `Stream`, HTTP client; `[[dns.blocklist]]` fetched over HTTPS,
`LAB_BLOCK`; DNS page card, test API, CLI `dns block`); the apu4 blocks with OISD big. The set
is kept on the data partition (§8, M22 step 5): blocking starts at boot, before the WAN is up.
Step 5 on the apu4 2026-12-12: hourly for 146.7 h (roadmap footnote ⁵), heap flat, build steps
≤ 678 µs, no breakage; the longest fetch step (23.5 ms) is the TLS handshake (§3). Done; M21.

The DNS forwarder (`crates/proto-dns`, M3) answers every name it is asked for. Pi-hole and
AdGuard Home owners expect the router to drop ads, trackers and malware domains for the whole
network, from lists other people maintain. This doc plans that: lists fetched over HTTPS from
URLs in the config, a local allow / deny list, matched in the resolver for the networks (and
WireGuard peers) that use them.

## 1. Decisions

Agreed with the user on 2026-12-05:

- **Lists not loaded yet** (boot, upgrade, list server down): **fail-open**. Names resolve, the
  status says "loading" or "failed". Fail-closed would take the LAN's DNS down whenever a list
  host is down; a failed refresh keeps the last good set anyway, and `deny` works from boot.
- **Reply to a blocked name**: **null** (`A 0.0.0.0`, `AAAA ::`, NODATA for other types), TTL
  10 s; `nxdomain` as an option. Null fails at once on the client without search-domain
  retries; the short TTL makes an `allow` edit work within seconds. Never REFUSED: many clients
  then ask their second server and so bypass the block.
- **`http://` URLs**: **refused** by validation, HTTPS only. A list in clear could be rewritten
  on the path to block any site; every maintained list has HTTPS.
- **WireGuard peers**: **included** when a list names no networks. Ad blocking on mobile data
  with nothing installed on the phone; a peer is one more view bit.

## 2. Config (schema v2)

```toml
[dns.block]
reply = "null"            # null (default) | nxdomain
refresh_hours = 24        # 1–168
allow = ["s.youtube.com"] # always resolves (and its subdomains)
deny  = ["example.net"]   # local additions (and their subdomains)

[[dns.blocklist]]
url = "https://big.oisd.nl/domainswild2"

[[dns.blocklist]]
url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt"
networks = ["guest"]      # empty = every network and the WireGuard peers
```

Validation (`crates/config/src/validate.rs`):

- `url`: `https://` only, at most 512 bytes, a host name or IP literal, optional port and path;
  no user info (`user@`). At most **15** lists (a `u16` source mask per entry,
  §3; source 0 = `[dns.block]`).
- `networks`: names of existing networks, or `wireguard` (as `[[dns.host]] networks`).
- `allow`, `deny`: domains (`validate::is_domain`), at least two labels; at most 1024 each.
- `[dns.block]` without any list is fine: `deny` alone is a blocklist.

The parsed form gives the resolver one `View` mask per list: the networks' bits, the WireGuard
peers' bit, never `View::ROUTER` (§4).

## 3. Lists and the matcher (`crates/proto-dns/src/block.rs`)

Sans-IO, `#![no_std]` + `alloc`, as the rest of the crate.

### 3.1 Formats, per line

| Line | Meaning |
|---|---|
| `0.0.0.0 x`, `127.0.0.1 x`, `:: x` (hosts; more names after the first are taken too) | x exactly |
| `x` (domains) | x exactly |
| `*.x`, `\|\|x^` (adblock), `address=/x/…`, `server=/x/`, `local=/x/` (dnsmasq) | x and its subdomains |
| `@@\|\|x^` | allow x and its subdomains (for this list's networks) |
| `#…`, `!…`, empty | comment |
| anything else: regexes, `$` modifiers, cosmetic rules, `localhost`, single labels | ignored, counted |

Exact versus subdomains follows AdGuard Home and Pi-hole. The address in a hosts line is
**never used**: a list can block a name, never redirect it. Names are lower-cased, a trailing
dot is dropped, IDNs must already be in punycode (lists ship them so).

The parser takes the body in chunks of any size and carries a partial line over (a line longer
than 1 KiB is skipped as ignored), so a list is never held whole in memory. Fuzz target
`blocklist`: arbitrary chunks and chunk boundaries, compared with parsing the whole input at once.

### 3.2 Set

Typical sizes: OISD big and Hagezi Pro hold 200–300k entries, StevenBlack about 100k; several
lists together about 1M.

- Entry = keyed 64-bit hash of the name (SipHash-2-4, key random at boot, or the saved set's,
  §8) with one bit for "subdomains too". Kept as a sorted `Vec<u64>` plus a parallel `Vec<u16>`
  mask of the lists that contain it: **10 bytes per entry**, 1M entries = 10 MB. Strings would
  need about 30 bytes per entry.
- A false match needs a 64-bit collision; the secret key keeps anyone from aiming for one. A
  saved set keeps its key (its entries are hashed with it): it is on the router's disk only.
- Lookup: hash the name, then each parent suffix down to two labels (usually 2–4 hashes), binary
  search each: below 1 µs. Exact entries match only the full name.
- `allow` / `@@` entries live in a second, small set checked first.
- Result: `Blocked { list, suffix }` or `Allowed` or `None`; `suffix` is the part of the query
  name that matched, so the status can show the rule without storing strings.

Limits: 2M entries in all, 32 MiB per download. A list over a limit fails (old set kept).

### 3.3 Building a new set

Each fetch parses into a fresh list for that source. When every list has an outcome (loaded,
not modified, failed), the lists that have data are merged into the new set and it replaces
the old one in one assignment. A failed list keeps its previous entries (each source's `List`
is kept, shared with the build by `Arc`).

**No step may be long** (as built in step 3). The executor is cooperative: a poll runs to its
end, and priority only decides who runs next, so a lower class would not help; with one core
`svc` shares it with the datapath, where a 100 ms poll is a 100 ms latency spike. Sorting 1M
keys at once takes 12–16 ms on an M4 Max, about 60–150 ms on the apu4. So:

- `ListBuilder` sorts every `RUN` = 8192 entries as they arrive (about 1 ms on the apu4, while
  the next TLS record is on its way); a list is a series of sorted runs.
- `SetBuilder` merges every run of every source through a heap, `step(n)` entries at a time,
  duplicates OR-ing their source bits.
- The kernel bounds each step by **time**, not count: `net::blocklist` stops reading, parsing
  and merging after 500 µs and yields; the longest step is in `/api/status`
  (`dns.block.longest_step_us`, split into `longest_fetch_us` and `longest_build_us`), so the
  bound is measured, not assumed. One exception: the TLS handshake's certificate check and key
  exchange are one rustls call that cannot be split (QEMU / HVF, release, OISD big
  2026-12-05: 4.8 ms; the same cost as a DoT reconnect; the apu4's 1 GHz cores: 21 ms, measured
  on a fetch answered 304 without a body, 2026-12-12). The QEMU dev build is far slower
  (24 ms handshake, 2.7 ms per 4 KiB record) and `log=console` adds ~1.3 ms per log line:
  measure in release. A set of at most 4096
  entries (boot, config edits) is built at once.

## 4. In the resolver

`Resolver::query` (`resolver.rs`) gets a step between the special-use names and the cache:

1. local zone, 2. special-use names, **2b. block**, 3. cache, 4. stale, 5. upstream.

- Local names and `[[dns.host]]` overrides come first: a list never breaks the LAN.
- Queries with `View::ROUTER` (SNTP names, list hosts, anything the router asks itself)
  are **exempt**, so a list cannot cut off the router's own updates.
- A blocked name never reaches the cache or the upstreams.
- Reply as §1: `null` gives A / AAAA with the unspecified address, every other type (HTTPS /
  SVCB 65 included, so browsers get no address hints) NODATA with an SOA; `nxdomain` gives
  NXDOMAIN with an SOA. TTL 10 s for both, SOA minimum 10 s.
- Firefox's DoH canary `use-application-dns.net` needs nothing here: the special-use names
  (`crates/proto-dns` `special`) answer it NXDOMAIN for every network already.
- Counters: blocked per list and per view, `block.allowed` (an allow entry won). The resolver's
  `Stats` gets them, mgmt and CLI show them.

`Resolver::set_blocklist(Set, masks)` replaces the set; list views come from §2.

**CNAME targets** (CNAME cloaking: a tracker under a name of the site itself). An upstream answer
whose CNAMEs lead to a blocked name gets the same reply as a blocked name. HaGeZi's lists rely on
it: they leave out names that only point to a listed one.

- Checked for each client when it is answered (new, cached, stale and truncated answers,
  errors that carry an answer), not before caching: the cache is shared by networks with different lists. The cache keeps the
  answer's CNAME targets, so a hit does not parse it again, and a changed list applies at once.
- An `allow` entry for the name asked wins, and so does one for the target. `View::ROUTER` and
  local names are exempt, as above.
- At most 16 CNAMEs per answer are looked at (`wire::MAX_CNAMES`): an answer full of them must
  not cost much time.
- Counted in `blocked` and in `blocked_cname`; the EDE text says "an alias of a blocked name".
- Not caught: a tracker's name that has an address of its own (no CNAME); only a list with that
  name helps.

## 5. Fetching (kernel `net/blocklist.rs`, in `svc`)

The download itself is `net/https.rs` since 2026-12-27, shared with the UniFi firmware list
(docs/unifi-devices.md §34).

One fetch at a time, list after list, at boot once the WAN has an address, and every
`refresh_hours` (± 10 % random, so many routers don't hit a list host at once), plus on demand.

1. **Name**: resolved through the router's own resolver as `ntp.rs` does (`SELF_CLIENT`,
   `View::ROUTER`); A first, AAAA when the WAN has IPv6. An address that does not connect (10 s
   while there are others) or answer is followed by the next one, at most six, within the
   download's 120 s (2026-12-29; before, only the first A record was ever tried).
2. **TCP**: from the WAN, a random local port in 61000–64999 registered in
   `net::shared::TCP_CLIENT_PORTS` for the connection's life (CLAUDE.md port rules, as DoT).
3. **TLS**: `proto_dot::Stream` (step 2: a module of `crates/proto-dot`, so the provider,
   `verify` with Mozilla's roots, the clock rules before the time is set and DoT's tests are
   shared; a crate of its own would only move them): TCP bytes and plain bytes in and out,
   `peer_closed` when the server sent close_notify. DoT's `Conn` is DNS framing on it. The
   extra trust anchors are `dns.tls_ca` (a self-hosted list behind a private CA).
4. **HTTP/1.1 client** in `crates/proto-http` (`client.rs`, sans-IO):
   - `GET` with `Host`, `User-Agent: leatos`, `Accept-Encoding: identity`, `Connection: close`;
   - body by `Content-Length`, **chunked**, or until close;
   - redirects 301 / 302 / 303 / 307 / 308, at most 3, HTTPS only;
   - `If-None-Match` / `If-Modified-Since` from the last success, so a refresh is mostly 304;
   - head at most 16 KiB, at most 8 1xx heads before it (2026-12-29: without a limit a server
     could overflow the kernel's stack), bytes that are not UTF-8 in a header's value replaced;
     any other status is a failure with its code, and so is a `Content-Encoding`.

   Fuzz target `http_client` (responses in random chunks).
5. **Timeouts**: 30 s to connect and handshake, 120 s per download. Failure: retry after 5,
   then 15, then 60 minutes, then at the next refresh; the old entries stay.
6. **Not a list** (2026-12-29): an answer without a single name does not replace a list that had
   some (a web page or an empty file sent as 200): a failure, "no names in the answer". A list
   that only shrinks is taken. A list emptied on purpose: remove its entry.
7. **Changes count at once** (2026-12-29): `allow` / `deny`, networks and removed lists are built
   into the set while other lists still download; a shorter `refresh_hours` brings the next fetch
   of loaded lists forward; another `dns.tls_ca` makes failed lists due. A WAN change starts the
   running download again, without counting a failure.

As built (step 3): the lookups come from `127.0.0.1:2` (SNTP's are `:1`), A then AAAA if the
WAN has a global IPv6 source; TCP windows of 64 KiB; the first round after the WAN comes up
fetches every list, then one build. `POST /api/dns/block/update` fetches every list now (the CLI
follows in step 4).

Before the clock is set, the TLS check follows DoT's rules (proto-dot `verify`): the RTC and
the build date hold the time on a reboot, so lists usually load within seconds of the WAN. A list
taken while no clock could check the certificate's dates (no usable RTC) is fetched again once
SNTP has the time, in full (its validators are dropped, also from the saved set; 2026-12-29).

## 6. Status, interface, CLI

As built (step 4):

- `/api/status` `dns.block` (no separate `/api/dns/block`: the page polls status anyway):
  entries, bytes, queries blocked / let through, per network, the last build and the longest
  step; `sources[0]` = `[dns.block]`, then per list its URL, state (waiting, fetching, loaded,
  not modified, failed + error), names, allowed, ignored lines, lines, bytes, downloads, 304s,
  failures, last success, next fetch, hits.
- `POST /api/dns/block/update`; `GET /api/dns/block/test?name=…&network=…` →
  `{verdict: blocked | allowed | pass, source, rule, subdomains, cname}` (the set only: local
  names and special-use names, which come first in the resolver, are not looked at). `cname`: the
  CNAME target that is blocked, if not the name itself; known only while the cache holds an
  answer for the name.
- DNS page, card "Blocked names": the totals, a table of the lists, "Update lists now", a name
  and network to test. Lists and `deny` / `allow` are edited in the config.
- CLI: `dns block [status]`, `dns block update`, `dns block test <name> [network]` (prints
  "x.ads.example.com: blocked for lan by dns.block (entry ads.example.com and its
  subdomains)", "… allowed for lan (an allow entry beats the block)" or "… not blocked for
  lan"); the network defaults to the first.
- Boot log: one line per list when loaded, not modified or failed, one per build.
- Persistence: on the data partition when there is one (§8).

## 7. Tests

Host: `cargo test` for the parser (every format of §3.1, chunk boundaries, limits), the set
(exact versus subdomains, allow before block, masks per view), the resolver step (reply per
type, `View::ROUTER` exempt), the HTTP client (chunked, redirects, 304, limits).
Fuzz: `blocklist`, `http_client`; `dns` gains a set.

Lab, `LAB_BLOCK=1` (new; line in the header of `scripts/lab-test.sh`): the ISP VM serves
`/blocklist.txt` and `/blocklist-adblock.txt` over HTTPS (stunnel on 203.0.113.1:443 before
busybox httpd, the lab CA in `dns.tls_ca`, as `LAB_DOT`). The client checks:

1. a listed name gives `0.0.0.0` / `::`, and HTTPS type 65 gives NODATA;
2. a subdomain of a `||x^` entry is blocked; a subdomain of a hosts entry is **not**;
3. an `allow` name resolves; a `deny` name is blocked without any list;
4. a network without the list (second LAN) resolves the name;
5. the router's own NTP name resolves although a list contains it (`View::ROUTER`);
6. after the list on the server changes and `dns block update`, the new name is blocked and the
   removed one resolves; a second update gets 304.

Negative controls:

- the list served without the name: it resolves (the check depends on the list);
- server stopped, or a certificate from another CA: the status says failed and the previously
  loaded names stay blocked;
- an `http://` URL: the config is refused.

`scripts/blocklist-test.sh`: a list server that misbehaves (docs/lab-tests.md): 1xx flood, dead
address, web page and compressed body as 200, WAN change, late settings, expired certificate.

Also: `LAB_BLOCK=1` with x86_64, `QEMU_SMP=4`, TCG; `LAB_WG=1` with a list checks a peer is
blocked; `LAB_DOT=1` must keep passing (the TLS split).

## 8. Memory and persistence

At 10 bytes per entry, 1M entries take 10 MB of heap, plus the list being parsed and the
build's merge buffer, about 30 MB at the peak: fine on the apu4 (4 GB) and in Proxmox guests,
logged at boot.

The store (p2) is for the config, leases and kernels, not for the set. It is saved instead on
the **data partition** (docs/data-partition.md, M22): one blob record with the hashes, list
masks, hash key and per list its URL, ETag and Last-Modified. Loaded at boot before the WAN is
up, it makes blocking work from the first query, and the first fetch after boot a conditional
GET (mostly 304). Without a data partition (older disks, until `storage data create`), the lists
are fetched after each boot and fail-open covers the gap.

As built (M22 step 5): `proto_dns::block_saved` is the payload (the key, per list its URL,
ETag, Last-Modified, fetch time, body size and entries as sorted runs; no merged set: the set
is built again from the lists at boot, in bounded steps), written in memory in the same steps
(`Encoder`, 2026-12-29). Saved by `svc` once a round of
downloads that changed a list is over (304s save nothing); loaded right after the data
partition is found, before the main loop. The status says which (`dns.block.stored`, the
card's "Saved set" row, CLI `dns block`); a list from it shows "saved copy" until it is
fetched. `leatstore data blocklist` shows a saved set, `data blocklist-put` writes one.

## 9. Steps

| Step | What | Done when |
|---|---|---|
| 1 ✅ | Config `[dns.block]` + validation; `block.rs` parser + set; resolver step with `allow` / `deny` only; `/api/status` `dns.block` | host tests, fuzz `blocklist`; `LAB_BLOCK=1` (control `=0`) |
| 2 ✅ | `proto_dot::Stream` split out of DoT's `Conn`; HTTP client in proto-http (`client`) | `LAB_DOT` green; host tests, fuzz `http_client` |
| 3 ✅ | `[[dns.blocklist]]` + `refresh_hours` in the config; `net/blocklist.rs`: resolve, TCP, TLS, HTTP, parse, build in steps, swap, retries; `POST /api/dns/block/update` | `LAB_BLOCK=1` and its controls `LAB_BLOCK_LISTS=0`, `LAB_BLOCK_CA=0` (§7) |
| 4 ✅ | Status: mgmt page + API (`/api/dns/block/test`), CLI `dns block`, boot log | cli-test sees `dns block test` (control `CLI_TEST_SKIP_SAVE=1`); `LAB_BLOCK` checks the test API |
| 5 ✅ | apu4: OISD big on the home config, `refresh_hours = 1` for 24 h (about 24 rebuilds), then back to 24; hourly heap, longest step, build time, blocked counts; DNS latency before and after | heap flat after the first builds, longest step near 500 µs, no breakage the list does not explain |

Later: gzip (`miniz_oxide` is no_std), lists for single clients (by MAC),
regex rules, lists over LAN or plain HTTP. Saving the set: M22 step 5.
