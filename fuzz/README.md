# Fuzz targets (M9)

libFuzzer targets for the sans-IO crates, through `cargo-fuzz`. This directory
is a Cargo workspace of its own: the main workspace stays on stable and never
builds libFuzzer.

Setup (once): `rustup toolchain install nightly --profile minimal` and
`cargo install cargo-fuzz`.

```sh
cd fuzz
cargo +nightly fuzz list
cargo +nightly fuzz run fwd -- -max_total_time=600 -max_len=4096
cargo +nightly fuzz run fwd -j 8 -- -max_total_time=3600   # 8 jobs
cargo +nightly fuzz run fwd artifacts/fwd/crash-...        # reproduce
cargo +nightly fuzz fmt fwd artifacts/fwd/crash-...        # show the input
```

Corpora (`corpus/`) and crashes (`artifacts/`) are gitignored; `seeds/`
holds committed starting inputs (`seeds/config`: the examples of
docs/config-v2.md; `seeds/json_patch`: two status-like documents), passed as a second corpus
directory:
`cargo +nightly fuzz run config corpus/config seeds/config -- -max_len=16384`. A crash that
reveals a bug gets a host regression test in its crate before the fix.

| Target | Code | Exposure | Beyond "no panic" it checks |
|---|---|---|---|
| `fwd` | `crates/fwd` forwarder, conntrack, NAT, firewall, fragments, split; `nd` (ARP / ND answers); `udp` (the router's own datagrams), `echo`, `mcast` | every packet, WAN and LAN | forwarded frames inside the buffer; valid checksums in → valid out (NAT); ARP / NA replies only to requests for our addresses, never to our own MAC, well formed; `udp::parse4` payload inside the frame, `build4` of it parses back; an echo reply goes back to the sender with the request's data |
| `pppoe` | `crates/proto-pppoe` client + `wire` | WAN (the ISP's AC, anyone on the segment) | client frames are PPPoE from its MAC; TX queue bounded |
| `dns` | `crates/proto-dns` resolver, cache, zone, blocked names, `wire` | upstream answers (internet), LAN queries | replies only to clients that asked; queries only to upstreams |
| `dhcp6` | `crates/proto-dhcp` `v6::pd` client (DHCPv6-PD), `v6::ra::parse_frame` | WAN (the ISP's server and routers) | a held delegation is a /1–/64 with preferred ≤ valid; nothing held after `Lost`; deadline never past; RA parse bounded |
| `sntp` | `crates/proto-sntp` | WAN replies | requests only to configured servers |
| `http` | `crates/proto-http` parser | LAN, before authentication | body ≤ limits and Content-Length; whole and split feeds agree |
| `json_patch` | `proto_http::json_patch` (the event stream) | the router's own status | a patch applied to its base means the new document; a document's patch against itself is `{}` |
| `dhcp` | `crates/proto-dhcp` server, packet, persist | LAN | no shared addresses; pool bounds; persist round trip; emit/parse |
| `dhcp_client` | `crates/proto-dhcp` `v4::client` (the WAN's client, `net::wan4`) | WAN (the ISP's server, anyone on the segment) | requests from our MAC, from 0.0.0.0 to broadcast unless renewing; a held lease is a host address with a contiguous mask; `Lost` only after `Bound`; deadline never past |
| `mdns` | `crates/proto-mdns` wire + reflector + discovery proxy | LAN multicast, DNS queries | rebuild = parse; reflects only along rules, never back; proxy answers parse, fit, only for its views |
| `qdisc` | `crates/qdisc` CAKE / FQ-CoDel / CoDel + shaper, ACK filter on and off | every forwarded packet | backlog limits; packet conservation; no duplicates; drains |
| `ack_filter` | `crates/qdisc` ACK filter decision on arbitrary bytes | pure TCP ACKs from the LAN | no panic; never supersedes itself; never mutual |
| `boot_image` | `crates/boot-image` ELF / Multiboot2, the framebuffer tag | uploaded kernels (authenticated) | plan inside the allowed range; flatten fits; a parsed framebuffer tag rebuilt by `build_info` parses back the same |
| `install_image` | `crates/install-image` header, extents, write plan | the installer's boot module (hash-checked) | plan ascending, covers the image once + the GPT tail; `build` round-trips |
| `cli` | `crates/cli` line editor + command parser | the serial console | lines ≤ `MAX_LINE`; whole and split feeds give the same lines |
| `config` | `crates/config` TOML / JSON parse, validation, `with_assignment`, `without`, diffs, secrets | the store at boot, `POST /api/config`, CLI `config set` | a config that parses re-parses from its own TOML and JSON to itself |
| `backup` | `crates/backup`: any text, or any text inside a valid file (seeds in `fuzz/seeds/backup`) | `POST /api/restore` (authenticated), `leatstore restore` | leases within the store's bounds; a parsed backup writes itself back to the same one; its leases round-trip through the store's record |
| `store` | `crates/config-store` MBR, store header, A/B record slots, write plans | the SD card / disk at boot | header round trip, areas inside the partition; a planned write gives a valid slot that becomes current, the other slot untouched |
| `data` | `config_store::data`: data partition header copies, `find_data`, ring areas | p3 at boot | header round trip; a ring written with torn writes and boots matches a model (head found where the writer was, contiguous `seq`s, payloads, nothing lost from the newest blocks); garbage rings take an append |
| `dns_tcp` | `proto_dns::tcp` DNS-over-TCP framing | LAN clients on port 53 | queries 12..=`MAX_QUERY` and equal to a reference parse; outstanding and output bounds; output = framed answers in order |
| `auth` | `crates/auth` hash strings, sessions, login throttle (PBKDF2 only with ≤ 64 iterations) | stored hashes, any client's tokens and logins | only issued tokens accepted; session and source caps; backoff ≤ `MAX_BLOCK_MS`; hash budget rate |
| `dtb` | `crates/devtree`: any blob as the device tree (seeds: `qemu-system-aarch64 -M virt,dumpdtb=F`, also `gic-version=2`; `scripts/lab/fetch-pi-dtb.sh`) | the firmware's hand-over at boot (aarch64) | every walk ends within what the blob has room for; a parent is one level up |
| `rtc` | `crates/pcf85063`: any 11 registers as read from the RTC | the I2C bus at boot and per read (the CM4 IO board) | no panic; a decoded time is valid and encodes back to the same registers' time |
| `fan` | `crates/emc2301`: any tachometer registers and temperatures, round after round | the I2C bus, once a second (the CM4 IO board) | no panic; never slower than the curve asks; full speed without a temperature or a turning fan |
| `rtl8168` | `crates/rtl8168`: any register and descriptor values | a Realtek NIC, or a bus fault | no panic; a frame only from a descriptor the chip returned, and inside the buffer with its FCS; a unicast MAC |
| `ps2_kbd` | `crates/ps2-kbd`: any controller bytes | the screen's keyboard (a VM's emulated PS/2) | at most 4 ASCII bytes per scan code; no modifier stuck after all keys are released |
| `text_screen` | `crates/text-screen`: console output (any bytes, any split into writes), resizes, glyph drawing | none from outside: what the kernel prints, incl. CLI echo of typed bytes | the cursor stays on the screen; copying only the dirty ranges keeps video memory equal to the screen; glyph pixels inside the cell |
| `tcp` | `crates/proto-tcp`: segments (checksum good or bad, sequence and ACK numbers absolute or relative to what the stack sent) to a listening and a connecting socket, user calls, time steps | LAN clients on :80 / :53, the WAN for the DoT client's connections | buffers within their sizes; every segment sent parses back with a valid checksum and fits the MSS; a deadline of "now" is followed by a segment (no livelock) |
| `dot` | `crates/proto-dot` crypto provider (key exchange, signatures, AEAD), `verify::validity`, a client on an arbitrary server stream | DoT servers / the path before the certificate check | no all-zero shared secret accepted |
| `qga` | `crates/proto-qga`: any bytes from the host, any split into reads | the Proxmox host's guest agent channel (ISA serial) | every response line is a JSON object with `return` or `error`; output bounded per request; only a request naming `guest-shutdown` shuts down; a disabled command is never answered with `return` |
| `unifi_proto` | `crates/unifi-proto`: raw packets, valid packets around any JSON, announcements, configuration text | the LAN: port 8080 and UDP 10001; the factory key is public | no panic; lists and texts within their bounds; a sealed packet opens to the same bytes and not after a changed byte (GCM); configuration text reads back the same |
| `unifi_control` | `crates/unifi-control`: reports, clicks, restarts and lost answers in any order; the client history, saved and read over restarts, and any bytes as a saved one | the LAN: port 8080 | only a device's own key opens a configuration; the factory key gets a key only while adopting; a key is saved before it is sent; a real device is never locked out |
| `ata` | `crates/ata` → `crates/disk-health`: any IDENTIFY, SMART data / thresholds, self-test log, Device Statistics pages, Phy counters (short sectors too), any status | a SATA disk's firmware (`GET /api/disk/raw` shows what one sends) | temperatures −40..=125 °C; percentage used ≤ 255; a failed status or a disk that says it fails gives Failing; a reading has no rises against itself |
| `nvme` | `crates/nvme` → `crates/disk-health`: any Identify Controller / Namespace, SMART and self-test log (short pages too), active namespace list, completion entries through a ring, PRPs for any buffer | an NVMe controller's firmware (M20) | temperatures −40..=125 °C; the disk fails exactly when its critical warning is set, and then the verdict is Failing; block sizes 0 or a power of two ≥ 512; a ring advances only on its phase; PRPs cover the buffer exactly, page by page (found the last-page overflow, 2026-12-04) |
| `blocklist` | `crates/proto-dns` `block`: any list text in chunks cut anywhere, any names checked | blocklists from list servers (M21) | chunks give the same list as the whole text; a match is a suffix of the name at a label boundary; never outside a source's views or for the router; a name taken is found again (case, trailing dot) |
| `traffic` | `crates/traffic` `saved`: any bytes as a saved history | the data partition | no panic; what reads can be used and saved, and reads back the same |
| `http_client` | `crates/proto-http` `client`: any response in pieces cut anywhere, then a clean or cut close; any URL and redirect `Location` | list servers (M21), redirects | pieces give the same head, body, end and error as the whole; the body never passes the limit; a parsed URL prints as itself; redirects stay HTTPS; validators never add header lines |
| `wg` | `crates/proto-wg`: two nodes' real messages (initiations, responses, cookie replies, transport) delivered in any order, replayed, damaged or raw; the checker under load; time steps and timers | the WAN: anyone can send to the listen port | a message changed in an authenticated part is never accepted; no transport counter accepted twice; decrypted data is what was sent, zero-padded; ≤ 3 sessions per keyring |

A new target gets a row here and one in the fuzz table of
[tests-by-change.md](../.claude/skills/verify-change/tests-by-change.md) (`scripts/doc-check.sh`
fails without the latter).

The stateful targets generate operations rather than bytes: packets built from
fields over the addresses and ports the configuration knows (with correct
checksums, so they reach the logic behind the parsers), replies to what the
code under test just sent (NAT reverse path, the PPPoE AC's answers, upstream
DNS answers to the resolver's own query, SNTP replies with the right cookie),
and damaged or raw variants of all of them. Shared builders are in `src/lib.rs`.
