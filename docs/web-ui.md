# Web interface from sources: `web/`, built into one page

Status: all steps (1–7) done (2026-12-12), on the apu4 since then, roadmap M26. The page:
`kernel/src/net/mgmt.html`, served by `kernel/src/net/mgmt.rs` (`GET /`), built from `web/`
since step 1.

The aim: the web interface written as source files (modules, shared components, types, tests)
in a project of its own in this repo, `web/`, and built into the one page the kernel serves
today, so that it can grow without one file growing with it.

## 1. Where it stands

**Done.** M26 (the sources in `web/`, steps 1–6) since 2026-12-12; the redesign (every page in
Preact, lists as rows that open with a chevron, tiles for status, phone widths) since 2026-12-13,
commits 8a33457 … 0a543d3, tested in QEMU (`lab-test.sh`) and in a browser, on the apu4 since
2026-12-13. Left, optional: a density switch (compact rows). What follows is the state before M26.

`mgmt.html` is one file of 3434 lines, 221 KB (65 KB gzipped): 190 lines of CSS, 2745 of
JavaScript, 13 pages. 109 commits changed it. The script is global functions that build the
DOM by hand (`el()`); 30 places set `innerHTML` (escaped with `esc()`). Lists edited in
tables each read their own rows back (`readZones`, `readWgPeers`, …); the pending changes are a
diff of the config read back against the stored one (`changes()`, `updatePending()`), marked on
the fields by their `data-path`. The first shared component, the drop-down of check boxes
(`multiSelect`, 2026-12-12), replaced six hand-made checkbox groups.

What makes changes hard: one file to search, no module boundaries, no types for `/api/status`
or the config (a renamed field fails in the browser, not at build time), no tests of the page's
logic (dns-views.md step 5 was once checked by hand with Node).

## 2. What must hold

1. **One page, one inline script.** `mgmt.rs` serves `include_str!("mgmt.html")`; the CSP is
   built at run time from the page's inline scripts (`proto_http::csp::page_csp`: one hash per
   `<script>`, `default-src 'none'`), `/api/status` `page` is the page's FNV-1a (an open tab
   reloads when it changes), and the lab checks the page's SHA-256 and the script's hash against
   the file (`scripts/lab-test.sh` `PAGE_SHA`, `CSP_SHA`). The build's output is that one file,
   at that path: none of these change.
2. **The kernel builds without Node.** `cargo kbuild` stays offline and reproducible: the built
   page is committed, and a check fails when it is not what the sources build (as
   `scripts/doc-check.sh` does for the docs).
3. **No eval, nothing fetched.** The CSP has no `'unsafe-eval'` and no other origin: no
   framework that compiles templates in the browser (Vue's runtime compiler, Alpine), no CDN,
   no web fonts.
4. **Small.** The page is part of every kernel image and every upgrade upload: a framework
   costs at most a few KB gzipped.
5. **Few, pinned dependencies.** npm packages pinned by `package-lock.json` (integrity hashes),
   as few as the build needs; updated deliberately, like the lab's SHA-pinned downloads.

## 3. Layout

`web/` is a project of its own outside the Cargo workspace, like `fuzz/` and `efi/`. As built
(steps 1–4):

```
web/
  package.json, package-lock.json   preact, @preact/signals (in the page); esbuild, typescript,
                                    linkedom (dev only); all pinned exactly
  tsconfig.json                     type check only (`npm run check`); esbuild builds
  build.mjs                         bundle → ../kernel/src/net/mgmt.html
  src/index.html                    the shell: header, nav, the pages' markup
  src/style.css                     inlined as it is
  src/main.ts                       start: /api/info, then the login screen or the page
  src/api.ts                        login screen, session, api() (fetch with the session)
  src/nav.ts                        hash routing, the menu
  src/status.ts                     /api/status every 2 s (refresh), handed to the pages
  src/config.ts                     the working copy: forms ↔ /api/config.json, flatten / diff
                                    (pending changes), review, save, export / import
  src/types/status.ts, config.ts    /api/status and config.toml (schema v2) as types
  src/lib/                          util ($, el, formats), x25519, qr
  src/components/                   multiselect, edittable (List, EditTable, the fields),
                                    statusline (Kv, StatusLine), dialogs
  src/pages/                        one module per page: overview, clients, wan, lan,
                                    networks (also Interfaces), routes, dns, firewall, mdns,
                                    wireguard, disk, system, logs (.tsx: in Preact)
  test/                             *.test.ts (node --test), dom.mjs (linkedom + the page's
                                    markup), run.mjs (bundles the tests, runs them),
                                    router.ts (a fake router and clock), config-full.json (a
                                    config as the router writes it)
```

`build.mjs` bundles `main.ts` with esbuild (one IIFE, not minified, types only stripped),
inlines it and the CSS into `index.html`, and writes the page. `npm run check` = `tsc` + the
tests. `scripts/web-check.sh` builds into a temporary file and compares it with the committed
page (fails on a difference: "run `cd web && npm run build`"), then runs the type check and the
tests; CI's host job runs it, the "what to run" table names it for `web/` changes.

Rules the bundle needs:

- **Imports are read-only.** A module that changes another's variable calls the owner's setter
  (`setAuthAvailable`, `setPrevIfs`, `setSavedReboot`); esbuild fails the build otherwise.
- **Top-level code only declares and wires handlers;** what runs at start is in `main.ts`.
  esbuild evaluates modules in dependency order, not in the order `main.ts` lists them, and a
  top-level `const` becomes `var` in the bundle: a value another module reads while loading
  could be `undefined` without an error.
- **Types are type-only:** no `enum`, `namespace` or parameter properties (code TypeScript
  emits; `erasableSyntaxOnly` refuses them); `verbatimModuleSyntax` keeps type imports as
  `import type`.

Preact (step 4): a card in Preact renders into an element of the shell (its `<table>`, a
`<div>`), the rest of the page stays markup and `el()`. Its rules:

- **Lists hold the working copy.** A `List<T>` keeps a list's rows in a signal: `renderX(list)`
  sets them, `readX()` reads the config back from them, not from the DOM. Each edit redraws
  the table at once (`List.draw`, synchronous), so the DOM matches the rows before the
  document's input / change listener updates the pending changes and marks fields by their
  `data-path`; Remove and the arrows report through `setEdited`. Fields keep `data-key` (the
  generic form reader skips them) and `data-path` (the marks, the router's validation
  messages).
- **Signals for what other cards show.** A card that reads another list (the rules' zone menus
  read the zones) or a live counter (`status`, set by each poll: a rule's hits, a peer's
  handshake, a list's state) redraws by itself. Status cards that show only `/api/status` are
  drawn by `status.ts` each poll, as before. `@preact/signals` skips a component whose props
  and signals did not change, so `island()` passes a draw counter to make a draw render.
- **Values are elements, not HTML.** `Kv` and `StatusLine` take text and JSX; no `innerHTML`
  in the Preact cards.

Pages moved whole from `el()` / `innerHTML` to Preact with the redesign (2026-12-13): routes,
Networks (a `List` of networks, each with its DHCP settings and reservations; Clients' Reserve
calls `addNetStatic`), the network cards, mDNS reflect and browse rules, disk, Clients, the
status tables (`pages/statuscards.tsx`), Overview's tables and latency card, the review dialog.
Tests: `routes`, `mdns`, `networks`. No HTML strings are left but the
charts' SVG (numbers only), the WireGuard QR code (`qrSvg`) and the login hint (constant text);
`esc()` and `rows()` are gone.
Networks page (2026-12-13): the LAN & DHCP page is gone; every network, the first ("main":
the boot argument `lan=` applies to it, no Remove) included, is a summary row (port, VLAN,
address, zone, DHCP clients, IPv6; a dot for unsaved changes or a refused setting). The row
picked opens its editor below the list (General, Addresses, DHCP server, Reservations); every
network's editor is drawn, the others hidden, so the change marks and the router's messages
find their fields, and a refused setting shows its network. `#/lan` leads to Networks; the
local domain (`dns.domain`) is on the DNS page.
Firewall rules, port forwards, redirects and WireGuard peers: rows that open (`OpenTable` in
`components/edittable.tsx`). Each entry is a summary row (switch, name, a rule's match as a short
sentence leaving out "any", the action as a pill, hits, the arrows); a click opens its form in a
row right under it (Remove, Close). The fields stay in the list's rows, so a closed form loses
nothing; dots mark unsaved changes and refused settings, and a refused entry opens by itself.
Drop-downs: every single-choice `<select>` opens our own list (`components/selectmenu.ts`,
the MultiSelect panel's look: check mark on the current choice, arrow keys, type-ahead, Escape)
instead of the system's menu; the `<select>` keeps the value and gets `input` and `change`, so
the form reader, the Preact lists and the change marks are as before. Touch screens keep their
own picker.
DNS page: the status in one wide card (answer tiles, the cache bar, a row per upstream server;
cipher and last error on hover) and `dns.upstreams` edited as a list (address, port, certificate
name, order, a provider menu); an entry not edited keeps its saved text (test
`dnsupstreams.test.ts`).
WAN, System, Logs, Interfaces, Shaping (2026-12-13): status cards open with number tiles
(`Tiles` in `pages/statuscards.tsx`; addresses wrap only after a colon or dot), details as rows
under them. WAN: the connection type as buttons that set the hidden `wan.mode` `<select>` (its
change mark outlines them; test `wan.test.ts`), the type's fields and the VLAN in one card.
System: Reboot on the title's row (`.pageact`), Time and Management side by side, export and
import as buttons. Logs: a search box as on Clients, "N of M lines" while filtering. Shaping:
the status first, upload and download as tiles (shaped rate, rate now, queued).
Rows that open for the other lists too (2026-12-13): zones (policy as a pill and buttons, the
networks in the zone), static routes, mDNS reflect and browse rules (service types named by
device where a preset's types are all there), DNS blocklists and local names (paths by index).
Each card's Add button sits in its header (`.cardhead`); a refused setting opens its entry
(`openRouteIssues`, `openDnsIssues`, `openMdnsIssues`). Upstream DNS servers stay a list edited
in place. Test helpers for the lists: `test/rows.ts`.
Last batch (2026-12-13): Interfaces' network cards as a summary row per port (NIC, pin,
moderation in effect) whose editor opens under it; every port's editor is drawn, closed ones
hidden, as the form reader finds their fields by `data-path` (test `nicports.test.ts`). System's
disk cards open with tiles (health, temperature, wear, hours on; disk size, data partition).
Phones (checked at 400 px): summary rows and the Clients and DNS tables wrap only between words,
so a wide table scrolls in its card instead of breaking names letter by letter; the top bar
hides the build. Drop red, reject amber (how hard they refuse), accept green.
Rows that open show it (chosen 2026-12-13 from a mockup of four ways): a chevron at the row's
end, down while closed, up while open (`Chevron` in `components/edittable.tsx`). It is a real
button with `aria-expanded`, so Tab and screen readers reach every row (the row's own click is
for the mouse and ignores clicks on controls); each list's hint says once "Click a … to edit it".
A list's headings start 12 px in, where its rows' text does; counters under a list get a small
heading and line up with it (`table.ctab`), or are tiles when they are one row (browse rules).
Dropped packets by reason: tiles (forwarded, dropped with its share, dropped on purpose by
shaping), the reasons that happened as rows with their meaning and a bar for the share, the ones
still at zero on one line, then Shaping and IP fragments (tiles) as sections of their own.
- A multi-select's open / closed state, search and place stay on the DOM: they change on clicks
  and scrolling and must not reset when its list redraws.
Disk health and disk usage have a page of their own, *Disk*, since 2026-12-26 (`pages/disk.tsx`).

Types: `src/types/status.ts` is written by hand from `kernel/src/net/mgmt.rs` `status_json` (and
the parts other modules write) and a live answer; `src/types/config.ts` from
`crates/config/src/lib.rs`. A field the router renames must be renamed there: the check then
names every use. Nothing checks the types against the router's real output yet (a lab check
could compare a live `/api/status` with them). The check is not strict: `strict: false`, so
`null` is not tracked and an unannotated parameter is `any`; `$()` returns `any` (typed element
lookups later). The functions that take status or config parts are annotated, so what they read
is checked.

The look (2026-12-13, mockup on a private design canvas): `src/style.css` starts with its tokens,
light in `:root`, dark from `prefers-color-scheme` or `html[data-theme=dark]`: colours (`--bg`,
`--card`, `--raised`, `--line`, `--fg`, `--muted`, `--accent` with `--onaccent` and
`--accentbg`, `--ok`/`--bad`/`--warn` with their `*bg`), radii `--r` (cards) and `--rs`
(controls), spacing `--gap` and `--pad`, shadows `--shadow` and `--pop`. New rules use these, not
literal values. A `button` is the main action (accent), `button.plain` any other. The top bar's
button picks light or dark (`lib/theme.ts`, kept in localStorage as `theme`; removed again when
it matches the system). Menu icons are inline SVG (`svg.i`, stroke `currentColor`): the CSP
allows no `data:` images and no fonts.

Overview: the download, upload and connections tiles draw the last minute as a trend line
(throughput from `rate_history_kbit`; connections kept by the page from when it opened, the router
has no history of them). "Latency under load" takes two snapshots of the download queue (WAN
ingress, else lan0's egress) and the upload queue (wan0's egress) up to 30 s apart: the `delay`
sums' differences give the average wait of pings and of all packets, and drops and ECN marks
over the same window. It shows only measured values, no grade.

Switches: a `label.check` holding a checkbox with a `data-path` (a setting that is on or off) is
drawn as a switch by CSS alone; it stays the same checkbox for the forms. Picks in lists and
tables, and one-off choices (Follow, a trial upload), keep the check box. Clients: a search box,
network buttons (All and each network with a lease, `filterLeases`, test `clients.test.ts`;
shown with two networks or more), pills for network and state.

## 4. Framework

| Option | Gzipped | CSP | Step by step | Notes |
|---|---|---|---|---|
| None: modules + esbuild | 0 | yes | yes | the code as it is, split |
| Preact (+ signals) | ~5 KB | yes | card by card | JSX built by esbuild, nothing else |
| Svelte | ~2–4 KB | yes | hard | its compiler as an esbuild plugin |
| Lit | ~5 KB | yes | yes | components as custom elements |
| Vue, Alpine | – | no | – | templates compiled in the browser |

Chosen: modules first (steps 1–3), then **Preact** for new and rewritten cards (step 4): the
smallest change to the build (esbuild compiles JSX itself), it can take over one card at a
time while the rest stays as it is, and it is widely known. Revisited before step 4 with the
bundle measured (gzipped, not minified: Preact with hooks +6.8 KB, with signals +10.3 KB, Lit
+6.9 KB; none needs `eval`, so the CSP stays): **Preact with signals** (preact 11.3.0,
@preact/signals 2.12.0), for state other cards and the status poll share.

## 5. Live data

Today (measured 2026-12-12): every open tab fetches `/api/status` every 2 s, 42 KB of JSON
(10 KB gzipped), one TCP connection per request (`Connection: close`, one of the 8 web slots
per network). Most of it is the same every time: `cpu` 15.6 KB (the 5-minute load history, sent
whole), `dhcp_leases` 8.3 KB, `interfaces` 6.4 KB (the 5-minute rate history, sent whole). About
21 KB/s per tab, and the services core builds 42 KB of JSON every 2 s even when nothing changed.

| | A. Smaller polls | B. Streamed HTTP | C. WebSocket |
|---|---|---|---|
| Kernel | `/api/status` split into fast counters and slow parts; histories from a point on (`?since=`); gzip optional | one long-lived `GET /api/events`, chunked: a JSON line with what changed each second, and events | upgrade handshake (SHA-1), frames with masking, control frames, close |
| Direction | browser asks | router → browser | both |
| Login | `Authorization` as now | as now: `fetch` sends the header | not on a WebSocket: the token in the first message |
| Origin | as now | as `/api/status` | the upgrade is a GET, which the Origin check (non-GET only) passes: it needs its own check, or another site's page could open a socket to the router |
| Connections | one per poll | one per tab, open | one per tab, open |
| New to test and fuzz | little | chunked responses; a slow browser must not grow memory (bounded, newest wins) | B's, plus frames and SHA-1; a fuzz target |
| Per tab | 42 → ~3–5 KB / 2 s | ~1 KB/s, nothing when idle | as B |
| Updates | every 2 s | at once: link up/down, handshakes, log lines | at once |

Chosen: **A, then B.** The page only needs data from the router: every change already goes
through a `POST` (save, confirm, upgrade) and stays one. B gives the same live updates as C
with the existing login and Origin checks and far less new code in the router's own TCP
stack. C is worth it only for traffic both ways: the router's CLI in a browser terminal, or a
packet capture started and stopped from the page; it would be a milestone of its own and could
share B's connection handling.

In `web/`, the pages never fetch status themselves: `api.ts` offers `subscribe("status", …)`,
`subscribe("log", …)`, and the transport behind it (polling, A, B) changes without touching
them.

## 6. Steps

| Step | What | Done when |
|---|---|---|
| 1 | `web/` with esbuild; `src/index.html` = today's page; `build.mjs`; `scripts/web-check.sh` | the built page works in the lab (`lab-test.sh`: page and CSP checks) and the check fails on an edited page (control) |
| 2 | The script split into modules, behaviour unchanged; CSS on its own | lab, `cli-test.sh`, every page checked in a browser; diff of the pages' DOM before / after |
| 3 | TypeScript (`tsc --noEmit` in `npm run check`): `/api/status` and config types; unit tests (`node --test`) for `multiSelect`, the pending-changes diff, the peer cards | a renamed status field fails the build (control); tests run in `web-check.sh` |
| 4 | Preact: shared components (multi-select, editable table, status line), then the WireGuard, firewall and DNS cards | each card: lab + browser; page size measured each step |
| 5 | Optional: the page served gzipped (`Accept-Encoding`), built and compressed at build time | lab page check on the decompressed page; size 221 → ~65 KB |
| 6 | Live data A (§5): `/api/status` split, histories with `?since=`; `api.ts` `subscribe` | bytes per poll measured before / after; lab status checks unchanged |
| 7 | Live data B (§5): `GET /api/events`, NDJSON over chunked; bounded per connection, newest wins; the page falls back to polling | lab: an event arrives within 1 s of a link change; a stalled reader does not grow the heap (control: a client that never reads) |

As built, step 1 (2026-12-12): `web/src/index.html` is the page's markup and CSS with
`<script src="main.js"></script>` where the script was; `web/src/main.js` is the script as it
was. `build.mjs` bundles each such tag's file with esbuild 0.28.2 (IIFE, not minified,
`target: esnext` so nothing is lowered, `charset: utf8`, comments dropped) and inlines it;
exactly one script tag, and a bundle containing `</script` fails the build. The page went
221 → 216 KB (59 KB gzipped): the comments now live only in the sources. One difference esbuild
makes in a bundle: top-level `const` / `let` become `var` inside the IIFE, so a use before
initialisation no longer throws (no change for code that ran without errors). Checked: lab
(page byte-exact, CSP hash), all 13 pages in Chrome against a QEMU router (no console errors,
the pending-changes diff reacts), `web-check.sh` fails on a hand-edited page and on a source
edited without a build (controls). CI's host job runs `npm ci` and `web-check.sh`.

As built, step 2 (2026-12-12): the script cut into 23 modules at its section boundaries (every
line kept once), imports found by TypeScript's "cannot find name" diagnostics, the CSS in
`src/style.css` (`<link rel="stylesheet">` in the shell, inlined as it is). Three variables
assigned from other modules got setters (above); start-up (`/api/info`, then login or page) moved
to the end of `main.js`, after every module (it ran mid-script before, behind an `await`).
Checked: the new bundle's top-level statements equal the old ones but for the setters
(normalised text, as a multiset), no top-level variable is read before its declaration at load
(calls followed), the page outside the script is byte-identical, every element's handlers are
wired once; in Chrome, all 13 pages' DOM identical old / new (same API answers replayed to both,
script excluded), no console errors with the router's CSP, a multi-select and the pending
changes work; `lab-test.sh`, `cli-test.sh`. 216.6 KB, 60 KB gzipped.

As built, step 3 (2026-12-12): the modules renamed to `.ts`; TypeScript 6.0.3 (7.0's launcher
does not run on Node 18; 7.1.2 since 2026-12-23, with Node >= 20.19), `tsc --noEmit` clean. Type-only changes where the checker needed
them (element generics on `querySelectorAll`, casts on `ev.target`, `?` on optional
parameters); one dead local removed (`ago` in `renderWgStatus`), `changes()` split into a pure
`diff(base, current)`. Tests (16): `multiSelect` (button text, gone values, select all / clear,
search, outside click, Escape, disable), `flatten` / `diff` (keyed and ordered lists, password
masking), the WireGuard peer cards (`renderWg` → `readWg` round trip, kept pre-shared key,
edits and paths, uplink off, Remove, WireGuard off). The test DOM (`test/dom.mjs`) adds what
linkedom lacks: `table.rows`, a settable `select.value`, `input.checked` mirrored by the
attribute (for `:checked`). Controls: a status field renamed in the type fails the check at
each use; a config field renamed (`forward_to`) gives 9 errors; breaking `flatten`, the peer
reading or the button text fails tests. The bundle differs from step 2's only by `diff` and the
dead local.

As built, step 4 (2026-12-12): Preact 11.3.0 with @preact/signals 2.12.0 (§4), JSX compiled by
esbuild; the bundle starts with the libraries' MIT notices. Shared components: `MultiSelect`
(every multi-pick; `multiSelect()` renders it for the pages still built with `el()`),
`List` / `EditTable` / the field components (`Text`, `Check`, `Choice`, `Picks`, `Remove`,
`Move`), `Kv` and `StatusLine`. In Preact: the firewall's zones, rules, port forwards,
redirects and zone matrix; the DNS page's status card, block lists, block status and test
result, local names and their warnings; WireGuard's status card and peer cards. Live cells
(rule, forward and redirect hits, a list's state, a name's hits, a peer's handshake) follow the
`status` signal instead of being written by each poll; a zone renamed updates the rules',
redirects' and peers' zone menus at once (a value no longer offered stays, shown as is). The
other pages are unchanged. Tests (24): the step 3 ones, now acting through DOM events, plus the
firewall lists (round trip, edits, arrows, Remove, paths, zone menus following a rename, hits
from the signal) and the DNS lists (round trip, paths by index, a list's state and a name's
hits from the signal). Controls: a no-op move, unformatted hits, a draw that does not render,
a changed state text, a menu dropping a value not offered each fail a test; an `enum` fails
the type check. Checked: `lab-test.sh` (page byte-exact, CSP hash: Preact needs no `eval`); in
Chrome against a QEMU router: every page, no console errors under the router's CSP; adding,
renaming, moving and removing rules and zones, a multi-select opening, ticking and closing on an
outside click, the pending changes, their marks on fields and in the menu, the review dialog;
DNS names and block lists; WireGuard turned on; the mDNS page's `multiSelect()`. Size: 216.6 →
259.6 KB, 60.0 → 72.7 KB gzipped (Preact, hooks and signals ~10 KB of that).

As built, step 5 (2026-12-12): compressed in the kernel's `build.rs`, not by `build.mjs`: the
bytes of Node's bundled zlib can differ by platform and CPU, so a committed `.gz` might not
match what CI builds. `build.rs` gzips `mgmt.html` with miniz_oxide 0.9.1 (a build dependency,
pinned; level 9, no name, time 0, OS unknown) into `OUT_DIR/mgmt.html.gz`; every build so far
gave the same bytes. `GET /` sends it with `Content-Encoding: gzip` when `Accept-Encoding` takes
gzip (`proto_http::accepts_gzip`: `gzip` / `x-gzip` with a weight above 0, else `*`; unit tests,
the `http` fuzz target), else the plain page; both with `Vary: Accept-Encoding`. The CSP hash
and the page id stay the plain page's. Lab (always): the page asked gzipped unpacks to the
page's SHA-256, `gzip;q=0` gets it plain; control: the kernel's choice inverted fails both. In
Chrome: 72,745 bytes sent, 259,596 unpacked, no console errors. 259.6 → 72.7 KB on the wire.

As built, step 6 (2026-12-12): `/api/status` takes a query; without one the answer is whole,
as before (scripts, every lab check). `since=N`: the CPU, temperature and memory histories
only after `cpuload` tick N (the samples are numbered by the sampler's tick; `cpu.seq` = the
newest, `cpu.since` echoes N, null = whole; an N beyond the tick, from before a reboot, gets
it whole). `rate_since=N`: the WAN's rate history after its N-th sample (`rate_seq`,
`rate_since`). `leases=0`: `dhcp_leases` null (the overview counts `networks[].leases`).
In `web/`: `api.ts` `subscribe("status" | "offline", fn)`, `poll()` (one at a time: a call
during a poll runs one more after it), `startPolling()`, `wantLeases()` (the Clients and
UniFi pages, from `nav.ts`); `lib/statusmerge.ts` builds the query and merges an answer into a whole status
(an answer that does not meet the last one, or a router whose uptime went back, is not
merged, and the next poll asks for everything); `status.ts` is a subscriber. Tests: 5 for the
merge (control: `join` ignoring the overlap fails one). Lab (always): `since` echoed, only new
samples, leases null, smaller; control: the query ignored fails it. Measured on a 4-core QEMU
router with full histories and no DHCP clients: 22.2 KB whole, 9.1 KB per later poll (gzip
3.6 / 2.9 KB, not used for JSON). Not done: the counters split into fast and slow parts (§5
A's 3–5 KB); what is left is counters (`local` 2.4 KB, `cpu.tasks`, `interfaces`).

As built, step 7 (2026-12-12): `GET /api/events[?leases=0]` (auth as `/api/status`) answers
`application/x-ndjson` without a length, the body ending with the connection (RFC 9112 §6.3;
not chunked: nothing to frame but lines). A line per `cpuload` tick: `{"full":<status>}`
first, then `{"patch":<p>}`, `p` = what changed against the status the line before described
(`proto_http::json_patch`: objects member by member, arrays and scalars whole, `null` a value;
member names that differ give a `full` line). Each status is built as a poll with `since` =
the last line's would be, so the page feeds it to `mergeStatus` unchanged. A line is built
only once the last has gone into the socket (newest wins; one line of memory per stream);
nothing taken for 15 s cuts it (`events_stall=0` keeps it); the reader closing its side ends it
at once. The session is checked (and kept alive) at every line; logout or a password change
ends the stream. At most 3 streams per network, 2 on the WAN (more get 503: that tab polls).
`/api/status` `mgmt.streams` {open, lines, refused, stalls}. `svc` wakes for the next tick
(`Mgmt::wake_at`), not every 10 ms (`busy` leaves streams out).
In `web/`: `api.ts` opens the stream (`startLive`, no poll first), applies lines
(`statusmerge.applyPatch`), stops polling while it runs; when it fails or ends: polling, and
the stream again after 2, 4, … 30 s (every 2 s without a request while the login screen is
up); a line that does not merge restarts it, and so does `wantLeases` changing. Tests: 6
`json_patch` unit tests, fuzz target `json_patch` (seeded; found duplicate names and loose
numbers, both refused now), 1 page test. Lab (always): whole status first, a line a second, a
ping shows within 2 s (10–930 ms seen); a stopped reader cut. In Chrome: one request instead
of polls, Clients restarts it with leases, logout ends it, no console errors. Measured (4-core
QEMU, no DHCP clients): first line 10.9 KB, then 3.2 KB/s, a line a second (polling: ~4.5 KB/s
at one every 2 s). Not reached: §5's ~1 KB/s; most of a patch is `cpu.tasks` and
`interfaces`, arrays sent whole when one counter in them moves (patching arrays by element
would cut it). Events other than the status (log lines, at once on a link change) are not
sent: a link change shows with the next tick's line.
On the apu4 (3 networks, 4 ports, 2 WireGuard peers): first line 20 KB, then ~8.6 KB/s; a poll
with `since` is 17.2 KB every 2 s, so the stream costs the same bytes at twice the rate. Most of
a patch: `local` 3.0 KB, `interfaces` 2.3 KB, `cpu` 1.1 KB (arrays whole).
Then (2026-12-12) arrays item by item: an array of the same length is patched as an object
whose names are its indexes (`{"3":{"ms":4}}`), when that is shorter than the array; one of
another length, or with an item no patch can say, whole; an array becoming an object gives a
`full` line. Same QEMU: 0.68 KB/s (was 3.2), so §5's ~1 KB/s is reached. A hidden page (another
tab or app, a locked phone) closes the stream and polls nothing; shown again, it opens a stream
(whole status first). Safari reloads a tab that kept working while hidden when it is shown again.
A router that loses its power closes nothing (2026-12-30): 8 s without a line, or a poll without
its answer for 8 s, count as a failure, so the page says offline after about 16 s. A card that
throws is reported in the browser's console; the others and the polling go on.
While a save or a Discard runs, the forms are `inert` (an edit would be lost when they are filled
again) and Save is off; a config saved elsewhere never replaces an edit made while it loads.
On the apu4 (83ea25a, 2026-12-12, 60 s each): a line a second, no `full` line after the first;
with `?leases=0` first line 37.3 KB, then 3.1 KB/s; with leases (42) 45 KB, then 4.3 KB/s
(`dhcp_leases` 1.2 KB a line). Was ~8.6 KB/s. §5's ~1 KB/s is not reached there: of a patch,
`local` is 1.45 KB, `interfaces` 0.47 KB, `cpu` 0.18 KB, `heap` 0.15 KB.

## 7. Open questions

- Minify or not: decided not for now (2026-12-13). Measured on the 340 KB page: minified
  235 KB, 76 KB gzipped instead of 89 KB (names kept: 258 KB, 81 KB). A source map is not
  served (CSP, size), so a minified page is hard to read in a browser; a later option is a
  minified page plus a readable build for the preview proxy.
- Gzip (step 5): done in `build.rs`.
- Tests with a DOM: linkedom chosen (step 3; small, no layout); its gaps are filled in
  `test/dom.mjs`. Preact runs on it unchanged (step 4). The tests are bundled but not type-checked
  (they import `dom.mjs`; types for Node would be one more dependency).

## 8. What a client is called

One rule for Clients, Traffic, UniFi and Topology, `nameOf` and `ClientName` in
`web/src/components/clientname.tsx`. Who chose the name decides:

1. The user: the name on the UniFi page (`[[unifi.device]]` `name`; the saved one, only the UniFi
   page shows it while it is typed), else a reservation's hostname.
2. A UniFi device itself, what it told the router: "USW-Flex", not its hostname "usw-flex".
3. Any other device: its DHCP hostname, else what its access point heard.
4. Nobody, so in grey who made it: "Espressif · 12:34", with the end of its MAC address
   (`web/src/lib/makers.ts`); else its address.

DNS has the hostname: if another name is shown, pointing at it tells the hostname, and the search
on Clients finds both. UniFi devices of this router are links to their page, on Clients also Wi-Fi
clients to theirs (`pageLink`): those connected are in the status, gone ones in
`GET /api/unifi/clients`, asked for once a minute while Clients is open.

- **A guess**: the MAC prefix belongs to the maker of the device or of its network chip. It is only
  shown, never saved and never a DNS name; a hostname or reservation wins.
- **"private address"**: the locally administered bit is set, so the device (most phones, also
  virtual machines) made the address up, and it has no maker.
- **The table**, `kernel/src/net/makers.txt`: from the IEEE's public lists (about 54,000 prefixes of
  24, 28 and 36 bits) by `scripts/makers-table.py`, which says where to get them; names without
  their legal form. 795 KB, 384 KB gzipped, which the kernel grows by.
- **`GET /api/makers`** (login), always gzipped. The page asks for it once, when the first client
  without a name is shown, and again a minute after a failure.
- **Tests**: `web/test/clientname.test.ts`, `web/test/makers.test.ts` (also reads the
  real table), `scripts/unifi-test.sh`.
