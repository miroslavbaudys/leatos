# Web interface from sources: `web/`, built into one page

Status: steps 1–2 done (2026-12-12), roadmap M26. The page: `kernel/src/net/mgmt.html`, served by
`kernel/src/net/mgmt.rs` (`GET /`), built from `web/` since step 1.

The aim: the web interface written as source files (modules, shared components, types, tests)
in a project of its own in this repo, `web/`, and built into the one page the kernel serves
today, so that it can grow without one file growing with it.

## 1. Where it stands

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

`web/` is a project of its own outside the Cargo workspace, like `fuzz/` and `efi/`:

```
web/
  package.json, package-lock.json   esbuild, typescript (later preact)
  build.mjs                         bundle → ../kernel/src/net/mgmt.html
  src/index.html                    the shell: header, nav, the pages' markup
  src/style.css
  src/main.ts                       boot: login, status polling, routing
  src/api.ts                        fetch with the session, subscribe(), /api/status types
  src/config.ts                     config.toml types, read / flatten / diff (pending changes)
  src/components/                   multiselect, editable table, status line, dialogs
  src/pages/                        one module per page: overview, wan, networks, …, wireguard
  test/                             node --test with a small DOM
```

`build.mjs` bundles `main.ts` with esbuild (one IIFE, minified), inlines it and the CSS into
`index.html`, and writes the page.

As built (step 2), still JavaScript: `src/main.js` (starts the page), `api.js` (login, session,
`api()`), `nav.js` (routing), `status.js` (the 2 s poll), `config.js` (working copy, pending
changes, save), `lib/` (`util.js`: `$`, `esc`, `el`, formats; `x25519.js`, `qr.js`),
`components/` (`dialogs.js`, `multiselect.js`), `pages/` (`overview`, `clients`, `wan`, `lan`,
`networks` (also Interfaces), `routes`, `dns`, `firewall`, `mdns`, `wireguard`, `disk`,
`system`, `logs`). Rules the bundle needs:

- **Imports are read-only.** A module that changes another's variable calls the owner's setter
  (`setAuthAvailable`, `setPrevIfs`, `setSavedReboot`); esbuild fails the build otherwise.
- **Top-level code only declares and wires handlers;** what runs at start is in `main.js`.
  esbuild evaluates modules in dependency order, not in the order `main.js` lists them, and a
  top-level `const` becomes `var` in the bundle: a value another module reads while loading
  could be `undefined` without an error. `scripts/web-check.sh`: builds into a temporary file and
compares it with the committed page (fails on a difference: "run `cd web && npm run build`");
part of `doc-check.sh`'s place in the "what to run" table.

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
time while the rest stays as it is, and it is widely known. Revisit before step 4.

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

## 7. Open questions

- Minify or not: minified output is smaller (likely 221 → ~130 KB before gzip) but makes a
  served page harder to read in a browser; a source map is not served (CSP, size).
- Step 5 needs `Content-Encoding` in `proto_http` and a gzip file compiled in; worth it once
  the page is built anyway.
- Tests with a DOM: `happy-dom` or `linkedom` as a dev dependency, or the few DOM calls the
  components use, faked.
