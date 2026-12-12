# Web interface from sources: `web/`, built into one page

Status: plan (2026-12-12), roadmap M26. Today's page: `kernel/src/net/mgmt.html`, served by
`kernel/src/net/mgmt.rs` (`GET /`).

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
  src/api.ts                        fetch with the session, /api/status types
  src/config.ts                     config.toml types, read / flatten / diff (pending changes)
  src/components/                   multiselect, editable table, status line, dialogs
  src/pages/                        one module per page: overview, wan, networks, …, wireguard
  test/                             node --test with a small DOM
```

`build.mjs` bundles `main.ts` with esbuild (one IIFE, minified), inlines it and the CSS into
`index.html`, and writes the page. `scripts/web-check.sh`: builds into a temporary file and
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

## 5. Steps

| Step | What | Done when |
|---|---|---|
| 1 | `web/` with esbuild; `src/index.html` = today's page; `build.mjs`; `scripts/web-check.sh` | the built page works in the lab (`lab-test.sh`: page and CSP checks) and the check fails on an edited page (control) |
| 2 | The script split into modules, behaviour unchanged; CSS on its own | lab, `cli-test.sh`, every page checked in a browser; diff of the pages' DOM before / after |
| 3 | TypeScript (`tsc --noEmit` in `npm run check`): `/api/status` and config types; unit tests (`node --test`) for `multiSelect`, the pending-changes diff, the peer cards | a renamed status field fails the build (control); tests run in `web-check.sh` |
| 4 | Preact: shared components (multi-select, editable table, status line), then the WireGuard, firewall and DNS cards | each card: lab + browser; page size measured each step |
| 5 | Optional: the page served gzipped (`Accept-Encoding`), built and compressed at build time | lab page check on the decompressed page; size 221 → ~65 KB |

## 6. Open questions

- Minify or not: minified output is smaller (likely 221 → ~130 KB before gzip) but makes a
  served page harder to read in a browser; a source map is not served (CSP, size).
- Step 5 needs `Content-Encoding` in `proto_http` and a gzip file compiled in; worth it once
  the page is built anyway.
- Tests with a DOM: `happy-dom` or `linkedom` as a dev dependency, or the few DOM calls the
  components use, faked.
