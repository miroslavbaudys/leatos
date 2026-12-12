// Builds the web interface into the one page the kernel serves (docs/web-ui.md §3):
// src/index.html is the shell; its `<script src="X"></script>` is replaced by X
// (main.ts, which imports the rest) bundled with esbuild (one IIFE, inline; types are only
// stripped: `npm run check` type-checks), each
// `<link rel="stylesheet" href="Y">` by Y as it is, in a <style>. The page must keep
// exactly one inline script: mgmt.rs builds the CSP from its hash, the lab checks both.
//
//   node build.mjs              writes ../kernel/src/net/mgmt.html
//   node build.mjs --out FILE   writes FILE instead (scripts/web-check.sh)
import { build } from "esbuild";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const src = join(here, "src");
const args = process.argv.slice(2);
const outAt = args.indexOf("--out");
const out = outAt >= 0 ? args[outAt + 1] : join(here, "../kernel/src/net/mgmt.html");
if (!out) throw new Error("--out needs a file");

async function bundle(entry) {
  const r = await build({
    entryPoints: [join(src, entry)],
    // Paths in the output (the "// src/main.js" comments) relative to web/, wherever it runs.
    absWorkingDir: here,
    bundle: true,
    format: "iife",
    write: false,
    // Readable in the browser for now; minifying is open (docs/web-ui.md §7).
    minify: false,
    // No syntax lowering: the page runs as written.
    target: "esnext",
    // Keep "→", "–", … as they are (the default escapes them).
    charset: "utf8",
    legalComments: "none",
    // JSX: Preact's automatic runtime (docs/web-ui.md §4).
    jsx: "automatic",
    jsxImportSource: "preact",
    // The MIT notices of what the bundle includes (their files carry none).
    banner: { js: "/* Preact © 2015-present Jason Miller; @preact/signals © 2022-present Preact Team; MIT License */" },
    logLevel: "warning",
  });
  return r.outputFiles[0].text;
}

let page = readFileSync(join(src, "index.html"), "utf8");
for (const [tag, file] of [...page.matchAll(/<link rel="stylesheet" href="([^"]+)">/g)]) {
  const css = readFileSync(join(src, file), "utf8");
  if (/<\/style/i.test(css)) throw new Error(`${file}: "</style" in it`);
  page = page.replace(tag, () => `<style>\n${css}</style>`);
}
const tags = [...page.matchAll(/<script src="([^"]+)"><\/script>/g)];
if (tags.length !== 1) throw new Error(`index.html: ${tags.length} script tags, the page needs exactly 1`);
for (const [tag, entry] of tags) {
  const js = await bundle(entry);
  if (/<\/script/i.test(js)) throw new Error(`${entry}: "</script" in the bundle`);
  // A function, not a string: "$&" etc. in the script must not be expanded.
  page = page.replace(tag, () => `<script>\n${js}</script>`);
}
writeFileSync(out, page);
