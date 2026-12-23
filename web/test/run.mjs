// Unit tests (docs/web-ui.md §6 step 3): bundles each test/*.test.ts with esbuild (the page's
// modules included, packages left to node_modules) into .test-build/, then runs them with
// node --test. Arguments go to node (--test-reporter=tap). Exit code = node's.
import { build } from "esbuild";
import { readdirSync, rmSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const web = join(here, "..");
const out = join(web, ".test-build");
const tests = readdirSync(here).filter((f) => /\.test\.tsx?$/.test(f));
rmSync(out, { recursive: true, force: true });
await build({
  entryPoints: tests.map((f) => join(here, f)),
  jsx: "automatic",
  jsxImportSource: "preact",
  absWorkingDir: web,
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node18",
  packages: "external",
  outdir: out,
  outExtension: { ".js": ".mjs" },
  logLevel: "warning",
});
const files = tests.map((f) => join(out, f.replace(/\.tsx?$/, ".mjs")));
const r = spawnSync(process.execPath, ["--test", ...process.argv.slice(2), ...files], { stdio: "inherit" });
process.exit(r.status ?? 1);
