import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const css = readFileSync(new URL("../src/style.css", import.meta.url), "utf8");

// A `display` of a tile's own wins over the browser's rule for `hidden`: the Time tile would stay
// beside the Internet tile that replaces it, in a second row.
test("a hidden tile takes no place", () => {
  assert.match(css, /^\s*\.tile \{[^}]*display:flex/m);
  assert.match(css, /^\s*\.tile\[hidden\] \{ display:none; \}/m);
});
