// The full backup: told apart from a config.toml, and what the restore dialog says.
import "./dom.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { h, render } from "preact";
import { fileName, isBackup, Summary, type Preview } from "../src/pages/backup";

const p: Preview = {
  build: "abc1234", arch: "x86_64", created: "2026-12-15T10:00:00Z",
  networks: [{ name: "lan", ipv4: "10.40.0.1/24" }], leases: 43, leases_fit: 43,
  wireguard_key: null, lan: "10.40.0.1", trial: true, confirm_within_s: 120, notes: [],
};
const text = (x: Preview) => {
  const d = document.createElement("div");
  render(h(Summary, { p: x, name: "b.toml" }), d);
  return d.textContent;
};

test("a backup is told apart from a config.toml", () => {
  assert.ok(isBackup("# leatos full backup\n\n[backup]\nformat = 1\n"));
  assert.ok(!isBackup("version = 2\n[dns]\ndomain = \"backup\"\n# [backup]\n"));
  assert.equal(fileName(new Date("2026-12-15T10:00:00Z")), "leatos-backup-2026-12-15.toml");
});

test("the dialog names the origin, the leases and the trial", () => {
  const t = text(p);
  assert.match(t, /made 2026-12-15 10:00:00 UTC by leatos abc1234 on x86_64/);
  assert.match(t, /Leases43/);
  assert.match(t, /Confirm within 120 s/);
  assert.doesNotMatch(text({ ...p, trial: false }), /Confirm/);
});

test("leases that do not fit and notes are shown", () => {
  const t = text({ ...p, leases_fit: 41, notes: ["network iot: this machine has no port lan1"] });
  assert.match(t, /41 of 43/);
  assert.match(t, /Network iot: this machine has no port lan1\./);
});
