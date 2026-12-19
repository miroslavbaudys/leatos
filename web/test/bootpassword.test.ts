// System page: a password from the boot argument mgmt_pass= wins over a saved one, so the form
// says so; with a password from the config it does not.
import "./dom.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { showOverrides } from "../src/config";

const note = () => document.getElementById("newpass")!.closest("label")!.querySelector(".ovr");

test("a boot password is named at the password field", () => {
  showOverrides({}, "boot argument");
  assert.match(note()!.textContent!, /mgmt_pass=.*not used until/);
  showOverrides({}, "boot argument"); // every status: still one note
  assert.equal(document.querySelectorAll("form.cfg .ovr").length, 1);
});

test("none for a password from the config", () => {
  showOverrides({}, "boot argument");
  showOverrides({}, "config");
  assert.equal(note(), null);
});
