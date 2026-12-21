// WireGuard key pairs made in the browser, against RFC 7748 and Node's own X25519.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createPrivateKey, createPublicKey, randomBytes, webcrypto } from "node:crypto";
import { wgKeyPair } from "../src/lib/x25519";

// Node 18 has no global `crypto`.
if (!globalThis.crypto) Object.defineProperty(globalThis, "crypto", { value: webcrypto, configurable: true });

// wgKeyPair() with these bytes as its random ones.
function pairFrom(bytes: Uint8Array) {
  const real = Object.getOwnPropertyDescriptor(globalThis, "crypto");
  const getRandomValues = (a: Uint8Array) => { assert.equal(a.length, bytes.length); a.set(bytes); return a; };
  Object.defineProperty(globalThis, "crypto", { value: { getRandomValues }, configurable: true });
  try { return wgKeyPair(); } finally { Object.defineProperty(globalThis, "crypto", real); }
}
const hex = (s: string) => new Uint8Array(Buffer.from(s, "hex"));
// The public key of a raw private key, by OpenSSL (PKCS #8 around the 32 bytes).
function opensslPublic(priv: string) {
  const der = Buffer.concat([hex("302e020100300506032b656e04220420"), Buffer.from(priv, "base64")]);
  const spki = createPublicKey(createPrivateKey({ key: der, format: "der", type: "pkcs8" })).export({ format: "der", type: "spki" });
  return spki.subarray(-32).toString("base64");
}

test("public keys of RFC 7748 §6.1", () => {
  for (const [priv, pub] of [
    ["77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"],
    ["5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"],
  ]) assert.equal(Buffer.from(pairFrom(hex(priv)).pub, "base64").toString("hex"), pub);
});

test("the private key is clamped as `wg genkey` does", () => {
  const all = (b: number) => Buffer.from(pairFrom(new Uint8Array(32).fill(b)).priv, "base64");
  const ones = all(0xff), zeros = all(0);
  assert.equal(ones.length, 32);
  assert.deepEqual([ones[0], ones[1], ones[31]], [0xf8, 0xff, 0x7f]);
  assert.deepEqual([zeros[0], zeros[1], zeros[31]], [0, 0, 0x40]);
});

test("the same public key as OpenSSL", () => {
  const edge = [new Uint8Array(32), new Uint8Array(32).fill(0xff)];
  for (const k of [...edge, ...Array.from({ length: 20 }, () => new Uint8Array(randomBytes(32)))]) {
    const { priv, pub } = pairFrom(k);
    assert.equal(pub, opensslPublic(priv), `private key ${priv}`);
  }
});

test("a new key every time", () => {
  const a = wgKeyPair(), b = wgKeyPair();
  assert.match(a.priv, /^[A-Za-z0-9+/]{43}=$/);
  assert.match(a.pub, /^[A-Za-z0-9+/]{43}=$/);
  assert.notEqual(a.priv, b.priv);
});
