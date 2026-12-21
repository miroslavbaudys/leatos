// The QR code of a new peer's config, read back by a decoder written from ISO/IEC 18004: its
// tables are the standard's, not the encoder's, so a wrong table there does not cancel out.
import { test } from "node:test";
import assert from "node:assert/strict";
import { qrSvg } from "../src/lib/qr";

// Error correction level M: format information of masks 0-7 (table C.1).
const FORMAT_M = ["101010000010010", "101000100100101", "101111001111100", "101101101001011",
  "100010111111001", "100000011001110", "100111110010111", "100101010100000"];
// Version: bytes that fit, codewords in all, error correction per block, blocks, alignment
// centres, version information (table D.1, from version 7).
type Spec = [number, number, number, number, number[], number?];
const SPEC: Record<number, Spec> = {
  1: [14, 26, 10, 1, []],
  2: [26, 44, 16, 1, [6, 18]],
  7: [122, 196, 18, 4, [6, 22, 38], 0x07c94],
  9: [180, 292, 22, 5, [6, 26, 46], 0x09a99],
  10: [213, 346, 26, 5, [6, 28, 50], 0x0a4d3],
  12: [287, 466, 22, 8, [6, 32, 58], 0x0c762],
  13: [331, 532, 22, 9, [6, 34, 62], 0x0d847],
  14: [362, 581, 24, 9, [6, 26, 46, 66], 0x0e60d],
  32: [1538, 2465, 28, 33, [6, 34, 60, 86, 112, 138], 0x209d5],
  40: [2331, 3706, 28, 49, [6, 30, 58, 86, 114, 142, 170], 0x28c69],
};

// The modules (true = dark) drawn in the SVG, its quiet zone checked and cut off.
function modules(svg: string): boolean[][] {
  const n = Number(/viewBox="0 0 (\d+) \1"/.exec(svg)[1]) - 8;
  const m = Array.from({ length: n }, () => new Array(n).fill(false));
  for (const [, x, y] of svg.matchAll(/M(\d+),(\d+)h1v1h-1z/g)) {
    assert.ok(+x >= 4 && +y >= 4 && +x < n + 4 && +y < n + 4, "4 light modules around");
    m[+y - 4][+x - 4] = true;
  }
  return m;
}

// GF(256) with the standard's polynomial 0x11d.
const EXP: number[] = [], LOG: number[] = [];
for (let i = 0, x = 1; i < 255; i++) { EXP[i] = x; LOG[x] = i; x = x & 128 ? (x << 1) ^ 0x11d : x << 1; }
const mul = (a: number, b: number) => (a && b ? EXP[(LOG[a] + LOG[b]) % 255] : 0);

function decode(m: boolean[][]): { version: number; text: string } {
  const n = m.length, version = (n - 17) / 4;
  const [, total, ecc, nblocks, align, info] = SPEC[version];
  const bit = (x: number, y: number) => (m[y][x] ? "1" : "0");
  const used = Array.from({ length: n }, () => new Array(n).fill(false));
  const expect = (x: number, y: number, dark: boolean, what: string) => {
    assert.equal(m[y][x], dark, `${what} at ${x},${y}`);
    used[y][x] = true;
  };
  // Finder patterns with their separators.
  const FINDER = ["1111111", "1000001", "1011101", "1011101", "1011101", "1000001", "1111111"];
  for (const [fx, fy] of [[0, 0], [n - 7, 0], [0, n - 7]]) {
    for (let y = -1; y <= 7; y++) for (let x = -1; x <= 7; x++) {
      if (fx + x < 0 || fy + y < 0 || fx + x >= n || fy + y >= n) continue;
      expect(fx + x, fy + y, FINDER[y]?.[x] === "1", "finder");
    }
  }
  for (let i = 8; i < n - 8; i++) { expect(i, 6, i % 2 === 0, "timing"); expect(6, i, i % 2 === 0, "timing"); }
  const ALIGN = ["11111", "10001", "10101", "10001", "11111"];
  for (const cx of align) for (const cy of align) {
    if ((cx === 6 && cy === 6) || (cx === 6 && cy === n - 7) || (cx === n - 7 && cy === 6)) continue;
    for (let y = 0; y < 5; y++) for (let x = 0; x < 5; x++) expect(cx - 2 + x, cy - 2 + y, ALIGN[y][x] === "1", "alignment");
  }
  // Format information, twice, most significant bit first (figure 25).
  let f1 = "", f2 = "";
  for (const x of [0, 1, 2, 3, 4, 5, 7, 8]) { f1 += bit(x, 8); used[8][x] = true; }
  for (const y of [7, 5, 4, 3, 2, 1, 0]) { f1 += bit(8, y); used[y][8] = true; }
  for (let y = n - 1; y >= n - 7; y--) { f2 += bit(8, y); used[y][8] = true; }
  for (let x = n - 8; x < n; x++) { f2 += bit(x, 8); used[8][x] = true; }
  expect(8, n - 8, true, "dark module");
  assert.equal(f1, f2, "both copies of the format information");
  const mask = FORMAT_M.indexOf(f1);
  assert.ok(mask >= 0, `format information ${f1}`);
  if (version >= 7) {
    let a = 0, b = 0;
    for (let i = 17; i >= 0; i--) {
      const s = n - 11 + (i % 3), l = Math.floor(i / 3);
      a = (a << 1) | +bit(s, l); b = (b << 1) | +bit(l, s);
      used[l][s] = used[s][l] = true;
    }
    assert.deepEqual([a, b], [info, info], "version information");
  }
  // The codewords: pairs of columns from the right, up and down in turn, column 6 left out.
  const MASKS = [(i, j) => (i + j) % 2, (i) => i % 2, (_, j) => j % 3, (i, j) => (i + j) % 3,
    (i, j) => (Math.floor(i / 2) + Math.floor(j / 3)) % 2, (i, j) => (i * j) % 2 + (i * j) % 3,
    (i, j) => ((i * j) % 2 + (i * j) % 3) % 2, (i, j) => ((i + j) % 2 + (i * j) % 3) % 2];
  const bits: number[] = [];
  let up = true;
  for (let col = n - 1; col > 0; col -= 2, up = !up) {
    if (col === 6) col--;
    for (let k = 0; k < n; k++) for (const x of [col, col - 1]) {
      const y = up ? n - 1 - k : k;
      if (!used[y][x]) bits.push(+m[y][x] ^ +(MASKS[mask](y, x) === 0));
    }
  }
  assert.equal(Math.floor(bits.length / 8), total, "codewords");
  const cw = Array.from({ length: total }, (_, i) => parseInt(bits.slice(i * 8, i * 8 + 8).join(""), 2));
  // Blocks: the first ones a data codeword shorter, all interleaved.
  const longer = total % nblocks, short = Math.floor(total / nblocks) - ecc;
  const blocks: number[][] = Array.from({ length: nblocks }, () => []);
  let at = 0;
  for (let i = 0; i <= short; i++) for (let b = 0; b < nblocks; b++) if (i < short || b >= nblocks - longer) blocks[b].push(cw[at++]);
  const data = blocks.flat();
  for (let i = 0; i < ecc; i++) for (const b of blocks) b.push(cw[at++]);
  // No errors: every block, as a polynomial, is zero at the generator's roots.
  blocks.forEach((b, i) => {
    for (let r = 0; r < ecc; r++) assert.equal(b.reduce((s, c) => mul(s, EXP[r]) ^ c, 0), 0, `block ${i}, root ${r}`);
  });
  let s = data.map((d) => d.toString(2).padStart(8, "0")).join("");
  const take = (k: number) => { const v = parseInt(s.slice(0, k), 2); s = s.slice(k); return v; };
  assert.equal(take(4), 4, "byte mode");
  const len = take(version < 10 ? 8 : 16);
  const text = new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from({ length: len }, () => take(8)));
  // Then a terminator, zeros up to a byte, and the two pad bytes in turn.
  s = s.slice(Math.min(4, s.length));
  s = s.slice(s.length % 8);
  for (let i = 0; s.length; i++) assert.equal(take(8), i % 2 ? 0x11 : 0xec, "padding");
  return { version, text };
}

const PEER = `[Interface]
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.99.0.2/32, 2001:db8:91e::2/128
DNS = 10.99.0.1

[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
`;

test("a peer's config reads back", () => {
  assert.equal(decode(modules(qrSvg(PEER))).text, PEER);
});

test("text outside ASCII is UTF-8", () => {
  assert.equal(decode(modules(qrSvg("dům €"))).text, "dům €");
});

test("the smallest version that fits, up to its last byte", () => {
  // Not one repeated character: a wrong order of codewords would not show.
  const text = (n: number) => Array.from({ length: n }, (_, i) => String.fromCharCode(33 + (i * 7 + (i >> 6)) % 94)).join("");
  for (const [v, [fits]] of Object.entries(SPEC)) {
    const t = text(fits);
    assert.deepEqual(decode(modules(qrSvg(t))), { version: +v, text: t });
    if (+v < 40) assert.equal(modules(qrSvg(text(fits + 1))).length, (+v + 1) * 4 + 17, `one byte more than version ${v}`);
  }
  assert.throws(() => qrSvg(text(2332)), /too long/);
});

test("`px` is the size of a module", () => {
  // Version 1: 21 modules and 4 light ones on each side.
  assert.match(qrSvg("x", 3), /width="87" height="87"/);
  assert.match(qrSvg("x"), /width="116" height="116"/);
});
