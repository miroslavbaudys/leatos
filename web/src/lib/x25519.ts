// X25519 key pairs in the browser (WireGuard peers).
// ---- WireGuard keys in the browser (docs/wireguard.md §7): X25519 (RFC
// 7748) over BigInt, since WebCrypto's X25519 needs a secure context and
// this page is plain HTTP on the LAN. Not constant time: it runs once per
// new peer, in the admin's own browser.
const X_P = 2n ** 255n - 19n;
const xmod = (a: bigint) => { const r = a % X_P; return r >= 0n ? r : r + X_P; };
function xpow(b: bigint, e: bigint) { let r = 1n; b = xmod(b); while (e > 0n) { if (e & 1n) r = r * b % X_P; b = b * b % X_P; e >>= 1n; } return r; }
function x25519(k, u) {
  const kc = Uint8Array.from(k); kc[0] &= 248; kc[31] &= 127; kc[31] |= 64;
  let s = 0n; for (let i = 31; i >= 0; i--) s = (s << 8n) | BigInt(kc[i]);
  let x1 = 0n; for (let i = 31; i >= 0; i--) x1 = (x1 << 8n) | BigInt(i === 31 ? u[i] & 127 : u[i]);
  let x2 = 1n, z2 = 0n, x3 = x1, z3 = 1n, swap = 0n;
  for (let t = 254; t >= 0; t--) {
    const kt = (s >> BigInt(t)) & 1n;
    swap ^= kt;
    if (swap) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }
    swap = kt;
    const A = xmod(x2 + z2), AA = A * A % X_P, B = xmod(x2 - z2), BB = B * B % X_P, E = xmod(AA - BB);
    const C = xmod(x3 + z3), D = xmod(x3 - z3), DA = D * A % X_P, CB = C * B % X_P;
    x3 = xmod((DA + CB) ** 2n); z3 = xmod(x1 * xmod((DA - CB) ** 2n)); x2 = AA * BB % X_P; z2 = xmod(E * xmod(AA + 121665n * E));
  }
  if (swap) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }
  let r = x2 * xpow(z2, X_P - 2n) % X_P;
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) { out[i] = Number(r & 255n); r >>= 8n; }
  return out;
}
const b64bytes = (bytes) => btoa(String.fromCharCode(...bytes));
// A key pair as `wg genkey | wg pubkey` would make it (clamped private key).
export function wgKeyPair() {
  const k = crypto.getRandomValues(new Uint8Array(32));
  k[0] &= 248; k[31] = (k[31] & 127) | 64;
  const nine = new Uint8Array(32); nine[0] = 9;
  return { priv: b64bytes(k), pub: b64bytes(x25519(k, nine)) };
}
