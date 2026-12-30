// Shamir secret sharing over GF(2^8), SLIP-39 parameters.
// Irreducible polynomial: x^8 + x^4 + x^3 + x + 1 (0x11b), same as SLIP-0039.
// Pure, dependency-free. Cross-validated in CI against Trezor's reference decoder.

const EXP = new Uint8Array(255);
const LOG = new Uint8Array(256);
(function initTables() {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x;
    LOG[x] = i;
    x ^= (x << 1) ^ (x & 0x80 ? 0x1b : 0); // multiply by x, reduce mod 0x11b
    x &= 0xff;
  }
})();

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return EXP[(LOG[a] + LOG[b]) % 255];
}

function gfDiv(a, b) {
  if (b === 0) throw new Error("division by zero in GF(2^8)");
  if (a === 0) return 0;
  return EXP[(LOG[a] - LOG[b] + 255) % 255];
}

// Evaluate polynomial (coeffs[0] = secret) at x, Horner's method.
function polyEval(coeffs, x) {
  let y = 0;
  for (let i = coeffs.length - 1; i >= 0; i--) y = gfMul(y, x) ^ coeffs[i];
  return y;
}

// Lagrange interpolation over points [{x, y: Uint8Array}] evaluated at `atX`.
// Works for any x in 1..255 (0 is the secret; 254/255 are SLIP-39's digest/secret indices).
// All points must have equal y length.
function interpolate(points, atX) {
  const len = points[0].y.length;
  const out = new Uint8Array(len);
  for (let byte = 0; byte < len; byte++) {
    let acc = 0;
    for (let i = 0; i < points.length; i++) {
      if (points[i].x === atX) { acc = points[i].y[byte]; break; }
      let num = 1, den = 1;
      for (let j = 0; j < points.length; j++) {
        if (i === j) continue;
        num = gfMul(num, points[j].x ^ atX);            // (atX - x_j)
        den = gfMul(den, points[i].x ^ points[j].x);    // (x_i - x_j)
      }
      acc ^= gfMul(points[i].y[byte], gfDiv(num, den));
    }
    out[byte] = acc;
  }
  return out;
}

function randomBytes(n) {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return b;
}

/**
 * Split `secret` (Uint8Array) into n shares with threshold t.
 * Share x-coordinates are 1..n (0 is reserved: f(0) = secret).
 * Returns [{index, data}] where data has the same length as secret.
 */
function split(secret, t, n) {
  if (!(secret instanceof Uint8Array) || secret.length === 0) throw new Error("secret must be non-empty bytes");
  if (t < 2 || t > n || n > 16) throw new Error("require 2 ≤ t ≤ n ≤ 16");
  // one polynomial per secret byte, shared by all shares: f(0) = secret
  const coeffs = [secret];
  for (let d = 1; d < t; d++) coeffs.push(randomBytes(secret.length));
  const shares = [];
  const col = new Uint8Array(t);
  for (let x = 1; x <= n; x++) {
    const data = new Uint8Array(secret.length);
    for (let b = 0; b < secret.length; b++) {
      for (let d = 0; d < t; d++) col[d] = coeffs[d][b];
      data[b] = polyEval(col, x);
    }
    shares.push({ index: x, data });
  }
  return shares;
}

/**
 * Recover the secret from at least t shares: [{index, data}].
 * Throws if shares disagree in length or carry duplicate indices.
 */
function combine(shares) {
  if (shares.length < 2) throw new Error("need at least 2 shares");
  const len = shares[0].data.length;
  const seen = new Set();
  const points = shares.map((s) => {
    if (s.data.length !== len) throw new Error("share length mismatch");
    if (seen.has(s.index) || s.index < 1 || s.index > 255) throw new Error("bad share index");
    seen.add(s.index);
    return { x: s.index, y: s.data };
  });
  return interpolate(points, 0);
}

export { gfMul, gfDiv, split, combine, interpolate };
