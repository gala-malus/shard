import { test } from "node:test";
import assert from "node:assert/strict";
import { split, combine, gfMul } from "../crypto.js";
import { encodeShare, decodeShare } from "../format.js";

test("GF(2^8): a*1 = a, a*0 = 0, a*(b+c) = a*b + a*c", () => {
  for (let a = 0; a < 256; a += 17) {
    assert.equal(gfMul(a, 1), a);
    assert.equal(gfMul(a, 0), 0);
    for (let b = 0; b < 256; b += 19)
      for (let c = 0; c < 256; c += 23)
        assert.equal(gfMul(a, b ^ c), gfMul(a, b) ^ gfMul(a, c));
  }
});

test("split/combine round-trip for every subset of size t", () => {
  const secret = new TextEncoder().encode("correct horse battery staple");
  for (const [t, n] of [[2, 3], [3, 5], [2, 2], [5, 5]]) {
    const shares = split(secret, t, n);
    // all combinations of exactly t shares must recover the secret
    const combos = combinations(shares, t);
    for (const combo of combos) {
      assert.deepEqual(combine(combo), secret);
    }
  }
});

test("fewer than t shares do not recover the secret", () => {
  const secret = crypto.getRandomValues(new Uint8Array(32));
  const shares = split(secret, 3, 5);
  const wrong = combine(shares.slice(0, 2));
  assert.notDeepEqual(wrong, secret);
});

test("duplicate index and length mismatch are rejected", () => {
  const shares = split(new Uint8Array([1, 2, 3, 4]), 2, 3);
  assert.throws(() => combine([shares[0], shares[0]]), /bad share index/);
  const bad = { index: 9, data: new Uint8Array([1, 2]) };
  assert.throws(() => combine([shares[0], bad]), /length mismatch/);
});

test("share format: encode/decode round-trip and checksum catches typos", () => {
  const shares = split(new TextEncoder().encode("R4 L22 R7"), 2, 3);
  const text = encodeShare({ mode: 1, t: 2, n: 3, index: shares[0].index, data: shares[0].data });
  assert.match(text, /^([0-9A-F]{4}-)+[0-9A-F]{1,4}$/);
  const back = decodeShare(text);
  assert.equal(back.mode, 1);
  assert.deepEqual(back.data, shares[0].data);
  // flip one hex char → checksum must fail loudly
  const tampered = text.replace(/[0-9A-F]/, (c) => (c === "A" ? "B" : "A"));
  assert.throws(() => decodeShare(tampered), /checksum mismatch/);
});

test("full flow: text secret → shares → grouped hex → recover from any t", () => {
  const secret = new TextEncoder().encode("A3-SECRET-KEY-EXAMPLE");
  const shares = split(secret, 2, 3);
  const slips = shares.map((s) => encodeShare({ mode: 1, t: 2, n: 3, index: s.index, data: s.data }));
  const recovered = combine([decodeShare(slips[0]), decodeShare(slips[2])].map((d) => ({ index: d.index, data: d.data })));
  assert.equal(new TextDecoder().decode(recovered), "A3-SECRET-KEY-EXAMPLE");
});

function combinations(arr, k) {
  const out = [];
  (function rec(start, acc) {
    if (acc.length === k) return out.push(acc.slice());
    for (let i = start; i < arr.length; i++) { acc.push(arr[i]); rec(i + 1, acc); acc.pop(); }
  })(0, []);
  return out;
}
