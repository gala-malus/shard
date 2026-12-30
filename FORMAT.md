# Shard share format v1 (generic/text shares)

> Purpose: specify the generic (non-wallet) share format so any programmer can re-implement recovery in about a hundred lines. This document is the no-lock-in guarantee: if this site disappears, shares still work.

Wallet shares are ordinary SLIP-39 (see the official spec) — not covered here.

## Binary layout

A share is a byte string:

```
offset  size  field
0       4     magic: ASCII "SHRD" (0x53 0x48 0x52 0x44)
4       1     version: 0x01
5       1     mode: 0x01 = text share, 0x02 = file-key share (reserved)
6       1     threshold t (2..16)
7       1     share count n (2..16)
8       1     share index (1..n; 0 is reserved: f(0) = secret)
9       v     payload (v bytes, all shares in one split have equal v)
9+v     2     checksum: CRC-16/CCITT-FALSE over bytes 0..(9+v-1), big-endian
```

Total length: 11 + v bytes.

## Payload semantics

The secret is a byte string S of length L (v == L). Shares are evaluations of
a random polynomial over GF(2^8) (irreducible polynomial x^8 + x^4 + x^3 + x + 1):

- One polynomial f_i per secret byte i, of degree t-1, with f_i(0) = S[i].
- Share j's payload = [ f_1(j), f_2(j), …, f_L(j) ].
- Recovery: with any t shares (distinct indices j in 1..n), Lagrange-interpolate
  each byte polynomial at 0. Byte arithmetic is standard GF(2^8) with log/exp
  tables over 0x11b.

## Text encoding

Shares are written as uppercase hex in groups of 4 characters separated by `-`
(e.g. `5348-5244-0101-0305-…`). Whitespace and lowercase are accepted on input.
The checksum lets a mistyped share fail loudly at decode time.

## QR codes

Each share's text encoding is rendered as a QR code (byte mode, ECC level M).
The QR contains exactly the share text, nothing else.

## Reference implementation

`crypto.js` (Shamir over GF(2^8)) and `format.js` (this format) in the repo
root — together under 200 lines, no dependencies.
