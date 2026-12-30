// SLIP-39 implementation (Shamir's Secret Sharing for Mnemonic Codes).
// Spec: https://github.com/satoshilabs/slips/blob/master/slip-0039.md
// Cross-validated in CI against all official test vectors and, where
// available, Trezor's reference decoder (see tests/slip39-cross.test.mjs).
//
// Scope: full share decode/recovery including multi-group shares (needed for
// the test vectors and for decoding external wallets' shares). Generation is
// single-level only (one group, member threshold t-of-n) — that is what the
// UI offers in v1.
//
// Crypto primitives come from WebCrypto only (PBKDF2-HMAC-SHA256,
// HMAC-SHA256). All functions are async because of that.

import { interpolate } from "./crypto.js";

const RADIX_BITS = 10;
const RADIX = 1024;
const ID_EXP_WORDS = 2;          // 15-bit id + 1-bit extendable + 4-bit iteration exponent
const CHECKSUM_WORDS = 3;
const METADATA_WORDS = ID_EXP_WORDS + 2 + CHECKSUM_WORDS; // 7
const MIN_MNEMONIC_WORDS = METADATA_WORDS + 13;           // 20 (128-bit value)
const DIGEST_INDEX = 254;
const SECRET_INDEX = 255;
const BASE_ITERATION_COUNT = 10000;
const ROUND_COUNT = 4;
const MAX_SHARE_COUNT = 16;
const CUSTOMIZATION_ORIG = [0x73, 0x68, 0x61, 0x6d, 0x69, 0x72];                 // "shamir"
const CUSTOMIZATION_EXTENDABLE = [...CUSTOMIZATION_ORIG, 0x5f, 0x65, 0x78, 0x74, 0x65, 0x6e, 0x64, 0x61, 0x62, 0x6c, 0x65]; // "shamir_extendable"

// ---- wordlist (loaded from tests/fixtures/wordlist.txt at build; inlined via import) ----
import { WORDLIST } from "./wordlist.js";
const WORD_INDEX = new Map(WORDLIST.map((w, i) => [w, i]));

// ---- RS1024 checksum ----
const GEN = [
  0xe0e040, 0x1c1c080, 0x3838100, 0x7070200, 0xe0e0009,
  0x1c0c2412, 0x38086c24, 0x3090fc48, 0x21b1f890, 0x3f3f120,
];

function polymod(values) {
  let chk = 1;
  for (const v of values) {
    const b = chk >>> 20;
    chk = ((chk & 0xfffff) << 10) ^ v;
    for (let i = 0; i < 10; i++) {
      if ((b >> i) & 1) chk ^= GEN[i];
    }
    chk = chk >>> 0; // keep within 32 bits
  }
  return chk;
}

function createChecksum(indices, extendable) {
  const custom = extendable ? CUSTOMIZATION_EXTENDABLE : CUSTOMIZATION_ORIG;
  const values = [...custom, ...indices, 0, 0, 0];
  const mod = polymod(values) ^ 1;
  return [(mod >> 20) & 1023, (mod >> 10) & 1023, mod & 1023];
}

function verifyChecksum(indices, extendable) {
  const custom = extendable ? CUSTOMIZATION_EXTENDABLE : CUSTOMIZATION_ORIG;
  return polymod([...custom, ...indices]) === 1;
}

// ---- bit/word helpers ----
function intToWords(value, count) {
  const out = new Array(count);
  for (let i = 0; i < count; i++) out[count - 1 - i] = (value >>> 0) % RADIX, value = Math.floor(value / RADIX);
  return out;
}

// JS numbers overflow above 2^53, so big multi-word ints use BigInt.
function intToWordsBig(value, count) {
  const out = new Array(count);
  let v = value;
  for (let i = count - 1; i >= 0; i--) {
    out[i] = Number(v % BigInt(RADIX));
    v /= BigInt(RADIX);
  }
  return out;
}

function wordsToIntBig(words) {
  let v = 0n;
  for (const w of words) v = v * BigInt(RADIX) + BigInt(w);
  return v;
}

function bytesToIntBig(bytes) {
  let v = 0n;
  for (const b of bytes) v = (v << 8n) | BigInt(b);
  return v;
}

function intBigToBytes(value, len) {
  const out = new Uint8Array(len);
  let v = value;
  for (let i = len - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  if (v !== 0n) throw new Error("integer too large for byte length");
  return out;
}

const bitsToWords = (bits) => Math.ceil(bits / RADIX_BITS);

// ---- mnemonic <-> indices ----
function mnemonicToIndices(mnemonic) {
  const out = [];
  for (const raw of mnemonic.trim().toLowerCase().split(/\s+/)) {
    const i = WORD_INDEX.get(raw);
    if (i === undefined) throw new Error(`invalid mnemonic word "${raw}"`);
    out.push(i);
  }
  return out;
}

function indicesToMnemonic(indices) {
  return indices.map((i) => WORDLIST[i]).join(" ");
}

// ---- share structure ----
function decodeMnemonicShare(mnemonic) {
  const indices = mnemonicToIndices(mnemonic);
  if (indices.length < MIN_MNEMONIC_WORDS) throw new Error("invalid mnemonic length");
  const idExp = indices[0] * RADIX + indices[1];
  const identifier = idExp >>> 5;
  const extendable = Boolean((idExp >>> 4) & 1);
  const iterationExponent = idExp & 0xf;

  if (!verifyChecksum(indices, extendable)) {
    throw new Error("invalid mnemonic checksum");
  }

  const paramsInt = indices[2] * RADIX + indices[3];
  const groupIndex2 = (paramsInt >> 16) & 0xf;
  const groupThreshold = ((paramsInt >> 12) & 0xf) + 1;
  const groupCount = ((paramsInt >> 8) & 0xf) + 1;
  const memberIndex = (paramsInt >> 4) & 0xf;
  const memberThreshold = (paramsInt & 0xf) + 1;

  if (groupThreshold > groupCount) throw new Error("group threshold cannot exceed group count");

  const valueWords = indices.slice(ID_EXP_WORDS + 2, indices.length - CHECKSUM_WORDS);
  const padding = (RADIX_BITS * valueWords.length) % 16;
  if (padding > 8) throw new Error("invalid mnemonic padding");
  const valueInt = wordsToIntBig(valueWords);
  const valueByteCount = Math.ceil((RADIX_BITS * valueWords.length - padding) / 8);
  const value = intBigToBytes(valueInt, valueByteCount);

  return { identifier, extendable, iterationExponent, groupIndex: groupIndex2, groupThreshold, groupCount, memberIndex, memberThreshold, value };
}

function encodeMnemonicShare(share) {
  const { identifier, extendable, iterationExponent, groupIndex, groupThreshold, groupCount, memberIndex, memberThreshold, value } = share;
  if (iterationExponent < 0 || iterationExponent > 15) throw new Error("iteration exponent out of range");
  if (groupThreshold > groupCount) throw new Error("group threshold cannot exceed group count");
  const idExpInt = (identifier << 5) | ((extendable ? 1 : 0) << 4) | iterationExponent;
  let paramsInt = groupIndex;
  paramsInt = (paramsInt << 4) | (groupThreshold - 1);
  paramsInt = (paramsInt << 4) | (groupCount - 1);
  paramsInt = (paramsInt << 4) | memberIndex;
  paramsInt = (paramsInt << 4) | (memberThreshold - 1);
  const valueWordCount = bitsToWords(value.length * 8);
  const valueIndices = intToWordsBig(bytesToIntBig(value), valueWordCount);
  const data = [...intToWords(idExpInt, ID_EXP_WORDS), ...intToWords(paramsInt, 2), ...valueIndices];
  const checksum = createChecksum(data, extendable);
  return indicesToMnemonic([...data, ...checksum]);
}

// ---- Feistel cipher (passphrase encryption of the master secret) ----
function getSalt(identifier, extendable) {
  if (extendable) return new Uint8Array(0);
  const salt = new Uint8Array(6 + 2);
  salt.set(new TextEncoder().encode("shamir"), 0);
  salt[6] = (identifier >> 8) & 0xff;
  salt[7] = identifier & 0xff;
  return salt;
}

async function pbkdf2(passwordBytes, saltBytes, iterations, dklen) {
  const key = await crypto.subtle.importKey("raw", passwordBytes, "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: saltBytes, iterations, hash: "SHA-256" },
    key,
    dklen * 8
  );
  return new Uint8Array(bits);
}

async function roundFunction(i, passphraseBytes, e, salt, r) {
  const pw = new Uint8Array(1 + passphraseBytes.length);
  pw[0] = i;
  pw.set(passphraseBytes, 1);
  const fullSalt = new Uint8Array(salt.length + r.length);
  fullSalt.set(salt, 0);
  fullSalt.set(r, salt.length);
  return pbkdf2(pw, fullSalt, (BASE_ITERATION_COUNT << e) / ROUND_COUNT, r.length);
}

async function encrypt(masterSecret, passphrase, e, identifier, extendable) {
  if (masterSecret.length * 8 < 128) throw new Error("master secret must be at least 128 bits");
  if (masterSecret.length % 2 !== 0) throw new Error("master secret length must be even");
  const half = masterSecret.length / 2;
  let l = masterSecret.slice(0, half);
  let r = masterSecret.slice(half);
  const salt = getSalt(identifier, extendable);
  for (let i = 0; i < ROUND_COUNT; i++) {
    const f = await roundFunction(i, passphrase, e, salt, r);
    const nextL = r;
    const nextR = new Uint8Array(half);
    for (let j = 0; j < half; j++) nextR[j] = l[j] ^ f[j];
    l = nextL;
    r = nextR;
  }
  const out = new Uint8Array(masterSecret.length);
  out.set(r, 0);
  out.set(l, half);
  return out;
}

async function decrypt(ems, passphrase, e, identifier, extendable) {
  const half = ems.length / 2;
  let l = ems.slice(0, half);
  let r = ems.slice(half);
  const salt = getSalt(identifier, extendable);
  for (let i = ROUND_COUNT - 1; i >= 0; i--) {
    const f = await roundFunction(i, passphrase, e, salt, r);
    const nextL = r;
    const nextR = new Uint8Array(half);
    for (let j = 0; j < half; j++) nextR[j] = l[j] ^ f[j];
    l = nextL;
    r = nextR;
  }
  const out = new Uint8Array(ems.length);
  out.set(r, 0);
  out.set(l, half);
  return out;
}

// ---- Shamir split/recover with digest (per SLIP-0039) ----
function xorBytes(a, b) {
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i];
  return out;
}

async function createDigest(randomPart, secret) {
  const key = await crypto.subtle.importKey("raw", randomPart, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, secret));
  return mac.slice(0, 4);
}

async function splitSecret(threshold, shareCount, secret) {
  if (threshold < 1 || threshold > shareCount || shareCount > MAX_SHARE_COUNT) {
    throw new Error("invalid threshold/share count");
  }
  if (threshold === 1) {
    const out = [];
    for (let i = 0; i < shareCount; i++) out.push({ index: i, data: secret.slice() });
    return out;
  }
  const randomShareCount = threshold - 2;
  const randomPart = crypto.getRandomValues(new Uint8Array(secret.length - 4));
  const digest = await createDigest(randomPart, secret);
  const base = [];
  for (let i = 0; i < randomShareCount; i++) {
    base.push({ x: i, y: crypto.getRandomValues(new Uint8Array(secret.length)) });
  }
  const digestData = new Uint8Array(4 + randomPart.length);
  digestData.set(digest, 0);
  digestData.set(randomPart, 4);
  base.push({ x: DIGEST_INDEX, y: digestData });
  base.push({ x: SECRET_INDEX, y: secret });
  // Members are shares 0..shareCount-1 interpolated from the base points;
  // the digest (254) and secret (255) points exist only in the polynomial.
  const shares = [];
  for (let i = 0; i < shareCount; i++) {
    shares.push({ index: i, data: i < randomShareCount ? base[i].y.slice() : interpolate(base, i) });
  }
  return shares;
}

async function recoverSecret(threshold, shares) {
  if (threshold === 1) return shares[0].data;
  const points = shares.map((s) => ({ x: s.index, y: s.data }));
  const secret = interpolate(points, SECRET_INDEX);
  const digestShare = interpolate(points, DIGEST_INDEX);
  const digest = digestShare.slice(0, 4);
  const randomPart = digestShare.slice(4);
  const expected = await createDigest(randomPart, secret);
  for (let i = 0; i < 4; i++) {
    if (digest[i] !== expected[i]) throw new Error("invalid digest of the shared secret");
  }
  return secret;
}

// ---- public API ----

/**
 * Split a master secret (16 or 32 bytes, even length, ≥128 bits) into
 * a single group with t-of-n member shares. Passphrase is a printable-ASCII
 * string (may be empty). Iteration exponent defaults to 1 (20000 PBKDF2 rounds).
 */
export async function generateMnemonics(masterSecret, t, n, passphrase = "", { extendable = true, iterationExponent = 1 } = {}) {
  if (t < 1 || t > n || n > MAX_SHARE_COUNT) throw new Error("invalid threshold/share count");
  if (t === 1 && n > 1) throw new Error("member threshold 1 with multiple members is not allowed by SLIP-39");
  const pwBytes = new TextEncoder().encode(passphrase);
  if (passphrase.length && !passphrase.split("").every((c) => c.charCodeAt(0) >= 32 && c.charCodeAt(0) <= 126)) {
    throw new Error("passphrase must contain only printable ASCII characters");
  }
  const identifier = (crypto.getRandomValues(new Uint16Array(1))[0]) & 0x7fff;
  const ems = await encrypt(masterSecret, pwBytes, iterationExponent, identifier, extendable);
  const groupShares = await splitSecret(1, 1, ems); // one group, group threshold 1
  const memberShares = await splitSecret(t, n, groupShares[0].data);
  return memberShares.map((s) =>
    encodeMnemonicShare({
      identifier, extendable, iterationExponent,
      groupIndex: 0, groupThreshold: 1, groupCount: 1,
      memberIndex: s.index, memberThreshold: t, value: s.data,
    })
  );
}

/**
 * Combine mnemonic shares into the master secret. Accepts shares of any
 * group structure (external wallets may produce multi-group backups).
 */
export async function combineMnemonics(mnemonics, passphrase = "") {
  if (!mnemonics.length) throw new Error("no mnemonics provided");
  const decoded = mnemonics.map((m) => decodeMnemonicShare(m));
  const common = new Set(decoded.map((s) => `${s.identifier}|${s.extendable}|${s.iterationExponent}|${s.groupThreshold}|${s.groupCount}`));
  if (common.size !== 1) throw new Error("mnemonics do not share the same identifier or parameters");

  const groups = new Map();
  for (const s of decoded) {
    if (!groups.has(s.groupIndex)) groups.set(s.groupIndex, []);
    const g = groups.get(s.groupIndex);
    if (g.some((x) => x.memberIndex === s.memberIndex)) throw new Error("duplicate share index");
    g.push(s);
  }
  const params = decoded[0];
  if (groups.size !== params.groupThreshold) {
    throw new Error(`expected ${params.groupThreshold} groups, got ${groups.size}`);
  }
  const groupShares = [];
  for (const [groupIndex, members] of groups) {
    const mt = members[0].memberThreshold;
    if (members.length !== mt) {
      throw new Error(`expected ${mt} mnemonics for group ${groupIndex}, got ${members.length}`);
    }
    const value = await recoverSecret(mt, members.map((s) => ({ index: s.memberIndex, data: s.value })));
    groupShares.push({ index: groupIndex, data: value });
  }
  const ciphertext = await recoverSecret(params.groupThreshold, groupShares);
  const pwBytes = new TextEncoder().encode(passphrase);
  return decrypt(ciphertext, pwBytes, params.iterationExponent, params.identifier, params.extendable);
}

export { mnemonicToIndices, indicesToMnemonic, verifyChecksum, createChecksum };
