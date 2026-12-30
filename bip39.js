// BIP-39 mnemonic <-> entropy, checksum-validated. English wordlist only.
// Used by wallet mode: the user's 12/24-word seed phrase encodes entropy;
// SLIP-39 splits the entropy; recovery re-emits the mnemonic.
// SHA-256 comes from WebCrypto.

import { WORDLIST_BIP39 as BIP39_WORDS } from "./wordlist-bip39.js";

const BIP39_WORD_INDEX = new Map(BIP39_WORDS.map((w, i) => [w, i]));

async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

// mnemonic (12/15/18/21/24 words) -> entropy bytes, throws on bad word or checksum
export async function mnemonicToEntropy(mnemonic) {
  const words = mnemonic.trim().toLowerCase().split(/\s+/);
  if (![12, 15, 18, 21, 24].includes(words.length)) throw new Error("mnemonic must be 12, 15, 18, 21, or 24 words");
  const bits = words.length * 11;
  let value = 0n;
  for (const w of words) {
    const i = BIP39_WORD_INDEX.get(w);
    if (i === undefined) throw new Error(`not a BIP-39 word: "${w}"`);
    value = (value << 11n) | BigInt(i);
  }
  const entropyBits = (bits / 33) * 32; // 128/160/192/224/256
  const entropy = bip39IntBigToBytes(value >> BigInt(bits - entropyBits), entropyBits / 8);
  const checksumBits = bits - entropyBits;
  const hash = await sha256(entropy);
  let expected = 0n;
  for (let i = 0; i < checksumBits; i++) expected = (expected << 1n) | BigInt((hash[0] >> (7 - i)) & 1);
  const got = value & ((1n << BigInt(checksumBits)) - 1n);
  if (expected !== got) throw new Error("invalid mnemonic checksum — re-check every word");
  return entropy;
}

// entropy bytes -> mnemonic (the recovery path: shares → entropy → seed phrase)
export async function entropyToMnemonic(entropy) {
  if (![16, 20, 24, 28, 32].includes(entropy.length)) throw new Error("entropy must be 16–32 bytes");
  const hash = await sha256(entropy);
  const checksumBits = (entropy.length * 8) / 32; // CS = ENT/32
  const totalBits = entropy.length * 8 + checksumBits;
  let value = bip39BytesToIntBig(entropy);
  let cs = 0n;
  for (let i = 0; i < checksumBits; i++) cs = (cs << 1n) | BigInt((hash[0] >> (7 - i)) & 1);
  value = (value << BigInt(checksumBits)) | cs;
  const wordCount = Math.round(totalBits / 11);
  const words = [];
  for (let i = 0; i < wordCount; i++) {
    words.push(BIP39_WORDS[Number((value >> BigInt((wordCount - 1 - i) * 11)) & 2047n)]);
  }
  return words.join(" ");
}

function bip39BytesToIntBig(bytes) {
  let v = 0n;
  for (const b of bytes) v = (v << 8n) | BigInt(b);
  return v;
}

function bip39IntBigToBytes(value, len) {
  const out = new Uint8Array(len);
  let v = value;
  for (let i = len - 1; i >= 0; i--) { out[i] = Number(v & 0xffn); v >>= 8n; }
  if (v !== 0n) throw new Error("integer too large");
  return out;
}

export { BIP39_WORDS };
