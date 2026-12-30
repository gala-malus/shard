import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { mnemonicToEntropy, entropyToMnemonic } from "../bip39.js";

const vectors = JSON.parse(readFileSync(new URL("./fixtures/bip39-vectors.json", import.meta.url), "utf8")).english;

test("BIP-39 official vectors: entropy -> mnemonic and mnemonic -> entropy", async () => {
  for (const [entropyHex, mnemonic] of vectors) {
    const back = await entropyToMnemonic(hexToBytes(entropyHex));
    assert.equal(back, mnemonic);
    const entropy = await mnemonicToEntropy(mnemonic);
    assert.equal(Buffer.from(entropy).toString("hex"), entropyHex);
  }
});

test("rejects bad checksum", async () => {
  const words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon".split(" ");
  words[0] = "zoo"; // valid word, broken checksum
  await assert.rejects(() => mnemonicToEntropy(words.join(" ")), /checksum/);
});

function hexToBytes(hex) { return new Uint8Array(hex.match(/../g).map((h) => parseInt(h, 16))); }
