import { test } from "node:test";
import assert from "node:assert/strict";
import { mnemonicToEntropy, entropyToMnemonic } from "../bip39.js";
import { generateMnemonics, combineMnemonics } from "../slip39.js";

test("wallet flow: seed phrase -> shares -> any t shares -> same seed phrase", async () => {
  const seedPhrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
  const entropy = await mnemonicToEntropy(seedPhrase);
  const shares = await generateMnemonics(entropy, 2, 3, "hunter2");
  assert.equal(shares.length, 3);
  const recovered = await combineMnemonics([shares[0], shares[2]], "hunter2");
  assert.equal(await entropyToMnemonic(recovered), seedPhrase);
  // wrong passphrase must not yield the original seed phrase (silent garbage — UI must warn)
  const wrong = await combineMnemonics([shares[0], shares[1]], "wrong");
  assert.notEqual(await entropyToMnemonic(wrong), seedPhrase);
});
