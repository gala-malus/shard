// SLIP-39 conformance: every official test vector.
// Success vectors must recover the expected master secret with passphrase "TREZOR";
// failure vectors must throw.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { combineMnemonics } from "../slip39.js";

const vectors = JSON.parse(readFileSync(new URL("./fixtures/vectors.json", import.meta.url), "utf8"));
const PASSPHRASE = "TREZOR";

for (const [i, [title, mnemonics, expected, xprv]] of vectors.entries()) {
  const success = expected.length > 0 && /^[0-9a-f]+$/.test(expected);
  test(`${String(i + 1).padStart(2, "0")}. ${title}`, async () => {
    if (!success) {
      await assertThrows(() => combineMnemonics(mnemonics, PASSPHRASE), title);
    } else {
      const secret = await combineMnemonics(mnemonics, PASSPHRASE);
      assert.equal(Buffer.from(secret).toString("hex"), expected);
    }
  });
}

async function assertThrows(fn) {
  try {
    await fn();
  } catch (e) {
    return; // expected — failure vectors must not produce a secret
  }
  assert.fail("expected an error for a failure vector, but recovery succeeded");
}
