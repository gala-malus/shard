// Cross-validation against Trezor's reference implementation (python-shamir-mnemonic,
// vendored at tests/reference/). Both directions:
//   1. Python generates → Shard JS must recover.
//   2. Shard JS generates → Python must recover.
// Skipped (with a clear message) when python3 is unavailable.

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { generateMnemonics, combineMnemonics } from "../slip39.js";

let HAS_PY = true;
try {
  execFileSync("python3", ["-c", "import sys; sys.path.insert(0,'tests/reference'); import shamir_mnemonic"], { cwd: new URL("..", import.meta.url).pathname });
} catch {
  HAS_PY = false;
}

function py(args, input) {
  const script = `import sys, json; sys.path.insert(0, "tests/reference"); import shamir_mnemonic as sm; print(json.dumps(sm.generate_mnemonics(${args})))`;
  return JSON.parse(execFileSync("python3", ["-c", script], { cwd: new URL("..", import.meta.url).pathname, input }).toString());
}

function pyCombine(mnemonics, passphrase) {
  const script = `import sys, json; sys.path.insert(0, "tests/reference"); import shamir_mnemonic as sm
try:
  print(sm.combine_mnemonics(json.load(sys.stdin), ${JSON.stringify(passphrase)}.encode()).hex())
except Exception as e:
  print("ERR:" + str(e))`;
  return execFileSync("python3", ["-c", script], { cwd: new URL("..", import.meta.url).pathname, input: JSON.stringify(mnemonics) }).toString().trim();
}

function hexToBytes(hex) { return new Uint8Array(hex.match(/../g).map((h) => parseInt(h, 16))); }

test("cross: python-generated shares decode with shard", { skip: HAS_PY ? false : "python3 unavailable" }, async () => {
  for (const [t, n, secretLen, pass] of [[2, 3, 16, "pw"], [3, 5, 32, "TREZOR"], [2, 2, 16, ""], [5, 5, 32, "longer passphrase 123"]]) {
    const secret = crypto.getRandomValues(new Uint8Array(secretLen));
    const out = py(`1, [(${t},${n})], bytes.fromhex("${Buffer.from(secret).toString("hex")}"), ${JSON.stringify(pass)}.encode()`, "");
    const group = out[0];
    // any threshold-sized subset must work
    const recovered = await combineMnemonics(group.slice(0, t), pass);
    assert.equal(Buffer.from(recovered).toString("hex"), Buffer.from(secret).toString("hex"), `t=${t} n=${n}`);
  }
});

test("cross: shard-generated shares decode with python", { skip: HAS_PY ? false : "python3 unavailable" }, async () => {
  for (const [t, n, secretLen, pass] of [[2, 3, 16, "pw"], [3, 5, 32, "TREZOR"], [2, 2, 16, ""]]) {
    const secret = crypto.getRandomValues(new Uint8Array(secretLen));
    const mnemonics = await generateMnemonics(secret, t, n, pass);
    const result = pyCombine(mnemonics.slice(0, t), pass);
    assert.equal(result, Buffer.from(secret).toString("hex"), `t=${t} n=${n}`);
  }
});

test("cross: wrong passphrase yields identical (wrong) bytes in both implementations", { skip: HAS_PY ? false : "python3 unavailable" }, async () => {
  // SLIP-39 has no passphrase integrity check: a wrong passphrase silently
  // decrypts to garbage. The implementations must at least agree on the garbage.
  const secret = crypto.getRandomValues(new Uint8Array(16));
  const out = py(`1, [(2,3)], bytes.fromhex("${Buffer.from(secret).toString("hex")}"), b"correct"`, "");
  const group = out[0];
  const pyRes = pyCombine(group.slice(0, 2), "wrong");
  assert.ok(!pyRes.startsWith("ERR:"), "python decrypts wrong passphrase to garbage without error");
  const jsRes = await combineMnemonics(group.slice(0, 2), "wrong");
  assert.equal(Buffer.from(jsRes).toString("hex"), pyRes);
  assert.notEqual(pyRes, Buffer.from(secret).toString("hex")); // and it is NOT the real secret
});
