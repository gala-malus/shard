// Dev tool: converts tests/fixtures/bip39-english.txt into wordlist-bip39.js.
import { readFileSync, writeFileSync } from "node:fs";
const words = readFileSync(new URL("./fixtures/bip39-english.txt", import.meta.url), "utf8").trim().split("\n");
if (words.length !== 2048) throw new Error(`expected 2048 words, got ${words.length}`);
writeFileSync(
  new URL("../wordlist-bip39.js", import.meta.url),
  `// BIP-39 English wordlist (2048 words), from bitcoin/bips bip-0039/english.txt.\n` +
  `// Do not edit.\n` +
  `export const WORDLIST_BIP39 = ${JSON.stringify(words)};\n`
);
console.log("wordlist-bip39.js written:", words.length, "words");
