// Dev tool: converts tests/fixtures/wordlist.txt into wordlist.js.
import { readFileSync, writeFileSync } from "node:fs";
const words = readFileSync(new URL("./fixtures/wordlist.txt", import.meta.url), "utf8")
  .trim().split("\n");
if (words.length !== 1024) throw new Error(`expected 1024 words, got ${words.length}`);
writeFileSync(
  new URL("../wordlist.js", import.meta.url),
  `// SLIP-39 English wordlist (1024 words), from satoshilabs/slips slip-0039/wordlist.txt.\n` +
  `// Do not edit. Every share ever written decodes through this list.\n` +
  `export const WORDLIST = ${JSON.stringify(words)};\n`
);
console.log("wordlist.js written:", words.length, "words");
