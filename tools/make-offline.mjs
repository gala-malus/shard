// Dev tool: builds offline.html — a single-file build with all JS and CSS
// inlined. Ship it in each release so the tool runs from a USB stick forever.
import { readFileSync, writeFileSync } from "node:fs";

const read = (f) => readFileSync(new URL("../" + f, import.meta.url), "utf8");

function inlineScripts(html) {
  return html.replace(/<script type="module" src="([^"]+)"><\/script>/g, (_, src) => {
    let code = read(src);
    // rewrite internal imports to inline module references via data URLs is not
    // possible for module graphs; instead concatenate in dependency order.
    return `<script type="module">${code}</script>`;
  });
}

// Simpler, robust approach: build one module that inlines everything in order.
const order = ["crypto.js", "format.js", "wordlist.js", "wordlist-bip39.js", "slip39.js", "bip39.js", "tools/qrcodegen.js", "counter.js"];
let bundle = "";
function deimport(code) {
  // "import { A as B, C } from './x.js';" → bindings already in scope, but
  // aliased names need a local alias line so the rest of the code compiles.
  return code.replace(/^import\s*\{([^}]*)\}\s*from\s*['"][^'"]+['"];?\s*$/gm, (_, names) => {
    return names.split(",").map((n) => {
      const m = n.trim().match(/^(\w+)\s+as\s+(\w+)$/);
      return m ? `const ${m[2]} = ${m[1]};` : "";
    }).filter(Boolean).join("\n");
  }).replace(/^import\s+.*$/gm, "");
}

for (const f of order) {
  bundle += `\n/* ==== ${f} ==== */\n` + deimport(read(f))
    .replace(/^export \{[^}]*\};?$/gm, "")
    .replace(/^export (async function|function|const|class)/gm, "$1");
}
const appCode = deimport(read("app.js"));

const html = read("index.html")
  .replace(/<script type="module" src="app\.js"><\/script>/, `<script>${bundle}\n${appCode}</script>`)
  .replace(/<link rel="stylesheet" href="styles.css">/, `<style>\n${read("styles.css")}\n</style>`)
  // single-file build: scripts/styles are inline, so the CSP must allow
  // 'unsafe-inline' for them — but still no external origins, no network.
  .replace(/content="default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'"/,
           `content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'"`)
  .replace("Shard — split a secret", "Shard (offline copy)");

writeFileSync(new URL("../offline.html", import.meta.url), html);
console.log("offline.html written,", html.length, "bytes");
