// Shard UI. Everything client-side; the only network call in this codebase is
// the count-only mode event in counter.js (documented on verify.html).

import { split, combine } from "./crypto.js";
import { encodeShare, decodeShare } from "./format.js";
import { generateMnemonics, combineMnemonics } from "./slip39.js";
import { mnemonicToEntropy, entropyToMnemonic } from "./bip39.js";
import { qrcodegen } from "./tools/qrcodegen.js";
import { countMode } from "./counter.js";

const $ = (id) => document.getElementById(id);
const show = (id) => $(id).classList.remove("hidden");
const hide = (id) => $(id).classList.add("hidden");

// ---- screen navigation ----
function goHome() {
  for (const s of document.querySelectorAll(".screen")) s.classList.add("hidden");
  show("home");
  clearAll();
}
document.querySelectorAll("[data-back]").forEach((b) => b.addEventListener("click", goHome));
$("go-split").addEventListener("click", () => { hide("home"); show("split"); });
$("go-recover").addEventListener("click", () => { hide("home"); show("recover"); });

// ---- split: mode toggle ----
let splitMode = "wallet";
for (const btn of document.querySelectorAll("#split .mode")) {
  btn.addEventListener("click", () => {
    splitMode = btn.dataset.mode;
    document.querySelectorAll("#split .mode").forEach((b) => b.classList.toggle("active", b === btn));
    $("mode-help").textContent = splitMode === "wallet"
      ? "Your 12–24 word BIP-39 seed phrase. It will be split into standard SLIP-39 shares that Trezor, Electrum, Sparrow and BlueWallet can read directly."
      : "Any secret text — a password-manager key, a safe combination, a document password. Split into Shard shares (grouped hex with a checksum).";
    $("passphrase-field").classList.toggle("hidden", splitMode === "text");
    // reset the threshold pickers to the mode's defaults
    fillThresholds(splitMode === "wallet" ? 3 : 3, 5);
  });
}

// ---- threshold pickers ----
function fillThresholds(t, n) {
  const sel = $("threshold"), cnt = $("sharecount");
  sel.innerHTML = ""; cnt.innerHTML = "";
  for (let i = 2; i <= 16; i++) sel.add(new Option(String(i), String(i)));
  for (let i = 2; i <= 16; i++) cnt.add(new Option(String(i), String(i)));
  sel.value = String(Math.min(t, n));
  cnt.value = String(n);
  updateThresholdHelp();
}
function updateThresholdHelp() {
  const t = +$("threshold").value, n = +$("sharecount").value;
  if (t > n) $("threshold").value = String(n);
  const T = +$("threshold").value;
  $("threshold-help").textContent =
    `${T} of ${n}: any ${T} slips rebuild the secret; ${T - 1} or fewer reveal nothing.`;
}
$("threshold").addEventListener("change", updateThresholdHelp);
$("sharecount").addEventListener("change", () => { if (+$("threshold").value > +$("sharecount").value) $("threshold").value = $("sharecount").value; updateThresholdHelp(); });
fillThresholds(2, 3);

// ---- splitting ----
$("do-split").addEventListener("click", async () => {
  const secretText = $("secret").value.trim();
  const t = +$("threshold").value, n = +$("sharecount").value;
  const err = $("secret-error");
  hide("secret-error");
  if (!secretText) { err.textContent = "Enter a secret first."; show("secret-error"); return; }

  const passphrase = $("passphrase").value;
  countMode(splitMode === "wallet" ? "wallet" : "text");

  try {
    let slips;
    if (splitMode === "wallet") {
      const entropy = await mnemonicToEntropy(secretText);
      const mnemonics = await generateMnemonics(entropy, t, n, passphrase);
      slips = mnemonics.map((m, i) => ({ kind: "slip39", text: m, index: i }));
    } else {
      const bytes = new TextEncoder().encode(secretText);
      const shares = split(bytes, t, n);
      slips = shares.map((s) => ({
        kind: "hex",
        text: encodeShare({ mode: 1, t, n, index: s.index, data: s.data }),
        index: s.index,
      }));
    }
    renderSlips(slips, t, n, passphrase);
    show("split-result");
  } catch (e) {
    err.textContent = e.message;
    show("secret-error");
  }
});

function renderSlips(slips, t, n, passphrase) {
  const box = $("slips");
  box.innerHTML = "";
  const isWallet = splitMode === "wallet";
  const passLine = isWallet && passphrase
    ? `<p class="warn">Passphrase used: printed on the next line — store it separately from at least one share.</p>
       <p class="share-body">passphrase: ${escapeHtml(passphrase)}</p>`
    : "";
  slips.forEach((s, i) => {
    const el = document.createElement("div");
    el.className = "slip";
    el.innerHTML = `
      <h4>Share ${i + 1} of ${n}</h4>
      <p class="note">Rebuild the secret with any <strong>${t}</strong> of these ${n} slips. This slip alone reveals nothing.</p>
      ${passLine}
      <p class="share-body">${escapeHtml(s.text)}</p>
      <canvas id="qr-${i}"></canvas>
      <p class="finder">Found a slip? This is one share of a split secret. Do not act on it alone — collect the number of slips stated above and enter them at ${location.origin}.</p>
      ${isWallet ? "" : `<p class="warn">This is NOT a wallet seed — do not enter it into a hardware wallet.</p>`}
    `;
    box.appendChild(el);
    drawQR(el.querySelector("canvas"), s.text);
  });
}

function drawQR(canvas, text) {
  const qr = qrcodegen.QrCode.encodeText(text, qrcodegen.QrCode.Ecc.MEDIUM);
  const scale = Math.max(2, Math.floor(220 / qr.size));
  canvas.width = (qr.size + 4) * scale;
  canvas.height = canvas.width;
  const ctx = canvas.getContext("2d");
  ctx.fillStyle = "#fff";
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = "#000";
  for (let y = 0; y < qr.size; y++) {
    for (let x = 0; x < qr.size; x++) {
      if (qr.getModule(x, y)) ctx.fillRect((x + 2) * scale, (y + 2) * scale, scale, scale);
    }
  }
}

$("print-slips").addEventListener("click", () => window.print());
$("clear-split").addEventListener("click", clearAll);

// ---- recovery ----
let recoverMode = "wallet";
for (const btn of document.querySelectorAll("#recover .mode")) {
  btn.addEventListener("click", () => {
    recoverMode = btn.dataset.mode;
    document.querySelectorAll("#recover .mode").forEach((b) => b.classList.toggle("active", b === btn));
    $("recover-passphrase-field").classList.toggle("hidden", recoverMode === "text");
    $("shares-label").textContent = recoverMode === "wallet"
      ? "Paste the SLIP-39 share phrases, one per line"
      : "Paste the Shard hex shares, one per line";
  });
}

$("do-recover").addEventListener("click", async () => {
  const lines = $("shares-input").value.trim().split(/\n+/).map((l) => l.trim()).filter(Boolean);
  const err = $("recover-error");
  hide("recover-error"); hide("recover-result");
  const passphrase = $("recover-passphrase").value;
  try {
    if (recoverMode === "wallet") {
      if (lines.length < 2) throw new Error("Paste at least the threshold number of share phrases, one per line.");
      const secret = await combineMnemonics(lines, passphrase);
      const seedPhrase = await entropyToMnemonic(secret);
      showRecovery(seedPhrase, "This is your seed phrase. Enter it in a compatible wallet.");
    } else {
      if (lines.length < 2) throw new Error("Paste at least the threshold number of hex shares, one per line.");
      const decoded = lines.map((l) => decodeShare(l));
      const t = decoded[0].t;
      if (decoded.length < t) throw new Error(`This is a ${t}-of-${decoded[0].n} split — you gave ${decoded.length} shares.`);
      if (decoded.some((d) => d.t !== decoded[0].t || d.n !== decoded[0].n || d.mode !== decoded[0].mode)) {
        throw new Error("These shares are not from the same split.");
      }
      const secret = combine(decoded.map((d) => ({ index: d.index, data: d.data })));
      showRecovery(new TextDecoder().decode(secret), "Note: shares of physical combinations (safes, dials) are low-entropy — a found share alone is not enough, but keep slips safe anyway.");
    }
  } catch (e) {
    err.textContent = e.message;
    show("recover-error");
  }
});

function showRecovery(text, note) {
  $("recovered-secret").textContent = text;
  $("recover-note").textContent = note;
  show("recover-result");
}

$("copy-secret").addEventListener("click", async () => {
  await navigator.clipboard.writeText($("recovered-secret").textContent);
  $("copy-secret").textContent = "Copied";
  setTimeout(() => ($("copy-secret").textContent = "Copy"), 1500);
});
$("clear-recover").addEventListener("click", clearAll);

function clearAll() {
  $("secret").value = ""; $("passphrase").value = ""; $("shares-input").value = ""; $("recover-passphrase").value = "";
  $("slips").innerHTML = ""; $("recovered-secret").textContent = "";
  hide("split-result"); hide("recover-result"); hide("recover-error"); hide("secret-error");
  $("copy-secret").textContent = "Copy";
  // reset modes to wallet (the default) and re-apply toggle state
  splitMode = "wallet"; recoverMode = "wallet";
  document.querySelectorAll("#split .mode").forEach((b) => b.classList.toggle("active", b.dataset.mode === "wallet"));
  document.querySelectorAll("#recover .mode").forEach((b) => b.classList.toggle("active", b.dataset.mode === "wallet"));
  $("mode-help").textContent = "Your 12–24 word BIP-39 seed phrase. It will be split into standard SLIP-39 shares that Trezor, Electrum, Sparrow and BlueWallet can read directly.";
  $("passphrase-field").classList.remove("hidden");
  $("recover-passphrase-field").classList.remove("hidden");
  $("shares-label").textContent = "Paste the SLIP-39 share phrases, one per line";
  fillThresholds(2, 3);
}

function escapeHtml(s) {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

// ---- service worker (offline capability) ----
if ("serviceWorker" in navigator && location.protocol === "https:") {
  navigator.serviceWorker.register("sw.js").catch(() => {});
}
