// Cache-on-first-load so the tool works offline after the first visit.
// Bump CACHE whenever any asset changes (styles.css is not content-hashed).
const CACHE = "shard-v2";
const ASSETS = [
  "./", "index.html", "verify.html", "styles.css",
  "app.js", "counter.js", "crypto.js", "format.js", "slip39.js", "bip39.js",
  "wordlist.js", "wordlist-bip39.js", "tools/qrcodegen.js",
];

self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(ASSETS)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", (e) => {
  e.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});

self.addEventListener("fetch", (e) => {
  if (new URL(e.request.url).origin !== location.origin) return; // never intercept cross-origin (counter)
  e.respondWith(
    caches.match(e.request, { ignoreSearch: true }).then((cached) =>
      cached || fetch(e.request).then((res) => {
        const copy = res.clone();
        caches.open(CACHE).then((c) => c.put(e.request, copy));
        return res;
      })
    )
  );
});
