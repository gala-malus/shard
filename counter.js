// Count-only usage signal. See ADR 2026-12-29 (cideworks/decisions):
// sends exactly {mode, week} ONCE, at mode selection, before any secret is
// entered. The Worker strips IP/UA/headers; aggregates only. No cookies, no
// identifiers, no other events — ever. Disclosed on verify.html.
// This is the ONLY network request in the entire codebase.
// If the endpoint is unreachable or the network is cut, this fails silently
// and the tool works exactly the same.

const ENDPOINT = "https://shard-count.gala-malus.workers.dev/mode";

export function countMode(mode) {
  try {
    const week = Math.floor(Date.now() / 604800000); // aggregate bucket only
    const body = JSON.stringify({ mode, week });
    fetch(ENDPOINT, {
      method: "POST",
      body,
      keepalive: true,
      mode: "cors",
    }).catch(() => {}); // never surfaces an error; never blocks the UI
  } catch {
    // no-op offline
  }
}
