# Shard

Client-side secret splitting. A secret — a wallet seed, a password-manager recovery key, a safe combination — becomes shares. Any threshold of them rebuilds it; fewer reveal nothing. Everything happens in your browser. No server, no account, no analytics that can see you.

**Status: launch slice shipped** — wallet + text modes live at https://shard.cideworks.com. File mode, deploy attestations and hardware-key mode follow (see the ADRs).

## What it does

- **Wallet mode** — standard SLIP-39 shares, readable by Trezor, Electrum, Sparrow, BlueWallet. Not locked to this tool.
- **Text mode** — any typed secret, split into grouped-hex shares with a checksum, printed with a QR code.
- Shares are recoverable without this site: the format spec fits in ~100 lines and is published here.

## Verify

The crypto core is small and dependency-free on purpose — what you read is what runs.

```
node --test tests/*.test.mjs
```

CI runs the same tests on every push, plus a check that no network calls exist in the code.

## Design

Product and technical design docs live with the company handbook work; decisions are dated ADRs in the Cideworks handbook repo (`decisions/2026-12-29-shard-*`).

## License

MIT
