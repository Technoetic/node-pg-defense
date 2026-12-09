# v0.15.1 — review fixes for control 49

Follow-up to v0.15.0 after an independent review of the analyzer diff. No control-count change (49), no CLI change.

## Fixed

- **Multi-line group pin missed.** `const ecdhCurve =` / newline / `'X25519:prime256v1';` and the same shape inside objects were not recognised as an explicit classical group list. The assignment pattern now tolerates a line break before the value, and the non-AST fallback gained the same check.
- **Non-AST fallback (JSX/TSX, unparsable files) lost control 49 and 40 state.** The line-based path now declares its own `reportedChainSigOnce`/`reportedWebCryptoOnce`, reports the custom `checkServerIdentity`, the classical group pin, and the missing out-of-band group proof, so a `.tsx` file no longer yields fewer findings than the same file as `.ts`.
- **"PQC groups configured" was too broad.** A module whose only ML-KEM mention was a hash name (`createHash('ml-kem-768')`) triggered "hybrid groups configured but no ecdhCurve/ssl_groups pinned". It now requires an actual RFC 10024 group name.
- **WebCrypto decapsulate counting.** The multi-decapsulate finding counted distinct receiver names (so `crypto.subtle` twice looked like one use). It now counts call sites.
- **raw-public export line.** The finding is reported at the `format` property, not at the `createPublicKey` line.

## Tests

- The new suite no longer carries a debug `console.log`, and three assertions that passed vacuously (multi-decapsulate, HSS with an allowlist, ordering of the first control-49 finding) now assert the finding they name. A split-line group assignment and the TSX fallback path are covered.

## Verification

`node --test` — 352 tests, 0 failures. `check-doc-parity --json` — pass. `verify-pqc.cjs --runtime --kat --json` — pass.
