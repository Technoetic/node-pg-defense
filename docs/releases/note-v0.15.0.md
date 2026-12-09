# v0.15.0 — control 49: PQC trust anchor, hybrid chain and key-exchange group pinning

**48 → 49 controls.** Category 10 ("PQC transition and crypto agility") gains one item; controls 40, 41, 42 and 47 gain checks. No runtime dependencies, no new CLI flags.

## New control

| ID | Control | Why |
| --- | --- | --- |
| 49 | PQC trust anchor / hybrid chain and key-exchange group pin | `draft-ietf-uta-pqc-app` §6.5: a PQ leaf under a classical CA is only half PQ. A pinned group list that is classical-only, or a group option with no out-of-band proof, leaves the hop classical even with PQC options set. |

Control 49 reports, once per module:
- an explicit group list whose tokens are all classical (`ecdhCurve`, `ssl_groups`, `sslGroups`, object literal or `ssl_groups = '…'` assignment), including PostgreSQL 18/19's default `X25519:prime256v1`;
- hybrid groups referenced while no group option is pinned anywhere in the repository;
- a pinned hybrid group with no out-of-band proof reference (`socket.getEphemeralKeyInfo`, `openssl s_client -groups`, `ssl_exporter serverinfo`) — `pg_stat_ssl` has no key-exchange group column, so a SQL-only "PQC verified" claim cannot show the negotiated group;
- stateful hash-based key material (HSS/XMSS/LMS) with no chain signature-family allowlist (`signatureAlgorithmOid`, `signature_algorithms_cert`, `checkIssued`).

## Strengthened controls

- **40** — a custom `checkServerIdentity` override (it can return `undefined` and skip hostname verification).
- **41** — WebCrypto `subtle.encapsulate`/`decapsulate` (needs `subtle.supports()` and an HKDF combiner), `raw-public` export of ML-KEM/ML-DSA keys (Node exports ML-KEM as `spki`; raw bytes come from `subtle.getPublicKey()`), and a PQC algorithm passed to `createHash`/`createHmac`.
- **42** — a literal AEAD nonce shorter than 96 bits (NIST SP 800-38D §8): GCM accepts any length, so an 8- or 10-byte mistake passed silently.
- **47** — ssh-agent signing on a PQC signature path (agent key search order can return a classical-key agent) and stateful HSS/XMSS use without a persisted OTS ledger.

## Fixed defects in the existing analyzer

- `STATEFUL_HBS_RE` had no `i` flag while every alternative was case-sensitive: lowercase `xmss`/`hss`/`lms` never matched, so control 47's stateful-hash checks never fired for common spellings.
- `isStaticIvNode` called `fixedTokenValue`, which concatenates **every** argument: `Buffer.from(secret, 'utf8')` measured 20 "characters", so the "static literal IV" finding stopped firing for 16-byte literals.
- The AST walker had a hidden 64-node depth-first limit: one `tls.connect({ … })` prelude consumed it and every later node (including whole function bodies) went unexamined. It is now a 200,000-node step budget.

## Verification

- `node --test` — 351 tests, 0 failures (baseline v0.14.0: 334).
- `node scripts/check-doc-parity.cjs --json` — pass (49 controls, 10 categories).
- `node scripts/verify-pqc.cjs --runtime --kat --json` — pass (unchanged PQC runtime/KAT coverage).

## Sources added

`draft-ietf-uta-pqc-app` §6.5–§6.6 (trust anchors, mixed-chain ranking), RFC 10024 + PostgreSQL 18 `ssl_groups`, node:tls `getEphemeralKeyInfo` / `checkServerIdentity`, PostgreSQL `pg_stat_ssl`, Node.js WebCrypto (`encapsulate`, `getPublicKey`, `supports`), NIST SP 800-38D §8.2, OASIS KMIP Profiles v3.0, CycloneDX 1.6 `cryptoProperties`, NCSC PQC transition guide draft (2026-11-16), RFC 9802 §4 / SP 800-208 §7, Chrome Quantum-resistant Root Program v1.0.0. Full list: `docs/references.md`.
