# Public Wycheproof ML-DSA and HPKE-ML-KEM known-answer examples

These bundled fixtures exercise FIPS 204 ML-DSA signature verification (with FIPS 204 context separation and tampered-signature negative controls) and RFC 9180 / `draft-ietf-hpke-pq` base-mode HPKE decryption with `ML-KEM-768` + `HKDF-SHA256` + `ChaCha20Poly1305` (including FIPS 203 deterministic implicit rejection and tampered ciphertext/tag/AAD negative controls). All keys, seeds, signatures and ciphertexts are public test data.

Source: [pinned C2SP/wycheproof testvectors_v1](https://github.com/C2SP/wycheproof/tree/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1). Copyright 2016–2026 The Wycheproof Authors. [Apache License 2.0](./LICENSE-WYCHEPROOF)

## ML-DSA signature verification (`mldsa-verify.json`)

On 2026-12-05, node-pg-defense extracted `publicKey` and two test cases (`tcId` 3 valid context-bound signature and `tcId` 8 `ModifiedSignature` bit-flip negative control) from group 0 of each FIPS 204 corpus (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`).

## HPKE ML-KEM-768 base-mode decryption (`hpke-mlkem768-decrypt.json`)

On 2026-12-05, node-pg-defense extracted five cases from group 1 (`ML-KEM-768` `0x0041` / `HKDF-SHA256` `0x0001` / `ChaCha20Poly1305` `0x0003`) of `hpke_mlkem768_decrypt_test.json`:

| tcId | Expected | Flags | Coverage |
| --- | --- | --- | --- |
| 45 | valid | `Pseudorandom` | Baseline RFC 9180 + `draft-ietf-hpke-pq` decryption |
| 56 | valid | `ImplicitRejection` | Ciphertext sealed under FIPS 203 implicit-rejection secret |
| 55 | invalid | `ModifiedEnc` | Flipped ML-KEM ciphertext bit fails closed at AEAD tag |
| 64 | invalid | `ModifiedTag` | Flipped Poly1305 authentication tag fails closed |
| 70 | invalid | `WrongAad` | Mismatched AAD fails closed |

## Original file digests

SHA-256 of each complete upstream file before extraction, at commit `c0cfeee0654850a5f407628a00381e6e685227cd`:

| Source file | SHA-256 |
| --- | --- |
| Wycheproof `mldsa_44_verify_test.json` | `f70759c95146ff3057ae9708438f6e8d25ba822e3af11d2e87bb20d9a9c39d0e` |
| Wycheproof `mldsa_65_verify_test.json` | `1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034` |
| Wycheproof `mldsa_87_verify_test.json` | `54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14` |
| Wycheproof `hpke_mlkem768_decrypt_test.json` | `4818d8d0590ecc24038accd489000e0fb8b93e85e445d0c66ee0d27492bdf072` |
